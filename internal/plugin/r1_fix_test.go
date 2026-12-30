package plugin_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/executor"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/management"
	wbplugin "github.com/raven-van/cpamp-workbuddy/internal/plugin"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestR1SSEHTTP200Code12153PersistsAndShortCircuitsAll3Entrypoints(t *testing.T) {
	sse12153 := "data: {\"code\":12153,\"msg\":\"Offline user session not found\"}\n\n"

	for _, mode := range []string{"execute", "stream_sync", "stream_async"} {
		t.Run(mode, func(t *testing.T) {
			host := newFakeHost()
			var chatCalls atomic.Int32
			host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
				if strings.Contains(rawURL, "/chat/completions") {
					chatCalls.Add(1)
					return http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte(sse12153)
				}
				return http.StatusOK, http.Header{}, []byte(`{"code":0,"data":{}}`)
			}

			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				UID:          "uid-r1-sse-" + mode,
				AccessToken:  "at-r1-" + mode,
				RefreshToken: "rt-r1-" + mode,
				CNProfile:    region.CNProfileDesktop,
			}
			raw, _ := authstore.Marshal(cred)
			host.authFiles = []pluginapi.HostAuthFileEntry{{
				AuthIndex: "idx-" + mode,
				ID:        cred.FileName(),
				Name:      cred.FileName(),
				Provider:  region.ProviderCN,
				Type:      region.ProviderCN,
			}}
			host.authPayloads["idx-"+mode] = raw

			rt := wbplugin.New(hostclient.New(host))
			defer rt.Shutdown()
			_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
				"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 0\n"),
			})
			if abiErr != nil {
				t.Fatalf("register failed: %+v", abiErr)
			}

			execReq := struct {
				pluginapi.ExecutorRequest
				StreamID string `json:"stream_id,omitempty"`
			}{
				ExecutorRequest: pluginapi.ExecutorRequest{
					AuthID:       cred.FileName(),
					AuthProvider: region.ProviderCN,
					Model:        "deepseek-v4.1-flash",
					StorageJSON:  raw,
					Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
				},
			}
			switch mode {
			case "execute":
				_, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, execReq)
				if err == nil || err.Code != executor.ErrorCodeTerminalUnauthorized {
					t.Fatalf("Execute err = %+v, want terminal_unauthorized", err)
				}
			case "stream_sync":
				_, err := callRPC[map[string]any](t, rt, pluginabi.MethodExecutorExecuteStream, execReq)
				if err == nil || err.Code != executor.ErrorCodeTerminalUnauthorized {
					t.Fatalf("ExecuteStream(sync) err = %+v, want terminal_unauthorized", err)
				}
			case "stream_async":
				execReq.StreamID = "stream-r1-async"
				_, err := callRPC[map[string]any](t, rt, pluginabi.MethodExecutorExecuteStream, execReq)
				if err != nil {
					t.Fatalf("ExecuteStream(async) start err = %+v", err)
				}
				// Wait for async pumpStream to close with terminal_unauthorized.
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					host.mu.Lock()
					ce := host.closedStreams["stream-r1-async"]
					host.mu.Unlock()
					if ce != nil {
						if ce.Code != executor.ErrorCodeTerminalUnauthorized {
							t.Fatalf("async StreamClose = %+v, want terminal_unauthorized", ce)
						}
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
			}

			// Wait for async revocation persistence to write revoked_rt_fp to host.
			deadline := time.Now().Add(2 * time.Second)
			var saved json.RawMessage
			for time.Now().Before(deadline) {
				host.mu.Lock()
				saved = host.savedFiles[cred.FileName()]
				host.mu.Unlock()
				if len(saved) > 0 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if len(saved) == 0 {
				t.Fatal("expected async revocation persistence save after HTTP 200 SSE 12153")
			}
			persisted, _, err := authstore.Parse(saved, region.ProviderCN)
			if err != nil || !persisted.IsRevokedForCurrentRT() {
				t.Fatalf("persisted credential not marked revoked: cred=%+v err=%v", persisted, err)
			}

			// Subsequent call with the OLD StorageJSON short-circuits with 0 upstream calls.
			_, err2 := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, execReq)
			if err2 == nil || err2.Code != executor.ErrorCodeTerminalUnauthorized {
				t.Fatalf("2nd Execute err = %+v, want terminal_unauthorized", err2)
			}
			if chatCalls.Load() != 1 {
				t.Fatalf("subsequent call must make 0 upstream calls, total chatCalls=%d", chatCalls.Load())
			}
		})
	}
}

func TestR1ManualBreakerResetNotReopenedByPendingAsyncPersistence(t *testing.T) {
	baseHost := newFakeHost()
	releaseSaves := make(chan struct{})
	var saveStarted atomic.Int32

	inv := hostclient.InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		if method == pluginabi.MethodHostAuthGet {
			saveStarted.Add(1)
			<-releaseSaves
		}
		return baseHost.CallHost(method, payload)
	})

	baseHost.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"session revoked"}`)
	}

	makeCred := func(uid string) (authstore.Credential, []byte) {
		c := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-" + uid,
			RefreshToken: "rt-" + uid,
		}
		raw, _ := authstore.Marshal(c)
		return c, raw
	}
	c1, raw1 := makeCred("uid-reset-1")
	c2, raw2 := makeCred("uid-reset-2")
	baseHost.authFiles = []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-r1", ID: c1.FileName(), Name: c1.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
		{AuthIndex: "idx-r2", ID: c2.FileName(), Name: c2.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
	}
	baseHost.authPayloads["idx-r1"] = raw1
	baseHost.authPayloads["idx-r2"] = raw2

	rt := wbplugin.New(hostclient.New(inv))
	defer rt.Shutdown()
	_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 0\n"),
	})

	// Two distinct UIDs hit 12153 synchronously -> breaker opens; async persistence blocks in AuthGet.
	for _, pair := range []struct {
		c   authstore.Credential
		raw []byte
	}{{c1, raw1}, {c2, raw2}} {
		_, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
			AuthID:       pair.c.FileName(),
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  pair.raw,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		})
		if err == nil || err.Code != executor.ErrorCodeTerminalUnauthorized {
			t.Fatalf("expected terminal_unauthorized, got %+v", err)
		}
	}

	// Wait until both async persistence goroutines are parked in AuthGet.
	deadline := time.Now().Add(2 * time.Second)
	for saveStarted.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// Admin calls POST /breaker/reset while async persistence is still pending.
	resetResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/breaker/reset",
	})
	if abiErr != nil || resetResp.StatusCode != http.StatusOK {
		t.Fatalf("breaker reset failed: resp=%+v err=%+v", resetResp, abiErr)
	}

	// Now unblock pending async persistence and wait for both writes to finish.
	close(releaseSaves)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		baseHost.mu.Lock()
		n := len(baseHost.savedFiles)
		baseHost.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Breaker MUST stay CLOSED (never re-opened by delayed async persistence).
	statusResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/cpamp-workbuddy/status",
	})
	if abiErr != nil || statusResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /status failed: resp=%+v err=%+v", statusResp, abiErr)
	}
	var sv management.StatusView
	_ = json.Unmarshal(statusResp.Body, &sv)
	if sv.CNRevocationBreaker == nil || sv.CNRevocationBreaker.Open || sv.CNRevocationBreaker.TriggeredAccounts != 0 {
		t.Fatalf("pending async persistence re-opened manually reset breaker: %+v", sv.CNRevocationBreaker)
	}
}

func TestR1BidirectionalRPCCancellationAndOlderHostFallback(t *testing.T) {
	t.Run("host_context_wait_unblocks_rate_limiter_and_releases_slot", func(t *testing.T) {
		var mu sync.Mutex
		cancelChs := map[string]chan struct{}{}
		getCancelCh := func(cbID string) chan struct{} {
			mu.Lock()
			defer mu.Unlock()
			ch, ok := cancelChs[cbID]
			if !ok {
				ch = make(chan struct{})
				cancelChs[cbID] = ch
			}
			return ch
		}

		var httpCalls atomic.Int32
		sseOK := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
		inv := hostclient.InvokerFunc(func(method string, payload []byte) ([]byte, error) {
			switch method {
			case pluginabi.MethodHostContextWait:
				var req pluginapi.HostContextWaitRequest
				_ = json.Unmarshal(payload, &req)
				<-getCancelCh(req.HostCallbackID)
				raw, _ := json.Marshal(pluginabi.Envelope{
					OK:     true,
					Result: mustJSON(pluginapi.HostContextWaitResponse{Done: true, Reason: "canceled", Error: "context canceled"}),
				})
				return raw, nil
			case pluginabi.MethodHostHTTPOperationOpen:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{"operation_id": "op-1"})})
				return raw, nil
			case pluginabi.MethodHostHTTPCancel:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{})})
				return raw, nil
			case pluginabi.MethodHostHTTPDo:
				httpCalls.Add(1)
				raw, _ := json.Marshal(pluginabi.Envelope{
					OK:     true,
					Result: mustJSON(pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(sseOK)}),
				})
				return raw, nil
			case pluginabi.MethodHostLog:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{})})
				return raw, nil
			default:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: pluginabi.NewError("unknown_method", "unsupported host callback "+method, http.StatusNotImplemented)})
				return raw, nil
			}
		})

		rt := wbplugin.New(hostclient.New(inv))
		defer rt.Shutdown()
		// 6 RPM -> ~10s spacing, 15s max wait -> 1 queued slot fits, whereas a leaked slot (~20s) returns 429 immediately.
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
			"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 6\ncn_rate_limit_max_wait_seconds: 15\n"),
		})

		cred := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-ctx-wait",
			AccessToken:  "at-cw",
			RefreshToken: "rt-cw",
		}
		rawCred, _ := authstore.Marshal(cred)
		type rpcExecWithCB struct {
			pluginapi.ExecutorRequest
			HostCallbackID string `json:"host_callback_id,omitempty"`
		}
		makeExecPayload := func(cbID string) rpcExecWithCB {
			return rpcExecWithCB{
				HostCallbackID: cbID,
				ExecutorRequest: pluginapi.ExecutorRequest{
					AuthID:       cred.FileName(),
					AuthProvider: region.ProviderCN,
					Model:        "deepseek-v4.1-flash",
					StorageJSON:  rawCred,
					Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
				},
			}
		}

		// 1st call succeeds immediately; simulate CPA closing cb-1 scope on RPC return.
		if _, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, makeExecPayload("cb-1")); err != nil {
			t.Fatalf("1st Execute failed: %+v", err)
		}
		close(getCancelCh("cb-1"))

		// 2nd call enters CNRateLimiter.Wait (~10s sleep). Simulate client disconnect via host.context.wait!
		start := time.Now()
		done2 := make(chan *pluginabi.Error, 1)
		go func() {
			_, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, makeExecPayload("cb-2"))
			done2 <- err
		}()
		time.Sleep(50 * time.Millisecond)
		close(getCancelCh("cb-2"))

		select {
		case err2 := <-done2:
			if err2 == nil {
				t.Fatal("expected canceled error when host.context.wait signals done")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("CNRateLimiter.Wait did not unblock promptly on host.context.wait cancellation")
		}
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("cancellation took too long (%v); host.context.wait did not interrupt wait", elapsed)
		}
		if httpCalls.Load() != 1 {
			t.Fatalf("canceled queued request must not send upstream HTTP, calls=%d", httpCalls.Load())
		}

		// 3rd call verifies cb-2 released its limiter slot (if leaked, ~20s > 15s max_wait would immediately return 429).
		done3 := make(chan *pluginabi.Error, 1)
		go func() {
			_, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, makeExecPayload("cb-3"))
			done3 <- err
		}()
		select {
		case err3 := <-done3:
			t.Fatalf("3rd call exited prematurely (slot not released?): %+v", err3)
		case <-time.After(80 * time.Millisecond):
			// Still cleanly waiting in the reclaimed ~10s slot; cancel cb-3 now.
		}
		close(getCancelCh("cb-3"))
		select {
		case err3 := <-done3:
			if err3 == nil || err3.Code == pluginabi.ErrorCodeTransientRateLimit {
				t.Fatalf("3rd call err = %+v, want canceled (not 429)", err3)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("3rd call did not exit on cb-3 cancel")
		}
	})

	t.Run("session_loop_shutdown_sends_host_http_cancel_and_returns_promptly", func(t *testing.T) {
		inFlightStarted := make(chan struct{}, 1)
		cancelReceived := make(chan string, 1)
		releaseHTTP := make(chan struct{})
		var releaseOnce sync.Once

		cred := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-sess-cancel",
			AccessToken:  "at-sc",
			RefreshToken: "rt-sc",
			CNProfile:    region.CNProfileDesktop,
			DeviceID:     "dev-sc",
		}
		rawCred, _ := authstore.Marshal(cred)

		inv := hostclient.InvokerFunc(func(method string, payload []byte) ([]byte, error) {
			switch method {
			case pluginabi.MethodHostAuthList:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{
					"files": []pluginapi.HostAuthFileEntry{{
						AuthIndex: "idx-sc",
						ID:        cred.FileName(),
						Name:      cred.FileName(),
						Provider:  region.ProviderCN,
						Type:      region.ProviderCN,
					}},
				})})
				return raw, nil
			case pluginabi.MethodHostAuthGet:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(pluginapi.HostAuthGetResponse{
					AuthIndex: "idx-sc",
					Name:      cred.FileName(),
					JSON:      rawCred,
				})})
				return raw, nil
			case pluginabi.MethodHostHTTPOperationOpen:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{"operation_id": "op-sess-1"})})
				return raw, nil
			case pluginabi.MethodHostHTTPDo:
				select {
				case inFlightStarted <- struct{}{}:
				default:
				}
				<-releaseHTTP
				raw, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: pluginabi.NewError("canceled", "context canceled", http.StatusRequestTimeout)})
				return raw, nil
			case pluginabi.MethodHostHTTPCancel:
				var req map[string]any
				_ = json.Unmarshal(payload, &req)
				opID, _ := req["operation_id"].(string)
				select {
				case cancelReceived <- opID:
				default:
				}
				releaseOnce.Do(func() { close(releaseHTTP) })
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{})})
				return raw, nil
			case pluginabi.MethodHostLog:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{})})
				return raw, nil
			default:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: pluginabi.NewError("unknown_method", "unsupported host callback "+method, http.StatusNotImplemented)})
				return raw, nil
			}
		})

		rt := wbplugin.New(hostclient.New(inv))
		rt.Scheduler().SetSessionStartupDelay(0)
		rt.Scheduler().SetSessionStartupStagger(0)

		_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
			"config_yaml": []byte("enabled: true\nscheduler_enabled: true\ncn_session_lifecycle_enabled: true\ncheckin_enabled: false\nactivity_enabled: false\ntravel_enabled: false\n"),
		})
		if abiErr != nil {
			t.Fatalf("register failed: %+v", abiErr)
		}

		select {
		case <-inFlightStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("session lifecycle ReportSession did not enter host.http.do")
		}

		// Reconfigure disabling session lifecycle must cancel the in-flight host.http.do promptly.
		doneReconfig := make(chan struct{})
		go func() {
			_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
				"config_yaml": []byte("enabled: true\nscheduler_enabled: true\ncn_session_lifecycle_enabled: false\ncheckin_enabled: false\nactivity_enabled: false\ntravel_enabled: false\n"),
			})
			close(doneReconfig)
		}()

		select {
		case opID := <-cancelReceived:
			if opID != "op-sess-1" {
				t.Fatalf("canceled operation_id = %q, want op-sess-1", opID)
			}
		case <-time.After(2 * time.Second):
			releaseOnce.Do(func() { close(releaseHTTP) })
			t.Fatal("Reconfigure did not send host.http.cancel for in-flight session request")
		}

		select {
		case <-doneReconfig:
		case <-time.After(2 * time.Second):
			t.Fatal("Reconfigure hung waiting for canceled session loop")
		}
		rt.Shutdown()
	})

	t.Run("older_host_unsupported_callbacks_fall_back_gracefully", func(t *testing.T) {
		sseOK := "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
		ctxWaitProbed := make(chan struct{})
		var probeOnce sync.Once
		inv := hostclient.InvokerFunc(func(method string, payload []byte) ([]byte, error) {
			switch method {
			case pluginabi.MethodHostHTTPDo:
				select {
				case <-ctxWaitProbed:
				case <-time.After(500 * time.Millisecond):
				}
				raw, _ := json.Marshal(pluginabi.Envelope{
					OK:     true,
					Result: mustJSON(pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(sseOK)}),
				})
				return raw, nil
			case pluginabi.MethodHostLog:
				raw, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: mustJSON(map[string]any{})})
				return raw, nil
			case pluginabi.MethodHostContextWait:
				probeOnce.Do(func() { close(ctxWaitProbed) })
				raw, _ := json.Marshal(pluginabi.Envelope{
					OK:    false,
					Error: pluginabi.NewError("unsupported_method", "unsupported host callback "+method, http.StatusNotImplemented),
				})
				return raw, nil
			default:
				raw, _ := json.Marshal(pluginabi.Envelope{
					OK:    false,
					Error: pluginabi.NewError("unsupported_method", "unsupported host callback "+method, http.StatusNotImplemented),
				})
				return raw, nil
			}
		})

		hc := hostclient.New(inv)
		rt := wbplugin.New(hc)
		defer rt.Shutdown()
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
			"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 0\n"),
		})

		cred := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-old-host",
			AccessToken:  "at-oh",
			RefreshToken: "rt-oh",
		}
		rawCred, _ := authstore.Marshal(cred)
		_, abiErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, struct {
			pluginapi.ExecutorRequest
			HostCallbackID string `json:"host_callback_id,omitempty"`
		}{
			HostCallbackID: "cb-old-1",
			ExecutorRequest: pluginapi.ExecutorRequest{
				AuthID:       cred.FileName(),
				AuthProvider: region.ProviderCN,
				Model:        "deepseek-v4.1-flash",
				StorageJSON:  rawCred,
				Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
			},
		})
		if abiErr != nil {
			t.Fatalf("Execute failed on older host without operation_open/context.wait: %+v", abiErr)
		}
		if !hc.HTTPCancelUnsupported() {
			t.Fatal("expected HTTPCancelUnsupported to latch on older host")
		}
		// Give the async context.wait goroutine a moment to latch unsupported cleanly.
		deadline := time.Now().Add(time.Second)
		for !hc.ContextWaitUnsupported() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !hc.ContextWaitUnsupported() {
			t.Fatal("expected ContextWaitUnsupported to latch on older host")
		}
	})
}

func mustJSON(v any) json.RawMessage {
	raw, _ := json.Marshal(v)
	return raw
}
