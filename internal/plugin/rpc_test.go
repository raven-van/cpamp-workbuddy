package plugin_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	wbplugin "github.com/raven-van/cpamp-workbuddy/internal/plugin"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/raven-van/cpamp-workbuddy/internal/scheduler"
)

type fakeHost struct {
	mu            sync.Mutex
	httpHandler   func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte)
	authFiles     []pluginapi.HostAuthFileEntry
	authPayloads  map[string]json.RawMessage
	savedFiles    map[string]json.RawMessage
	emittedChunks map[string][][]byte
	closedStreams map[string]*pluginabi.Error
	streamDoneCh  map[string]chan struct{}
	httpStreams   map[string][][]byte
	nextStreamSeq int
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		authPayloads:  make(map[string]json.RawMessage),
		savedFiles:    make(map[string]json.RawMessage),
		emittedChunks: make(map[string][][]byte),
		closedStreams: make(map[string]*pluginabi.Error),
		streamDoneCh:  make(map[string]chan struct{}),
		httpStreams:   make(map[string][][]byte),
	}
}

func (f *fakeHost) openStreamWait(streamID string) chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch := make(chan struct{})
	f.streamDoneCh[streamID] = ch
	return ch
}

func (f *fakeHost) CallHost(method string, payload []byte) ([]byte, error) {
	okEnv := func(v any) ([]byte, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return json.Marshal(pluginabi.Envelope{OK: true, Result: raw})
	}

	switch method {
	case pluginabi.MethodHostLog:
		return okEnv(map[string]any{})

	case pluginabi.MethodHostAuthList:
		f.mu.Lock()
		files := append([]pluginapi.HostAuthFileEntry(nil), f.authFiles...)
		f.mu.Unlock()
		return okEnv(map[string]any{"files": files})

	case pluginabi.MethodHostAuthGet:
		var req pluginapi.HostAuthGetRequest
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		raw := f.authPayloads[req.AuthIndex]
		var name string
		for _, entry := range f.authFiles {
			if entry.AuthIndex == req.AuthIndex {
				name = entry.Name
				break
			}
		}
		f.mu.Unlock()
		return okEnv(pluginapi.HostAuthGetResponse{AuthIndex: req.AuthIndex, Name: name, JSON: raw})

	case pluginabi.MethodHostAuthGetRuntime:
		var req pluginapi.HostAuthGetRequest
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		var found pluginapi.HostAuthFileEntry
		for _, entry := range f.authFiles {
			if entry.AuthIndex == req.AuthIndex {
				found = entry
				break
			}
		}
		f.mu.Unlock()
		return okEnv(pluginapi.HostAuthGetRuntimeResponse{Auth: found})

	case pluginabi.MethodHostAuthSave:
		var req pluginapi.HostAuthSaveRequest
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		f.savedFiles[req.Name] = append(json.RawMessage(nil), req.JSON...)
		f.mu.Unlock()
		return okEnv(pluginapi.HostAuthSaveResponse{Name: req.Name, Path: "/tmp/" + req.Name})

	case pluginabi.MethodHostHTTPDo:
		var req struct {
			Method  string      `json:"method"`
			URL     string      `json:"url"`
			Headers http.Header `json:"headers"`
			Body    []byte      `json:"body"`
		}
		_ = json.Unmarshal(payload, &req)
		status, hdrs, body := http.StatusOK, http.Header{}, []byte(`{"code":0,"data":{}}`)
		if f.httpHandler != nil {
			status, hdrs, body = f.httpHandler(req.Method, req.URL, req.Headers, req.Body)
		}
		return okEnv(pluginapi.HTTPResponse{StatusCode: status, Headers: hdrs, Body: body})

	case pluginabi.MethodHostHTTPDoStream:
		var req struct {
			Method  string      `json:"method"`
			URL     string      `json:"url"`
			Headers http.Header `json:"headers"`
			Body    []byte      `json:"body"`
		}
		_ = json.Unmarshal(payload, &req)
		status, hdrs, body := http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte{}
		if f.httpHandler != nil {
			status, hdrs, body = f.httpHandler(req.Method, req.URL, req.Headers, req.Body)
		}
		f.mu.Lock()
		f.nextStreamSeq++
		sid := "http-stream-" + string(rune('0'+f.nextStreamSeq))
		// Split body into chunks to exercise host.http.stream_read loop.
		var chunks [][]byte
		if len(body) > 0 {
			mid := len(body) / 2
			if mid > 0 {
				chunks = append(chunks, body[:mid], body[mid:])
			} else {
				chunks = append(chunks, body)
			}
		}
		f.httpStreams[sid] = chunks
		f.mu.Unlock()
		return okEnv(map[string]any{
			"status_code": status,
			"headers":     hdrs,
			"stream_id":   sid,
		})

	case pluginabi.MethodHostHTTPStreamRead:
		var req struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		chunks := f.httpStreams[req.StreamID]
		if len(chunks) == 0 {
			f.mu.Unlock()
			return okEnv(map[string]any{"done": true})
		}
		next := chunks[0]
		f.httpStreams[req.StreamID] = chunks[1:]
		f.mu.Unlock()
		return okEnv(map[string]any{"payload": next, "done": false})

	case pluginabi.MethodHostHTTPStreamClose:
		var req struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		delete(f.httpStreams, req.StreamID)
		f.mu.Unlock()
		return okEnv(map[string]any{})

	case pluginabi.MethodHostStreamEmit:
		var req struct {
			StreamID string `json:"stream_id"`
			Payload  []byte `json:"payload"`
		}
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		f.emittedChunks[req.StreamID] = append(f.emittedChunks[req.StreamID], append([]byte(nil), req.Payload...))
		f.mu.Unlock()
		return okEnv(map[string]any{})

	case pluginabi.MethodHostStreamClose:
		var req struct {
			StreamID    string           `json:"stream_id"`
			ErrorDetail *pluginabi.Error `json:"error_detail"`
		}
		_ = json.Unmarshal(payload, &req)
		f.mu.Lock()
		f.closedStreams[req.StreamID] = req.ErrorDetail
		ch := f.streamDoneCh[req.StreamID]
		delete(f.streamDoneCh, req.StreamID)
		f.mu.Unlock()
		if ch != nil {
			close(ch)
		}
		return okEnv(map[string]any{})

	default:
		return pluginabi.NewErrorEnvelope("unsupported_host_callback", method, http.StatusNotImplemented)
	}
}

func callRPC[T any](t *testing.T, rt *wbplugin.Runtime, method string, req any) (T, *pluginabi.Error) {
	t.Helper()
	var zero T
	var rawReq []byte
	if req != nil {
		var err error
		rawReq, err = json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal %s req: %v", method, err)
		}
	}
	rawResp, _ := rt.HandleCall(method, rawReq)
	var env pluginabi.Envelope
	if err := json.Unmarshal(rawResp, &env); err != nil {
		t.Fatalf("unmarshal %s envelope: %v (raw=%s)", method, err, string(rawResp))
	}
	if !env.OK {
		return zero, env.Error
	}
	if len(env.Result) == 0 {
		return zero, nil
	}
	var out T
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("unmarshal %s result: %v (raw=%s)", method, err, string(env.Result))
	}
	return out, nil
}

func TestRPCRegisterReconfigureQuiesceShutdown(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()
	host := newFakeHost()
	rt := wbplugin.New(hostclient.New(host))

	reg, abiErr := callRPC[struct {
		SchemaVersion uint32             `json:"schema_version"`
		Metadata      pluginapi.Metadata `json:"metadata"`
		Capabilities  map[string]any     `json:"capabilities"`
	}](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\nscheduler_enabled: true\ncn_model_prefix: \"cn/\"\nglobal_model_prefix: \"gl/\"\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	})
	if abiErr != nil {
		t.Fatalf("plugin.register failed: %+v", abiErr)
	}
	if reg.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("schema_version = %d, want %d", reg.SchemaVersion, pluginabi.SchemaVersion)
	}
	if reg.Metadata.Name == "" || reg.Metadata.Version == "" || reg.Metadata.Author == "" || reg.Metadata.GitHubRepository == "" {
		t.Fatalf("incomplete metadata: %+v", reg.Metadata)
	}
	if len(reg.Metadata.ConfigFields) == 0 {
		t.Fatal("expected non-empty ConfigFields")
	}
	if reg.Capabilities["auth_provider"] != true || reg.Capabilities["model_provider"] != true ||
		reg.Capabilities["executor"] != true || reg.Capabilities["quota_provider"] != true ||
		reg.Capabilities["management_api"] != true {
		t.Fatalf("unexpected capabilities: %+v", reg.Capabilities)
	}
	if reg.Capabilities["executor_model_scope"] != string(pluginapi.ExecutorModelScopeOAuth) {
		t.Fatalf("executor_model_scope = %v, want oauth", reg.Capabilities["executor_model_scope"])
	}

	// Invalid reconfigure preserves previous config and returns 400.
	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
		"config_yaml": []byte("random_delay_minutes: 99\n"),
	})
	if abiErr == nil || abiErr.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid reconfigure, got %+v", abiErr)
	}
	if rt.Config().CNModelPrefix != "cn/" {
		t.Fatalf("previous config lost after rejected reconfigure: %+v", rt.Config())
	}

	// Valid reconfigure hot-updates config.
	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\nrandom_delay_minutes: 15\n"),
	})
	if abiErr != nil {
		t.Fatalf("valid reconfigure failed: %+v", abiErr)
	}
	if rt.Config().RandomDelayMinutes != 15 || rt.Config().SchedulerEnabled {
		t.Fatalf("reconfigure not applied: %+v", rt.Config())
	}

	// Quiesce & Shutdown cleanly exit all goroutines.
	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginQuiesce, map[string]any{})
	if abiErr != nil {
		t.Fatalf("plugin.quiesce failed: %+v", abiErr)
	}
	rt.Shutdown()
	rt.Shutdown() // idempotent

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+2 {
		t.Fatalf("goroutine leak after Shutdown: before=%d after=%d", baseGoroutines, after)
	}
}

func TestRPCIdentifiersModelsExecutorQuotaManagement(t *testing.T) {
	host := newFakeHost()
	cnCred := authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		AccessToken: "at-cn-secret",
		UID:         "uid-cn-123456",
		Nickname:    "Alice",
		ExpiresAt:   time.Now().Add(24 * time.Hour).Unix(),
	}
	cnRaw, _ := authstore.Marshal(cnCred)
	host.authFiles = []pluginapi.HostAuthFileEntry{
		{
			ID:        cnCred.FileName(),
			AuthIndex: "idx-cn-1",
			Name:      cnCred.FileName(),
			Provider:  region.ProviderCN,
			Type:      region.ProviderCN,
		},
	}
	host.authPayloads["idx-cn-1"] = cnRaw

	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		switch {
		case strings.Contains(rawURL, "/v2/chat/completions"):
			sse := "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello\"},\"finish_reason\":null}]}\n\n" +
				"data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}\n\n" +
				"data: [DONE]\n\n"
			return http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte(sse)
		case strings.Contains(rawURL, "get-user-resource"):
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"msg":"ok","data":{"Response":{"Data":{"TotalDosage":100,"Accounts":[{"PackageName":"Monthly","CycleEndTime":"2026-12-31 23:59:59","CapacitySize":100,"CapacityRemain":75,"CapacityUsed":25,"CapacityUnit":"credits"}]}}}}`)
		default:
			return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
		}
	}

	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 0\n"),
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}

	// auth.identifier exposes both workbuddy-cn and workbuddy-global.
	authIDs, abiErr := callRPC[struct {
		Identifier          string   `json:"identifier"`
		Identifiers         []string `json:"identifiers"`
		CredentialProviders []string `json:"credential_providers"`
		Entries             []struct {
			Identifier string `json:"identifier"`
			Name       string `json:"name"`
		} `json:"entries"`
	}](t, rt, pluginabi.MethodAuthIdentifier, map[string]any{})
	if abiErr != nil {
		t.Fatalf("auth.identifier failed: %+v", abiErr)
	}
	if authIDs.Identifier != region.ProviderCN || len(authIDs.Identifiers) != 2 || len(authIDs.Entries) != 2 {
		t.Fatalf("unexpected auth.identifier: %+v", authIDs)
	}

	// model.static returns separate registrations for workbuddy-cn and workbuddy-global.
	staticResp, abiErr := callRPC[pluginapi.ModelResponse](t, rt, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		MultiProviderModels: true,
	})
	if abiErr != nil {
		t.Fatalf("model.static failed: %+v", abiErr)
	}
	if len(staticResp.Registrations) != 2 {
		t.Fatalf("expected 2 static registrations, got %d", len(staticResp.Registrations))
	}

	// executor.execute succeeds for CN model and rejects Global-only model with 404 model_not_found.
	execResp, abiErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthProvider":     region.ProviderCN,
		"Model":            "deepseek-v4.1-flash",
		"Payload":          []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		"StorageJSON":      cnRaw,
		"host_callback_id": "cb-1",
	})
	if abiErr != nil {
		t.Fatalf("executor.execute CN failed: %+v", abiErr)
	}
	if !strings.Contains(string(execResp.Payload), `"hello"`) {
		t.Fatalf("unexpected execute payload: %s", string(execResp.Payload))
	}

	_, crossErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthProvider": region.ProviderCN,
		"Model":        "gpt-6-astra",
		"Payload":      []byte(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hi"}]}`),
		"StorageJSON":  cnRaw,
	})
	if crossErr == nil || crossErr.HTTPStatus != http.StatusNotFound || crossErr.Code != pluginabi.ErrorCodeModelNotFound {
		t.Fatalf("expected 404 model_not_found for cross-region model, got %+v", crossErr)
	}

	// executor.execute_stream async stream bridge emits chunks and closes cleanly.
	streamDone := host.openStreamWait("stream-1")
	streamResp, abiErr := callRPC[struct {
		Headers http.Header                     `json:"headers"`
		Chunks  []pluginapi.ExecutorStreamChunk `json:"chunks"`
	}](t, rt, pluginabi.MethodExecutorExecuteStream, map[string]any{
		"AuthProvider":     region.ProviderCN,
		"Model":            "deepseek-v4.1-flash",
		"Stream":           true,
		"Payload":          []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		"StorageJSON":      cnRaw,
		"stream_id":        "stream-1",
		"host_callback_id": "cb-stream",
	})
	if abiErr != nil {
		t.Fatalf("executor.execute_stream failed: %+v", abiErr)
	}
	if len(streamResp.Chunks) != 0 {
		t.Fatalf("expected async stream_id path with empty inline chunks, got %d", len(streamResp.Chunks))
	}
	select {
	case <-streamDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for host.stream.close")
	}
	host.mu.Lock()
	emitted := host.emittedChunks["stream-1"]
	closeErr := host.closedStreams["stream-1"]
	host.mu.Unlock()
	if closeErr != nil {
		t.Fatalf("unexpected stream close error: %+v", closeErr)
	}
	if len(emitted) < 2 {
		t.Fatalf("expected >=2 emitted SSE chunks, got %d", len(emitted))
	}

	// executor.count_tokens returns 501 not_implemented.
	_, ctErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorCountTokens, map[string]any{})
	if ctErr == nil || ctErr.HTTPStatus != http.StatusNotImplemented || ctErr.Code != pluginabi.ErrorCodeNotImplemented {
		t.Fatalf("expected 501 not_implemented, got %+v", ctErr)
	}

	// quota.describe + quota.fetch.
	qDesc, abiErr := callRPC[pluginapi.QuotaDescribeResponse](t, rt, pluginabi.MethodQuotaDescribe, pluginapi.QuotaDescribeRequest{})
	if abiErr != nil || len(qDesc.SupportedProviders) != 2 {
		t.Fatalf("unexpected quota.describe: %+v err=%+v", qDesc, abiErr)
	}
	qFetch, abiErr := callRPC[pluginapi.QuotaFetchResponse](t, rt, pluginabi.MethodQuotaFetch, map[string]any{
		"provider":     region.ProviderCN,
		"storage_json": cnRaw,
	})
	if abiErr != nil || qFetch.Subscription == nil || len(qFetch.Groups) == 0 {
		t.Fatalf("unexpected quota.fetch: %+v err=%+v", qFetch, abiErr)
	}

	// management.register MUST decode cleanly into CPA's pluginapi.ManagementRoute / ResourceRoute structs.
	mgmtReg, abiErr := callRPC[struct {
		Routes    []pluginapi.ManagementRoute `json:"routes"`
		Resources []pluginapi.ResourceRoute   `json:"resources"`
	}](t, rt, pluginabi.MethodManagementRegister, pluginapi.ManagementRegistrationRequest{
		BasePath:         "/v0/management",
		ResourceBasePath: "/v0/resource/plugins/wb-custom",
	})
	if abiErr != nil {
		t.Fatalf("management.register failed: %+v", abiErr)
	}
	if len(mgmtReg.Routes) != 15 || len(mgmtReg.Resources) != 2 {
		t.Fatalf("unexpected management.register: routes=%d resources=%d", len(mgmtReg.Routes), len(mgmtReg.Resources))
	}
	foundManifestRoute := false
	seenRoute := make(map[string]bool, len(mgmtReg.Routes))
	for _, route := range mgmtReg.Routes {
		seenRoute[route.Method+" "+route.Path] = true
		if route.Method == http.MethodGet && route.Path == "/v0/management/cpamp-ext/wb-custom/manifest" {
			foundManifestRoute = true
		}
	}
	if !foundManifestRoute {
		t.Fatalf("management.register missing manifest route: %+v", mgmtReg.Routes)
	}
	for _, want := range []string{
		"GET /wb-custom/account/snapshot",
		"POST /wb-custom/account/skip-tasks",
		"POST /wb-custom/account/task",
		"POST /wb-custom/account/growth/refresh",
		"POST /wb-custom/breaker/reset",
		"POST /v0/management/plugins/wb-custom/breaker/reset",
	} {
		if !seenRoute[want] {
			t.Fatalf("management.register missing route %q: %+v", want, mgmtReg.Routes)
		}
	}
	resourceMenus := map[string]string{}
	for _, res := range mgmtReg.Resources {
		resourceMenus[res.Path] = res.Menu
	}
	if _, ok := resourceMenus["/status"]; ok {
		t.Fatalf("standalone /status resource must not be registered: %+v", resourceMenus)
	}
	if menu, ok := resourceMenus["/logo.svg"]; !ok || menu != "" {
		t.Fatalf("expected /logo.svg resource with empty Menu, got ok=%v menu=%q", ok, menu)
	}
	if menu, ok := resourceMenus["/account-tab.html"]; !ok || menu != "" {
		t.Fatalf("expected /account-tab.html resource with empty Menu, got ok=%v menu=%q", ok, menu)
	}

	manifestResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/management/cpamp-ext/wb-custom/manifest",
	})
	if abiErr != nil || manifestResp.StatusCode != http.StatusOK {
		t.Fatalf("management manifest failed: status=%d err=%+v", manifestResp.StatusCode, abiErr)
	}
	if got := manifestResp.Headers.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("manifest Content-Type = %q, want application/json; charset=utf-8", got)
	}
	if got := manifestResp.Headers.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("manifest Cache-Control = %q, want no-store", got)
	}
	var manifest struct {
		SchemaVersion int `json:"schemaVersion"`
		UI            struct {
			NativeKit bool   `json:"nativeKit"`
			Shell     string `json:"shell"`
		} `json:"ui"`
		Providers map[string]struct {
			Logo  string `json:"logo"`
			OAuth struct {
				SupportsCallback bool `json:"supportsCallback"`
			} `json:"oauth"`
		} `json:"providers"`
		DrawerTabs []struct {
			Entry string `json:"entry"`
		} `json:"drawerTabs"`
	}
	if err := json.Unmarshal(manifestResp.Body, &manifest); err != nil {
		t.Fatalf("decode manifest: %v (body=%s)", err, string(manifestResp.Body))
	}
	if manifest.SchemaVersion != 1 || !manifest.UI.NativeKit || manifest.UI.Shell != "contained" {
		t.Fatalf("unexpected manifest header: %+v", manifest)
	}
	if got := manifest.Providers[region.ProviderCN].Logo; got != "/v0/resource/plugins/wb-custom/logo.svg" {
		t.Fatalf("manifest CN logo = %q", got)
	}
	if manifest.Providers[region.ProviderGlobal].OAuth.SupportsCallback {
		t.Fatal("manifest Global provider must set oauth.supportsCallback=false")
	}
	if len(manifest.DrawerTabs) == 0 || manifest.DrawerTabs[0].Entry != "/v0/resource/plugins/wb-custom/account-tab.html" {
		t.Fatalf("unexpected manifest drawerTabs: %+v", manifest.DrawerTabs)
	}

	tabResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/wb-custom/account-tab.html",
	})
	if abiErr != nil || tabResp.StatusCode != http.StatusOK {
		t.Fatalf("resource account-tab.html failed: status=%d err=%+v", tabResp.StatusCode, abiErr)
	}
	if got := tabResp.Headers.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("account-tab Content-Type = %q, want text/html; charset=utf-8", got)
	}
	if got := tabResp.Headers.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("account-tab Cache-Control = %q, want no-store", got)
	}
	tabBody := string(tabResp.Body)
	for _, want := range []string{
		`data-cpamp-ui="native"`,
		"cpamp:plugin-host-context",
		"cpamp:plugin-action",
		"cpamp:plugin-resize",
		"cpamp:plugin-ready",
		"workbuddy-cn-uid-cn-123456.json",
	} {
		if !strings.Contains(tabBody, want) {
			t.Fatalf("account-tab HTML missing %q", want)
		}
	}
	if strings.Contains(tabBody, "at-cn-secret") {
		t.Fatal("account-tab HTML leaked raw access token")
	}

	logoResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/wb-custom/logo.svg",
	})
	if abiErr != nil || logoResp.StatusCode != http.StatusOK || !strings.Contains(logoResp.Headers.Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("resource logo.svg failed: status=%d ct=%q err=%+v", logoResp.StatusCode, logoResp.Headers.Get("Content-Type"), abiErr)
	}
	if !strings.Contains(string(logoResp.Body), "<svg") || strings.Contains(string(logoResp.Body), "<script") {
		t.Fatalf("unexpected logo.svg content")
	}

	// management.handle JSON status remains available; the standalone HTML
	// status resource was removed.
	statusResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/management/wb-custom/status",
	})
	if abiErr != nil || statusResp.StatusCode != http.StatusOK {
		t.Fatalf("management status failed: %+v err=%+v", statusResp, abiErr)
	}

	removedResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/wb-custom/status",
	})
	if abiErr != nil || removedResp.StatusCode != http.StatusNotFound {
		t.Fatalf("standalone status resource status = %d err=%+v, want 404", removedResp.StatusCode, abiErr)
	}

	// Unknown method returns unknown_method error envelope.
	_, unkErr := callRPC[map[string]any](t, rt, "nonexistent.method", map[string]any{})
	if unkErr == nil || unkErr.Code != "unknown_method" {
		t.Fatalf("expected unknown_method error, got %+v", unkErr)
	}
}

func TestRPCSchemaVersionNegotiationAndDynamicLogo(t *testing.T) {
	host := newFakeHost()
	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	type regResp struct {
		SchemaVersion uint32             `json:"schema_version"`
		Metadata      pluginapi.Metadata `json:"metadata"`
	}
	type authIDResp struct {
		Identifier string `json:"identifier"`
		Entries    []struct {
			Identifier string `json:"identifier"`
			Logo       string `json:"logo"`
		} `json:"entries"`
	}

	cases := []struct {
		name       string
		reqSchema  uint32
		omitSchema bool
		wantSchema uint32
	}{
		{name: "current", reqSchema: pluginabi.SchemaVersion, wantSchema: pluginabi.SchemaVersion},
		{name: "cpa-v8.1.28", reqSchema: 13, wantSchema: 13},
		{name: "multi-auth-providers", reqSchema: pluginabi.SchemaVersionMultiAuthProviders, wantSchema: pluginabi.SchemaVersionMultiAuthProviders},
		{name: "omitted", omitSchema: true, wantSchema: pluginabi.SchemaVersion},
		{name: "future-cpa", reqSchema: 99, wantSchema: pluginabi.SchemaVersion},
	}
	const defaultLogo = "/v0/resource/plugins/cpamp-workbuddy/logo.svg"
	for _, tc := range cases {
		req := map[string]any{
			"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
		}
		if !tc.omitSchema {
			req["schema_version"] = tc.reqSchema
		}
		reg, abiErr := callRPC[regResp](t, rt, pluginabi.MethodPluginRegister, req)
		if abiErr != nil {
			t.Fatalf("%s: plugin.register failed: %+v", tc.name, abiErr)
		}
		if reg.SchemaVersion != tc.wantSchema {
			t.Fatalf("%s: schema_version = %d, want %d", tc.name, reg.SchemaVersion, tc.wantSchema)
		}
		if reg.Metadata.Logo != defaultLogo {
			t.Fatalf("%s: metadata.logo = %q, want %q", tc.name, reg.Metadata.Logo, defaultLogo)
		}
		authIDs, abiErr := callRPC[authIDResp](t, rt, pluginabi.MethodAuthIdentifier, map[string]any{})
		if abiErr != nil {
			t.Fatalf("%s: auth.identifier failed: %+v", tc.name, abiErr)
		}
		if len(authIDs.Entries) != 2 {
			t.Fatalf("%s: expected 2 auth entries, got %+v", tc.name, authIDs.Entries)
		}
		for _, entry := range authIDs.Entries {
			if entry.Logo != defaultLogo {
				t.Fatalf("%s: auth identifier entry %q logo = %q, want %q", tc.name, entry.Identifier, entry.Logo, defaultLogo)
			}
		}
	}

	// Registering management with a custom ResourceBasePath must switch the
	// plugin metadata and auth provider entry logos to the dynamic plugin path.
	_, abiErr := callRPC[struct {
		Routes    []pluginapi.ManagementRoute `json:"routes"`
		Resources []pluginapi.ResourceRoute   `json:"resources"`
	}](t, rt, pluginabi.MethodManagementRegister, pluginapi.ManagementRegistrationRequest{
		BasePath:         "/v0/management",
		ResourceBasePath: "/v0/resource/plugins/wb-custom",
	})
	if abiErr != nil {
		t.Fatalf("management.register failed: %+v", abiErr)
	}

	// Reconfigure with omitted schema_version after registering on CPA v8.1.28
	// (schema 13) must retain the negotiated host schema version instead of
	// jumping up to pluginabi.SchemaVersion.
	_, abiErr = callRPC[regResp](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":    []byte("enabled: true\nscheduler_enabled: false\n"),
		"schema_version": uint32(13),
	})
	if abiErr != nil {
		t.Fatalf("register schema 13 failed: %+v", abiErr)
	}
	const customLogo = "/v0/resource/plugins/wb-custom/logo.svg"
	reconfOmitted, abiErr := callRPC[regResp](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	})
	if abiErr != nil {
		t.Fatalf("plugin.reconfigure (omitted schema) failed: %+v", abiErr)
	}
	if reconfOmitted.SchemaVersion != 13 {
		t.Fatalf("reconfigure with omitted schema_version = %d, want 13", reconfOmitted.SchemaVersion)
	}
	if reconfOmitted.Metadata.Logo != customLogo {
		t.Fatalf("reconfigure metadata.logo = %q, want %q", reconfOmitted.Metadata.Logo, customLogo)
	}

	reconf, abiErr := callRPC[regResp](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
		"config_yaml":    []byte("enabled: true\nscheduler_enabled: false\n"),
		"schema_version": pluginabi.SchemaVersion,
	})
	if abiErr != nil {
		t.Fatalf("plugin.reconfigure failed: %+v", abiErr)
	}
	if reconf.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("reconfigure schema_version = %d, want %d", reconf.SchemaVersion, pluginabi.SchemaVersion)
	}
	if reconf.Metadata.Logo != customLogo {
		t.Fatalf("reconfigure metadata.logo = %q, want %q", reconf.Metadata.Logo, customLogo)
	}
	authIDs, abiErr := callRPC[authIDResp](t, rt, pluginabi.MethodAuthIdentifier, map[string]any{})
	if abiErr != nil {
		t.Fatalf("auth.identifier failed: %+v", abiErr)
	}
	if len(authIDs.Entries) != 2 {
		t.Fatalf("expected 2 auth entries, got %+v", authIDs.Entries)
	}
	for _, entry := range authIDs.Entries {
		if entry.Logo != customLogo {
			t.Fatalf("auth identifier entry %q logo = %q, want %q", entry.Identifier, entry.Logo, customLogo)
		}
	}
}

func TestRPCPluginShutdownDispatch(t *testing.T) {
	host := newFakeHost()
	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}

	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, map[string]any{})
	if abiErr != nil {
		t.Fatalf("plugin.shutdown failed: %+v", abiErr)
	}
	// Repeated shutdown must remain idempotent.
	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, map[string]any{})
	if abiErr != nil {
		t.Fatalf("second plugin.shutdown failed: %+v", abiErr)
	}

	if _, err := rt.Scheduler().TriggerNow(context.Background(), scheduler.TaskCheckin); !errors.Is(err, scheduler.ErrSchedulerStopped) {
		t.Fatalf("expected ErrSchedulerStopped after plugin.shutdown, got %v", err)
	}
}

func TestRPCReconfigureInvalidatesModelCache(t *testing.T) {
	host := newFakeHost()
	var v3Calls atomic.Int32
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		switch {
		case strings.HasSuffix(rawURL, "/v3/config"):
			id := "dynamic-old"
			if v3Calls.Add(1) > 1 {
				id = "dynamic-new"
			}
			payload := `{"models":[{"id":"` + id + `","max_output_tokens":131072}]}`
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(payload)
		default:
			return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
		}
	}

	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}

	modelIDs := func() map[string]bool {
		t.Helper()
		resp, err := callRPC[pluginapi.ModelResponse](t, rt, pluginabi.MethodModelForAuth, pluginapi.AuthModelRequest{
			AuthProvider: region.ProviderCN,
		})
		if err != nil {
			t.Fatalf("model.for_auth failed: %+v", err)
		}
		ids := make(map[string]bool, len(resp.Models))
		for _, m := range resp.Models {
			ids[m.ID] = true
		}
		return ids
	}

	ids := modelIDs()
	if !ids["dynamic-old"] || ids["dynamic-new"] {
		t.Fatalf("unexpected initial models: %v", ids)
	}
	if got := v3Calls.Load(); got != 1 {
		t.Fatalf("v3 config calls = %d, want 1", got)
	}

	// Within the cache TTL the second call must not refetch.
	_ = modelIDs()
	if got := v3Calls.Load(); got != 1 {
		t.Fatalf("v3 config calls after cached read = %d, want 1", got)
	}

	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\nrandom_delay_minutes: 1\n"),
	})
	if abiErr != nil {
		t.Fatalf("reconfigure failed: %+v", abiErr)
	}

	ids = modelIDs()
	if !ids["dynamic-new"] || ids["dynamic-old"] {
		t.Fatalf("models not refreshed after reconfigure: %v", ids)
	}
	if got := v3Calls.Load(); got != 2 {
		t.Fatalf("v3 config calls after reconfigure = %d, want 2", got)
	}
}

func TestRPCManagementTriggerTaskAfterShutdownReturns503(t *testing.T) {
	host := newFakeHost()
	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}
	rt.Shutdown()

	resp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodPost,
		"Path":   "/v0/management/cpamp-workbuddy/tasks/checkin",
	})
	if abiErr != nil {
		t.Fatalf("management.handle failed: %+v", abiErr)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", resp.StatusCode, string(resp.Body))
	}
	if !strings.Contains(string(resp.Body), "scheduler stopped") {
		t.Fatalf("unexpected 503 body: %s", string(resp.Body))
	}
}

func TestRPCQuotaExhaustionObserverWiresSchedulerRecovery(t *testing.T) {
	host := newFakeHost()
	cred := authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		AccessToken: "at-cn-secret",
		UID:         "uid-cn-quota",
		Nickname:    "Quota",
		ExpiresAt:   time.Now().Add(24 * time.Hour).Unix(),
	}
	raw, _ := authstore.Marshal(cred)
	host.authFiles = []pluginapi.HostAuthFileEntry{
		{
			ID:        cred.FileName(),
			AuthIndex: "idx-quota-1",
			Name:      cred.FileName(),
			Provider:  region.ProviderCN,
			Type:      region.ProviderCN,
		},
	}
	host.authPayloads["idx-quota-1"] = raw
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "/v2/chat/completions") {
			return http.StatusTooManyRequests, http.Header{"Content-Type": []string{"application/json"}},
				[]byte(`{"error":{"data":{"code":14018,"msg":"Credits exhausted. Please visit the link below to purchase add-on packs and get more credits","requestId":"rid-1"}}}`)
		}
		return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
	}

	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}

	_, execErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthProvider": region.ProviderCN,
		"AuthID":       cred.FileName(),
		"Model":        "deepseek-v4.1-flash",
		"Payload":      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		"StorageJSON":  raw,
	})
	if execErr == nil || execErr.Code != pluginabi.ErrorCodeCredentialQuota {
		t.Fatalf("expected credential_quota error, got %+v", execErr)
	}
	indices := rt.Scheduler().QuotaExhaustedIndices()
	if len(indices) != 1 || indices[0] != cred.FileName() {
		t.Fatalf("quota exhausted indices = %v, want [%s]", indices, cred.FileName())
	}
}

func TestRPCAccountSnapshotSkipTasksAndAccountTaskEndpoints(t *testing.T) {
	host := newFakeHost()
	now := time.Now()
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	cnCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		AccessToken:  "at-cn-secret",
		UID:          "uid-cn-acct",
		Nickname:     "CN-Acct",
		EnterpriseID: "ent-acct",
		DisabledBy:   authstore.DisabledByUser,
		ExpiresAt:    farExpiry,
	}
	glCred := authstore.Credential{
		Type:        region.ProviderGlobal,
		Realm:       string(region.RegionGlobal),
		AccessToken: "at-gl-secret",
		UID:         "uid-gl-acct",
		Nickname:    "GL-Acct",
		ExpiresAt:   farExpiry,
	}
	cnRaw, _ := authstore.Marshal(cnCred)
	glRaw, _ := authstore.Marshal(glCred)
	host.authFiles = []pluginapi.HostAuthFileEntry{
		{ID: cnCred.FileName(), AuthIndex: "idx-cn-acct", Name: cnCred.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
		{ID: glCred.FileName(), AuthIndex: "idx-gl-acct", Name: glCred.FileName(), Provider: region.ProviderGlobal, Type: region.ProviderGlobal},
	}
	host.authPayloads["idx-cn-acct"] = cnRaw
	host.authPayloads["idx-gl-acct"] = glRaw

	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		switch {
		case strings.Contains(rawURL, "get-user-resource"):
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"msg":"ok","data":{"Response":{"Data":{"TotalDosage":100,"Accounts":[{"PackageName":"Monthly","CycleEndTime":"2026-12-31 23:59:59","CapacitySize":100,"CapacityRemain":75,"CapacityUsed":25,"CapacityUnit":"credits"},{"PackageName":"Older","CycleEndTime":"2027-01-15 00:00:00","CapacitySize":50,"CapacityRemain":10,"CapacityUsed":40,"CapacityUnit":"credits"}]}}}}`)
		case strings.Contains(rawURL, "daily-checkin"):
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"msg":"ok"}`)
		default:
			return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
		}
	}

	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}

	type snapshotAccount struct {
		AuthIndex        string            `json:"auth_index"`
		Region           string            `json:"region"`
		IsEnterprise     bool              `json:"is_enterprise"`
		DisabledBy       string            `json:"disabled_by"`
		SkipTasks        bool              `json:"skip_tasks"`
		LastTaskAt       map[string]string `json:"last_task_at"`
		LastTaskStatus   map[string]string `json:"last_task_status"`
		CreditsRemaining *float64          `json:"credits_remaining"`
		EarliestExpiry   *time.Time        `json:"earliest_expiry"`
		Growth           *struct {
			CheckedInDate  string     `json:"checked_in_date"`
			CheckedInToday bool       `json:"checked_in_today"`
			StreakDays     *int       `json:"streak_days"`
			TravelStatus   string     `json:"travel_status"`
			UpdatedAt      *time.Time `json:"updated_at"`
		} `json:"growth"`
	}
	type snapshotResp struct {
		Accounts []snapshotAccount `json:"accounts"`
	}
	getSnapshot := func() snapshotResp {
		t.Helper()
		resp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
			"Method": http.MethodGet,
			"Path":   "/v0/management/cpamp-workbuddy/account/snapshot",
		})
		if abiErr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("account snapshot failed: status=%d err=%+v body=%s", resp.StatusCode, abiErr, string(resp.Body))
		}
		var out snapshotResp
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("decode account snapshot: %v body=%s", err, string(resp.Body))
		}
		return out
	}

	// 1. Snapshot returns enriched accounts; growth omitted for Global.
	snap := getSnapshot()
	if len(snap.Accounts) != 2 {
		t.Fatalf("snapshot accounts = %d, want 2: %+v", len(snap.Accounts), snap.Accounts)
	}
	snapByAuth := map[string]snapshotAccount{}
	for _, a := range snap.Accounts {
		snapByAuth[a.AuthIndex] = a
	}
	cnSnap := snapByAuth["idx-cn-acct"]
	if !cnSnap.IsEnterprise || cnSnap.DisabledBy != authstore.DisabledByUser {
		t.Fatalf("CN enrichment mismatch: %+v", cnSnap)
	}
	if cnSnap.CreditsRemaining == nil || cnSnap.EarliestExpiry == nil {
		t.Fatalf("CN balance/EarliestExpiry missing: %+v", cnSnap)
	}
	if glSnap := snapByAuth["idx-gl-acct"]; glSnap.Growth != nil {
		t.Fatalf("Global snapshot must omit growth: %+v", glSnap.Growth)
	}

	// 2. skip-tasks toggles persisted auth file and returns ok/account/snapshot.
	skipResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodPost,
		"Path":   "/v0/management/cpamp-workbuddy/account/skip-tasks",
		"Body":   []byte(`{"auth_index":"idx-cn-acct","skip_tasks":true}`),
	})
	if abiErr != nil || skipResp.StatusCode != http.StatusOK {
		t.Fatalf("skip-tasks failed: status=%d err=%+v body=%s", skipResp.StatusCode, abiErr, string(skipResp.Body))
	}
	var skipOut struct {
		OK       bool            `json:"ok"`
		Account  snapshotAccount `json:"account"`
		Snapshot snapshotResp    `json:"snapshot"`
	}
	if err := json.Unmarshal(skipResp.Body, &skipOut); err != nil {
		t.Fatalf("decode skip-tasks: %v body=%s", err, string(skipResp.Body))
	}
	if !skipOut.OK || !skipOut.Account.SkipTasks || skipOut.Account.AuthIndex != "idx-cn-acct" {
		t.Fatalf("unexpected skip-tasks response: %+v", skipOut)
	}
	if len(skipOut.Snapshot.Accounts) != 2 {
		t.Fatalf("skip-tasks snapshot accounts = %d, want 2", len(skipOut.Snapshot.Accounts))
	}
	host.mu.Lock()
	saved := host.savedFiles[cnCred.FileName()]
	host.mu.Unlock()
	if len(saved) == 0 {
		t.Fatalf("skip-tasks did not persist %s", cnCred.FileName())
	}
	persisted, handled, parseErr := authstore.Parse(saved, region.ProviderCN)
	if parseErr != nil || !handled || !persisted.SkipTasks {
		t.Fatalf("persisted credential missing skip_tasks: handled=%v err=%v", handled, parseErr)
	}

	// 3. account/task triggers single account checkin and returns ok/run/snapshot.
	taskResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodPost,
		"Path":   "/v0/management/cpamp-workbuddy/account/task",
		"Body":   []byte(`{"auth_index":"idx-cn-acct","task":"keepalive"}`),
	})
	if abiErr != nil || taskResp.StatusCode != http.StatusOK {
		t.Fatalf("account/task failed: status=%d err=%+v body=%s", taskResp.StatusCode, abiErr, string(taskResp.Body))
	}
	var taskOut struct {
		OK  bool `json:"ok"`
		Run struct {
			Task    string `json:"task"`
			Trigger string `json:"trigger"`
		} `json:"run"`
		Snapshot snapshotResp `json:"snapshot"`
	}
	if err := json.Unmarshal(taskResp.Body, &taskOut); err != nil {
		t.Fatalf("decode account/task: %v body=%s", err, string(taskResp.Body))
	}
	if !taskOut.OK || taskOut.Run.Task != "keepalive" || taskOut.Run.Trigger != "manual_account" {
		t.Fatalf("unexpected account/task response: %+v", taskOut)
	}
	if len(taskOut.Snapshot.Accounts) != 2 {
		t.Fatalf("account/task snapshot accounts = %d, want 2", len(taskOut.Snapshot.Accounts))
	}

	// 4. Trigger checkin via account/task to populate CN growth.
	checkinResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodPost,
		"Path":   "/v0/management/cpamp-workbuddy/account/task",
		"Body":   []byte(`{"auth_index":"idx-cn-acct","task":"checkin"}`),
	})
	if abiErr != nil || checkinResp.StatusCode != http.StatusOK {
		t.Fatalf("account/task checkin failed: status=%d err=%+v body=%s", checkinResp.StatusCode, abiErr, string(checkinResp.Body))
	}
	after := getSnapshot()
	for _, a := range after.Accounts {
		if a.AuthIndex != "idx-cn-acct" {
			continue
		}
		if a.Growth == nil || a.Growth.CheckedInDate == "" || !a.Growth.CheckedInToday {
			t.Fatalf("CN growth missing after checkin: %+v", a.Growth)
		}
		if a.LastTaskAt["checkin"] == "" || a.LastTaskStatus["checkin"] != "checked_in" {
			t.Fatalf("CN last task metadata missing: at=%v status=%v", a.LastTaskAt, a.LastTaskStatus)
		}
	}

	// 5. Error cases: 400 empty auth_index, 400 unknown task, 404 unknown account,
	//    403 experimental disabled, 503 stopped.
	post := func(path, body string) pluginapi.ManagementResponse {
		t.Helper()
		resp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
			"Method": http.MethodPost,
			"Path":   path,
			"Body":   []byte(body),
		})
		if abiErr != nil {
			t.Fatalf("management.handle %s failed: %+v", path, abiErr)
		}
		return resp
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/skip-tasks", `{"auth_index":"","skip_tasks":true}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty auth_index status = %d, want 400 (body=%s)", resp.StatusCode, string(resp.Body))
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/task", `{"auth_index":"idx-cn-acct","task":"bogus"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown task status = %d, want 400 (body=%s)", resp.StatusCode, string(resp.Body))
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/task", `{"auth_index":"idx-nope","task":"checkin"}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown account status = %d, want 404 (body=%s)", resp.StatusCode, string(resp.Body))
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/task", `{"auth_index":"idx-cn-acct","task":"experimental"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("experimental disabled status = %d, want 403 (body=%s)", resp.StatusCode, string(resp.Body))
	}

	if resp := post("/v0/management/cpamp-workbuddy/account/skip-tasks", `{"auth_index":"idx-cn-acct"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing skip_tasks status = %d, want 400 (body=%s)", resp.StatusCode, string(resp.Body))
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/skip-tasks", `{"auth_index":"idx-cn-acct","skip_tasks":true}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed trailing brace status = %d, want 400 (body=%s)", resp.StatusCode, string(resp.Body))
	}

	// 6. 409 busy propagates from a real in-flight single-account run through
	//    the RPC layer. The handler blocks until release is closed.
	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce sync.Once
	blockingHost := newFakeHost()
	blockingHost.authFiles = host.authFiles
	blockingHost.authPayloads = host.authPayloads
	blockingHost.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "daily-checkin") {
			enterOnce.Do(func() { close(entered) })
			<-release
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"msg":"ok"}`)
		}
		return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
	}
	blockingRT := wbplugin.New(hostclient.New(blockingHost))
	defer blockingRT.Shutdown()
	if _, abiErr := callRPC[map[string]any](t, blockingRT, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	}); abiErr != nil {
		t.Fatalf("blocking register failed: %+v", abiErr)
	}
	busyDone := make(chan int, 1)
	go func() {
		resp, _ := callRPC[pluginapi.ManagementResponse](t, blockingRT, pluginabi.MethodManagementHandle, map[string]any{
			"Method": http.MethodPost,
			"Path":   "/v0/management/cpamp-workbuddy/account/task",
			"Body":   []byte(`{"auth_index":"idx-cn-acct","task":"checkin"}`),
		})
		busyDone <- resp.StatusCode
	}()
	<-entered
	busyResp, _ := callRPC[pluginapi.ManagementResponse](t, blockingRT, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodPost,
		"Path":   "/v0/management/cpamp-workbuddy/account/task",
		"Body":   []byte(`{"auth_index":"idx-cn-acct","task":"checkin"}`),
	})
	close(release)
	if busyResp.StatusCode != http.StatusConflict {
		t.Fatalf("busy account/task status = %d, want 409 (body=%s)", busyResp.StatusCode, string(busyResp.Body))
	}
	if got := <-busyDone; got != http.StatusOK {
		t.Fatalf("first in-flight account/task status = %d, want 200", got)
	}

	rt.Shutdown()
	if resp := post("/v0/management/cpamp-workbuddy/account/skip-tasks", `{"auth_index":"idx-cn-acct","skip_tasks":false}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stopped skip-tasks status = %d, want 503 (body=%s)", resp.StatusCode, string(resp.Body))
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/task", `{"auth_index":"idx-cn-acct","task":"checkin"}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stopped account/task status = %d, want 503 (body=%s)", resp.StatusCode, string(resp.Body))
	}
}

func TestRPCAccountGrowthRefreshRoute(t *testing.T) {
	host := newFakeHost()
	now := time.Now()
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	cnPersonal := authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		AccessToken: "at-cn-growth",
		UID:         "uid-cn-growth-rpc",
		Nickname:    "CN-Growth",
		ExpiresAt:   farExpiry,
	}
	glCred := authstore.Credential{
		Type:        region.ProviderGlobal,
		Realm:       string(region.RegionGlobal),
		AccessToken: "at-gl-growth",
		UID:         "uid-gl-growth-rpc",
		Nickname:    "GL-Growth",
		ExpiresAt:   farExpiry,
	}
	cnRaw, _ := authstore.Marshal(cnPersonal)
	glRaw, _ := authstore.Marshal(glCred)
	host.authFiles = []pluginapi.HostAuthFileEntry{
		{ID: cnPersonal.FileName(), AuthIndex: "idx-cn-rpc", Name: cnPersonal.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
		{ID: glCred.FileName(), AuthIndex: "idx-gl-rpc", Name: glCred.FileName(), Provider: region.ProviderGlobal, Type: region.ProviderGlobal},
	}
	host.authPayloads["idx-cn-rpc"] = cnRaw
	host.authPayloads["idx-gl-rpc"] = glRaw

	var mu sync.Mutex
	var globalCalls []string
	httpOK := func(body string) (int, http.Header, []byte) {
		return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(body)
	}
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		// Growth probes for the Global account must never happen; record any
		// attempted /activity/growth/ call for the Global UID or Global host.
		if strings.Contains(rawURL, "/activity/growth/") &&
			(headers.Get("X-User-Id") == "uid-gl-growth-rpc" || strings.Contains(rawURL, "workbuddy.ai")) {
			mu.Lock()
			globalCalls = append(globalCalls, method+" "+rawURL)
			mu.Unlock()
			return http.StatusInternalServerError, http.Header{}, []byte(`{}`)
		}
		if strings.Contains(rawURL, "workbuddy.ai") {
			return http.StatusInternalServerError, http.Header{}, []byte(`{}`)
		}
		switch {
		case strings.Contains(rawURL, "get-user-resource"):
			return httpOK(`{"code":0,"msg":"ok","data":{"Response":{"Data":{"TotalDosage":100,"Accounts":[]}}}}`)
		case strings.HasSuffix(rawURL, "/activity/growth/streak"):
			return httpOK(`{"code":0,"data":{"days":9,"checked_in_today":true,"makeup_cards":{"balance":2,"max":5}}}`)
		case strings.HasSuffix(rawURL, "/activity/growth/buddy/travel/status"):
			return httpOK(`{"code":0,"data":{"status":"completed","reward_credit":20,"location_id":4}}`)
		case strings.HasSuffix(rawURL, "/v2/activity/growth/tasks"):
			return httpOK(`{"code":0,"data":{"tasks":[{"code":"daily_chat","status":"claimable"},{"code":"pending_task","status":"in_progress"},{"code":"done_task","status":"completed","claimed":true}]}}`)
		default:
			return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
		}
	}

	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()
	if _, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
	}); abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}

	type growthOut struct {
		CheckedInToday       bool       `json:"checked_in_today"`
		CheckedInDate        string     `json:"checked_in_date"`
		StreakDays           *int       `json:"streak_days"`
		MakeupCards          *int       `json:"makeup_cards"`
		TravelStatus         string     `json:"travel_status"`
		TravelReward         *float64   `json:"travel_reward"`
		TravelLocation       string     `json:"travel_location"`
		GrowthTasksClaimable *int       `json:"growth_tasks_claimable"`
		GrowthTasksTotal     *int       `json:"growth_tasks_total"`
		UpdatedAt            *time.Time `json:"updated_at"`
	}
	type snapshotAccount struct {
		AuthIndex string     `json:"auth_index"`
		Region    string     `json:"region"`
		Growth    *growthOut `json:"growth"`
	}
	type snapshotResp struct {
		Accounts []snapshotAccount `json:"accounts"`
	}

	post := func(path, body string) pluginapi.ManagementResponse {
		t.Helper()
		resp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
			"Method": http.MethodPost,
			"Path":   path,
			"Body":   []byte(body),
		})
		if abiErr != nil {
			t.Fatalf("management.handle %s failed: %+v", path, abiErr)
		}
		return resp
	}

	// 1. 200 with refreshed CN growth in both account and snapshot.
	resp := post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":"idx-cn-rpc"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("growth refresh status = %d, want 200; body=%s", resp.StatusCode, string(resp.Body))
	}
	var out struct {
		OK       bool            `json:"ok"`
		Account  snapshotAccount `json:"account"`
		Snapshot snapshotResp    `json:"snapshot"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("decode growth refresh: %v body=%s", err, string(resp.Body))
	}
	if !out.OK || out.Account.AuthIndex != "idx-cn-rpc" || out.Account.Growth == nil {
		t.Fatalf("unexpected growth refresh response: %+v", out)
	}
	g := out.Account.Growth
	if !g.CheckedInToday || g.CheckedInDate == "" || g.StreakDays == nil || *g.StreakDays != 9 ||
		g.MakeupCards == nil || *g.MakeupCards != 2 || g.TravelStatus != "claimed" ||
		g.TravelReward == nil || *g.TravelReward != 20 || g.TravelLocation != "4" ||
		g.GrowthTasksClaimable == nil || *g.GrowthTasksClaimable != 1 ||
		g.GrowthTasksTotal == nil || *g.GrowthTasksTotal != 3 || g.UpdatedAt == nil {
		t.Fatalf("unexpected refreshed growth: %+v", g)
	}
	if len(out.Snapshot.Accounts) != 2 {
		t.Fatalf("snapshot accounts = %d, want 2", len(out.Snapshot.Accounts))
	}
	for _, a := range out.Snapshot.Accounts {
		if a.AuthIndex == "idx-cn-rpc" && (a.Growth == nil || a.Growth.GrowthTasksClaimable == nil || *a.Growth.GrowthTasksClaimable != 1) {
			t.Fatalf("snapshot CN growth missing task counts: %+v", a.Growth)
		}
		if a.AuthIndex == "idx-gl-rpc" && a.Growth != nil {
			t.Fatalf("snapshot global growth must be omitted: %+v", a.Growth)
		}
	}

	// 2. Global account refresh: 200 and zero upstream calls.
	resp = post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":"idx-gl-rpc"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("global growth refresh status = %d, want 200; body=%s", resp.StatusCode, string(resp.Body))
	}
	mu.Lock()
	if len(globalCalls) != 0 {
		t.Fatalf("global refresh made upstream calls: %v", globalCalls)
	}
	mu.Unlock()

	// 3. 400 on bad JSON / empty auth_index, 404 on unknown account.
	if resp := post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad JSON status = %d, want 400", resp.StatusCode)
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":"  "}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty auth_index status = %d, want 400", resp.StatusCode)
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":"idx-cn-rpc"}}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing brace status = %d, want 400", resp.StatusCode)
	}
	if resp := post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":"idx-nope"}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown account status = %d, want 404", resp.StatusCode)
	}

	// 4. 503 after shutdown.
	rt.Shutdown()
	if resp := post("/v0/management/cpamp-workbuddy/account/growth/refresh", `{"auth_index":"idx-cn-rpc"}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stopped growth refresh status = %d, want 503 (body=%s)", resp.StatusCode, string(resp.Body))
	}
}
