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
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\n"),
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
	if len(mgmtReg.Routes) != 9 || len(mgmtReg.Resources) != 3 {
		t.Fatalf("unexpected management.register: routes=%d resources=%d", len(mgmtReg.Routes), len(mgmtReg.Resources))
	}
	foundManifestRoute := false
	for _, route := range mgmtReg.Routes {
		if route.Method == http.MethodGet && route.Path == "/v0/management/cpamp-ext/wb-custom/manifest" {
			foundManifestRoute = true
			break
		}
	}
	if !foundManifestRoute {
		t.Fatalf("management.register missing manifest route: %+v", mgmtReg.Routes)
	}
	resourceMenus := map[string]string{}
	for _, res := range mgmtReg.Resources {
		resourceMenus[res.Path] = res.Menu
	}
	if resourceMenus["/status"] == "" {
		t.Fatalf("expected non-empty Menu for /status resource, got %+v", resourceMenus)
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

	// management.handle JSON status & SSR HTML status page.
	statusResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/management/wb-custom/status",
	})
	if abiErr != nil || statusResp.StatusCode != http.StatusOK {
		t.Fatalf("management status failed: %+v err=%+v", statusResp, abiErr)
	}

	htmlResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/wb-custom/status",
	})
	if abiErr != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("resource status page failed: %+v err=%+v", htmlResp, abiErr)
	}
	htmlBody := string(htmlResp.Body)
	for _, want := range []string{
		"cpamp:plugin-theme",
		`data-cpamp-ui="native"`,
		"cpamp:plugin-host-context",
		"cpamp:plugin-ready",
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("SSR HTML missing %q", want)
		}
	}
	if strings.Contains(htmlBody, "at-cn-secret") {
		t.Fatal("SSR HTML leaked raw access token")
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
	const defaultLogo = "/v0/resource/plugins/workbuddy/logo.svg"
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
		"Path":   "/v0/management/workbuddy/tasks/checkin",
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
