//go:build linux && cgo

package main_test

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/abihost"
	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type abiHostState struct {
	mu            sync.Mutex
	authFiles     []pluginapi.HostAuthFileEntry
	authPayloads  map[string]json.RawMessage
	emittedChunks map[string][][]byte
	closedStreams map[string]*pluginabi.Error
	streamDone    map[string]chan struct{}
	httpStreams   map[string][][]byte
	seq           int
}

func (h *abiHostState) handle(method string, payload []byte) []byte {
	okJSON := func(v any) []byte {
		raw, _ := json.Marshal(v)
		env, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: raw})
		return env
	}

	switch method {
	case pluginabi.MethodHostLog:
		return okJSON(map[string]any{})
	case pluginabi.MethodHostAuthList:
		h.mu.Lock()
		files := append([]pluginapi.HostAuthFileEntry(nil), h.authFiles...)
		h.mu.Unlock()
		return okJSON(map[string]any{"files": files})
	case pluginabi.MethodHostAuthGet:
		var req pluginapi.HostAuthGetRequest
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		raw := h.authPayloads[req.AuthIndex]
		h.mu.Unlock()
		return okJSON(pluginapi.HostAuthGetResponse{AuthIndex: req.AuthIndex, Name: "workbuddy-cn-u1.json", JSON: raw})
	case pluginabi.MethodHostAuthGetRuntime:
		var req pluginapi.HostAuthGetRequest
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		var entry pluginapi.HostAuthFileEntry
		for _, f := range h.authFiles {
			if f.AuthIndex == req.AuthIndex {
				entry = f
			}
		}
		h.mu.Unlock()
		return okJSON(pluginapi.HostAuthGetRuntimeResponse{Auth: entry})
	case pluginabi.MethodHostHTTPDo:
		var req struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(payload, &req)
		if strings.Contains(req.URL, "/v2/chat/completions") {
			sse := "data: {\"id\":\"cmpl-abi\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"abi-ok\"},\"finish_reason\":null}]}\n\n" +
				"data: {\"id\":\"cmpl-abi\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":2,\"total_tokens\":4}}\n\n" +
				"data: [DONE]\n\n"
			return okJSON(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       []byte(sse),
			})
		}
		if strings.Contains(req.URL, "get-user-resource") {
			return okJSON(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				Body:       []byte(`{"code":0,"msg":"ok","data":{"Response":{"Data":{"TotalDosage":500,"Accounts":[{"PackageName":"Starter","CycleEndTime":"2026-12-31 23:59:59","CapacitySize":500,"CapacityRemain":420,"CapacityUsed":80,"CapacityUnit":"credits"}]}}}}`),
			})
		}
		return okJSON(pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Headers:    http.Header{"Content-Type": []string{"application/json"}},
			Body:       []byte(`{"code":0,"data":{}}`),
		})
	case pluginabi.MethodHostHTTPDoStream:
		sse := "data: {\"id\":\"cmpl-abi\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"abi-ok\"},\"finish_reason\":null}]}\n\n" +
			"data: {\"id\":\"cmpl-abi\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":2,\"total_tokens\":4}}\n\n" +
			"data: [DONE]\n\n"
		h.mu.Lock()
		h.seq++
		sid := "s-" + string(rune('a'+h.seq))
		h.httpStreams[sid] = [][]byte{[]byte(sse)}
		h.mu.Unlock()
		return okJSON(map[string]any{
			"status_code": http.StatusOK,
			"headers":     http.Header{"Content-Type": []string{"text/event-stream"}},
			"stream_id":   sid,
		})
	case pluginabi.MethodHostHTTPStreamRead:
		var req struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		chunks := h.httpStreams[req.StreamID]
		if len(chunks) == 0 {
			h.mu.Unlock()
			return okJSON(map[string]any{"done": true})
		}
		next := chunks[0]
		h.httpStreams[req.StreamID] = chunks[1:]
		h.mu.Unlock()
		return okJSON(map[string]any{"payload": next, "done": false})
	case pluginabi.MethodHostHTTPStreamClose:
		return okJSON(map[string]any{})
	case pluginabi.MethodHostStreamEmit:
		var req struct {
			StreamID string `json:"stream_id"`
			Payload  []byte `json:"payload"`
		}
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		h.emittedChunks[req.StreamID] = append(h.emittedChunks[req.StreamID], append([]byte(nil), req.Payload...))
		h.mu.Unlock()
		return okJSON(map[string]any{})
	case pluginabi.MethodHostStreamClose:
		var req struct {
			StreamID    string           `json:"stream_id"`
			ErrorDetail *pluginabi.Error `json:"error_detail"`
		}
		_ = json.Unmarshal(payload, &req)
		h.mu.Lock()
		h.closedStreams[req.StreamID] = req.ErrorDetail
		ch := h.streamDone[req.StreamID]
		delete(h.streamDone, req.StreamID)
		h.mu.Unlock()
		if ch != nil {
			close(ch)
		}
		return okJSON(map[string]any{})
	default:
		raw, _ := pluginabi.NewErrorEnvelope("unsupported_host_callback", method, http.StatusNotImplemented)
		return raw
	}
}

func callLoadedPlugin(t *testing.T, loaded *abihost.LoadedPlugin, method string, req any) pluginabi.Envelope {
	t.Helper()
	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal %s: %v", method, err)
	}
	rawResp, _ := loaded.Call(method, rawReq)
	if len(rawResp) == 0 {
		t.Fatalf("empty C-ABI response for %s", method)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(rawResp, &env); err != nil {
		t.Fatalf("decode envelope for %s: %v (raw=%s)", method, err, string(rawResp))
	}
	return env
}

func TestSharedLibraryCABIHandshakeAndRPC(t *testing.T) {
	tmpDir := t.TempDir()
	soPath := filepath.Join(tmpDir, "workbuddy-v0.1.0.so")
	buildCmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", soPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -buildmode=c-shared failed: %v\n%s", err, string(out))
	}

	nmOut, err := exec.Command("nm", "-D", "--defined-only", soPath).CombinedOutput()
	if err != nil {
		t.Fatalf("nm -D failed: %v\n%s", err, string(nmOut))
	}
	if !strings.Contains(string(nmOut), " T cliproxy_plugin_init") {
		t.Fatalf("cliproxy_plugin_init missing from dynamic symbols:\n%s", string(nmOut))
	}

	host := &abiHostState{
		authPayloads:  make(map[string]json.RawMessage),
		emittedChunks: make(map[string][][]byte),
		closedStreams: make(map[string]*pluginabi.Error),
		streamDone:    make(map[string]chan struct{}),
		httpStreams:   make(map[string][][]byte),
	}
	cnCred := authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		AccessToken: "at-cn-abi-test",
		UID:         "u1",
		Nickname:    "Tester",
		ExpiresAt:   time.Now().Add(48 * time.Hour).Unix(),
	}
	cnRaw, _ := authstore.Marshal(cnCred)
	host.authFiles = []pluginapi.HostAuthFileEntry{{
		ID:        "workbuddy-cn-u1.json",
		AuthIndex: "abi-idx-1",
		Name:      "workbuddy-cn-u1.json",
		Provider:  region.ProviderCN,
		Type:      region.ProviderCN,
	}}
	host.authPayloads["abi-idx-1"] = cnRaw

	loaded, err := abihost.Open(soPath, pluginabi.ABIVersion, host.handle)
	if err != nil {
		t.Fatalf("abihost.Open failed: %v", err)
	}
	defer loaded.Shutdown()

	if loaded.ABIVersion != pluginabi.ABIVersion {
		t.Fatalf("plugin abi_version=%d want %d", loaded.ABIVersion, pluginabi.ABIVersion)
	}

	// 1. plugin.register
	regEnv := callLoadedPlugin(t, loaded, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\nscheduler_enabled: false\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	})
	if !regEnv.OK {
		t.Fatalf("plugin.register failed: %+v", regEnv.Error)
	}
	var reg struct {
		SchemaVersion uint32             `json:"schema_version"`
		Metadata      pluginapi.Metadata `json:"metadata"`
	}
	if err := json.Unmarshal(regEnv.Result, &reg); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	if reg.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("schema_version=%d want %d", reg.SchemaVersion, pluginabi.SchemaVersion)
	}

	// 2. auth.identifier
	authEnv := callLoadedPlugin(t, loaded, pluginabi.MethodAuthIdentifier, map[string]any{})
	if !authEnv.OK || !strings.Contains(string(authEnv.Result), "workbuddy-cn") || !strings.Contains(string(authEnv.Result), "workbuddy-global") {
		t.Fatalf("unexpected auth.identifier: %+v %s", authEnv.Error, string(authEnv.Result))
	}

	// 3. executor.execute (CN) + cross-region 404 check
	execEnv := callLoadedPlugin(t, loaded, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthProvider": region.ProviderCN,
		"Model":        "deepseek-v4.1-flash",
		"Payload":      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"ping"}]}`),
		"StorageJSON":  cnRaw,
	})
	if !execEnv.OK || !strings.Contains(string(execEnv.Result), "Payload") {
		t.Fatalf("executor.execute failed: %+v", execEnv.Error)
	}
	crossEnv := callLoadedPlugin(t, loaded, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthProvider": region.ProviderCN,
		"Model":        "gpt-6-astra",
		"Payload":      []byte(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"ping"}]}`),
		"StorageJSON":  cnRaw,
	})
	if crossEnv.OK || crossEnv.Error == nil || crossEnv.Error.HTTPStatus != 404 || crossEnv.Error.Code != pluginabi.ErrorCodeModelNotFound {
		t.Fatalf("expected 404 model_not_found across C-ABI, got ok=%v err=%+v", crossEnv.OK, crossEnv.Error)
	}

	// 4. executor.execute_stream (real async host.stream.emit/close across C-ABI)
	doneCh := make(chan struct{})
	host.mu.Lock()
	host.streamDone["abi-stream-1"] = doneCh
	host.mu.Unlock()
	streamEnv := callLoadedPlugin(t, loaded, pluginabi.MethodExecutorExecuteStream, map[string]any{
		"AuthProvider": region.ProviderCN,
		"Model":        "deepseek-v4.1-flash",
		"Stream":       true,
		"Payload":      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"ping"}]}`),
		"StorageJSON":  cnRaw,
		"stream_id":    "abi-stream-1",
	})
	if !streamEnv.OK {
		t.Fatalf("executor.execute_stream failed: %+v", streamEnv.Error)
	}
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async stream close across C-ABI")
	}
	host.mu.Lock()
	chunks := host.emittedChunks["abi-stream-1"]
	host.mu.Unlock()
	if len(chunks) == 0 {
		t.Fatal("expected emitted stream chunks across C-ABI")
	}

	// 5. quota.fetch
	qEnv := callLoadedPlugin(t, loaded, pluginabi.MethodQuotaFetch, map[string]any{
		"provider":     region.ProviderCN,
		"storage_json": cnRaw,
	})
	if !qEnv.OK || !strings.Contains(string(qEnv.Result), "420") {
		t.Fatalf("quota.fetch across C-ABI failed: %+v %s", qEnv.Error, string(qEnv.Result))
	}

	// 6. management.register + removed standalone status resource + manifest/account tab
	mRegEnv := callLoadedPlugin(t, loaded, pluginabi.MethodManagementRegister, pluginapi.ManagementRegistrationRequest{
		BasePath:         "/v0/management",
		ResourceBasePath: "/v0/resource/plugins/workbuddy",
	})
	if !mRegEnv.OK {
		t.Fatalf("management.register failed: %+v", mRegEnv.Error)
	}
	htmlEnv := callLoadedPlugin(t, loaded, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/workbuddy/status",
	})
	if !htmlEnv.OK {
		t.Fatalf("management.handle removed status resource failed: %+v", htmlEnv.Error)
	}
	var mResp pluginapi.ManagementResponse
	if err := json.Unmarshal(htmlEnv.Result, &mResp); err != nil {
		t.Fatalf("decode management response: %v", err)
	}
	if mResp.StatusCode != http.StatusNotFound {
		t.Fatalf("removed standalone status resource status = %d, want 404", mResp.StatusCode)
	}

	// CPAMP v2 Tier 2 manifest across the real compiled .so C-ABI boundary.
	manifestEnv := callLoadedPlugin(t, loaded, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/management/cpamp-ext/workbuddy/manifest",
	})
	if !manifestEnv.OK {
		t.Fatalf("management.handle manifest failed: %+v", manifestEnv.Error)
	}
	var manifestResp pluginapi.ManagementResponse
	if err := json.Unmarshal(manifestEnv.Result, &manifestResp); err != nil {
		t.Fatalf("decode manifest response: %v", err)
	}
	if manifestResp.StatusCode != http.StatusOK {
		t.Fatalf("manifest status = %d, want 200", manifestResp.StatusCode)
	}
	if !strings.Contains(manifestResp.Headers.Get("Content-Type"), "application/json") {
		t.Fatalf("manifest Content-Type = %q, want application/json", manifestResp.Headers.Get("Content-Type"))
	}
	manifestBody := string(manifestResp.Body)
	if !strings.Contains(manifestBody, `"schemaVersion":1`) ||
		!strings.Contains(manifestBody, `"/v0/resource/plugins/workbuddy/account-tab.html"`) {
		t.Fatalf("unexpected manifest body: %s", manifestBody)
	}

	// CPAMP v2 Tier 2 account-tab drawer page across the C-ABI boundary.
	tabEnv := callLoadedPlugin(t, loaded, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/workbuddy/account-tab.html",
	})
	if !tabEnv.OK {
		t.Fatalf("management.handle account-tab.html failed: %+v", tabEnv.Error)
	}
	var tabResp pluginapi.ManagementResponse
	if err := json.Unmarshal(tabEnv.Result, &tabResp); err != nil {
		t.Fatalf("decode account-tab response: %v", err)
	}
	if tabResp.StatusCode != http.StatusOK {
		t.Fatalf("account-tab status = %d, want 200", tabResp.StatusCode)
	}
	if !strings.Contains(tabResp.Headers.Get("Content-Type"), "text/html") {
		t.Fatalf("account-tab Content-Type = %q, want text/html", tabResp.Headers.Get("Content-Type"))
	}
	tabBody := string(tabResp.Body)
	if !strings.Contains(tabBody, `data-cpamp-ui="native"`) || !strings.Contains(tabBody, "cpamp:plugin-action") {
		t.Fatalf("account-tab HTML missing native shell markers")
	}
	if strings.Contains(tabBody, "at-cn-abi-test") {
		t.Fatal("account-tab HTML leaked raw access token across C-ABI")
	}

	// 7. plugin.quiesce
	qscEnv := callLoadedPlugin(t, loaded, pluginabi.MethodPluginQuiesce, map[string]any{})
	if !qscEnv.OK {
		t.Fatalf("plugin.quiesce failed: %+v", qscEnv.Error)
	}

	// 8. Re-initialization (matching a CPA host reload) must shut down the
	// previous runtime and serve RPCs through the newly installed host API.
	reloaded, err := abihost.Open(soPath, pluginabi.ABIVersion, host.handle)
	if err != nil {
		t.Fatalf("abihost.Open re-init failed: %v", err)
	}
	defer reloaded.Shutdown()

	regEnv2 := callLoadedPlugin(t, reloaded, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\nscheduler_enabled: false\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	})
	if !regEnv2.OK {
		t.Fatalf("re-init plugin.register failed: %+v", regEnv2.Error)
	}
	authEnv2 := callLoadedPlugin(t, reloaded, pluginabi.MethodAuthIdentifier, map[string]any{})
	if !authEnv2.OK || !strings.Contains(string(authEnv2.Result), "workbuddy-cn") {
		t.Fatalf("re-init auth.identifier failed: %+v %s", authEnv2.Error, string(authEnv2.Result))
	}

	// 9. plugin.shutdown RPC stops the scheduler idempotently; management task
	// triggers after shutdown report 503 scheduler stopped across the C ABI.
	shutdownEnv := callLoadedPlugin(t, reloaded, pluginabi.MethodPluginShutdown, map[string]any{})
	if !shutdownEnv.OK {
		t.Fatalf("plugin.shutdown failed: %+v", shutdownEnv.Error)
	}
	shutdownEnv = callLoadedPlugin(t, reloaded, pluginabi.MethodPluginShutdown, map[string]any{})
	if !shutdownEnv.OK {
		t.Fatalf("repeated plugin.shutdown failed: %+v", shutdownEnv.Error)
	}
	taskEnv := callLoadedPlugin(t, reloaded, pluginabi.MethodManagementHandle, map[string]any{
		"Method": http.MethodPost,
		"Path":   "/v0/management/workbuddy/tasks/checkin",
	})
	if !taskEnv.OK {
		t.Fatalf("management.handle returned error envelope: %+v", taskEnv.Error)
	}
	var taskResp pluginapi.ManagementResponse
	if err := json.Unmarshal(taskEnv.Result, &taskResp); err != nil {
		t.Fatalf("decode management task response: %v", err)
	}
	if taskResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("management task status = %d, want 503; body=%s", taskResp.StatusCode, string(taskResp.Body))
	}
}
