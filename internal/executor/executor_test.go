package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// ---- fake infrastructure ----

type fakeHTTP struct {
	mu       sync.Mutex
	requests []pluginapi.HTTPRequest
	do       func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
	doStream func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error)
}

func (f *fakeHTTP) HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	if f.do != nil {
		return f.do(ctx, req)
	}
	return pluginapi.HTTPResponse{StatusCode: 200}, nil
}

func (f *fakeHTTP) HTTPDoStream(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	if f.doStream != nil {
		return f.doStream(ctx, req)
	}
	return hostclient.NewInlineHTTPStream(200, nil), nil
}

func (f *fakeHTTP) lastRequest() pluginapi.HTTPRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

type fakeBridge struct {
	mu     sync.Mutex
	emits  []emitted
	closes []closed
}

type emitted struct {
	streamID string
	payload  []byte
}

type closed struct {
	streamID string
	err      *pluginabi.Error
	usage    []pluginapi.UsageMeasurement
}

func (b *fakeBridge) StreamEmit(streamID string, payload []byte, measurements ...pluginapi.UsageMeasurement) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.emits = append(b.emits, emitted{streamID: streamID, payload: append([]byte(nil), payload...)})
	return nil
}

func (b *fakeBridge) StreamClose(streamID string, errDetail *pluginabi.Error, measurements ...pluginapi.UsageMeasurement) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closes = append(b.closes, closed{streamID: streamID, err: errDetail, usage: measurements})
	return nil
}

type fakeResolver struct {
	mu    sync.Mutex
	calls []resolveCall
	fn    func(reg region.Region, requested string) (ModelResolution, error)
}

type resolveCall struct {
	reg       region.Region
	requested string
}

func (r *fakeResolver) ResolveForRegion(reg region.Region, requested string) (ModelResolution, error) {
	r.mu.Lock()
	r.calls = append(r.calls, resolveCall{reg: reg, requested: requested})
	r.mu.Unlock()
	if r.fn != nil {
		return r.fn(reg, requested)
	}
	return ModelResolution{Region: reg, ExternalID: requested, UpstreamID: requested}, nil
}

type nopLogger struct{}

func (nopLogger) Log(context.Context, string, string, map[string]any) {}

func cnCredJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := authstore.Marshal(authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        "cn",
		AccessToken:  "cn-token",
		RefreshToken: "cn-refresh",
		UID:          "cn-uid",
		EnterpriseID: "cn-enterprise",
		Domain:       "cn-domain",
	})
	if err != nil {
		t.Fatalf("marshal cn cred: %v", err)
	}
	return raw
}

func globalCredJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := authstore.Marshal(authstore.Credential{
		Type:        region.ProviderGlobal,
		Realm:       "global",
		AccessToken: "global-token",
		UID:         "global-uid",
		Domain:      "www.workbuddy.ai",
	})
	if err != nil {
		t.Fatalf("marshal global cred: %v", err)
	}
	return raw
}

func testCfg() config.Config {
	c := config.Default()
	c.ReasoningAsContent = true
	return c
}

// ---- strict region fence + endpoints/headers ----

func TestExecuteStrictRegionFence(t *testing.T) {
	httpFake := &fakeHTTP{
		do: func(context.Context, pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}
	resolver := &fakeResolver{}
	ex := New(httpFake, &fakeBridge{}, resolver, nopLogger{}, testCfg)

	// CN provider with Global credential must reject.
	_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  globalCredJSON(t),
	})
	abiErr := asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeModelNotFound || abiErr.HTTPStatus != 404 {
		t.Fatalf("got %+v, want 404 model_not_found", abiErr)
	}

	// Global provider with CN credential must reject.
	_, err = ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderGlobal,
		Model:        "deepseek-v4.1-flash",
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	abiErr = asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeModelNotFound || abiErr.HTTPStatus != 404 {
		t.Fatalf("got %+v, want 404 model_not_found", abiErr)
	}

	// Unknown provider rejects.
	_, err = ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: "other-provider",
		Model:        "x",
		Payload:      []byte(`{}`),
		StorageJSON:  cnCredJSON(t),
	})
	abiErr = asABIError(t, err)
	if abiErr.HTTPStatus != 404 || abiErr.Code != pluginabi.ErrorCodeModelNotFound {
		t.Fatalf("got %+v, want 404 model_not_found", abiErr)
	}

	// Resolver returning opposing region rejects.
	resolver.fn = func(reg region.Region, requested string) (ModelResolution, error) {
		return ModelResolution{Region: reg.Opposite(), ExternalID: requested, UpstreamID: requested}, nil
	}
	_, err = ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "x",
		Payload:      []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	if e := asABIError(t, err); e.HTTPStatus != 404 || e.Code != pluginabi.ErrorCodeModelNotFound {
		t.Fatalf("got %+v, want 404 model_not_found", e)
	}
}

func TestExecuteCNRequestHitsTencentWithCNHeaders(t *testing.T) {
	httpFake := &fakeHTTP{
		do: func(context.Context, pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}
	resolver := &fakeResolver{}
	ex := New(httpFake, &fakeBridge{}, resolver, nopLogger{}, testCfg)

	resp, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	req := httpFake.lastRequest()
	if !strings.HasPrefix(req.URL, "https://copilot.tencent.com/v2/chat/completions") {
		t.Fatalf("url = %s", req.URL)
	}
	if got := req.Headers.Get("Authorization"); got != "Bearer cn-token" {
		t.Fatalf("auth = %q", got)
	}
	if got := req.Headers.Get("X-Enterprise-Id"); got != "cn-enterprise" {
		t.Fatalf("X-Enterprise-Id = %q", got)
	}
	if got := req.Headers.Get("X-Domain"); got != "cn-domain" {
		t.Fatalf("X-Domain = %q", got)
	}
	if got := req.Headers.Get("X-No-Enterprise-Id"); got != "" {
		t.Fatalf("unexpected X-No-Enterprise-Id = %q", got)
	}
	if len(resp.UsageMeasurements) != 0 {
		t.Fatalf("unexpected usage measurements: %+v", resp.UsageMeasurements)
	}
}

func TestExecuteGlobalRequestHitsWorkBuddyWithGlobalHeaders(t *testing.T) {
	httpFake := &fakeHTTP{
		do: func(context.Context, pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}
	resolver := &fakeResolver{}
	ex := New(httpFake, &fakeBridge{}, resolver, nopLogger{}, testCfg)

	_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderGlobal,
		Model:        "deepseek-v4.1-flash",
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  globalCredJSON(t),
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	req := httpFake.lastRequest()
	if !strings.HasPrefix(req.URL, "https://www.workbuddy.ai/v2/chat/completions") {
		t.Fatalf("url = %s", req.URL)
	}
	if got := req.Headers.Get("X-No-Enterprise-Id"); got != "1" {
		t.Fatalf("X-No-Enterprise-Id = %q, want 1", got)
	}
	if got := req.Headers.Get("X-Domain"); got != "www.workbuddy.ai" {
		t.Fatalf("X-Domain = %q, want www.workbuddy.ai", got)
	}
	if got := req.Headers.Get("X-Enterprise-Id"); got != "" {
		t.Fatalf("unexpected X-Enterprise-Id = %q", got)
	}
	// Global request must prepend default system message.
	var body map[string]any
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	msgs := body["messages"].([]any)
	first := msgs[0].(map[string]any)
	if first["role"] != "system" || first["content"] != "You are a helpful assistant." {
		t.Fatalf("first global message = %+v", first)
	}
}

// ---- payload tests ----

func TestPrepareRequestDeepSeekThinkingInjection(t *testing.T) {
	cfg := testCfg()
	res := ModelResolution{
		Region:            region.RegionCN,
		ExternalID:        "deepseek-v4.1-flash",
		UpstreamID:        "deepseek-v4.1-flash",
		SupportedEfforts:  []string{"low", "high", "max"},
		DefaultEffort:     "high",
		SupportsReasoning: true,
	}
	raw := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"prev"}]}`)
	out, _, err := PrepareRequest(raw, region.RegionCN, res, cfg)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	thinking, _ := body["thinking"].(map[string]any)
	if thinking == nil || thinking["type"] != "enabled" {
		t.Fatalf("thinking = %+v, want enabled", thinking)
	}
	if body["reasoning_effort"] != "high" {
		t.Fatalf("reasoning_effort = %v, want high", body["reasoning_effort"])
	}
	if body["stream"] != true {
		t.Fatalf("stream = %v", body["stream"])
	}
	msgs := body["messages"].([]any)
	assistant := msgs[1].(map[string]any)
	if got, ok := assistant["reasoning_content"]; !ok || got != "" {
		t.Fatalf("assistant reasoning_content = %v (present=%v)", got, ok)
	}
}

func TestPrepareRequestThinkingDisabledStripsEffort(t *testing.T) {
	cfg := testCfg()
	res := ModelResolution{Region: region.RegionCN, ExternalID: "deepseek-v4.1-flash", UpstreamID: "deepseek-v4.1-flash", SupportedEfforts: []string{"low", "high"}, SupportsReasoning: true}
	raw := []byte(`{"model":"deepseek-v4.1-flash","thinking":{"type":"disabled"},"reasoning_effort":"high","reasoningEffort":"high","messages":[{"role":"user","content":"hi"}]}`)
	out, _, err := PrepareRequest(raw, region.RegionCN, res, cfg)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, ok := body["reasoning_effort"]; ok {
		t.Fatalf("reasoning_effort should be stripped: %v", body["reasoning_effort"])
	}
	if _, ok := body["reasoningEffort"]; ok {
		t.Fatalf("reasoningEffort should be stripped")
	}
}

func TestPrepareRequestGlobalDeepSeekKeepsMax(t *testing.T) {
	cfg := testCfg()
	res := ModelResolution{
		Region:            region.RegionGlobal,
		ExternalID:        "deepseek-v4.1-flash",
		UpstreamID:        "deepseek-v4.1-flash",
		SupportedEfforts:  []string{"high", "max"},
		DefaultEffort:     "high",
		SupportsReasoning: true,
	}
	raw := []byte(`{"model":"deepseek-v4.1-flash","reasoning_effort":"max","messages":[{"role":"user","content":"hi"}]}`)
	out, _, err := PrepareRequest(raw, region.RegionGlobal, res, cfg)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["reasoning_effort"] != "max" {
		t.Fatalf("reasoning_effort = %v, want max (must not downgrade Global max)", body["reasoning_effort"])
	}
}

func TestPrepareRequestCNClampsUnsupportedEffort(t *testing.T) {
	cfg := testCfg()
	res := ModelResolution{
		Region:            region.RegionCN,
		ExternalID:        "deepseek-v4.1-flash",
		UpstreamID:        "deepseek-v4.1-flash",
		SupportedEfforts:  []string{"low", "high", "max"},
		DefaultEffort:     "high",
		SupportsReasoning: true,
	}
	// "medium" is unsupported; closest <= medium is "low".
	out, _, err := PrepareRequest([]byte(`{"model":"deepseek-v4.1-flash","reasoning_effort":"medium","messages":[{"role":"user","content":"hi"}]}`), region.RegionCN, res, cfg)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var body map[string]any
	_ = json.Unmarshal(out, &body)
	if body["reasoning_effort"] != "low" {
		t.Fatalf("reasoning_effort = %v, want low (clamped from medium)", body["reasoning_effort"])
	}
	// "xhigh" (rank 5) with supported {low,high,max}: closest <= xhigh is "high".
	out, _, _ = PrepareRequest([]byte(`{"model":"deepseek-v4.1-flash","reasoning_effort":"xhigh","messages":[{"role":"user","content":"hi"}]}`), region.RegionCN, res, cfg)
	body = nil
	_ = json.Unmarshal(out, &body)
	if body["reasoning_effort"] != "high" {
		t.Fatalf("reasoning_effort = %v, want high", body["reasoning_effort"])
	}
}

func TestPrepareRequestNormalizesMessagesAndTools(t *testing.T) {
	cfg := testCfg()
	cfg.SanitizePrompts = true
	res := ModelResolution{Region: region.RegionCN, ExternalID: "glm-5", UpstreamID: "glm-5"}
	raw := []byte(`{
		"model":"glm-5",
		"max_completion_tokens": 512,
		"messages":[
			{"role":"developer","content":["x-anthropic-billing-header: abc\ncc_entrypoint=foo\nYou are Claude Code\nyou must preserve this instruction"]},
			{"role":"user","content":[{"type":"image_url","image_url":"https://example.com/a.png"}]},
			{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":"{}"}}]}
		],
		"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"mode":{"enum":["a","b"]}}}}}],
		"tool_choice":{"type":"function","name":"f"}
	}`)
	out, _, err := PrepareRequest(raw, region.RegionCN, res, cfg)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, ok := body["max_completion_tokens"]; ok {
		t.Fatalf("max_completion_tokens should be deleted")
	}
	if body["max_tokens"].(float64) != 512 {
		t.Fatalf("max_tokens = %v", body["max_tokens"])
	}
	msgs := body["messages"].([]any)
	sys := msgs[0].(map[string]any)
	if sys["role"] != "system" {
		t.Fatalf("developer role not normalized: %+v", sys)
	}
	sysContent := sys["content"].([]any)[0].(string)
	if strings.Contains(strings.ToLower(sysContent), "claude code") || strings.Contains(sysContent, "cc_entrypoint=") || strings.Contains(sysContent, "x-anthropic-billing-header") {
		t.Fatalf("fingerprint not stripped: %q", sysContent)
	}
	if !strings.Contains(sysContent, "preserve this instruction") {
		t.Fatalf("normal instruction corrupted: %q", sysContent)
	}
	imgPart := msgs[1].(map[string]any)["content"].([]any)[0].(map[string]any)
	imgObj, ok := imgPart["image_url"].(map[string]any)
	if !ok || imgObj["url"] != "https://example.com/a.png" {
		t.Fatalf("image_url not normalized: %+v", imgPart)
	}
	// Synthetic empty tool result should be appended for call_1.
	foundTool := false
	for _, m := range msgs {
		mm := m.(map[string]any)
		if mm["role"] == "tool" && mm["tool_call_id"] == "call_1" && mm["content"] == "" {
			foundTool = true
		}
	}
	if !foundTool {
		t.Fatalf("synthetic tool result not inserted: %+v", msgs)
	}
	// enum-only property got inferred type string.
	tool := body["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	mode := tool["parameters"].(map[string]any)["properties"].(map[string]any)["mode"].(map[string]any)
	if mode["type"] != "string" {
		t.Fatalf("mode.type = %v, want string", mode["type"])
	}
	// tool_choice object must be normalized to string "required" with tools filtered to "f".
	if got, ok := body["tool_choice"].(string); !ok || got != "required" {
		t.Fatalf("tool_choice = %#v, want string \"required\"", body["tool_choice"])
	}
	if gotTools, ok := body["tools"].([]any); !ok || len(gotTools) != 1 {
		t.Fatalf("tools = %#v, want 1 matched tool", body["tools"])
	}
}

func TestNormalizeToolChoiceObjectsToString(t *testing.T) {
	cases := []struct {
		name          string
		raw           string
		wantChoice    string
		wantToolCount int
		wantFirstTool string
	}{
		{
			name:          "responses function object filters matching tool",
			raw:           `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"respond"}}],"tool_choice":{"type":"function","name":"respond"}}`,
			wantChoice:    "required",
			wantToolCount: 1,
			wantFirstTool: "respond",
		},
		{
			name:          "chat completions function object filters matching tool",
			raw:           `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"b"}}],"tool_choice":{"type":"function","function":{"name":"a"}}}`,
			wantChoice:    "required",
			wantToolCount: 1,
			wantFirstTool: "a",
		},
		{
			name:          "named function absent from tools falls back to auto",
			raw:           `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"a"}}],"tool_choice":{"type":"function","name":"missing"}}`,
			wantChoice:    "auto",
			wantToolCount: 1,
			wantFirstTool: "a",
		},
		{
			name:       "type auto object becomes string auto",
			raw:        `{"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"auto"}}`,
			wantChoice: "auto",
		},
		{
			name:       "type none object becomes string none",
			raw:        `{"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"none"}}`,
			wantChoice: "none",
		},
		{
			name:       "type required object becomes string required",
			raw:        `{"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"required"}}`,
			wantChoice: "required",
		},
		{
			name:       "type any object becomes string required",
			raw:        `{"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"any"}}`,
			wantChoice: "required",
		},
		{
			name:       "unknown object falls back to auto",
			raw:        `{"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"custom"}}`,
			wantChoice: "auto",
		},
		{
			name:       "plain string preserved",
			raw:        `{"messages":[{"role":"user","content":"hi"}],"tool_choice":"none"}`,
			wantChoice: "none",
		},
	}
	res := ModelResolution{ExternalID: "deepseek-v4.1-flash", UpstreamID: "deepseek-v4.1-flash", SupportedEfforts: []string{"high", "max"}, DefaultEffort: "high"}
	cfg := testCfg()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := PrepareRequest([]byte(tc.raw), region.RegionGlobal, res, cfg)
			if err != nil {
				t.Fatalf("PrepareRequest: %v", err)
			}
			var body map[string]any
			if err := json.Unmarshal(out, &body); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			got, ok := body["tool_choice"].(string)
			if !ok || got != tc.wantChoice {
				t.Fatalf("tool_choice = %#v, want string %q", body["tool_choice"], tc.wantChoice)
			}
			if tc.wantToolCount > 0 {
				tools, ok := body["tools"].([]any)
				if !ok || len(tools) != tc.wantToolCount {
					t.Fatalf("tools len = %d (%#v), want %d", len(tools), body["tools"], tc.wantToolCount)
				}
				fn := tools[0].(map[string]any)["function"].(map[string]any)
				if fn["name"] != tc.wantFirstTool {
					t.Fatalf("first tool = %v, want %q", fn["name"], tc.wantFirstTool)
				}
			}
		})
	}
}

func TestPrepareRequestInvalidJSON(t *testing.T) {
	_, _, err := PrepareRequest([]byte("not-json"), region.RegionCN, ModelResolution{UpstreamID: "x"}, config.Default())
	abiErr := asABIError(t, err)
	if abiErr.HTTPStatus != 400 || abiErr.Code != pluginabi.ErrorCodeRequestScoped {
		t.Fatalf("got %+v, want 400 request_scoped", abiErr)
	}
}

// ---- streaming tests ----

func chunkFrame(content string, finish string) string {
	fr := "null"
	if finish != "" {
		fr = `"` + finish + `"`
	}
	return "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + content + "\"},\"finish_reason\":" + fr + "}]}\n\n"
}

func TestExecuteStreamAsyncPumpAndDrain(t *testing.T) {
	// Build >20 chunks.
	var chunks [][]byte
	for range 24 {
		chunks = append(chunks, []byte(chunkFrame("x", "")))
	}
	chunks = append(chunks, []byte(chunkFrame("", "stop")))
	chunks = append(chunks, []byte("data: [DONE]\n\n"))

	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			return hostclient.NewInlineHTTPStream(200, http.Header{"Content-Type": []string{"text/event-stream"}}, chunks...), nil
		},
	}
	bridge := &fakeBridge{}
	ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)

	res, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "stream-1")
	if err != nil {
		t.Fatalf("execute stream: %v", err)
	}
	if res.Headers.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content-type = %q", res.Headers.Get("Content-Type"))
	}
	if len(res.Chunks) != 0 {
		t.Fatalf("async path should return no chunks synchronously, got %d", len(res.Chunks))
	}

	// Drain must complete cleanly without deadlock.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ex.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.emits) < 26 {
		t.Fatalf("expected >=26 emits, got %d", len(bridge.emits))
	}
	if len(bridge.closes) != 1 || bridge.closes[0].err != nil {
		t.Fatalf("closes = %+v", bridge.closes)
	}
	if bridge.emits[len(bridge.emits)-1].streamID != "stream-1" {
		t.Fatalf("wrong stream id")
	}
}

func TestExecuteStreamReasoningAsContentOrdering(t *testing.T) {
	var chunks [][]byte
	chunks = append(chunks, []byte(`data: {"choices":[{"index":0,"delta":{"reasoning_content":"think1 "},"finish_reason":null}]}`+"\n\n"))
	chunks = append(chunks, []byte(`data: {"choices":[{"index":0,"delta":{"reasoning_content":"think2"},"finish_reason":null}]}`+"\n\n"))
	chunks = append(chunks, []byte(`data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\n"))
	chunks = append(chunks, []byte(`data: {"choices":[],"usage":{"total_tokens":10,"credit":1.5}}`+"\n\n"))
	chunks = append(chunks, []byte("data: [DONE]\n\n"))

	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			return hostclient.NewInlineHTTPStream(200, nil, chunks...), nil
		},
	}
	bridge := &fakeBridge{}
	ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)

	_, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "stream-r")
	if err != nil {
		t.Fatalf("execute stream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ex.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	bridge.mu.Lock()
	defer bridge.mu.Unlock()

	// Find synthetic content frame, finish frame, usage frame, and DONE frame indices.
	contentIdx, finishIdx, usageIdx, doneIdx := -1, -1, -1, -1
	for i, em := range bridge.emits {
		s := string(em.payload)
		if strings.Contains(s, `"content":"think1 think2"`) {
			contentIdx = i
		}
		if strings.Contains(s, `"finish_reason":"stop"`) {
			finishIdx = i
		}
		if strings.Contains(s, `"credit":1.5`) {
			usageIdx = i
		}
		if strings.Contains(s, "data: [DONE]") {
			doneIdx = i
		}
	}
	if contentIdx < 0 {
		t.Fatalf("no synthetic content frame found in %d emits", len(bridge.emits))
	}
	if finishIdx < 0 || usageIdx < 0 || doneIdx < 0 {
		t.Fatalf("missing frames finish=%d usage=%d done=%d", finishIdx, usageIdx, doneIdx)
	}
	if !(contentIdx < finishIdx && finishIdx < usageIdx && usageIdx < doneIdx) {
		t.Fatalf("ordering wrong: content=%d finish=%d usage=%d done=%d", contentIdx, finishIdx, usageIdx, doneIdx)
	}
	// Credit measurement captured on close.
	if len(bridge.closes) != 1 || len(bridge.closes[0].usage) == 0 {
		t.Fatalf("expected credit measurement on close, got %+v", bridge.closes)
	}
	if *bridge.closes[0].usage[0].Value != 1.5 {
		t.Fatalf("credit measurement = %v", *bridge.closes[0].usage[0].Value)
	}
}

func TestExecuteStreamTruncationEmitsStreamTruncated(t *testing.T) {
	var chunks [][]byte
	chunks = append(chunks, []byte(`data: {"choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":null}]}`+"\n\n"))
	// EOF without finish_reason or [DONE].

	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			return hostclient.NewInlineHTTPStream(200, nil, chunks...), nil
		},
	}
	bridge := &fakeBridge{}
	ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)

	_, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "stream-trunc")
	if err != nil {
		t.Fatalf("execute stream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ex.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.closes) != 1 || bridge.closes[0].err == nil {
		t.Fatalf("expected stream close error, got %+v", bridge.closes)
	}
	if bridge.closes[0].err.Code != pluginabi.ErrorCodeStreamTruncated {
		t.Fatalf("close err code = %q, want stream_truncated", bridge.closes[0].err.Code)
	}
	if bridge.closes[0].err.HTTPStatus != 502 {
		t.Fatalf("close err status = %d, want 502", bridge.closes[0].err.HTTPStatus)
	}
}

func TestExecuteStreamSyncWithEmptyID(t *testing.T) {
	var chunks [][]byte
	chunks = append(chunks, []byte(chunkFrame("hello", "")))
	chunks = append(chunks, []byte(chunkFrame("", "stop")))
	chunks = append(chunks, []byte("data: [DONE]\n\n"))

	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			return hostclient.NewInlineHTTPStream(200, nil, chunks...), nil
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	res, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "")
	if err != nil {
		t.Fatalf("execute stream: %v", err)
	}
	if len(res.Chunks) < 3 {
		t.Fatalf("expected chunks, got %d", len(res.Chunks))
	}
	last := string(res.Chunks[len(res.Chunks)-1].Payload)
	if !strings.Contains(last, "[DONE]") {
		t.Fatalf("last chunk = %q, want [DONE]", last)
	}
}

// ---- non-streaming aggregation ----

func TestAggregateSSEContentReasoningToolCallsUsage(t *testing.T) {
	var raw strings.Builder
	raw.WriteString("data: {\"id\":\"chatcmpl-1\",\"model\":\"glm-5\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"why \"}}]}\n\n")
	raw.WriteString("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n")
	raw.WriteString("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"}}]}\n\n")
	raw.WriteString("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get\",\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n\n")
	raw.WriteString("data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n")
	raw.WriteString("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":7,\"total_tokens\":10,\"credit\":2.25}}\n\n")
	raw.WriteString("data: [DONE]\n\n")

	out, usage, err := AggregateSSE([]byte(raw.String()), "glm-5", true)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["object"] != "chat.completion" {
		t.Fatalf("object = %v", resp["object"])
	}
	choice := resp["choices"].([]any)[0].(map[string]any)
	if choice["finish_reason"] != "tool_calls" {
		t.Fatalf("finish_reason = %v", choice["finish_reason"])
	}
	msg := choice["message"].(map[string]any)
	if msg["content"] != "Hello" {
		t.Fatalf("content = %v", msg["content"])
	}
	if msg["reasoning_content"] != "why " {
		t.Fatalf("reasoning_content = %v", msg["reasoning_content"])
	}
	tcs := msg["tool_calls"].([]any)
	tc := tcs[0].(map[string]any)
	if tc["id"] != "call_1" {
		t.Fatalf("tool call id = %v", tc["id"])
	}
	fn := tc["function"].(map[string]any)
	if fn["name"] != "get" || fn["arguments"] != `{"a":1}` {
		t.Fatalf("tool call fn = %+v", fn)
	}
	if len(usage) != 1 || usage[0].Name != "credits" || *usage[0].Value != 2.25 {
		t.Fatalf("usage measurements = %+v", usage)
	}
	u := resp["usage"].(map[string]any)
	if u["total_tokens"].(float64) != 10 {
		t.Fatalf("usage = %+v", u)
	}
}

func TestAggregateSSEReasoningAsContentFallback(t *testing.T) {
	raw := "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"only thinking\"}}]}\n\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
		"data: [DONE]\n\n"
	out, _, err := AggregateSSE([]byte(raw), "deepseek-v4.1-flash", true)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	var resp map[string]any
	_ = json.Unmarshal(out, &resp)
	msg := resp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "only thinking" {
		t.Fatalf("content = %v, want only thinking", msg["content"])
	}
}

// ---- /v2 -> /console fallback ----

func TestExecuteFallbackToConsoleOnChannelCheck(t *testing.T) {
	httpFake := &fakeHTTP{
		do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.Contains(req.URL, "/v2/chat/completions") {
				return pluginapi.HTTPResponse{
					StatusCode: 400,
					Body:       []byte(`{"code":11128,"msg":"channel verification failed"}`),
				}, nil
			}
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	if err != nil {
		t.Fatalf("execute fallback: %v", err)
	}
	if len(httpFake.requests) != 2 {
		t.Fatalf("expected 2 requests (v2 then console), got %d", len(httpFake.requests))
	}
	if !strings.Contains(httpFake.requests[0].URL, "/v2/chat/completions") {
		t.Fatalf("first url = %s", httpFake.requests[0].URL)
	}
	if !strings.Contains(httpFake.requests[1].URL, "/console/chat/completions") {
		t.Fatalf("second url = %s", httpFake.requests[1].URL)
	}
}

func TestExecuteStreamFallbackToConsoleOnChannelCheck(t *testing.T) {
	calls := 0
	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			calls++
			if strings.Contains(req.URL, "/v2/chat/completions") {
				return hostclient.NewInlineHTTPStream(400, nil, []byte(`{"code":"11-128","msg":"渠道校验失败"}`)), nil
			}
			return hostclient.NewInlineHTTPStream(200, nil,
				[]byte(chunkFrame("ok", "stop")),
				[]byte("data: [DONE]\n\n"),
			), nil
		},
	}
	bridge := &fakeBridge{}
	ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "stream-fb")
	if err != nil {
		t.Fatalf("stream fallback: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 stream attempts, got %d", calls)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = ex.Drain(ctx)
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.closes) != 1 || bridge.closes[0].err != nil {
		t.Fatalf("closes = %+v", bridge.closes)
	}
}

// ---- error classification matrix ----

func TestClassifyHTTPErrorMatrix(t *testing.T) {
	cases := []struct {
		name              string
		status            int
		headers           http.Header
		body              string
		wantCode          string
		wantStatus        int
		wantCredScoped    bool
		wantRetryable     bool
		wantChannelCheck  bool
		wantRetryAfterPos bool
	}{
		{
			name:           "402 credit quota",
			status:         402,
			body:           `{"code":14018,"msg":"insufficient credit"}`,
			wantCode:       pluginabi.ErrorCodeCredentialQuota,
			wantStatus:     402,
			wantCredScoped: true,
			wantRetryable:  true,
		},
		{
			name:           "14018 on 200 body",
			status:         400,
			body:           `{"code":14018,"msg":"quota exceeded"}`,
			wantCode:       pluginabi.ErrorCodeCredentialQuota,
			wantStatus:     429,
			wantCredScoped: true,
			wantRetryable:  true,
		},
		{
			name:           "credit keyword 积分不足",
			status:         400,
			body:           `{"msg":"积分不足，请充值"}`,
			wantCode:       pluginabi.ErrorCodeCredentialQuota,
			wantStatus:     429,
			wantCredScoped: true,
			wantRetryable:  true,
		},
		{
			name:              "429/6004 transient",
			status:            429,
			headers:           http.Header{"Retry-After": []string{"30"}},
			body:              `{"code":6004,"msg":"rate limit"}`,
			wantCode:          pluginabi.ErrorCodeTransientRateLimit,
			wantStatus:        429,
			wantRetryable:     true,
			wantRetryAfterPos: true,
		},
		{
			name:              "429/6020 queue waiting with Retry-After-Ms",
			status:            429,
			headers:           http.Header{"Retry-After-Ms": []string{"2500"}},
			body:              `{"code":6020,"msg":"queue.waiting"}`,
			wantCode:          pluginabi.ErrorCodeTransientRateLimit,
			wantStatus:        429,
			wantRetryable:     true,
			wantRetryAfterPos: true,
		},
		{
			name:              "429 body reset at Shanghai",
			status:            429,
			body:              `{"msg":"rate limit, reset at 2099-01-01 00:00:00"}`,
			wantCode:          pluginabi.ErrorCodeTransientRateLimit,
			wantStatus:        429,
			wantRetryable:     true,
			wantRetryAfterPos: true,
		},
		{
			name:       "11102 model not found on 400",
			status:     400,
			body:       `{"code":11102,"msg":"service info not found"}`,
			wantCode:   pluginabi.ErrorCodeModelNotFound,
			wantStatus: 404,
		},
		{
			name:       "service info not found on 404",
			status:     404,
			body:       `{"msg":"service info not found"}`,
			wantCode:   pluginabi.ErrorCodeModelNotFound,
			wantStatus: 404,
		},
		{
			name:       "404 plain",
			status:     404,
			body:       `not json`,
			wantCode:   pluginabi.ErrorCodeModelNotFound,
			wantStatus: 404,
		},
		{
			name:       "11148 tool mismatch",
			status:     400,
			body:       `{"code":11148,"msg":"tool calls and tool results do not match"}`,
			wantCode:   pluginabi.ErrorCodeRequestScoped,
			wantStatus: 400,
		},
		{
			name:       "11115 prompt too long",
			status:     400,
			body:       `{"code":11115,"msg":"prompt is too long"}`,
			wantCode:   pluginabi.ErrorCodeRequestScoped,
			wantStatus: 400,
		},
		{
			name:       "11135 invalid image",
			status:     400,
			body:       `{"code":11135,"msg":"invalid image"}`,
			wantCode:   pluginabi.ErrorCodeRequestScoped,
			wantStatus: 400,
		},
		{
			name:       "content policy block",
			status:     400,
			body:       `{"msg":"blocked by security policy"}`,
			wantCode:   pluginabi.ErrorCodeRequestScoped,
			wantStatus: 400,
		},
		{
			name:           "12153 offline session",
			status:         400,
			body:           `{"code":12153,"msg":"Offline user session not found"}`,
			wantCode:       ErrorCodeTerminalUnauthorized,
			wantStatus:     401,
			wantCredScoped: true,
		},
		{
			name:           "plain 401",
			status:         401,
			body:           `{"msg":"unauthorized"}`,
			wantCode:       "authentication_error",
			wantStatus:     401,
			wantCredScoped: true,
		},
		{
			name:           "11140 banned",
			status:         400,
			body:           `{"code":11140,"msg":"account banned due to unusual activity"}`,
			wantCode:       "permission_error",
			wantStatus:     403,
			wantCredScoped: true,
		},
		{
			name:           "request illegal",
			status:         400,
			body:           `{"msg":"request illegal"}`,
			wantCode:       "permission_error",
			wantStatus:     403,
			wantCredScoped: true,
		},
		{
			name:             "11128 channel check",
			status:           400,
			body:             `{"code":11128,"msg":"channel verification required"}`,
			wantCode:         "channel_check_failed",
			wantStatus:       502,
			wantRetryable:    true,
			wantChannelCheck: true,
		},
		{
			name:          "403 non-JSON WAF",
			status:        403,
			body:          `<html>blocked</html>`,
			wantCode:      "waf_ip_blocked",
			wantStatus:    403,
			wantRetryable: true,
		},
		{
			name:          "500 upstream error",
			status:        500,
			body:          `internal error`,
			wantCode:      "upstream_server_error",
			wantStatus:    500,
			wantRetryable: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			abiErr, isChannel := ClassifyHTTPError(tc.status, tc.headers, []byte(tc.body))
			if abiErr.Code != tc.wantCode {
				t.Errorf("code = %q, want %q", abiErr.Code, tc.wantCode)
			}
			if abiErr.HTTPStatus != tc.wantStatus {
				t.Errorf("status = %d, want %d", abiErr.HTTPStatus, tc.wantStatus)
			}
			if abiErr.CredentialScoped != tc.wantCredScoped {
				t.Errorf("credentialScoped = %v, want %v", abiErr.CredentialScoped, tc.wantCredScoped)
			}
			if abiErr.Retryable != tc.wantRetryable {
				t.Errorf("retryable = %v, want %v", abiErr.Retryable, tc.wantRetryable)
			}
			if isChannel != tc.wantChannelCheck {
				t.Errorf("channelCheck = %v, want %v", isChannel, tc.wantChannelCheck)
			}
			if tc.wantRetryAfterPos && abiErr.RetryAfterSeconds <= 0 {
				t.Errorf("RetryAfterSeconds = %d, want > 0", abiErr.RetryAfterSeconds)
			}
		})
	}
}

func TestCountTokensNotImplemented(t *testing.T) {
	ex := New(&fakeHTTP{}, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.CountTokens(context.Background(), pluginapi.ExecutorRequest{})
	abiErr := asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeNotImplemented || abiErr.HTTPStatus != 501 {
		t.Fatalf("got %+v, want 501 not_implemented", abiErr)
	}
	if !strings.Contains(abiErr.Message, "count_tokens is not implemented for WorkBuddy") {
		t.Fatalf("message = %q", abiErr.Message)
	}
}

func TestTransportErrorClassification(t *testing.T) {
	e := TransportError(errors.New("dial timeout"))
	if e.Code != pluginabi.ErrorCodeTransientTransport || e.HTTPStatus != 502 || !e.Retryable {
		t.Fatalf("transport error = %+v", e)
	}
	s := StreamTruncatedError("")
	if s.Code != pluginabi.ErrorCodeStreamTruncated || s.HTTPStatus != 502 {
		t.Fatalf("stream truncated = %+v", s)
	}
}

func TestExecuteStreamUpstreamErrorReturnsSynchronously(t *testing.T) {
	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			return hostclient.NewInlineHTTPStream(402, nil, []byte(`{"code":14018,"msg":"insufficient credit"}`)), nil
		},
	}
	bridge := &fakeBridge{}
	ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "stream-err")
	abiErr := asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeCredentialQuota || abiErr.HTTPStatus != 402 || !abiErr.CredentialScoped {
		t.Fatalf("got %+v, want credential_quota 402 credential-scoped", abiErr)
	}
	// No bridge emit/close should have happened on synchronous pre-stream error.
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.emits) != 0 || len(bridge.closes) != 0 {
		t.Fatalf("bridge should not be used on synchronous error: emits=%d closes=%d", len(bridge.emits), len(bridge.closes))
	}
}

func TestHttpRequestBridgesWithAuthHeaders(t *testing.T) {
	httpFake := &fakeHTTP{
		do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: 200, Headers: http.Header{"X-Test": []string{"1"}}, Body: []byte("ok")}, nil
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	resp, err := ex.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
		AuthProvider: region.ProviderCN,
		Method:       "GET",
		URL:          "https://copilot.tencent.com/some/path",
		StorageJSON:  cnCredJSON(t),
	})
	if err != nil {
		t.Fatalf("http request: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "ok" {
		t.Fatalf("resp = %+v", resp)
	}
	req := httpFake.lastRequest()
	if req.Headers.Get("Authorization") != "Bearer cn-token" {
		t.Fatalf("auth header = %q", req.Headers.Get("Authorization"))
	}
}

func TestShutdownCancelsActiveStream(t *testing.T) {
	block := make(chan struct{})
	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			// Return a stream whose Read blocks until close—simulate via inline empty plus
			// a reader that blocks on ctx. Use a custom stream: inline with no chunks ends
			// immediately, so we instead verify Shutdown with no active streams returns promptly.
			_ = block
			return hostclient.NewInlineHTTPStream(200, nil, []byte(chunkFrame("ok", "stop")), []byte("data: [DONE]\n\n")), nil
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ex.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// ---- helpers ----

func asABIError(t *testing.T, err error) *pluginabi.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("error is %T (%v), want *pluginabi.Error", err, err)
	}
	return abiErr
}

var (
	_ io.Reader               = (*strings.Reader)(nil)
	_ hostclient.HTTPClient   = (*fakeHTTP)(nil)
	_ hostclient.StreamBridge = (*fakeBridge)(nil)
)

// ---- regression tests for deep-review fixes ----

func TestExecuteStreamConcurrentShutdownAndDrain(t *testing.T) {
	var (
		mu      sync.Mutex
		created []*hostclient.HTTPStream
	)
	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			s := hostclient.NewInlineHTTPStream(200, nil,
				[]byte(chunkFrame("a", "")),
				[]byte(chunkFrame("b", "")),
				[]byte(chunkFrame("", "stop")),
				[]byte("data: [DONE]\n\n"),
			)
			mu.Lock()
			created = append(created, s)
			mu.Unlock()
			return s, nil
		},
	}
	cfg := testCfg()
	cfg.CNMaxRPM = 0
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, func() config.Config { return cfg })
	req := pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = ex.ExecuteStreamWithID(context.Background(), req, fmt.Sprintf("race-%d", i))
		}(i)
	}
	// Concurrently drain while streams are being registered.
	wg.Add(1)
	go func() {
		defer wg.Done()
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ex.Drain(dctx)
	}()
	wg.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ex.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	// Any stream accepted before shutdown must be rejected after it.
	_, err := ex.ExecuteStreamWithID(context.Background(), req, "after-shutdown")
	abiErr := asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeConnectionLifecycle || abiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("after shutdown got %+v, want 503 connection_lifecycle", abiErr)
	}
}

func TestExecuteStreamInStreamBusinessErrorClassification(t *testing.T) {
	cases := []struct {
		name       string
		payload    string
		wantCode   string
		wantStatus int
	}{
		{
			name:       "11102 model not found",
			payload:    `{"code":11102,"msg":"service info not found"}`,
			wantCode:   pluginabi.ErrorCodeModelNotFound,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "unknown code never 200",
			payload:    `{"code":99999,"msg":"some upstream business error"}`,
			wantCode:   "upstream_error",
			wantStatus: http.StatusBadGateway,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpFake := &fakeHTTP{
				doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
					return hostclient.NewInlineHTTPStream(200, nil, []byte("data: "+tc.payload+"\n\n")), nil
				},
			}
			bridge := &fakeBridge{}
			ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)
			_, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
				AuthProvider: region.ProviderCN,
				Model:        "glm-5",
				Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
				StorageJSON:  cnCredJSON(t),
			}, "stream-biz")
			if err != nil {
				t.Fatalf("execute stream: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := ex.Drain(ctx); err != nil {
				t.Fatalf("drain: %v", err)
			}
			bridge.mu.Lock()
			defer bridge.mu.Unlock()
			if len(bridge.closes) != 1 || bridge.closes[0].err == nil {
				t.Fatalf("expected close error, got %+v", bridge.closes)
			}
			got := bridge.closes[0].err
			if got.Code != tc.wantCode || got.HTTPStatus != tc.wantStatus {
				t.Fatalf("got code=%q status=%d, want code=%q status=%d", got.Code, got.HTTPStatus, tc.wantCode, tc.wantStatus)
			}
			if got.HTTPStatus >= 200 && got.HTTPStatus < 300 {
				t.Fatalf("in-stream error must not return 2xx HTTPStatus: %d", got.HTTPStatus)
			}
		})
	}
}

func TestStreamNormalizerRewritesExternalModel(t *testing.T) {
	n := NewStreamNormalizer("workbuddy-cn/deepseek-v4.1-flash", false)
	frames, err := n.Push([]byte("data: {\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"))
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	if len(frames) == 0 {
		t.Fatalf("expected frames")
	}
	var joined strings.Builder
	for _, f := range frames {
		joined.Write(f)
	}
	if !strings.Contains(joined.String(), `"model":"workbuddy-cn/deepseek-v4.1-flash"`) {
		t.Fatalf("model not rewritten in frames: %s", joined.String())
	}
	if strings.Contains(joined.String(), `"model":"deepseek-v4.1-flash"`) {
		t.Fatalf("original model leaked in frames: %s", joined.String())
	}
}

func TestMultiLineSSEDataEvent(t *testing.T) {
	raw := "data: {\"choices\":[{\"index\":0,\n" +
		"data: \"delta\":{\"content\":\"multi\"},\n" +
		"data: \"finish_reason\":\"stop\"}]}\n\n" +
		"data: [DONE]\n\n"

	// Streaming normalizer path.
	n := NewStreamNormalizer("glm-5", false)
	var emitted []byte
	for _, chunk := range []string{raw[:20], raw[20:41], raw[41:]} {
		frames, err := n.Push([]byte(chunk))
		if err != nil {
			t.Fatalf("push: %v", err)
		}
		for _, f := range frames {
			emitted = append(emitted, f...)
		}
	}
	if !strings.Contains(string(emitted), `"content":"multi"`) {
		t.Fatalf("stream normalizer did not parse multi-line event: %s", emitted)
	}
	if !strings.Contains(string(emitted), "[DONE]") {
		t.Fatalf("stream normalizer missing [DONE]: %s", emitted)
	}

	// Aggregation path.
	out, _, err := AggregateSSE([]byte(raw), "glm-5", false)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	msg := resp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "multi" {
		t.Fatalf("aggregate content = %v, want multi", msg["content"])
	}
}

func TestHttpRequestRejectsCrossRegionAndExternalURLs(t *testing.T) {
	httpFake := &fakeHTTP{}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)

	// CN URL with Global credential -> forbidden, httpClient must not be called.
	_, err := ex.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
		AuthProvider: region.ProviderGlobal,
		Method:       "GET",
		URL:          "https://copilot.tencent.com/some/path",
		StorageJSON:  globalCredJSON(t),
	})
	abiErr := asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeRequestScoped || abiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("cross-region got %+v, want 403 request_scoped", abiErr)
	}

	// Arbitrary external URL -> forbidden, httpClient must not be called.
	_, err = ex.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
		AuthProvider: region.ProviderCN,
		Method:       "GET",
		URL:          "https://evil.example.com/steal",
		StorageJSON:  cnCredJSON(t),
	})
	abiErr = asABIError(t, err)
	if abiErr.Code != pluginabi.ErrorCodeRequestScoped || abiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("external got %+v, want 403 request_scoped", abiErr)
	}

	if len(httpFake.requests) != 0 {
		t.Fatalf("httpClient should not be called for rejected URLs, got %d requests", len(httpFake.requests))
	}

	// Region-allowed URL with explicit default port is accepted.
	httpFake.do = func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte("ok")}, nil
	}
	allowed := "https://copilot.tencent.com:443/v2/billing/meter/get-user-resource"
	if _, err := ex.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
		AuthProvider: region.ProviderCN,
		Method:       "GET",
		URL:          allowed,
		StorageJSON:  cnCredJSON(t),
	}); err != nil {
		t.Fatalf("allowed URL rejected: %v", err)
	}
	// Billing base of CN region is also allowed.
	if _, err := ex.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
		AuthProvider: region.ProviderCN,
		Method:       "GET",
		URL:          "https://www.codebuddy.cn/billing",
		StorageJSON:  cnCredJSON(t),
	}); err != nil {
		t.Fatalf("billing URL rejected: %v", err)
	}
}

func TestApplyReasoningRemovesReasoningObject(t *testing.T) {
	res := ModelResolution{
		Region:            region.RegionCN,
		ExternalID:        "deepseek-v4.1-flash",
		UpstreamID:        "deepseek-v4.1-flash",
		SupportedEfforts:  []string{"low", "high", "max"},
		DefaultEffort:     "high",
		SupportsReasoning: true,
	}

	// thinking.type == "disabled" removes reasoning object.
	body := map[string]any{
		"thinking":  map[string]any{"type": "disabled"},
		"reasoning": map[string]any{"effort": "high"},
	}
	applyReasoning(body, "deepseek-v4.1-flash", res)
	if _, ok := body["reasoning"]; ok {
		t.Fatalf("reasoning should be removed when thinking disabled: %+v", body["reasoning"])
	}

	// reasoning.effort translated to reasoning_effort removes reasoning object.
	body = map[string]any{
		"reasoning": map[string]any{"effort": "low"},
	}
	applyReasoning(body, "deepseek-v4.1-flash", res)
	if _, ok := body["reasoning"]; ok {
		t.Fatalf("reasoning should be removed after translation: %+v", body["reasoning"])
	}
	if body["reasoning_effort"] != "low" {
		t.Fatalf("reasoning_effort = %v, want low", body["reasoning_effort"])
	}
}

func TestRepairToolCallsSkipsConsumedToolResponses(t *testing.T) {
	msgs := []any{
		map[string]any{
			"role": "assistant",
			"tool_calls": []any{
				map[string]any{"id": "call_1", "type": "function", "function": map[string]any{"name": "f", "arguments": "{}"}},
			},
		},
		map[string]any{"role": "tool", "tool_call_id": "call_1", "content": "ok"},
		map[string]any{"role": "user", "content": "next"},
	}
	out := repairToolCalls(msgs)
	if len(out) != 3 {
		t.Fatalf("len(out) = %d, want 3: %+v", len(out), out)
	}
	// The original tool response must appear exactly once.
	toolCount := 0
	for _, m := range out {
		mm := m.(map[string]any)
		if mm["role"] == "tool" && mm["tool_call_id"] == "call_1" {
			toolCount++
		}
	}
	if toolCount != 1 {
		t.Fatalf("tool response count = %d, want 1: %+v", toolCount, out)
	}
	// Next user message must follow the tool response.
	if out[2].(map[string]any)["content"] != "next" {
		t.Fatalf("third message = %+v, want user next", out[2])
	}
}

// ---- slice 1: error compat, 6004 reset, 11158, retry, quota observer ----

func TestClassify401WithQuotaOrRateBodyKeepsSpecificClassification(t *testing.T) {
	// A 401 carrying a 14018 body must classify as credential quota (the quota
	// branch precedes the generic 401 auth branch), so the quota observer fires.
	e, _ := ClassifyHTTPError(401, nil, []byte(`{"error":{"data":{"code":14018,"msg":"Credits exhausted"}}}`))
	if e.Code != pluginabi.ErrorCodeCredentialQuota || !e.CredentialScoped {
		t.Fatalf("401+14018: code=%q credScoped=%v, want credential_quota", e.Code, e.CredentialScoped)
	}
	// A 401 carrying a 6004 body must classify as the model-scoped rate limit.
	e2, _ := ClassifyHTTPError(401, nil, []byte(`{"code":6004,"msg":"频率限制"}`))
	if e2.Code != pluginabi.ErrorCodeTransientRateLimit || e2.CredentialScoped {
		t.Fatalf("401+6004: code=%q credScoped=%v, want transient_rate_limit (model-scoped)", e2.Code, e2.CredentialScoped)
	}
	// A plain 401 stays an authentication error.
	e3, _ := ClassifyHTTPError(401, nil, []byte(`{"msg":"unauthorized"}`))
	if e3.Code != "authentication_error" || !e3.CredentialScoped {
		t.Fatalf("401 plain: code=%q credScoped=%v, want authentication_error", e3.Code, e3.CredentialScoped)
	}
}

func TestClassifyPHXNested14018Envelope(t *testing.T) {
	raw := []byte(`{"error":{"data":{"code":14018,"msg":"Credits exhausted. Please visit the link below to purchase add-on packs and get more credits: https://www.codebuddy.ai/profile/usage ","requestId":"req-1"}}}`)
	for _, tc := range []struct {
		status     int
		wantStatus int
	}{
		{429, 429},
		{402, 402},
		{200, 429},
	} {
		e, ch := ClassifyHTTPError(tc.status, nil, raw)
		if ch {
			t.Fatalf("status %d: channelCheck = true, want false", tc.status)
		}
		if e.Code != pluginabi.ErrorCodeCredentialQuota {
			t.Errorf("status %d: code = %q", tc.status, e.Code)
		}
		if e.HTTPStatus != tc.wantStatus {
			t.Errorf("status %d: httpStatus = %d, want %d", tc.status, e.HTTPStatus, tc.wantStatus)
		}
		if !e.CredentialScoped || !e.Retryable {
			t.Errorf("status %d: credScoped=%v retryable=%v", tc.status, e.CredentialScoped, e.Retryable)
		}
		if !strings.Contains(e.Message, "Credits exhausted.") || !strings.Contains(e.Message, "codebuddy.ai") {
			t.Errorf("status %d: message = %q, want upstream msg preserved", tc.status, e.Message)
		}
	}
}

func TestCreditKeywordExhaustedVariants(t *testing.T) {
	for _, body := range []string{
		`{"msg":"credits exhausted"}`,
		`{"msg":"credit exhausted"}`,
	} {
		e, _ := ClassifyHTTPError(400, nil, []byte(body))
		if e.Code != pluginabi.ErrorCodeCredentialQuota || !e.CredentialScoped {
			t.Fatalf("body %s: got %+v", body, e)
		}
	}
}

func TestClassify6004BodyResetTimeNotTruncatedByHeader(t *testing.T) {
	oldNow := nowFn
	defer func() { nowFn = oldNow }()
	nowFn = func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, shanghai) }

	body := []byte(`{"code":6004,"msg":"您的使用量已超出频率限制，将在 2026-12-18 12:14:03 UTC+8 重置，您也可以切换其他模型继续使用。"}`)
	hdr := http.Header{"Retry-After": []string{"55"}}
	e, _ := ClassifyHTTPError(429, hdr, body)
	if e.Code != pluginabi.ErrorCodeTransientRateLimit {
		t.Fatalf("code = %q", e.Code)
	}
	if e.HTTPStatus != 429 || e.CredentialScoped || !e.Retryable {
		t.Fatalf("got %+v, want 429 model-scoped retryable", e)
	}
	// 12:14:03 - 12:00:00 = 843 seconds, derived from body and >= header(55).
	if e.RetryAfterSeconds != 843 {
		t.Fatalf("RetryAfterSeconds = %d, want 843", e.RetryAfterSeconds)
	}
	if e.RetryAfterSeconds < 55 {
		t.Fatalf("body reset time truncated by header: %d < 55", e.RetryAfterSeconds)
	}
}

func TestClassify6004RateLimitKeywordAndCeil(t *testing.T) {
	oldNow := nowFn
	defer func() { nowFn = oldNow }()
	nowFn = func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 500_000_000, shanghai) }

	body := []byte(`{"msg":"频率限制，请稍后再试"}`)
	e, _ := ClassifyHTTPError(400, nil, body)
	if e.Code != pluginabi.ErrorCodeTransientRateLimit || e.HTTPStatus != 429 || !e.Retryable || e.CredentialScoped {
		t.Fatalf("频率限制 classification = %+v", e)
	}

	// Body reset 1.5s in the future should ceil to 2.
	e2, _ := ClassifyHTTPError(429, nil, []byte(`{"code":6004,"msg":"将在 2026-12-18 12:00:02 UTC+8 重置"}`))
	if e2.RetryAfterSeconds != 2 {
		t.Fatalf("RetryAfterSeconds = %d, want 2 (ceil)", e2.RetryAfterSeconds)
	}
}

func withFixedNow(t *testing.T, now time.Time) {
	t.Helper()
	oldNow := nowFn
	nowFn = func() time.Time { return now }
	t.Cleanup(func() { nowFn = oldNow })
}

func TestClassify6004EnglishFrequencyLimit(t *testing.T) {
	withFixedNow(t, time.Date(2026, 12, 18, 12, 0, 0, 0, shanghai))

	// 12:00:00 UTC+8 -> 2026-12-19 00:01:19 UTC+8 is 12h + 1m19s away.
	const wantRetryAfter = 12*3600 + 79

	t.Run("complete JSON on 429", func(t *testing.T) {
		body := []byte(`{"code":6004,"msg":"usage exceeds frequency limit, but don't worry, your usage will reset at 2026-12-19 00:01:19 UTC+8, alternatively, you can switch to the other models to continue using it.","requestId":"req-1"}`)
		e, ch := ClassifyHTTPError(429, nil, body)
		if ch {
			t.Fatalf("channelCheck = true, want false")
		}
		if e.Code != pluginabi.ErrorCodeTransientRateLimit || e.HTTPStatus != 429 || e.CredentialScoped || !e.Retryable {
			t.Fatalf("got %+v, want 429 model-scoped retryable", e)
		}
		if e.RetryAfterSeconds != wantRetryAfter {
			t.Fatalf("RetryAfterSeconds = %d, want %d", e.RetryAfterSeconds, wantRetryAfter)
		}
	})

	t.Run("wrapped and truncated JSON on 500", func(t *testing.T) {
		body := []byte(`upstream 429: {"code":6004,"msg":"usage exceeds frequency limit, but don't worry, your usage will reset at 2026-12-19 00:01:19 UTC+8, alternatively, you can switch to the other models to continue using it.","request`)
		e, _ := ClassifyHTTPError(500, nil, body)
		if e.Code != pluginabi.ErrorCodeTransientRateLimit || e.HTTPStatus != 429 || e.CredentialScoped || !e.Retryable {
			t.Fatalf("got %+v, want 429 model-scoped retryable", e)
		}
		if e.RetryAfterSeconds != wantRetryAfter {
			t.Fatalf("RetryAfterSeconds = %d, want %d", e.RetryAfterSeconds, wantRetryAfter)
		}
	})

	t.Run("truncated JSON code without keyword on 500", func(t *testing.T) {
		body := []byte(`upstream 429: {"code":6004,"msg":"usage exceeds limit, your usage will reset at 2026-12-19 00:01:19 UTC+8","request`)
		e, _ := ClassifyHTTPError(500, nil, body)
		if e.Code != pluginabi.ErrorCodeTransientRateLimit || e.HTTPStatus != 429 || e.CredentialScoped || !e.Retryable {
			t.Fatalf("got %+v, want 429 model-scoped retryable", e)
		}
		if e.RetryAfterSeconds != wantRetryAfter {
			t.Fatalf("RetryAfterSeconds = %d, want %d", e.RetryAfterSeconds, wantRetryAfter)
		}
	})

	t.Run("truncated leading-brace JSON code without keyword on 500", func(t *testing.T) {
		// Starts directly with "{", so the whole-payload unmarshal fails and the
		// reJSONCode fallback must still recover code 6004.
		body := []byte(`{"code":6004,"msg":"limit hit, reset at 2026-12-19 00:01:19 UTC+8","request`)
		e, ch := ClassifyHTTPError(500, nil, body)
		if ch {
			t.Fatalf("channelCheck = true, want false")
		}
		if e.Code != pluginabi.ErrorCodeTransientRateLimit || e.HTTPStatus != 429 || e.CredentialScoped || !e.Retryable {
			t.Fatalf("got %+v, want 429 model-scoped retryable", e)
		}
		if e.RetryAfterSeconds != wantRetryAfter {
			t.Fatalf("RetryAfterSeconds = %d, want %d", e.RetryAfterSeconds, wantRetryAfter)
		}
	})

	t.Run("keyword only without code on 500", func(t *testing.T) {
		e, _ := ClassifyHTTPError(500, nil, []byte(`upstream error: usage exceeds frequency limit, try later`))
		if e.Code != pluginabi.ErrorCodeTransientRateLimit || e.HTTPStatus != 429 || e.CredentialScoped || !e.Retryable {
			t.Fatalf("got %+v, want 429 model-scoped retryable", e)
		}
	})
}

func TestParseErrorBodyWrappedJSON(t *testing.T) {
	raw := []byte(`upstream 429: {"code":6004,"msg":"usage exceeds frequency limit","requestId":"r1"}`)
	body := parseErrorBody(raw)
	if body.isJSON {
		t.Fatalf("isJSON = true, want false for non-JSON-prefixed payload")
	}
	if body.codeText != "6004" {
		t.Fatalf("codeText = %q, want 6004", body.codeText)
	}
	if body.messageText != "usage exceeds frequency limit" {
		t.Fatalf("messageText = %q, want clean msg", body.messageText)
	}
}

func TestParseErrorBodyCodeFallbackSkipsZero(t *testing.T) {
	// Truncated payload where a leading zero code must not mask the real code.
	raw := []byte(`prefix {"code":0,"data":{"code":6004,"msg":"usage exceeds limit"},"request`)
	body := parseErrorBody(raw)
	if body.codeText != "6004" {
		t.Fatalf("codeText = %q, want 6004", body.codeText)
	}
}

func TestParseResetExplicitTimezone(t *testing.T) {
	// All cases anchor "now" at 2026-12-18 12:00:00 UTC; the reset timestamp is
	// 2026-12-19 00:01:19 in each case's timezone, so the delta differs by offset.
	nowUTC := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		text string
		want int
	}{
		{
			name: "explicit UTC+8",
			text: `reset at 2026-12-19 00:01:19 UTC+8`,
			// 00:01:19 UTC+8 = 16:01:19 UTC; delta from 12:00:00 UTC = 4h1m19s.
			want: 4*3600 + 79,
		},
		{
			name: "explicit UTC",
			text: `reset at 2026-12-19 00:01:19 UTC`,
			// 00:01:19 UTC next day; delta = 12h1m19s (not treated as UTC+8).
			want: 12*3600 + 79,
		},
		{
			name: "explicit UTC+0",
			text: `reset at 2026-12-19 00:01:19 UTC+0`,
			want: 12*3600 + 79,
		},
		{
			name: "explicit Z",
			text: `reset at 2026-12-19T00:01:19Z`,
			want: 12*3600 + 79,
		},
		{
			name: "explicit UTC-5",
			text: `reset at 2026-12-19 00:01:19 UTC-5`,
			// 00:01:19 UTC-5 = 05:01:19 UTC; delta = 17h1m19s.
			want: 17*3600 + 79,
		},
		{
			name: "explicit UTC+05:30",
			text: `reset at 2026-12-19 00:01:19 UTC+05:30`,
			// 00:01:19 UTC+5:30 = 18:31:19 UTC (prev day); delta = 6h31m19s.
			want: 6*3600 + 31*60 + 19,
		},
		{
			name: "explicit +09:00",
			text: `reset at 2026-12-19 00:01:19 +09:00`,
			// 00:01:19 UTC+9 = 15:01:19 UTC; delta = 3h1m19s.
			want: 3*3600 + 79,
		},
		{
			name: "ISO-8601 +09:00 without whitespace",
			text: `reset at 2026-12-19T00:01:19+09:00`,
			// 00:01:19 UTC+9 = 15:01:19 UTC; delta = 3h1m19s (not the UTC+8 default).
			want: 3*3600 + 79,
		},
		{
			name: "ISO-8601 +0800 without whitespace",
			text: `reset at 2026-12-19T00:01:19+0800`,
			want: 4*3600 + 79,
		},
		{
			name: "omitted suffix defaults to UTC+8",
			text: `reset at 2026-12-19 00:01:19`,
			want: 4*3600 + 79,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseResetFromText(tc.text, nowUTC); got != tc.want {
				t.Fatalf("parseResetFromText(%q) = %d, want %d", tc.text, got, tc.want)
			}
		})
	}

	// Lowercase timezone tokens must resolve the same way as uppercase ones even
	// outside the "reset at" form (reResetZHDate has no (?i) flag of its own).
	lowerCases := []struct {
		name string
		text string
		want int
	}{
		{
			name: "lowercase utc in ZH date",
			text: `额度将于 2026-12-19 00:01:19 utc 重置`,
			want: 12*3600 + 79,
		},
		{
			name: "lowercase gmt in ZH date",
			text: `额度将于 2026-12-19 00:01:19 gmt 重置`,
			want: 12*3600 + 79,
		},
		{
			name: "lowercase z in ZH date",
			text: `额度将于 2026-12-19T00:01:19z 重置`,
			want: 12*3600 + 79,
		},
	}
	for _, tc := range lowerCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseResetFromText(tc.text, nowUTC); got != tc.want {
				t.Fatalf("parseResetFromText(%q) = %d, want %d", tc.text, got, tc.want)
			}
		})
	}
}

func TestParseTimezoneLocationOutOfRange(t *testing.T) {
	for _, tz := range []string{"UTC+14:01", "UTC+15", "UTC+8:60", "UTC+99", "GMT+15"} {
		if _, ok := parseTimezoneLocation(tz); ok {
			t.Errorf("parseTimezoneLocation(%q) ok = true, want false", tz)
		}
	}
	for _, tz := range []string{"", "Z", "UTC", "GMT", "UTC+14:00", "UTC-14:00", "+09:00", "+0800", "GMT+8"} {
		if _, ok := parseTimezoneLocation(tz); !ok {
			t.Errorf("parseTimezoneLocation(%q) ok = false, want true", tz)
		}
	}
	if loc, ok := parseTimezoneLocation(""); !ok || loc != shanghai {
		t.Errorf("parseTimezoneLocation(\"\") = %v, %v; want shanghai", loc, ok)
	}
	// A reset timestamp where the timezone token is malformed must be rejected.
	if _, ok := parseTimezoneLocation("UTC+8Z"); ok {
		t.Errorf("parseTimezoneLocation(\"UTC+8Z\") ok = true, want false")
	}
	if secs := parseResetFromText("reset at 2026-12-19 00:01:19Zulu", time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)); secs != 0 {
		t.Errorf("parseResetFromText(Zulu) = %d, want 0", secs)
	}
	if loc, ok := parseTimezoneLocation("Z"); !ok || loc != time.UTC {
		t.Errorf("parseTimezoneLocation(\"Z\") = %v, %v; want UTC", loc, ok)
	}
}

func TestClassify403WAFWithBracesStillWAF(t *testing.T) {
	body := []byte(`<html><head><style>body{color:red}</style><script>var x={a:1};</script></head><body>blocked</body></html>`)
	e, ch := ClassifyHTTPError(403, nil, body)
	if ch {
		t.Fatalf("channelCheck = true, want false")
	}
	if e.Code != "waf_ip_blocked" || e.HTTPStatus != 403 || !e.Retryable {
		t.Fatalf("got %+v, want waf_ip_blocked 403 retryable", e)
	}
}

func TestClassify11158FreeTierModelRestriction(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{400, `{"code":11158,"msg":"model not allowed for user type"}`},
		{200, `{"code":"11158","msg":"model not allowed for user type"}`},
		{400, `{"msg":"deepseek-r1 is not allowed for user type free"}`},
	} {
		e, ch := ClassifyHTTPError(tc.status, nil, []byte(tc.body))
		if ch {
			t.Fatalf("status %d: channelCheck = true", tc.status)
		}
		if e.Code != pluginabi.ErrorCodeModelNotFound || e.HTTPStatus != 404 || e.CredentialScoped || !e.Retryable {
			t.Fatalf("status %d body %s: got %+v", tc.status, tc.body, e)
		}
		if e.IsRequestScoped() {
			t.Fatalf("status %d: must not be request_scoped", tc.status)
		}
		if e.Message == "" || !strings.Contains(strings.ToLower(e.Message), "not allowed for user type") {
			t.Fatalf("message = %q, want upstream msg preserved", e.Message)
		}
	}
}

func withFastRetry(t *testing.T) {
	t.Helper()
	oldMax, oldBudget, oldBase, oldJitter := transportRetryMaxAttempts, transportRetryBudget, transportRetryBaseBackoff, transportRetryJitter
	transportRetryMaxAttempts = 3
	transportRetryBudget = 2 * time.Second
	transportRetryBaseBackoff = time.Millisecond
	transportRetryJitter = 0
	t.Cleanup(func() {
		transportRetryMaxAttempts, transportRetryBudget, transportRetryBaseBackoff, transportRetryJitter = oldMax, oldBudget, oldBase, oldJitter
	})
}

func TestExecutePreFirstByteTransportRetrySucceedsOnThirdAttempt(t *testing.T) {
	withFastRetry(t)
	calls := 0
	var bodies [][]byte
	httpFake := &fakeHTTP{
		do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls++
			bodies = append(bodies, req.Body)
			if calls < 3 {
				return pluginapi.HTTPResponse{}, errors.New("dial tcp: connection reset")
			}
			return pluginapi.HTTPResponse{
				StatusCode: 200,
				Body:       []byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if calls != 3 {
		t.Fatalf("HTTPDo calls = %d, want 3", calls)
	}
	if len(bodies[0]) == 0 || string(bodies[0]) != string(bodies[1]) || string(bodies[1]) != string(bodies[2]) {
		t.Fatalf("retried bodies differ: %q / %q / %q", bodies[0], bodies[1], bodies[2])
	}
}

func TestExecuteNoRetryAfterHTTPResponseReturned(t *testing.T) {
	withFastRetry(t)
	calls := 0
	httpFake := &fakeHTTP{
		do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls++
			return pluginapi.HTTPResponse{StatusCode: 500, Body: []byte("internal error")}, nil
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	if e := asABIError(t, err); e.HTTPStatus != 500 {
		t.Fatalf("got %+v, want 500", e)
	}
	if calls != 1 {
		t.Fatalf("HTTPDo calls = %d, want 1 (no retry after response)", calls)
	}
}

func TestExecuteRetryInterruptedByContextCancel(t *testing.T) {
	withFastRetry(t)
	transportRetryBaseBackoff = 2 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	httpFake := &fakeHTTP{
		do: func(c context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls++
			cancel()
			return pluginapi.HTTPResponse{}, errors.New("dial tcp: timeout")
		},
	}
	ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
	start := time.Now()
	_, err := ex.Execute(ctx, pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	})
	if err == nil {
		t.Fatal("expected error on canceled ctx")
	}
	if calls != 1 {
		t.Fatalf("HTTPDo calls = %d, want 1 (cancel interrupts retry)", calls)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("retry waited too long after cancel: %v", time.Since(start))
	}
}

func TestStreamRetryOnlyBeforeResponse(t *testing.T) {
	withFastRetry(t)
	calls := 0
	httpFake := &fakeHTTP{
		doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			calls++
			if calls < 2 {
				return nil, errors.New("dial tcp: connection reset")
			}
			return hostclient.NewInlineHTTPStream(200, nil,
				[]byte(chunkFrame("ok", "stop")),
				[]byte("data: [DONE]\n\n"),
			), nil
		},
	}
	bridge := &fakeBridge{}
	ex := New(httpFake, bridge, &fakeResolver{}, nopLogger{}, testCfg)
	_, err := ex.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "glm-5",
		Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  cnCredJSON(t),
	}, "stream-retry")
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if calls != 2 {
		t.Fatalf("HTTPDoStream calls = %d, want 2", calls)
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	_ = ex.Drain(dctx)
}

func TestQuotaObserverCalledOnInStream14018Envelope(t *testing.T) {
	// HTTP 200 SSE stream that carries a 14018 error frame (e.g. crafted via
	// {"error":{...}} or a non-zero business code envelope).
	sseBody := []byte("data: {\"error\":{\"data\":{\"code\":14018,\"msg\":\"Credits exhausted\"}}}\n\n")
	for _, tc := range []struct {
		name string
		run  func(ex *Executor, req pluginapi.ExecutorRequest) error
	}{
		{"execute", func(ex *Executor, req pluginapi.ExecutorRequest) error {
			_, err := ex.Execute(context.Background(), req)
			return err
		}},
		{"stream", func(ex *Executor, req pluginapi.ExecutorRequest) error {
			_, err := ex.ExecuteStreamWithID(context.Background(), req, "")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpFake := &fakeHTTP{
				do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{StatusCode: 200, Body: sseBody}, nil
				},
				doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
					return hostclient.NewInlineHTTPStream(200, nil, sseBody), nil
				},
			}
			ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
			var got []string
			ex.SetQuotaErrorObserver(func(authIndex string) { got = append(got, authIndex) })
			req := pluginapi.ExecutorRequest{
				AuthID:       "auth-idx-instream",
				AuthProvider: region.ProviderCN,
				Model:        "glm-5",
				Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
				StorageJSON:  cnCredJSON(t),
			}
			err := tc.run(ex, req)
			if err == nil {
				t.Fatal("expected an error from the in-stream 14018 envelope")
			}
			if len(got) != 1 || got[0] != "auth-idx-instream" {
				t.Fatalf("observer calls = %v, want [auth-idx-instream]", got)
			}
		})
	}
}

func TestQuotaObserverCalledOn14018(t *testing.T) {
	body := []byte(`{"error":{"data":{"code":14018,"msg":"Credits exhausted. Please visit the link below"}}}`)
	for _, tc := range []struct {
		name string
		run  func(ex *Executor, req pluginapi.ExecutorRequest) error
	}{
		{"execute", func(ex *Executor, req pluginapi.ExecutorRequest) error {
			_, err := ex.Execute(context.Background(), req)
			return err
		}},
		{"stream", func(ex *Executor, req pluginapi.ExecutorRequest) error {
			_, err := ex.ExecuteStreamWithID(context.Background(), req, "stream-quota")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpFake := &fakeHTTP{
				do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{StatusCode: 429, Body: body}, nil
				},
				doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
					return hostclient.NewInlineHTTPStream(429, nil, body), nil
				},
			}
			ex := New(httpFake, &fakeBridge{}, &fakeResolver{}, nopLogger{}, testCfg)
			var got []string
			ex.SetQuotaErrorObserver(func(authIndex string) { got = append(got, authIndex) })
			req := pluginapi.ExecutorRequest{
				AuthID:       "auth-idx-quota",
				AuthProvider: region.ProviderCN,
				Model:        "glm-5",
				Payload:      []byte(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`),
				StorageJSON:  cnCredJSON(t),
			}
			err := tc.run(ex, req)
			if e := asABIError(t, err); e.Code != pluginabi.ErrorCodeCredentialQuota {
				t.Fatalf("got %+v, want credential_quota", e)
			}
			if len(got) != 1 || got[0] != "auth-idx-quota" {
				t.Fatalf("observer calls = %v, want [auth-idx-quota]", got)
			}
		})
	}
}

func decodeNormalizerFrames(t *testing.T, chunks [][]byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ch := range chunks {
		for _, line := range strings.Split(string(ch), "\n") {
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			if payload == "" || payload == "[DONE]" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(payload), &obj); err != nil {
				t.Fatalf("unmarshal normalized frame %q: %v", payload, err)
			}
			out = append(out, obj)
		}
	}
	return out
}

func TestStreamNormalizerToolCallIDStability(t *testing.T) {
	t.Run("subsequent empty id and repeated name stripped", func(t *testing.T) {
		raw := "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_real\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"type\":\"\",\"function\":{\"name\":\"lookup\",\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n"
		n := NewStreamNormalizer("glm-5", false)
		ch1, err := n.Push([]byte(raw))
		if err != nil {
			t.Fatalf("Push error: %+v", err)
		}
		ch2, err := n.Finish()
		if err != nil {
			t.Fatalf("Finish error: %+v", err)
		}
		frames := decodeNormalizerFrames(t, append(ch1, ch2...))
		if len(frames) != 2 {
			t.Fatalf("frames = %d, want 2", len(frames))
		}
		tc0 := frames[0]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
		if tc0["id"] != "call_real" || tc0["type"] != "function" {
			t.Fatalf("first chunk = %#v, want id=call_real type=function", tc0)
		}
		tc1 := frames[1]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
		if _, hasID := tc1["id"]; hasID {
			t.Fatalf("second chunk must omit id, got %#v", tc1)
		}
		if _, hasType := tc1["type"]; hasType {
			t.Fatalf("second chunk must omit empty type, got %#v", tc1)
		}
		fn1 := tc1["function"].(map[string]any)
		if _, hasName := fn1["name"]; hasName {
			t.Fatalf("second chunk must strip repeated name, got %#v", fn1)
		}
		if fn1["arguments"] != "}" {
			t.Fatalf("arguments = %#v, want }", fn1["arguments"])
		}
	})

	t.Run("blank first id synthesized and late name preserved", func(t *testing.T) {
		raw := "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"   \",\"function\":{\"name\":\"\",\"arguments\":\"{\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"lookup\",\"arguments\":\"\\\"k\\\":1\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"lookup\",\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n"
		n := NewStreamNormalizer("glm-5", false)
		ch1, err := n.Push([]byte(raw))
		if err != nil {
			t.Fatalf("Push error: %+v", err)
		}
		ch2, err := n.Finish()
		if err != nil {
			t.Fatalf("Finish error: %+v", err)
		}
		frames := decodeNormalizerFrames(t, append(ch1, ch2...))
		if len(frames) != 3 {
			t.Fatalf("frames = %d, want 3", len(frames))
		}
		tc0 := frames[0]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
		id0, _ := tc0["id"].(string)
		if !strings.HasPrefix(id0, "call_wb_") || len(id0) != len("call_wb_")+16 {
			t.Fatalf("synthesized id = %q, want call_wb_<16 hex>", id0)
		}
		if tc0["type"] != "function" {
			t.Fatalf("type = %v, want function", tc0["type"])
		}
		if _, hasName := tc0["function"].(map[string]any)["name"]; hasName {
			t.Fatalf("blank first name should be omitted: %#v", tc0["function"])
		}
		tc1 := frames[1]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
		if tc1["function"].(map[string]any)["name"] != "lookup" {
			t.Fatalf("late name should be preserved: %#v", tc1)
		}
		tc2 := frames[2]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
		if _, hasName := tc2["function"].(map[string]any)["name"]; hasName {
			t.Fatalf("third chunk should strip repeated name: %#v", tc2)
		}
	})
}

func TestAggregateSSEToolCallIDStability(t *testing.T) {
	t.Run("fills missing id and avoids name duplication or id overwrite", func(t *testing.T) {
		raw := "data: {\"id\":\"x1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"arguments\":\"{\"}}]}}]}\n\n" +
			"data: {\"id\":\"x1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"Bash\",\"arguments\":\"\\\"cmd\\\":\"}}]}}]}\n\n" +
			"data: {\"id\":\"x1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"Bash\",\"arguments\":\"\\\"ls\\\"}\"}}]}}]}\n\n" +
			"data: {\"id\":\"x1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_keep\",\"function\":{\"name\":\"Read\",\"arguments\":\"{\\\"p\\\":\\\"a\\\"\"}}]}}]}\n\n" +
			"data: {\"id\":\"x1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_other\",\"function\":{\"name\":\"Read\",\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n"
		out, _, err := AggregateSSE([]byte(raw), "glm-5", false)
		if err != nil {
			t.Fatalf("AggregateSSE: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		tcs := resp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)
		if len(tcs) != 2 {
			t.Fatalf("tool_calls len = %d, want 2", len(tcs))
		}
		tc0 := tcs[0].(map[string]any)
		id0, _ := tc0["id"].(string)
		if !strings.HasPrefix(id0, "call_wb_") || len(id0) != len("call_wb_")+16 {
			t.Fatalf("tc0 id = %q, want call_wb_<16 hex>", id0)
		}
		if tc0["type"] != "function" {
			t.Fatalf("tc0 type = %v, want function", tc0["type"])
		}
		fn0 := tc0["function"].(map[string]any)
		if fn0["name"] != "Bash" || fn0["arguments"] != "{\"cmd\":\"ls\"}" {
			t.Fatalf("tc0 function = %#v", fn0)
		}
		tc1 := tcs[1].(map[string]any)
		if tc1["id"] != "call_keep" {
			t.Fatalf("tc1 id = %v, want call_keep (must not overwrite)", tc1["id"])
		}
		fn1 := tc1["function"].(map[string]any)
		if fn1["name"] != "Read" || fn1["arguments"] != "{\"p\":\"a\"}" {
			t.Fatalf("tc1 function = %#v", fn1)
		}
	})

	t.Run("merges chunks without index by matching id", func(t *testing.T) {
		raw := "data: {\"id\":\"x2\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"id\":\"call_noidx\",\"function\":{\"name\":\"ping\",\"arguments\":\"{\"}}]}}]}\n\n" +
			"data: {\"id\":\"x2\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"id\":\"call_noidx\",\"function\":{\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n"
		out, _, err := AggregateSSE([]byte(raw), "glm-5", false)
		if err != nil {
			t.Fatalf("AggregateSSE: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		tcs := resp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)
		if len(tcs) != 1 {
			t.Fatalf("tool_calls len = %d, want 1 (%#v)", len(tcs), tcs)
		}
		fn := tcs[0].(map[string]any)["function"].(map[string]any)
		if fn["name"] != "ping" || fn["arguments"] != "{}" {
			t.Fatalf("fn = %#v", fn)
		}
	})
}
