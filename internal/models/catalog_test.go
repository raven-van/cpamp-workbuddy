package models

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// fakeHTTPClient records requests and replies via a handler.
type fakeHTTPClient struct {
	mu       sync.Mutex
	requests []pluginapi.HTTPRequest
	handler  func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

func (f *fakeHTTPClient) HTTPDo(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	if f.handler == nil {
		return pluginapi.HTTPResponse{}, errors.New("no handler")
	}
	return f.handler(req)
}

func (f *fakeHTTPClient) HTTPDoStream(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeHTTPClient) Requests() []pluginapi.HTTPRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pluginapi.HTTPRequest(nil), f.requests...)
}

type fakeLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *fakeLogger) Log(_ context.Context, level, message string, _ map[string]any) {
	l.mu.Lock()
	l.lines = append(l.lines, level+":"+message)
	l.mu.Unlock()
}

func testConfig() config.Config {
	cfg := config.Default()
	return cfg
}

func mustResolve(t *testing.T, c *Catalog, reg region.Region, model string) ResolvedModel {
	t.Helper()
	got, err := c.ResolveForRegion(reg, model)
	if err != nil {
		t.Fatalf("ResolveForRegion(%s, %q) unexpected error: %v", reg, model, err)
	}
	return got
}

func assertModelNotFound(t *testing.T, c *Catalog, reg region.Region, model string) {
	t.Helper()
	_, err := c.ResolveForRegion(reg, model)
	if err == nil {
		t.Fatalf("ResolveForRegion(%s, %q) expected error, got nil", reg, model)
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("ResolveForRegion(%s, %q) error %T is not *pluginabi.Error: %v", reg, model, err, err)
	}
	if abiErr.Code != pluginabi.ErrorCodeModelNotFound {
		t.Fatalf("ResolveForRegion(%s, %q) code = %q, want %q", reg, model, abiErr.Code, pluginabi.ErrorCodeModelNotFound)
	}
	if abiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("ResolveForRegion(%s, %q) HTTPStatus = %d, want 404", reg, model, abiErr.HTTPStatus)
	}
}

func TestStaticModelsPublishesTwoIsolatedRegistrations(t *testing.T) {
	c := New(nil, nil, func() config.Config { return testConfig() })
	resp, err := c.StaticModels(context.Background(), pluginapi.StaticModelRequest{})
	if err != nil {
		t.Fatalf("StaticModels error: %v", err)
	}
	if len(resp.Registrations) != 2 {
		t.Fatalf("got %d registrations, want 2", len(resp.Registrations))
	}
	if resp.Registrations[0].Provider != region.ProviderCN {
		t.Fatalf("first provider = %q, want %q", resp.Registrations[0].Provider, region.ProviderCN)
	}
	if resp.Registrations[1].Provider != region.ProviderGlobal {
		t.Fatalf("second provider = %q, want %q", resp.Registrations[1].Provider, region.ProviderGlobal)
	}

	cnIDs := modelIDSet(resp.Registrations[0].Models)
	globalIDs := modelIDSet(resp.Registrations[1].Models)

	// CN-only models must be in CN and absent from Global.
	for _, id := range []string{"deepseek-v4-pro", "deepseek-v4-flash", "minimax-m3", "hy4-preview", "hy4-preview-x", "hy3-preview", "kimi-k2.7", "kimi-k2.5", "glm-5.1", "glm-5v-turbo"} {
		if !cnIDs[id] {
			t.Errorf("CN catalog missing %q", id)
		}
		if globalIDs[id] {
			t.Errorf("Global catalog must not contain CN-only model %q", id)
		}
	}
	// Global-only models must be in Global and absent from CN.
	for _, id := range []string{"gpt-6-astra", "gpt-5.6-sol", "gemini-3.5-flash", "gpt-5.3-codex", "hy4-preview-f", "kimi-k2.8-preview", "default-model", "fast-model", "balanced-model", "primary-model", "deep-model"} {
		if !globalIDs[id] {
			t.Errorf("Global catalog missing %q", id)
		}
		if cnIDs[id] {
			t.Errorf("CN catalog must not contain Global-only model %q", id)
		}
	}
	// Shared models appear in both.
	for _, id := range []string{"deepseek-v4.1-flash", "glm-5.3", "glm-5.2", "kimi-k3", "kimi-k2.6", "hy3"} {
		if !cnIDs[id] || !globalIDs[id] {
			t.Errorf("shared model %q must appear in both catalogs (cn=%v global=%v)", id, cnIDs[id], globalIDs[id])
		}
	}

	// Every model carries correct ownership, object type, and limits.
	for _, info := range resp.Registrations[0].Models {
		if info.OwnedBy != region.ProviderCN || info.Object != "model" || info.Type != "openai" {
			t.Errorf("CN model %s has wrong metadata: %+v", info.ID, info)
		}
		if info.ContextLength <= 0 || info.MaxCompletionTokens <= 0 {
			t.Errorf("CN model %s missing limits", info.ID)
		}
	}
	for _, info := range resp.Registrations[1].Models {
		if info.OwnedBy != region.ProviderGlobal {
			t.Errorf("Global model %s OwnedBy = %q", info.ID, info.OwnedBy)
		}
	}
}

func TestStaticReasoningEffortSplit(t *testing.T) {
	c := New(nil, nil, func() config.Config { return testConfig() })

	// CN deepseek-v4.1-flash: [low,high,max]/high
	cn := mustResolve(t, c, region.RegionCN, "deepseek-v4.1-flash")
	if strings.Join(cn.SupportedEfforts, ",") != "low,high,max" || cn.DefaultEffort != "high" {
		t.Fatalf("CN deepseek-v4.1-flash efforts = %v / %q", cn.SupportedEfforts, cn.DefaultEffort)
	}
	// Global deepseek-v4.1-flash: [high,max]/high
	gl := mustResolve(t, c, region.RegionGlobal, "deepseek-v4.1-flash")
	if strings.Join(gl.SupportedEfforts, ",") != "high,max" || gl.DefaultEffort != "high" {
		t.Fatalf("Global deepseek-v4.1-flash efforts = %v / %q", gl.SupportedEfforts, gl.DefaultEffort)
	}
	// CN deepseek-v4-pro: [low,high,xhigh]/high (Global lacks it)
	pro := mustResolve(t, c, region.RegionCN, "deepseek-v4-pro")
	if strings.Join(pro.SupportedEfforts, ",") != "low,high,xhigh" {
		t.Fatalf("CN deepseek-v4-pro efforts = %v", pro.SupportedEfforts)
	}
	// Global gpt-6-astra: 5 tiers
	astra := mustResolve(t, c, region.RegionGlobal, "gpt-6-astra")
	if strings.Join(astra.SupportedEfforts, ",") != "low,medium,high,xhigh,max" {
		t.Fatalf("Global gpt-6-astra efforts = %v", astra.SupportedEfforts)
	}
}

func modelIDSet(models []pluginapi.ModelInfo) map[string]bool {
	out := make(map[string]bool, len(models))
	for _, m := range models {
		out[m.ID] = true
	}
	return out
}

func TestModelsForAuthDynamicCN(t *testing.T) {
	var v3Calls, entCalls int32
	var entAuth, entUA string
	var v3UA string

	fc := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/v3/config"):
				atomic.AddInt32(&v3Calls, 1)
				v3UA = req.Headers.Get("User-Agent")
				body := `{"models":[
					{"id":"deepseek-v4.1-flash","max_output_tokens":393216},
					{"id":"glm-5.3","max_output_tokens":131072},
					{"id":"disabled-model","disabled":true}
				]}`
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(body)}, nil
			case strings.HasSuffix(req.URL, "/console/enterprises/personal/models"):
				atomic.AddInt32(&entCalls, 1)
				entAuth = req.Headers.Get("Authorization")
				entUA = req.Headers.Get("User-Agent")
				body := `{"data":{"agents":[
					{"name":"chat","models":[{"id":"should-not-use"}]},
					{"name":"cli","models":[
						{"id":"kimi-k3","max_output_tokens":131072},
						{"id":"nes-autocomplete","max_output_tokens":1024},
						{"id":"completion-fast","max_output_tokens":1024},
						{"id":"codewise-helper","max_output_tokens":1024},
						{"id":"tiny-model","max_output_tokens":256},
						{"id":"img-model","max_output_tokens":1024,"tags":["text-to-image"]}
					]}
				]}}`
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(body)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
		},
	}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })

	storage, _ := json.Marshal(map[string]any{
		"type":         "workbuddy-cn",
		"uid":          "u-1",
		"access_token": "tok-cn",
	})
	resp, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  storage,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth CN error: %v", err)
	}
	if resp.Provider != region.ProviderCN {
		t.Fatalf("Provider = %q", resp.Provider)
	}
	if atomic.LoadInt32(&v3Calls) != 1 || atomic.LoadInt32(&entCalls) != 1 {
		t.Fatalf("v3Calls=%d entCalls=%d, want 1/1", v3Calls, entCalls)
	}
	// /v3/config must use the forced 3-segment CN CLI UA.
	if got := strings.Fields(v3UA); len(got) != 3 || !strings.Contains(v3UA, "CLI/") {
		t.Fatalf("CN v3 config UA = %q, want 3-segment CLI UA", v3UA)
	}
	if entAuth != "Bearer tok-cn" {
		t.Fatalf("enterprise Authorization = %q", entAuth)
	}
	if entUA == "" {
		t.Fatal("enterprise UA empty")
	}

	ids := modelIDSet(resp.Models)
	for _, want := range []string{"deepseek-v4.1-flash", "glm-5.3", "kimi-k3"} {
		if !ids[want] {
			t.Errorf("CN dynamic models missing %q", want)
		}
	}
	for _, drop := range []string{"disabled-model", "should-not-use", "nes-autocomplete", "completion-fast", "codewise-helper", "tiny-model", "img-model"} {
		if ids[drop] {
			t.Errorf("CN dynamic models must drop %q", drop)
		}
	}
	// CN should not leak Global exclusives (e.g. gpt-6-astra).
	if ids["gpt-6-astra"] {
		t.Error("CN dynamic catalog must not contain gpt-6-astra")
	}

	// Second call must hit the cache and not re-fetch.
	if _, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  storage,
	}); err != nil {
		t.Fatalf("second ModelsForAuth CN error: %v", err)
	}
	if atomic.LoadInt32(&v3Calls) != 1 || atomic.LoadInt32(&entCalls) != 1 {
		t.Fatalf("cache miss: v3Calls=%d entCalls=%d after second call", v3Calls, entCalls)
	}

	// ResolveForRegion should now find dynamically-discovered model.
	got := mustResolve(t, c, region.RegionCN, "kimi-k3")
	if got.UpstreamID != "kimi-k3" {
		t.Fatalf("UpstreamID = %q", got.UpstreamID)
	}
}

func TestModelsForAuthDynamicGlobalExtendsEfforts(t *testing.T) {
	fc := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/v3/config"):
				v3UA := req.Headers.Get("User-Agent")
				if !strings.Contains(v3UA, "CLI/") || !strings.Contains(v3UA, "WorkBuddy AI") || len(strings.Split(v3UA, "/")) != 4 {
					return pluginapi.HTTPResponse{StatusCode: 400}, nil
				}
				body := `{"models":[
					{"id":"deepseek-v4.1-flash","supported_reasoning_efforts":["high"],"default_reasoning_effort":"high","max_output_tokens":393216},
					{"id":"gpt-6-astra","max_output_tokens":131072}
				]}`
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(body)}, nil
			case strings.HasSuffix(req.URL, "/v2/enterprises/personal/models"):
				t.Errorf("Global discovery must not request /v2/enterprises/personal/models")
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			case strings.HasSuffix(req.URL, "/console/enterprises/personal/models"):
				body := `{"data":{"models":[
					{"id":"gpt-5.6-sol","max_output_tokens":131072},
					{"id":"disabled-global","disabled":true}
				]}}`
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(body)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
		},
	}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })

	resp, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderGlobal,
		StorageJSON:  []byte(`{"type":"workbuddy-global","access_token":"tok-global"}`),
	})
	if err != nil {
		t.Fatalf("ModelsForAuth Global error: %v", err)
	}
	if resp.Provider != region.ProviderGlobal {
		t.Fatalf("Provider = %q", resp.Provider)
	}

	byID := make(map[string]pluginapi.ModelInfo, len(resp.Models))
	for _, m := range resp.Models {
		byID[m.ID] = m
	}
	ds, ok := byID["deepseek-v4.1-flash"]
	if !ok {
		t.Fatal("Global dynamic models missing deepseek-v4.1-flash")
	}
	if ds.Thinking == nil || strings.Join(ds.Thinking.Levels, ",") != "minimal,low,medium,high,xhigh,max" {
		t.Fatalf("Global deepseek-v4.1-flash advertised thinking levels = %+v, want [minimal,low,medium,high,xhigh,max]", ds.Thinking)
	}
	if efforts, _ := c.EffortSpec(region.RegionGlobal, "deepseek-v4.1-flash"); strings.Join(efforts, ",") != "high,max" {
		t.Fatalf("Global deepseek-v4.1-flash real EffortSpec = %v, want [high,max]", efforts)
	}
	if byID["disabled-global"].ID != "" {
		t.Fatal("disabled global model must be dropped")
	}
	if _, ok := byID["gpt-5.6-sol"]; !ok {
		t.Fatal("Global enterprise model gpt-5.6-sol missing")
	}
	if _, ok := byID["gpt-6-astra"]; !ok {
		t.Fatal("Global v3 config model gpt-6-astra missing")
	}
}

func TestModelsForAuthStaticFallbackPerRegion(t *testing.T) {
	// All requests fail -> strict fallback to the SAME region's static catalog.
	fc := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: 500}, nil
		},
	}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })
	now := time.Unix(1_700_000_000, 0)
	c.SetClock(func() time.Time { return now })

	cnResp, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{AuthProvider: region.ProviderCN})
	if err != nil {
		t.Fatalf("CN fallback error: %v", err)
	}
	cnIDs := modelIDSet(cnResp.Models)
	if !cnIDs["minimax-m3"] || !cnIDs["deepseek-v4-pro"] || !cnIDs["hy4-preview"] {
		t.Fatal("CN fallback missing CN-only models")
	}
	if cnIDs["gpt-6-astra"] || cnIDs["hy4-preview-f"] {
		t.Fatal("CN fallback leaked Global-only models")
	}

	glResp, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{AuthProvider: region.ProviderGlobal})
	if err != nil {
		t.Fatalf("Global fallback error: %v", err)
	}
	glIDs := modelIDSet(glResp.Models)
	if !glIDs["gpt-6-astra"] || !glIDs["hy4-preview-f"] {
		t.Fatal("Global fallback missing Global-only models")
	}
	if glIDs["minimax-m3"] || glIDs["deepseek-v4-pro"] {
		t.Fatal("Global fallback leaked CN-only models")
	}
}

func TestModelsForAuthFailureTTLCache(t *testing.T) {
	var calls int32
	fc := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.HasSuffix(req.URL, "/v3/config") {
				atomic.AddInt32(&calls, 1)
			}
			return pluginapi.HTTPResponse{StatusCode: 500}, nil
		},
	}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })
	now := time.Unix(1_700_000_000, 0)
	c.SetClock(func() time.Time { return now })

	_, _ = c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{AuthProvider: region.ProviderCN})
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls = %d after first failure, want 1", calls)
	}
	// Within 5m: cached failure should skip fetch.
	now = now.Add(4 * time.Minute)
	_, _ = c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{AuthProvider: region.ProviderCN})
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls = %d within failure TTL, want 1", calls)
	}
	// After 5m: re-fetch.
	now = now.Add(2 * time.Minute)
	_, _ = c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{AuthProvider: region.ProviderCN})
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("calls = %d after failure TTL elapsed, want 2", calls)
	}
}

func TestPrefixAndMappingPerRegion(t *testing.T) {
	cnCfg := testConfig()
	cnCfg.CNModelPrefix = "cn:"
	cnCfg.CNModelMapping = map[string]string{
		"my-alias":        "deepseek-v4.1-flash",
		"custom-upstream": "deepseek-v4-pro",
	}
	glCfg := testConfig()
	glCfg.GlobalModelPrefix = "global:"
	glCfg.GlobalModelMapping = map[string]string{
		"gpt-alias": "gpt-6-astra",
	}

	cfg := cnCfg
	c := New(nil, &fakeLogger{}, func() config.Config { return cfg })

	// CN StaticModels exposes prefixed IDs plus aliases with inherited capabilities.
	cnResp, err := c.StaticModels(context.Background(), pluginapi.StaticModelRequest{})
	if err != nil {
		t.Fatal(err)
	}
	cnSet := modelIDSet(cnResp.Registrations[0].Models)
	if !cnSet["cn:deepseek-v4.1-flash"] {
		t.Error("CN static missing prefixed deepseek-v4.1-flash")
	}
	if !cnSet["cn:my-alias"] {
		t.Error("CN static missing prefixed alias cn:my-alias")
	}
	if cnSet["deepseek-v4.1-flash"] {
		t.Error("CN static must not expose unprefixed ID when prefix configured")
	}
	// Alias must inherit capabilities from upstream.
	var aliasInfo pluginapi.ModelInfo
	for _, m := range cnnModels(cnResp.Registrations[0].Models) {
		if m.ID == "cn:my-alias" {
			aliasInfo = m
		}
	}
	if aliasInfo.ID != "cn:my-alias" {
		t.Fatal("alias info not found")
	}
	if aliasInfo.ContextLength != 1048576 || aliasInfo.MaxCompletionTokens != 393216 {
		t.Errorf("alias capabilities not inherited: %+v", aliasInfo)
	}
	if aliasInfo.Thinking == nil || strings.Join(aliasInfo.Thinking.Levels, ",") != "minimal,low,medium,high,xhigh,max" {
		t.Errorf("alias thinking not inherited: %+v", aliasInfo.Thinking)
	}
	if !aliasInfo.UserDefined {
		t.Error("alias should be marked user-defined")
	}

	// Global registration unaffected by CN prefix/mapping.
	glSet := modelIDSet(cnResp.Registrations[1].Models)
	if !glSet["gpt-6-astra"] {
		t.Error("Global should remain unprefixed")
	}
	if glSet["cn:deepseek-v4.1-flash"] {
		t.Error("Global must not contain CN prefixed model")
	}

	// ResolveForRegion accepts prefixed, unprefixed, and alias requests within region.
	if got := mustResolve(t, c, region.RegionCN, "cn:deepseek-v4.1-flash"); got.UpstreamID != "deepseek-v4.1-flash" {
		t.Errorf("prefixed resolve UpstreamID = %q", got.UpstreamID)
	}
	if got := mustResolve(t, c, region.RegionCN, "deepseek-v4.1-flash"); got.UpstreamID != "deepseek-v4.1-flash" {
		t.Errorf("unprefixed resolve UpstreamID = %q", got.UpstreamID)
	}
	if got := mustResolve(t, c, region.RegionCN, "cn:my-alias"); got.UpstreamID != "deepseek-v4.1-flash" {
		t.Errorf("prefixed alias UpstreamID = %q", got.UpstreamID)
	}
	if got := mustResolve(t, c, region.RegionCN, "my-alias"); got.UpstreamID != "deepseek-v4.1-flash" {
		t.Errorf("unprefixed alias UpstreamID = %q", got.UpstreamID)
	}
	// Custom mapping allows an otherwise unknown upstream ID.
	if got := mustResolve(t, c, region.RegionCN, "custom-upstream"); got.UpstreamID != "deepseek-v4-pro" {
		t.Errorf("custom-upstream resolve = %+v", got)
	}

	// Global prefix + mapping.
	cfg = glCfg
	glResp, err := c.StaticModels(context.Background(), pluginapi.StaticModelRequest{})
	if err != nil {
		t.Fatal(err)
	}
	glMapped := modelIDSet(glResp.Registrations[1].Models)
	if !glMapped["global:gpt-6-astra"] || !glMapped["global:gpt-alias"] {
		t.Errorf("Global prefix/mapping not applied: %v", glMapped["global:gpt-6-astra"])
	}
	if got := mustResolve(t, c, region.RegionGlobal, "global:gpt-alias"); got.UpstreamID != "gpt-6-astra" {
		t.Errorf("global alias resolve = %+v", got)
	}
	if got := mustResolve(t, c, region.RegionGlobal, "global:gpt-6-astra"); got.UpstreamID != "gpt-6-astra" {
		t.Errorf("global prefixed resolve = %+v", got)
	}
	// Cross-region prefix rejection with configured prefixes.
	assertModelNotFound(t, c, region.RegionGlobal, "cn:glm-5.3")
	assertModelNotFound(t, c, region.RegionCN, "global:glm-5.3")
}

func cnnModels(models []pluginapi.ModelInfo) []pluginapi.ModelInfo { return models }

func TestStrictRegionFenceCrossRegionPrefixes(t *testing.T) {
	cfg := testConfig()
	c := New(nil, &fakeLogger{}, func() config.Config { return cfg })

	// legacy prefix cross-region rejection
	assertModelNotFound(t, c, region.RegionCN, "global:glm-5.3")
	assertModelNotFound(t, c, region.RegionCN, "global:gpt-6-astra")
	assertModelNotFound(t, c, region.RegionGlobal, "cn:glm-5.3")
	assertModelNotFound(t, c, region.RegionGlobal, "cn:deepseek-v4-pro")

	// configured prefix cross-region rejection
	custom := testConfig()
	custom.CNModelPrefix = "wcn/"
	custom.GlobalModelPrefix = "wgb/"
	c2 := New(nil, &fakeLogger{}, func() config.Config { return custom })
	assertModelNotFound(t, c2, region.RegionCN, "wgb/glm-5.3")
	assertModelNotFound(t, c2, region.RegionGlobal, "wcn/glm-5.3")
}

func TestStrictRegionFenceCrossRegionExclusiveModels(t *testing.T) {
	c := New(nil, &fakeLogger{}, func() config.Config { return testConfig() })

	// Global-exclusive models rejected on CN.
	assertModelNotFound(t, c, region.RegionCN, "gpt-6-astra")
	assertModelNotFound(t, c, region.RegionCN, "gpt-5.6-sol")
	assertModelNotFound(t, c, region.RegionCN, "hy4-preview-f")
	assertModelNotFound(t, c, region.RegionCN, "gemini-3.5-flash")
	assertModelNotFound(t, c, region.RegionCN, "fast-model")

	// CN-exclusive models rejected on Global.
	assertModelNotFound(t, c, region.RegionGlobal, "minimax-m3")
	assertModelNotFound(t, c, region.RegionGlobal, "deepseek-v4-pro")
	assertModelNotFound(t, c, region.RegionGlobal, "deepseek-v4-flash")
	assertModelNotFound(t, c, region.RegionGlobal, "hy4-preview")
	assertModelNotFound(t, c, region.RegionGlobal, "hy4-preview-x")
	assertModelNotFound(t, c, region.RegionGlobal, "kimi-k2.7")

	// Unknown/empty requests rejected strictly.
	assertModelNotFound(t, c, region.RegionCN, "")
	assertModelNotFound(t, c, region.RegionCN, "totally-unknown-model")
	assertModelNotFound(t, c, region.RegionGlobal, "totally-unknown-model")
}

func TestResolveForRegionSupportsLegacyOwnPrefix(t *testing.T) {
	c := New(nil, &fakeLogger{}, func() config.Config { return testConfig() })

	// Even with no configured prefix, legacy "<reg>:" own prefix resolves.
	if got := mustResolve(t, c, region.RegionCN, "cn:glm-5.3"); got.UpstreamID != "glm-5.3" {
		t.Errorf("cn:glm-5.3 -> %q", got.UpstreamID)
	}
	if got := mustResolve(t, c, region.RegionGlobal, "global:glm-5.3"); got.UpstreamID != "glm-5.3" {
		t.Errorf("global:glm-5.3 -> %q", got.UpstreamID)
	}
	// Case-insensitive resolution.
	if got := mustResolve(t, c, region.RegionCN, "DeepSeek-V4.1-Flash"); got.UpstreamID != "deepseek-v4.1-flash" {
		t.Errorf("case-insensitive resolve -> %q", got.UpstreamID)
	}
}

func TestModelsForAuthRejectsUnknownProviderAndMismatchedStorage(t *testing.T) {
	c := New(&fakeHTTPClient{}, &fakeLogger{}, func() config.Config { return testConfig() })

	if _, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{AuthProvider: "other"}); err == nil {
		t.Fatal("expected error for unsupported provider")
	}

	// CN provider with Global storage JSON must be rejected.
	_, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  []byte(`{"type":"workbuddy-global"}`),
	})
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("expected model_not_found 404 for mismatched storage, got %v", err)
	}

	// CN provider with legacy storage whose domain is workbuddy.ai must reject too.
	_, err = c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  []byte(`{"domain":"www.workbuddy.ai"}`),
	})
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("expected model_not_found 404 for mismatched domain, got %v", err)
	}
}

func TestEffortSpecPerRegion(t *testing.T) {
	c := New(nil, &fakeLogger{}, func() config.Config { return testConfig() })

	efforts, def := c.EffortSpec(region.RegionGlobal, "deepseek-v4.1-flash")
	if strings.Join(efforts, ",") != "high,max" || def != "high" {
		t.Errorf("Global EffortSpec deepseek-v4.1-flash = %v / %q", efforts, def)
	}
	efforts, def = c.EffortSpec(region.RegionCN, "deepseek-v4.1-flash")
	if strings.Join(efforts, ",") != "low,high,max" || def != "high" {
		t.Errorf("CN EffortSpec deepseek-v4.1-flash = %v / %q", efforts, def)
	}
	efforts, def = c.EffortSpec(region.RegionCN, "glm-5.1")
	if strings.Join(efforts, ",") != "medium" || def != "medium" {
		t.Errorf("CN EffortSpec glm-5.1 = %v / %q", efforts, def)
	}
	// Unknown model returns nil/empty.
	efforts, def = c.EffortSpec(region.RegionCN, "no-such-model")
	if len(efforts) != 0 || def != "" {
		t.Errorf("unknown EffortSpec = %v / %q", efforts, def)
	}
}

func TestExtendGlobalEffortsOrderingAndDedup(t *testing.T) {
	got := extendGlobalEfforts("deepseek-v4.1-flash", []string{"high"})
	if strings.Join(got, ",") != "high,max" {
		t.Fatalf("extend from [high] = %v", got)
	}
	got = extendGlobalEfforts("deepseek-v4.1-flash", []string{"max", "high", "max"})
	if strings.Join(got, ",") != "high,max" {
		t.Fatalf("extend dedup = %v", got)
	}
	got = extendGlobalEfforts("deepseek-v4.1-flash", nil)
	if strings.Join(got, ",") != "max" {
		t.Fatalf("extend from empty = %v", got)
	}
}

func TestOverlappingPrefixesResolveLongestOwnPrefix(t *testing.T) {
	cfg := testConfig()
	cfg.CNModelPrefix = "wb/"
	cfg.GlobalModelPrefix = "wb/global/"
	c := New(nil, &fakeLogger{}, func() config.Config { return cfg })

	got := mustResolve(t, c, region.RegionGlobal, "wb/global/gpt-5.5")
	if got.UpstreamID != "gpt-5.5" || got.ExternalID != "wb/global/gpt-5.5" {
		t.Fatalf("Global overlapping prefix resolve = %+v", got)
	}
	if cn := mustResolve(t, c, region.RegionCN, "wb/glm-5.3"); cn.UpstreamID != "glm-5.3" {
		t.Fatalf("CN overlapping prefix resolve = %+v", cn)
	}
	assertModelNotFound(t, c, region.RegionGlobal, "wb/glm-5.0")
	assertModelNotFound(t, c, region.RegionCN, "wb/global/gpt-5.5")
}

func TestMappingTargetCrossRegionRejected(t *testing.T) {
	cfg := testConfig()
	cfg.CNModelMapping = map[string]string{"cn-to-global": "gpt-6-astra"}
	c := New(nil, &fakeLogger{}, func() config.Config { return cfg })

	assertModelNotFound(t, c, region.RegionCN, "cn-to-global")
}

func TestModelsForAuthPreservesAccountDeviceToken(t *testing.T) {
	fc := &fakeHTTPClient{handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/v3/config") {
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"models":[{"id":"glm-5.3"}]}`)}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: 404}, nil
	}}
	cfg := testConfig()
	cfg.DeviceToken = ""
	c := New(fc, &fakeLogger{}, func() config.Config { return cfg })

	storage, _ := json.Marshal(map[string]any{
		"type":         "workbuddy-cn",
		"uid":          "u-device",
		"access_token": "tok-device",
		"device_token": "acct-device-token",
	})
	if _, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  storage,
	}); err != nil {
		t.Fatalf("ModelsForAuth: %v", err)
	}
	found := false
	for _, req := range fc.Requests() {
		if strings.HasSuffix(req.URL, "/v3/config") {
			found = true
			if got := req.Headers.Get("X-Device-Token"); got != "acct-device-token" {
				t.Fatalf("X-Device-Token = %q, want account device token", got)
			}
		}
	}
	if !found {
		t.Fatal("v3 config request not recorded")
	}
}

func TestEnterpriseModelHeadersPerRegion(t *testing.T) {
	cases := []struct {
		name       string
		provider   string
		storage    map[string]any
		wantEnt    string
		wantNoEnt  string
		wantDomain string
		wantNoDept string
	}{
		{
			name:       "cn enterprise",
			provider:   region.ProviderCN,
			storage:    map[string]any{"type": "workbuddy-cn", "access_token": "tok", "enterprise_id": "ent-9", "domain": "www.codebuddy.cn"},
			wantEnt:    "ent-9",
			wantDomain: "www.codebuddy.cn",
		},
		{
			name:       "cn personal",
			provider:   region.ProviderCN,
			storage:    map[string]any{"type": "workbuddy-cn", "access_token": "tok"},
			wantNoEnt:  "1",
			wantNoDept: "1",
		},
		{
			name:       "global",
			provider:   region.ProviderGlobal,
			storage:    map[string]any{"type": "workbuddy-global", "access_token": "tok", "enterprise_id": "ent-9", "domain": "www.codebuddy.cn"},
			wantNoEnt:  "1",
			wantDomain: "www.workbuddy.ai",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var entHeaders http.Header
			fc := &fakeHTTPClient{handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/enterprises/personal/models"):
					if entHeaders == nil {
						entHeaders = req.Headers.Clone()
					}
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"data":{"models":[{"id":"glm-5.3"}]}}`)}, nil
				case strings.HasSuffix(req.URL, "/v3/config"):
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"models":[{"id":"glm-5.3"}]}`)}, nil
				default:
					return pluginapi.HTTPResponse{StatusCode: 404}, nil
				}
			}}
			c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })
			storage, _ := json.Marshal(tc.storage)
			if _, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
				AuthProvider: tc.provider,
				StorageJSON:  storage,
			}); err != nil {
				t.Fatalf("ModelsForAuth: %v", err)
			}
			if entHeaders == nil {
				t.Fatal("enterprise endpoint not called")
			}
			if got := entHeaders.Get("X-Enterprise-Id"); got != tc.wantEnt {
				t.Errorf("X-Enterprise-Id = %q, want %q", got, tc.wantEnt)
			}
			if got := entHeaders.Get("X-No-Enterprise-Id"); got != tc.wantNoEnt {
				t.Errorf("X-No-Enterprise-Id = %q, want %q", got, tc.wantNoEnt)
			}
			if got := entHeaders.Get("X-Domain"); got != tc.wantDomain {
				t.Errorf("X-Domain = %q, want %q", got, tc.wantDomain)
			}
			if got := entHeaders.Get("X-No-Department-Info"); got != tc.wantNoDept {
				t.Errorf("X-No-Department-Info = %q, want %q", got, tc.wantNoDept)
			}
		})
	}
}

func TestInvalidateClearsCacheAndTriggersFreshDiscovery(t *testing.T) {
	var calls int32
	fc := &fakeHTTPClient{handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, "/v3/config") {
			n := atomic.AddInt32(&calls, 1)
			id := "glm-5.3"
			if n > 1 {
				id = "glm-5.2"
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"models":[{"id":"` + id + `"}]}`)}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: 404}, nil
	}}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })
	storage := []byte(`{"type":"workbuddy-cn","access_token":"tok"}`)

	resp, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  storage,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth: %v", err)
	}
	if !modelIDSet(resp.Models)["glm-5.3"] {
		t.Fatal("initial discovery missing glm-5.3")
	}
	// Cached call does not re-fetch.
	if _, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  storage,
	}); err != nil {
		t.Fatalf("ModelsForAuth cached: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("v3 calls = %d, want 1 while cached", got)
	}

	c.Invalidate()
	resp, err = c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  storage,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth after Invalidate: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("v3 calls = %d after Invalidate, want 2", got)
	}
	ids := modelIDSet(resp.Models)
	if !ids["glm-5.2"] || ids["glm-5.3"] {
		t.Fatalf("after Invalidate models = %v, want fresh glm-5.2 only", ids)
	}
}

func TestModelsForAuthAuthFailureDoesNotPoisonCache(t *testing.T) {
	fc := &fakeHTTPClient{handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(req.URL, "/v3/config"):
			if req.Headers.Get("Authorization") == "Bearer expired-token" {
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":401,"msg":"unauthorized"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"models":[{"id":"fresh-model"}]}`)}, nil
		case strings.Contains(req.URL, "/enterprises/personal/models"):
			if req.Headers.Get("Authorization") == "Bearer expired-token" {
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":401,"msg":"unauthorized"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		}
	}}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })

	expiredStorage := []byte(`{"type":"workbuddy-cn","access_token":"expired-token"}`)
	resp, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  expiredStorage,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth expired: %v", err)
	}
	if modelIDSet(resp.Models)["fresh-model"] {
		t.Fatal("expired credential should fall back to static models")
	}

	healthyStorage := []byte(`{"type":"workbuddy-cn","access_token":"healthy-token"}`)
	resp, err = c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  healthyStorage,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth healthy: %v", err)
	}
	if !modelIDSet(resp.Models)["fresh-model"] {
		t.Fatal("healthy account did not trigger fresh discovery after auth rejection was not cached")
	}
}

func TestModelsForAuthStaleOnErrorKeepsLastKnownGoodCatalog(t *testing.T) {
	var v3Calls int32
	var fail atomic.Bool
	fc := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if !strings.HasSuffix(req.URL, "/v3/config") {
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
			atomic.AddInt32(&v3Calls, 1)
			if fail.Load() {
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusTooManyRequests,
					Body:       []byte(`{"code":429,"msg":"rate limited"}`),
				}, nil
			}
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"models":[{"id":"dynamic-only-model","max_output_tokens":131072}]}`),
			}, nil
		},
	}
	c := New(fc, &fakeLogger{}, func() config.Config { return testConfig() })
	now := time.Unix(1_700_000_000, 0)
	c.SetClock(func() time.Time { return now })

	req := pluginapi.AuthModelRequest{AuthProvider: region.ProviderCN}

	// Initial discovery succeeds and is cached.
	resp, err := c.ModelsForAuth(context.Background(), req)
	if err != nil {
		t.Fatalf("ModelsForAuth initial: %v", err)
	}
	if !modelIDSet(resp.Models)["dynamic-only-model"] {
		t.Fatalf("initial discovery missing dynamic-only-model")
	}
	if got := atomic.LoadInt32(&v3Calls); got != 1 {
		t.Fatalf("v3 calls = %d after initial success, want 1", got)
	}

	// Advance past the 1h success TTL; upstream now returns HTTP 429.
	now = now.Add(cacheSuccessTTL + time.Minute)
	fail.Store(true)
	resp, err = c.ModelsForAuth(context.Background(), req)
	if err != nil {
		t.Fatalf("ModelsForAuth stale on 429: %v", err)
	}
	if !modelIDSet(resp.Models)["dynamic-only-model"] {
		t.Fatalf("stale-on-error dropped dynamic-only-model: %v", modelIDSet(resp.Models))
	}
	if got := atomic.LoadInt32(&v3Calls); got != 2 {
		t.Fatalf("v3 calls = %d after expired success refresh, want 2", got)
	}

	// Within the 5m failure cooldown, no re-fetch occurs and stale models stay.
	now = now.Add(4 * time.Minute)
	resp, err = c.ModelsForAuth(context.Background(), req)
	if err != nil {
		t.Fatalf("ModelsForAuth within cooldown: %v", err)
	}
	if !modelIDSet(resp.Models)["dynamic-only-model"] {
		t.Fatalf("within cooldown dropped dynamic-only-model: %v", modelIDSet(resp.Models))
	}
	if got := atomic.LoadInt32(&v3Calls); got != 2 {
		t.Fatalf("v3 calls = %d within failure cooldown, want 2", got)
	}

	// After the cooldown, discovery is retried.
	now = now.Add(2 * time.Minute)
	resp, err = c.ModelsForAuth(context.Background(), req)
	if err != nil {
		t.Fatalf("ModelsForAuth after cooldown: %v", err)
	}
	if !modelIDSet(resp.Models)["dynamic-only-model"] {
		t.Fatalf("after cooldown dropped dynamic-only-model: %v", modelIDSet(resp.Models))
	}
	if got := atomic.LoadInt32(&v3Calls); got != 3 {
		t.Fatalf("v3 calls = %d after failure cooldown, want 3", got)
	}
}
