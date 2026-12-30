package models

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type captureCatalogLogger struct {
	entries []struct {
		level  string
		msg    string
		fields map[string]any
	}
}

func (l *captureCatalogLogger) Log(_ context.Context, level, msg string, fields map[string]any) {
	cp := make(map[string]any, len(fields))
	for k, v := range fields {
		cp[k] = v
	}
	l.entries = append(l.entries, struct {
		level  string
		msg    string
		fields map[string]any
	}{level: level, msg: msg, fields: cp})
}

func TestV3ConfigFlexReasoningAndCamelCaseFields(t *testing.T) {
	payload := `{
		"data": {
			"models": [
				{
					"id": "model-bool-true",
					"reasoning": true,
					"maxInputTokens": 200000,
					"maxOutputTokens": 64000,
					"supportsImages": true
				},
				{
					"modelId": "model-obj-camel",
					"contextWindow": {
						"defaultLength": 256000,
						"supportedLengths": [128000, 1000000, 512000]
					},
					"maxInputTokens": 128000,
					"maxOutputTokens": 128000,
					"reasoning": {
						"supported": true,
						"defaultEffort": "high",
						"supportedEfforts": ["high", "max"],
						"canDisableThinking": false,
						"unknownFutureObject": {"nested": [1, 2, 3]}
					},
					"inputModalities": ["text", "image"]
				},
				{
					"id": "model-obj-snake",
					"contextWindow": 500000,
					"reasoning": {
						"enabled": true,
						"default_effort": "medium",
						"levels": ["low", "medium", "high"]
					}
				},
				{
					"id": "model-obj-disabled",
					"reasoning": {
						"supported": false,
						"effort": "low"
					}
				},
				{
					"id": "model-camel-top",
					"supportsReasoning": true,
					"supportedReasoningEfforts": ["low", "high"],
					"defaultReasoningEffort": "high",
					"reasoning": "unexpected-string-ignored"
				}
			]
		}
	}`

	models, err := parseV3Config([]byte(payload))
	if err != nil {
		t.Fatalf("parseV3Config failed on polymorphic reasoning/camelCase: %v", err)
	}
	byID := make(map[string]remoteModel, len(models))
	for _, m := range models {
		byID[m.ID] = m
	}

	m1, ok := byID["model-bool-true"]
	if !ok || !m1.SupportsReasoning || m1.ContextLength != 200000 || m1.MaxOutputTokens != 64000 || !m1.InputImage {
		t.Fatalf("model-bool-true mismatch: %+v", m1)
	}

	m2, ok := byID["model-obj-camel"]
	if !ok {
		t.Fatal("model-obj-camel (from modelId fallback) missing")
	}
	if m2.ContextLength != 1000000 {
		t.Fatalf("contextWindow max supportedLength must win: got %d, want 1000000", m2.ContextLength)
	}
	if m2.MaxOutputTokens != 128000 || !m2.SupportsReasoning || !m2.InputImage || m2.DefaultEffort != "high" {
		t.Fatalf("model-obj-camel metadata mismatch: %+v", m2)
	}
	if strings.Join(m2.SupportedEfforts, ",") != "high,max" {
		t.Fatalf("model-obj-camel efforts = %v, want [high max]", m2.SupportedEfforts)
	}

	m3, ok := byID["model-obj-snake"]
	if !ok || m3.ContextLength != 500000 || !m3.SupportsReasoning || m3.DefaultEffort != "medium" || strings.Join(m3.SupportedEfforts, ",") != "low,medium,high" {
		t.Fatalf("model-obj-snake mismatch: %+v", m3)
	}

	m4, ok := byID["model-obj-disabled"]
	if !ok || m4.SupportsReasoning {
		t.Fatalf("model-obj-disabled should have SupportsReasoning=false, got %+v", m4)
	}

	m5, ok := byID["model-camel-top"]
	if !ok || !m5.SupportsReasoning || m5.DefaultEffort != "high" || strings.Join(m5.SupportedEfforts, ",") != "low,high" {
		t.Fatalf("model-camel-top mismatch: %+v", m5)
	}
}

func TestV3ConfigProductFeaturesConfigMergePreservesPrimaryMetadata(t *testing.T) {
	payload := `{
		"data": {
			"models": [
				{
					"id": "deepseek-v4.1-flash-sg",
					"maxInputTokens": 1000000,
					"maxOutputTokens": 128000,
					"reasoning": {"supported": true, "defaultEffort": "high", "supportedEfforts": ["high"]},
					"supportsImages": true
				}
			],
			"productFeaturesConfig": {
				"ModelTrialBanner": {
					"banners": [
						{"modelId": "deepseek-v4.1-flash-sg"},
						{"modelId": "new-banner-model"}
					]
				},
				"ModelRateLimitCap": {
					"lines": [
						{"paidId": "deepseek-v4.1-flash-sg"},
						{"paidId": "new-paid-cap-model"}
					]
				}
			}
		}
	}`

	models, err := parseV3Config([]byte(payload))
	if err != nil {
		t.Fatalf("parseV3Config error: %v", err)
	}
	byID := make(map[string]remoteModel, len(models))
	for _, m := range models {
		byID[m.ID] = m
	}

	sg, ok := byID["deepseek-v4.1-flash-sg"]
	if !ok {
		t.Fatal("deepseek-v4.1-flash-sg missing")
	}
	// Primary data.models[] metadata must be preserved on duplicate IDs.
	if sg.ContextLength != 1000000 || sg.MaxOutputTokens != 128000 || !sg.InputImage || !sg.SupportsReasoning || sg.DefaultEffort != "high" {
		t.Fatalf("primary metadata clobbered: %+v", sg)
	}
	if _, ok := byID["new-banner-model"]; !ok {
		t.Fatal("ModelTrialBanner.banners[].modelId not merged")
	}
	if _, ok := byID["new-paid-cap-model"]; !ok {
		t.Fatal("ModelRateLimitCap.lines[].paidId not merged")
	}
}

func TestV3ConfigAndEnterpriseModelsStructuredWarnLogs(t *testing.T) {
	const secretToken = "SYNTHETIC_CATALOG_TOKEN_7788"
	const secretBody = "SYNTHETIC_BODY_SECRET_9900"

	t.Run("decode_failure_logs_warn_without_secrets", func(t *testing.T) {
		var requestedURLs []string
		fc := &fakeHTTPClient{
			handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				requestedURLs = append(requestedURLs, req.URL)
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte("{malformed json " + secretBody),
				}, nil
			},
		}
		logger := &captureCatalogLogger{}
		c := New(fc, logger, func() config.Config { return testConfig() })

		_, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
			AuthProvider: region.ProviderGlobal,
			StorageJSON:  []byte(`{"type":"workbuddy-global","access_token":"` + secretToken + `"}`),
		})
		if err != nil {
			t.Fatalf("ModelsForAuth failed: %v", err)
		}

		for _, u := range requestedURLs {
			if strings.Contains(u, "/v2/enterprises/personal/models") {
				t.Fatalf("Global discovery must not probe /v2/enterprises/personal/models: %v", requestedURLs)
			}
		}

		var sawV3Warn, sawEntWarn bool
		for _, e := range logger.entries {
			if e.level != "warn" {
				continue
			}
			for k, v := range e.fields {
				s := strings.TrimSpace(strings.ToLower(k))
				if strings.Contains(s, "token") || strings.Contains(s, "header") || strings.Contains(s, "body") && s != "body_len" {
					t.Fatalf("unexpected sensitive field %q in warn log: %+v", k, e.fields)
				}
				if vs, ok := v.(string); ok {
					if strings.Contains(vs, secretToken) || strings.Contains(vs, secretBody) {
						t.Fatalf("warn log field %q leaked secret: %q", k, vs)
					}
				}
			}
			if strings.Contains(e.msg, "v3 config decode failed") {
				sawV3Warn = true
				for _, reqKey := range []string{"region", "url", "status", "body_len", "error"} {
					if _, ok := e.fields[reqKey]; !ok {
						t.Fatalf("v3 warn log missing %q: %+v", reqKey, e.fields)
					}
				}
			}
			if strings.Contains(e.msg, "enterprise models decode failed") {
				sawEntWarn = true
				for _, reqKey := range []string{"region", "url", "status", "body_len", "error"} {
					if _, ok := e.fields[reqKey]; !ok {
						t.Fatalf("enterprise warn log missing %q: %+v", reqKey, e.fields)
					}
				}
			}
		}
		if !sawV3Warn || !sawEntWarn {
			t.Fatalf("expected both v3 and enterprise decode warn logs, got v3=%v ent=%v entries=%+v", sawV3Warn, sawEntWarn, logger.entries)
		}
	})

	t.Run("empty_parse_logs_warn", func(t *testing.T) {
		fc := &fakeHTTPClient{
			handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"data":{"models":[]}}`),
				}, nil
			},
		}
		logger := &captureCatalogLogger{}
		c := New(fc, logger, func() config.Config { return testConfig() })

		_, err := c.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
			AuthProvider: region.ProviderGlobal,
			StorageJSON:  []byte(`{"type":"workbuddy-global","access_token":"tok"}`),
		})
		if err != nil {
			t.Fatalf("ModelsForAuth failed: %v", err)
		}
		var sawV3Empty, sawEntEmpty bool
		for _, e := range logger.entries {
			if e.level == "warn" && strings.Contains(e.msg, "v3 config parsed zero models") {
				sawV3Empty = true
			}
			if e.level == "warn" && strings.Contains(e.msg, "enterprise models parsed zero models") {
				sawEntEmpty = true
			}
		}
		if !sawV3Empty || !sawEntEmpty {
			t.Fatalf("expected zero-models warn logs, got v3=%v ent=%v entries=%+v", sawV3Empty, sawEntEmpty, logger.entries)
		}
	})
}

func TestDeepSeekV41FlashSGStaticLimitsEffortsAndRegionFence(t *testing.T) {
	c := New(nil, nil, func() config.Config { return testConfig() })

	// 1. Static catalog exposes deepseek-v4.1-flash-sg on Global with 1M / 128K / image input / [high,max].
	staticResp, err := c.StaticModels(context.Background(), pluginapi.StaticModelRequest{})
	if err != nil {
		t.Fatalf("StaticModels: %v", err)
	}
	var sgInfo pluginapi.ModelInfo
	foundGlobal := false
	foundCN := false
	for _, regModels := range staticResp.Registrations {
		for _, m := range regModels.Models {
			if m.ID == "deepseek-v4.1-flash-sg" {
				if regModels.Provider == region.ProviderGlobal {
					foundGlobal = true
					sgInfo = m
				} else if regModels.Provider == region.ProviderCN {
					foundCN = true
				}
			}
		}
	}
	if !foundGlobal {
		t.Fatal("deepseek-v4.1-flash-sg missing from Global static models")
	}
	if foundCN {
		t.Fatal("deepseek-v4.1-flash-sg must NOT appear in CN static models")
	}
	if sgInfo.ContextLength != 1000000 || sgInfo.MaxCompletionTokens != 128000 {
		t.Fatalf("deepseek-v4.1-flash-sg limits = (%d, %d), want (1000000, 128000)", sgInfo.ContextLength, sgInfo.MaxCompletionTokens)
	}
	if strings.Join(sgInfo.SupportedInputModalities, ",") != "text,image" {
		t.Fatalf("deepseek-v4.1-flash-sg modalities = %v, want [text image]", sgInfo.SupportedInputModalities)
	}

	// 2. EffortSpec & extendGlobalEfforts.
	efforts, def := c.EffortSpec(region.RegionGlobal, "deepseek-v4.1-flash-sg")
	if strings.Join(efforts, ",") != "high,max" || def != "high" {
		t.Fatalf("Global EffortSpec(deepseek-v4.1-flash-sg) = %v / %q, want [high max] / high", efforts, def)
	}
	if got := extendGlobalEfforts("deepseek-v4.1-flash-sg", []string{"high"}); strings.Join(got, ",") != "high,max" {
		t.Fatalf("extendGlobalEfforts(deepseek-v4.1-flash-sg, [high]) = %v, want [high max]", got)
	}
	if got := extendGlobalEfforts("deepseek-v4.1-flash-sg", []string{"max", "high", "low"}); strings.Join(got, ",") != "low,high,max" {
		t.Fatalf("extendGlobalEfforts canonical order failed: %v", got)
	}

	// 3. Region fence allows Global and rejects CN.
	resolved, err := c.ResolveForRegion(region.RegionGlobal, "deepseek-v4.1-flash-sg")
	if err != nil {
		t.Fatalf("Global ResolveForRegion(deepseek-v4.1-flash-sg) failed: %v", err)
	}
	if resolved.UpstreamID != "deepseek-v4.1-flash-sg" || strings.Join(resolved.SupportedEfforts, ",") != "high,max" || resolved.DefaultEffort != "high" {
		t.Fatalf("unexpected Global resolution: %+v", resolved)
	}
	if _, err := c.ResolveForRegion(region.RegionCN, "deepseek-v4.1-flash-sg"); err == nil {
		t.Fatal("CN region fence MUST reject Global-only deepseek-v4.1-flash-sg")
	}
}
