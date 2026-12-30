package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type captureLogEntry struct {
	level  string
	msg    string
	fields map[string]any
}

type captureLogger struct {
	entries []captureLogEntry
}

func (l *captureLogger) Log(_ context.Context, level, msg string, fields map[string]any) {
	cp := make(map[string]any, len(fields))
	for k, v := range fields {
		cp[k] = v
	}
	l.entries = append(l.entries, captureLogEntry{level: level, msg: msg, fields: cp})
}

func TestExecutorAuth401MappingAndPriorityRegression(t *testing.T) {
	// 1. Priority regression: 14018, 6004, 11128 must still beat HTTP 401.
	eQuota, _ := ClassifyHTTPError(http.StatusUnauthorized, nil, []byte(`{"code":14018,"msg":"insufficient credit"}`))
	if eQuota.Code != pluginabi.ErrorCodeCredentialQuota || !eQuota.CredentialScoped {
		t.Fatalf("14018 under 401 got %+v, want credential_quota", eQuota)
	}
	eRate, _ := ClassifyHTTPError(http.StatusUnauthorized, nil, []byte(`{"code":6004,"msg":"frequency limit"}`))
	if eRate.Code != pluginabi.ErrorCodeTransientRateLimit || eRate.CredentialScoped {
		t.Fatalf("6004 under 401 got %+v, want transient_rate_limit", eRate)
	}
	_, isChannel := ClassifyHTTPError(http.StatusUnauthorized, nil, []byte(`{"code":11128,"msg":"channel check failed"}`))
	if !isChannel {
		t.Fatal("11128 under 401 must retain isChannelCheck=true")
	}

	// 2. TokenRejected401 -> 401 authentication_error CredentialScoped: true.
	eTok, _ := ClassifyHTTPError(http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":401,"msg":"token expired"}`))
	if eTok.HTTPStatus != http.StatusUnauthorized || eTok.Code != "authentication_error" || !eTok.CredentialScoped {
		t.Fatalf("TokenRejected401 got %+v", eTok)
	}

	// 3. HTTP 401 + HTML + WWW-Authenticate Session has been revoked => SessionRevoked (NOT bare HTML).
	eRevoked, _ := ClassifyHTTPError(
		http.StatusUnauthorized,
		http.Header{
			"Content-Type":     []string{"text/html"},
			"WWW-Authenticate": []string{`Bearer error="invalid_token", error_description="Session has been revoked"`},
		},
		[]byte(`<html><title>401</title><center>openresty</center></html>`),
	)
	if eRevoked.HTTPStatus != http.StatusUnauthorized || eRevoked.Code != ErrorCodeTerminalUnauthorized || !eRevoked.CredentialScoped || !strings.Contains(strings.ToLower(eRevoked.Message), "revoked") {
		t.Fatalf("HTML+revoked challenge got %+v, want SessionRevoked terminal_unauthorized", eRevoked)
	}

	// 4. Bare APISIX/OpenResty GatewayHTML401 -> request_scoped + CredentialScoped: false.
	eHTML, _ := ClassifyHTTPError(
		http.StatusUnauthorized,
		http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		[]byte(`<html><head><title>401 Authorization Required</title></head><body><center>openresty</center></body></html>`),
	)
	if eHTML.HTTPStatus != http.StatusUnauthorized || eHTML.Code != pluginabi.ErrorCodeRequestScoped || eHTML.CredentialScoped {
		t.Fatalf("bare GatewayHTML401 got %+v, want request_scoped CredentialScoped=false", eHTML)
	}
}

func TestExecutorZeroSecretLeakageInErrorsAndLogs(t *testing.T) {
	const secretAT = "SYNTHETIC_SECRET_AT_9981"
	const secretRT = "SYNTHETIC_SECRET_RT_9982"

	cases := []struct {
		name     string
		headers  http.Header
		body     string
		wantCode string
		wantCred bool
	}{
		{
			name: "token_rejected",
			headers: http.Header{
				"Content-Type":     []string{"application/json"},
				"WWW-Authenticate": []string{`Bearer error="invalid_token", secret="` + secretAT + `"`},
			},
			body:     `{"code":401,"msg":"bad token ` + secretAT + ` ` + secretRT + `"}`,
			wantCode: "authentication_error",
			wantCred: true,
		},
		{
			name: "session_revoked_html_challenge",
			headers: http.Header{
				"Content-Type":     []string{"text/html"},
				"WWW-Authenticate": []string{`Bearer error="invalid_token", error_description="Session has been revoked ` + secretRT + `"`},
			},
			body:     `<html>openresty ` + secretAT + `</html>`,
			wantCode: ErrorCodeTerminalUnauthorized,
			wantCred: true,
		},
		{
			name: "gateway_html",
			headers: http.Header{
				"Content-Type": []string{"text/html"},
			},
			body:     `<html>apisix gateway ` + secretAT + ` ` + secretRT + `</html>`,
			wantCode: pluginabi.ErrorCodeRequestScoped,
			wantCred: false,
		},
	}

	allowedKeys := map[string]bool{
		"http_status": true, "upstream_code": true, "auth_error_kind": true,
		"challenge_kind": true, "body_len": true, "target_host": true,
		"endpoint_path": true, "region": true, "cn_profile": true,
		"uid_masked": true, "rt_fp12": true, "at_fp12": true,
	}

	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		AccessToken:  secretAT,
		RefreshToken: secretRT,
		UID:          "u998",
		CNProfile:    region.CNProfileDesktop,
	}
	credJSON, _ := authstore.Marshal(cred)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logger := &captureLogger{}
			client := &fakeHTTP{
				do: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusUnauthorized,
						Headers:    tc.headers,
						Body:       []byte(tc.body),
					}, nil
				},
			}
			cfg := config.Default()
			ex := New(client, nil, &fakeResolver{}, logger, func() config.Config { return cfg })

			_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
				AuthProvider: region.ProviderCN,
				Model:        "deepseek-v3-2-volc",
				Payload:      []byte(`{"model":"deepseek-v3-2-volc","messages":[{"role":"user","content":"hi"}]}`),
				StorageJSON:  credJSON,
			})
			var abiErr *pluginabi.Error
			if !errors.As(err, &abiErr) {
				t.Fatalf("expected *pluginabi.Error, got %T: %v", err, err)
			}
			if abiErr.Code != tc.wantCode || abiErr.CredentialScoped != tc.wantCred {
				t.Fatalf("abiErr = %+v, want code=%q credScoped=%v", abiErr, tc.wantCode, tc.wantCred)
			}
			if strings.Contains(abiErr.Message, secretAT) || strings.Contains(abiErr.Message, secretRT) {
				t.Fatalf("abiErr.Message leaked secret: %q", abiErr.Message)
			}
			if len(logger.entries) == 0 {
				t.Fatal("expected diagnostic 401 log entry")
			}
			for _, entry := range logger.entries {
				raw, _ := json.Marshal(entry.fields)
				if strings.Contains(string(raw), secretAT) || strings.Contains(string(raw), secretRT) || strings.Contains(string(raw), `"u998"`) {
					t.Fatalf("log leaked secret or raw UID: %s", string(raw))
				}
				for k := range entry.fields {
					if !allowedKeys[k] {
						t.Fatalf("non-whitelist log key %q in %+v", k, entry.fields)
					}
				}
			}
		})
	}
}

func TestExecutorCNProfileRoutingAndGlobalFreeze(t *testing.T) {
	// 1. CN desktop: strictly https://www.workbuddy.cn/v2/chat/completions, NO fallback to /console,
	// enterprise domain stays in header only (never target URL).
	var seenReqs []pluginapi.HTTPRequest
	client := &fakeHTTP{
		do: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			seenReqs = append(seenReqs, req)
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusBadRequest,
				Body:       []byte(`{"code":11128,"msg":"channel check"}`),
			}, nil
		},
	}
	cfg := config.Default()
	cfg.CNProfile = region.CNProfileLegacy // global config is legacy, but credential is bound to desktop!
	ex := New(client, nil, &fakeResolver{}, nil, func() config.Config { return cfg })

	deskCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		AccessToken:  "desk-at",
		RefreshToken: "desk-rt",
		UID:          "uid-desk",
		EnterpriseID: "ent-42",
		Domain:       "ent.internal.example",
		CNProfile:    region.CNProfileDesktop,
	}
	deskJSON, _ := authstore.Marshal(deskCred)
	_, _ = ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v3-2-volc",
		Payload:      []byte(`{"model":"deepseek-v3-2-volc","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  deskJSON,
	})
	if len(seenReqs) != 1 {
		t.Fatalf("desktop profile must NOT fall back to /console/chat/completions; got %d requests", len(seenReqs))
	}
	if seenReqs[0].URL != "https://www.workbuddy.cn/v2/chat/completions" {
		t.Fatalf("desktop URL = %q, want https://www.workbuddy.cn/v2/chat/completions", seenReqs[0].URL)
	}
	if seenReqs[0].Headers.Get("X-Domain") != "ent.internal.example" || seenReqs[0].Headers.Get("X-Enterprise-Id") != "ent-42" {
		t.Fatalf("desktop enterprise headers mismatch: %v", seenReqs[0].Headers)
	}
	if seenReqs[0].Headers.Get("Origin") != "" || seenReqs[0].Headers.Get("Referer") != "" || seenReqs[0].Headers.Get("X-Machine-ID") != "" {
		t.Fatalf("desktop forbidden headers present: %v", seenReqs[0].Headers)
	}

	// 2. Global remains frozen on https://www.workbuddy.ai even when cfg.CNProfile == "desktop".
	seenReqs = nil
	cfg.CNProfile = region.CNProfileDesktop
	glCred := authstore.Credential{
		Type:         region.ProviderGlobal,
		Realm:        string(region.RegionGlobal),
		AccessToken:  "gl-at",
		RefreshToken: "gl-rt",
		UID:          "uid-gl",
	}
	glJSON, _ := authstore.Marshal(glCred)
	client.do = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		seenReqs = append(seenReqs, req)
		return pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       []byte("data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"),
		}, nil
	}
	_, err := ex.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderGlobal,
		Model:        "claude-sonnet-4-6",
		Payload:      []byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:  glJSON,
	})
	if err != nil {
		t.Fatalf("Global Execute error: %v", err)
	}
	if len(seenReqs) != 1 || seenReqs[0].URL != "https://www.workbuddy.ai/v2/chat/completions" {
		t.Fatalf("Global request URL drifted: %+v", seenReqs)
	}
	if seenReqs[0].Headers.Get("User-Agent") != "WorkBuddy AI/5.11.3" {
		t.Fatalf("Global UA drifted: %q", seenReqs[0].Headers.Get("User-Agent"))
	}
}
