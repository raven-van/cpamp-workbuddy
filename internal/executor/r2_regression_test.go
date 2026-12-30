package executor

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// P1-7: HTTP 401 enforces strict whitelist (only JSON codes 11128/14018/6004
// override 3-state 401) and NEVER leaks raw upstream body or synthetic secrets.
func TestClassify401StrictWhitelistAndZeroSecretLeakage(t *testing.T) {
	const (
		secretAT = "SYNTHETIC_SECRET_AT_9981"
		secretRT = "SYNTHETIC_SECRET_RT_9982"
	)

	cases := []struct {
		name           string
		headers        http.Header
		body           string
		wantCode       string
		wantStatus     int
		wantCredScoped bool
		wantIsChannel  bool
	}{
		{
			name:           "401_freetext_quota_exceeded_not_misclassified",
			body:           `{"msg":"quota exceeded ` + secretAT + `"}`,
			wantCode:       "authentication_error",
			wantStatus:     http.StatusUnauthorized,
			wantCredScoped: true,
		},
		{
			name:           "401_freetext_official_client_not_misclassified",
			body:           `{"msg":"please use official client ` + secretAT + `"}`,
			wantCode:       "authentication_error",
			wantStatus:     http.StatusUnauthorized,
			wantCredScoped: true,
		},
		{
			name:           "401_freetext_frequency_limit_not_misclassified",
			body:           `{"msg":"frequency limit hit ` + secretRT + `"}`,
			wantCode:       "authentication_error",
			wantStatus:     http.StatusUnauthorized,
			wantCredScoped: true,
		},
		{
			name:           "401_json_code_11128_keeps_channel_fallback_without_secret",
			body:           `{"code":11128,"msg":"channel check failed ` + secretAT + `"}`,
			wantCode:       "channel_check_failed",
			wantStatus:     http.StatusBadGateway,
			wantCredScoped: false,
			wantIsChannel:  true,
		},
		{
			name:           "401_json_code_14018_keeps_quota_without_secret",
			body:           `{"error":{"data":{"code":14018,"msg":"credits exhausted ` + secretAT + `"}}}`,
			wantCode:       pluginabi.ErrorCodeCredentialQuota,
			wantStatus:     http.StatusTooManyRequests,
			wantCredScoped: true,
		},
		{
			name:           "401_json_code_6004_keeps_ratelimit_without_secret",
			body:           `{"code":6004,"msg":"rate limited ` + secretRT + `"}`,
			wantCode:       pluginabi.ErrorCodeTransientRateLimit,
			wantStatus:     http.StatusTooManyRequests,
			wantCredScoped: false,
		},
		{
			name:           "401_session_revoked_12153_without_secret",
			body:           `{"code":12153,"msg":"revoked ` + secretRT + `"}`,
			wantCode:       ErrorCodeTerminalUnauthorized,
			wantStatus:     http.StatusUnauthorized,
			wantCredScoped: true,
		},
		{
			name:           "401_html_gateway_without_secret",
			headers:        http.Header{"Content-Type": []string{"text/html"}},
			body:           `<html><body>401 Unauthorized ` + secretAT + `</body></html>`,
			wantCode:       pluginabi.ErrorCodeRequestScoped,
			wantStatus:     http.StatusUnauthorized,
			wantCredScoped: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pe, isChannel := classifyHTTPError(http.StatusUnauthorized, tc.headers, []byte(tc.body))
			if pe == nil {
				t.Fatal("expected non-nil pluginabi.Error")
			}
			if pe.Code != tc.wantCode || pe.HTTPStatus != tc.wantStatus || pe.CredentialScoped != tc.wantCredScoped || isChannel != tc.wantIsChannel {
				t.Fatalf("got code=%q status=%d credScoped=%v isChannel=%v, want code=%q status=%d credScoped=%v isChannel=%v",
					pe.Code, pe.HTTPStatus, pe.CredentialScoped, isChannel,
					tc.wantCode, tc.wantStatus, tc.wantCredScoped, tc.wantIsChannel)
			}
			if strings.Contains(pe.Message, secretAT) || strings.Contains(pe.Message, secretRT) {
				t.Fatalf("ABI error message leaked synthetic secret: %q", pe.Message)
			}
		})
	}
}

// P1-9: Generic HttpRequest RPC isolates CN Desktop credentials strictly to www.workbuddy.cn.
func TestHttpRequestDesktopDomainIsolation(t *testing.T) {
	var upstreamCalls int
	httpClient := &fakeHTTP{
		do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			upstreamCalls++
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"code":0}`),
			}, nil
		},
	}
	exec := New(httpClient, &fakeBridge{}, &fakeResolver{}, nopLogger{}, config.Default)

	desktopCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-desktop-http",
		AccessToken:  "at-desktop",
		RefreshToken: "rt-desktop",
		CNProfile:    region.CNProfileDesktop,
	}
	raw, err := authstore.Marshal(desktopCred)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// Allowed: www.workbuddy.cn
	resp, err := exec.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  raw,
		Method:       http.MethodGet,
		URL:          "https://www.workbuddy.cn/v2/billing/meter/user/package",
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Desktop HttpRequest to www.workbuddy.cn failed: resp=%+v err=%v", resp, err)
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstreamCalls = %d, want 1", upstreamCalls)
	}

	// Rejected: legacy CN hosts copilot.tencent.com and www.codebuddy.cn
	for _, forbiddenURL := range []string{
		"https://copilot.tencent.com/v2/chat/completions",
		"https://www.codebuddy.cn/v2/billing/meter/user/package",
	} {
		_, err := exec.HttpRequest(context.Background(), pluginapi.ExecutorHTTPRequest{
			AuthProvider: region.ProviderCN,
			StorageJSON:  raw,
			Method:       http.MethodGet,
			URL:          forbiddenURL,
		})
		var pe *pluginabi.Error
		if !errors.As(err, &pe) || pe.HTTPStatus != http.StatusForbidden {
			t.Fatalf("Desktop HttpRequest to %s = %#v, want 403 forbidden", forbiddenURL, err)
		}
	}
	if upstreamCalls != 1 {
		t.Fatalf("forbidden URLs must not reach upstream, calls=%d", upstreamCalls)
	}
}
