package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// R3 P1-4: HTTP 200 malformed/truncated body containing revocation phrases MUST
// enter uncertain (safe 503), never mark permanent SessionRevoked, and block
// replay of the same RT during the uncertain window.
func TestR3RefreshMalformed2xxWithRevokedTextEntersUncertain(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		body string
	}{
		{"truncated_refresh_token_revoked", `{"code":0,"data":{"msg":"refresh token revoked"`},
		{"plain_text_invalid_grant", `<html>upstream proxy error: invalid_grant</html>`},
		{"truncated_offline_user_session", `not-json offline user session not found`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			client := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					calls.Add(1)
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body:       []byte(tc.body),
					}, nil
				},
			}
			p := New(client, &r2CaptureLogger{}, config.Default)
			p.SetClock(func() time.Time { return now })

			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				UID:          "uid-malformed-2xx-" + tc.name,
				AccessToken:  "at-1",
				RefreshToken: "rt-1",
				CNProfile:    region.CNProfileDesktop,
			}
			raw, _ := authstore.Marshal(cred)

			// 1st RefreshAuth -> 503 upstream_temporary (uncertain), NOT 401 revoked.
			_, err1 := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
				AuthID:       cred.FileName(),
				AuthProvider: region.ProviderCN,
				StorageJSON:  raw,
			})
			var pe *pluginabi.Error
			if !errors.As(err1, &pe) || pe.HTTPStatus != http.StatusServiceUnavailable || pe.Code != ErrorCodeUpstreamTemporary {
				t.Fatalf("1st RefreshAuth err = %#v, want 503 %s", err1, ErrorCodeUpstreamTemporary)
			}
			if p.IsSessionRevoked(cred) {
				t.Fatal("malformed 2xx must NEVER mark credential as permanently SessionRevoked")
			}
			if calls.Load() != 1 {
				t.Fatalf("1st RefreshAuth calls = %d, want 1", calls.Load())
			}

			// 2nd RefreshAuth with same RT within uncertain window -> blocked with 0 upstream calls!
			_, err2 := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
				AuthID:       cred.FileName(),
				AuthProvider: region.ProviderCN,
				StorageJSON:  raw,
			})
			if !errors.As(err2, &pe) || pe.HTTPStatus != http.StatusServiceUnavailable || pe.Code != ErrorCodeUpstreamTemporary {
				t.Fatalf("2nd RefreshAuth err = %#v, want 503 %s", err2, ErrorCodeUpstreamTemporary)
			}
			if calls.Load() != 1 {
				t.Fatalf("2nd call during uncertain window must make 0 upstream calls, total=%d", calls.Load())
			}
		})
	}
}

// R3 P1-4: Cross-region tok.Domain containing a synthetic secret must NEVER be
// echoed in PollLogin responses or logs.
func TestR3PollLoginCrossRegionDomainNeverEchoesSecretDomain(t *testing.T) {
	const secretDomain = "SYNTHETIC_SECRET_DOMAIN_9983.workbuddy.ai"
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	logger := &r2CaptureLogger{}
	client := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.Contains(req.URL, "/auth/state") {
				return jsonResp(200, envOK(map[string]any{"state": "st-domain-sec", "authUrl": "https://login.cn"})), nil
			}
			if strings.Contains(req.URL, "/auth/token") {
				return jsonResp(200, envOK(map[string]any{
					"accessToken":  "at-cross",
					"refreshToken": "rt-cross",
					"expiresIn":    3600,
					"domain":       secretDomain,
				})), nil
			}
			return jsonResp(500, "unexpected"), nil
		},
	}
	p := New(client, logger, config.Default)
	p.SetClock(func() time.Time { return now })

	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    start.State,
	})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusError {
		t.Fatalf("poll status = %q, want error", poll.Status)
	}
	if strings.Contains(poll.Message, "SYNTHETIC_SECRET_DOMAIN_9983") {
		t.Fatalf("PollLogin message echoed secret tok.Domain: %q", poll.Message)
	}
	for _, entry := range logger.entries {
		raw, _ := json.Marshal(entry)
		if strings.Contains(string(raw), "SYNTHETIC_SECRET_DOMAIN_9983") {
			t.Fatalf("PollLogin log echoed secret tok.Domain: %s", string(raw))
		}
	}
}

// R3 P1-4: Enterprise account refresh returning a generic same-region domain
// preserves the tenant-specific enterprise domain.
func TestR3RefreshPreservesEnterpriseDomainAgainstGenericSameRegionDomain(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	for _, genericDom := range []string{"www.workbuddy.cn", "www.codebuddy.cn"} {
		t.Run(genericDom, func(t *testing.T) {
			client := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body:       []byte(`{"code":0,"data":{"accessToken":"at-ent-new","refreshToken":"rt-ent-new","expiresIn":3600,"domain":"` + genericDom + `"}}`),
					}, nil
				},
			}
			p := New(client, &r2CaptureLogger{}, config.Default)
			p.SetClock(func() time.Time { return now })

			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				UID:          "uid-ent-preserve",
				EnterpriseID: "ent-acme-1",
				Domain:       "acme.workbuddy.cn",
				AccessToken:  "at-ent-old",
				RefreshToken: "rt-ent-old",
				CNProfile:    region.CNProfileDesktop,
			}
			updated, err := p.RefreshCredential(context.Background(), cred)
			if err != nil {
				t.Fatalf("RefreshCredential: %v", err)
			}
			if updated.Domain != "acme.workbuddy.cn" {
				t.Fatalf("enterprise domain overwritten by generic %q: got %q, want acme.workbuddy.cn", genericDom, updated.Domain)
			}
		})
	}
}

// R3 P1-3: RefreshAuth on a scheduler_auth auto-disabled credential sets
// ClearAutoDisabled so ToAuthData emits disabled=false, while a manually
// disabled credential preserves disabled=true and disabled_by=user.
func TestR3RefreshAuthAutoDisableClearVsManualDisablePreserve(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	client := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"code":0,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":3600}}`),
			}, nil
		},
	}
	p := New(client, &r2CaptureLogger{}, config.Default)
	p.SetClock(func() time.Time { return now })

	autoDisabled := authstore.Credential{
		Type:           region.ProviderCN,
		Realm:          string(region.RegionCN),
		UID:            "uid-auto-clear",
		AccessToken:    "at-old",
		RefreshToken:   "rt-auto-1",
		Disabled:       true,
		DisabledBy:     authstore.DisabledBySchedulerAuth,
		DisabledReason: "auto-disabled",
	}
	rawAuto, _ := authstore.Marshal(autoDisabled)
	respAuto, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthID:       autoDisabled.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawAuto,
	})
	if err != nil {
		t.Fatalf("RefreshAuth(autoDisabled): %v", err)
	}
	if respAuto.Auth.Disabled || respAuto.Auth.Metadata["disabled"] != false || respAuto.Auth.Metadata["disabled_by"] != "" {
		t.Fatalf("auto-disabled recovery did not emit explicit clear: Disabled=%v meta=%+v", respAuto.Auth.Disabled, respAuto.Auth.Metadata)
	}

	manualDisabled := authstore.Credential{
		Type:           region.ProviderCN,
		Realm:          string(region.RegionCN),
		UID:            "uid-manual-keep",
		AccessToken:    "at-old",
		RefreshToken:   "rt-manual-1",
		Disabled:       true,
		DisabledBy:     authstore.DisabledByUser,
		DisabledReason: "manual pause",
	}
	rawManual, _ := authstore.Marshal(manualDisabled)
	respManual, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthID:       manualDisabled.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawManual,
	})
	if err != nil {
		t.Fatalf("RefreshAuth(manualDisabled): %v", err)
	}
	if !respManual.Auth.Disabled || respManual.Auth.Metadata["disabled"] != true || respManual.Auth.Metadata["disabled_by"] != authstore.DisabledByUser {
		t.Fatalf("manual disable not preserved on RefreshAuth: Disabled=%v meta=%+v", respManual.Auth.Disabled, respManual.Auth.Metadata)
	}
}
