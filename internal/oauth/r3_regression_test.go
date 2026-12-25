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

// simulateRealCPARefreshPipeline mirrors real CPA v8.1.37:
//
//	RefreshAuth -> preserveAuthDisabledState (auth_provider.go:1151-1158)
//	  -> MergeRefreshedAuth -> FileTokenStore.Save (auth.Disabled authoritative)
func simulateRealCPARefreshPipeline(t *testing.T, existingRaw []byte, resp pluginapi.AuthRefreshResponse) (bool, map[string]any, []byte) {
	t.Helper()
	var existing map[string]any
	if err := json.Unmarshal(existingRaw, &existing); err != nil {
		t.Fatalf("unmarshal existing: %v", err)
	}
	existingDisabled, _ := existing["disabled"].(bool)

	dataDisabled := resp.Auth.Disabled
	dataMeta := make(map[string]any, len(resp.Auth.Metadata)+len(existing))
	for k, v := range resp.Auth.Metadata {
		dataMeta[k] = v
	}
	// Real CPA v8.1.37 preserveAuthDisabledState (auth_provider.go:1151-1158):
	// if the existing auth record was disabled, force data.Disabled = true and
	// data.Metadata["disabled"] = true.
	if existingDisabled {
		dataDisabled = true
		dataMeta["disabled"] = true
	}
	// MergeRefreshedAuth preserves non-token existing metadata keys not emitted by RefreshAuth.
	for k, v := range existing {
		if _, exists := dataMeta[k]; !exists {
			dataMeta[k] = v
		}
	}
	// FileTokenStore.Save stamps auth.Metadata["disabled"] = auth.Disabled.
	dataMeta["disabled"] = dataDisabled

	var storage map[string]any
	if err := json.Unmarshal(resp.Auth.StorageJSON, &storage); err != nil {
		t.Fatalf("unmarshal StorageJSON: %v", err)
	}
	for k, v := range dataMeta {
		storage[k] = v
	}
	diskBytes, err := json.Marshal(storage)
	if err != nil {
		t.Fatalf("marshal merged storage: %v", err)
	}
	return dataDisabled, dataMeta, diskBytes
}

// R4 P1-3 (aligning with real CPA v8.1.37 preserveAuthDisabledState):
//  1. Auto-disabled (disabled_by="scheduler_auth") refreshed via CPA RefreshAuth
//     MUST retain disabled=true AND disabled_by="scheduler_auth" (never stripped
//     into a fake manual disable).
//  2. Manually disabled (with or without disabled_by) is preserved.
//  3. Normal enabled credentials omit disabled/disabled_by/disabled_reason in
//     Metadata so CPA preserves any concurrent manual disable.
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

	t.Run("auto_disabled_preserves_scheduler_auth_provenance_under_cpa_refresh", func(t *testing.T) {
		autoDisabled := authstore.Credential{
			Type:           region.ProviderCN,
			Realm:          string(region.RegionCN),
			UID:            "uid-auto-keep-prov",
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
		if !respAuto.Auth.Disabled || respAuto.Auth.Metadata["disabled"] != true || respAuto.Auth.Metadata["disabled_by"] != authstore.DisabledBySchedulerAuth {
			t.Fatalf("RefreshAuth stripped scheduler_auth provenance: Disabled=%v meta=%+v", respAuto.Auth.Disabled, respAuto.Auth.Metadata)
		}
		finalDisabled, _, diskBytes := simulateRealCPARefreshPipeline(t, rawAuto, respAuto)
		if !finalDisabled {
			t.Fatal("expected CPA preserveAuthDisabledState to keep disabled=true")
		}
		reloaded, handled, err := authstore.Parse(diskBytes, region.ProviderCN)
		if err != nil || !handled {
			t.Fatalf("Parse(diskBytes): handled=%v err=%v", handled, err)
		}
		if !reloaded.Disabled || !reloaded.IsAutoDisabled() || reloaded.DisabledBy != authstore.DisabledBySchedulerAuth {
			t.Fatalf("CPA RefreshAuth converted scheduler_auth disable into fake manual disable: %+v", reloaded)
		}
		if reloaded.AccessToken != "at-new" || reloaded.RefreshToken != "rt-new" {
			t.Fatalf("refreshed tokens lost: %+v", reloaded)
		}
	})

	t.Run("manual_disabled_with_and_without_disabled_by_preserved", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			disabledBy string
		}{
			{"with_user_provenance", authstore.DisabledByUser},
			{"legacy_without_disabled_by", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				manualDisabled := authstore.Credential{
					Type:           region.ProviderCN,
					Realm:          string(region.RegionCN),
					UID:            "uid-manual-keep-" + tc.name,
					AccessToken:    "at-old",
					RefreshToken:   "rt-manual-" + tc.name,
					Disabled:       true,
					DisabledBy:     tc.disabledBy,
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
				finalDisabled, _, diskBytes := simulateRealCPARefreshPipeline(t, rawManual, respManual)
				if !finalDisabled {
					t.Fatal("manual disable lost")
				}
				reloaded, _, _ := authstore.Parse(diskBytes, region.ProviderCN)
				if !reloaded.Disabled || reloaded.IsAutoDisabled() || reloaded.DisabledBy != tc.disabledBy {
					t.Fatalf("manual disable not preserved: %+v", reloaded)
				}
			})
		}
	})

	t.Run("enabled_credential_omits_disabled_metadata_keys", func(t *testing.T) {
		enabled := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-enabled-omit",
			AccessToken:  "at-old",
			RefreshToken: "rt-enabled-1",
		}
		rawEnabled, _ := authstore.Marshal(enabled)
		respEnabled, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
			AuthID:       enabled.FileName(),
			AuthProvider: region.ProviderCN,
			StorageJSON:  rawEnabled,
		})
		if err != nil {
			t.Fatalf("RefreshAuth(enabled): %v", err)
		}
		for _, k := range []string{"disabled", "disabled_by", "disabled_reason"} {
			if _, exists := respEnabled.Auth.Metadata[k]; exists {
				t.Fatalf("enabled RefreshAuth must omit %q from Metadata, got %#v", k, respEnabled.Auth.Metadata[k])
			}
		}
	})
}
