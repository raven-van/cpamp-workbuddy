package authstore

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// simulateRealCPAReLoginPipeline mirrors CPA v8.1.37:
//
//	pluginAuthDataToCoreAuth
//	  -> MergeExistingAuthMetadata (metadata_merge.go:27-91)
//	  -> FileTokenStore.Save (filestore.go:128-137)
//	  -> pluginTokenStorage.SaveTokenToFile / mergedStorageJSON (auth_provider.go:1291-1317)
//
// Returns (finalDisabled, finalMeta, diskJSON).
func simulateRealCPAReLoginPipeline(t *testing.T, ad pluginapi.AuthData, existingRaw []byte) (bool, map[string]any, []byte) {
	t.Helper()
	var existing map[string]any
	if err := json.Unmarshal(existingRaw, &existing); err != nil {
		t.Fatalf("unmarshal existing: %v", err)
	}

	targetDisabled := ad.Disabled
	targetMeta := make(map[string]any, len(ad.Metadata)+len(existing))
	for k, v := range ad.Metadata {
		targetMeta[k] = v
	}

	// MergeExistingAuthMetadata: disabled inheritance only when target.Metadata["disabled"] is absent.
	if _, explicitlySet := targetMeta["disabled"]; !explicitlySet {
		if d, ok := existing["disabled"].(bool); ok {
			targetDisabled = d
		}
	}

	tokenPayloadKeys := map[string]bool{
		"access_token": true, "refresh_token": true, "id_token": true, "session_id": true,
		"expired": true, "last_refresh": true, "expires_in": true, "timestamp": true,
		"refresh_expires_at": true, "token_type": true, "user_code": true,
		"verification_uri": true, "verification_uri_complete": true, "dpop": true,
	}
	for k, v := range existing {
		if tokenPayloadKeys[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		if _, exists := targetMeta[k]; !exists {
			targetMeta[k] = v
		}
	}

	// FileTokenStore.Save stamps auth.Metadata["disabled"] = auth.Disabled before writing.
	targetMeta["disabled"] = targetDisabled

	// mergedStorageJSON overlays targetMeta onto ad.StorageJSON.
	diskBytes := simulateCPAMergedStorageJSON(t, ad.StorageJSON, targetMeta)
	return targetDisabled, targetMeta, diskBytes
}

// R3 P1-3: Full CPA v8.1.37 re-login chain over a legacy-format auth file
// containing expiresAt, enterpriseId, nested auth/account, and user proxy_url.
func TestR3CPAReLoginLegacyAliasesBlockedAndProxyPreserved(t *testing.T) {
	legacyFile := map[string]any{
		"type":          region.ProviderCN,
		"realm":         string(region.RegionCN),
		"access_token":  "old-at",
		"refresh_token": "old-rt",
		"expiresAt":     int64(1700000001),
		"enterpriseId":  "ent-camel-legacy",
		"auth": map[string]any{
			"accessToken":  "old-nested-at",
			"refreshToken": "old-nested-rt",
			"expiresAt":    int64(1700000001),
			"domain":       "old-nested.enterprise.cn",
		},
		"account": map[string]any{
			"uid":          "uid-legacy-relogin",
			"enterpriseId": "ent-nested-legacy",
			"nickname":     "LegacyNick",
		},
		"proxy_url":   "http://127.0.0.1:7890",
		"custom_note": "keep-user-meta",
	}
	legacyRaw, err := json.Marshal(legacyFile)
	if err != nil {
		t.Fatalf("marshal legacyFile: %v", err)
	}

	// Re-login as personal CN desktop account with opaque AT (ExpiresAt == 0).
	newCred := Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-legacy-relogin",
		AccessToken:  "opaque-personal-desktop-at",
		RefreshToken: "new-personal-rt",
		ExpiresAt:    0,
		Domain:       "www.workbuddy.cn",
		EnterpriseID: "",
		CNProfile:    region.CNProfileDesktop,
	}
	ad, err := newCred.ToAuthData(newCred.FileName(), time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ToAuthData: %v", err)
	}

	finalDisabled, finalMeta, diskBytes := simulateRealCPAReLoginPipeline(t, ad, legacyRaw)
	if finalDisabled {
		t.Fatal("expected enabled account after re-login over enabled legacy file")
	}
	if ts, ok := simulateCPAExpirationFromMap(finalMeta); ok {
		t.Fatalf("CPA expirationFromMap resurrected legacy expiresAt=%v, want ok=false", ts)
	}

	reloaded, handled, err := Parse(diskBytes, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(diskBytes): handled=%v err=%v", handled, err)
	}
	if reloaded.EnterpriseID != "" {
		t.Fatalf("legacy enterpriseId/account.enterpriseId resurrected: %q", reloaded.EnterpriseID)
	}
	if reloaded.Domain != "www.workbuddy.cn" {
		t.Fatalf("Domain = %q, want www.workbuddy.cn", reloaded.Domain)
	}
	if reloaded.ExpiresAt != 0 {
		t.Fatalf("legacy expiresAt resurrected on Parse: %d", reloaded.ExpiresAt)
	}
	if reloaded.CNProfile != region.CNProfileDesktop {
		t.Fatalf("CNProfile = %q, want desktop", reloaded.CNProfile)
	}
	if reloaded.Extra["proxy_url"] != "http://127.0.0.1:7890" || reloaded.Extra["custom_note"] != "keep-user-meta" {
		t.Fatalf("user metadata lost: %+v", reloaded.Extra)
	}
	// Managed legacy aliases must never leak into Extra.
	for _, forbidden := range []string{"expiresAt", "enterpriseId", "auth", "account"} {
		if _, exists := reloaded.Extra[forbidden]; exists {
			t.Fatalf("legacy managed key %q leaked into Extra", forbidden)
		}
	}

	// Even when canonical top-level domain is empty, Parse must NOT fall back to nested auth.domain.
	canonicalEmptyDomain, _ := json.Marshal(map[string]any{
		"type":          region.ProviderCN,
		"access_token":  "canon-at",
		"refresh_token": "canon-rt",
		"domain":        "",
		"enterprise_id": "",
		"expires_at":    "",
		"expiresAt":     int64(1700000001),
		"enterpriseId":  "ent-stale",
		"auth":          map[string]any{"domain": "stale-nested.corp.cn", "expiresAt": int64(1700000001)},
		"account":       map[string]any{"enterpriseId": "ent-nested"},
	})
	parsedEmpty, handled, err := Parse(canonicalEmptyDomain, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(canonicalEmptyDomain): handled=%v err=%v", handled, err)
	}
	if parsedEmpty.Domain != "" || parsedEmpty.EnterpriseID != "" || parsedEmpty.ExpiresAt != 0 {
		t.Fatalf("canonical top-level Parse fell back to legacy alias/nested map: %+v", parsedEmpty)
	}
}

// R3 P1-3: Three-state disabled contract across CPA MergeExistingAuthMetadata:
// 1. Manual disable (disabled_by="user" AND legacy disabled=true without disabled_by) preserved on re-login.
// 2. Explicit auto-disable recovery (ClearAutoDisabled=true) clears disabled/disabled_by/disabled_reason.
// 3. Normal enabled login/refresh does not emit disabled=false into Metadata.
func TestR3CPAReLoginThreeStateDisabledPreservationAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	t.Run("manual_disable_with_user_provenance_preserved", func(t *testing.T) {
		oldRaw, _ := json.Marshal(map[string]any{
			"type":            region.ProviderCN,
			"uid":             "uid-man-1",
			"access_token":    "old-at",
			"refresh_token":   "old-rt",
			"disabled":        true,
			"disabled_by":     DisabledByUser,
			"disabled_reason": "operator paused",
			"proxy_url":       "http://127.0.0.1:7890",
		})
		fresh := Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-man-1",
			AccessToken:  "new-at",
			RefreshToken: "new-rt",
			CNProfile:    region.CNProfileDesktop,
		}
		ad, err := fresh.ToAuthData(fresh.FileName(), now)
		if err != nil {
			t.Fatalf("ToAuthData: %v", err)
		}
		if _, exists := ad.Metadata["disabled"]; exists {
			t.Fatalf("normal login ToAuthData must omit disabled from Metadata, got %#v", ad.Metadata["disabled"])
		}
		finalDisabled, _, diskBytes := simulateRealCPAReLoginPipeline(t, ad, oldRaw)
		if !finalDisabled {
			t.Fatal("manual disable (disabled_by=user) was wiped by re-login")
		}
		reloaded, handled, err := Parse(diskBytes, region.ProviderCN)
		if err != nil || !handled {
			t.Fatalf("Parse: handled=%v err=%v", handled, err)
		}
		if !reloaded.Disabled || reloaded.DisabledBy != DisabledByUser || reloaded.DisabledReason != "operator paused" {
			t.Fatalf("manual disable metadata not preserved: %+v", reloaded)
		}
		if reloaded.Extra["proxy_url"] != "http://127.0.0.1:7890" {
			t.Fatalf("proxy_url lost: %+v", reloaded.Extra)
		}
	})

	t.Run("legacy_manual_disable_without_disabled_by_preserved", func(t *testing.T) {
		oldRaw, _ := json.Marshal(map[string]any{
			"type":          region.ProviderCN,
			"uid":           "uid-man-2",
			"access_token":  "old-at",
			"refresh_token": "old-rt",
			"disabled":      true,
		})
		fresh := Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-man-2",
			AccessToken:  "new-at",
			RefreshToken: "new-rt",
		}
		ad, err := fresh.ToAuthData(fresh.FileName(), now)
		if err != nil {
			t.Fatalf("ToAuthData: %v", err)
		}
		finalDisabled, _, diskBytes := simulateRealCPAReLoginPipeline(t, ad, oldRaw)
		if !finalDisabled {
			t.Fatal("legacy manual disable (no disabled_by) was wiped by re-login")
		}
		reloaded, _, _ := Parse(diskBytes, region.ProviderCN)
		if !reloaded.Disabled || reloaded.IsAutoDisabled() {
			t.Fatalf("expected manual disabled preserved, got %+v", reloaded)
		}
	})

	t.Run("scheduler_auto_disable_recovery_clears_explicitly", func(t *testing.T) {
		oldRaw, _ := json.Marshal(map[string]any{
			"type":            region.ProviderCN,
			"uid":             "uid-auto-1",
			"access_token":    "old-at",
			"refresh_token":   "old-rt",
			"disabled":        true,
			"disabled_by":     DisabledBySchedulerAuth,
			"disabled_reason": "auto-disabled after 3 consecutive auth failures",
		})
		recovered := Credential{
			Type:              region.ProviderCN,
			Realm:             string(region.RegionCN),
			UID:               "uid-auto-1",
			AccessToken:       "new-at",
			RefreshToken:      "new-rt",
			Disabled:          false,
			ClearAutoDisabled: true,
		}
		ad, err := recovered.ToAuthData(recovered.FileName(), now)
		if err != nil {
			t.Fatalf("ToAuthData: %v", err)
		}
		if v, ok := ad.Metadata["disabled"]; !ok || v != false {
			t.Fatalf("ClearAutoDisabled must emit explicit disabled=false, got (%#v, %v)", v, ok)
		}
		finalDisabled, _, diskBytes := simulateRealCPAReLoginPipeline(t, ad, oldRaw)
		if finalDisabled {
			t.Fatal("ClearAutoDisabled failed to clear scheduler_auth auto-disable")
		}
		reloaded, _, _ := Parse(diskBytes, region.ProviderCN)
		if reloaded.Disabled || reloaded.DisabledBy != "" || reloaded.DisabledReason != "" {
			t.Fatalf("auto-disable fields not cleared: %+v", reloaded)
		}
	})
}

// R3 P1-4: Strict integer code validation in ClassifyAuth401 and malformed 2xx rejection.
func TestR3ClassifyAuth401StrictCodesAndMalformed2xx(t *testing.T) {
	// Decorated / fractional codes on 401 must NEVER be parsed as 12153.
	cases := []struct {
		name         string
		status       int
		body         string
		upstreamCode string
		wantKind     Auth401Kind
	}{
		{"401_float_12153_5", http.StatusUnauthorized, `{"code":12153.5,"msg":"bad"}`, "", Auth401TokenRejected},
		{"401_decorated_string_code", http.StatusUnauthorized, `{"code":"err-12153-abc","msg":"bad"}`, "", Auth401TokenRejected},
		{"401_decorated_upstream_code", http.StatusUnauthorized, `{"msg":"bad"}`, "err-12153-x", Auth401TokenRejected},
		{"401_non_json_code_12153", http.StatusUnauthorized, `proxy error {"code":12153}`, "", Auth401TokenRejected},
		{"401_truncated_json_12153", http.StatusUnauthorized, `{"code":12153`, "", Auth401TokenRejected},
		{"200_malformed_refresh_token_revoked", http.StatusOK, `truncated refresh token revoked`, "", Auth401None},
		{"200_valid_json_no_code_with_phrase", http.StatusOK, `{"data":{"text":"refresh token revoked"}}`, "", Auth401None},
		{"400_non_json_refresh_token_revoked", http.StatusBadRequest, `bad gateway refresh token revoked`, "", Auth401None},
		{"401_strict_int_12153", http.StatusUnauthorized, `{"code":12153,"msg":"gone"}`, "", Auth401SessionRevoked},
		{"200_strict_int_12153", http.StatusOK, `{"code":12153,"msg":"gone"}`, "", Auth401SessionRevoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cls := ClassifyAuth401(tc.status, nil, []byte(tc.body), tc.upstreamCode)
			if cls.Kind != tc.wantKind {
				t.Fatalf("ClassifyAuth401(%d, %q, %q) = %+v, want kind=%q", tc.status, tc.body, tc.upstreamCode, cls, tc.wantKind)
			}
		})
	}
}
