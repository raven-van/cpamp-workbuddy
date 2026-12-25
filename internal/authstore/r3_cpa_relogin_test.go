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

// simulateRealCPARefreshPipeline mirrors CPA v8.1.37:
//
//	RefreshAuth -> preserveAuthDisabledState (auth_provider.go:1151-1158)
//	  -> MergeRefreshedAuth -> FileTokenStore.Save (auth.Disabled authoritative)
//	  -> mergedStorageJSON
func simulateRealCPARefreshPipeline(t *testing.T, ad pluginapi.AuthData, existingRaw []byte) (bool, map[string]any, []byte) {
	t.Helper()
	var existing map[string]any
	if err := json.Unmarshal(existingRaw, &existing); err != nil {
		t.Fatalf("unmarshal existing: %v", err)
	}
	existingDisabled, _ := existing["disabled"].(bool)

	targetDisabled := ad.Disabled
	targetMeta := make(map[string]any, len(ad.Metadata)+len(existing))
	for k, v := range ad.Metadata {
		targetMeta[k] = v
	}
	if existingDisabled {
		targetDisabled = true
		targetMeta["disabled"] = true
	}
	for k, v := range existing {
		if _, exists := targetMeta[k]; !exists {
			targetMeta[k] = v
		}
	}
	targetMeta["disabled"] = targetDisabled
	diskBytes := simulateCPAMergedStorageJSON(t, ad.StorageJSON, targetMeta)
	return targetDisabled, targetMeta, diskBytes
}

// R4 P1-3: Hybrid legacy auth files (top-level type + domain, tokens still in
// nested auth map) MUST Parse with handled=true without regression.
func TestR4HybridLegacyFormatParsesSuccessfully(t *testing.T) {
	hybridRaw, err := json.Marshal(map[string]any{
		"type":   region.ProviderCN,
		"domain": "www.workbuddy.cn",
		"auth": map[string]any{
			"accessToken":  "nested-hybrid-at",
			"refreshToken": "nested-hybrid-rt",
			"expiresAt":    int64(1798210800),
		},
		"account": map[string]any{
			"uid":      "uid-hybrid-legacy",
			"nickname": "HybridUser",
		},
		"proxy_url": "http://127.0.0.1:7890",
	})
	if err != nil {
		t.Fatalf("marshal hybridRaw: %v", err)
	}
	cred, handled, err := Parse(hybridRaw, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(hybridRaw): handled=%v err=%v, want handled=true err=nil", handled, err)
	}
	if cred.AccessToken != "nested-hybrid-at" || cred.RefreshToken != "nested-hybrid-rt" {
		t.Fatalf("hybrid tokens not extracted: at=%q rt=%q", cred.AccessToken, cred.RefreshToken)
	}
	if cred.UID != "uid-hybrid-legacy" || cred.Domain != "www.workbuddy.cn" || cred.ExpiresAt != 1798210800 {
		t.Fatalf("hybrid metadata mismatch: %+v", cred)
	}
	if cred.Extra["proxy_url"] != "http://127.0.0.1:7890" {
		t.Fatalf("proxy_url lost: %+v", cred.Extra)
	}
}

// R4 P1-3: Full CPA v8.1.37 re-login chain over a legacy-format auth file
// containing all CPA expirationFromMap aliases (expire/expiry/expires/expiresAt),
// enterpriseId, nested auth/account, and user proxy_url.
func TestR3CPAReLoginLegacyAliasesBlockedAndProxyPreserved(t *testing.T) {
	legacyFile := map[string]any{
		"type":          region.ProviderCN,
		"realm":         string(region.RegionCN),
		"access_token":  "old-at",
		"refresh_token": "old-rt",
		"expiresAt":     int64(1700000001),
		"expire":        int64(1700000002),
		"expiry":        int64(1700000003),
		"expires":       int64(1700000004),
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
	for _, expKey := range []string{"expires_at", "expiresAt", "expire", "expiry", "expires"} {
		if v, ok := ad.Metadata[expKey]; !ok || v != "" {
			t.Fatalf("ToAuthData(ExpiresAt<=0) Metadata[%q] = (%#v, %v), want (\"\", true)", expKey, v, ok)
		}
	}

	finalDisabled, finalMeta, diskBytes := simulateRealCPAReLoginPipeline(t, ad, legacyRaw)
	if finalDisabled {
		t.Fatal("expected enabled account after re-login over enabled legacy file")
	}
	if ts, ok := simulateCPAExpirationFromMap(finalMeta); ok {
		t.Fatalf("CPA expirationFromMap resurrected legacy expiry=%v, want ok=false", ts)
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
	for _, forbidden := range []string{"expiresAt", "expire", "expiry", "expires", "enterpriseId", "auth", "account"} {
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

// R4 P1-3: Real CPA v8.1.37 disabled preservation across MergeExistingAuthMetadata,
// MergeRefreshedAuth, preserveAuthDisabledState, and FileTokenStore.Save:
//  1. Manual disable (with disabled_by="user" AND legacy without disabled_by) is
//     preserved on both re-login and refresh.
//  2. Auto-disabled (disabled=true, disabled_by="scheduler_auth") passing through
//     CPA RefreshAuth + preserveAuthDisabledState retains disabled_by="scheduler_auth"
//     and is NOT stripped into a fake manual disable.
func TestR3CPAReLoginThreeStateDisabledPreservationAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	t.Run("manual_disable_with_user_provenance_preserved_on_relogin_and_refresh", func(t *testing.T) {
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
			t.Fatalf("manual disable metadata not preserved on re-login: %+v", reloaded)
		}
		if reloaded.Extra["proxy_url"] != "http://127.0.0.1:7890" {
			t.Fatalf("proxy_url lost: %+v", reloaded.Extra)
		}

		// Also verify refresh preserves manual disable.
		refreshed := reloaded.Clone()
		refreshed.AccessToken = "refreshed-at"
		refreshed.RefreshToken = "refreshed-rt"
		adRef, err := refreshed.ToAuthData(refreshed.FileName(), now)
		if err != nil {
			t.Fatalf("ToAuthData(refresh): %v", err)
		}
		refDisabled, _, refDisk := simulateRealCPARefreshPipeline(t, adRef, diskBytes)
		if !refDisabled {
			t.Fatal("manual disable wiped on refresh")
		}
		reloadedRef, _, _ := Parse(refDisk, region.ProviderCN)
		if !reloadedRef.Disabled || reloadedRef.DisabledBy != DisabledByUser || reloadedRef.DisabledReason != "operator paused" {
			t.Fatalf("manual disable metadata not preserved on refresh: %+v", reloadedRef)
		}
	})

	t.Run("legacy_manual_disable_without_disabled_by_preserved_on_relogin_and_refresh", func(t *testing.T) {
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
			t.Fatalf("expected manual disabled preserved on re-login, got %+v", reloaded)
		}

		refreshed := reloaded.Clone()
		refreshed.AccessToken = "refreshed-at-2"
		adRef, _ := refreshed.ToAuthData(refreshed.FileName(), now)
		refDisabled, _, refDisk := simulateRealCPARefreshPipeline(t, adRef, diskBytes)
		if !refDisabled {
			t.Fatal("legacy manual disable wiped on refresh")
		}
		reloadedRef, _, _ := Parse(refDisk, region.ProviderCN)
		if !reloadedRef.Disabled || reloadedRef.IsAutoDisabled() {
			t.Fatalf("expected manual disabled preserved on refresh, got %+v", reloadedRef)
		}
	})

	t.Run("scheduler_auto_disable_preserved_through_real_cpa_refresh_pipeline", func(t *testing.T) {
		oldRaw, _ := json.Marshal(map[string]any{
			"type":            region.ProviderCN,
			"uid":             "uid-auto-1",
			"access_token":    "old-at",
			"refresh_token":   "old-rt",
			"disabled":        true,
			"disabled_by":     DisabledBySchedulerAuth,
			"disabled_reason": "auto-disabled after 3 consecutive auth failures",
		})
		refreshed := Credential{
			Type:           region.ProviderCN,
			Realm:          string(region.RegionCN),
			UID:            "uid-auto-1",
			AccessToken:    "new-at",
			RefreshToken:   "new-rt",
			Disabled:       true,
			DisabledBy:     DisabledBySchedulerAuth,
			DisabledReason: "auto-disabled after 3 consecutive auth failures",
		}
		ad, err := refreshed.ToAuthData(refreshed.FileName(), now)
		if err != nil {
			t.Fatalf("ToAuthData: %v", err)
		}
		finalDisabled, _, diskBytes := simulateRealCPARefreshPipeline(t, ad, oldRaw)
		if !finalDisabled {
			t.Fatal("expected CPA preserveAuthDisabledState to retain disabled=true")
		}
		reloaded, _, _ := Parse(diskBytes, region.ProviderCN)
		if !reloaded.Disabled || !reloaded.IsAutoDisabled() || reloaded.DisabledBy != DisabledBySchedulerAuth {
			t.Fatalf("CPA refresh stripped scheduler_auth provenance into fake manual disable: %+v", reloaded)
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

// R4 P1-4: Unified ParseStrictJSONCode prefers non-zero exact integer codes
// over 0, returns (0, true) only when no non-zero code exists, and rejects
// fractional floats, decorated strings, and malformed/trailing JSON.
func TestR4ParseStrictJSONCodePrecedenceAndValidation(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantCode int
		wantOK   bool
	}{
		{"top_nonzero_beats_nested_zero", `{"code":12153,"data":{"code":0}}`, 12153, true},
		{"nested_nonzero_beats_top_zero", `{"code":0,"data":{"code":12153}}`, 12153, true},
		{"error_data_nonzero_beats_zero", `{"code":0,"error":{"code":0,"data":{"error_code":12153}}}`, 12153, true},
		{"exact_zero_only", `{"code":0,"data":{"code":0}}`, 0, true},
		{"string_exact_int", `{"code":"12153","data":{"code":"0"}}`, 12153, true},
		{"fractional_float_rejected", `{"code":12153.5,"msg":"bad"}`, 0, false},
		{"decorated_string_rejected", `{"code":"err-12153","msg":"bad"}`, 0, false},
		{"truncated_json_rejected", `{"code":12153`, 0, false},
		{"trailing_token_rejected", `{"code":12153} extra`, 0, false},
		{"no_code_field", `{"msg":"ok"}`, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseStrictJSONCode([]byte(tc.body))
			if got != tc.wantCode || ok != tc.wantOK {
				t.Fatalf("ParseStrictJSONCode(%s) = (%d, %v), want (%d, %v)", tc.body, got, ok, tc.wantCode, tc.wantOK)
			}
		})
	}
	cls := ClassifyAuth401(http.StatusOK, nil, []byte(`{"code":12153,"data":{"code":0}}`), "")
	if cls.Kind != Auth401SessionRevoked || cls.UpstreamCode != "12153" {
		t.Fatalf("ClassifyAuth401(top 12153 + data.code 0) = %+v, want SessionRevoked/12153", cls)
	}
}
