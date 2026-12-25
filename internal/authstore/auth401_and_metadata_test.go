package authstore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return hdr + "." + payload + ".sig"
}

// simulateCPAMergedStorageJSON mirrors CLIProxyAPI's mergedStorageJSON(raw, metadata, provider).
func simulateCPAMergedStorageJSON(t *testing.T, storageJSON []byte, metadata map[string]any) []byte {
	t.Helper()
	out := make(map[string]any)
	if len(storageJSON) > 0 {
		if err := json.Unmarshal(storageJSON, &out); err != nil {
			t.Fatalf("unmarshal storageJSON: %v", err)
		}
	}
	for k, v := range metadata {
		out[k] = v
	}
	merged, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal merged: %v", err)
	}
	return merged
}

func TestToAuthDataSingleSourceAndMergedStorageLifecycle(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour)

	// 1. Login credential -> ToAuthData -> CPA mergedStorageJSON -> reload.
	loginCred := Credential{
		Type:             region.ProviderCN,
		Realm:            string(region.RegionCN),
		AccessToken:      "at-login-1",
		RefreshToken:     "rt-login-1",
		ExpiresAt:        t0.Add(24 * time.Hour).Unix(),
		RefreshExpiresAt: t0.Add(30 * 24 * time.Hour).Unix(),
		Domain:           "www.workbuddy.cn",
		UID:              "uid-lifecycle-1234",
		EnterpriseID:     "ent-001",
		Nickname:         "Alice",
		CNProfile:        region.CNProfileDesktop,
		LastRefreshAt:    t0.Unix(),
		Extra:            map[string]any{"user_note": "keep-me"},
	}

	ad1, err := loginCred.ToAuthData("", t0)
	if err != nil {
		t.Fatalf("ToAuthData(login) error: %v", err)
	}
	for _, k := range []string{"type", "realm", "uid", "oauth_provider", "expires_at", "access_token", "refresh_token", "last_refresh_at", "last_refresh", "nickname", "domain", "enterprise_id", "cn_profile"} {
		if _, ok := ad1.Metadata[k]; !ok {
			t.Fatalf("Metadata missing key %q: %+v", k, ad1.Metadata)
		}
	}
	if ad1.Metadata["access_token"] != "at-login-1" || ad1.Metadata["refresh_token"] != "rt-login-1" {
		t.Fatalf("Metadata tokens mismatch: %+v", ad1.Metadata)
	}
	if ad1.Metadata["last_refresh_at"] != t0.Unix() {
		t.Fatalf("Metadata last_refresh_at = %v, want %d", ad1.Metadata["last_refresh_at"], t0.Unix())
	}
	if ad1.Metadata["last_refresh"] != t0.UTC().Format(time.RFC3339) {
		t.Fatalf("Metadata last_refresh = %v, want %q", ad1.Metadata["last_refresh"], t0.UTC().Format(time.RFC3339))
	}

	disk1 := simulateCPAMergedStorageJSON(t, ad1.StorageJSON, ad1.Metadata)
	reloaded1, handled, err := Parse(disk1, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(disk1) err=%v handled=%v", err, handled)
	}
	if reloaded1.AccessToken != "at-login-1" || reloaded1.RefreshToken != "rt-login-1" ||
		reloaded1.CNProfile != region.CNProfileDesktop || reloaded1.LastRefreshAt != t0.Unix() ||
		reloaded1.RefreshExpiresAt != loginCred.RefreshExpiresAt || reloaded1.Extra["user_note"] != "keep-me" {
		t.Fatalf("reloaded1 drift: %+v", reloaded1)
	}
	if _, leaked := reloaded1.Extra["last_refresh"]; leaked {
		t.Fatalf("managed key last_refresh leaked into Extra: %+v", reloaded1.Extra)
	}
	if _, leaked := reloaded1.Extra["oauth_provider"]; leaked {
		t.Fatalf("managed key oauth_provider leaked into Extra: %+v", reloaded1.Extra)
	}

	// 2. Refresh -> clear optional fields -> ToAuthData -> CPA mergedStorageJSON -> reload.
	// Cleared fields must NOT linger in Metadata or StorageJSON or resurrect on reload.
	refreshed := reloaded1.Clone()
	refreshed.AccessToken = "at-refresh-2"
	refreshed.RefreshToken = "rt-refresh-2"
	refreshed.ExpiresAt = t1.Add(12 * time.Hour).Unix()
	refreshed.RefreshExpiresAt = 0
	refreshed.Nickname = ""
	refreshed.Domain = ""
	refreshed.EnterpriseID = ""
	refreshed.LastRefreshAt = 0

	ad2, err := refreshed.ToAuthData(ad1.FileName, t1)
	if err != nil {
		t.Fatalf("ToAuthData(refresh) error: %v", err)
	}
	for _, cleared := range []string{"nickname", "domain", "enterprise_id", "last_refresh_at"} {
		val, exists := ad2.Metadata[cleared]
		if !exists {
			t.Fatalf("managed key %q must be explicitly emitted as empty in Metadata to prevent CPA merge resurrection: %+v", cleared, ad2.Metadata)
		}
		if val != "" {
			t.Fatalf("cleared key %q in Metadata = %#v, want empty string", cleared, val)
		}
	}
	for _, tokenPayloadCleared := range []string{"last_refresh", "refresh_expires_at"} {
		if _, exists := ad2.Metadata[tokenPayloadCleared]; exists {
			t.Fatalf("cleared token payload key %q must not appear in Metadata: %+v", tokenPayloadCleared, ad2.Metadata)
		}
	}
	// StorageJSON itself keeps cleared optional fields omitted.
	var rawStorage2 map[string]any
	if err := json.Unmarshal(ad2.StorageJSON, &rawStorage2); err != nil {
		t.Fatalf("unmarshal storage2: %v", err)
	}
	for _, cleared := range []string{"nickname", "domain", "enterprise_id", "last_refresh_at", "last_refresh", "refresh_expires_at"} {
		if _, exists := rawStorage2[cleared]; exists {
			t.Fatalf("cleared key %q must be omitted from StorageJSON: %+v", cleared, rawStorage2)
		}
	}
	disk2 := simulateCPAMergedStorageJSON(t, ad2.StorageJSON, ad2.Metadata)
	reloaded2, handled, err := Parse(disk2, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(disk2) err=%v handled=%v", err, handled)
	}
	if reloaded2.Nickname != "" || reloaded2.Domain != "" || reloaded2.EnterpriseID != "" ||
		reloaded2.LastRefreshAt != 0 || reloaded2.RefreshExpiresAt != 0 {
		t.Fatalf("cleared fields resurrected after reload: %+v", reloaded2)
	}

	// 3. Old nested legacy format import -> Parse -> ToAuthData -> mergedStorageJSON -> reload.
	legacyRaw := []byte(`{
		"type":"workbuddy",
		"auth":{"accessToken":"old-at","refreshToken":"old-rt","expiresAt":1797462000,"refreshExpiresAt":1799999999},
		"account":{"uid":"legacy-uid-999","nickname":"LegacyNick","domain":"copilot.tencent.com","enterpriseId":"ent-old"}
	}`)
	imported, handled, err := Parse(legacyRaw, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(legacyRaw) err=%v handled=%v", err, handled)
	}
	ad3, err := imported.ToAuthData("", t1)
	if err != nil {
		t.Fatalf("ToAuthData(imported) error: %v", err)
	}
	disk3 := simulateCPAMergedStorageJSON(t, ad3.StorageJSON, ad3.Metadata)
	var rawDisk3 map[string]any
	_ = json.Unmarshal(disk3, &rawDisk3)
	if _, hasAuth := rawDisk3["auth"]; hasAuth {
		t.Fatalf("legacy nested auth key must not survive canonical serialization")
	}
	if _, hasAcct := rawDisk3["account"]; hasAcct {
		t.Fatalf("legacy nested account key must not survive canonical serialization")
	}
	reloaded3, handled, err := Parse(disk3, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(disk3) err=%v handled=%v", err, handled)
	}
	if reloaded3.AccessToken != "old-at" || reloaded3.RefreshToken != "old-rt" ||
		reloaded3.UID != "legacy-uid-999" || reloaded3.EffectiveCNProfile() != region.CNProfileLegacy {
		t.Fatalf("reloaded3 mismatch: %+v", reloaded3)
	}
}

func TestJWTExpiryParsingAndUnknownExpirySemantics(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	expSec := now.Add(4 * time.Hour).Unix()

	validJWT := makeTestJWT(t, map[string]any{"sub": "u1", "exp": expSec})
	if got := JWTExpiry(validJWT); got != expSec {
		t.Fatalf("JWTExpiry(valid) = %d, want %d", got, expSec)
	}

	// Millisecond exp normalized to seconds.
	msJWT := makeTestJWT(t, map[string]any{"exp": expSec * 1000})
	if got := JWTExpiry(msJWT); got != expSec {
		t.Fatalf("JWTExpiry(ms) = %d, want %d", got, expSec)
	}

	// Non-JWT / broken JWT / missing exp -> 0.
	for _, bad := range []string{
		"",
		"opaque-access-token",
		"only.two",
		"a.!!!notbase64!!!.c",
		"a." + base64.RawURLEncoding.EncodeToString([]byte(`not-json`)) + ".c",
		makeTestJWT(t, map[string]any{"sub": "u1"}),
		makeTestJWT(t, map[string]any{"exp": 0}),
		makeTestJWT(t, map[string]any{"exp": -10}),
	} {
		if got := JWTExpiry(bad); got != 0 {
			t.Fatalf("JWTExpiry(%q) = %d, want 0", bad, got)
		}
	}

	// Parse falls back to JWT exp when expires_at is missing.
	rawJWT, _ := json.Marshal(map[string]any{
		"type":          region.ProviderCN,
		"realm":         "cn",
		"access_token":  validJWT,
		"refresh_token": "rt-1",
		"uid":           "uid-jwt",
	})
	parsedJWT, handled, err := Parse(rawJWT, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(rawJWT) err=%v handled=%v", err, handled)
	}
	if parsedJWT.ExpiresAt != expSec {
		t.Fatalf("parsedJWT.ExpiresAt = %d, want %d", parsedJWT.ExpiresAt, expSec)
	}

	// Parse keeps ExpiresAt == 0 for opaque token without expires_at,
	// and NeedsRefresh MUST NOT blindly return true for unknown expiry.
	rawOpaque, _ := json.Marshal(map[string]any{
		"type":          region.ProviderCN,
		"realm":         "cn",
		"access_token":  "opaque-token-without-jwt",
		"refresh_token": "rt-2",
		"uid":           "uid-opaque",
	})
	parsedOpaque, handled, err := Parse(rawOpaque, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(rawOpaque) err=%v handled=%v", err, handled)
	}
	if parsedOpaque.ExpiresAt != 0 {
		t.Fatalf("parsedOpaque.ExpiresAt = %d, want 0", parsedOpaque.ExpiresAt)
	}
	if parsedOpaque.NeedsRefresh(now, 15*time.Minute) {
		t.Fatal("NeedsRefresh must return false for unknown expiry (ExpiresAt <= 0)")
	}
}

func TestMaskedUIDBoundaries(t *testing.T) {
	cases := []struct {
		uid  string
		want string
	}{
		{"", ""},
		{"a", "***"},
		{"ab", "***"},
		{"abc", "a***c"},
		{"abcdef", "a***f"},
		{"abcdefg", "abc***efg"},
		{"12345678-1234-4123-8123-1234567890ab", "123***0ab"},
	}
	for _, tc := range cases {
		got := (Credential{UID: tc.uid}).MaskedUID()
		if got != tc.want {
			t.Errorf("MaskedUID(%q) = %q, want %q", tc.uid, got, tc.want)
		}
		if tc.uid != "" && got == tc.uid {
			t.Errorf("MaskedUID(%q) must never expose raw non-empty UID verbatim", tc.uid)
		}
	}
}

func TestClassifyAuth401AndWhitelistDiagnostics(t *testing.T) {
	const secretAT = "SYNTHETIC_SECRET_AT_9981"
	const secretRT = "SYNTHETIC_SECRET_RT_9982"

	// 1. HTML 401 + WWW-Authenticate Session has been revoked => Auth401SessionRevoked (NOT GatewayHTML).
	hRevoked := http.Header{
		"Content-Type":     []string{"text/html; charset=utf-8"},
		"WWW-Authenticate": []string{`Bearer error="invalid_token", error_description="Session has been revoked ` + secretRT + `"`},
	}
	cls := ClassifyAuth401(http.StatusUnauthorized, hRevoked, []byte("<html>openresty 401 "+secretAT+"</html>"), "")
	if cls.Kind != Auth401SessionRevoked || cls.Challenge != ChallengeSessionRevoked {
		t.Fatalf("HTML+revoked challenge got %+v, want session_revoked", cls)
	}

	// 2. Bare HTML 401 without revocation challenge => Auth401GatewayHTML.
	hHTML := http.Header{"Content-Type": []string{"text/html"}}
	clsHTML := ClassifyAuth401(http.StatusUnauthorized, hHTML, []byte("<html><title>401 Authorization Required</title><center>openresty</center></html>"), "")
	if clsHTML.Kind != Auth401GatewayHTML || clsHTML.Challenge != ChallengeNone {
		t.Fatalf("bare HTML 401 got %+v, want gateway_html", clsHTML)
	}

	// 3. Plain 401 JSON without revocation => Auth401TokenRejected.
	clsPlain := ClassifyAuth401(http.StatusUnauthorized, http.Header{"WWW-Authenticate": []string{`Bearer error="invalid_token"`}}, []byte(`{"code":401,"msg":"expired"}`), "401")
	if clsPlain.Kind != Auth401TokenRejected || clsPlain.Challenge != ChallengeInvalidToken {
		t.Fatalf("plain 401 got %+v, want token_rejected/invalid_token", clsPlain)
	}

	// 4. Whitelist diagnostic fields check: exact 12 keys, zero secrets.
	fields := Auth401DiagnosticFields(
		http.StatusUnauthorized,
		cls,
		42,
		"https://www.workbuddy.cn/v2/plugin/auth/token/refresh?token="+secretRT,
		region.RegionCN,
		region.CNProfileDesktop,
		"short4",
		secretRT,
		secretAT,
	)
	expectedKeys := []string{
		"http_status", "upstream_code", "auth_error_kind", "challenge_kind",
		"body_len", "target_host", "endpoint_path", "region", "cn_profile",
		"uid_masked", "rt_fp12", "at_fp12",
	}
	if len(fields) != len(expectedKeys) {
		t.Fatalf("diagnostic fields count = %d, want %d: %+v", len(fields), len(expectedKeys), fields)
	}
	for _, k := range expectedKeys {
		if _, ok := fields[k]; !ok {
			t.Fatalf("missing whitelist diagnostic key %q", k)
		}
	}
	serialized, _ := json.Marshal(fields)
	if strings.Contains(string(serialized), secretAT) || strings.Contains(string(serialized), secretRT) || strings.Contains(string(serialized), "short4") {
		t.Fatalf("diagnostic fields leaked secret or raw UID: %s", string(serialized))
	}
	if fields["target_host"] != "www.workbuddy.cn" || fields["endpoint_path"] != "/v2/plugin/auth/token/refresh" {
		t.Fatalf("unexpected target/path: %+v", fields)
	}
	if fields["uid_masked"] != "s***4" {
		t.Fatalf("uid_masked = %v, want s***4", fields["uid_masked"])
	}
}

func simulateCPAParseTimeValue(v any) (time.Time, bool) {
	switch val := v.(type) {
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return time.Time{}, false
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if n == 0 {
				return time.Time{}, true
			}
			return time.Unix(n, 0).UTC(), true
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t, true
		}
		return time.Time{}, false
	case int64:
		if val == 0 {
			return time.Time{}, true
		}
		return time.Unix(val, 0).UTC(), true
	case int:
		if val == 0 {
			return time.Time{}, true
		}
		return time.Unix(int64(val), 0).UTC(), true
	case float64:
		if val == 0 {
			return time.Time{}, true
		}
		return time.Unix(int64(val), 0).UTC(), true
	default:
		return time.Time{}, false
	}
}

func simulateCPAExpirationFromMap(meta map[string]any) (time.Time, bool) {
	for _, key := range []string{"expired", "expire", "expires_at", "expiresAt", "expiry", "expires"} {
		if v, ok := meta[key]; ok {
			if ts, ok1 := simulateCPAParseTimeValue(v); ok1 {
				return ts, true
			}
		}
	}
	return time.Time{}, false
}

func simulateCPAMergeExistingAuthMetadata(targetMeta map[string]any, existingRaw []byte) map[string]any {
	var existing map[string]any
	if err := json.Unmarshal(existingRaw, &existing); err != nil {
		return targetMeta
	}
	tokenPayloadKeys := map[string]bool{
		"access_token": true, "refresh_token": true, "id_token": true, "session_id": true,
		"expired": true, "last_refresh": true, "expires_in": true, "timestamp": true,
		"refresh_expires_at": true, "token_type": true, "user_code": true,
		"verification_uri": true, "verification_uri_complete": true, "dpop": true,
	}
	merged := make(map[string]any, len(targetMeta)+len(existing))
	for k, v := range targetMeta {
		merged[k] = v
	}
	for k, v := range existing {
		if tokenPayloadKeys[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		if _, exists := merged[k]; !exists {
			merged[k] = v
		}
	}
	return merged
}

func TestToAuthDataOpaqueAccessTokenOmitsNumericZeroExpiresAt(t *testing.T) {
	cred := Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-opaque-at",
		AccessToken:  "opaque-token-without-jwt-dots",
		RefreshToken: "rt-opaque-1",
		ExpiresAt:    0,
		CNProfile:    region.CNProfileDesktop,
	}
	ad, err := cred.ToAuthData(region.ProviderCN, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ToAuthData error: %v", err)
	}
	if v, ok := ad.Metadata["expires_at"]; ok {
		switch v.(type) {
		case int, int64, float64:
			t.Fatalf("Metadata[expires_at] must never be numeric 0 for unknown expiry, got %#v", v)
		}
	}
	var rawStorage map[string]any
	if err := json.Unmarshal(ad.StorageJSON, &rawStorage); err != nil {
		t.Fatalf("unmarshal StorageJSON: %v", err)
	}
	if _, exists := rawStorage["expires_at"]; exists {
		t.Fatalf("StorageJSON must omit expires_at when unknown, got %+v", rawStorage)
	}
	if ts, ok := simulateCPAExpirationFromMap(ad.Metadata); ok {
		t.Fatalf("CPA expirationFromMap returned (%v, ok=true), want ok=false so HasValidAccessToken stays true", ts)
	}
}

func TestCPAReLoginMergeClearsEnterpriseAndRevokedPreservesProxyURL(t *testing.T) {
	// Existing enterprise CN auth file on disk with revoked marker, expired timestamp,
	// auto-disable state, and user-configured proxy_url.
	oldFile := map[string]any{
		"type":                      region.ProviderCN,
		"realm":                     string(region.RegionCN),
		"uid":                       "uid-relogin-merge",
		"access_token":              "old-ent-at",
		"refresh_token":             "old-ent-rt",
		"expires_at":                int64(1700000001),
		"enterprise_id":             "ent-legacy-99",
		"domain":                    "ent.example.com",
		"cn_profile":                region.CNProfileLegacy,
		"revoked_rt_fp":             TokenFingerprint("old-ent-rt"),
		"session_revoked_at":        int64(1700000000),
		"disabled":                  true,
		"disabled_by":               DisabledBySchedulerAuth,
		"disabled_reason":           "auto-disabled",
		"consecutive_auth_failures": 3,
		"proxy_url":                 "http://127.0.0.1:7890",
		"custom_note":               "keep-user-meta",
	}
	oldRaw, err := json.Marshal(oldFile)
	if err != nil {
		t.Fatalf("marshal oldFile: %v", err)
	}

	// Re-login as personal CN desktop account with opaque AT (ExpiresAt == 0)
	// explicitly clearing a prior scheduler_auth auto-disable.
	newCred := Credential{
		Type:              region.ProviderCN,
		Realm:             string(region.RegionCN),
		UID:               "uid-relogin-merge",
		AccessToken:       "new-desktop-opaque-at",
		RefreshToken:      "new-desktop-rt",
		ExpiresAt:         0,
		Domain:            "www.workbuddy.cn",
		EnterpriseID:      "",
		CNProfile:         region.CNProfileDesktop,
		ClearAutoDisabled: true,
	}
	ad, err := newCred.ToAuthData(region.ProviderCN, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ToAuthData error: %v", err)
	}
	// Simulate CPA's MergeExistingAuthMetadata + mergedStorageJSON pipeline.
	mergedMeta := simulateCPAMergeExistingAuthMetadata(ad.Metadata, oldRaw)
	if ts, ok := simulateCPAExpirationFromMap(mergedMeta); ok {
		t.Fatalf("re-login with opaque AT resurrected old expired expires_at=%v", ts)
	}
	diskBytes := simulateCPAMergedStorageJSON(t, ad.StorageJSON, mergedMeta)
	reloaded, handled, err := Parse(diskBytes, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse(diskBytes) err=%v handled=%v", err, handled)
	}
	if reloaded.EnterpriseID != "" {
		t.Fatalf("old enterprise_id resurrected: %q", reloaded.EnterpriseID)
	}
	if reloaded.Domain != "www.workbuddy.cn" {
		t.Fatalf("domain = %q, want www.workbuddy.cn", reloaded.Domain)
	}
	if reloaded.CNProfile != region.CNProfileDesktop {
		t.Fatalf("cn_profile = %q, want desktop", reloaded.CNProfile)
	}
	if reloaded.RevokedRTFingerprint != "" || reloaded.SessionRevokedAt != 0 || reloaded.IsRevokedForCurrentRT() {
		t.Fatalf("old revocation state resurrected: fp=%q at=%d", reloaded.RevokedRTFingerprint, reloaded.SessionRevokedAt)
	}
	if reloaded.ExpiresAt != 0 {
		t.Fatalf("old expired expires_at resurrected: %d", reloaded.ExpiresAt)
	}
	if reloaded.Disabled || reloaded.DisabledBy != "" || reloaded.DisabledReason != "" || reloaded.ConsecutiveAuthFailures != 0 {
		t.Fatalf("old disabled/failure state resurrected: %+v", reloaded)
	}
	if reloaded.Extra["proxy_url"] != "http://127.0.0.1:7890" || reloaded.Extra["custom_note"] != "keep-user-meta" {
		t.Fatalf("user custom metadata lost during re-login merge: %+v", reloaded.Extra)
	}
}

func TestRefreshFlightDoContextCancellationAndDeepClone(t *testing.T) {
	flight := NewRefreshFlight()
	started := make(chan struct{})
	release := make(chan struct{})

	leaderDone := make(chan Credential, 1)
	go func() {
		c, err := flight.DoContext(context.Background(), "cn:uid:fp1", func() (Credential, error) {
			close(started)
			<-release
			return Credential{
				UID:          "uid",
				AccessToken:  "at-1",
				RefreshToken: "rt-1",
				Extra: map[string]any{
					"nested": map[string]any{"k": "orig"},
					"list":   []any{"orig-item"},
				},
			}, nil
		})
		if err != nil {
			t.Errorf("leader error: %v", err)
		}
		leaderDone <- c
	}()
	<-started

	// Waiter 1 cancels its ctx and must unblock immediately before leader finishes.
	waitCtx, cancel := context.WithCancel(context.Background())
	cancelDone := make(chan error, 1)
	go func() {
		_, err := flight.DoContext(waitCtx, "cn:uid:fp1", func() (Credential, error) {
			t.Error("waiter must not execute fn")
			return Credential{}, nil
		})
		cancelDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	cancel()
	select {
	case err := <-cancelDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled waiter blocked waiting for leader")
	}

	// Waiter 2 stays attached and receives a deep-cloned Extra.
	waiter2Done := make(chan Credential, 1)
	go func() {
		c, err := flight.DoContext(context.Background(), "cn:uid:fp1", func() (Credential, error) {
			t.Error("waiter2 must not execute fn")
			return Credential{}, nil
		})
		if err != nil {
			t.Errorf("waiter2 error: %v", err)
		}
		waiter2Done <- c
	}()
	time.Sleep(15 * time.Millisecond)
	close(release)

	c1 := <-leaderDone
	c2 := <-waiter2Done
	c1.Extra["nested"].(map[string]any)["k"] = "mutated"
	c1.Extra["list"].([]any)[0] = "mutated-item"
	if c2.Extra["nested"].(map[string]any)["k"] != "orig" {
		t.Fatalf("nested Extra map shared between flight callers: %#v", c2.Extra)
	}
	if c2.Extra["list"].([]any)[0] != "orig-item" {
		t.Fatalf("nested Extra slice shared between flight callers: %#v", c2.Extra)
	}
}

func TestClassifyAuth401NonJSONBare12153And5xxNotRevoked(t *testing.T) {
	// Non-JSON plain text containing bare "12153" on 401 -> TokenRejected, NOT SessionRevoked.
	cls1 := ClassifyAuth401(http.StatusUnauthorized, nil, []byte("proxy error 12153 upstream rejected"), "")
	if cls1.Kind != Auth401TokenRejected {
		t.Fatalf("non-JSON bare 12153 on 401 = %s, want %s", cls1.Kind, Auth401TokenRejected)
	}
	// 502 gateway text containing "12153" -> Auth401None, NEVER SessionRevoked.
	cls2 := ClassifyAuth401(http.StatusBadGateway, nil, []byte("502 Bad Gateway ref 12153"), "")
	if cls2.Kind != Auth401None {
		t.Fatalf("502 containing 12153 = %s, want %s", cls2.Kind, Auth401None)
	}
	// Structured JSON 12153 on 502 -> Auth401None (5xx never permanent revocation).
	cls3 := ClassifyAuth401(http.StatusBadGateway, nil, []byte(`{"code":12153,"msg":"bad gateway"}`), "")
	if cls3.Kind != Auth401None {
		t.Fatalf("502 JSON 12153 = %s, want %s", cls3.Kind, Auth401None)
	}
	// Structured JSON 12153 on 401 -> Auth401SessionRevoked.
	cls4 := ClassifyAuth401(http.StatusUnauthorized, nil, []byte(`{"code":12153,"msg":"session gone"}`), "")
	if cls4.Kind != Auth401SessionRevoked {
		t.Fatalf("401 JSON 12153 = %s, want %s", cls4.Kind, Auth401SessionRevoked)
	}
}
