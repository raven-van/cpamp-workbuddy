package authstore

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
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
	for _, cleared := range []string{"nickname", "domain", "enterprise_id", "last_refresh_at", "last_refresh", "refresh_expires_at"} {
		if _, exists := ad2.Metadata[cleared]; exists {
			t.Fatalf("cleared key %q must not appear in Metadata: %+v", cleared, ad2.Metadata)
		}
	}
	disk2 := simulateCPAMergedStorageJSON(t, ad2.StorageJSON, ad2.Metadata)
	var rawDisk2 map[string]any
	if err := json.Unmarshal(disk2, &rawDisk2); err != nil {
		t.Fatalf("unmarshal disk2: %v", err)
	}
	for _, cleared := range []string{"nickname", "domain", "enterprise_id", "last_refresh_at", "last_refresh", "refresh_expires_at"} {
		if _, exists := rawDisk2[cleared]; exists {
			t.Fatalf("cleared key %q resurrected in merged disk JSON: %+v", cleared, rawDisk2)
		}
	}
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
