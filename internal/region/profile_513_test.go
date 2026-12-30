package region

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestDesktop513ChatHeadersAndVersionOverride(t *testing.T) {
	if DesktopClientVersion != "5.13.4" {
		t.Fatalf("DesktopClientVersion = %q, want 5.13.4", DesktopClientVersion)
	}
	if DesktopCLIVersion != "2.185.0" {
		t.Fatalf("DesktopCLIVersion = %q, want 2.185.0", DesktopCLIVersion)
	}

	ep := ResolveEndpointsForProfile(RegionCN, CNProfileDesktop, "", "")
	opts := HeaderOptions{
		UAStyle:              UAStyleDesktop,
		ClientVersion:        DefaultClientVersion,
		CLIVersion:           DefaultCLIVersion,
		DesktopClientVersion: "5.13.9",
		DesktopCLIVersion:    "2.190.1",
	}
	acct := AccountContext{
		UID:             "uid-513-1",
		Nickname:        "Alice",
		EnterpriseID:    "ent-513",
		Domain:          "corp.example.cn",
		AccessToken:     "secret-at-never-in-userinfo",
		CNProfile:       CNProfileDesktop,
		DeviceID:        "11111111-2222-4333-8444-555555555555",
		ChannelDeviceID: "aaaaaaaa-bbbb-5ccc-8ddd-eeeeeeeeeeee",
		DeviceName:      "Studio-Mac",
	}

	h := ChatHeaders(RegionCN, ep, opts, acct, "conv-513-1")

	wantUA := "WorkBuddy/5.13.9 WorkBuddy/5.13.9 CLI/2.190.1"
	if got := h.Get("User-Agent"); got != wantUA {
		t.Fatalf("User-Agent = %q, want %q", got, wantUA)
	}
	if got := h.Get("X-Client-Version"); got != "5.13.9" {
		t.Fatalf("X-Client-Version = %q, want 5.13.9", got)
	}
	if got := h.Get("X-IDE-Version"); got != "5.13.9" {
		t.Fatalf("X-IDE-Version = %q, want 5.13.9", got)
	}
	if got := h.Get("X-Auth-Method"); got != "bearer" {
		t.Fatalf("X-Auth-Method = %q, want bearer", got)
	}
	if got := h.Get("X-Feature-Module"); got != "local-task" {
		t.Fatalf("X-Feature-Module = %q, want local-task", got)
	}
	if got := h.Get("X-Device-Id"); got != acct.DeviceID {
		t.Fatalf("X-Device-Id = %q, want %q", got, acct.DeviceID)
	}

	// Verify X-Userinfo is valid base64 JSON carrying non-sensitive metadata and zero secrets.
	rawUserInfo := h.Get("X-Userinfo")
	if rawUserInfo == "" {
		t.Fatal("X-Userinfo must be set for CN desktop")
	}
	decoded, err := base64.StdEncoding.DecodeString(rawUserInfo)
	if err != nil {
		t.Fatalf("X-Userinfo base64 decode failed: %v", err)
	}
	if strings.Contains(string(decoded), "secret-at") {
		t.Fatalf("X-Userinfo must never contain token material: %s", decoded)
	}
	var info map[string]string
	if err := json.Unmarshal(decoded, &info); err != nil {
		t.Fatalf("X-Userinfo JSON decode failed: %v", err)
	}
	if info["uid"] != "uid-513-1" || info["enterpriseId"] != "ent-513" || info["clientVersion"] != "5.13.9" || info["domain"] != "corp.example.cn" {
		t.Fatalf("unexpected X-Userinfo payload: %+v", info)
	}

	// Verify W3C baggage context.
	baggage := h.Get("baggage")
	if !strings.Contains(baggage, "client-product=WorkBuddy") ||
		!strings.Contains(baggage, "client-version=5.13.9") ||
		!strings.Contains(baggage, "trace-id=") {
		t.Fatalf("unexpected baggage header: %q", baggage)
	}

	// Verify all x-stainless-* headers.
	requiredStainless := map[string]string{
		"x-stainless-lang":            "js",
		"x-stainless-package-version": "4.104.0",
		"x-stainless-os":              "MacOS",
		"x-stainless-arch":            "arm64",
		"x-stainless-runtime":         "node",
		"x-stainless-runtime-version": "v22.14.0",
		"x-stainless-retry-count":     "0",
		"x-stainless-timeout":         "600",
	}
	for k, want := range requiredStainless {
		if got := h.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	// Refresh/Billing/Catalog also respect runtime desktop version override.
	refH := RefreshHeaders(RegionCN, ep, opts, acct, "rt-1")
	if refH.Get("User-Agent") != wantUA || refH.Get("X-Client-Version") != "5.13.9" {
		t.Fatalf("RefreshHeaders did not apply version override: UA=%q ver=%q", refH.Get("User-Agent"), refH.Get("X-Client-Version"))
	}
	billH := BillingHeaders(RegionCN, ep, opts, acct)
	if billH.Get("User-Agent") != wantUA || billH.Get("X-Client-Version") != "5.13.9" {
		t.Fatalf("BillingHeaders did not apply version override: UA=%q ver=%q", billH.Get("User-Agent"), billH.Get("X-Client-Version"))
	}
	catH := CatalogHeaders(RegionCN, ep, opts, acct)
	if catH.Get("User-Agent") != wantUA || catH.Get("X-Client-Version") != "5.13.9" {
		t.Fatalf("CatalogHeaders did not apply version override: UA=%q ver=%q", catH.Get("User-Agent"), catH.Get("X-Client-Version"))
	}
}

func TestDesktopHeaderOrderAndWireProfileExactCasing(t *testing.T) {
	wp := DesktopWireProfile()
	if wp == nil {
		t.Fatal("DesktopWireProfile returned nil")
	}
	if !wp.HTTP1Only {
		t.Error("DesktopWireProfile.HTTP1Only must be true")
	}
	if wp.DisableAutoCompression {
		t.Error("DesktopWireProfile.DisableAutoCompression must default false")
	}
	if len(wp.HeaderProfile) != len(DesktopHeaderOrder) {
		t.Fatalf("HeaderProfile len = %d, want %d", len(wp.HeaderProfile), len(DesktopHeaderOrder))
	}

	// Verify exact wire casing is preserved (case-sensitive check!).
	present := make(map[string]bool, len(wp.HeaderProfile))
	for _, name := range wp.HeaderProfile {
		present[name] = true
	}
	exactNames := []string{
		"X-Auth-Method",
		"X-Userinfo",
		"X-Feature-Module",
		"X-Device-Id",
		"X-B3-TraceId",
		"X-B3-SpanId",
		"X-B3-Sampled",
		"baggage",
		"x-stainless-lang",
		"x-stainless-package-version",
		"x-stainless-os",
		"x-stainless-arch",
		"x-stainless-runtime",
		"x-stainless-runtime-version",
		"x-stainless-retry-count",
		"x-stainless-timeout",
	}
	for _, exact := range exactNames {
		if !present[exact] {
			t.Errorf("DesktopHeaderOrder missing exact wire-cased header %q", exact)
		}
	}

	// Mutating returned slice must not mutate global DesktopHeaderOrder.
	wp.HeaderProfile[0] = "Mutated-Header"
	if DesktopHeaderOrder[0] == "Mutated-Header" {
		t.Fatal("DesktopWireProfile returned aliased slice backed by DesktopHeaderOrder")
	}
}

func TestDesktopLoginStateAndSessionHeaders(t *testing.T) {
	ep := ResolveEndpointsForProfile(RegionCN, CNProfileDesktop, "", "")
	opts := HeaderOptions{DesktopClientVersion: "5.13.4", DesktopCLIVersion: "2.185.0"}

	lh := DesktopLoginStateHeaders(ep, opts, "dev-1", "ch-dev-1", "MacBook-Pro")
	for k, want := range map[string]string{
		"X-Device-Id":         "dev-1",
		"X-Channel-Device-Id": "ch-dev-1",
		"X-Device-Name":       "MacBook-Pro",
		"X-Client-Platform":   "macos",
		"X-Client-Version":    "5.13.4",
		"X-Client-Product":    "WorkBuddy",
		"User-Agent":          DesktopUA,
	} {
		if got := lh.Get(k); got != want {
			t.Errorf("DesktopLoginStateHeaders[%s] = %q, want %q", k, got, want)
		}
	}

	sh := DesktopSessionHeaders(opts, AccountContext{
		UID:             "uid-s1",
		AccessToken:     "at-s1",
		DeviceID:        "dev-1",
		ChannelDeviceID: "ch-dev-1",
		DeviceName:      "MacBook-Pro",
		CNProfile:       CNProfileDesktop,
	})
	for k, want := range map[string]string{
		"Authorization":       "Bearer at-s1",
		"X-Domain":            "www.workbuddy.cn",
		"X-Device-Id":         "dev-1",
		"X-Channel-Device-Id": "ch-dev-1",
		"X-Device-Name":       "MacBook-Pro",
		"X-Client-Platform":   "macos",
		"X-Client-Version":    "5.13.4",
		"X-Client-Product":    "WorkBuddy",
	} {
		if got := sh.Get(k); got != want {
			t.Errorf("DesktopSessionHeaders[%s] = %q, want %q", k, got, want)
		}
	}
}

func TestGlobalAndCNLegacyHeadersUnchangedBy513(t *testing.T) {
	opts := HeaderOptions{
		UAStyle:              UAStyleDesktop,
		ClientVersion:        DefaultClientVersion,
		CLIVersion:           DefaultCLIVersion,
		DesktopClientVersion: "5.13.9",
		DesktopCLIVersion:    "2.199.0",
	}
	desktopOnlyHeaders := []string{
		"X-Auth-Method",
		"X-Userinfo",
		"X-Feature-Module",
		"baggage",
		"X-Device-Id",
		"x-stainless-lang",
		"x-stainless-package-version",
		"x-stainless-os",
		"x-stainless-arch",
		"x-stainless-runtime",
		"x-stainless-runtime-version",
		"x-stainless-retry-count",
		"x-stainless-timeout",
	}

	checkNoDesktopLeak := func(name string, h http.Header) {
		t.Helper()
		for _, k := range desktopOnlyHeaders {
			if v := h.Get(k); v != "" {
				t.Errorf("%s leaked CN desktop 5.13.x header %s=%q", name, k, v)
			}
		}
	}

	// Global with stray desktop fields must remain completely untouched.
	epGlobal := ResolveEndpointsForProfile(RegionGlobal, CNProfileDesktop, "", "")
	acctGlobal := AccountContext{
		UID:         "uid-gl-1",
		AccessToken: "at-gl-1",
		Domain:      "www.workbuddy.ai",
		DeviceID:    "dev-ignored",
		CNProfile:   CNProfileDesktop,
	}
	glChat := ChatHeaders(RegionGlobal, epGlobal, opts, acctGlobal, "conv-gl")
	checkNoDesktopLeak("Global ChatHeaders", glChat)
	if glChat.Get("User-Agent") != "WorkBuddy AI/5.11.3" {
		t.Fatalf("Global ChatHeaders UA = %q, want WorkBuddy AI/5.11.3", glChat.Get("User-Agent"))
	}

	// CN legacy must remain completely untouched.
	epLegacy := ResolveEndpointsForProfile(RegionCN, CNProfileLegacy, "", "")
	acctLegacy := AccountContext{
		UID:         "uid-cn-leg",
		AccessToken: "at-cn-leg",
		Domain:      "www.codebuddy.cn",
		DeviceID:    "dev-ignored",
		CNProfile:   CNProfileLegacy,
	}
	legChat := ChatHeaders(RegionCN, epLegacy, opts, acctLegacy, "conv-leg")
	checkNoDesktopLeak("CN Legacy ChatHeaders", legChat)
	if legChat.Get("User-Agent") != "WorkBuddy/5.11.3" {
		t.Fatalf("CN Legacy ChatHeaders UA = %q, want WorkBuddy/5.11.3", legChat.Get("User-Agent"))
	}
}
