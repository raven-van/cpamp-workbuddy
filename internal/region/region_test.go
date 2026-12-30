package region

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestFromProvider(t *testing.T) {
	cases := []struct {
		in     string
		want   Region
		wantOK bool
	}{
		{"workbuddy-cn", RegionCN, true},
		{"workbuddy-global", RegionGlobal, true},
		{"  WorkBuddy-CN  ", RegionCN, true},
		{"WORKBUDDY-GLOBAL", RegionGlobal, true},
		{"workbuddy", "", false},
		{"", "", false},
		{"claude", "", false},
		{"codex", "", false},
	}
	for _, tc := range cases {
		got, ok := FromProvider(tc.in)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("FromProvider(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestParse(t *testing.T) {
	cases := []struct {
		in     string
		want   Region
		wantOK bool
	}{
		{"cn", RegionCN, true},
		{"CN", RegionCN, true},
		{" workbuddy-cn ", RegionCN, true},
		{"global", RegionGlobal, true},
		{"Global", RegionGlobal, true},
		{"workbuddy-global", RegionGlobal, true},
		{"us", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := Parse(tc.in)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("Parse(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestRegionHelpers(t *testing.T) {
	if !RegionCN.Valid() || !RegionGlobal.Valid() || Region("us").Valid() {
		t.Fatal("Valid mismatch")
	}
	if RegionCN.ProviderID() != ProviderCN || RegionGlobal.ProviderID() != ProviderGlobal {
		t.Fatal("ProviderID mismatch")
	}
	if RegionCN.DisplayName() != "WorkBuddy CN" || RegionGlobal.DisplayName() != "WorkBuddy Global" {
		t.Fatal("DisplayName mismatch")
	}
	if RegionCN.Opposite() != RegionGlobal || RegionGlobal.Opposite() != RegionCN {
		t.Fatal("Opposite mismatch")
	}
}

func TestInferFromDomain(t *testing.T) {
	cases := []struct {
		domain string
		want   Region
	}{
		{"www.workbuddy.ai", RegionGlobal},
		{"workbuddy.ai", RegionGlobal},
		{"api.workbuddy.ai", RegionGlobal},
		{"HTTPS://WWW.WORKBUDDY.AI/path", RegionGlobal},
		{"https://api.workbuddy.ai:443/foo", RegionGlobal},
		{"www.codebuddy.cn", RegionCN},
		{"copilot.tencent.com", RegionCN},
		{"workbuddy.ai.example.com", RegionCN},
		{"", RegionCN},
		{"https://notworkbuddy.ai", RegionCN},
	}
	for _, tc := range cases {
		if got := InferFromDomain(tc.domain); got != tc.want {
			t.Errorf("InferFromDomain(%q) = %q, want %q", tc.domain, got, tc.want)
		}
	}
}

func TestSupportsFlags(t *testing.T) {
	if !RegionCN.SupportsCheckin() || !RegionGlobal.SupportsCheckin() || Region("us").SupportsCheckin() {
		t.Fatal("SupportsCheckin mismatch")
	}
	if !RegionCN.SupportsTravel() || RegionGlobal.SupportsTravel() {
		t.Fatal("SupportsTravel mismatch")
	}
}

func TestGlobalCatalogAndCheckinPaths(t *testing.T) {
	entGlobal := EnterpriseModelPaths(RegionGlobal)
	if len(entGlobal) != 1 || entGlobal[0] != "/console/enterprises/personal/models" {
		t.Fatalf("EnterpriseModelPaths(Global) = %v, want [/console/enterprises/personal/models]", entGlobal)
	}
	entCN := EnterpriseModelPaths(RegionCN)
	if len(entCN) != 1 || entCN[0] != "/console/enterprises/personal/models" {
		t.Fatalf("EnterpriseModelPaths(CN) = %v, want [/console/enterprises/personal/models]", entCN)
	}
	checkinGlobal := DailyCheckinPaths(RegionGlobal)
	if len(checkinGlobal) != 2 || checkinGlobal[0] != "/v2/billing/meter/daily-checkin" || checkinGlobal[1] != "/billing/meter/daily-checkin" {
		t.Fatalf("DailyCheckinPaths(Global) = %v, want [/v2/billing/meter/daily-checkin /billing/meter/daily-checkin]", checkinGlobal)
	}
	checkinCN := DailyCheckinPaths(RegionCN)
	if len(checkinCN) != 1 || checkinCN[0] != "/v2/billing/meter/daily-checkin" {
		t.Fatalf("DailyCheckinPaths(CN) = %v, want [/v2/billing/meter/daily-checkin]", checkinCN)
	}
}

func TestResolveEndpoints(t *testing.T) {
	cn := ResolveEndpoints(RegionCN, "https://ignored.example.com", "https://ignored2.example.com")
	if cn.ChatBase != DefaultChatBaseCN || cn.BillingBase != DefaultBillingBaseCN {
		t.Errorf("CN endpoints override must be ignored: %+v", cn)
	}
	if cn.Origin != DefaultOriginCN || cn.Referer != DefaultOriginCN+"/" || cn.AcceptLanguage != "zh-CN" {
		t.Errorf("CN origin/referer/lang mismatch: %+v", cn)
	}

	gl := ResolveEndpoints(RegionGlobal, "", "")
	if gl.ChatBase != DefaultChatBaseGlobal || gl.BillingBase != DefaultBillingBaseGlobal {
		t.Errorf("Global defaults mismatch: %+v", gl)
	}
	if gl.Origin != DefaultOriginGlobal || gl.Referer != DefaultOriginGlobal+"/" || gl.AcceptLanguage != "en-US" {
		t.Errorf("Global origin/referer/lang mismatch: %+v", gl)
	}

	over := ResolveEndpoints(RegionGlobal, "https://chat.example.com/", " https://bill.example.com/// ")
	if over.ChatBase != "https://chat.example.com" || over.BillingBase != "https://bill.example.com" {
		t.Errorf("Global override trimming mismatch: %+v", over)
	}
	if over.Origin != DefaultOriginGlobal {
		t.Errorf("Global origin must stay default under override: %q", over.Origin)
	}
}

func TestDeviceFingerprint(t *testing.T) {
	m1, s1 := DeviceFingerprint("user-123")
	m2, s2 := DeviceFingerprint("  user-123  ")
	if m1 != m2 || s1 != s2 {
		t.Fatal("DeviceFingerprint must be deterministic and trim uid")
	}
	if len(m1) != 36 || len(s1) != 36 || m1 == s1 {
		t.Fatalf("unexpected fingerprint shape: %q %q", m1, s1)
	}
	m3, s3 := DeviceFingerprint("other-user")
	if m3 == m1 || s3 == s1 {
		t.Fatal("distinct uids must yield distinct fingerprints")
	}
	if m, s := DeviceFingerprint("   "); m != "" || s != "" {
		t.Fatalf("empty uid must yield empty fingerprint, got %q %q", m, s)
	}
}

func TestUserAgents(t *testing.T) {
	def := HeaderOptions{}
	if got := UA(RegionCN, def); got != "WorkBuddy/"+DefaultClientVersion {
		t.Errorf("CN UA = %q", got)
	}
	if got := UA(RegionGlobal, def); got != "WorkBuddy AI/"+DefaultClientVersion {
		t.Errorf("Global UA = %q", got)
	}
	if got := UA(RegionCN, HeaderOptions{ClientVersion: "9.9.9"}); got != "WorkBuddy/9.9.9" {
		t.Errorf("CN UA custom version = %q", got)
	}
	if got := UA(RegionCN, HeaderOptions{UserAgentOverride: "  Custom/1.0  "}); got != "Custom/1.0" {
		t.Errorf("UA override = %q", got)
	}
	if got := UA(RegionGlobal, HeaderOptions{UAStyle: UAStyleCLI}); !strings.HasPrefix(got, "WorkBuddy/") {
		t.Errorf("CLI style UA should delegate to CLIUA, got %q", got)
	}

	cliCN := CLIUA(RegionCN, def)
	cliGL := CLIUA(RegionGlobal, def)
	if cliCN != "WorkBuddy/5.11.3 WorkBuddy/5.11.3 CLI/2.63.2" {
		t.Errorf("CLIUA CN = %q", cliCN)
	}
	if cliGL != "WorkBuddy/5.11.3 WorkBuddy AI/5.11.3 CLI/2.63.2" {
		t.Errorf("CLIUA Global = %q", cliGL)
	}
	if got := CLIUA(RegionCN, HeaderOptions{ClientVersion: "1.2.3", CLIVersion: "4.5.6"}); got != "WorkBuddy/1.2.3 WorkBuddy/1.2.3 CLI/4.5.6" {
		t.Errorf("CLIUA custom = %q", got)
	}

	if got := BillingUA(def); got != "WorkBuddy/"+DefaultClientVersion {
		t.Errorf("BillingUA = %q", got)
	}
	if got := BillingUA(HeaderOptions{ClientName: "SaaS"}); got != "" {
		t.Errorf("BillingUA SaaS must be empty, got %q", got)
	}
	if got := BillingUA(HeaderOptions{ClientVersion: "2.0.0"}); got != "WorkBuddy/2.0.0" {
		t.Errorf("BillingUA custom = %q", got)
	}
}

func TestV3ConfigHeadersForcesCLIUA(t *testing.T) {
	opts := HeaderOptions{UAStyle: UAStyleDesktop}
	acct := AccountContext{UID: "u1", AccessToken: "tok"}
	for _, r := range []Region{RegionCN, RegionGlobal} {
		ep := ResolveEndpoints(r, "", "")
		h := V3ConfigHeaders(r, ep, opts, acct)
		ua := h.Get("User-Agent")
		if ua != CLIUA(r, opts) {
			t.Errorf("%s V3Config User-Agent = %q, want %q", r, ua, CLIUA(r, opts))
		}
		if strings.Count(ua, "/") != 3 {
			t.Errorf("%s V3Config UA must carry 3 slash-delimited version segments: %q", r, ua)
		}
		if h.Get("Authorization") != "Bearer tok" || h.Get("X-User-Id") != "u1" {
			t.Errorf("%s V3Config auth headers missing: %v", r, h)
		}
	}
}

func TestChatHeadersStrictRegionSplit(t *testing.T) {
	opts := HeaderOptions{UAStyle: UAStyleDesktop}
	acct := AccountContext{
		UID:          "user-abc",
		EnterpriseID: "ent-42",
		Domain:       "custom.example.com",
		AccessToken:  "access-tok",
	}
	hexRe := regexp.MustCompile(`^[0-9a-f]{32}$`)

	// Global must always force no enterprise and www.workbuddy.ai domain.
	gep := ResolveEndpoints(RegionGlobal, "", "")
	gh := ChatHeaders(RegionGlobal, gep, opts, acct, "conv-1")
	if gh.Get("X-No-Enterprise-Id") != "1" {
		t.Errorf("Global must send X-No-Enterprise-Id: 1, got %q", gh.Get("X-No-Enterprise-Id"))
	}
	if gh.Get("X-Domain") != "www.workbuddy.ai" {
		t.Errorf("Global X-Domain = %q, want www.workbuddy.ai", gh.Get("X-Domain"))
	}
	if v, ok := gh["X-Enterprise-Id"]; ok {
		t.Errorf("Global must not send X-Enterprise-Id, got %v", v)
	}
	if gh.Get("X-User-Id") != "user-abc" || gh.Get("Authorization") != "Bearer access-tok" {
		t.Errorf("Global identity headers missing: %v", gh)
	}

	// CN honors enterprise ID and custom domain.
	cep := ResolveEndpoints(RegionCN, "", "")
	ch := ChatHeaders(RegionCN, cep, opts, acct, "conv-cn")
	if ch.Get("X-Enterprise-Id") != "ent-42" {
		t.Errorf("CN X-Enterprise-Id = %q", ch.Get("X-Enterprise-Id"))
	}
	if ch.Get("X-Domain") != "custom.example.com" {
		t.Errorf("CN X-Domain = %q", ch.Get("X-Domain"))
	}
	if _, ok := ch["X-No-Enterprise-Id"]; ok {
		t.Errorf("CN must not send X-No-Enterprise-Id when enterprise is set")
	}

	// CN empty context falls back to no-enterprise/department markers and no-auth markers.
	chEmpty := ChatHeaders(RegionCN, cep, opts, AccountContext{}, "")
	if chEmpty.Get("X-No-Enterprise-Id") != "1" || chEmpty.Get("X-No-Department-Info") != "1" {
		t.Errorf("CN empty fallback markers missing: %v", chEmpty)
	}
	if chEmpty.Get("X-No-Authorization") != "1" || chEmpty.Get("X-No-User-Id") != "1" {
		t.Errorf("CN empty auth markers missing: %v", chEmpty)
	}

	// Conversation + B3 trace headers present on both regions.
	for name, h := range map[string]http.Header{"global": gh, "cn": ch} {
		if h.Get("X-Conversation-ID") != "conv-cn" && h.Get("X-Conversation-ID") != "conv-1" {
			t.Errorf("%s X-Conversation-ID = %q", name, h.Get("X-Conversation-ID"))
		}
		if !hexRe.MatchString(h.Get("X-Conversation-Request-ID")) {
			t.Errorf("%s X-Conversation-Request-ID invalid: %q", name, h.Get("X-Conversation-Request-ID"))
		}
		if !hexRe.MatchString(h.Get("X-Conversation-Message-ID")) {
			t.Errorf("%s X-Conversation-Message-ID invalid: %q", name, h.Get("X-Conversation-Message-ID"))
		}
		if !hexRe.MatchString(h.Get("X-Request-ID")) {
			t.Errorf("%s X-Request-ID invalid: %q", name, h.Get("X-Request-ID"))
		}
		if !hexRe.MatchString(h.Get("X-Root-Request-ID")) {
			t.Errorf("%s X-Root-Request-ID invalid: %q", name, h.Get("X-Root-Request-ID"))
		}
		if !hexRe.MatchString(h.Get("X-Trace-ID")) {
			t.Errorf("%s X-Trace-ID invalid: %q", name, h.Get("X-Trace-ID"))
		}
		if h.Get("X-B3-TraceId") != h.Get("X-Trace-ID") {
			t.Errorf("%s X-B3-TraceId must equal X-Trace-ID", name)
		}
		if len(h.Get("X-B3-SpanId")) != 16 {
			t.Errorf("%s X-B3-SpanId = %q, want 16 hex chars", name, h.Get("X-B3-SpanId"))
		}
		if h.Get("X-B3-Sampled") != "1" {
			t.Errorf("%s X-B3-Sampled = %q", name, h.Get("X-B3-Sampled"))
		}
		if h.Get("X-Agent-Purpose") != "conversation" || h.Get("X-IDE-Name") != "WorkBuddy" || h.Get("X-IDE-Type") != "WorkBuddy" {
			t.Errorf("%s conversation identity headers missing: %v", name, h)
		}
		if h.Get("X-Machine-ID") == "" || h.Get("X-Session-ID") == "" {
			t.Errorf("%s device headers missing: %v", name, h)
		}
	}
}

func TestBillingHeaders(t *testing.T) {
	opts := HeaderOptions{UAStyle: UAStyleDesktop}
	acct := AccountContext{UID: "u1", EnterpriseID: "ent-9", Domain: "dom.example.com", AccessToken: "tok"}
	epCN := ResolveEndpoints(RegionCN, "", "")
	cn := BillingHeaders(RegionCN, epCN, opts, acct)
	if cn.Get("X-Tenant-Id") != "ent-9" || cn.Get("X-Enterprise-Id") != "ent-9" {
		t.Errorf("CN billing must send X-Tenant-Id/X-Enterprise-Id: %v", cn)
	}
	if cn.Get("X-Domain") != "dom.example.com" {
		t.Errorf("CN billing X-Domain = %q", cn.Get("X-Domain"))
	}
	if cn.Get("Origin") != "" || cn.Get("Referer") != "" {
		t.Errorf("billing must not send Origin/Referer: %v", cn)
	}
	if cn.Get("Authorization") != "Bearer tok" || cn.Get("X-User-Id") != "u1" {
		t.Errorf("billing identity headers missing: %v", cn)
	}
	if cn.Get("User-Agent") != BillingUA(opts) {
		t.Errorf("billing UA = %q", cn.Get("User-Agent"))
	}

	epGL := ResolveEndpoints(RegionGlobal, "", "")
	gl := BillingHeaders(RegionGlobal, epGL, opts, acct)
	if gl.Get("X-Domain") != "www.workbuddy.ai" {
		t.Errorf("Global billing X-Domain = %q", gl.Get("X-Domain"))
	}
	if _, ok := gl["X-Tenant-Id"]; ok {
		t.Errorf("Global billing must not send X-Tenant-Id: %v", gl["X-Tenant-Id"])
	}
	if _, ok := gl["X-Enterprise-Id"]; ok {
		t.Errorf("Global billing must not send X-Enterprise-Id")
	}
	if gl.Get("Origin") != "" || gl.Get("Referer") != "" {
		t.Errorf("Global billing must not send Origin/Referer")
	}
}

func TestRefreshHeaders(t *testing.T) {
	opts := HeaderOptions{}
	acct := AccountContext{UID: "u1", EnterpriseID: "ent-1", AccessToken: "tok", Domain: "d.example.com"}

	cn := RefreshHeaders(RegionCN, ResolveEndpoints(RegionCN, "", ""), opts, acct, "rt-123")
	if cn.Get("X-Auth-Refresh-Source") != "plugin" {
		t.Errorf("CN refresh source = %q", cn.Get("X-Auth-Refresh-Source"))
	}
	if cn.Get("X-Refresh-Token") != "rt-123" {
		t.Errorf("CN refresh token header = %q", cn.Get("X-Refresh-Token"))
	}
	if cn.Get("X-Enterprise-Id") != "ent-1" {
		t.Errorf("CN refresh X-Enterprise-Id = %q", cn.Get("X-Enterprise-Id"))
	}
	if cn.Get("Authorization") != "Bearer tok" || cn.Get("X-User-Id") != "u1" {
		t.Errorf("CN refresh identity headers missing: %v", cn)
	}
	if cn.Get("Origin") == "" || cn.Get("Referer") == "" {
		t.Errorf("refresh uses CommonHeaders and should keep Origin/Referer")
	}

	gl := RefreshHeaders(RegionGlobal, ResolveEndpoints(RegionGlobal, "", ""), opts, acct, "rt-456")
	if gl.Get("X-Auth-Refresh-Source") != "plugin" {
		t.Errorf("Global refresh source = %q", gl.Get("X-Auth-Refresh-Source"))
	}
	if _, ok := gl["X-Enterprise-Id"]; ok {
		t.Errorf("Global refresh must not send X-Enterprise-Id")
	}
	if gl.Get("X-Refresh-Token") != "rt-456" {
		t.Errorf("Global refresh token header = %q", gl.Get("X-Refresh-Token"))
	}
}
