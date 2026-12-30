package region

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// TestGlobalWireLevelSnapshotFreeze locks all workbuddy-global constants, endpoints,
// paths, refresh body, and headers to v0.1.4 values regardless of CN profile settings.
func TestGlobalWireLevelSnapshotFreeze(t *testing.T) {
	if DefaultClientVersion != "5.11.3" {
		t.Fatalf("DefaultClientVersion = %q, want 5.11.3 (Global freeze)", DefaultClientVersion)
	}
	if DefaultCLIVersion != "2.63.2" {
		t.Fatalf("DefaultCLIVersion = %q, want 2.63.2 (Global freeze)", DefaultCLIVersion)
	}
	if DefaultLoginUA != "CLI/2.63.2 CodeBuddy/2.63.2" {
		t.Fatalf("DefaultLoginUA = %q, want CLI/2.63.2 CodeBuddy/2.63.2 (Global freeze)", DefaultLoginUA)
	}

	epLegacy := ResolveEndpoints(RegionGlobal, "", "")
	epWithDesktopProfile := ResolveEndpointsForProfile(RegionGlobal, CNProfileDesktop, "", "")
	if epLegacy != epWithDesktopProfile {
		t.Fatalf("Global endpoints changed under CNProfileDesktop: %+v vs %+v", epWithDesktopProfile, epLegacy)
	}
	if epLegacy.ChatBase != "https://www.workbuddy.ai" || epLegacy.BillingBase != "https://www.workbuddy.ai" {
		t.Fatalf("Global endpoints drifted: %+v", epLegacy)
	}

	if got := AuthStatePathForProfile(RegionGlobal, CNProfileDesktop); got != AuthStatePath {
		t.Fatalf("Global AuthStatePathForProfile = %q, want %q", got, AuthStatePath)
	}
	if got := DecorateAuthURLForProfile(RegionGlobal, CNProfileCLILinux, "https://www.workbuddy.ai/login?state=1"); got != "https://www.workbuddy.ai/login?state=1" {
		t.Fatalf("Global auth URL unexpectedly modified: %q", got)
	}
	if got := ChatPathsForProfile(RegionGlobal, CNProfileDesktop); len(got) != 2 || got[0] != "/v2/chat/completions" || got[1] != "/console/chat/completions" {
		t.Fatalf("Global ChatPathsForProfile drifted: %v", got)
	}
	if body := RefreshBodyForProfile(RegionGlobal, CNProfileDesktop); body != nil {
		t.Fatalf("Global RefreshBodyForProfile must stay nil, got %q", string(body))
	}

	opts := HeaderOptions{
		UAStyle:       UAStyleDesktop,
		ClientVersion: DefaultClientVersion,
		CLIVersion:    DefaultCLIVersion,
	}
	acct := AccountContext{
		UID:         "uid-global-1",
		Domain:      "www.workbuddy.ai",
		AccessToken: "gl-at-1",
		CNProfile:   CNProfileDesktop, // Global must ignore any stray CNProfile.
	}

	loginH := LoginHeadersForProfile(RegionGlobal, CNProfileDesktop, epLegacy)
	if loginH.Get("User-Agent") != "CLI/2.63.2 CodeBuddy/2.63.2" ||
		loginH.Get("Origin") != "https://www.workbuddy.ai" ||
		loginH.Get("Referer") != "https://www.workbuddy.ai/" ||
		loginH.Get("X-Requested-With") != "XMLHttpRequest" {
		t.Fatalf("Global LoginHeaders drifted: %v", loginH)
	}

	chatH := ChatHeaders(RegionGlobal, epLegacy, opts, acct, "conv-gl-1")
	if chatH.Get("User-Agent") != "WorkBuddy AI/5.11.3" ||
		chatH.Get("Origin") != "https://www.workbuddy.ai" ||
		chatH.Get("X-Domain") != "www.workbuddy.ai" ||
		chatH.Get("X-No-Enterprise-Id") != "1" ||
		chatH.Get("X-Conversation-ID") != "conv-gl-1" {
		t.Fatalf("Global ChatHeaders drifted: %v", chatH)
	}

	billingH := BillingHeaders(RegionGlobal, epLegacy, opts, acct)
	if billingH.Get("User-Agent") != "WorkBuddy/5.11.3" ||
		billingH.Get("Accept-Language") != "en-US" ||
		billingH.Get("X-CodeBuddy-Request") != "1" ||
		billingH.Get("X-Domain") != "www.workbuddy.ai" ||
		billingH.Get("Origin") != "" {
		t.Fatalf("Global BillingHeaders drifted: %v", billingH)
	}
	v3H := V3ConfigHeaders(RegionGlobal, epLegacy, opts, acct)
	if v3H.Get("User-Agent") != "WorkBuddy/5.11.3 WorkBuddy AI/5.11.3 CLI/2.63.2" ||
		v3H.Get("Origin") != "https://www.workbuddy.ai" {
		t.Fatalf("Global V3ConfigHeaders drifted: %v", v3H)
	}

	refreshH := RefreshHeaders(RegionGlobal, epLegacy, opts, acct, "gl-rt-1")
	if refreshH.Get("User-Agent") != "WorkBuddy AI/5.11.3" ||
		refreshH.Get("Authorization") != "Bearer gl-at-1" ||
		refreshH.Get("X-Refresh-Token") != "gl-rt-1" ||
		refreshH.Get("X-Auth-Refresh-Source") != "plugin" ||
		refreshH.Get("Origin") != "https://www.workbuddy.ai" {
		t.Fatalf("Global RefreshHeaders drifted: %v", refreshH)
	}
}

func TestCNProfileHeaderAllowDenyMatrix(t *testing.T) {
	opts := HeaderOptions{
		UAStyle:       UAStyleDesktop,
		ClientVersion: DefaultClientVersion,
		CLIVersion:    DefaultCLIVersion,
		DeviceToken:   "global-cfg-device-token",
	}

	// --- 1. CN desktop ---
	epDesk := ResolveEndpointsForProfile(RegionCN, CNProfileDesktop, "", "")
	if epDesk.ChatBase != "https://www.workbuddy.cn" || epDesk.BillingBase != "https://www.workbuddy.cn" {
		t.Fatalf("CN desktop endpoints = %+v, want https://www.workbuddy.cn", epDesk)
	}
	if got := AuthStatePathForProfile(RegionCN, CNProfileDesktop); got != "/v2/plugin/auth/state?platform=workbuddy" {
		t.Fatalf("CN desktop AuthStatePath = %q", got)
	}
	if got := ChatPathsForProfile(RegionCN, CNProfileDesktop); len(got) != 1 || got[0] != "/v2/chat/completions" {
		t.Fatalf("CN desktop ChatPaths = %v, want only /v2/chat/completions", got)
	}
	if got := string(RefreshBodyForProfile(RegionCN, CNProfileDesktop)); got != "{}" {
		t.Fatalf("CN desktop RefreshBody = %q, want {}", got)
	}

	deskLogin := LoginHeadersForProfile(RegionCN, CNProfileDesktop, epDesk)
	if deskLogin.Get("User-Agent") != DesktopUA || deskLogin.Get("Origin") != "https://www.workbuddy.cn" || deskLogin.Get("X-Requested-With") != "XMLHttpRequest" {
		t.Fatalf("CN desktop LoginHeaders mismatch: %v", deskLogin)
	}

	// Desktop personal chat headers: allowlist & denylist.
	deskPersonal := AccountContext{
		UID:         "uid-desk-1",
		Domain:      "www.codebuddy.cn",
		AccessToken: "desk-at-1",
		CNProfile:   CNProfileDesktop,
	}
	chatDesk := ChatHeaders(RegionCN, epDesk, opts, deskPersonal, "")
	if chatDesk.Get("User-Agent") != DesktopUA {
		t.Fatalf("desktop chat UA = %q, want %q", chatDesk.Get("User-Agent"), DesktopUA)
	}
	if chatDesk.Get("X-Domain") != "www.workbuddy.cn" ||
		chatDesk.Get("X-Product") != "SaaS" ||
		chatDesk.Get("X-IDE-Name") != "WorkBuddy" ||
		chatDesk.Get("X-IDE-Type") != "WorkBuddy" ||
		chatDesk.Get("X-IDE-Version") != DesktopClientVersion ||
		chatDesk.Get("X-Client-Version") != DesktopClientVersion ||
		chatDesk.Get("X-Client-Product") != "WorkBuddy" ||
		chatDesk.Get("X-Agent-Purpose") != "conversation" ||
		chatDesk.Get("X-Agent-Core") != "agent-cli" ||
		chatDesk.Get("X-Agent-Intent") != "craft" ||
		chatDesk.Get("X-Agent-Runtime") != "local-agent" ||
		chatDesk.Get("X-Agent-Type") != "main" {
		t.Fatalf("desktop chat required headers missing: %v", chatDesk)
	}
	if !uuidV4Pattern.MatchString(chatDesk.Get("X-Conversation-ID")) {
		t.Fatalf("desktop X-Conversation-ID = %q, want standard UUIDv4", chatDesk.Get("X-Conversation-ID"))
	}
	forbiddenDeskChat := []string{
		"Origin", "Referer", "X-Requested-With", "X-CodeBuddy-Request", "Accept-Language",
		"X-No-Enterprise-Id", "X-No-Department-Info", "X-No-Authorization", "X-No-User-Id",
		"X-Machine-ID", "X-Session-ID", "X-Device-Token",
	}
	for _, k := range forbiddenDeskChat {
		if v := chatDesk.Get(k); v != "" {
			t.Fatalf("desktop personal chat must NOT send %q (got %q)", k, v)
		}
	}

	// Desktop enterprise chat headers + explicit per-account DeviceToken.
	deskEnt := deskPersonal
	deskEnt.EnterpriseID = "ent-99"
	deskEnt.Domain = "corp.tencent.com"
	deskEnt.DeviceToken = "real-account-device-token"
	chatDeskEnt := ChatHeaders(RegionCN, epDesk, opts, deskEnt, "conv-fixed")
	if chatDeskEnt.Get("X-Enterprise-Id") != "ent-99" || chatDeskEnt.Get("X-Domain") != "corp.tencent.com" || chatDeskEnt.Get("X-Device-Token") != "real-account-device-token" {
		t.Fatalf("desktop enterprise chat headers mismatch: %v", chatDeskEnt)
	}

	// Desktop refresh headers: must NOT send Authorization, X-User-Id, X-Device-Token, X-Machine-ID, X-Session-ID.
	deskRefresh := RefreshHeaders(RegionCN, epDesk, opts, deskEnt, "desk-rt-1")
	if deskRefresh.Get("User-Agent") != DesktopUA ||
		deskRefresh.Get("X-Refresh-Token") != "desk-rt-1" ||
		deskRefresh.Get("X-Auth-Refresh-Source") != "plugin" ||
		deskRefresh.Get("X-Client-Version") != DesktopClientVersion ||
		deskRefresh.Get("X-Client-Product") != "WorkBuddy" ||
		deskRefresh.Get("X-Enterprise-Id") != "ent-99" {
		t.Fatalf("desktop RefreshHeaders mismatch: %v", deskRefresh)
	}
	for _, k := range []string{"Authorization", "X-User-Id", "X-Device-Token", "X-Machine-ID", "X-Session-ID", "Origin", "Referer"} {
		if v := deskRefresh.Get(k); v != "" {
			t.Fatalf("desktop RefreshHeaders must NOT send %q (got %q)", k, v)
		}
	}

	// Desktop billing headers: no Origin/Referer/X-Machine-ID/X-Session-ID.
	deskBilling := BillingHeaders(RegionCN, epDesk, opts, deskPersonal)
	for _, k := range []string{"Origin", "Referer", "X-Machine-ID", "X-Session-ID", "X-Device-Token"} {
		if v := deskBilling.Get(k); v != "" {
			t.Fatalf("desktop BillingHeaders must NOT send %q (got %q)", k, v)
		}
	}

	// --- 2. CN cli-linux ---
	epCLI := ResolveEndpointsForProfile(RegionCN, CNProfileCLILinux, "", "")
	if epCLI.ChatBase != "https://copilot.tencent.com" || epCLI.BillingBase != "https://www.codebuddy.cn" {
		t.Fatalf("CN cli-linux endpoints = %+v", epCLI)
	}
	decorated := DecorateAuthURLForProfile(RegionCN, CNProfileCLILinux, "https://copilot.tencent.com/login?state=abc")
	u, err := url.Parse(decorated)
	if err != nil || u.Query().Get("version") != "2.191.3" {
		t.Fatalf("cli-linux decorated URL = %q, want version=2.191.3", decorated)
	}
	// Existing version param must be preserved.
	if same := DecorateAuthURLForProfile(RegionCN, CNProfileCLILinux, "https://copilot.tencent.com/login?state=abc&version=9.9.9"); !strings.Contains(same, "version=9.9.9") {
		t.Fatalf("cli-linux overwrote existing version: %q", same)
	}
	if got := string(RefreshBodyForProfile(RegionCN, CNProfileCLILinux)); got != "{}" {
		t.Fatalf("cli-linux RefreshBody = %q, want {}", got)
	}

	cliAcct := AccountContext{UID: "uid-cli-1", AccessToken: "cli-at-1", DeviceToken: "dev-ignored", CNProfile: CNProfileCLILinux}
	cliChat := ChatHeaders(RegionCN, epCLI, opts, cliAcct, "")
	if cliChat.Get("User-Agent") != CLILinuxUA ||
		cliChat.Get("X-Client-Platform") != "linux" ||
		cliChat.Get("x-stainless-os") != "Linux" ||
		cliChat.Get("X-IDE-Type") != "CLI" ||
		cliChat.Get("X-IDE-Name") != "CLI" ||
		cliChat.Get("X-IDE-Version") != "2.191.3" {
		t.Fatalf("cli-linux ChatHeaders mismatch: %v", cliChat)
	}
	for _, k := range []string{"Origin", "Referer", "X-Device-Token", "X-Machine-ID", "X-Session-ID"} {
		if v := cliChat.Get(k); v != "" {
			t.Fatalf("cli-linux ChatHeaders must NOT send %q (got %q)", k, v)
		}
	}

	cliRefresh := RefreshHeaders(RegionCN, epCLI, opts, cliAcct, "cli-rt-1")
	if cliRefresh.Get("User-Agent") != CLILinuxUA || cliRefresh.Get("X-Refresh-Token") != "cli-rt-1" {
		t.Fatalf("cli-linux RefreshHeaders mismatch: %v", cliRefresh)
	}
	for _, k := range []string{"Authorization", "X-User-Id", "Origin", "Referer", "X-Device-Token"} {
		if v := cliRefresh.Get(k); v != "" {
			t.Fatalf("cli-linux RefreshHeaders must NOT send %q (got %q)", k, v)
		}
	}

	// --- 3. CN legacy ---
	epLeg := ResolveEndpointsForProfile(RegionCN, CNProfileLegacy, "", "")
	if epLeg.ChatBase != "https://copilot.tencent.com" || epLeg.BillingBase != "https://www.codebuddy.cn" {
		t.Fatalf("CN legacy endpoints drifted: %+v", epLeg)
	}
	if body := RefreshBodyForProfile(RegionCN, CNProfileLegacy); body != nil {
		t.Fatalf("CN legacy RefreshBody = %q, want nil", string(body))
	}
}
