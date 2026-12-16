package region

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// Region represents a WorkBuddy deployment region.
type Region string

const (
	RegionCN     Region = "cn"
	RegionGlobal Region = "global"

	ProviderCN     = "workbuddy-cn"
	ProviderGlobal = "workbuddy-global"

	DefaultChatBaseCN        = "https://copilot.tencent.com"
	DefaultBillingBaseCN     = "https://www.codebuddy.cn"
	DefaultOriginCN          = "https://www.codebuddy.cn"
	DefaultChatBaseGlobal    = "https://www.workbuddy.ai"
	DefaultBillingBaseGlobal = "https://www.workbuddy.ai"
	DefaultOriginGlobal      = "https://www.workbuddy.ai"

	DefaultClientVersion = "5.11.3"
	DefaultCLIVersion    = "2.63.2"
	DefaultLoginUA       = "CLI/2.63.2 CodeBuddy/2.63.2"

	UAStyleDesktop = "desktop"
	UAStyleCLI     = "cli"

	V3ConfigPath        = "/v3/config"
	AuthStatePath       = "/v2/plugin/auth/state?platform=CLI"
	AuthTokenPath       = "/v2/plugin/auth/token"
	AuthAccountPath     = "/v2/plugin/login/account"
	AuthRefreshPath     = "/v2/plugin/auth/token/refresh"
	ReportPath          = "/v2/report"
	EnterpriseUsagePath = "/v2/billing/meter/get-enterprise-user-usage"
	GlobalTrialPath     = "/billing/ide/trial"
	GlobalRegisterPath  = "/auth/realms/copilot/overseas/user/register"
	GlobalCountryPath   = "/billing/area/get-country-code"
	GlobalAccountPath   = "/console/login/account"
)

// Endpoints holds resolved base URLs and origin headers for one region.
type Endpoints struct {
	ChatBase       string
	BillingBase    string
	Origin         string
	Referer        string
	AcceptLanguage string
}

// HeaderOptions configures outbound client identification headers.
type HeaderOptions struct {
	UAStyle              string
	UserAgentOverride    string
	ClientVersion        string
	CLIVersion           string
	ClientName           string
	DisableDeviceHeaders bool
	DeviceToken          string
}

// AccountContext supplies credential-scoped header values.
type AccountContext struct {
	UID          string
	EnterpriseID string
	Domain       string
	AccessToken  string
	DeviceToken  string
}

// FromProvider maps a CPA auth provider identifier to a Region.
func FromProvider(provider string) (Region, bool) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case ProviderCN:
		return RegionCN, true
	case ProviderGlobal:
		return RegionGlobal, true
	default:
		return "", false
	}
}

// Parse normalizes a raw region string ("cn" / "global").
func Parse(raw string) (Region, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cn", ProviderCN:
		return RegionCN, true
	case "global", ProviderGlobal:
		return RegionGlobal, true
	default:
		return "", false
	}
}

// Valid reports whether r is a supported region.
func (r Region) Valid() bool {
	return r == RegionCN || r == RegionGlobal
}

// ProviderID returns the canonical CPA provider slug for r.
func (r Region) ProviderID() string {
	if r == RegionGlobal {
		return ProviderGlobal
	}
	return ProviderCN
}

// DisplayName returns the human-readable edition title.
func (r Region) DisplayName() string {
	if r == RegionGlobal {
		return "WorkBuddy Global"
	}
	return "WorkBuddy CN"
}

// Opposite returns the other region.
func (r Region) Opposite() Region {
	if r == RegionGlobal {
		return RegionCN
	}
	return RegionGlobal
}

// SupportsCheckin reports whether the region supports daily check-in.
func (r Region) SupportsCheckin() bool {
	return r == RegionCN
}

// SupportsTravel reports whether the region supports CN buddy/travel tasks.
func (r Region) SupportsTravel() bool {
	return r == RegionCN
}

// InferFromDomain infers Global for workbuddy.ai domains and CN otherwise.
func InferFromDomain(domain string) Region {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	if idx := strings.IndexByte(d, ':'); idx >= 0 {
		d = d[:idx]
	}
	if d == "workbuddy.ai" || strings.HasSuffix(d, ".workbuddy.ai") {
		return RegionGlobal
	}
	return RegionCN
}

// ResolveEndpoints computes region endpoints applying optional global base overrides.
func ResolveEndpoints(r Region, globalChatOverride, globalBillingOverride string) Endpoints {
	if r == RegionGlobal {
		chatBase := trimTrailingSlash(globalChatOverride)
		if chatBase == "" {
			chatBase = DefaultChatBaseGlobal
		}
		billingBase := trimTrailingSlash(globalBillingOverride)
		if billingBase == "" {
			billingBase = DefaultBillingBaseGlobal
		}
		origin := DefaultOriginGlobal
		return Endpoints{
			ChatBase:       chatBase,
			BillingBase:    billingBase,
			Origin:         origin,
			Referer:        origin + "/",
			AcceptLanguage: "en-US",
		}
	}
	return Endpoints{
		ChatBase:       DefaultChatBaseCN,
		BillingBase:    DefaultBillingBaseCN,
		Origin:         DefaultOriginCN,
		Referer:        DefaultOriginCN + "/",
		AcceptLanguage: "zh-CN",
	}
}

// ChatPaths returns ordered upstream chat completion endpoints for r.
func ChatPaths(_ Region) []string {
	return []string{"/v2/chat/completions", "/console/chat/completions"}
}

// UserResourcePaths returns ordered billing user-resource endpoints for r.
func UserResourcePaths(r Region) []string {
	if r == RegionGlobal {
		return []string{"/billing/meter/get-user-resource", "/v2/billing/meter/get-user-resource"}
	}
	return []string{"/v2/billing/meter/get-user-resource"}
}

// DailyCheckinPaths returns ordered daily check-in endpoints for r.
func DailyCheckinPaths(r Region) []string {
	if r == RegionGlobal {
		return []string{"/billing/meter/daily-checkin", "/v2/billing/meter/daily-checkin"}
	}
	return []string{"/v2/billing/meter/daily-checkin"}
}

// EnterpriseModelPaths returns ordered enterprise model catalog endpoints for r.
func EnterpriseModelPaths(r Region) []string {
	if r == RegionGlobal {
		return []string{"/v2/enterprises/personal/models", "/console/enterprises/personal/models"}
	}
	return []string{"/console/enterprises/personal/models"}
}

// DeviceFingerprint deterministically derives stable X-Machine-ID and X-Session-ID for uid.
func DeviceFingerprint(uid string) (machineID, sessionID string) {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return "", ""
	}
	m := sha256.Sum256([]byte("wb2a:machine:" + uid))
	s := sha256.Sum256([]byte("wb2a:session:" + uid))
	return hex.EncodeToString(m[:])[:36], hex.EncodeToString(s[:])[:36]
}

// UA builds the primary User-Agent header for r under opts.
func UA(r Region, opts HeaderOptions) string {
	if override := strings.TrimSpace(opts.UserAgentOverride); override != "" {
		return override
	}
	ver := normalizedClientVersion(opts.ClientVersion)
	style := strings.ToLower(strings.TrimSpace(opts.UAStyle))
	if style == UAStyleCLI {
		return CLIUA(r, opts)
	}
	if r == RegionGlobal {
		return "WorkBuddy AI/" + ver
	}
	return "WorkBuddy/" + ver
}

// CLIUA builds the 3-segment CLI User-Agent required by /v3/config on both realms.
func CLIUA(r Region, opts HeaderOptions) string {
	ver := normalizedClientVersion(opts.ClientVersion)
	cliVer := normalizedCLIVersion(opts.CLIVersion)
	platform := "WorkBuddy"
	if r == RegionGlobal {
		platform = "WorkBuddy AI"
	}
	return fmt.Sprintf("WorkBuddy/%s %s/%s CLI/%s", ver, platform, ver, cliVer)
}

// BillingUA returns the single-segment billing/checkin User-Agent.
func BillingUA(opts HeaderOptions) string {
	if strings.EqualFold(strings.TrimSpace(opts.ClientName), "SaaS") {
		return ""
	}
	return "WorkBuddy/" + normalizedClientVersion(opts.ClientVersion)
}

// LoginHeaders returns headers used for OAuth state/token/account calls.
func LoginHeaders(_ Region, ep Endpoints) http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/plain, */*")
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("Origin", ep.Origin)
	h.Set("Referer", ep.Referer)
	h.Set("User-Agent", DefaultLoginUA)
	return h
}

// CommonHeaders builds shared API headers for r.
func CommonHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext) http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("Origin", ep.Origin)
	h.Set("Referer", ep.Referer)
	h.Set("User-Agent", UA(r, opts))
	h.Set("X-CodeBuddy-Request", "1")
	h.Set("Accept-Language", ep.AcceptLanguage)
	applyDeviceHeaders(h, opts, acct)
	return h
}

// V3ConfigHeaders returns headers for GET /v3/config (forcing 3-part CLI UA to avoid 12403).
func V3ConfigHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext) http.Header {
	h := CommonHeaders(r, ep, opts, acct)
	h.Set("User-Agent", CLIUA(r, opts))
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	return h
}

// ChatHeaders builds full outbound chat completion headers strictly fenced to r.
func ChatHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext, conversationID string) http.Header {
	h := CommonHeaders(r, ep, opts, acct)
	h.Set("Accept", "application/json, text/event-stream")

	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	} else {
		h.Set("X-No-Authorization", "1")
	}

	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	} else {
		h.Set("X-No-User-Id", "1")
	}

	if r == RegionGlobal {
		// Global strictly omits enterprise ID and forces www.workbuddy.ai domain.
		h.Set("X-No-Enterprise-Id", "1")
		h.Set("X-Domain", "www.workbuddy.ai")
	} else {
		if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
			h.Set("X-Enterprise-Id", ent)
		} else {
			h.Set("X-No-Enterprise-Id", "1")
		}
		if dom := strings.TrimSpace(acct.Domain); dom != "" {
			h.Set("X-Domain", dom)
		} else {
			h.Set("X-No-Department-Info", "1")
		}
	}

	if strings.EqualFold(strings.TrimSpace(opts.ClientName), "SaaS") {
		h.Set("X-Product", "SaaS")
	} else {
		ver := normalizedClientVersion(opts.ClientVersion)
		h.Set("X-Agent-Purpose", "conversation")
		h.Set("X-IDE-Name", "WorkBuddy")
		h.Set("X-IDE-Type", "WorkBuddy")
		h.Set("X-IDE-Version", ver)
		h.Set("X-Product", "WorkBuddy")
	}

	msgID := randomHex32()
	reqID := randomHex32()
	traceID := randomHex32()
	if conv := strings.TrimSpace(conversationID); conv != "" {
		h.Set("X-Conversation-ID", conv)
	}
	h.Set("X-Conversation-Request-ID", reqID)
	h.Set("X-Conversation-Message-ID", msgID)
	h.Set("X-Request-ID", msgID)
	h.Set("X-Root-Request-ID", reqID)
	h.Set("X-Trace-ID", traceID)
	h.Set("X-B3-TraceId", traceID)
	h.Set("X-B3-SpanId", msgID[:16])
	h.Set("X-B3-Sampled", "1")

	return h
}

// BillingHeaders builds headers for billing, credits, check-in, report, and growth endpoints.
func BillingHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext) http.Header {
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("X-CodeBuddy-Request", "1")
	h.Set("Accept-Language", ep.AcceptLanguage)
	if ua := BillingUA(opts); ua != "" {
		h.Set("User-Agent", ua)
	}
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	if r != RegionGlobal {
		if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
			h.Set("X-Enterprise-Id", ent)
			h.Set("X-Tenant-Id", ent)
		}
		if dom := strings.TrimSpace(acct.Domain); dom != "" {
			h.Set("X-Domain", dom)
		}
	} else {
		h.Set("X-Domain", "www.workbuddy.ai")
	}
	applyDeviceHeaders(h, opts, acct)
	return h
}

// RefreshHeaders builds headers for POST /v2/plugin/auth/token/refresh.
func RefreshHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext, refreshToken string) http.Header {
	h := CommonHeaders(r, ep, opts, acct)
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	if rt := strings.TrimSpace(refreshToken); rt != "" {
		h.Set("X-Refresh-Token", rt)
	}
	if r != RegionGlobal {
		if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
			h.Set("X-Enterprise-Id", ent)
		}
	}
	h.Set("X-Auth-Refresh-Source", "plugin")
	return h
}

func applyDeviceHeaders(h http.Header, opts HeaderOptions, acct AccountContext) {
	if !opts.DisableDeviceHeaders {
		if machineID, sessionID := DeviceFingerprint(acct.UID); machineID != "" {
			h.Set("X-Machine-ID", machineID)
			h.Set("X-Session-ID", sessionID)
		}
	}
	devTok := strings.TrimSpace(acct.DeviceToken)
	if devTok == "" {
		devTok = strings.TrimSpace(opts.DeviceToken)
	}
	if devTok != "" {
		h.Set("X-Device-Token", devTok)
	}
}

func normalizedClientVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return DefaultClientVersion
	}
	return v
}

func normalizedCLIVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return DefaultCLIVersion
	}
	return v
}

func trimTrailingSlash(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func randomHex32() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}
