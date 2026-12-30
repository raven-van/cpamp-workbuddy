package region

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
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

	// CN outbound profile identifiers (opt-in; legacy remains default).
	CNProfileLegacy   = "legacy"
	CNProfileDesktop  = "desktop"
	CNProfileCLILinux = "cli-linux"
	DefaultCNProfile  = CNProfileLegacy

	// Dedicated CN desktop (WorkBuddy 5.13.x) and Linux CLI (2.191.3) suite constants.
	// Global constants above remain frozen at v0.1.4 values.
	DesktopChatBaseCN     = "https://www.workbuddy.cn"
	DesktopBillingBaseCN  = "https://www.workbuddy.cn"
	DesktopOriginCN       = "https://www.workbuddy.cn"
	DesktopClientVersion  = "5.13.4"
	DesktopCLIVersion     = "2.185.0"
	DesktopClientPlatform = "macos"
	DefaultCNDeviceName   = "MacBook-Pro"
	DesktopUA             = "WorkBuddy/" + DesktopClientVersion + " WorkBuddy/" + DesktopClientVersion + " CLI/" + DesktopCLIVersion

	CLILinuxVersion = "2.191.3"
	CLILinuxUA      = "CLI/" + CLILinuxVersion + " CodeBuddy/" + CLILinuxVersion

	UAStyleDesktop = "desktop"
	UAStyleCLI     = "cli"

	V3ConfigPath             = "/v3/config"
	AuthStatePath            = "/v2/plugin/auth/state?platform=CLI"
	AuthStatePathDesktop     = "/v2/plugin/auth/state?platform=workbuddy"
	AuthTokenPath            = "/v2/plugin/auth/token"
	AuthAccountPath          = "/v2/plugin/login/account"
	AuthAccountDesktopPath   = "/v2/plugin/account"
	AuthRefreshPath          = "/v2/plugin/auth/token/refresh"
	AuthSessionReportPath    = "/v2/plugin/auth/sessions/report"
	AuthSessionHeartbeatPath = "/v2/plugin/auth/sessions/heartbeat"
	AuthSessionStatusPath    = "/v2/plugin/auth/sessions/status"
	ReportPath               = "/v2/report"
	EnterpriseUsagePath      = "/v2/billing/meter/get-enterprise-user-usage"
	GlobalTrialPath          = "/billing/ide/trial"
	GlobalRegisterPath       = "/auth/realms/copilot/overseas/user/register"
	GlobalCountryPath        = "/billing/area/get-country-code"
	GlobalAccountPath        = "/console/login/account"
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
	DesktopClientVersion string
	DesktopCLIVersion    string
	ClientName           string
	DisableDeviceHeaders bool
	DeviceToken          string
}

// AccountContext supplies credential-scoped header values.
type AccountContext struct {
	UID             string
	EnterpriseID    string
	Domain          string
	AccessToken     string
	DeviceToken     string
	CNProfile       string
	Nickname        string
	DeviceID        string
	ChannelDeviceID string
	DeviceName      string
}

// DesktopHeaderOrder defines the canonical HTTP/1.1 header order and exact wire
// casing used when cn_wire_profile_enabled is true for CN desktop requests.
var DesktopHeaderOrder = []string{
	"Accept",
	"Content-Type",
	"Content-Encoding",
	"User-Agent",
	"Authorization",
	"X-Auth-Method",
	"X-User-Id",
	"X-Userinfo",
	"X-Domain",
	"X-Enterprise-Id",
	"X-Device-Id",
	"X-Device-Token",
	"X-Product",
	"X-IDE-Name",
	"X-IDE-Type",
	"X-IDE-Version",
	"X-Client-Version",
	"X-Client-Platform",
	"X-Client-Product",
	"X-Feature-Module",
	"X-Agent-Purpose",
	"X-Agent-Core",
	"X-Agent-Intent",
	"X-Agent-Runtime",
	"X-Agent-Type",
	"X-Conversation-ID",
	"X-Conversation-Request-ID",
	"X-Conversation-Message-ID",
	"X-Request-ID",
	"X-Root-Request-ID",
	"X-Trace-ID",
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

// DesktopWireProfile builds a fresh HTTPWireProfile for CN desktop requests
// with HTTP1Only enabled and canonical header ordering/casing.
func DesktopWireProfile() *pluginapi.HTTPWireProfile {
	order := make([]string, len(DesktopHeaderOrder))
	copy(order, DesktopHeaderOrder)
	return &pluginapi.HTTPWireProfile{
		HTTP1Only:     true,
		HeaderProfile: order,
	}
}

// ResolvedDesktopClientVersion returns the configured CN desktop client version
// or falls back to DesktopClientVersion (5.13.4).
func ResolvedDesktopClientVersion(opts HeaderOptions) string {
	if v := strings.TrimSpace(opts.DesktopClientVersion); v != "" {
		return v
	}
	return DesktopClientVersion
}

// ResolvedDesktopCLIVersion returns the configured CN desktop CLI version
// or falls back to DesktopCLIVersion (2.185.0).
func ResolvedDesktopCLIVersion(opts HeaderOptions) string {
	if v := strings.TrimSpace(opts.DesktopCLIVersion); v != "" {
		return v
	}
	return DesktopCLIVersion
}

// DesktopUAForOptions constructs the WorkBuddy CN desktop User-Agent using any
// configured desktop client/CLI version overrides.
func DesktopUAForOptions(opts HeaderOptions) string {
	ver := ResolvedDesktopClientVersion(opts)
	cliVer := ResolvedDesktopCLIVersion(opts)
	return "WorkBuddy/" + ver + " WorkBuddy/" + ver + " CLI/" + cliVer
}

// ParseCNProfile validates and normalizes a raw cn_profile value.
// Empty input resolves to CNProfileLegacy.
func ParseCNProfile(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", CNProfileLegacy:
		return CNProfileLegacy, true
	case CNProfileDesktop:
		return CNProfileDesktop, true
	case CNProfileCLILinux:
		return CNProfileCLILinux, true
	default:
		return "", false
	}
}

// NormalizeCNProfile returns a canonical CN profile, falling back to legacy.
func NormalizeCNProfile(raw string) string {
	if p, ok := ParseCNProfile(raw); ok {
		return p
	}
	return CNProfileLegacy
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
	return r.Valid()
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

// ResolveEndpointsForProfile resolves endpoints for r under cnProfile.
// Global always delegates to ResolveEndpoints unchanged.
func ResolveEndpointsForProfile(r Region, cnProfile, globalChatOverride, globalBillingOverride string) Endpoints {
	if r == RegionGlobal {
		return ResolveEndpoints(RegionGlobal, globalChatOverride, globalBillingOverride)
	}
	switch NormalizeCNProfile(cnProfile) {
	case CNProfileDesktop:
		return Endpoints{
			ChatBase:       DesktopChatBaseCN,
			BillingBase:    DesktopBillingBaseCN,
			Origin:         DesktopOriginCN,
			Referer:        DesktopOriginCN + "/",
			AcceptLanguage: "zh-CN",
		}
	case CNProfileCLILinux:
		return ResolveEndpoints(RegionCN, "", "")
	default:
		return ResolveEndpoints(RegionCN, "", "")
	}
}

// AuthStatePathForProfile returns the OAuth state initiation path for (r, cnProfile).
func AuthStatePathForProfile(r Region, cnProfile string) string {
	if r == RegionCN && NormalizeCNProfile(cnProfile) == CNProfileDesktop {
		return AuthStatePathDesktop
	}
	return AuthStatePath
}

// DecorateAuthURLForProfile adjusts the upstream authorization URL for profiles
// that require an explicit version query parameter (cli-linux).
func DecorateAuthURLForProfile(r Region, cnProfile, rawURL string) string {
	if r != RegionCN || NormalizeCNProfile(cnProfile) != CNProfileCLILinux {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	if strings.TrimSpace(q.Get("version")) == "" {
		q.Set("version", CLILinuxVersion)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// ChatPaths returns ordered upstream chat completion endpoints for r.
func ChatPaths(_ Region) []string {
	return []string{"/v2/chat/completions", "/console/chat/completions"}
}

// ChatPathsForProfile returns ordered chat endpoints for (r, cnProfile).
// The CN desktop profile only uses the verified /v2/chat/completions endpoint.
func ChatPathsForProfile(r Region, cnProfile string) []string {
	if r == RegionCN && NormalizeCNProfile(cnProfile) == CNProfileDesktop {
		return []string{"/v2/chat/completions"}
	}
	return ChatPaths(r)
}

// RefreshBodyForProfile returns the HTTP body for POST /v2/plugin/auth/token/refresh.
// Global and CN legacy keep nil body for wire-level compatibility; CN desktop and
// cli-linux send "{}".
func RefreshBodyForProfile(r Region, cnProfile string) []byte {
	if r == RegionCN {
		switch NormalizeCNProfile(cnProfile) {
		case CNProfileDesktop, CNProfileCLILinux:
			return []byte("{}")
		}
	}
	return nil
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
		return []string{"/v2/billing/meter/daily-checkin", "/billing/meter/daily-checkin"}
	}
	return []string{"/v2/billing/meter/daily-checkin"}
}

// EnterpriseModelPaths returns ordered enterprise model catalog endpoints for r.
func EnterpriseModelPaths(_ Region) []string {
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
func LoginHeaders(r Region, ep Endpoints) http.Header {
	return LoginHeadersForProfile(r, CNProfileLegacy, ep)
}

// LoginHeadersForProfile returns OAuth login headers tailored to (r, cnProfile).
// Global and CN legacy remain byte-for-byte identical to v0.1.4.
func LoginHeadersForProfile(r Region, cnProfile string, ep Endpoints) http.Header {
	if r == RegionCN {
		switch NormalizeCNProfile(cnProfile) {
		case CNProfileDesktop:
			h := make(http.Header)
			h.Set("Content-Type", "application/json")
			h.Set("Accept", "application/json, text/plain, */*")
			h.Set("X-Requested-With", "XMLHttpRequest")
			h.Set("Origin", ep.Origin)
			h.Set("Referer", ep.Referer)
			h.Set("User-Agent", DesktopUA)
			return h
		case CNProfileCLILinux:
			h := make(http.Header)
			h.Set("Content-Type", "application/json")
			h.Set("Accept", "application/json, text/plain, */*")
			h.Set("User-Agent", CLILinuxUA)
			h.Set("X-Client-Platform", "linux")
			h.Set("x-stainless-os", "Linux")
			h.Set("X-IDE-Type", "CLI")
			h.Set("X-IDE-Name", "CLI")
			h.Set("X-IDE-Version", CLILinuxVersion)
			return h
		}
	}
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
	if r == RegionCN {
		switch NormalizeCNProfile(acct.CNProfile) {
		case CNProfileDesktop:
			return desktopCatalogHeaders(opts, acct)
		case CNProfileCLILinux:
			return cliLinuxCatalogHeaders(acct)
		}
	}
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

// CatalogHeaders builds headers for enterprise/personal model catalog discovery.
func CatalogHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext) http.Header {
	if r == RegionCN {
		switch NormalizeCNProfile(acct.CNProfile) {
		case CNProfileDesktop:
			return desktopCatalogHeaders(opts, acct)
		case CNProfileCLILinux:
			return cliLinuxCatalogHeaders(acct)
		}
	}
	h := CommonHeaders(r, ep, opts, acct)
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	if r == RegionGlobal {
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
	return h
}

// ChatHeaders builds full outbound chat completion headers strictly fenced to r.
func ChatHeaders(r Region, ep Endpoints, opts HeaderOptions, acct AccountContext, conversationID string) http.Header {
	if r == RegionCN {
		switch NormalizeCNProfile(acct.CNProfile) {
		case CNProfileDesktop:
			return desktopChatHeaders(opts, acct, conversationID)
		case CNProfileCLILinux:
			return cliLinuxChatHeaders(acct, conversationID)
		}
	}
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
	if r == RegionCN {
		switch NormalizeCNProfile(acct.CNProfile) {
		case CNProfileDesktop:
			return desktopBillingHeaders(opts, acct)
		case CNProfileCLILinux:
			return cliLinuxBillingHeaders(acct)
		}
	}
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
	if r == RegionCN {
		switch NormalizeCNProfile(acct.CNProfile) {
		case CNProfileDesktop:
			return desktopRefreshHeaders(opts, acct, refreshToken)
		case CNProfileCLILinux:
			return cliLinuxRefreshHeaders(acct, refreshToken)
		}
	}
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

// NewUUIDv4 generates a random RFC 4122 version-4 UUID string.
func NewUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// DeterministicUUIDv5 computes a deterministic RFC 4122 version-5 style UUID
// using SHA-256 over a fixed namespace and length-prefixed input parts.
func DeterministicUUIDv5(namespace string, parts ...string) string {
	h := sha256.New()
	writePart := func(s string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writePart(namespace)
	for _, p := range parts {
		writePart(p)
	}
	sum := h.Sum(nil)
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// DesktopLoginStateHeaders builds the 5.13.x CN desktop headers for
// POST /v2/plugin/auth/state?platform=workbuddy including device metadata.
func DesktopLoginStateHeaders(ep Endpoints, opts HeaderOptions, deviceID, channelDeviceID, deviceName string) http.Header {
	h := LoginHeadersForProfile(RegionCN, CNProfileDesktop, ep)
	clientVer := ResolvedDesktopClientVersion(opts)
	h.Set("User-Agent", DesktopUAForOptions(opts))
	if id := strings.TrimSpace(deviceID); id != "" {
		h.Set("X-Device-Id", id)
	}
	if cid := strings.TrimSpace(channelDeviceID); cid != "" {
		h.Set("X-Channel-Device-Id", cid)
	}
	if name := strings.TrimSpace(deviceName); name != "" {
		h.Set("X-Device-Name", name)
	}
	h.Set("X-Client-Platform", DesktopClientPlatform)
	h.Set("X-Client-Version", clientVer)
	h.Set("X-Client-Product", "WorkBuddy")
	return h
}

// DesktopSessionHeaders builds the 5.13.x CN desktop headers for online session
// lifecycle endpoints (/v2/plugin/auth/sessions/*) and GET /v2/plugin/account.
func DesktopSessionHeaders(opts HeaderOptions, acct AccountContext) http.Header {
	clientVer := ResolvedDesktopClientVersion(opts)
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", DesktopUAForOptions(opts))
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
		if dom := strings.TrimSpace(acct.Domain); dom != "" {
			h.Set("X-Domain", dom)
		} else {
			h.Set("X-Domain", "www.workbuddy.cn")
		}
	} else {
		h.Set("X-Domain", "www.workbuddy.cn")
	}
	if devID := strings.TrimSpace(acct.DeviceID); devID != "" {
		h.Set("X-Device-Id", devID)
	}
	if chDevID := strings.TrimSpace(acct.ChannelDeviceID); chDevID != "" {
		h.Set("X-Channel-Device-Id", chDevID)
	}
	if devName := strings.TrimSpace(acct.DeviceName); devName != "" {
		h.Set("X-Device-Name", devName)
	}
	h.Set("X-Product", "SaaS")
	h.Set("X-Client-Platform", DesktopClientPlatform)
	h.Set("X-Client-Version", clientVer)
	h.Set("X-Client-Product", "WorkBuddy")
	return h
}

func encodeDesktopUserInfo(acct AccountContext, clientVer, domain string) string {
	meta := map[string]string{
		"product":       "WorkBuddy",
		"platform":      DesktopClientPlatform,
		"clientVersion": clientVer,
		"domain":        domain,
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		meta["uid"] = uid
	}
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		meta["enterpriseId"] = ent
	}
	if nick := strings.TrimSpace(acct.Nickname); nick != "" {
		meta["nickname"] = nick
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func desktopChatHeaders(opts HeaderOptions, acct AccountContext, conversationID string) http.Header {
	clientVer := ResolvedDesktopClientVersion(opts)
	ua := DesktopUAForOptions(opts)

	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("User-Agent", ua)
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	h.Set("X-Auth-Method", "bearer")
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	h.Set("X-Product", "SaaS")
	h.Set("X-IDE-Name", "WorkBuddy")
	h.Set("X-IDE-Type", "WorkBuddy")
	h.Set("X-IDE-Version", clientVer)
	h.Set("X-Feature-Module", "local-task")
	h.Set("X-Agent-Purpose", "conversation")
	h.Set("X-Agent-Core", "agent-cli")
	h.Set("X-Agent-Intent", "craft")
	h.Set("X-Agent-Runtime", "local-agent")
	h.Set("X-Agent-Type", "main")
	h.Set("X-Client-Version", clientVer)
	h.Set("X-Client-Platform", DesktopClientPlatform)
	h.Set("X-Client-Product", "WorkBuddy")

	domain := "www.workbuddy.cn"
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
		if dom := strings.TrimSpace(acct.Domain); dom != "" {
			domain = dom
		}
	}
	h.Set("X-Domain", domain)

	if userinfo := encodeDesktopUserInfo(acct, clientVer, domain); userinfo != "" {
		h.Set("X-Userinfo", userinfo)
	}

	if devID := strings.TrimSpace(acct.DeviceID); devID != "" {
		h.Set("X-Device-Id", devID)
	}
	if devTok := strings.TrimSpace(acct.DeviceToken); devTok != "" {
		h.Set("X-Device-Token", devTok)
	}

	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		conv = NewUUIDv4()
	}
	msgID := randomHex32()
	reqID := randomHex32()
	traceID := randomHex32()
	h.Set("X-Conversation-ID", conv)
	h.Set("X-Conversation-Request-ID", reqID)
	h.Set("X-Conversation-Message-ID", msgID)
	h.Set("X-Request-ID", msgID)
	h.Set("X-Root-Request-ID", reqID)
	h.Set("X-Trace-ID", traceID)
	h.Set("X-B3-TraceId", traceID)
	h.Set("X-B3-SpanId", msgID[:16])
	h.Set("X-B3-Sampled", "1")
	h.Set("baggage", fmt.Sprintf("client-product=WorkBuddy,client-version=%s,platform=%s,trace-id=%s", clientVer, DesktopClientPlatform, traceID))

	h.Set("x-stainless-lang", "js")
	h.Set("x-stainless-package-version", "4.104.0")
	h.Set("x-stainless-os", "MacOS")
	h.Set("x-stainless-arch", "arm64")
	h.Set("x-stainless-runtime", "node")
	h.Set("x-stainless-runtime-version", "v22.14.0")
	h.Set("x-stainless-retry-count", "0")
	h.Set("x-stainless-timeout", "600")
	return h
}

func desktopRefreshHeaders(opts HeaderOptions, acct AccountContext, refreshToken string) http.Header {
	clientVer := ResolvedDesktopClientVersion(opts)
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	h.Set("User-Agent", DesktopUAForOptions(opts))
	if rt := strings.TrimSpace(refreshToken); rt != "" {
		h.Set("X-Refresh-Token", rt)
	}
	h.Set("X-Auth-Refresh-Source", "plugin")
	h.Set("X-Client-Version", clientVer)
	h.Set("X-Client-Product", "WorkBuddy")
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
	}
	return h
}

func desktopBillingHeaders(opts HeaderOptions, acct AccountContext) http.Header {
	clientVer := ResolvedDesktopClientVersion(opts)
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", DesktopUAForOptions(opts))
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	h.Set("X-Product", "SaaS")
	h.Set("X-Client-Version", clientVer)
	h.Set("X-Client-Platform", DesktopClientPlatform)
	h.Set("X-Client-Product", "WorkBuddy")
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
		h.Set("X-Tenant-Id", ent)
		if dom := strings.TrimSpace(acct.Domain); dom != "" {
			h.Set("X-Domain", dom)
		} else {
			h.Set("X-Domain", "www.workbuddy.cn")
		}
	} else {
		h.Set("X-Domain", "www.workbuddy.cn")
	}
	if devTok := strings.TrimSpace(acct.DeviceToken); devTok != "" {
		h.Set("X-Device-Token", devTok)
	}
	return h
}

func desktopCatalogHeaders(opts HeaderOptions, acct AccountContext) http.Header {
	clientVer := ResolvedDesktopClientVersion(opts)
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", DesktopUAForOptions(opts))
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	h.Set("X-Product", "SaaS")
	h.Set("X-Client-Version", clientVer)
	h.Set("X-Client-Platform", DesktopClientPlatform)
	h.Set("X-Client-Product", "WorkBuddy")
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
		if dom := strings.TrimSpace(acct.Domain); dom != "" {
			h.Set("X-Domain", dom)
		} else {
			h.Set("X-Domain", "www.workbuddy.cn")
		}
	} else {
		h.Set("X-Domain", "www.workbuddy.cn")
	}
	return h
}

func cliLinuxChatHeaders(acct AccountContext, conversationID string) http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("User-Agent", CLILinuxUA)
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	h.Set("X-Client-Platform", "linux")
	h.Set("x-stainless-os", "Linux")
	h.Set("X-IDE-Type", "CLI")
	h.Set("X-IDE-Name", "CLI")
	h.Set("X-IDE-Version", CLILinuxVersion)
	h.Set("X-Agent-Purpose", "conversation")
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
	}
	if dom := strings.TrimSpace(acct.Domain); dom != "" {
		h.Set("X-Domain", dom)
	}
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		conv = NewUUIDv4()
	}
	msgID := randomHex32()
	reqID := randomHex32()
	traceID := randomHex32()
	h.Set("X-Conversation-ID", conv)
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

func cliLinuxRefreshHeaders(acct AccountContext, refreshToken string) http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	h.Set("User-Agent", CLILinuxUA)
	h.Set("X-Client-Platform", "linux")
	h.Set("x-stainless-os", "Linux")
	h.Set("X-IDE-Type", "CLI")
	h.Set("X-IDE-Name", "CLI")
	h.Set("X-IDE-Version", CLILinuxVersion)
	if rt := strings.TrimSpace(refreshToken); rt != "" {
		h.Set("X-Refresh-Token", rt)
	}
	h.Set("X-Auth-Refresh-Source", "plugin")
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
	}
	return h
}

func cliLinuxBillingHeaders(acct AccountContext) http.Header {
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", CLILinuxUA)
	h.Set("X-Client-Platform", "linux")
	h.Set("x-stainless-os", "Linux")
	h.Set("X-IDE-Type", "CLI")
	h.Set("X-IDE-Name", "CLI")
	h.Set("X-IDE-Version", CLILinuxVersion)
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
		h.Set("X-Tenant-Id", ent)
	}
	if dom := strings.TrimSpace(acct.Domain); dom != "" {
		h.Set("X-Domain", dom)
	}
	return h
}

func cliLinuxCatalogHeaders(acct AccountContext) http.Header {
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", CLILinuxUA)
	h.Set("X-Client-Platform", "linux")
	h.Set("x-stainless-os", "Linux")
	h.Set("X-IDE-Type", "CLI")
	h.Set("X-IDE-Name", "CLI")
	h.Set("X-IDE-Version", CLILinuxVersion)
	if tok := strings.TrimSpace(acct.AccessToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	}
	if uid := strings.TrimSpace(acct.UID); uid != "" {
		h.Set("X-User-Id", uid)
	}
	if ent := strings.TrimSpace(acct.EnterpriseID); ent != "" {
		h.Set("X-Enterprise-Id", ent)
	}
	if dom := strings.TrimSpace(acct.Domain); dom != "" {
		h.Set("X-Domain", dom)
	}
	return h
}
