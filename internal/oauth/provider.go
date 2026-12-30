// Package oauth implements CPA v8 AuthProvider flows for both WorkBuddy regions.
package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// ErrorCodeUpstreamTemporary is the plugin ABI error code for transient
// upstream refresh rejections or uncertain outcomes that must not be treated
// as terminal 401 sign-in failures by the CPA host.
const ErrorCodeUpstreamTemporary = "upstream_temporary"

// ErrSessionDead classifies an upstream refresh failure whose refresh token is
// confirmed revoked/invalidated (for example code 12153 / invalid_grant /
// "Offline user session not found" / WWW-Authenticate session revoked).
var ErrSessionDead = errors.New("workbuddy session dead")

// ErrAuthRejected classifies an upstream refresh HTTP 401 without confirmed
// session revocation evidence (such as a bare APISIX/OpenResty HTML 401).
var ErrAuthRejected = errors.New("workbuddy refresh edge rejected")

// ErrRefreshUncertain classifies a refresh attempt whose HTTP request was sent
// to upstream but failed with a network timeout, transport error, or 5xx,
// leaving one-shot RT consumption uncertain.
var ErrRefreshUncertain = errors.New("workbuddy refresh outcome uncertain")

// RateLimitError classifies an upstream refresh throttling response (HTTP 429).
type RateLimitError struct {
	RetryAfter time.Duration
	Message    string
}

func (e *RateLimitError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = "upstream rate limited"
	}
	return msg
}

const (
	loginSessionTTL        = 15 * time.Minute
	maxExpiresIn           = int64(10 * 365 * 24 * 60 * 60) // 10 years
	defaultRetry           = 60 * time.Second
	refreshReuseWindow     = 20 * time.Second
	refreshUncertainWindow = 60 * time.Second
	maxGenAccounts         = 1024
	maxGenEntriesPerKey    = 8
)

// Provider implements CPA v8 AuthProvider/MultiAuthProvider/AuthProviderEntries
// for both workbuddy-cn and workbuddy-global.
type Provider struct {
	httpClient hostclient.HTTPClient
	logger     hostclient.Logger
	cfgFn      func() config.Config
	flight     *authstore.RefreshFlight

	clockMu sync.RWMutex
	clockFn func() time.Time

	sessionsMu sync.Mutex
	sessions   map[string]*loginSession

	genMu sync.Mutex
	gen   map[string]*accountGenState

	authHostMu sync.RWMutex
	authHost   hostclient.AuthHost

	reloginMu      sync.RWMutex
	reloginTracker *authstore.ReloginTracker

	observerMu         sync.RWMutex
	revocationObserver func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time)
}

type suppressRevocationObserverKey struct{}

// WithSuppressRevocationObserver marks ctx so RefreshCredential does not
// invoke the asynchronous revocationObserver (used when the scheduler itself
// invokes RefreshCredential and handles ErrSessionDead synchronously).
func WithSuppressRevocationObserver(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, suppressRevocationObserverKey{}, true)
}

func shouldSuppressRevocationObserver(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(suppressRevocationObserverKey{}).(bool)
	return v
}

// SetAuthHost attaches an optional CPA AuthHost used during PollLogin to detect
// whether an existing credential was auto-disabled by scheduler_auth.
func (p *Provider) SetAuthHost(h hostclient.AuthHost) {
	if p == nil {
		return
	}
	p.authHostMu.Lock()
	p.authHost = h
	p.authHostMu.Unlock()
}

func (p *Provider) getAuthHost() hostclient.AuthHost {
	if p == nil {
		return nil
	}
	p.authHostMu.RLock()
	h := p.authHost
	p.authHostMu.RUnlock()
	return h
}

// SetReloginTracker attaches a shared tracker recording completed OAuth
// re-logins so asynchronous revocation persistence never overwrites newer tokens.
func (p *Provider) SetReloginTracker(t *authstore.ReloginTracker) {
	if p == nil {
		return
	}
	p.reloginMu.Lock()
	p.reloginTracker = t
	p.reloginMu.Unlock()
}

func (p *Provider) getReloginTracker() *authstore.ReloginTracker {
	if p == nil {
		return nil
	}
	p.reloginMu.RLock()
	t := p.reloginTracker
	p.reloginMu.RUnlock()
	return t
}

// SetRevocationObserver registers a callback invoked when refreshOnce confirms
// Auth401SessionRevoked so revocation metadata can be persisted to disk.
func (p *Provider) SetRevocationObserver(fn func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time)) {
	if p == nil {
		return
	}
	p.observerMu.Lock()
	p.revocationObserver = fn
	p.observerMu.Unlock()
}

func (p *Provider) notifyRevocation(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time) {
	if p == nil || shouldSuppressRevocationObserver(ctx) {
		return
	}
	p.observerMu.RLock()
	fn := p.revocationObserver
	p.observerMu.RUnlock()
	if fn != nil {
		fn(ctx, authID, cred, cls, httpStatus, observedAt)
	}
}

// MarkSessionRevoked immediately marks cred's current token generation (RT when
// present, otherwise AT) revoked in in-process generation state so concurrent
// requests short-circuit right away.
func (p *Provider) MarkSessionRevoked(cred authstore.Credential) {
	if p == nil {
		return
	}
	fp := cred.SessionRevocationFingerprint()
	if fp == "" {
		return
	}
	key := refreshAccountKey(cred.RegionEnum(), cred)
	p.markGenRevoked(key, fp, p.now())
}

type rtGenEntry struct {
	lastCred       authstore.Credential
	lastSuccessAt  time.Time
	uncertainUntil time.Time
	revoked        bool
	touchedAt      time.Time
}

type accountGenState struct {
	entries   map[string]*rtGenEntry
	touchedAt time.Time
}
type loginSession struct {
	provider        region.Region
	cnProfile       string
	upstreamState   string
	expiresAt       time.Time
	countryRegion   string
	deviceID        string
	channelDeviceID string
	deviceName      string
}

// SessionStatusResult summarizes the outcome of a 5.13.x CN desktop session
// lifecycle call (sessions/report, sessions/heartbeat, or sessions/status).
type SessionStatusResult struct {
	Active         bool
	Revoked        bool
	TokenRejected  bool
	HTTPStatus     int
	UpstreamCode   string
	Classification authstore.Auth401Classification
}

// New constructs a dual-region WorkBuddy AuthProvider.
func New(httpClient hostclient.HTTPClient, logger hostclient.Logger, cfgFn func() config.Config) *Provider {
	return &Provider{
		httpClient: httpClient,
		logger:     logger,
		cfgFn:      cfgFn,
		flight:     authstore.NewRefreshFlight(),
		sessions:   make(map[string]*loginSession),
		gen:        make(map[string]*accountGenState),
	}
}

// IsSessionRevoked reports whether cred's current token generation (RT when
// present, otherwise AT) is marked as confirmed session-revoked either on the
// credential itself or in the bounded in-process generation state. Read-only;
// never performs network or disk I/O.
func (p *Provider) IsSessionRevoked(cred authstore.Credential) bool {
	if cred.IsRevokedForCurrentRT() {
		return true
	}
	if p == nil {
		return false
	}
	fp := cred.SessionRevocationFingerprint()
	if fp == "" {
		return false
	}
	key := refreshAccountKey(cred.RegionEnum(), cred)
	p.genMu.Lock()
	defer p.genMu.Unlock()
	st := p.gen[key]
	if st == nil {
		return false
	}
	e := st.entries[fp]
	return e != nil && e.revoked
}

// SetClock overrides the provider's time source (used by tests).
func (p *Provider) SetClock(fn func() time.Time) {
	p.clockMu.Lock()
	p.clockFn = fn
	p.clockMu.Unlock()
}
func (p *Provider) now() time.Time {
	p.clockMu.RLock()
	fn := p.clockFn
	p.clockMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (p *Provider) config() config.Config {
	if p.cfgFn != nil {
		return p.cfgFn()
	}
	return config.Default()
}

// Identifier returns the primary CPA provider identifier.
func (p *Provider) Identifier() string { return region.ProviderCN }

// Identifiers returns every provider identifier this AuthProvider serves.
func (p *Provider) Identifiers() []string {
	return []string{region.ProviderCN, region.ProviderGlobal}
}

// CredentialProviders returns every credential provider identifier this
// AuthProvider owns.
func (p *Provider) CredentialProviders() []string {
	return []string{region.ProviderCN, region.ProviderGlobal}
}

// AuthEntries returns user-facing display metadata for each login entry.
func (p *Provider) AuthEntries() []pluginapi.AuthProviderEntry {
	const logoPath = "/v0/resource/plugins/cpamp-workbuddy/logo.svg"
	return []pluginapi.AuthProviderEntry{
		{Identifier: region.ProviderCN, Name: "WorkBuddy CN", Logo: logoPath},
		{Identifier: region.ProviderGlobal, Name: "WorkBuddy Global", Logo: logoPath},
	}
}

func (p *Provider) log(ctx context.Context, level, msg string, fields map[string]any) {
	if p.logger != nil {
		p.logger.Log(ctx, level, msg, fields)
	}
}

func requestError(message string) *pluginabi.Error {
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeRequestScoped,
		Message:    message,
		HTTPStatus: http.StatusBadRequest,
	}
}

// envelope is the shared upstream JSON envelope {code, msg, data}.
type envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

func decodeEnvelope(body []byte) (envelope, bool) {
	var env envelope
	if err := json.Unmarshal(bytes.TrimSpace(body), &env); err != nil {
		return envelope{}, false
	}
	return env, true
}

func (p *Provider) do(ctx context.Context, method, rawURL string, headers http.Header, body []byte) (pluginapi.HTTPResponse, error) {
	if p.httpClient == nil {
		return pluginapi.HTTPResponse{}, errors.New("oauth http client is not configured")
	}
	return p.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  method,
		URL:     rawURL,
		Headers: headers,
		Body:    body,
	})
}

// ---------------------------------------------------------------------------
// Login sessions
// ---------------------------------------------------------------------------

func (p *Provider) storeSession(cpaState string, sess *loginSession) {
	p.sessionsMu.Lock()
	defer p.sessionsMu.Unlock()
	now := p.now()
	for k, s := range p.sessions {
		if !s.expiresAt.After(now) {
			delete(p.sessions, k)
		}
	}
	p.sessions[cpaState] = sess
}

func (p *Provider) getSession(cpaState string) (*loginSession, bool) {
	p.sessionsMu.Lock()
	defer p.sessionsMu.Unlock()
	s, ok := p.sessions[cpaState]
	if !ok {
		return nil, false
	}
	return s, true
}

func (p *Provider) deleteSession(cpaState string) {
	p.sessionsMu.Lock()
	delete(p.sessions, cpaState)
	p.sessionsMu.Unlock()
}

// ---------------------------------------------------------------------------
// State sanitization
// ---------------------------------------------------------------------------

// validOAuthState mirrors CPA's ValidateOAuthState rules.
func validOAuthState(state string) bool {
	if state == "" || len(state) > 128 {
		return false
	}
	if strings.Contains(state, "..") || strings.ContainsAny(state, `/\`) {
		return false
	}
	for _, r := range state {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return true
}

func randomHex16() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

// ---------------------------------------------------------------------------
// StartLogin
// ---------------------------------------------------------------------------

type authStateData struct {
	State   string `json:"state"`
	AuthURL string `json:"authUrl"`
}

// StartLogin initiates a WorkBuddy OAuth login flow for the requested region.
func (p *Provider) StartLogin(ctx context.Context, req pluginapi.AuthLoginStartRequest) (pluginapi.AuthLoginStartResponse, error) {
	reg, ok := region.FromProvider(req.Provider)
	if !ok {
		return pluginapi.AuthLoginStartResponse{}, requestError(fmt.Sprintf("unknown workbuddy provider %q", req.Provider))
	}
	cfg := p.config()
	cnProfile := ""
	if reg == region.RegionCN {
		cnProfile = region.NormalizeCNProfile(cfg.CNProfile)
	}
	ep := cfg.EndpointsForProfile(reg, cnProfile)
	statePath := region.AuthStatePathForProfile(reg, cnProfile)

	var (
		deviceID        string
		channelDeviceID string
		deviceName      string
		headers         http.Header
	)
	if reg == region.RegionCN && cnProfile == region.CNProfileDesktop {
		deviceID = metadataString(req.Metadata, "device_id")
		if deviceID == "" {
			deviceID = region.NewUUIDv4()
		}
		channelDeviceID = metadataString(req.Metadata, "channel_device_id")
		if channelDeviceID == "" {
			channelDeviceID = authstore.DeterministicChannelDeviceID(deviceID)
		}
		deviceName = metadataString(req.Metadata, "device_name")
		if deviceName == "" {
			deviceName = firstNonEmpty(cfg.CNDeviceName, region.DefaultCNDeviceName)
		}
		headers = region.DesktopLoginStateHeaders(ep, cfg.HeaderOptions(), deviceID, channelDeviceID, deviceName)
	} else {
		headers = region.LoginHeadersForProfile(reg, cnProfile, ep)
	}

	resp, err := p.do(ctx, http.MethodPost, ep.ChatBase+statePath, headers, []byte("{}"))
	if err != nil {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("start workbuddy login: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("start workbuddy login: upstream status %d", resp.StatusCode)
	}
	env, ok := decodeEnvelope(resp.Body)
	if !ok {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("start workbuddy login: invalid response body")
	}
	if env.Code != 0 {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("start workbuddy login: upstream code %d", env.Code)
	}
	var data authStateData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("start workbuddy login: decode data: %w", err)
	}
	upstreamState := strings.TrimSpace(data.State)
	authURL := strings.TrimSpace(data.AuthURL)
	if upstreamState == "" || authURL == "" {
		return pluginapi.AuthLoginStartResponse{}, fmt.Errorf("start workbuddy login: missing state or auth url")
	}
	authURL = region.DecorateAuthURLForProfile(reg, cnProfile, authURL)

	cpaState := upstreamState
	if !validOAuthState(cpaState) {
		cpaState = "wb-" + randomHex16()
	}

	now := p.now()
	expiresAt := now.Add(loginSessionTTL)

	countryRegion := ""
	if reg == region.RegionGlobal && req.Metadata != nil {
		countryRegion = metadataString(req.Metadata, "country_region")
		if countryRegion == "" {
			if fallback := metadataString(req.Metadata, "region"); !isWorkBuddyRealmToken(fallback) && isISO2CountryCode(fallback) {
				countryRegion = fallback
			}
		}
		countryRegion = strings.ToUpper(countryRegion)
	}

	p.storeSession(cpaState, &loginSession{
		provider:        reg,
		cnProfile:       cnProfile,
		upstreamState:   upstreamState,
		expiresAt:       expiresAt,
		countryRegion:   countryRegion,
		deviceID:        deviceID,
		channelDeviceID: channelDeviceID,
		deviceName:      deviceName,
	})

	meta := map[string]any{
		"upstream_state": upstreamState,
		"provider":       reg.ProviderID(),
		"region":         string(reg),
		"expires_at":     expiresAt.Unix(),
	}
	if cnProfile != "" {
		meta["cn_profile"] = cnProfile
	}
	if deviceID != "" {
		meta["device_id"] = deviceID
	}
	if channelDeviceID != "" {
		meta["channel_device_id"] = channelDeviceID
	}
	if deviceName != "" {
		meta["device_name"] = deviceName
	}
	if countryRegion != "" {
		meta["country_region"] = countryRegion
	}

	return pluginapi.AuthLoginStartResponse{
		Provider:  reg.ProviderID(),
		URL:       authURL,
		State:     cpaState,
		ExpiresAt: expiresAt,
		Metadata:  meta,
	}, nil
}

func metadataString(meta map[string]any, key string) string {
	if meta == nil {
		return ""
	}
	v, ok := meta[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// isISO2CountryCode reports whether s is exactly two ASCII letters.
func isISO2CountryCode(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// isWorkBuddyRealmToken reports whether s parses as a WorkBuddy realm/region
// token ("cn", "global", "workbuddy-cn", "workbuddy-global"). These are realm
// identifiers, not ISO-3166 country codes, and must never be stored as
// cred.Region.
func isWorkBuddyRealmToken(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return false
	}
	if _, ok := region.Parse(lower); ok {
		return true
	}
	switch lower {
	case "workbuddy-cn", "workbuddy-global":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// PollLogin
// ---------------------------------------------------------------------------

type authTokenData struct {
	AccessToken      string `json:"accessToken"`
	RefreshToken     string `json:"refreshToken"`
	ExpiresIn        int64  `json:"expiresIn"`
	RefreshExpiresIn int64  `json:"refreshExpiresIn"`
	Domain           string `json:"domain"`
	UID              string `json:"uid"`
}
type accountData struct {
	UID          string `json:"uid"`
	EnterpriseID string `json:"enterpriseId"`
	Nickname     string `json:"nickname"`
	Domain       string `json:"domain"`
}

// PollLogin advances a pending login flow and, on completion, builds AuthData.
func (p *Provider) PollLogin(ctx context.Context, req pluginapi.AuthLoginPollRequest) (pluginapi.AuthLoginPollResponse, error) {
	now := p.now()
	sess, _ := p.getSession(req.State)

	reg, ok := region.FromProvider(req.Provider)
	if !ok {
		reg = p.resolvePollRegion(sess, req.Metadata)
	}
	if !reg.Valid() {
		return pluginapi.AuthLoginPollResponse{}, requestError(fmt.Sprintf("unknown workbuddy provider %q", req.Provider))
	}
	if sess != nil && ok && sess.provider != reg {
		return pluginapi.AuthLoginPollResponse{}, requestError(fmt.Sprintf("cross-region mismatch: login session belongs to %s, not %s", sess.provider.ProviderID(), reg.ProviderID()))
	}

	// Resolve upstream state, honoring manual callback redirect metadata.
	upstreamState := ""
	if sess != nil {
		upstreamState = sess.upstreamState
	}
	if cb := callbackStateFromMetadata(req.Metadata); cb != "" {
		if sess != nil && cb != sess.upstreamState {
			return pluginapi.AuthLoginPollResponse{}, requestError("callback state does not match login session")
		}
		if upstreamState == "" {
			upstreamState = cb
		}
	}
	if upstreamState == "" {
		upstreamState = metadataString(req.Metadata, "upstream_state")
	}
	if upstreamState == "" {
		upstreamState = strings.TrimSpace(req.State)
	}
	if upstreamState == "" {
		return pluginapi.AuthLoginPollResponse{}, requestError("missing login state")
	}

	// Expiry check.
	expiresAt := time.Time{}
	if sess != nil {
		expiresAt = sess.expiresAt
	} else if req.Metadata != nil {
		if raw := metadataInt64(req.Metadata, "expires_at"); raw > 0 {
			expiresAt = time.Unix(raw, 0)
		}
	}
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		p.deleteSession(req.State)
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "login session expired",
		}, nil
	}

	cfg := p.config()
	cnProfile := ""
	if reg == region.RegionCN {
		if sess != nil && sess.cnProfile != "" {
			cnProfile = region.NormalizeCNProfile(sess.cnProfile)
		} else if mp := metadataString(req.Metadata, "cn_profile"); mp != "" {
			cnProfile = region.NormalizeCNProfile(mp)
		} else {
			cnProfile = region.NormalizeCNProfile(cfg.CNProfile)
		}
	}
	ep := cfg.EndpointsForProfile(reg, cnProfile)

	tokenURL := ep.ChatBase + region.AuthTokenPath + "?state=" + url.QueryEscape(upstreamState)
	resp, err := p.do(ctx, http.MethodGet, tokenURL, region.LoginHeadersForProfile(reg, cnProfile, ep), nil)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{}, fmt.Errorf("poll workbuddy login: %w", err)
	}
	if resp.StatusCode >= 500 {
		return pluginapi.AuthLoginPollResponse{}, fmt.Errorf("poll workbuddy login: upstream status %d", resp.StatusCode)
	}
	env, decoded := decodeEnvelope(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !decoded || env.Code != 0 {
		rawMsg := strings.TrimSpace(env.Msg)
		if rawMsg == "" {
			rawMsg = strings.TrimSpace(string(resp.Body))
		}
		if isTerminalLoginMessage(rawMsg) {
			p.deleteSession(req.State)
			safeMsg := fmt.Sprintf("workbuddy login rejected (status=%d)", resp.StatusCode)
			if decoded && env.Code != 0 {
				safeMsg = fmt.Sprintf("workbuddy login rejected (status=%d code=%d)", resp.StatusCode, env.Code)
			}
			return pluginapi.AuthLoginPollResponse{
				Status:  pluginapi.AuthLoginStatusError,
				Message: safeMsg,
			}, nil
		}
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for upstream login confirmation",
		}, nil
	}

	var tok authTokenData
	if err := json.Unmarshal(env.Data, &tok); err != nil {
		return pluginapi.AuthLoginPollResponse{}, fmt.Errorf("poll workbuddy login: decode token: %w", err)
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for upstream access token",
		}, nil
	}

	// Strict region validation against the token domain (fixed secret-free message;
	// never echo tok.Domain verbatim into responses or logs).
	if domain := strings.TrimSpace(tok.Domain); domain != "" {
		if region.InferFromDomain(domain) != reg {
			p.deleteSession(req.State)
			return pluginapi.AuthLoginPollResponse{
				Status:  pluginapi.AuthLoginStatusError,
				Message: "cross-region mismatch: workbuddy login token domain does not match requested region",
			}, nil
		}
	}

	var (
		sessionDeviceID        string
		sessionChannelDeviceID string
		sessionDeviceName      string
	)
	if reg == region.RegionCN && cnProfile == region.CNProfileDesktop {
		if sess != nil {
			sessionDeviceID = sess.deviceID
			sessionChannelDeviceID = sess.channelDeviceID
			sessionDeviceName = sess.deviceName
		}
		if sessionDeviceID == "" {
			sessionDeviceID = metadataString(req.Metadata, "device_id")
		}
		if sessionChannelDeviceID == "" {
			sessionChannelDeviceID = metadataString(req.Metadata, "channel_device_id")
		}
		if sessionDeviceName == "" {
			sessionDeviceName = metadataString(req.Metadata, "device_name")
		}
	}

	// Fetch account profile (non-fatal on failure) using the frozen login profile.
	acct, acctOK := p.fetchAccountWithDevice(ctx, reg, cnProfile, cfg, ep, upstreamState, tok.AccessToken, tok.Domain, sessionDeviceID)

	// Re-check domain from the account payload as well.
	// Enterprise accounts may receive a generic domain on /token while /account
	// returns the tenant-specific enterprise domain (used only for X-Domain headers,
	// never as an outbound network target URL).
	domain := strings.TrimSpace(tok.Domain)
	if acctOK && strings.TrimSpace(acct.Domain) != "" {
		acctDomain := strings.TrimSpace(acct.Domain)
		if region.InferFromDomain(acctDomain) != reg {
			p.deleteSession(req.State)
			return pluginapi.AuthLoginPollResponse{
				Status:  pluginapi.AuthLoginStatusError,
				Message: fmt.Sprintf("cross-region mismatch: account domain does not belong to %s login", reg.ProviderID()),
			}, nil
		}
		if domain == "" || (strings.TrimSpace(acct.EnterpriseID) != "" && !isGenericDefaultDomain(acctDomain)) {
			domain = acctDomain
		}
	}

	uid := ""
	if acctOK {
		uid = strings.TrimSpace(acct.UID)
	}
	if uid == "" {
		uid = strings.TrimSpace(tok.UID)
	}
	if uid == "" {
		uid = fallbackUID(upstreamState, tok.AccessToken)
	}

	accessToken := strings.TrimSpace(tok.AccessToken)
	refreshToken := strings.TrimSpace(tok.RefreshToken)
	var expiresAtUnix int64
	if tok.ExpiresIn > 0 && tok.ExpiresIn < maxExpiresIn {
		expiresAtUnix = now.Add(time.Duration(tok.ExpiresIn) * time.Second).Unix()
	} else if jwtExp := authstore.JWTExpiry(accessToken); jwtExp > 0 {
		expiresAtUnix = jwtExp
	}
	var refreshExpiresAtUnix int64
	if tok.RefreshExpiresIn > 0 && tok.RefreshExpiresIn < maxExpiresIn {
		refreshExpiresAtUnix = now.Add(time.Duration(tok.RefreshExpiresIn) * time.Second).Unix()
	}

	cred := authstore.Credential{
		Type:             reg.ProviderID(),
		Realm:            string(reg),
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		ExpiresAt:        expiresAtUnix,
		RefreshExpiresAt: refreshExpiresAtUnix,
		Domain:           domain,
		UID:              uid,
		EnterpriseID:     firstNonEmpty(acct.EnterpriseID),
		Nickname:         firstNonEmpty(acct.Nickname),
		DeviceID:         sessionDeviceID,
		ChannelDeviceID:  sessionChannelDeviceID,
		DeviceName:       sessionDeviceName,
		CNProfile:        cnProfile,
		LastRefreshAt:    now.Unix(),
	}
	if sess != nil && sess.countryRegion != "" {
		cred.Region = sess.countryRegion
	} else if metaRegion := metadataString(req.Metadata, "country_region"); metaRegion != "" {
		cred.Region = strings.ToUpper(metaRegion)
	} else if reg == region.RegionGlobal {
		if metaRegion := metadataString(req.Metadata, "region"); !isWorkBuddyRealmToken(metaRegion) && isISO2CountryCode(metaRegion) {
			cred.Region = strings.ToUpper(metaRegion)
		}
	}

	// Preserve existing CN desktop device identity from disk BEFORE post-login
	// hooks run so ReportSession / Checkin and the persisted credential use the
	// exact same device_id / channel_device_id / device_name.
	p.applyReloginExistingDevice(ctx, reg, &cred)

	// Run network post-login hooks (ReportSession / Checkin) BEFORE reading
	// disable state so any user disable or concurrent revocation write that
	// happens during hooks is reflected when applyReloginExistingDisableState
	// inspects fresh disk state below.
	if hookErr := p.runPostLoginHooks(ctx, reg, cfg, ep, cred); hookErr != nil {
		p.deleteSession(req.State)
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "workbuddy login session was revoked by upstream during session registration",
		}, nil
	}

	p.deleteSession(req.State)

	tracker := p.getReloginTracker()
	if tracker != nil && strings.TrimSpace(cred.UID) != "" {
		unlock := tracker.LockAccount(reg, cred.UID)
		defer unlock()
	}

	prevGenKey := p.applyReloginExistingDisableState(ctx, reg, &cred)
	authData, err := cred.ToAuthData("", now)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{}, fmt.Errorf("poll workbuddy login: build auth data: %w", err)
	}
	if tracker != nil {
		tracker.RecordWithPrevious(reg, cred.UID, prevGenKey, cred.GenerationKey(), p.now())
	}
	return pluginapi.AuthLoginPollResponse{
		Status: pluginapi.AuthLoginStatusSuccess,
		Auth:   authData,
	}, nil
}

func (p *Provider) resolvePollRegion(sess *loginSession, meta map[string]any) region.Region {
	if sess != nil && sess.provider.Valid() {
		return sess.provider
	}
	if meta != nil {
		if r, ok := region.FromProvider(metadataString(meta, "provider")); ok {
			return r
		}
		if r, ok := region.Parse(metadataString(meta, "region")); ok {
			return r
		}
	}
	return ""
}

func callbackStateFromMetadata(meta map[string]any) string {
	for _, key := range []string{"redirect_url", "callback_url"} {
		raw := metadataString(meta, key)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if state := strings.TrimSpace(u.Query().Get("state")); state != "" {
			return state
		}
	}
	return ""
}

func metadataInt64(meta map[string]any, key string) int64 {
	if meta == nil {
		return 0
	}
	switch v := meta[key].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return n
	default:
		return 0
	}
}

func isTerminalLoginMessage(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "expired") ||
		strings.Contains(msg, "过期") ||
		strings.Contains(lower, "invalid state")
}

func (p *Provider) fetchAccount(ctx context.Context, reg region.Region, cnProfile string, ep region.Endpoints, upstreamState, accessToken, tokenDomain string) (accountData, bool) {
	return p.fetchAccountWithDevice(ctx, reg, cnProfile, p.config(), ep, upstreamState, accessToken, tokenDomain, "")
}

func (p *Provider) fetchAccountWithDevice(ctx context.Context, reg region.Region, cnProfile string, cfg config.Config, ep region.Endpoints, upstreamState, accessToken, tokenDomain, deviceID string) (accountData, bool) {
	if reg == region.RegionCN && region.NormalizeCNProfile(cnProfile) == region.CNProfileDesktop {
		dom := strings.TrimSpace(tokenDomain)
		if dom == "" {
			dom = "www.workbuddy.cn"
		}
		desktopHeaders := region.DesktopSessionHeaders(cfg.HeaderOptions(), region.AccountContext{
			AccessToken: accessToken,
			Domain:      dom,
			DeviceID:    deviceID,
			CNProfile:   region.CNProfileDesktop,
		})
		desktopHeaders.Set("X-Domain", dom)
		if data, ok := p.fetchAccountURL(ctx, ep.ChatBase+region.AuthAccountDesktopPath, desktopHeaders, true); ok {
			return data, true
		}
	}

	headers := region.LoginHeadersForProfile(reg, cnProfile, ep)
	headers.Set("Authorization", "Bearer "+accessToken)
	if reg == region.RegionCN && region.NormalizeCNProfile(cnProfile) == region.CNProfileDesktop {
		dom := strings.TrimSpace(tokenDomain)
		if dom == "" {
			dom = "www.workbuddy.cn"
		}
		headers.Set("X-Domain", dom)
		if devID := strings.TrimSpace(deviceID); devID != "" {
			headers.Set("X-Device-Id", devID)
		}
	}
	accountURL := ep.ChatBase + region.AuthAccountPath + "?state=" + url.QueryEscape(upstreamState)
	return p.fetchAccountURL(ctx, accountURL, headers, false)
}

func (p *Provider) fetchAccountURL(ctx context.Context, accountURL string, headers http.Header, allowFallback bool) (accountData, bool) {
	resp, err := p.do(ctx, http.MethodGet, accountURL, headers, nil)
	if err != nil {
		if !allowFallback {
			p.log(ctx, "warn", "workbuddy account fetch failed", map[string]any{"error": err.Error()})
		}
		return accountData{}, false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if !allowFallback {
			p.log(ctx, "warn", "workbuddy account fetch non-2xx", map[string]any{"status": resp.StatusCode})
		}
		return accountData{}, false
	}
	env, ok := decodeEnvelope(resp.Body)
	if !ok || env.Code != 0 {
		if !allowFallback {
			p.log(ctx, "warn", "workbuddy account fetch rejected", map[string]any{"status": resp.StatusCode, "code": env.Code, "decoded": ok})
		}
		return accountData{}, false
	}
	var data accountData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		if !allowFallback {
			p.log(ctx, "warn", "workbuddy account decode failed", map[string]any{"error": err.Error()})
		}
		return accountData{}, false
	}
	return data, true
}

func fallbackUID(upstreamState, accessToken string) string {
	if strings.TrimSpace(upstreamState) != "" {
		sum := sha256.Sum256([]byte("wb2a:uid:" + upstreamState))
		return "uid-" + hex.EncodeToString(sum[:])[:16]
	}
	if strings.TrimSpace(accessToken) != "" {
		sum := sha256.Sum256([]byte("wb2a:uid:" + accessToken))
		return "uid-" + hex.EncodeToString(sum[:])[:16]
	}
	return "uid-" + randomHex16()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func isGenericDefaultDomain(domain string) bool {
	switch strings.ToLower(strings.TrimSpace(domain)) {
	case "", "www.codebuddy.cn", "www.workbuddy.cn", "copilot.tencent.com", "www.workbuddy.ai":
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// Post-login hooks
// ---------------------------------------------------------------------------

// cnCheckinDuplicateCodes are CN daily check-in business codes that mean the
// user already checked in today (idempotent, not a failure).
var cnCheckinDuplicateCodes = map[int]bool{10001: true, 14001: true}

// cnCheckinAlreadyMarkers are message substrings indicating today's check-in
// already happened; used to distinguish a duplicate code from a transient one.
var cnCheckinAlreadyMarkers = []string{
	"already checked",
	"already check",
	"already signed",
	"今日已签到",
	"已签到",
	"daily check-in already",
}

func hasAlreadyCheckedInMarker(text string) bool {
	lowered := strings.ToLower(text)
	for _, marker := range cnCheckinAlreadyMarkers {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	return false
}

func isAlreadyCheckedIn(code int, msg string) bool {
	if !cnCheckinDuplicateCodes[code] {
		return false
	}
	return hasAlreadyCheckedInMarker(msg)
}

// loadReloginExistingCred loads the existing persisted auth credential matching
// cred.FileName() via AuthHost, strictly preferring exact root auth files over
// subdirectory files.
func (p *Provider) loadReloginExistingCred(ctx context.Context, reg region.Region, cred *authstore.Credential) (*authstore.Credential, bool) {
	if cred == nil {
		return nil, false
	}
	ah := p.getAuthHost()
	if ah == nil {
		return nil, false
	}
	entries, err := ah.AuthList(ctx)
	if err != nil {
		return nil, false
	}
	targetFile := cred.FileName()
	provider := reg.ProviderID()
	var rootCandidates, subdirCandidates []pluginapi.HostAuthFileEntry
	for _, entry := range entries {
		rawName := strings.TrimSpace(entry.Name)
		rawID := strings.TrimSpace(entry.ID)
		nameMatch := filepath.Base(rawName) == targetFile ||
			filepath.Base(rawID) == targetFile
		if !nameMatch {
			continue
		}
		if pName := strings.ToLower(strings.TrimSpace(firstNonEmpty(entry.Provider, entry.Type))); pName != "" && pName != provider && pName != "workbuddy" {
			continue
		}
		hasPathSep := strings.ContainsAny(rawName, `/\`) || strings.ContainsAny(rawID, `/\`)
		if !hasPathSep && (rawName == targetFile || rawID == targetFile) {
			rootCandidates = append(rootCandidates, entry)
		} else {
			subdirCandidates = append(subdirCandidates, entry)
		}
	}
	ordered := append(rootCandidates, subdirCandidates...)
	for _, entry := range ordered {
		authIndex := firstNonEmpty(entry.AuthIndex, entry.ID, entry.Name)
		if authIndex == "" {
			continue
		}
		getResp, err := ah.AuthGet(ctx, authIndex)
		if err != nil {
			continue
		}
		existing, handled, parseErr := authstore.Parse(getResp.JSON, provider)
		if parseErr != nil || !handled {
			continue
		}
		return &existing, true
	}
	return nil, false
}

// applyReloginExistingDevice preserves any existing CN desktop device_id (and
// channel_device_id / device_name) from the existing root credential before
// post-login hooks run, falling back to deterministic derivation when unset.
func (p *Provider) applyReloginExistingDevice(ctx context.Context, reg region.Region, cred *authstore.Credential) {
	if cred == nil {
		return
	}
	if reg != region.RegionCN || cred.EffectiveCNProfile() != region.CNProfileDesktop {
		return
	}
	if existing, ok := p.loadReloginExistingCred(ctx, reg, cred); ok {
		if strings.TrimSpace(existing.DeviceID) != "" {
			cred.DeviceID = strings.TrimSpace(existing.DeviceID)
			if strings.TrimSpace(existing.ChannelDeviceID) != "" {
				cred.ChannelDeviceID = strings.TrimSpace(existing.ChannelDeviceID)
			} else {
				cred.ChannelDeviceID = authstore.DeterministicChannelDeviceID(cred.DeviceID)
			}
		}
		if strings.TrimSpace(existing.DeviceName) != "" {
			cred.DeviceName = strings.TrimSpace(existing.DeviceName)
		}
	}
	cred.EnsureDeviceID(p.config().CNDeviceName)
	if strings.TrimSpace(cred.DeviceID) == "" {
		cred.DeviceID = region.NewUUIDv4()
		cred.ChannelDeviceID = authstore.DeterministicChannelDeviceID(cred.DeviceID)
	}
}

// applyReloginExistingDisableState reads fresh persisted state after post-login
// hooks (under ReloginTracker.LockAccount). When the existing file was
// auto-disabled by scheduler_auth, it sets cred.ClearAutoDisabled = true while
// preserving manual user disables. Returns the existing credential's
// GenerationKey() so ReloginTracker can mark it explicitly superseded.
func (p *Provider) applyReloginExistingDisableState(ctx context.Context, reg region.Region, cred *authstore.Credential) string {
	if cred == nil {
		return ""
	}
	existing, ok := p.loadReloginExistingCred(ctx, reg, cred)
	if !ok || existing == nil {
		return ""
	}
	if existing.IsAutoDisabled() {
		cred.ClearAutoDisabled = true
	}
	return existing.GenerationKey()
}

func (p *Provider) runPostLoginHooks(ctx context.Context, reg region.Region, cfg config.Config, ep region.Endpoints, cred authstore.Credential) error {
	acct := cred.AccountContext()
	opts := cfg.HeaderOptions()

	if reg == region.RegionCN && cred.EffectiveCNProfile() == region.CNProfileDesktop && cfg.CNSessionLifecycleEnabled {
		res, err := p.ReportSession(ctx, cred)
		if res.Revoked || res.Classification.Kind == authstore.Auth401SessionRevoked {
			p.log(ctx, "warn", "workbuddy post-login session report confirmed session revocation; aborting login", map[string]any{
				"uid_masked":    cred.MaskedUID(),
				"http_status":   res.HTTPStatus,
				"upstream_code": res.UpstreamCode,
			})
			return ErrSessionDead
		}
		if err != nil {
			p.log(ctx, "warn", "workbuddy post-login session report failed", map[string]any{
				"uid_masked": cred.MaskedUID(),
				"error":      err.Error(),
			})
		}
	}

	if reg == region.RegionCN && cfg.PostLoginCheckin {
		p.runCNPostLoginCheckin(ctx, ep, opts, acct)
	}

	if reg == region.RegionGlobal {
		p.runGlobalPostLoginHooks(ctx, cfg, ep, cred, opts)
	}
	return nil
}

// ---------------------------------------------------------------------------
// 5.13.x CN Desktop Online Session Lifecycle
// ---------------------------------------------------------------------------

const sessionProbeTimeout = 5 * time.Second

func sessionPayloadForCred(cfg config.Config, cred authstore.Credential) []byte {
	opts := cfg.HeaderOptions()
	devID := strings.TrimSpace(cred.DeviceID)
	chDevID := strings.TrimSpace(cred.ChannelDeviceID)
	if chDevID == "" && devID != "" {
		chDevID = authstore.DeterministicChannelDeviceID(devID)
	}
	devName := firstNonEmpty(cred.DeviceName, cfg.CNDeviceName, region.DefaultCNDeviceName)
	raw, _ := json.Marshal(map[string]any{
		"deviceId":        devID,
		"channelDeviceId": chDevID,
		"deviceName":      devName,
		"platform":        region.DesktopClientPlatform,
		"clientVersion":   region.ResolvedDesktopClientVersion(opts),
		"cliVersion":      region.ResolvedDesktopCLIVersion(opts),
		"product":         "WorkBuddy",
	})
	return raw
}

func isCNDesktopCred(cred authstore.Credential) bool {
	return cred.RegionEnum() == region.RegionCN && cred.EffectiveCNProfile() == region.CNProfileDesktop
}

func classifySessionResponse(resp pluginapi.HTTPResponse) (SessionStatusResult, error) {
	body := bytes.TrimSpace(resp.Body)
	strictCode, hasStrictCode := authstore.ParseStrictJSONCode(body)
	upstreamCode := ""
	if hasStrictCode && strictCode != 0 {
		upstreamCode = strconv.Itoa(strictCode)
	}
	res := SessionStatusResult{
		HTTPStatus:   resp.StatusCode,
		UpstreamCode: upstreamCode,
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return res, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return res, newRateLimitError(resp.Headers)
	}
	cls := authstore.ClassifyAuth401(resp.StatusCode, resp.Headers, body, upstreamCode)
	if cls.UpstreamCode != "" && res.UpstreamCode == "" {
		res.UpstreamCode = cls.UpstreamCode
	}
	res.Classification = cls
	if cls.Kind == authstore.Auth401SessionRevoked {
		res.Revoked = true
		return res, ErrSessionDead
	}
	if cls.Kind == authstore.Auth401TokenRejected {
		res.TokenRejected = true
		return res, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if hasStrictCode && strictCode != 0 {
			return res, fmt.Errorf("upstream code %d", strictCode)
		}
		if len(body) == 0 {
			res.Active = true
			return res, nil
		}
		if body[0] == '<' || !json.Valid(body) {
			return res, fmt.Errorf("upstream status %d: non-JSON response body", resp.StatusCode)
		}
		res.Active = true
		return res, nil
	}
	return res, fmt.Errorf("upstream status %d", resp.StatusCode)
}

// ReportSession invokes POST /v2/plugin/auth/sessions/report for CN desktop accounts.
// Global and non-desktop CN credentials are a strict no-op.
func (p *Provider) ReportSession(ctx context.Context, cred authstore.Credential) (SessionStatusResult, error) {
	if !isCNDesktopCred(cred) {
		return SessionStatusResult{}, nil
	}
	cfg := p.config()
	cred.EnsureDeviceID(cfg.CNDeviceName)
	ep := cfg.EndpointsForProfile(region.RegionCN, region.CNProfileDesktop)
	headers := region.DesktopSessionHeaders(cfg.HeaderOptions(), cred.AccountContext())
	payload := sessionPayloadForCred(cfg, cred)
	resp, err := p.do(ctx, http.MethodPost, ep.ChatBase+region.AuthSessionReportPath, headers, payload)
	if err != nil {
		return SessionStatusResult{}, err
	}
	return classifySessionResponse(resp)
}

// HeartbeatSession invokes POST /v2/plugin/auth/sessions/heartbeat for CN desktop accounts.
// Global and non-desktop CN credentials are a strict no-op.
func (p *Provider) HeartbeatSession(ctx context.Context, cred authstore.Credential) (SessionStatusResult, error) {
	if !isCNDesktopCred(cred) {
		return SessionStatusResult{}, nil
	}
	cfg := p.config()
	cred.EnsureDeviceID(cfg.CNDeviceName)
	ep := cfg.EndpointsForProfile(region.RegionCN, region.CNProfileDesktop)
	headers := region.DesktopSessionHeaders(cfg.HeaderOptions(), cred.AccountContext())
	payload := sessionPayloadForCred(cfg, cred)
	resp, err := p.do(ctx, http.MethodPost, ep.ChatBase+region.AuthSessionHeartbeatPath, headers, payload)
	if err != nil {
		return SessionStatusResult{}, err
	}
	return classifySessionResponse(resp)
}

// ProbeSessionStatus performs a strictly read-only GET /v2/plugin/auth/sessions/status
// probe bounded to 5 seconds for CN desktop accounts. It never refreshes tokens,
// mutates in-process generation state, or writes to disk.
func (p *Provider) ProbeSessionStatus(ctx context.Context, cred authstore.Credential) (SessionStatusResult, error) {
	if !isCNDesktopCred(cred) {
		return SessionStatusResult{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, sessionProbeTimeout)
	defer cancel()

	cfg := p.config()
	cred.EnsureDeviceID(cfg.CNDeviceName)
	ep := cfg.EndpointsForProfile(region.RegionCN, region.CNProfileDesktop)
	headers := region.DesktopSessionHeaders(cfg.HeaderOptions(), cred.AccountContext())
	resp, err := p.do(probeCtx, http.MethodGet, ep.ChatBase+region.AuthSessionStatusPath, headers, nil)
	if err != nil {
		return SessionStatusResult{}, err
	}
	return classifySessionResponse(resp)
}

// runCNPostLoginCheckin performs the best-effort CN daily check-in, logging
// idempotent already-checked-in responses at info/debug and other failures as warnings.
func (p *Provider) runCNPostLoginCheckin(ctx context.Context, ep region.Endpoints, opts region.HeaderOptions, acct region.AccountContext) {
	headers := region.BillingHeaders(region.RegionCN, ep, opts, acct)
	checkinURL := ep.BillingBase + region.DailyCheckinPaths(region.RegionCN)[0]
	resp, err := p.do(ctx, http.MethodPost, checkinURL, headers, []byte("{}"))
	if err != nil {
		p.log(ctx, "warn", "workbuddy post-login checkin failed", map[string]any{"error": err.Error()})
		return
	}
	env, decoded := decodeEnvelope(resp.Body)
	if decoded && isAlreadyCheckedIn(env.Code, env.Msg) {
		p.log(ctx, "info", "workbuddy post-login checkin already done", map[string]any{"code": env.Code})
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		p.log(ctx, "warn", "workbuddy post-login checkin failed", map[string]any{
			"status":   resp.StatusCode,
			"body_len": len(resp.Body),
		})
		return
	}
	if !decoded {
		p.log(ctx, "warn", "workbuddy post-login checkin returned invalid body", map[string]any{"status": resp.StatusCode})
		return
	}
	if env.Code != 0 {
		p.log(ctx, "warn", "workbuddy post-login checkin failed", map[string]any{"status": resp.StatusCode, "code": env.Code})
	}
}

func (p *Provider) runGlobalPostLoginHooks(ctx context.Context, cfg config.Config, ep region.Endpoints, cred authstore.Credential, opts region.HeaderOptions) {
	acct := cred.AccountContext()
	headers := region.BillingHeaders(region.RegionGlobal, ep, opts, acct)

	registered, registerErr := p.checkGlobalRegistered(ctx, ep, headers, cred.UID)
	if registerErr != nil {
		// Never submit a region when the registration state could not be
		// determined: an error response must not be mistaken for "not registered".
		p.log(ctx, "warn", "workbuddy global registration check failed", map[string]any{"error": registerErr.Error()})
	} else if !registered {
		country := strings.ToUpper(strings.TrimSpace(cred.Region))
		if country == "" {
			country = strings.ToUpper(strings.TrimSpace(cfg.GlobalDefaultRegion))
		}
		if country != "" {
			if err := p.submitGlobalRegion(ctx, ep, opts, acct, country); err != nil {
				p.log(ctx, "warn", "workbuddy global region submit failed", map[string]any{"error": err.Error()})
			}
		}
	}

	if cfg.PostLoginCheckin {
		p.runGlobalTrial(ctx, ep, headers)
		p.runGlobalPostLoginCheckin(ctx, ep, headers)
	}
}

// runGlobalPostLoginCheckin performs a best-effort Global daily check-in with
// 404 fallback across DailyCheckinPaths(RegionGlobal). Already-checked-in
// responses log at info, failures log at warn, and login never fails.
func (p *Provider) runGlobalPostLoginCheckin(ctx context.Context, ep region.Endpoints, headers http.Header) {
	paths := region.DailyCheckinPaths(region.RegionGlobal)
	for i, path := range paths {
		checkinURL := ep.BillingBase + path
		resp, err := p.do(ctx, http.MethodPost, checkinURL, headers, []byte("{}"))
		if err != nil {
			p.log(ctx, "warn", "workbuddy global post-login checkin failed", map[string]any{"error": err.Error()})
			return
		}
		if resp.StatusCode == http.StatusNotFound && i < len(paths)-1 {
			continue
		}
		env, decoded := decodeEnvelope(resp.Body)
		if (decoded && isAlreadyCheckedIn(env.Code, env.Msg)) ||
			(((resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusConflict) &&
				(hasAlreadyCheckedInMarker(env.Msg) || hasAlreadyCheckedInMarker(string(resp.Body)))) {
			fields := map[string]any{"status": resp.StatusCode}
			if decoded {
				fields["code"] = env.Code
			}
			p.log(ctx, "info", "workbuddy global post-login checkin already done", fields)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			fields := map[string]any{
				"status":   resp.StatusCode,
				"body_len": len(resp.Body),
			}
			if decoded {
				fields["code"] = env.Code
			}
			p.log(ctx, "warn", "workbuddy global post-login checkin failed", fields)
			return
		}
		if !decoded {
			p.log(ctx, "warn", "workbuddy global post-login checkin returned invalid body", map[string]any{"status": resp.StatusCode})
			return
		}
		if env.Code != 0 {
			p.log(ctx, "warn", "workbuddy global post-login checkin failed", map[string]any{"status": resp.StatusCode, "code": env.Code})
		}
		return
	}
}

// runGlobalTrial claims the one-off global IDE trial (best-effort). Code 14051
// means the trial was already claimed and is logged cleanly as idempotent.
func (p *Provider) runGlobalTrial(ctx context.Context, ep region.Endpoints, headers http.Header) {
	resp, err := p.do(ctx, http.MethodPost, ep.BillingBase+region.GlobalTrialPath, headers, []byte("{}"))
	if err != nil {
		p.log(ctx, "warn", "workbuddy global trial failed", map[string]any{"error": err.Error()})
		return
	}
	env, decoded := decodeEnvelope(resp.Body)
	if decoded && env.Code == 14051 {
		p.log(ctx, "info", "workbuddy global trial already claimed", map[string]any{"code": env.Code})
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fields := map[string]any{
			"status":   resp.StatusCode,
			"body_len": len(resp.Body),
		}
		if decoded {
			fields["code"] = env.Code
		}
		p.log(ctx, "warn", "workbuddy global trial failed", fields)
		return
	}
	if !decoded {
		p.log(ctx, "warn", "workbuddy global trial returned invalid body", map[string]any{"status": resp.StatusCode})
		return
	}
	if env.Code != 0 {
		p.log(ctx, "warn", "workbuddy global trial failed", map[string]any{"status": resp.StatusCode, "code": env.Code})
	}
}

// checkGlobalRegistered returns true when the global account is already
// registered for the copilot realm. Any network/HTTP/undecodable response is
// returned as an error so callers never submit a region on indeterminate state.
func (p *Provider) checkGlobalRegistered(ctx context.Context, ep region.Endpoints, headers http.Header, uid string) (bool, error) {
	u := ep.BillingBase + region.GlobalRegisterPath + "?userId=" + url.QueryEscape(uid)
	resp, err := p.do(ctx, http.MethodGet, u, headers, nil)
	if err != nil {
		return false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("register check status %d", resp.StatusCode)
	}
	env, ok := decodeEnvelope(resp.Body)
	if !ok {
		return false, errors.New("register check: invalid response body")
	}
	// 0 and 200 both mean already registered; the payload may carry the
	// registration state inside a nested JSON-string `data` field.
	if env.Code == 0 || env.Code == 200 {
		return true, nil
	}
	if env.Code == 500 || strings.Contains(strings.ToLower(env.Msg), "region") {
		return false, nil
	}
	return false, fmt.Errorf("register check: code %d", env.Code)
}

// countryInfo is a normalized country/region entry from
// /billing/area/get-country-code. It accepts both the legacy
// countryCode/countryFullName/countryName shape and the real IOS2/EnName/Code
// shape.
type countryInfo struct {
	CountryCode     string `json:"countryCode"`
	CountryFullName string `json:"countryFullName"`
	CountryName     string `json:"countryName"`
}

// UnmarshalJSON normalizes the real upstream payload
// ({"IOS2":"SG","EnName":"Singapore","Code":"65","IOS3":"SGP","Name":"新加坡"})
// onto the canonical submission fields:
//
//	CountryName (ISO2)          <- IOS2
//	CountryFullName (English)   <- EnName
//	CountryCode (dialing code)  <- Code
//
// Legacy countryCode/countryFullName/countryName fields remain supported and
// take precedence when present.
func (c *countryInfo) UnmarshalJSON(data []byte) error {
	type rawCountry struct {
		CountryCode     string `json:"countryCode"`
		CountryFullName string `json:"countryFullName"`
		CountryName     string `json:"countryName"`
		IOS2            string `json:"IOS2"`
		EnName          string `json:"EnName"`
		Code            string `json:"Code"`
		IOS3            string `json:"IOS3"`
		Name            string `json:"Name"`
	}
	var raw rawCountry
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	c.CountryCode = firstNonEmpty(raw.CountryCode, raw.Code)
	c.CountryFullName = firstNonEmpty(raw.CountryFullName, raw.EnName, raw.Name)
	c.CountryName = firstNonEmpty(raw.CountryName, raw.IOS2, raw.IOS3)
	return nil
}

func (p *Provider) lookupCountry(ctx context.Context, ep region.Endpoints, headers http.Header, iso2 string) (countryInfo, bool) {
	body, _ := json.Marshal(map[string]any{"filterForbidden": 1})
	resp, err := p.do(ctx, http.MethodPost, ep.BillingBase+region.GlobalCountryPath, headers, body)
	if err != nil {
		p.log(ctx, "warn", "workbuddy global country lookup failed", map[string]any{"error": err.Error()})
		return countryInfo{}, false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return countryInfo{}, false
	}
	env, ok := decodeEnvelope(resp.Body)
	if !ok || env.Code != 0 {
		return countryInfo{}, false
	}
	entries, ok := decodeCountryEntries(env.Data)
	if !ok {
		return countryInfo{}, false
	}
	iso2 = strings.TrimSpace(iso2)
	for _, e := range entries {
		if strings.EqualFold(strings.TrimSpace(e.CountryName), iso2) {
			return e, true
		}
	}
	return countryInfo{}, false
}

// decodeCountryEntries handles the nested JSON-string `data` payload returned
// by /billing/area/get-country-code. The real upstream envelope is
// {"code":0,"data":"{\"list\":[{\"IOS2\":\"SG\",...}]}"} where `data` may be a
// JSON-encoded string containing an object with a list, or a direct array.
func decodeCountryEntries(raw json.RawMessage) ([]countryInfo, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false
	}
	// data may be a JSON-encoded string containing a JSON array or object.
	var asString string
	if err := json.Unmarshal(trimmed, &asString); err == nil {
		trimmed = bytes.TrimSpace([]byte(asString))
		if len(trimmed) == 0 || trimmed[0] != '{' && trimmed[0] != '[' {
			return nil, false
		}
	}
	var direct []countryInfo
	if err := json.Unmarshal(trimmed, &direct); err == nil && len(direct) > 0 {
		return direct, true
	}
	// Or an object wrapping a list (for example {"list":[...]}).
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &wrapper); err == nil {
		for _, key := range []string{"list", "data", "records", "countries"} {
			if sub, ok := wrapper[key]; ok {
				if entries, ok := decodeCountryEntries(sub); ok {
					return entries, true
				}
			}
		}
	}
	return nil, false
}

func (p *Provider) submitGlobalRegion(ctx context.Context, ep region.Endpoints, opts region.HeaderOptions, acct region.AccountContext, iso2 string) error {
	headers := region.BillingHeaders(region.RegionGlobal, ep, opts, acct)
	info, ok := p.lookupCountry(ctx, ep, headers, iso2)
	if !ok {
		return fmt.Errorf("country %q not found", iso2)
	}
	payload := map[string]any{
		"attributes": map[string]any{
			"countryCode":     []string{info.CountryCode},
			"countryFullName": []string{info.CountryFullName},
			"countryName":     []string{info.CountryName},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	resp, err := p.do(ctx, http.MethodPost, ep.BillingBase+region.GlobalAccountPath, headers, body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("region submit status %d", resp.StatusCode)
	}
	env, ok := decodeEnvelope(resp.Body)
	if !ok || env.Code != 0 {
		return fmt.Errorf("region submit rejected: code %d", env.Code)
	}
	return nil
}

// ---------------------------------------------------------------------------
// ParseAuth
// ---------------------------------------------------------------------------

// ParseAuth parses canonical plugin or legacy workbuddy2api auth JSON.
func (p *Provider) ParseAuth(ctx context.Context, req pluginapi.AuthParseRequest) (pluginapi.AuthParseResponse, error) {
	cred, handled, err := authstore.Parse(req.RawJSON, req.Provider)
	if err != nil {
		return pluginapi.AuthParseResponse{}, err
	}
	if !handled {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	now := p.now()
	authData, err := cred.ToAuthData(req.FileName, now)
	if err != nil {
		return pluginapi.AuthParseResponse{}, err
	}
	return pluginapi.AuthParseResponse{Handled: true, Auth: authData}, nil
}

// ---------------------------------------------------------------------------
// RefreshAuth / RefreshCredential
// ---------------------------------------------------------------------------

type refreshTokenData struct {
	AccessToken      string `json:"accessToken"`
	RefreshToken     string `json:"refreshToken"`
	ExpiresIn        int64  `json:"expiresIn"`
	RefreshExpiresIn int64  `json:"refreshExpiresIn"`
	Domain           string `json:"domain"`
}

func refreshAccountKey(reg region.Region, cred authstore.Credential) string {
	if uid := strings.TrimSpace(cred.UID); uid != "" {
		return string(reg) + ":" + uid
	}
	if fp := cred.SessionRevocationFingerprint(); fp != "" {
		if len(fp) > 20 {
			fp = fp[:20]
		}
		return string(reg) + ":" + fp
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(cred.RefreshToken)))
	return string(reg) + ":rt:" + hex.EncodeToString(sum[:])[:16]
}

func (p *Provider) pruneAccountGenLocked(st *accountGenState, now time.Time, keepFP string) {
	if st == nil || len(st.entries) == 0 {
		return
	}
	for fp, e := range st.entries {
		if e == nil {
			delete(st.entries, fp)
			continue
		}
		// Scrub cached credential copy once the 20s reuse window expires so
		// sensitive tokens are never retained in memory indefinitely.
		if !e.lastSuccessAt.IsZero() && now.Sub(e.lastSuccessAt) >= refreshReuseWindow {
			e.lastCred = authstore.Credential{}
			e.lastSuccessAt = time.Time{}
		}
		if !e.uncertainUntil.IsZero() && !now.Before(e.uncertainUntil) {
			e.uncertainUntil = time.Time{}
		}
		if fp != keepFP && !e.revoked && e.lastSuccessAt.IsZero() && e.uncertainUntil.IsZero() {
			delete(st.entries, fp)
		}
	}
	for len(st.entries) > maxGenEntriesPerKey {
		oldestFP := ""
		var oldestAt time.Time
		for fp, e := range st.entries {
			if fp == keepFP {
				continue
			}
			if oldestFP == "" || e.touchedAt.Before(oldestAt) {
				oldestFP = fp
				oldestAt = e.touchedAt
			}
		}
		if oldestFP == "" {
			break
		}
		delete(st.entries, oldestFP)
	}
}

func (p *Provider) pruneAllGenLocked(now time.Time, keepKey string) {
	if len(p.gen) <= maxGenAccounts {
		return
	}
	for k, st := range p.gen {
		if k == keepKey {
			continue
		}
		p.pruneAccountGenLocked(st, now, "")
		if st == nil || len(st.entries) == 0 {
			delete(p.gen, k)
		}
	}
	for len(p.gen) > maxGenAccounts {
		oldestKey := ""
		var oldestAt time.Time
		for k, st := range p.gen {
			if k == keepKey {
				continue
			}
			if oldestKey == "" || st.touchedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = st.touchedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(p.gen, oldestKey)
	}
}

func (p *Provider) checkGenState(key, rtFP string, now time.Time, ignoreRevoked bool) (authstore.Credential, error, bool) {
	p.genMu.Lock()
	defer p.genMu.Unlock()
	if p.gen == nil {
		return authstore.Credential{}, nil, false
	}
	st := p.gen[key]
	if st == nil {
		return authstore.Credential{}, nil, false
	}
	p.pruneAccountGenLocked(st, now, "")
	if len(st.entries) == 0 {
		delete(p.gen, key)
		return authstore.Credential{}, nil, false
	}
	// Never clear or touch any other rtFP's uncertain/revoked/reuse entry.
	e := st.entries[rtFP]
	if e == nil {
		return authstore.Credential{}, nil, false
	}
	e.touchedAt = now
	st.touchedAt = now
	if !e.lastSuccessAt.IsZero() && now.Sub(e.lastSuccessAt) < refreshReuseWindow {
		return e.lastCred.Clone(), nil, true
	}
	if !ignoreRevoked && e.revoked {
		return authstore.Credential{}, ErrSessionDead, true
	}
	if !e.uncertainUntil.IsZero() && now.Before(e.uncertainUntil) {
		return authstore.Credential{}, ErrRefreshUncertain, true
	}
	return authstore.Credential{}, nil, false
}

func (p *Provider) ensureRTGenEntryLocked(key, rtFP string, now time.Time) *rtGenEntry {
	if p.gen == nil {
		p.gen = make(map[string]*accountGenState)
	}
	st := p.gen[key]
	if st == nil {
		st = &accountGenState{
			entries:   make(map[string]*rtGenEntry),
			touchedAt: now,
		}
		p.gen[key] = st
	}
	p.pruneAccountGenLocked(st, now, rtFP)
	st.touchedAt = now
	e := st.entries[rtFP]
	if e == nil {
		e = &rtGenEntry{touchedAt: now}
		st.entries[rtFP] = e
		p.pruneAccountGenLocked(st, now, rtFP)
	}
	e.touchedAt = now
	p.pruneAllGenLocked(now, key)
	return e
}

func (p *Provider) markGenSuccess(key, oldRTFP string, updated authstore.Credential, now time.Time) {
	p.genMu.Lock()
	defer p.genMu.Unlock()
	e := p.ensureRTGenEntryLocked(key, oldRTFP, now)
	e.lastCred = updated.Clone()
	e.lastSuccessAt = now
	e.uncertainUntil = time.Time{}
	e.revoked = false
}

func (p *Provider) markGenUncertain(key, rtFP string, now time.Time) {
	p.genMu.Lock()
	defer p.genMu.Unlock()
	e := p.ensureRTGenEntryLocked(key, rtFP, now)
	e.uncertainUntil = now.Add(refreshUncertainWindow)
}

func (p *Provider) markGenRevoked(key, rtFP string, now time.Time) {
	p.genMu.Lock()
	defer p.genMu.Unlock()
	e := p.ensureRTGenEntryLocked(key, rtFP, now)
	e.revoked = true
	e.uncertainUntil = time.Time{}
	e.lastCred = authstore.Credential{}
	e.lastSuccessAt = time.Time{}
}

// RefreshCredential refreshes a WorkBuddy credential through the single-flight
// and in-process generation coordinator keyed by (region, uid, rtFP).
// Credentials carrying a persisted revoked_rt_fp matching the current RT
// short-circuit immediately with ErrSessionDead and zero upstream HTTP calls.
func (p *Provider) RefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
	return p.refreshCredential(ctx, "", cred, false)
}

// ForceRefreshCredential performs an explicit single-account probe refresh that
// bypasses persisted and cached session-revoked guards (manual trigger only).
func (p *Provider) ForceRefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
	return p.refreshCredential(ctx, "", cred, true)
}

func (p *Provider) refreshCredential(ctx context.Context, authID string, cred authstore.Credential, force bool) (authstore.Credential, error) {
	rt := strings.TrimSpace(cred.RefreshToken)
	if rt == "" {
		return authstore.Credential{}, fmt.Errorf("%w: missing refresh token", ErrSessionDead)
	}
	// Pre-send cancellation must fail immediately without marking the RT uncertain.
	if ctx != nil && ctx.Err() != nil {
		return authstore.Credential{}, ctx.Err()
	}
	if !force && cred.IsRevokedForCurrentRT() {
		return authstore.Credential{}, ErrSessionDead
	}
	reg := cred.RegionEnum()
	key := refreshAccountKey(reg, cred)
	rtFP := cred.SessionRevocationFingerprint()
	flightKey := key + ":" + rtFP

	if cached, err, hit := p.checkGenState(key, rtFP, p.now(), force); hit {
		return cached, err
	}

	return p.flight.DoContext(ctx, flightKey, func() (authstore.Credential, error) {
		if cached, err, hit := p.checkGenState(key, rtFP, p.now(), force); hit {
			return cached, err
		}
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 30*time.Second)
		defer cancel()
		return p.refreshOnce(refreshCtx, authID, key, reg, cred, rtFP)
	})
}

func (p *Provider) refreshOnce(ctx context.Context, authID, key string, reg region.Region, cred authstore.Credential, rtFP string) (authstore.Credential, error) {
	// Pre-send guards: never mark RT uncertain when no request was sent.
	if p.httpClient == nil {
		return authstore.Credential{}, errors.New("oauth http client is not configured")
	}
	if ctx != nil && ctx.Err() != nil {
		return authstore.Credential{}, ctx.Err()
	}

	cfg := p.config()
	cnProfile := cred.EffectiveCNProfile()
	ep := cfg.EndpointsForProfile(reg, cnProfile)
	headers := region.RefreshHeaders(reg, ep, cfg.HeaderOptions(), cred.AccountContext(), cred.RefreshToken)
	reqBody := region.RefreshBodyForProfile(reg, cnProfile)
	refreshURL := ep.ChatBase + region.AuthRefreshPath

	// Strictly a single attempt: never retry refresh on timeout or 5xx.
	resp, err := p.do(ctx, http.MethodPost, refreshURL, headers, reqBody)
	if err != nil {
		p.markGenUncertain(key, rtFP, p.now())
		p.log(ctx, "warn", "workbuddy token refresh uncertain outcome", authstore.Auth401DiagnosticFields(
			0,
			authstore.Auth401Classification{Challenge: authstore.ChallengeNone},
			0,
			refreshURL,
			reg,
			cnProfile,
			cred.UID,
			cred.RefreshToken,
			cred.AccessToken,
		))
		return authstore.Credential{}, ErrRefreshUncertain
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return authstore.Credential{}, newRateLimitError(resp.Headers)
	}

	body := bytes.TrimSpace(resp.Body)
	// HTTP >= 500 is always an uncertain upstream server error and MUST precede
	// 401/revocation classification so gateway 5xx pages are never misclassified
	// as permanent SessionRevoked.
	if resp.StatusCode >= http.StatusInternalServerError {
		p.markGenUncertain(key, rtFP, p.now())
		diag := authstore.Auth401DiagnosticFields(
			resp.StatusCode,
			authstore.Auth401Classification{Challenge: authstore.ClassifyChallenge(resp.Headers)},
			len(resp.Body),
			refreshURL,
			reg,
			cnProfile,
			cred.UID,
			cred.RefreshToken,
			cred.AccessToken,
		)
		p.log(ctx, "warn", "workbuddy token refresh upstream 5xx uncertain", diag)
		return authstore.Credential{}, ErrRefreshUncertain
	}

	env, decoded := decodeEnvelope(body)
	// Any HTTP 2xx with a malformed/truncated/non-JSON body leaves one-shot RT
	// consumption uncertain and MUST enter uncertain immediately — never let
	// free-text phrases in an undecodable 2xx body trigger permanent SessionRevoked.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !decoded {
		p.markGenUncertain(key, rtFP, p.now())
		p.log(ctx, "warn", "workbuddy token refresh post-send response uncertain", authstore.Auth401DiagnosticFields(
			resp.StatusCode,
			authstore.Auth401Classification{Challenge: authstore.ClassifyChallenge(resp.Headers)},
			len(resp.Body),
			refreshURL,
			reg,
			cnProfile,
			cred.UID,
			cred.RefreshToken,
			cred.AccessToken,
		))
		return authstore.Credential{}, fmt.Errorf("%w: invalid response body", ErrRefreshUncertain)
	}

	success := resp.StatusCode >= 200 && resp.StatusCode < 300 && decoded && env.Code == 0

	if !success {
		upstreamCode := ""
		if decoded && env.Code != 0 {
			upstreamCode = strconv.Itoa(env.Code)
		}
		allowRevocation := resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden ||
			(decoded && env.Code != 0)
		var cls authstore.Auth401Classification
		if allowRevocation {
			cls = authstore.ClassifyAuth401(resp.StatusCode, resp.Headers, body, upstreamCode)
		} else {
			cls = authstore.Auth401Classification{
				Challenge:    authstore.ClassifyChallenge(resp.Headers),
				UpstreamCode: upstreamCode,
			}
		}
		diag := authstore.Auth401DiagnosticFields(
			resp.StatusCode,
			cls,
			len(resp.Body),
			refreshURL,
			reg,
			cnProfile,
			cred.UID,
			cred.RefreshToken,
			cred.AccessToken,
		)
		switch cls.Kind {
		case authstore.Auth401SessionRevoked:
			observedAt := p.now()
			p.markGenRevoked(key, rtFP, observedAt)
			p.log(ctx, "warn", "workbuddy token refresh session revoked", diag)
			p.notifyRevocation(ctx, authID, cred, cls, resp.StatusCode, observedAt)
			return authstore.Credential{}, ErrSessionDead
		case authstore.Auth401GatewayHTML, authstore.Auth401TokenRejected:
			p.log(ctx, "warn", "workbuddy token refresh edge rejected", diag)
			return authstore.Credential{}, ErrAuthRejected
		}
		if resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError {
			p.log(ctx, "warn", "workbuddy token refresh failed", diag)
			return authstore.Credential{}, fmt.Errorf("refresh workbuddy token: upstream status %d", resp.StatusCode)
		}
		// Any remaining 2xx/3xx post-send non-zero response leaves one-shot RT
		// consumption uncertain; guard rtFP against replay.
		p.markGenUncertain(key, rtFP, p.now())
		p.log(ctx, "warn", "workbuddy token refresh post-send response uncertain", diag)
		return authstore.Credential{}, fmt.Errorf("%w: upstream code %d", ErrRefreshUncertain, env.Code)
	}
	var data refreshTokenData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		p.markGenUncertain(key, rtFP, p.now())
		p.log(ctx, "warn", "workbuddy token refresh data decode uncertain", authstore.Auth401DiagnosticFields(
			resp.StatusCode,
			authstore.Auth401Classification{Challenge: authstore.ClassifyChallenge(resp.Headers)},
			len(resp.Body),
			refreshURL,
			reg,
			cnProfile,
			cred.UID,
			cred.RefreshToken,
			cred.AccessToken,
		))
		return authstore.Credential{}, fmt.Errorf("%w: decode data", ErrRefreshUncertain)
	}
	newAT := strings.TrimSpace(data.AccessToken)
	if newAT == "" {
		p.markGenUncertain(key, rtFP, p.now())
		p.log(ctx, "warn", "workbuddy token refresh missing access token uncertain", authstore.Auth401DiagnosticFields(
			resp.StatusCode,
			authstore.Auth401Classification{Challenge: authstore.ClassifyChallenge(resp.Headers)},
			len(resp.Body),
			refreshURL,
			reg,
			cnProfile,
			cred.UID,
			cred.RefreshToken,
			cred.AccessToken,
		))
		return authstore.Credential{}, fmt.Errorf("%w: missing access token", ErrRefreshUncertain)
	}

	now := p.now()
	oldAT := strings.TrimSpace(cred.AccessToken)
	oldRT := strings.TrimSpace(cred.RefreshToken)
	newRT := strings.TrimSpace(data.RefreshToken)

	updated := cred.Clone()
	updated.AccessToken = newAT
	if newRT != "" {
		updated.RefreshToken = newRT
	}
	// Known vs unknown expiry: never inherit old AT's ExpiresAt when a new AT was
	// issued without expiresIn and without a decodable JWT exp.
	if data.ExpiresIn > 0 && data.ExpiresIn < maxExpiresIn {
		updated.ExpiresAt = now.Add(time.Duration(data.ExpiresIn) * time.Second).Unix()
	} else if jwtExp := authstore.JWTExpiry(newAT); jwtExp > 0 {
		updated.ExpiresAt = jwtExp
	} else if newAT != oldAT {
		updated.ExpiresAt = 0
	}
	// Optional refresh_expires_at: clear stale expiry when RT rotated without refreshExpiresIn.
	if data.RefreshExpiresIn > 0 && data.RefreshExpiresIn < maxExpiresIn {
		updated.RefreshExpiresAt = now.Add(time.Duration(data.RefreshExpiresIn) * time.Second).Unix()
	} else if newRT != "" && newRT != oldRT {
		updated.RefreshExpiresAt = 0
	}

	if dom := strings.TrimSpace(data.Domain); dom != "" {
		if region.InferFromDomain(dom) != reg {
			p.markGenUncertain(key, rtFP, p.now())
			p.log(ctx, "warn", "workbuddy token refresh cross-region domain uncertain", authstore.Auth401DiagnosticFields(
				resp.StatusCode,
				authstore.Auth401Classification{Challenge: authstore.ClassifyChallenge(resp.Headers)},
				len(resp.Body),
				refreshURL,
				reg,
				cnProfile,
				cred.UID,
				cred.RefreshToken,
				cred.AccessToken,
			))
			return authstore.Credential{}, fmt.Errorf("%w: cross-region mismatch", ErrRefreshUncertain)
		}
		// Preserve tenant-specific enterprise domain when refresh returns a
		// generic same-region default domain (e.g. www.workbuddy.cn / www.codebuddy.cn).
		preserveEnterpriseDomain := strings.TrimSpace(cred.EnterpriseID) != "" &&
			strings.TrimSpace(cred.Domain) != "" &&
			!isGenericDefaultDomain(cred.Domain) &&
			isGenericDefaultDomain(dom)
		if !preserveEnterpriseDomain {
			updated.Domain = dom
		}
	}
	updated.LastRefreshAt = now.Unix()
	updated.ConsecutiveAuthFailures = 0
	updated.ClearSessionRevoked()
	// Preserve Disabled / DisabledBy / DisabledReason across CPA RefreshAuth:
	// real CPA v8.1.37 preserveAuthDisabledState forces data.Disabled=true on
	// disabled records, so clearing DisabledBy here would strip scheduler_auth
	// provenance into a fake manual disable. Only the plugin's own opt-in
	// disk-write recovery path (applyRefreshedToken) clears scheduler_auth disables.
	p.markGenSuccess(key, rtFP, updated, now)
	return updated, nil
}

func newRateLimitError(headers http.Header) *RateLimitError {
	retry := defaultRetry
	if headers != nil {
		if raw := strings.TrimSpace(headers.Get("Retry-After-Ms")); raw != "" {
			if ms, err := strconv.ParseInt(raw, 10, 64); err == nil && ms > 0 {
				retry = time.Duration(ms) * time.Millisecond
			}
		} else if raw := strings.TrimSpace(headers.Get("Retry-After")); raw != "" {
			if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs > 0 {
				retry = time.Duration(secs) * time.Second
			}
		}
	}
	return &RateLimitError{RetryAfter: retry, Message: "workbuddy token refresh rate limited"}
}

// RefreshAuth refreshes a persisted auth record and maps failures to
// structured CPA errors.
func (p *Provider) RefreshAuth(ctx context.Context, req pluginapi.AuthRefreshRequest) (pluginapi.AuthRefreshResponse, error) {
	cred, handled, err := authstore.Parse(req.StorageJSON, req.AuthProvider)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, err
	}
	if !handled {
		return pluginapi.AuthRefreshResponse{}, requestError("unrecognized workbuddy credential")
	}
	if reqReg, ok := region.FromProvider(req.AuthProvider); ok {
		if credReg := cred.RegionEnum(); reqReg != credReg {
			return pluginapi.AuthRefreshResponse{}, requestError(fmt.Sprintf("cross-region mismatch: credential region %s does not match provider %s", credReg.ProviderID(), reqReg.ProviderID()))
		}
	}

	updated, err := p.refreshCredential(ctx, req.AuthID, cred, false)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, mapRefreshError(err)
	}
	now := p.now()
	authData, err := updated.ToAuthData(req.AuthID, now)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, err
	}
	return pluginapi.AuthRefreshResponse{
		Auth:             authData,
		NextRefreshAfter: updated.NextRefreshAfter(now),
	}, nil
}

func mapRefreshError(err error) error {
	var rateErr *RateLimitError
	if errors.As(err, &rateErr) {
		seconds := int(rateErr.RetryAfter / time.Second)
		if rateErr.RetryAfter > 0 && seconds == 0 {
			seconds = 1
		}
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "workbuddy token refresh rate limited",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: seconds,
			Retryable:         true,
		}
	}
	if errors.Is(err, ErrSessionDead) {
		return &pluginabi.Error{
			Code:             "authentication_error",
			Message:          "workbuddy session revoked; re-login required",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}
	if errors.Is(err, ErrAuthRejected) {
		return &pluginabi.Error{
			Code:             ErrorCodeUpstreamTemporary,
			Message:          "workbuddy token refresh temporarily rejected by upstream edge",
			HTTPStatus:       http.StatusServiceUnavailable,
			Retryable:        true,
			CredentialScoped: false,
		}
	}
	if errors.Is(err, ErrRefreshUncertain) {
		return &pluginabi.Error{
			Code:             ErrorCodeUpstreamTemporary,
			Message:          "workbuddy token refresh temporarily deferred after uncertain upstream outcome",
			HTTPStatus:       http.StatusServiceUnavailable,
			Retryable:        true,
			CredentialScoped: false,
		}
	}
	return err
}
