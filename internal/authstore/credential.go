package authstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// Credential is the canonical WorkBuddy credential persisted in CPA auth JSON files.
type Credential struct {
	Type                    string `json:"type"`
	Realm                   string `json:"realm"`
	AccessToken             string `json:"access_token"`
	RefreshToken            string `json:"refresh_token"`
	ExpiresAt               int64  `json:"expires_at,omitempty"`
	RefreshExpiresAt        int64  `json:"refresh_expires_at,omitempty"`
	Domain                  string `json:"domain,omitempty"`
	UID                     string `json:"uid"`
	EnterpriseID            string `json:"enterprise_id,omitempty"`
	Nickname                string `json:"nickname,omitempty"`
	DeviceToken             string `json:"device_token,omitempty"`
	DeviceID                string `json:"device_id,omitempty"`
	ChannelDeviceID         string `json:"channel_device_id,omitempty"`
	DeviceName              string `json:"device_name,omitempty"`
	Region                  string `json:"region,omitempty"`
	CNProfile               string `json:"cn_profile,omitempty"`
	SkipTasks               bool   `json:"skip_tasks,omitempty"`
	Disabled                bool   `json:"disabled,omitempty"`
	DisabledReason          string `json:"disabled_reason,omitempty"`
	DisabledBy              string `json:"disabled_by,omitempty"`
	ConsecutiveAuthFailures int    `json:"consecutive_auth_failures,omitempty"`
	LastRefreshAt           int64  `json:"last_refresh_at,omitempty"`
	RevokedRTFingerprint    string `json:"revoked_rt_fp,omitempty"`
	SessionRevokedAt        int64  `json:"session_revoked_at,omitempty"`
	// ClearAutoDisabled is an in-memory-only signal set when a credential
	// explicitly recovers from scheduler_auth auto-disable. When true (and
	// Disabled is false), ToAuthData emits disabled=false and empty
	// disabled_by/disabled_reason so CPA's MergeExistingAuthMetadata clears
	// the prior auto-disable state; otherwise ToAuthData omits those keys so
	// CPA preserves user-managed manual disables.
	ClearAutoDisabled bool           `json:"-"`
	Extra             map[string]any `json:"-"`
}

// DisabledBy provenance values. Legacy files with disabled=true and no
// disabled_by are treated as user-managed manual disables.
const (
	DisabledByUser          = "user"
	DisabledBySchedulerAuth = "scheduler_auth"
)

// IsAutoDisabled reports whether the credential was disabled automatically by
// the scheduler after repeated auth failures (safe for refresh to auto-clear).
// A credential with disabled=true and empty DisabledBy is a manual user disable.
func (c Credential) IsAutoDisabled() bool {
	return c.Disabled && c.DisabledBy == DisabledBySchedulerAuth
}

// Parse decodes canonical plugin JSON or legacy workbuddy2api flat/nested auth JSON.
// Returns handled=false for unrelated provider files so other providers are never hijacked.
func Parse(rawJSON []byte, hintProvider string) (Credential, bool, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Credential{}, false, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return Credential{}, false, fmt.Errorf("decode credential json: %w", err)
	}
	if len(obj) == 0 {
		return Credential{}, false, nil
	}

	rawType := strings.ToLower(strings.TrimSpace(stringField(obj, "type")))
	if rawType != "" && rawType != region.ProviderCN && rawType != region.ProviderGlobal && rawType != "workbuddy" {
		// Explicit non-WorkBuddy provider file.
		return Credential{}, false, nil
	}

	// Canonical top-level WorkBuddy files (explicit workbuddy-cn / workbuddy-global
	// type plus canonical top-level token/metadata keys) must NEVER fall back to
	// legacy camelCase aliases (expiresAt, enterpriseId, ...) or nested auth/account
	// maps, preventing CPA re-login metadata merge from resurrecting stale legacy fields.
	_, hasCanonicalType := region.FromProvider(rawType)
	hasCanonicalToken := stringField(obj, "access_token") != "" || stringField(obj, "refresh_token") != ""
	isCanonicalTopLevel := hasCanonicalType && hasCanonicalToken

	var authObj, acctObj map[string]any
	if !isCanonicalTopLevel {
		// Support legacy workbuddy2api nested shape: {"auth": {...}, "account": {...}}
		authObj = mapField(obj, "auth")
		acctObj = mapField(obj, "account")
	}

	var (
		accessToken     string
		refreshToken    string
		uid             string
		domain          string
		rawRealm        string
		enterpriseID    string
		nickname        string
		deviceToken     string
		deviceID        string
		channelDeviceID string
		deviceName      string
		countryRegion   string
	)
	if isCanonicalTopLevel {
		accessToken = stringField(obj, "access_token")
		refreshToken = stringField(obj, "refresh_token")
		uid = firstNonEmpty(
			stringField(obj, "uid"),
			stringField(obj, "user_id"),
		)
		domain = stringField(obj, "domain")
		rawRealm = stringField(obj, "realm")
		enterpriseID = stringField(obj, "enterprise_id")
		nickname = stringField(obj, "nickname")
		deviceToken = stringField(obj, "device_token")
		deviceID = stringField(obj, "device_id")
		channelDeviceID = stringField(obj, "channel_device_id")
		deviceName = stringField(obj, "device_name")
		countryRegion = strings.ToUpper(strings.TrimSpace(stringField(obj, "region")))
	} else {
		accessToken = firstNonEmpty(
			stringField(obj, "access_token"),
			stringField(obj, "accessToken"),
			stringField(authObj, "accessToken"),
			stringField(authObj, "access_token"),
		)
		refreshToken = firstNonEmpty(
			stringField(obj, "refresh_token"),
			stringField(obj, "refreshToken"),
			stringField(authObj, "refreshToken"),
			stringField(authObj, "refresh_token"),
		)
		uid = firstNonEmpty(
			stringField(obj, "uid"),
			stringField(acctObj, "uid"),
			stringField(obj, "user_id"),
		)
		domain = firstNonEmpty(
			stringField(obj, "domain"),
			stringField(authObj, "domain"),
		)
		rawRealm = firstNonEmpty(
			stringField(obj, "realm"),
			stringField(authObj, "realm"),
		)
		enterpriseID = firstNonEmpty(
			stringField(obj, "enterprise_id"),
			stringField(obj, "enterpriseId"),
			stringField(acctObj, "enterpriseId"),
			stringField(acctObj, "enterprise_id"),
		)
		nickname = firstNonEmpty(
			stringField(obj, "nickname"),
			stringField(acctObj, "nickname"),
		)
		deviceToken = firstNonEmpty(
			stringField(obj, "device_token"),
			stringField(obj, "deviceToken"),
		)
		deviceID = firstNonEmpty(
			stringField(obj, "device_id"),
			stringField(obj, "deviceId"),
		)
		channelDeviceID = firstNonEmpty(
			stringField(obj, "channel_device_id"),
			stringField(obj, "channelDeviceId"),
		)
		deviceName = firstNonEmpty(
			stringField(obj, "device_name"),
			stringField(obj, "deviceName"),
		)
		countryRegion = strings.ToUpper(strings.TrimSpace(firstNonEmpty(
			stringField(obj, "region"),
			stringField(acctObj, "region"),
		)))
	}
	// Verify this file actually looks like a WorkBuddy credential before claiming it.
	isExplicitWB := rawType == region.ProviderCN || rawType == region.ProviderGlobal || rawType == "workbuddy"
	_, hintValid := region.FromProvider(hintProvider)
	hasWBShape := isExplicitWB ||
		(authObj != nil && acctObj != nil && (accessToken != "" || refreshToken != "")) ||
		(rawRealm != "" && (accessToken != "" || refreshToken != "")) ||
		isWorkBuddyDomain(domain) ||
		(hintValid && (accessToken != "" || refreshToken != ""))
	if !hasWBShape {
		return Credential{}, false, nil
	}

	if accessToken == "" && refreshToken == "" {
		return Credential{}, false, nil
	}

	reg := resolveCredentialRegion(rawType, rawRealm, hintProvider, domain)
	var (
		expiresAt        int64
		refreshExpiresAt int64
		lastRefreshAt    int64
	)
	if isCanonicalTopLevel {
		expiresAt = normalizeUnixSeconds(int64Field(obj, "expires_at"))
		refreshExpiresAt = normalizeUnixSeconds(int64Field(obj, "refresh_expires_at"))
		lastRefreshAt = normalizeUnixSeconds(firstInt64(
			int64Field(obj, "last_refresh_at"),
			parseTimeFieldUnix(obj, "last_refresh"),
			parseTimeFieldUnix(obj, "last_refreshed_at"),
		))
	} else {
		expiresAt = normalizeUnixSeconds(firstInt64(
			int64Field(obj, "expires_at"),
			int64Field(obj, "expiresAt"),
			int64Field(authObj, "expiresAt"),
			int64Field(authObj, "expires_at"),
		))
		refreshExpiresAt = normalizeUnixSeconds(firstInt64(
			int64Field(obj, "refresh_expires_at"),
			int64Field(obj, "refreshExpiresAt"),
			int64Field(authObj, "refresh_expires_at"),
			int64Field(authObj, "refreshExpiresAt"),
		))
		lastRefreshAt = normalizeUnixSeconds(firstInt64(
			int64Field(obj, "last_refresh_at"),
			int64Field(obj, "lastRefreshAt"),
			parseTimeFieldUnix(obj, "last_refresh"),
			parseTimeFieldUnix(obj, "lastRefresh"),
			parseTimeFieldUnix(obj, "last_refreshed_at"),
			parseTimeFieldUnix(obj, "lastRefreshedAt"),
		))
	}
	if expiresAt <= 0 && accessToken != "" {
		expiresAt = JWTExpiry(accessToken)
	}
	consecutiveFails := int(firstInt64(
		int64Field(obj, "consecutive_auth_failures"),
	))

	cnProfile := ""
	if reg == region.RegionCN {
		rawProfile := stringField(obj, "cn_profile")
		if !isCanonicalTopLevel && rawProfile == "" {
			rawProfile = stringField(obj, "cnProfile")
		}
		if rawProfile != "" {
			if parsedProfile, ok := region.ParseCNProfile(rawProfile); ok {
				cnProfile = parsedProfile
			}
		}
	}

	revokedRTFP := strings.ToLower(strings.TrimSpace(stringField(obj, "revoked_rt_fp")))
	sessionRevokedAt := normalizeUnixSeconds(int64Field(obj, "session_revoked_at"))
	if revokedRTFP != "" && (refreshToken != "" || accessToken != "") && !revokedFingerprintMatches(revokedRTFP, refreshToken, accessToken) {
		// Active token generation changed (e.g. manual replace or re-login); clear stale revocation marker.
		revokedRTFP = ""
		sessionRevokedAt = 0
	}

	extra := make(map[string]any)
	for k, v := range obj {
		if isManagedField(k) {
			continue
		}
		extra[k] = v
	}
	if len(extra) == 0 {
		extra = nil
	}

	cred := Credential{
		Type:                    reg.ProviderID(),
		Realm:                   string(reg),
		AccessToken:             accessToken,
		RefreshToken:            refreshToken,
		ExpiresAt:               expiresAt,
		RefreshExpiresAt:        refreshExpiresAt,
		Domain:                  domain,
		UID:                     uid,
		EnterpriseID:            enterpriseID,
		Nickname:                nickname,
		DeviceToken:             deviceToken,
		DeviceID:                deviceID,
		ChannelDeviceID:         channelDeviceID,
		DeviceName:              deviceName,
		Region:                  countryRegion,
		CNProfile:               cnProfile,
		SkipTasks:               boolField(obj, "skip_tasks"),
		Disabled:                boolField(obj, "disabled"),
		DisabledReason:          stringField(obj, "disabled_reason"),
		DisabledBy:              stringField(obj, "disabled_by"),
		ConsecutiveAuthFailures: consecutiveFails,
		LastRefreshAt:           lastRefreshAt,
		RevokedRTFingerprint:    revokedRTFP,
		SessionRevokedAt:        sessionRevokedAt,
		Extra:                   extra,
	}
	return cred, true, nil
}

// canonicalize returns a normalized copy of c used as the single source of truth
// for both StorageJSON and Metadata serialization.
func (c Credential) canonicalize() Credential {
	reg := c.RegionEnum()
	out := cloneCredential(c)
	out.Type = reg.ProviderID()
	out.Realm = string(reg)
	out.AccessToken = strings.TrimSpace(out.AccessToken)
	out.RefreshToken = strings.TrimSpace(out.RefreshToken)
	out.Domain = strings.TrimSpace(out.Domain)
	out.UID = strings.TrimSpace(out.UID)
	out.EnterpriseID = strings.TrimSpace(out.EnterpriseID)
	out.Nickname = strings.TrimSpace(out.Nickname)
	out.DeviceToken = strings.TrimSpace(out.DeviceToken)
	out.DeviceID = strings.TrimSpace(out.DeviceID)
	out.ChannelDeviceID = strings.TrimSpace(out.ChannelDeviceID)
	out.DeviceName = strings.TrimSpace(out.DeviceName)
	out.Region = strings.ToUpper(strings.TrimSpace(out.Region))
	out.DisabledReason = strings.TrimSpace(out.DisabledReason)
	out.DisabledBy = strings.TrimSpace(out.DisabledBy)
	out.RevokedRTFingerprint = strings.ToLower(strings.TrimSpace(out.RevokedRTFingerprint))
	if out.ExpiresAt < 0 {
		out.ExpiresAt = 0
	}
	if out.RefreshExpiresAt < 0 {
		out.RefreshExpiresAt = 0
	}
	if out.LastRefreshAt < 0 {
		out.LastRefreshAt = 0
	}
	if out.SessionRevokedAt < 0 {
		out.SessionRevokedAt = 0
	}
	if reg == region.RegionGlobal {
		out.CNProfile = ""
	} else if raw := strings.TrimSpace(out.CNProfile); raw != "" {
		if p, ok := region.ParseCNProfile(raw); ok {
			out.CNProfile = p
		} else {
			out.CNProfile = ""
		}
	}
	if out.Disabled {
		out.ClearAutoDisabled = false
	}
	if out.RevokedRTFingerprint != "" && (out.RefreshToken != "" || out.AccessToken != "") && !revokedFingerprintMatches(out.RevokedRTFingerprint, out.RefreshToken, out.AccessToken) {
		out.RevokedRTFingerprint = ""
		out.SessionRevokedAt = 0
	}
	return out
}

// Marshal serializes cred into canonical JSON while preserving non-managed user keys from Extra.
func Marshal(cred Credential) ([]byte, error) {
	c := cred.canonicalize()
	out := make(map[string]any, len(c.Extra)+24)
	for k, v := range c.Extra {
		if isManagedField(k) {
			continue
		}
		out[k] = v
	}

	out["type"] = c.Type
	out["realm"] = c.Realm
	out["access_token"] = c.AccessToken
	out["refresh_token"] = c.RefreshToken
	setOrDeleteInt64(out, "expires_at", c.ExpiresAt)
	out["uid"] = c.UID
	setOrDeleteInt64(out, "refresh_expires_at", c.RefreshExpiresAt)
	setOrDeleteString(out, "domain", c.Domain)
	setOrDeleteString(out, "enterprise_id", c.EnterpriseID)
	setOrDeleteString(out, "nickname", c.Nickname)
	setOrDeleteString(out, "device_token", c.DeviceToken)
	setOrDeleteString(out, "device_id", c.DeviceID)
	setOrDeleteString(out, "channel_device_id", c.ChannelDeviceID)
	setOrDeleteString(out, "device_name", c.DeviceName)
	setOrDeleteString(out, "region", c.Region)
	setOrDeleteString(out, "cn_profile", c.CNProfile)
	if c.SkipTasks {
		out["skip_tasks"] = true
	} else {
		delete(out, "skip_tasks")
	}
	if c.Disabled {
		out["disabled"] = true
	} else {
		delete(out, "disabled")
	}
	setOrDeleteString(out, "disabled_reason", c.DisabledReason)
	setOrDeleteString(out, "disabled_by", c.DisabledBy)
	if c.ConsecutiveAuthFailures > 0 {
		out["consecutive_auth_failures"] = c.ConsecutiveAuthFailures
	} else {
		delete(out, "consecutive_auth_failures")
	}
	if c.LastRefreshAt > 0 {
		out["last_refresh_at"] = c.LastRefreshAt
		out["last_refresh"] = time.Unix(c.LastRefreshAt, 0).UTC().Format(time.RFC3339)
	} else {
		delete(out, "last_refresh_at")
		delete(out, "last_refresh")
	}
	setOrDeleteString(out, "revoked_rt_fp", c.RevokedRTFingerprint)
	setOrDeleteInt64(out, "session_revoked_at", c.SessionRevokedAt)

	return json.Marshal(out)
}

// RegionEnum returns the resolved region for c.
func (c Credential) RegionEnum() region.Region {
	return resolveCredentialRegion(c.Type, c.Realm, "", c.Domain)
}

// ProviderID returns "workbuddy-cn" or "workbuddy-global".
func (c Credential) ProviderID() string {
	return c.RegionEnum().ProviderID()
}

// EffectiveCNProfile returns the effective CN outbound profile for c.
// Global credentials always return "". Legacy CN credentials without an explicit
// cn_profile field resolve to region.CNProfileLegacy.
func (c Credential) EffectiveCNProfile() string {
	if c.RegionEnum() != region.RegionCN {
		return ""
	}
	return region.NormalizeCNProfile(c.CNProfile)
}

// AccountContext builds the header AccountContext for c.
func (c Credential) AccountContext() region.AccountContext {
	return region.AccountContext{
		UID:             c.UID,
		EnterpriseID:    c.EnterpriseID,
		Domain:          c.Domain,
		AccessToken:     c.AccessToken,
		DeviceToken:     c.DeviceToken,
		CNProfile:       c.EffectiveCNProfile(),
		Nickname:        c.Nickname,
		DeviceID:        c.DeviceID,
		ChannelDeviceID: c.ChannelDeviceID,
		DeviceName:      c.DeviceName,
	}
}

const (
	deviceIDNamespace        = "wb2a:device:v1"
	channelDeviceIDNamespace = "wb2a:channel_device:v1"
)

// DeterministicDeviceID deterministically derives a stable UUIDv5 device_id from uid
// for existing CN desktop credentials that were persisted before 5.13.x device tracking.
func DeterministicDeviceID(uid string) string {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return ""
	}
	return region.DeterministicUUIDv5(deviceIDNamespace, uid)
}

// DeterministicChannelDeviceID deterministically derives a stable channel_device_id
// bound to deviceID.
func DeterministicChannelDeviceID(deviceID string) string {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return ""
	}
	return region.DeterministicUUIDv5(channelDeviceIDNamespace, deviceID)
}

// EnsureDeviceID populates missing device_id, channel_device_id, and device_name
// on a CN desktop credential using deterministic fallback derivation from UID.
// Returns true if any field on c was populated.
func (c *Credential) EnsureDeviceID(defaultDeviceName string) bool {
	if c == nil || c.RegionEnum() != region.RegionCN || c.EffectiveCNProfile() != region.CNProfileDesktop {
		return false
	}
	changed := false
	if strings.TrimSpace(c.DeviceID) == "" {
		if derived := DeterministicDeviceID(c.UID); derived != "" {
			c.DeviceID = derived
			changed = true
		}
	}
	if strings.TrimSpace(c.ChannelDeviceID) == "" && strings.TrimSpace(c.DeviceID) != "" {
		c.ChannelDeviceID = DeterministicChannelDeviceID(c.DeviceID)
		changed = true
	}
	if strings.TrimSpace(c.DeviceName) == "" {
		name := strings.TrimSpace(defaultDeviceName)
		if name == "" {
			name = region.DefaultCNDeviceName
		}
		c.DeviceName = name
		changed = true
	}
	return changed
}

// Clone returns a copy of c whose Extra map is independent from c.
func (c Credential) Clone() Credential {
	return cloneCredential(c)
}

// TokenFingerprint returns the full lowercase SHA-256 hex digest of token, or "" when empty.
func TokenFingerprint(token string) string {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:])
}

// TokenFingerprint12 returns the first 12 hex characters of TokenFingerprint(token),
// suitable for diagnostic logs without exposing token material.
func TokenFingerprint12(token string) string {
	fp := TokenFingerprint(token)
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

// GenerationKey returns a composite generation identifier combining both
// AccessToken and RefreshToken SHA-256 fingerprints ("<sha256(at)>:<sha256(rt)>"),
// or "" when both tokens are empty.
func (c Credential) GenerationKey() string {
	atFP := TokenFingerprint(c.AccessToken)
	rtFP := TokenFingerprint(c.RefreshToken)
	if atFP == "" && rtFP == "" {
		return ""
	}
	return atFP + ":" + rtFP
}

// SessionRevocationFingerprint returns the revocation marker fingerprint bound
// to the credential's active token generation:
//   - sha256Hex(RefreshToken) (bare hex, rollback-compatible) when RefreshToken is non-empty
//   - "at:" + sha256Hex(AccessToken) when RefreshToken is empty and AccessToken is non-empty
//   - "" when neither token is set
func (c Credential) SessionRevocationFingerprint() string {
	if rtFP := TokenFingerprint(c.RefreshToken); rtFP != "" {
		return rtFP
	}
	if atFP := TokenFingerprint(c.AccessToken); atFP != "" {
		return "at:" + atFP
	}
	return ""
}

func revokedFingerprintMatches(revokedFP, refreshToken, accessToken string) bool {
	revokedFP = strings.ToLower(strings.TrimSpace(revokedFP))
	if revokedFP == "" {
		return false
	}
	if rtFP := TokenFingerprint(refreshToken); rtFP != "" {
		// Accept both bare "<hex>" and prefixed "rt:<hex>" RT fingerprints for
		// bidirectional compatibility across upgrades and rollbacks.
		return revokedFP == rtFP || revokedFP == "rt:"+rtFP
	}
	if atFP := TokenFingerprint(accessToken); atFP != "" {
		return revokedFP == "at:"+atFP
	}
	return false
}

// IsRevokedForCurrentRT reports whether c carries a confirmed session-revoked
// marker matching its current token generation (RefreshToken when present, or
// AccessToken for AT-only credentials). Legacy bare hex RT fingerprints remain
// recognized for backward compatibility.
func (c Credential) IsRevokedForCurrentRT() bool {
	return revokedFingerprintMatches(c.RevokedRTFingerprint, c.RefreshToken, c.AccessToken)
}

// MarkSessionRevoked records a confirmed session revocation bound to the current
// token generation (RT when present, otherwise AT).
func (c *Credential) MarkSessionRevoked(now time.Time) {
	if c == nil {
		return
	}
	fp := c.SessionRevocationFingerprint()
	if fp == "" {
		return
	}
	c.RevokedRTFingerprint = fp
	if now.IsZero() {
		now = time.Now()
	}
	c.SessionRevokedAt = now.Unix()
}

// ClearSessionRevoked removes any persisted session-revoked marker.
func (c *Credential) ClearSessionRevoked() {
	if c == nil {
		return
	}
	c.RevokedRTFingerprint = ""
	c.SessionRevokedAt = 0
}

// JWTExpiry decodes the Base64URL payload segment of a JWT and returns its
// numeric "exp" claim as Unix seconds (0 if token is not a valid JWT or lacks
// a positive exp claim). It is strictly a scheduling hint, never a trust or
// region signal.
func JWTExpiry(token string) int64 {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return 0
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 || parts[1] == "" {
		return 0
	}
	payloadSeg := strings.TrimRight(parts[1], "=")
	raw, err := base64.RawURLEncoding.DecodeString(payloadSeg)
	if err != nil || len(raw) == 0 {
		return 0
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil || claims == nil {
		return 0
	}
	exp := normalizeUnixSeconds(int64Field(claims, "exp"))
	if exp <= 0 {
		return 0
	}
	return exp
}

// FileName returns a safe canonical auth filename distinct per region.
func (c Credential) FileName() string {
	id := sanitizeFileToken(c.UID)
	if id == "" {
		id = sanitizeFileToken(c.Nickname)
	}
	if id == "" {
		id = "account"
	}
	return fmt.Sprintf("%s-%s.json", c.ProviderID(), id)
}

// Label returns a human-readable credential label.
func (c Credential) Label() string {
	name := strings.TrimSpace(c.Nickname)
	if name == "" {
		name = strings.TrimSpace(c.UID)
	}
	if name == "" {
		name = "account"
	}
	return name
}

// MaskUID redacts any non-empty UID so short UIDs are never exposed verbatim.
func MaskUID(uid string) string {
	r := []rune(strings.TrimSpace(uid))
	switch {
	case len(r) == 0:
		return ""
	case len(r) <= 2:
		return "***"
	case len(r) <= 6:
		return string(r[:1]) + "***" + string(r[len(r)-1:])
	default:
		return string(r[:3]) + "***" + string(r[len(r)-3:])
	}
}

// MaskedUID returns a redacted UID suitable for UI/logs.
func (c Credential) MaskedUID() string {
	return MaskUID(c.UID)
}

// NeedsRefresh reports whether c is expired or within skew of expiry.
func (c Credential) NeedsRefresh(now time.Time, skew time.Duration) bool {
	if c.ExpiresAt <= 0 {
		return false
	}
	return now.Add(skew).Unix() >= c.ExpiresAt
}

// NextRefreshAfter computes a safe CPA background refresh schedule time.
func (c Credential) NextRefreshAfter(now time.Time) time.Time {
	if c.ExpiresAt <= 0 {
		return now.Add(12 * time.Hour)
	}
	exp := time.Unix(c.ExpiresAt, 0).UTC()
	target := exp.Add(-10 * time.Minute)
	if !target.After(now) {
		return now.Add(time.Minute)
	}
	return target
}

// ToAuthData builds a CPA pluginapi.AuthData record from a single canonical
// snapshot of c so StorageJSON and Metadata stay strictly synchronized.
func (c Credential) ToAuthData(existingFileName string, now time.Time) (pluginapi.AuthData, error) {
	canon := c.canonicalize()
	storageJSON, err := Marshal(canon)
	if err != nil {
		return pluginapi.AuthData{}, err
	}
	fileName := strings.TrimSpace(existingFileName)
	if fileName != "" {
		base := filepath.Base(fileName)
		if base != "" && base != "." && base != ".." && base != "/" {
			fileName = base
		} else {
			fileName = ""
		}
	}
	if fileName == "" {
		fileName = canon.FileName()
	}
	provider := canon.Type
	reg := canon.RegionEnum()

	// Explicitly emit managed string/lifecycle keys (empty string when cleared)
	// so CPA's MergeExistingAuthMetadata on re-login never resurrects stale
	// enterprise_id, domain, cn_profile, revoked_rt_fp, or expired expires_at
	// values from an overwritten auth file.
	// For unknown expiry (ExpiresAt <= 0), NEVER emit numeric 0 (which CPA's
	// parseTimeValue treats as time.Unix(0,0), ok=true -> expired). Empty
	// string causes CPA's parseTimeValue("") to return ok=false (unknown expiry)
	// while also blocking stale expires_at resurrection during re-login merge.
	meta := map[string]any{
		"type":                      provider,
		"realm":                     canon.Realm,
		"uid":                       canon.UID,
		"oauth_provider":            provider,
		"consecutive_auth_failures": canon.ConsecutiveAuthFailures,
		"nickname":                  canon.Nickname,
		"domain":                    canon.Domain,
		"enterprise_id":             canon.EnterpriseID,
		"cn_profile":                canon.CNProfile,
		"device_id":                 canon.DeviceID,
		"channel_device_id":         canon.ChannelDeviceID,
		"device_name":               canon.DeviceName,
		"revoked_rt_fp":             canon.RevokedRTFingerprint,
	}
	// Three-state disabled emission:
	//  1. Disabled == true: emit disabled=true plus provenance/reason.
	//  2. Disabled == false && ClearAutoDisabled == true: explicitly clear a
	//     scheduler_auth auto-disable (disabled=false + empty provenance/reason).
	//  3. Disabled == false && !ClearAutoDisabled (normal login/refresh): omit
	//     disabled/disabled_by/disabled_reason so CPA's MergeExistingAuthMetadata
	//     preserves user-managed manual disables on re-login.
	if canon.Disabled {
		meta["disabled"] = true
		meta["disabled_reason"] = canon.DisabledReason
		meta["disabled_by"] = canon.DisabledBy
	} else if canon.ClearAutoDisabled {
		meta["disabled"] = false
		meta["disabled_reason"] = ""
		meta["disabled_by"] = ""
	}
	if canon.ExpiresAt > 0 {
		meta["expires_at"] = canon.ExpiresAt
	} else {
		meta["expires_at"] = ""
		// Also block legacy expiry alias resurrection on CPA re-login merge:
		// CPA's expirationFromMap checks expired, expire, expires_at, expiresAt, expiry, expires.
		meta["expiresAt"] = ""
		meta["expire"] = ""
		meta["expiry"] = ""
		meta["expires"] = ""
	}
	if canon.SessionRevokedAt > 0 {
		meta["session_revoked_at"] = canon.SessionRevokedAt
	} else {
		meta["session_revoked_at"] = ""
	}
	if canon.AccessToken != "" {
		meta["access_token"] = canon.AccessToken
	}
	if canon.RefreshToken != "" {
		meta["refresh_token"] = canon.RefreshToken
	}
	if canon.LastRefreshAt > 0 {
		meta["last_refresh_at"] = canon.LastRefreshAt
		meta["last_refresh"] = time.Unix(canon.LastRefreshAt, 0).UTC().Format(time.RFC3339)
	} else {
		meta["last_refresh_at"] = ""
	}
	if canon.RefreshExpiresAt > 0 {
		meta["refresh_expires_at"] = canon.RefreshExpiresAt
	}
	attrs := map[string]string{
		"oauth_provider": provider,
		"region":         string(reg),
	}
	if canon.UID != "" {
		attrs["uid"] = canon.UID
	}

	return pluginapi.AuthData{
		Provider:         provider,
		ID:               fileName,
		FileName:         fileName,
		Label:            canon.Label(),
		Disabled:         canon.Disabled,
		StorageJSON:      storageJSON,
		Metadata:         meta,
		Attributes:       attrs,
		NextRefreshAfter: canon.NextRefreshAfter(now),
	}, nil
}

// RefreshFlight deduplicates concurrent token refresh calls per (region, uid)
// to prevent one-shot refresh token rotation races (code 12153).
type RefreshFlight struct {
	mu    sync.Mutex
	calls map[string]*refreshCall
}

type refreshCall struct {
	done chan struct{}
	cred Credential
	err  error
}

// NewRefreshFlight constructs a per-account refresh single-flight coordinator.
func NewRefreshFlight() *RefreshFlight {
	return &RefreshFlight{
		calls: make(map[string]*refreshCall),
	}
}

// Do runs fn once for key while any concurrent callers with the same key wait for its result.
func (f *RefreshFlight) Do(key string, fn func() (Credential, error)) (Credential, error) {
	return f.DoContext(context.Background(), key, fn)
}

// DoContext runs fn once for key while any concurrent callers with the same key
// wait for its result or return early if their own ctx is cancelled.
func (f *RefreshFlight) DoContext(ctx context.Context, key string, fn func() (Credential, error)) (Credential, error) {
	if f == nil || strings.TrimSpace(key) == "" {
		return fn()
	}
	if ctx != nil && ctx.Err() != nil {
		return Credential{}, ctx.Err()
	}
	f.mu.Lock()
	if existing, ok := f.calls[key]; ok {
		f.mu.Unlock()
		if ctx == nil {
			<-existing.done
			return cloneCredential(existing.cred), existing.err
		}
		select {
		case <-existing.done:
			return cloneCredential(existing.cred), existing.err
		case <-ctx.Done():
			return Credential{}, ctx.Err()
		}
	}
	call := &refreshCall{done: make(chan struct{})}
	f.calls[key] = call
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.calls, key)
		f.mu.Unlock()
		close(call.done)
	}()

	cred, err := fn()
	call.cred, call.err = cloneCredential(cred), err
	return cloneCredential(cred), err
}

// cloneCredential deep-copies cred.Extra so callers never share mutable nested maps or slices.
func cloneCredential(cred Credential) Credential {
	if cred.Extra != nil {
		cred.Extra = deepCloneMap(cred.Extra)
	}
	return cred
}

func deepCloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = deepCloneValue(v)
	}
	return dst
}

func deepCloneValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return deepCloneMap(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = deepCloneValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			out[k] = item
		}
		return out
	case []string:
		out := make([]string, len(val))
		copy(out, val)
		return out
	default:
		return v
	}
}

// normalizeUnixSeconds converts accidental millisecond timestamps to seconds.
func normalizeUnixSeconds(v int64) int64 {
	if v >= 1_000_000_000_000 {
		return v / 1000
	}
	return v
}

func resolveCredentialRegion(rawType, rawRealm, hintProvider, domain string) region.Region {
	if r, ok := region.FromProvider(rawType); ok {
		return r
	}
	if r, ok := region.Parse(rawRealm); ok {
		return r
	}
	if domain != "" && region.InferFromDomain(domain) == region.RegionGlobal {
		return region.RegionGlobal
	}
	if r, ok := region.FromProvider(hintProvider); ok {
		return r
	}
	return region.InferFromDomain(domain)
}

func isWorkBuddyDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	return strings.Contains(d, "workbuddy.ai") ||
		strings.Contains(d, "workbuddy.cn") ||
		strings.Contains(d, "codebuddy.cn") ||
		strings.Contains(d, "copilot.tencent.com")
}

func isManagedField(key string) bool {
	switch key {
	case "type", "realm", "oauth_provider",
		"access_token", "accessToken", "refresh_token", "refreshToken",
		"expires_at", "expiresAt", "expire", "expiry", "expires", "refresh_expires_at", "refreshExpiresAt",
		"domain", "uid", "user_id", "enterprise_id", "enterpriseId",
		"nickname", "device_token", "deviceToken",
		"device_id", "deviceId", "channel_device_id", "channelDeviceId", "device_name", "deviceName",
		"region", "cn_profile", "cnProfile", "skip_tasks",
		"disabled", "disabled_reason", "disabled_by", "consecutive_auth_failures",
		"last_refresh_at", "lastRefreshAt", "last_refresh", "lastRefresh",
		"last_refreshed_at", "lastRefreshedAt",
		"revoked_rt_fp", "session_revoked_at",
		"auth", "account":
		return true
	default:
		return false
	}
}

func setOrDeleteString(m map[string]any, key, val string) {
	if strings.TrimSpace(val) != "" {
		m[key] = strings.TrimSpace(val)
	} else {
		delete(m, key)
	}
}

func setOrDeleteInt64(m map[string]any, key string, val int64) {
	if val > 0 {
		m[key] = val
	} else {
		delete(m, key)
	}
}

func parseTimeFieldUnix(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	if v := int64Field(m, key); v > 0 {
		return v
	}
	raw := stringField(m, key)
	if raw == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, raw); err == nil && ts.Unix() > 0 {
			return ts.Unix()
		}
	}
	return 0
}

func mapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case json.Number:
		return strings.TrimSpace(s.String())
	default:
		return ""
	}
}

func boolField(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func int64Field(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case string:
		i, _ := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return i
	default:
		return 0
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func firstInt64(vals ...int64) int64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func sanitizeFileToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
