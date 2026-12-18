package authstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// Credential is the canonical WorkBuddy credential persisted in CPA auth JSON files.
type Credential struct {
	Type                    string         `json:"type"`
	Realm                   string         `json:"realm"`
	AccessToken             string         `json:"access_token"`
	RefreshToken            string         `json:"refresh_token"`
	ExpiresAt               int64          `json:"expires_at"`
	Domain                  string         `json:"domain,omitempty"`
	UID                     string         `json:"uid"`
	EnterpriseID            string         `json:"enterprise_id,omitempty"`
	Nickname                string         `json:"nickname,omitempty"`
	DeviceToken             string         `json:"device_token,omitempty"`
	Region                  string         `json:"region,omitempty"`
	SkipTasks               bool           `json:"skip_tasks,omitempty"`
	Disabled                bool           `json:"disabled,omitempty"`
	DisabledReason          string         `json:"disabled_reason,omitempty"`
	DisabledBy              string         `json:"disabled_by,omitempty"`
	ConsecutiveAuthFailures int            `json:"consecutive_auth_failures,omitempty"`
	LastRefreshAt           int64          `json:"last_refresh_at,omitempty"`
	Extra                   map[string]any `json:"-"`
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

	// Support legacy workbuddy2api nested shape: {"auth": {...}, "account": {...}}
	authObj := mapField(obj, "auth")
	acctObj := mapField(obj, "account")

	accessToken := firstNonEmpty(
		stringField(obj, "access_token"),
		stringField(obj, "accessToken"),
		stringField(authObj, "accessToken"),
		stringField(authObj, "access_token"),
	)
	refreshToken := firstNonEmpty(
		stringField(obj, "refresh_token"),
		stringField(obj, "refreshToken"),
		stringField(authObj, "refreshToken"),
		stringField(authObj, "refresh_token"),
	)
	uid := firstNonEmpty(
		stringField(obj, "uid"),
		stringField(acctObj, "uid"),
		stringField(obj, "user_id"),
	)
	domain := firstNonEmpty(
		stringField(obj, "domain"),
		stringField(authObj, "domain"),
	)
	rawRealm := firstNonEmpty(
		stringField(obj, "realm"),
		stringField(authObj, "realm"),
	)
	enterpriseID := firstNonEmpty(
		stringField(obj, "enterprise_id"),
		stringField(obj, "enterpriseId"),
		stringField(acctObj, "enterpriseId"),
		stringField(acctObj, "enterprise_id"),
	)
	nickname := firstNonEmpty(
		stringField(obj, "nickname"),
		stringField(acctObj, "nickname"),
	)
	deviceToken := firstNonEmpty(
		stringField(obj, "device_token"),
		stringField(obj, "deviceToken"),
	)
	countryRegion := strings.ToUpper(strings.TrimSpace(firstNonEmpty(
		stringField(obj, "region"),
		stringField(acctObj, "region"),
	)))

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
	expiresAt := normalizeUnixSeconds(firstInt64(
		int64Field(obj, "expires_at"),
		int64Field(obj, "expiresAt"),
		int64Field(authObj, "expiresAt"),
		int64Field(authObj, "expires_at"),
	))
	lastRefreshAt := normalizeUnixSeconds(firstInt64(
		int64Field(obj, "last_refresh_at"),
		int64Field(obj, "lastRefreshAt"),
	))
	consecutiveFails := int(firstInt64(
		int64Field(obj, "consecutive_auth_failures"),
	))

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
		Domain:                  domain,
		UID:                     uid,
		EnterpriseID:            enterpriseID,
		Nickname:                nickname,
		DeviceToken:             deviceToken,
		Region:                  countryRegion,
		SkipTasks:               boolField(obj, "skip_tasks"),
		Disabled:                boolField(obj, "disabled"),
		DisabledReason:          stringField(obj, "disabled_reason"),
		DisabledBy:              stringField(obj, "disabled_by"),
		ConsecutiveAuthFailures: consecutiveFails,
		LastRefreshAt:           lastRefreshAt,
		Extra:                   extra,
	}
	return cred, true, nil
}

// Marshal serializes cred into canonical JSON while preserving non-managed user keys from Extra.
func Marshal(cred Credential) ([]byte, error) {
	reg := cred.RegionEnum()
	out := make(map[string]any, len(cred.Extra)+16)
	maps.Copy(out, cred.Extra)

	out["type"] = reg.ProviderID()
	out["realm"] = string(reg)
	out["access_token"] = cred.AccessToken
	out["refresh_token"] = cred.RefreshToken
	out["expires_at"] = cred.ExpiresAt
	out["uid"] = cred.UID
	setOrDeleteString(out, "domain", cred.Domain)
	setOrDeleteString(out, "enterprise_id", cred.EnterpriseID)
	setOrDeleteString(out, "nickname", cred.Nickname)
	setOrDeleteString(out, "device_token", cred.DeviceToken)
	setOrDeleteString(out, "region", cred.Region)
	if cred.SkipTasks {
		out["skip_tasks"] = true
	} else {
		delete(out, "skip_tasks")
	}
	if cred.Disabled {
		out["disabled"] = true
	} else {
		delete(out, "disabled")
	}
	setOrDeleteString(out, "disabled_reason", cred.DisabledReason)
	setOrDeleteString(out, "disabled_by", cred.DisabledBy)
	if cred.ConsecutiveAuthFailures > 0 {
		out["consecutive_auth_failures"] = cred.ConsecutiveAuthFailures
	} else {
		delete(out, "consecutive_auth_failures")
	}
	if cred.LastRefreshAt > 0 {
		out["last_refresh_at"] = cred.LastRefreshAt
	} else {
		delete(out, "last_refresh_at")
	}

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

// AccountContext builds the header AccountContext for c.
func (c Credential) AccountContext() region.AccountContext {
	return region.AccountContext{
		UID:          c.UID,
		EnterpriseID: c.EnterpriseID,
		Domain:       c.Domain,
		AccessToken:  c.AccessToken,
		DeviceToken:  c.DeviceToken,
	}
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
	return fmt.Sprintf("%s (%s)", name, strings.ToUpper(string(c.RegionEnum())))
}

// MaskedUID returns a redacted UID suitable for UI/logs.
func (c Credential) MaskedUID() string {
	r := []rune(strings.TrimSpace(c.UID))
	if len(r) <= 6 {
		return string(r)
	}
	return string(r[:3]) + "***" + string(r[len(r)-3:])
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

// ToAuthData builds a CPA pluginapi.AuthData record from c.
func (c Credential) ToAuthData(existingFileName string, now time.Time) (pluginapi.AuthData, error) {
	storageJSON, err := Marshal(c)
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
		fileName = c.FileName()
	}
	provider := c.ProviderID()
	reg := c.RegionEnum()

	meta := map[string]any{
		"type":           provider,
		"realm":          string(reg),
		"uid":            c.UID,
		"oauth_provider": provider,
		"expires_at":     c.ExpiresAt,
	}
	if c.Nickname != "" {
		meta["nickname"] = c.Nickname
	}
	if c.Domain != "" {
		meta["domain"] = c.Domain
	}
	if c.EnterpriseID != "" {
		meta["enterprise_id"] = c.EnterpriseID
	}

	attrs := map[string]string{
		"oauth_provider": provider,
		"region":         string(reg),
	}
	if c.UID != "" {
		attrs["uid"] = c.UID
	}

	return pluginapi.AuthData{
		Provider:         provider,
		ID:               fileName,
		FileName:         fileName,
		Label:            c.Label(),
		Disabled:         c.Disabled,
		StorageJSON:      storageJSON,
		Metadata:         meta,
		Attributes:       attrs,
		NextRefreshAfter: c.NextRefreshAfter(now),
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
	if f == nil || strings.TrimSpace(key) == "" {
		return fn()
	}
	f.mu.Lock()
	if existing, ok := f.calls[key]; ok {
		f.mu.Unlock()
		<-existing.done
		return cloneCredential(existing.cred), existing.err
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

// cloneCredential copies cred so callers never share the mutable Extra map.
func cloneCredential(cred Credential) Credential {
	if cred.Extra != nil {
		cloned := make(map[string]any, len(cred.Extra))
		for k, v := range cred.Extra {
			cloned[k] = v
		}
		cred.Extra = cloned
	}
	return cred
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
	case "type", "realm", "access_token", "accessToken", "refresh_token", "refreshToken",
		"expires_at", "expiresAt", "domain", "uid", "user_id", "enterprise_id", "enterpriseId",
		"nickname", "device_token", "deviceToken", "region", "skip_tasks",
		"disabled", "disabled_reason", "disabled_by", "consecutive_auth_failures",
		"last_refresh_at", "lastRefreshAt", "auth", "account":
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
