package scheduler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	defaultSchoolTasksBaseURL = "https://www.codebuddy.cn"

	checkinProactiveRefreshSkew = 10 * time.Minute
	keepaliveExpiryWindow       = 72 * time.Hour
	keepaliveUnknownExpiryAge   = 24 * time.Hour
	keepaliveMaxRefreshAge      = 14 * 24 * time.Hour
)

var (
	// ErrExperimentalDisabled is returned when TaskExperimental is invoked while disabled in config.
	ErrExperimentalDisabled = errors.New("experimental activity tasks are disabled")
	// ErrTaskBusy is returned when a manual trigger overlaps with an already running task of the same kind.
	ErrTaskBusy = errors.New("task is already running")
	// ErrUnknownTask is returned when an unrecognized TaskKind is requested.
	ErrUnknownTask = errors.New("unknown scheduler task")
	// ErrSchedulerStopped is returned when an operation cannot run because the scheduler is shutting down.
	ErrSchedulerStopped = errors.New("scheduler is stopped")
	// ErrAccountNotFound is returned when a single-account operation names an unknown auth_index.
	ErrAccountNotFound = errors.New("scheduler: account not found")
	// ErrAccountReadOnly is returned when a single-account mutation targets a runtime-only or subdirectory credential.
	ErrAccountReadOnly = errors.New("scheduler: account is runtime-only")
	// ErrSubdirectoryAuthReadOnly is returned when opt-in host.auth.save refuses to blind-write a subdirectory auth file.
	ErrSubdirectoryAuthReadOnly = errors.New("scheduler: cannot safely save subdirectory auth file via host.auth.save")
)

var defaultCheckinRetryDelays = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	60 * time.Second,
}

var alreadyCheckedInMarkers = []string{
	"已签到",
	"已经签到",
	"already checked in",
	"already signed in",
	"already checkin",
	"重复签到",
}

// BalanceSnapshot is a cached read-only summary of a WorkBuddy account's credits.
type BalanceSnapshot struct {
	Remaining      float64   `json:"remaining"`
	Used           float64   `json:"used"`
	Total          float64   `json:"total"`
	ActivePackages int       `json:"active_packages"`
	ExpiringSoon   float64   `json:"expiring_soon"`
	EarliestExpiry time.Time `json:"earliest_expiry,omitempty"`
	Unlimited      bool      `json:"unlimited,omitempty"`
	FetchedAt      time.Time `json:"fetched_at"`
}

// TokenRefresher decouples scheduler refresh calls from internal/oauth.
type TokenRefresher interface {
	RefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error)
}

type forceTokenRefresher interface {
	ForceRefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error)
}

// BalanceFetcher decouples scheduler balance queries from internal/quota.
type BalanceFetcher interface {
	FetchBalance(ctx context.Context, cred authstore.Credential) (BalanceSnapshot, error)
}

// RefreshErrorKind classifies errors returned by TokenRefresher or upstream auth checks.
type RefreshErrorKind string

const (
	RefreshErrorNone         RefreshErrorKind = ""
	RefreshErrorRateLimit    RefreshErrorKind = "rate_limit"
	RefreshErrorSessionDead  RefreshErrorKind = "session_dead"
	RefreshErrorAuthRejected RefreshErrorKind = "auth_rejected"
	RefreshErrorOther        RefreshErrorKind = "other"
)

// RefreshErrorClassifier classifies credential refresh errors.
type RefreshErrorClassifier interface {
	ClassifyRefreshError(err error) RefreshErrorKind
}

// RefreshErrorClassifierFunc adapts a function to RefreshErrorClassifier.
type RefreshErrorClassifierFunc func(err error) RefreshErrorKind

func (f RefreshErrorClassifierFunc) ClassifyRefreshError(err error) RefreshErrorKind {
	return f(err)
}

type rateLimitError interface {
	IsRateLimit() bool
}

type retryAfterError interface {
	RetryAfterDuration() time.Duration
}

type sessionDeadError interface {
	IsSessionDead() bool
}

type authRejectedError interface {
	IsAuthRejected() bool
}

// ClassifyRefreshError classifies an error into rate-limit, session-dead, auth-rejected, or other.
func ClassifyRefreshError(err error) RefreshErrorKind {
	if err == nil {
		return RefreshErrorNone
	}

	// Structured interface checks first.
	var rl rateLimitError
	if errors.As(err, &rl) && rl.IsRateLimit() {
		return RefreshErrorRateLimit
	}
	var ra retryAfterError
	if errors.As(err, &ra) && ra.RetryAfterDuration() > 0 {
		return RefreshErrorRateLimit
	}
	var sd sessionDeadError
	if errors.As(err, &sd) && sd.IsSessionDead() {
		return RefreshErrorSessionDead
	}
	var ar authRejectedError
	if errors.As(err, &ar) && ar.IsAuthRejected() {
		return RefreshErrorAuthRejected
	}

	var pe *pluginabi.Error
	if errors.As(err, &pe) && pe != nil {
		if pe.HTTPStatus == http.StatusTooManyRequests ||
			pe.IsTransientRateLimit() ||
			pe.Code == pluginabi.ErrorCodeTransientRateLimit ||
			pe.Code == pluginabi.ErrorCodeCredentialQuota {
			return RefreshErrorRateLimit
		}
		if strings.EqualFold(pe.Code, "upstream_temporary") || pe.HTTPStatus == http.StatusServiceUnavailable {
			return RefreshErrorOther
		}
		if containsSessionDeadMarker(pe.Code) || containsSessionDeadMarker(pe.Message) {
			return RefreshErrorSessionDead
		}
		if pe.HTTPStatus == http.StatusUnauthorized ||
			strings.EqualFold(pe.Code, "auth_rejected") ||
			strings.EqualFold(pe.Code, "authentication_error") {
			return RefreshErrorAuthRejected
		}
	}

	// String fallback checks for wrapped or plain errors.
	lower := strings.ToLower(err.Error())
	if containsRateLimitMarker(lower) {
		return RefreshErrorRateLimit
	}
	if containsSessionDeadMarker(lower) {
		return RefreshErrorSessionDead
	}
	if containsAuthRejectedMarker(lower) {
		return RefreshErrorAuthRejected
	}
	return RefreshErrorOther
}

// IsRateLimitError reports whether err indicates an upstream 429 / rate limit.
func IsRateLimitError(err error) bool {
	return ClassifyRefreshError(err) == RefreshErrorRateLimit
}

// IsSessionDeadError reports whether err indicates a permanently invalidated session (12153).
func IsSessionDeadError(err error) bool {
	return ClassifyRefreshError(err) == RefreshErrorSessionDead
}

// IsAuthRejectedError reports whether err indicates an HTTP 401 / auth rejection.
func IsAuthRejectedError(err error) bool {
	return ClassifyRefreshError(err) == RefreshErrorAuthRejected
}

// IsAuthFailureError reports whether err indicates session-dead or auth-rejected.
func IsAuthFailureError(err error) bool {
	kind := ClassifyRefreshError(err)
	return kind == RefreshErrorSessionDead || kind == RefreshErrorAuthRejected
}

// RetryAfterFromError extracts a retry-after hint duration from err when present.
func RetryAfterFromError(err error) time.Duration {
	if err == nil {
		return 0
	}
	var ra retryAfterError
	if errors.As(err, &ra) {
		if d := ra.RetryAfterDuration(); d > 0 {
			return d
		}
	}
	var pe *pluginabi.Error
	if errors.As(err, &pe) && pe != nil && pe.RetryAfterSeconds > 0 {
		return time.Duration(pe.RetryAfterSeconds) * time.Second
	}
	return 0
}

func containsRateLimitMarker(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "rate_limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "429")
}

func containsSessionDeadMarker(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "session dead") ||
		strings.Contains(lower, "session_dead") ||
		strings.Contains(lower, "12153") ||
		strings.Contains(lower, "offline user session not found") ||
		strings.Contains(lower, "invalid_grant")
}

func containsAuthRejectedMarker(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "auth rejected") ||
		strings.Contains(lower, "auth_rejected") ||
		strings.Contains(lower, "unauthorized") ||
		strings.Contains(lower, "401")
}

func containsAlreadyCheckedInMarker(msg string) bool {
	lower := strings.ToLower(strings.TrimSpace(msg))
	if lower == "" {
		return false
	}
	for _, marker := range alreadyCheckedInMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// AccountTaskResult captures the outcome of running a task against a single account.
// It never includes raw access or refresh tokens.
type AccountTaskResult struct {
	AccountKey string           `json:"account_key"`
	AuthIndex  string           `json:"auth_index,omitempty"`
	FileName   string           `json:"file_name,omitempty"`
	Region     region.Region    `json:"region"`
	Provider   string           `json:"provider"`
	MaskedUID  string           `json:"masked_uid"`
	Label      string           `json:"label"`
	Status     string           `json:"status"`
	Message    string           `json:"message,omitempty"`
	Error      string           `json:"error,omitempty"`
	Balance    *BalanceSnapshot `json:"balance,omitempty"`
	DurationMs int64            `json:"duration_ms"`
	Details    map[string]any   `json:"details,omitempty"`
}

// RunRecord captures one complete scheduled or manual execution of a task kind.
type RunRecord struct {
	ID            string              `json:"id"`
	Task          TaskKind            `json:"task"`
	Trigger       string              `json:"trigger"`
	SlotKey       string              `json:"slot_key,omitempty"`
	StartedAt     time.Time           `json:"started_at"`
	FinishedAt    time.Time           `json:"finished_at"`
	DurationMs    int64               `json:"duration_ms"`
	TotalAccounts int                 `json:"total_accounts"`
	Succeeded     int                 `json:"succeeded"`
	Skipped       int                 `json:"skipped"`
	Failed        int                 `json:"failed"`
	Error         string              `json:"error,omitempty"`
	Results       []AccountTaskResult `json:"results,omitempty"`
}

// AccountGrowthSnapshot is the cached CN-only growth/travel runtime summary.
// It is never populated for Global accounts and contains no secret material.
type AccountGrowthSnapshot struct {
	CheckedInDate        string    `json:"checked_in_date,omitempty"`
	ActiveDate           string    `json:"active_date,omitempty"`
	StreakDays           *int      `json:"streak_days,omitempty"`
	MakeupCards          *int      `json:"makeup_cards,omitempty"`
	RewardSummary        string    `json:"reward_summary,omitempty"`
	TravelStatus         string    `json:"travel_status,omitempty"`
	TravelReward         *float64  `json:"travel_reward,omitempty"`
	TravelLocation       string    `json:"travel_location,omitempty"`
	GrowthTasksClaimable *int      `json:"growth_tasks_claimable,omitempty"`
	GrowthTasksTotal     *int      `json:"growth_tasks_total,omitempty"`
	UpdatedAt            time.Time `json:"updated_at,omitempty"`
}

// cloneAccountGrowthSnapshot returns a deep copy of g (nil-safe).
func cloneAccountGrowthSnapshot(g *AccountGrowthSnapshot) *AccountGrowthSnapshot {
	if g == nil {
		return nil
	}
	cp := *g
	if g.StreakDays != nil {
		v := *g.StreakDays
		cp.StreakDays = &v
	}
	if g.MakeupCards != nil {
		v := *g.MakeupCards
		cp.MakeupCards = &v
	}
	if g.TravelReward != nil {
		v := *g.TravelReward
		cp.TravelReward = &v
	}
	if g.GrowthTasksClaimable != nil {
		v := *g.GrowthTasksClaimable
		cp.GrowthTasksClaimable = &v
	}
	if g.GrowthTasksTotal != nil {
		v := *g.GrowthTasksTotal
		cp.GrowthTasksTotal = &v
	}
	return &cp
}

// AccountSnapshot is a redacted live account view overlaid with cached balances and task timestamps.
type AccountSnapshot struct {
	AccountKey              string                 `json:"account_key"`
	AuthIndex               string                 `json:"auth_index,omitempty"`
	FileName                string                 `json:"file_name,omitempty"`
	Region                  region.Region          `json:"region"`
	Provider                string                 `json:"provider"`
	MaskedUID               string                 `json:"masked_uid"`
	Label                   string                 `json:"label"`
	Nickname                string                 `json:"nickname,omitempty"`
	ExpiresAt               int64                  `json:"expires_at"`
	LastRefreshAt           int64                  `json:"last_refresh_at,omitempty"`
	Disabled                bool                   `json:"disabled"`
	DisabledReason          string                 `json:"disabled_reason,omitempty"`
	DisabledBy              string                 `json:"disabled_by,omitempty"`
	IsEnterprise            bool                   `json:"is_enterprise,omitempty"`
	CNProfile               string                 `json:"cn_profile,omitempty"`
	SessionRevoked          bool                   `json:"session_revoked,omitempty"`
	SkipTasks               bool                   `json:"skip_tasks"`
	ConsecutiveAuthFailures int                    `json:"consecutive_auth_failures"`
	Balance                 *BalanceSnapshot       `json:"balance,omitempty"`
	Growth                  *AccountGrowthSnapshot `json:"growth,omitempty"`
	LastTaskAt              map[TaskKind]time.Time `json:"last_task_at,omitempty"`
	LastTaskStatus          map[TaskKind]string    `json:"last_task_status,omitempty"`
}

type loadedAccount struct {
	Key          string
	AuthIndex    string
	FileName     string
	Region       region.Region
	Provider     string
	Cred         authstore.Credential
	RuntimeEntry pluginapi.HostAuthFileEntry
	Disabled     bool
}

func accountKey(cred authstore.Credential, fileName string) string {
	id := strings.TrimSpace(cred.UID)
	if id == "" {
		id = strings.TrimSpace(fileName)
	}
	if id == "" {
		id = cred.FileName()
	}
	return cred.ProviderID() + ":" + id
}

func isWorkBuddyEntry(entry pluginapi.HostAuthFileEntry) (string, bool) {
	for _, candidate := range []string{entry.Provider, entry.Type} {
		norm := strings.ToLower(strings.TrimSpace(candidate))
		if norm == region.ProviderCN || norm == region.ProviderGlobal || norm == "workbuddy" {
			return norm, true
		}
	}
	return "", false
}

// enumerateAccounts lists and parses all WorkBuddy CN and Global credentials from CPA's auth host.
func (s *Scheduler) enumerateAccounts(ctx context.Context) ([]loadedAccount, error) {
	if s.authHost == nil {
		return nil, nil
	}
	entries, err := s.authHost.AuthList(ctx)
	if err != nil {
		return nil, fmt.Errorf("list host auth files: %w", err)
	}

	accounts := make([]loadedAccount, 0, len(entries))
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		hintProvider, ok := isWorkBuddyEntry(entry)
		if !ok {
			continue
		}
		authIndex := entryAuthIndex(entry)
		if authIndex == "" {
			continue
		}

		getResp, err := s.authHost.AuthGet(ctx, authIndex)
		if err != nil {
			// A cancelled or timed-out enumeration must not masquerade as a
			// missing account on the caller side.
			if ctx != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			s.log(ctx, "warn", "scheduler failed to read auth payload", map[string]any{
				"auth_index": authIndex,
				"provider":   hintProvider,
				"error":      err.Error(),
			})
			continue
		}

		runtimeEntry, rtErr := s.authHost.AuthGetRuntime(ctx, authIndex)
		if rtErr != nil {
			runtimeEntry = entry
		}

		cred, handled, parseErr := authstore.Parse(getResp.JSON, hintProvider)
		if parseErr != nil || !handled {
			if parseErr != nil {
				s.log(ctx, "warn", "scheduler failed to parse auth payload", map[string]any{
					"auth_index": authIndex,
					"error":      parseErr.Error(),
				})
			}
			continue
		}

		fileName := firstNonEmpty(getResp.Name, runtimeEntry.Name, entry.Name, cred.FileName())
		reg := cred.RegionEnum()
		disabled := cred.Disabled || entry.Disabled || runtimeEntry.Disabled
		key := accountKey(cred, fileName)
		s.mu.Lock()
		if s.keyToAuthIndex == nil {
			s.keyToAuthIndex = make(map[string]string)
		}
		if s.keyDisabled == nil {
			s.keyDisabled = make(map[string]bool)
		}
		s.keyToAuthIndex[key] = authIndex
		if s.authIDToIndex == nil {
			s.authIDToIndex = make(map[string]string)
		}
		// CPA passes auth.ID (credential record ID / file name) to executors,
		// while host.routing.reset_cooldown resolves strictly by auth_index.
		// Map every identifier we can see to the runtime auth_index.
		for _, id := range []string{entry.ID, entry.Name, getResp.Name, fileName} {
			if id = strings.TrimSpace(id); id != "" {
				s.authIDToIndex[id] = authIndex
			}
		}
		if s.authMetaByIndex == nil {
			s.authMetaByIndex = make(map[string]cachedAccountMeta)
		}
		s.authMetaByIndex[authIndex] = cachedAccountMeta{
			provider:     cred.ProviderID(),
			uid:          strings.TrimSpace(cred.UID),
			fileName:     fileName,
			runtimeEntry: runtimeEntry,
		}
		s.keyDisabled[key] = disabled
		if !disabled {
			// Account is enabled again (e.g. re-enabled externally); drop any
			// stale probe cooldown so a future auto-disable can probe promptly.
			delete(s.autoDisabledProbeAt, key)
		}
		// Re-key any 14018 marker recorded under a raw auth.ID before this
		// enumeration established the auth.ID -> auth_index mapping.
		if _, mapped := s.quotaExhausted[authIndex]; !mapped {
			for _, id := range []string{entry.ID, entry.Name, getResp.Name, fileName} {
				if id = strings.TrimSpace(id); id != "" && id != authIndex {
					if t, ok := s.quotaExhausted[id]; ok {
						s.quotaExhausted[authIndex] = t
						delete(s.quotaExhausted, id)
						break
					}
				}
			}
		}
		s.mu.Unlock()

		accounts = append(accounts, loadedAccount{
			Key:          key,
			AuthIndex:    authIndex,
			FileName:     fileName,
			Region:       reg,
			Provider:     cred.ProviderID(),
			Cred:         cred,
			RuntimeEntry: runtimeEntry,
			Disabled:     disabled,
		})
	}

	sort.Slice(accounts, func(i, j int) bool {
		if accounts[i].Provider != accounts[j].Provider {
			return accounts[i].Provider < accounts[j].Provider
		}
		if accounts[i].Key != accounts[j].Key {
			return accounts[i].Key < accounts[j].Key
		}
		return accounts[i].FileName < accounts[j].FileName
	})
	return accounts, nil
}

// KeepaliveRefreshDue reports whether cred should be proactively refreshed during a keepalive run.
// Trigger conditions (any true):
//  1. ExpiresAt > 0 and expiring within 72 hours (or already expired).
//  2. ExpiresAt <= 0 and no last-update timestamp or >= 24 hours since last update.
//  3. Known last refresh timestamp and >= 14 days elapsed since last refresh.
func KeepaliveRefreshDue(cred authstore.Credential, runtimeEntry pluginapi.HostAuthFileEntry, now time.Time) (bool, string) {
	if cred.NeedsRefresh(now, keepaliveExpiryWindow) {
		return true, "expiring_within_72h"
	}

	if cred.ExpiresAt <= 0 {
		lastUpdate := latestKnownUpdate(cred, runtimeEntry)
		if lastUpdate.IsZero() || now.Sub(lastUpdate) >= keepaliveUnknownExpiryAge {
			return true, "unknown_expiry_stale_24h"
		}
	}

	lastRefresh := knownLastRefresh(cred, runtimeEntry)
	if !lastRefresh.IsZero() && now.Sub(lastRefresh) >= keepaliveMaxRefreshAge {
		return true, "last_refresh_older_than_14d"
	}

	return false, ""
}

func latestKnownUpdate(cred authstore.Credential, rt pluginapi.HostAuthFileEntry) time.Time {
	var latest time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && (latest.IsZero() || t.After(latest)) {
			latest = t
		}
	}
	if cred.LastRefreshAt > 0 {
		consider(time.Unix(cred.LastRefreshAt, 0).UTC())
	}
	consider(rt.LastRefresh)
	consider(rt.UpdatedAt)
	consider(rt.ModTime)
	return latest
}

func knownLastRefresh(cred authstore.Credential, rt pluginapi.HostAuthFileEntry) time.Time {
	if cred.LastRefreshAt > 0 {
		return time.Unix(cred.LastRefreshAt, 0).UTC()
	}
	if !rt.LastRefresh.IsZero() {
		return rt.LastRefresh
	}
	if !rt.ModTime.IsZero() {
		return rt.ModTime
	}
	return time.Time{}
}

func newAccountResult(acct loadedAccount) AccountTaskResult {
	return AccountTaskResult{
		AccountKey: acct.Key,
		AuthIndex:  acct.AuthIndex,
		FileName:   acct.FileName,
		Region:     acct.Region,
		Provider:   acct.Provider,
		MaskedUID:  acct.Cred.MaskedUID(),
		Label:      acct.Cred.Label(),
	}
}

func isSkippedStatus(status string) bool {
	return strings.HasPrefix(status, "skipped_")
}

func (s *Scheduler) persistCredential(ctx context.Context, fileName string, cred authstore.Credential) error {
	if s.authHost == nil {
		return nil
	}
	raw, err := authstore.Marshal(cred)
	if err != nil {
		return fmt.Errorf("marshal credential: %w", err)
	}
	if strings.TrimSpace(fileName) == "" {
		fileName = cred.FileName()
	}
	if _, err := s.authHost.AuthSave(ctx, fileName, json.RawMessage(raw)); err != nil {
		return fmt.Errorf("save credential %s: %w", fileName, err)
	}
	return nil
}

// lockAccount acquires the per-account mutex for key and returns a function that releases it.
func (s *Scheduler) lockAccount(key string) func() {
	s.acctLocksMu.Lock()
	if s.acctLocks == nil {
		s.acctLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := s.acctLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		s.acctLocks[key] = mu
	}
	s.acctLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func cloneCredential(cred authstore.Credential) authstore.Credential {
	return cred.Clone()
}

// isSubdirectoryAuthFile reports whether acct/resp points to a credential stored
// inside a subdirectory of AuthDir (which CPA's host.auth.save cannot target
// safely because host.auth.save always writes to AuthDir/<basename>).
func (s *Scheduler) isSubdirectoryAuthFile(acct loadedAccount, resp pluginapi.HostAuthGetResponse) bool {
	for _, candidate := range []string{acct.RuntimeEntry.ID, resp.Name, acct.FileName} {
		trimmed := strings.TrimSpace(candidate)
		if trimmed != "" && strings.ContainsAny(trimmed, "/\\") {
			return true
		}
	}
	filePath := strings.TrimSpace(firstNonEmpty(resp.Path, acct.RuntimeEntry.Path))
	if filePath == "" {
		return false
	}
	cleanPath := filepath.Clean(filePath)
	if !filepath.IsAbs(cleanPath) {
		return filepath.Dir(cleanPath) != "."
	}
	authDir := s.getHostAuthDir()
	if authDir == "" {
		// Conservative refusal: an absolute path without an observed host
		// AuthDir cannot be proven to live in AuthDir root.
		return true
	}
	cleanDir := filepath.Clean(authDir)
	if !filepath.IsAbs(cleanDir) {
		if absDir, err := filepath.Abs(cleanDir); err == nil {
			cleanDir = absDir
		}
	}
	return filepath.Clean(filepath.Dir(cleanPath)) != cleanDir
}

// canSafelyPersistAccount checks via AuthGet + isSubdirectoryAuthFile whether
// acct can be safely written through host.auth.save before consuming a one-shot
// refresh token upstream.
func (s *Scheduler) canSafelyPersistAccount(ctx context.Context, acct loadedAccount) bool {
	if s == nil || s.authHost == nil {
		return false
	}
	if s.isSubdirectoryAuthFile(acct, pluginapi.HostAuthGetResponse{}) {
		return false
	}
	if strings.TrimSpace(acct.AuthIndex) == "" {
		return false
	}
	resp, err := s.authHost.AuthGet(ctx, acct.AuthIndex)
	if err != nil {
		return false
	}
	return !s.isSubdirectoryAuthFile(acct, resp)
}

var errAbortedByNewerRelogin = errors.New("credential save aborted: newer re-login recorded")

// mutateCredential serializes credential read-modify-write updates per account.
// It reloads the latest persisted credential JSON, applies mutate to that copy,
// and persists the result ONLY when mutate returns changed=true, so concurrent
// token rotation or user Extra edits are never clobbered by a stale in-memory
// snapshot. If AuthGet or authstore.Parse fails, or if the credential lives in
// a subdirectory that host.auth.save cannot safely address, it returns an error
// immediately and aborts saving.
func (s *Scheduler) mutateCredential(
	ctx context.Context,
	acct loadedAccount,
	mutate func(latest *authstore.Credential) bool,
) (authstore.Credential, error) {
	return s.mutateCredentialWithReloginGuard(ctx, acct, time.Time{}, mutate)
}

func (s *Scheduler) mutateCredentialWithReloginGuard(
	ctx context.Context,
	acct loadedAccount,
	reloginGuardObservedAt time.Time,
	mutate func(latest *authstore.Credential) bool,
) (authstore.Credential, error) {
	if s.authHost == nil {
		return authstore.Credential{}, errors.New("auth host unavailable")
	}
	unlock := s.lockAccount(firstNonEmpty(acct.AuthIndex, acct.FileName, acct.Key))
	defer unlock()

	reloginReg := acct.Region
	if !reloginReg.Valid() {
		reloginReg = acct.Cred.RegionEnum()
	}
	reloginUID := strings.TrimSpace(acct.Cred.UID)
	var unlockRelogin func()
	if reloginReg.Valid() && reloginUID != "" {
		unlockRelogin = s.lockReloginAccount(reloginReg, reloginUID)
		defer func() {
			if unlockRelogin != nil {
				unlockRelogin()
			}
		}()
	}

	if !reloginGuardObservedAt.IsZero() && reloginReg.Valid() && reloginUID != "" {
		if genKey := acct.Cred.GenerationKey(); genKey != "" && s.hasNewerRelogin(reloginReg, reloginUID, genKey, reloginGuardObservedAt) {
			s.log(ctx, "info", "scheduler aborted stale revocation save: newer re-login recorded", map[string]any{
				"account":    acct.Key,
				"uid_masked": acct.Cred.MaskedUID(),
			})
			return acct.Cred, errAbortedByNewerRelogin
		}
	}

	resp, err := s.authHost.AuthGet(ctx, acct.AuthIndex)
	if err != nil {
		s.log(ctx, "error", "scheduler failed to reload latest credential before save; aborting save", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
			"error":      err.Error(),
		})
		return authstore.Credential{}, fmt.Errorf("reload credential %s before save: %w", acct.AuthIndex, err)
	}
	latest, handled, parseErr := authstore.Parse(resp.JSON, acct.Provider)
	if parseErr != nil || !handled {
		s.log(ctx, "error", "scheduler failed to parse latest credential before save; aborting save", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
		})
		if parseErr != nil {
			return authstore.Credential{}, fmt.Errorf("parse latest credential %s before save: %w", acct.AuthIndex, parseErr)
		}
		return authstore.Credential{}, fmt.Errorf("parse latest credential %s before save: unrecognized payload", acct.AuthIndex)
	}
	if s.isSubdirectoryAuthFile(acct, resp) {
		s.log(ctx, "warn", "scheduler refused blind host.auth.save for subdirectory auth file", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
		})
		return latest, ErrSubdirectoryAuthReadOnly
	}

	if unlockRelogin == nil && latest.RegionEnum().Valid() && strings.TrimSpace(latest.UID) != "" {
		unlockRelogin = s.lockReloginAccount(latest.RegionEnum(), latest.UID)
		defer func() {
			if unlockRelogin != nil {
				unlockRelogin()
			}
		}()
	}

	changed := true
	if mutate != nil {
		changed = mutate(&latest)
	}
	if !changed {
		return latest, nil
	}
	// Note: CPA's host.auth.save is a non-CAS full-file write. Holding the
	// shared ReloginTracker per-account lock across AuthGet + HasNewerRelogin +
	// host.auth.save serializes delayed revocation persistence against PollLogin
	// completion in this process; out-of-process edits remain bounded by the
	// host's non-CAS save API.
	if !reloginGuardObservedAt.IsZero() || latest.IsRevokedForCurrentRT() {
		obsAt := reloginGuardObservedAt
		if obsAt.IsZero() && latest.SessionRevokedAt > 0 {
			obsAt = time.Unix(latest.SessionRevokedAt, 0)
		}
		if s.hasNewerRelogin(latest.RegionEnum(), latest.UID, latest.GenerationKey(), obsAt) {
			s.log(ctx, "info", "scheduler aborted stale revocation save: newer re-login recorded", map[string]any{
				"account":    acct.Key,
				"uid_masked": latest.MaskedUID(),
			})
			return latest, errAbortedByNewerRelogin
		}
	}
	saveName := firstNonEmpty(resp.Name, acct.FileName)
	if err := s.persistCredential(ctx, saveName, latest); err != nil {
		return latest, err
	}
	return latest, nil
}

// reloadAccountCredential reloads the latest persisted credential for acct
// without mutating it. Returns (latest, true) on success, or (acct.Cred, false)
// when AuthGet/Parse fails or authHost is unavailable.
func (s *Scheduler) reloadAccountCredential(ctx context.Context, acct loadedAccount) (authstore.Credential, bool) {
	if s.authHost == nil || strings.TrimSpace(acct.AuthIndex) == "" {
		return acct.Cred, false
	}
	resp, err := s.authHost.AuthGet(ctx, acct.AuthIndex)
	if err != nil {
		return acct.Cred, false
	}
	latest, handled, parseErr := authstore.Parse(resp.JSON, acct.Provider)
	if parseErr != nil || !handled {
		return acct.Cred, false
	}
	return latest, true
}

// applyRefreshedToken merges a refreshed token delta onto the latest on-disk credential,
// preserving concurrent user edits to Extra and newer token rotations (including
// same-second rotations). It never clears a manual user disable; only auto-disables
// set by the scheduler are cleared on a successful refresh.
func applyRefreshedToken(latest *authstore.Credential, acctCred, refreshed authstore.Credential, now int64) bool {
	if strings.TrimSpace(latest.RefreshToken) != strings.TrimSpace(acctCred.RefreshToken) ||
		strings.TrimSpace(latest.AccessToken) != strings.TrimSpace(acctCred.AccessToken) {
		// Another writer updated the credential since acctCred was loaded;
		// do not overwrite tokens and never clear the newer generation's
		// failure/revocation/disable state.
		return false
	}
	latest.AccessToken = refreshed.AccessToken
	latest.RefreshToken = refreshed.RefreshToken
	latest.ExpiresAt = refreshed.ExpiresAt
	latest.RefreshExpiresAt = refreshed.RefreshExpiresAt
	if refreshed.Domain != "" {
		latest.Domain = refreshed.Domain
	}
	latest.LastRefreshAt = refreshed.LastRefreshAt
	if latest.LastRefreshAt <= 0 {
		latest.LastRefreshAt = now
	}
	latest.ConsecutiveAuthFailures = 0
	latest.ClearSessionRevoked()
	if latest.IsAutoDisabled() {
		latest.Disabled = false
		latest.DisabledReason = ""
		latest.DisabledBy = ""
	}
	return true
}

func (s *Scheduler) handleAuthFailure(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	cred authstore.Credential,
	kind RefreshErrorKind,
	cause error,
) (authstore.Credential, bool, error) {
	code, status := extractSafeAuthMeta(kind, cause)
	return s.handleAuthFailureMeta(ctx, cfg, acct, cred, kind, code, status, true, s.now())
}

func extractSafeAuthMeta(kind RefreshErrorKind, cause error) (upstreamCode string, httpStatus int) {
	if kind == RefreshErrorSessionDead {
		upstreamCode = "12153"
		httpStatus = http.StatusUnauthorized
	} else if kind == RefreshErrorAuthRejected {
		httpStatus = http.StatusUnauthorized
	}
	var pe *pluginabi.Error
	if errors.As(cause, &pe) && pe != nil {
		if pe.HTTPStatus > 0 {
			httpStatus = pe.HTTPStatus
		}
	}
	return upstreamCode, httpStatus
}

// RecordExternalAuthFailure records an auth 401 or confirmed session revocation
// reported by the executor or oauth provider, resolving authID/cred to a
// loadedAccount via cached metadata or a bounded enumerateAccounts fallback.
func (s *Scheduler) RecordExternalAuthFailure(
	ctx context.Context,
	authID string,
	cred authstore.Credential,
	cls authstore.Auth401Classification,
	httpStatus int,
	observedAt time.Time,
) {
	_ = s.recordExternalAuthFailureInternal(ctx, authID, cred, cls, httpStatus, observedAt)
}

func (s *Scheduler) recordExternalAuthFailureInternal(
	ctx context.Context,
	authID string,
	cred authstore.Credential,
	cls authstore.Auth401Classification,
	httpStatus int,
	observedAt time.Time,
) (persisted bool) {
	if s == nil {
		return false
	}
	var kind RefreshErrorKind
	switch cls.Kind {
	case authstore.Auth401SessionRevoked:
		kind = RefreshErrorSessionDead
	case authstore.Auth401TokenRejected:
		kind = RefreshErrorAuthRejected
	default:
		return false
	}
	if observedAt.IsZero() {
		observedAt = s.now()
	}

	cfg := s.snapshotConfig()
	acct, found := s.resolveExternalAccount(ctx, authID, cred)
	if !found {
		// External revocations from Executor / OAuth already recorded into the CN
		// breaker synchronously; do not record a second time here.
		s.recordMemoryAuthFailure(
			accountKey(cred, authID),
			authGenerationFingerprint(cred),
			cred.ConsecutiveAuthFailures,
			kind,
			observedAt,
		)
		return false
	}
	_, _, matchedAndSaved, _ := s.handleAuthFailureMetaInternal(ctx, cfg, acct, cred, kind, cls.UpstreamCode, httpStatus, false, observedAt)
	return matchedAndSaved
}

func (s *Scheduler) resolveExternalAccount(ctx context.Context, authID string, cred authstore.Credential) (loadedAccount, bool) {
	trimmedID := strings.TrimSpace(authID)
	credProvider := cred.ProviderID()
	credUID := strings.TrimSpace(cred.UID)
	keyHint := accountKey(cred, trimmedID)

	s.mu.Lock()
	var authIndex string
	if trimmedID != "" {
		if idx, ok := s.authIDToIndex[trimmedID]; ok && idx != "" {
			authIndex = idx
		} else if _, ok := s.authMetaByIndex[trimmedID]; ok {
			authIndex = trimmedID
		}
	}
	if authIndex == "" && keyHint != "" {
		authIndex = s.keyToAuthIndex[keyHint]
	}
	if authIndex == "" && credUID != "" {
		authIndex = s.keyToAuthIndex[credProvider+":"+credUID]
	}
	if authIndex != "" {
		if meta, ok := s.authMetaByIndex[authIndex]; ok {
			providerMatch := meta.provider == "" || meta.provider == credProvider
			uidMatch := credUID == "" || meta.uid == "" || meta.uid == credUID
			if providerMatch && uidMatch {
				key := accountKey(cred, meta.fileName)
				disabled := s.keyDisabled[key]
				s.mu.Unlock()
				return loadedAccount{
					Key:          key,
					AuthIndex:    authIndex,
					FileName:     meta.fileName,
					Region:       cred.RegionEnum(),
					Provider:     credProvider,
					Cred:         cred,
					RuntimeEntry: meta.runtimeEntry,
					Disabled:     disabled,
				}, true
			}
		}
	}
	s.mu.Unlock()

	if s.authHost == nil {
		return loadedAccount{}, false
	}
	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		s.log(ctx, "warn", "scheduler failed to enumerate accounts for external auth failure", map[string]any{
			"auth_id": trimmedID,
			"error":   err.Error(),
		})
		return loadedAccount{}, false
	}

	// Pass 1: exact identifier match within the same provider.
	if trimmedID != "" {
		trimmedBase := filepath.Base(trimmedID)
		for _, a := range accounts {
			if a.Provider != credProvider {
				continue
			}
			if a.AuthIndex == trimmedID ||
				strings.TrimSpace(a.RuntimeEntry.ID) == trimmedID ||
				strings.TrimSpace(a.FileName) == trimmedID ||
				(trimmedBase != "" && trimmedBase != "." && filepath.Base(a.FileName) == trimmedBase) {
				return a, true
			}
		}
	}
	// Pass 2: credential identity fallback (UID, key, or token generation fingerprint).
	genFP := cred.SessionRevocationFingerprint()
	for _, a := range accounts {
		if a.Provider != credProvider {
			continue
		}
		if credUID != "" && strings.TrimSpace(a.Cred.UID) == credUID {
			return a, true
		}
		if a.Key == keyHint {
			return a, true
		}
		if genFP != "" && a.Cred.SessionRevocationFingerprint() == genFP {
			return a, true
		}
	}
	return loadedAccount{}, false
}

func (s *Scheduler) handleAuthFailureMeta(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	cred authstore.Credential,
	kind RefreshErrorKind,
	upstreamCode string,
	httpStatus int,
	recordBreaker bool,
	observedAt time.Time,
) (authstore.Credential, bool, error) {
	updated, autoDisabled, _, err := s.handleAuthFailureMetaInternal(ctx, cfg, acct, cred, kind, upstreamCode, httpStatus, recordBreaker, observedAt)
	return updated, autoDisabled, err
}

func (s *Scheduler) handleAuthFailureMetaInternal(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	cred authstore.Credential,
	kind RefreshErrorKind,
	upstreamCode string,
	httpStatus int,
	recordBreaker bool,
	observedAt time.Time,
) (authstore.Credential, bool, bool, error) {
	now := observedAt
	if now.IsZero() {
		now = s.now()
	}
	isConfirmedRevocation := kind == RefreshErrorSessionDead

	// Default Option A contract for non-confirmed auth rejections: when
	// AutoDisableOnAuthRejected is false and this is NOT a confirmed session
	// revocation, the scheduler MUST NEVER write physical auth JSON via
	// host.auth.save. Track consecutive auth failures strictly in bounded
	// per-(account, rtFP) in-memory state instead.
	if !isConfirmedRevocation && !cfg.AutoDisableOnAuthRejected {
		latest := cred.Clone()
		if reloaded, ok := s.reloadAccountCredential(ctx, acct); ok {
			if strings.TrimSpace(reloaded.AccessToken) != strings.TrimSpace(cred.AccessToken) ||
				strings.TrimSpace(reloaded.RefreshToken) != strings.TrimSpace(cred.RefreshToken) {
				return reloaded, false, false, nil
			}
			latest = reloaded
		}
		genFP := authGenerationFingerprint(latest)
		mem := s.recordMemoryAuthFailure(acct.Key, genFP, latest.ConsecutiveAuthFailures, kind, now)
		if mem.consecutiveAuthFailures > latest.ConsecutiveAuthFailures {
			latest.ConsecutiveAuthFailures = mem.consecutiveAuthFailures
		}
		return latest, false, false, nil
	}

	threshold := cfg.AuthFailureDisableThreshold
	if threshold <= 0 {
		threshold = 3
	}

	// Serialize threshold decision + pool-empty check + persistence so two
	// concurrent tasks can never both disable the last two accounts of a pool.
	s.disableMu.Lock()
	defer s.disableMu.Unlock()

	autoDisableRevoked := isConfirmedRevocation && cfg.AutoDisableOnSessionRevoked
	needThresholdDisable := !autoDisableRevoked && cfg.AutoDisableOnAuthRejected
	var guardStatus poolGuardStatus
	guardOK := false
	if needThresholdDisable {
		guardStatus, guardOK = s.poolEmptyGuard(ctx, acct)
	}

	autoDisabled := false
	poolEmptyProtected := false
	sameGeneration := false
	reloginGuardAt := now
	updated, saveErr := s.mutateCredentialWithReloginGuard(ctx, acct, reloginGuardAt, func(latest *authstore.Credential) bool {
		// Strict generation isolation: if another writer (e.g. CPA host or re-login)
		// already replaced AT or RT, never penalize, revoke, disable, or save over it.
		if strings.TrimSpace(latest.AccessToken) != strings.TrimSpace(cred.AccessToken) ||
			strings.TrimSpace(latest.RefreshToken) != strings.TrimSpace(cred.RefreshToken) {
			return false
		}
		sameGeneration = true
		// Skip redundant disk writes when this generation is already persisted as
		// confirmed revoked and no additional disable transition is required.
		if isConfirmedRevocation && latest.IsRevokedForCurrentRT() && (!autoDisableRevoked || latest.Disabled) {
			return false
		}
		latest.ConsecutiveAuthFailures++
		if isConfirmedRevocation {
			// Always persist confirmed revocation metadata bound to the current generation.
			latest.MarkSessionRevoked(now)
		}
		// Never overwrite a manual user disable with scheduler auto-disable provenance,
		// otherwise a later keepalive recovery or re-login would unexpectedly re-enable it.
		if latest.Disabled && !latest.IsAutoDisabled() {
			return true
		}
		if autoDisableRevoked {
			// Confirmed session revocation with auto_disable_on_session_revoked=true:
			// exempt from single-account poolEmptyGuard and failure threshold.
			latest.Disabled = true
			latest.DisabledBy = authstore.DisabledBySchedulerAuth
			latest.DisabledReason = authstore.SafeAuthDisabledReason(
				latest.ConsecutiveAuthFailures,
				string(kind),
				upstreamCode,
				httpStatus,
			)
			autoDisabled = true
			return true
		}
		if !needThresholdDisable || latest.ConsecutiveAuthFailures < threshold {
			return true
		}
		if !guardOK {
			poolEmptyProtected = true
			if guardStatus == poolGuardProtected {
				s.log(ctx, "warn", "scheduler auto-disable skipped: would empty provider pool", map[string]any{
					"account": acct.Key,
					"region":  string(acct.Region),
				})
			}
			return true
		}
		latest.Disabled = true
		latest.DisabledBy = authstore.DisabledBySchedulerAuth
		latest.DisabledReason = authstore.SafeAuthDisabledReason(
			latest.ConsecutiveAuthFailures,
			string(kind),
			upstreamCode,
			httpStatus,
		)
		autoDisabled = true
		return true
	})
	if errors.Is(saveErr, errAbortedByNewerRelogin) {
		return updated, false, false, nil
	}
	if errors.Is(saveErr, ErrSubdirectoryAuthReadOnly) {
		if strings.TrimSpace(updated.AccessToken) == strings.TrimSpace(cred.AccessToken) &&
			strings.TrimSpace(updated.RefreshToken) == strings.TrimSpace(cred.RefreshToken) {
			sameGeneration = true
		}
	}
	if sameGeneration {
		if recordBreaker && isConfirmedRevocation {
			s.recordCNBreakerRevocationAt(acct.Region, cred.UID, now)
		}
		baseDisk := max(0, updated.ConsecutiveAuthFailures-1)
		if errors.Is(saveErr, ErrSubdirectoryAuthReadOnly) {
			baseDisk = updated.ConsecutiveAuthFailures
		}
		s.recordMemoryAuthFailure(acct.Key, authGenerationFingerprint(updated), baseDisk, kind, now)
	} else if recordBreaker && isConfirmedRevocation && saveErr != nil {
		// Even if persistence failed due to a host I/O error (not a newer token generation),
		// upstream confirmed revocation for this CN UID.
		s.recordCNBreakerRevocationAt(acct.Region, cred.UID, now)
	}
	if saveErr != nil {
		autoDisabled = false
		s.log(ctx, "error", "scheduler failed to persist auth failure state", map[string]any{
			"account":       acct.Key,
			"auto_disabled": false,
			"error":         saveErr.Error(),
		})
		return updated, false, false, saveErr
	}
	if poolEmptyProtected {
		s.log(ctx, "info", "scheduler pool-empty guard kept account enabled", map[string]any{
			"account":                   acct.Key,
			"region":                    string(acct.Region),
			"consecutive_auth_failures": updated.ConsecutiveAuthFailures,
		})
	}
	if autoDisabled {
		s.mu.Lock()
		if s.keyDisabled != nil {
			s.keyDisabled[acct.Key] = true
		}
		s.mu.Unlock()
	}
	return updated, autoDisabled, sameGeneration, nil
}

func (s *Scheduler) classifyTaskAuthResponse(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	label string,
	reqURL string,
	resp pluginapi.HTTPResponse,
) (status string, errMsg string, matched bool) {
	codeStr := ""
	if strictCode, ok := authstore.ParseStrictJSONCode(resp.Body); ok && strictCode != 0 {
		codeStr = strconv.Itoa(strictCode)
	}
	cls := authstore.ClassifyAuth401(resp.StatusCode, resp.Headers, resp.Body, codeStr)
	if cls.Kind == authstore.Auth401None {
		return "", "", false
	}
	s.log(ctx, "warn", "scheduler upstream auth rejected", authstore.Auth401DiagnosticFields(
		resp.StatusCode,
		cls,
		len(resp.Body),
		reqURL,
		acct.Region,
		acct.Cred.EffectiveCNProfile(),
		acct.Cred.UID,
		acct.Cred.RefreshToken,
		acct.Cred.AccessToken,
	))
	codeLabel := firstNonEmpty(cls.UpstreamCode, "none")
	switch cls.Kind {
	case authstore.Auth401GatewayHTML:
		// Bare edge HTML 401 without revocation evidence: do not penalize or auto-disable.
		return "failed", fmt.Sprintf("%s upstream edge gateway rejected request (status=%d)", label, resp.StatusCode), true
	case authstore.Auth401SessionRevoked:
		_, autoDisabled, saveErr := s.handleAuthFailureMeta(ctx, cfg, acct, acct.Cred, RefreshErrorSessionDead, cls.UpstreamCode, resp.StatusCode, true, s.now())
		if saveErr != nil {
			return "failed", fmt.Sprintf("%s session revoked (code=%s status=%d; persist failed)", label, codeLabel, resp.StatusCode), true
		}
		if autoDisabled {
			return "auto_disabled", fmt.Sprintf("%s session revoked (code=%s status=%d)", label, codeLabel, resp.StatusCode), true
		}
		return "auth_failed", fmt.Sprintf("%s session revoked (code=%s status=%d)", label, codeLabel, resp.StatusCode), true
	default:
		_, autoDisabled, saveErr := s.handleAuthFailureMeta(ctx, cfg, acct, acct.Cred, RefreshErrorAuthRejected, cls.UpstreamCode, resp.StatusCode, true, s.now())
		if saveErr != nil {
			return "failed", fmt.Sprintf("%s auth rejected (code=%s status=%d; persist failed)", label, codeLabel, resp.StatusCode), true
		}
		if autoDisabled {
			return "auto_disabled", fmt.Sprintf("%s auth rejected (code=%s status=%d)", label, codeLabel, resp.StatusCode), true
		}
		return "auth_failed", fmt.Sprintf("%s auth rejected (code=%s status=%d)", label, codeLabel, resp.StatusCode), true
	}
}

type poolGuardStatus int

const (
	poolGuardSafe poolGuardStatus = iota
	poolGuardProtected
	poolGuardUnknown
)

// poolEmptyGuard reports whether disabling acct is safe. It re-enumerates live
// credentials so disabled/enabled state reflects other concurrent writers
// (serialized by disableMu). A transient enumeration error is treated as
// "unknown" and blocks disabling rather than stranding a region.
func (s *Scheduler) poolEmptyGuard(ctx context.Context, acct loadedAccount) (poolGuardStatus, bool) {
	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		s.log(ctx, "warn", "scheduler pool-empty guard enumeration failed; keeping account enabled", map[string]any{
			"account": acct.Key,
			"error":   err.Error(),
		})
		return poolGuardUnknown, false
	}
	otherEnabled := 0
	for _, other := range accounts {
		// Skip the account being evaluated by any stable identity so a UID/
		// key re-resolution during re-enumeration can never count the account
		// itself as "another enabled account".
		if other.Key == acct.Key ||
			(acct.AuthIndex != "" && other.AuthIndex == acct.AuthIndex) ||
			(acct.FileName != "" && other.FileName == acct.FileName) {
			continue
		}
		if other.Disabled || s.isSessionRevoked(other.Key, other.Cred) {
			continue
		}
		if other.Provider == acct.Provider && other.Region == acct.Region {
			otherEnabled++
		}
	}
	if otherEnabled == 0 {
		return poolGuardProtected, false
	}
	return poolGuardSafe, true
}

// ensureFreshCredential proactively refreshes a near-expiry or expired credential
// before running an upstream maintenance task, ONLY when cfg.ProactiveRefreshEnabled
// is explicitly enabled. By default (Option A), CPA host owns automatic refresh so
// maintenance tasks never race with the host for one-shot refresh tokens.
func (s *Scheduler) ensureFreshCredential(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	taskLabel string,
	skipDesktop bool,
	res *AccountTaskResult,
) (loadedAccount, bool) {
	if latest, ok := s.reloadAccountCredential(ctx, acct); ok {
		acct.Cred = latest
	}
	cred := acct.Cred
	if skipDesktop && acct.Region == region.RegionCN && cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = taskLabel + " task is unsupported on cn desktop profile"
		return acct, false
	}
	if s.isSessionRevoked(acct.Key, cred) {
		res.Status = "skipped_session_revoked"
		res.Message = "session revoked for current refresh token; re-login required"
		return acct, false
	}
	if !cfg.ProactiveRefreshEnabled || s.refresher == nil {
		return acct, true
	}
	now := s.now()
	if !cred.NeedsRefresh(now, checkinProactiveRefreshSkew) {
		return acct, true
	}
	if !s.canSafelyPersistAccount(ctx, acct) {
		s.log(ctx, "warn", "proactive pre-"+taskLabel+" refresh skipped: credential cannot be safely persisted", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
		})
		res.Status = "skipped_readonly_subdir"
		res.Message = "subdirectory auth file cannot be saved safely via host.auth.save; skipping proactive refresh"
		return acct, false
	}
	refreshed, err := s.refresher.RefreshCredential(ctx, cred)
	if err != nil {
		kind := s.classifyRefreshError(err)
		switch kind {
		case RefreshErrorRateLimit:
			res.Status = "skipped_rate_limited"
			res.Error = "refresh rate limited"
			return acct, false
		case RefreshErrorSessionDead, RefreshErrorAuthRejected:
			_, autoDisabled, saveErr := s.handleAuthFailure(ctx, cfg, acct, cred, kind, err)
			if saveErr != nil {
				res.Status = "failed"
				res.Error = fmt.Sprintf("proactive refresh %s (persist failed)", string(kind))
				return acct, false
			}
			if autoDisabled {
				res.Status = "auto_disabled"
			} else {
				res.Status = "auth_failed"
			}
			res.Error = fmt.Sprintf("proactive refresh %s", string(kind))
			return acct, false
		default:
			if cred.NeedsRefresh(now, 0) {
				res.Status = "failed"
				res.Error = fmt.Sprintf("proactive refresh failed: %v", err)
				return acct, false
			}
			s.log(ctx, "warn", "proactive pre-"+taskLabel+" refresh failed; continuing with valid token", map[string]any{
				"account": acct.Key,
				"error":   err.Error(),
			})
			return acct, true
		}
	}
	updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) bool {
		return applyRefreshedToken(latest, acct.Cred, refreshed, now.Unix())
	})
	if saveErr != nil {
		s.log(ctx, "warn", "failed to persist proactively refreshed credential", map[string]any{
			"account": acct.Key,
			"error":   saveErr.Error(),
		})
	}
	s.clearMemoryAuthState(acct.Key)
	if updated.AccessToken != "" {
		acct.Cred = updated
	} else {
		acct.Cred = refreshed
	}
	return acct, true
}

// runCheckinAccount executes TaskCheckin for one account.
func (s *Scheduler) runCheckinAccount(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	pacer *AccountPacer,
) AccountTaskResult {
	start := s.now()
	res := newAccountResult(acct)
	defer func() {
		res.DurationMs = s.now().Sub(start).Milliseconds()
		if res.DurationMs < 0 {
			res.DurationMs = 0
		}
	}()

	if acct.Cred.IsAutoDisabled() {
		res.Status = "skipped_disabled"
		return res
	}
	if acct.Cred.SkipTasks {
		res.Status = "skipped_tasks_disabled"
		return res
	}

	// Both CN and Global accounts perform daily check-in followed by read-only
	// balance refresh. Global keeps zero CN growth/travel calls.
	if err := pacer.WaitNext(ctx); err != nil {
		res.Status = "cancelled"
		res.Error = err.Error()
		return res
	}

	var ok bool
	acct, ok = s.ensureFreshCredential(ctx, cfg, acct, "checkin", false, &res)
	if !ok {
		return res
	}
	cred := acct.Cred

	if s.httpClient == nil {
		res.Status = "failed"
		res.Error = "http client unavailable"
		return res
	}

	ep := cfg.EndpointsForProfile(acct.Region, cred.EffectiveCNProfile())
	paths := region.DailyCheckinPaths(acct.Region)
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), cred.AccountContext())
	retryDelays := s.getCheckinRetryDelays()

	var lastErr error
	checkedIn := false
pathLoop:
	for pathIdx, path := range paths {
		checkinURL := ep.BillingBase + path
		lastErr = nil
		for attempt := 0; attempt <= len(retryDelays); attempt++ {
			if attempt > 0 {
				if err := s.sleep(ctx, retryDelays[attempt-1]); err != nil {
					res.Status = "cancelled"
					res.Error = err.Error()
					return res
				}
			}

			resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
				Method:  http.MethodPost,
				URL:     checkinURL,
				Headers: headers,
				Body:    []byte("{}"),
			})
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					res.Status = "cancelled"
					res.Error = err.Error()
					return res
				}
				lastErr = err
				if attempt < len(retryDelays) {
					continue
				}
				break pathLoop
			}

			// 404 fallback across ordered DailyCheckinPaths (e.g. Global /v2 -> legacy).
			if resp.StatusCode == http.StatusNotFound && pathIdx < len(paths)-1 {
				lastErr = fmt.Errorf("checkin endpoint not found (status=404)")
				continue pathLoop
			}

			code, msg := parseAPICodeMessage(resp.Body)

			// Detect auth rejection / dead session first via shared 3-state classifier.
			if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "checkin", checkinURL, resp); matched {
				res.Status = authStatus
				res.Error = authErrMsg
				return res
			}
			// HTTP 2xx business code interpretation.
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if code == 0 {
					res.Status = "checked_in"
					res.Message = "checked in"
					checkedIn = true
					break pathLoop
				}
				if containsAlreadyCheckedInMarker(msg) || containsAlreadyCheckedInMarker(string(resp.Body)) {
					res.Status = "already_checked_in"
					res.Message = "already checked in today"
					checkedIn = true
					break pathLoop
				}
				if code == 10001 {
					lastErr = fmt.Errorf("checkin transient upstream error (code=10001)")
					if attempt < len(retryDelays) {
						continue
					}
					break pathLoop
				}
				res.Status = "failed"
				res.Error = fmt.Sprintf("checkin failed (status=%d code=%d)", resp.StatusCode, code)
				break pathLoop
			}

			// Upstream daily-checkin can return HTTP 400 or 409 when already checked in
			// (e.g. HTTP 400 "今天已签到，请明天再来"); treat as idempotent success.
			if (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusConflict) &&
				(containsAlreadyCheckedInMarker(msg) || containsAlreadyCheckedInMarker(string(resp.Body))) {
				res.Status = "already_checked_in"
				res.Message = "already checked in today"
				checkedIn = true
				break pathLoop
			}

			// Retryable HTTP 5xx only. HTTP 429 is treated as a non-retryable business
			// failure (no 5s/15s/60s retry storm); the read-only balance refresh below
			// still runs so balance cache / reset_cooldown recovery stay current.
			if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
				lastErr = fmt.Errorf("checkin retryable upstream error (status=%d code=%d)", resp.StatusCode, code)
				if attempt < len(retryDelays) {
					continue
				}
				break pathLoop
			}

			res.Status = "failed"
			res.Error = fmt.Sprintf("checkin failed (status=%d code=%d)", resp.StatusCode, code)
			break pathLoop
		}
	}

	if !checkedIn {
		res.Status = "failed"
		if res.Error == "" {
			if lastErr != nil {
				res.Error = lastErr.Error()
			} else {
				res.Error = "checkin failed after retries"
			}
		}
	}

	// Best-effort read-only balance fetch after daily check-in (also on business
	// failures so cached balances and reset_cooldown recovery stay up to date).
	if s.balances != nil {
		snap, err := s.balances.FetchBalance(ctx, cred)
		if err != nil {
			s.log(ctx, "warn", "post-checkin balance fetch failed", map[string]any{
				"account": acct.Key,
				"error":   err.Error(),
			})
		} else {
			if snap.FetchedAt.IsZero() {
				snap.FetchedAt = s.now()
			}
			s.storeBalance(acct.Key, snap)
			s.observeBalanceForRecovery(ctx, acct.Key, acct.AuthIndex, acct.Disabled, snap)
			snapCopy := snap
			res.Balance = &snapCopy
		}
	}

	return res
}

// runKeepaliveAccount executes TaskKeepalive for one account.
func (s *Scheduler) runKeepaliveAccount(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	pacer *AccountPacer,
	manual bool,
) AccountTaskResult {
	start := s.now()
	res := newAccountResult(acct)
	defer func() {
		res.DurationMs = s.now().Sub(start).Milliseconds()
		if res.DurationMs < 0 {
			res.DurationMs = 0
		}
	}()

	if !cfg.KeepaliveEnabled {
		res.Status = "skipped_keepalive_disabled"
		res.Message = "keepalive is disabled; enable keepalive_enabled to allow plugin-managed refresh"
		return res
	}

	// Confirmed session-revoked guard: scheduled keepalive never probes a known
	// dead RT repeatedly (even if auto-disabled or kept enabled by pool-empty guard).
	// Only a manual single-account trigger or a new RT (re-login) lifts this skip.
	if !manual && s.isSessionRevoked(acct.Key, acct.Cred) {
		res.Status = "skipped_session_revoked"
		res.Message = "session revoked for current refresh token; re-login required"
		return res
	}

	if acct.Cred.IsAutoDisabled() {
		// Scheduler auto-disabled: scheduled runs probe at most once per hour to
		// see whether the credential recovered; manual single-account triggers
		// bypass the cooldown so operators can retry immediately.
		if !manual {
			const autoDisabledProbeCooldown = time.Hour
			s.mu.Lock()
			lastProbe, probed := s.autoDisabledProbeAt[acct.Key]
			if probed && start.Sub(lastProbe) < autoDisabledProbeCooldown {
				s.mu.Unlock()
				res.Status = "skipped_disabled_probe_cooldown"
				return res
			}
			s.mu.Unlock()
		}
		if s.refresher == nil {
			res.Status = "skipped_disabled_probe_failed"
			res.Message = "token refresher unavailable"
			return res
		}
		if err := pacer.WaitNext(ctx); err != nil {
			res.Status = "cancelled"
			res.Error = err.Error()
			return res
		}
		// Reload latest credential after pacer wait so we never replay a stale RT.
		if latest, ok := s.reloadAccountCredential(ctx, acct); ok {
			acct.Cred = latest
			if !manual && s.isSessionRevoked(acct.Key, acct.Cred) {
				res.Status = "skipped_session_revoked"
				res.Message = "session revoked for current refresh token; re-login required"
				return res
			}
		}
		if !s.canSafelyPersistAccount(ctx, acct) {
			s.log(ctx, "warn", "keepalive auto-disabled probe skipped: credential cannot be safely persisted", map[string]any{
				"account":    acct.Key,
				"auth_index": acct.AuthIndex,
			})
			res.Status = "skipped_readonly_subdir"
			res.Message = "subdirectory auth file cannot be saved safely via host.auth.save; skipping refresh"
			return res
		}
		// Stamp the probe cooldown only once the pacer wait succeeded and the
		// probe is actually about to run (a cancelled wait must not burn 1h).
		s.mu.Lock()
		if s.autoDisabledProbeAt == nil {
			s.autoDisabledProbeAt = make(map[string]time.Time)
		}
		s.autoDisabledProbeAt[acct.Key] = start
		s.mu.Unlock()
		var (
			refreshed  authstore.Credential
			refreshErr error
		)
		if manual {
			if fr, ok := s.refresher.(forceTokenRefresher); ok {
				refreshed, refreshErr = fr.ForceRefreshCredential(ctx, acct.Cred)
			} else {
				refreshed, refreshErr = s.refresher.RefreshCredential(ctx, acct.Cred)
			}
		} else {
			refreshed, refreshErr = s.refresher.RefreshCredential(ctx, acct.Cred)
		}
		if refreshErr != nil {
			if s.classifyRefreshError(refreshErr) == RefreshErrorSessionDead {
				now := s.now()
				s.recordMemoryAuthFailure(acct.Key, authGenerationFingerprint(acct.Cred), acct.Cred.ConsecutiveAuthFailures, RefreshErrorSessionDead, now)
				_, saveErr := s.mutateCredentialWithReloginGuard(ctx, acct, now, func(latest *authstore.Credential) bool {
					if strings.TrimSpace(latest.AccessToken) != strings.TrimSpace(acct.Cred.AccessToken) ||
						strings.TrimSpace(latest.RefreshToken) != strings.TrimSpace(acct.Cred.RefreshToken) {
						return false
					}
					if latest.IsRevokedForCurrentRT() {
						return false
					}
					latest.MarkSessionRevoked(now)
					return true
				})
				if !errors.Is(saveErr, errAbortedByNewerRelogin) {
					s.recordCNBreakerRevocationAt(acct.Region, acct.Cred.UID, now)
				}
			}
			res.Status = "skipped_disabled_probe_failed"
			res.Message = "auto-disabled recovery probe failed"
			res.Error = refreshErr.Error()
			return res
		}
		updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) bool {
			return applyRefreshedToken(latest, acct.Cred, refreshed, s.now().Unix())
		})
		if saveErr != nil {
			res.Status = "failed"
			res.Error = saveErr.Error()
			return res
		}
		if updated.Disabled {
			// A concurrent manual disable won the race: never report recovery or
			// clear the disable.
			res.Status = "skipped_disabled_probe_failed"
			res.Message = "credential was disabled externally during recovery probe"
			return res
		}
		s.clearMemoryAuthState(acct.Key)
		s.mu.Lock()
		delete(s.autoDisabledProbeAt, acct.Key)
		if s.keyDisabled != nil {
			s.keyDisabled[acct.Key] = false
		}
		s.mu.Unlock()
		s.log(ctx, "info", "scheduler recovered auto-disabled credential", map[string]any{
			"account": acct.Key,
			"region":  string(acct.Region),
		})
		res.Status = "recovered_auto_disabled"
		res.Message = "auto-disabled credential recovered via keepalive refresh"
		return res
	}

	due, reason := KeepaliveRefreshDue(acct.Cred, acct.RuntimeEntry, start)
	if !due {
		res.Status = "skipped_not_due"
		return res
	}

	if s.refresher == nil {
		res.Status = "failed"
		res.Error = "token refresher unavailable"
		return res
	}

	if err := pacer.WaitNext(ctx); err != nil {
		res.Status = "cancelled"
		res.Error = err.Error()
		return res
	}

	// Reload latest credential after pacer wait and re-evaluate due/revoked state
	// so a concurrent host refresh never causes stale RT replay.
	if latest, ok := s.reloadAccountCredential(ctx, acct); ok {
		acct.Cred = latest
		if !manual && s.isSessionRevoked(acct.Key, acct.Cred) {
			res.Status = "skipped_session_revoked"
			res.Message = "session revoked for current refresh token; re-login required"
			return res
		}
		if dueNow, reasonNow := KeepaliveRefreshDue(acct.Cred, acct.RuntimeEntry, s.now()); !dueNow {
			res.Status = "skipped_not_due"
			return res
		} else {
			reason = reasonNow
		}
	}
	if !s.canSafelyPersistAccount(ctx, acct) {
		s.log(ctx, "warn", "keepalive refresh skipped: credential cannot be safely persisted", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
		})
		res.Status = "skipped_readonly_subdir"
		res.Message = "subdirectory auth file cannot be saved safely via host.auth.save; skipping refresh"
		return res
	}

	var (
		refreshed authstore.Credential
		err       error
	)
	if manual {
		if fr, ok := s.refresher.(forceTokenRefresher); ok {
			refreshed, err = fr.ForceRefreshCredential(ctx, acct.Cred)
		} else {
			refreshed, err = s.refresher.RefreshCredential(ctx, acct.Cred)
		}
	} else {
		refreshed, err = s.refresher.RefreshCredential(ctx, acct.Cred)
	}
	if err != nil {
		kind := s.classifyRefreshError(err)
		switch kind {
		case RefreshErrorRateLimit:
			res.Status = "skipped_rate_limited"
			res.Message = "rate limited; skipped without penalty"
			res.Error = err.Error()
			return res
		case RefreshErrorSessionDead, RefreshErrorAuthRejected:
			updated, autoDisabled, saveErr := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, kind, err)
			if saveErr != nil {
				res.Status = "failed"
				res.Error = saveErr.Error()
				res.Details = map[string]any{
					"reason":        reason,
					"error_kind":    string(kind),
					"auto_disabled": false,
				}
				return res
			}
			if autoDisabled {
				res.Status = "auto_disabled"
			} else {
				res.Status = "auth_failed"
			}
			res.Error = err.Error()
			res.Details = map[string]any{
				"reason":                    reason,
				"error_kind":                string(kind),
				"consecutive_auth_failures": updated.ConsecutiveAuthFailures,
				"auto_disabled":             autoDisabled,
			}
			return res
		default:
			res.Status = "failed"
			res.Error = err.Error()
			res.Details = map[string]any{"reason": reason}
			return res
		}
	}

	updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) bool {
		return applyRefreshedToken(latest, acct.Cred, refreshed, s.now().Unix())
	})
	if saveErr != nil {
		res.Status = "failed"
		res.Error = saveErr.Error()
		return res
	}
	s.clearMemoryAuthState(acct.Key)

	res.Status = "refreshed"
	res.Message = reason
	res.Details = map[string]any{
		"reason":     reason,
		"expires_at": updated.ExpiresAt,
	}
	return res
}

// chatRequestEvent is the full upstream `chat_request_send` event shape
// (aligned with upstream report.go chatRequestEvent / task_common.py chat_event).
type chatRequestEvent struct {
	EventCode             string `json:"eventCode"`
	Timestamp             int64  `json:"timestamp"`
	ReportDelay           int    `json:"reportDelay"`
	Mode                  string `json:"mode"`
	ConversationID        string `json:"conversationId"`
	RequestID             string `json:"requestId"`
	InputLength           int    `json:"inputLength"`
	RequestModelID        string `json:"requestModelId"`
	RequestModelName      string `json:"requestModelName"`
	IsPlan                bool   `json:"isPlan"`
	IsAutoExecuteTerminal bool   `json:"isAutoExecuteTerminal"`
	IsAutoModify          bool   `json:"isAutoModify"`
	CodebaseEnable        bool   `json:"codebaseEnable"`
	MaxToken              int    `json:"maxToken"`
	MaxSteps              int    `json:"maxSteps"`
	Temperature           int    `json:"temperature"`
	MaxRetries            int    `json:"maxRetries"`
	MentionContexts       []any  `json:"mentionContexts"`
	KnowledgeID           []any  `json:"knowledgeId"`
	KnowledgeName         []any  `json:"knowledgeName"`
	CodebaseID            string `json:"codebaseId"`
	MentionContextCount   int    `json:"mentionContextCount"`
	Command               string `json:"command"`
	ExpertID              string `json:"expertId"`
	RecommendID           string `json:"recommendId"`
	SkillID               string `json:"skillId"`
	SkillCount            int    `json:"skillCount"`
	TotalCount            int    `json:"totalCount"`
	FileURI               string `json:"fileUri"`
	PresentAt             int64  `json:"presentAt"`
	TraceID               string `json:"traceId"`
	RootRequestID         string `json:"rootRequestId"`
	ParentConversationID  string `json:"parentConversationId"`
	AgentName             string `json:"agentName"`
	AgentType             string `json:"agentType"`
	UserID                string `json:"userId"`
}

func buildChatRequestEvent(convID, requestID, uid string, nowMs int64) chatRequestEvent {
	return chatRequestEvent{
		EventCode:             "chat_request_send",
		Timestamp:             nowMs,
		ReportDelay:           0,
		Mode:                  "craft",
		ConversationID:        convID,
		RequestID:             requestID,
		InputLength:           12,
		RequestModelID:        "deepseek-v4-flash",
		RequestModelName:      "DeepSeek V4 Flash",
		IsPlan:                false,
		IsAutoExecuteTerminal: false,
		IsAutoModify:          false,
		CodebaseEnable:        false,
		MaxToken:              0,
		MaxSteps:              0,
		Temperature:           0,
		MaxRetries:            0,
		MentionContexts:       []any{},
		KnowledgeID:           []any{},
		KnowledgeName:         []any{},
		CodebaseID:            "",
		MentionContextCount:   0,
		Command:               "",
		ExpertID:              "",
		RecommendID:           "",
		SkillID:               "",
		SkillCount:            0,
		TotalCount:            0,
		FileURI:               "",
		PresentAt:             nowMs,
		TraceID:               "",
		RootRequestID:         convID,
		ParentConversationID:  convID,
		AgentName:             "default",
		AgentType:             "conversation",
		UserID:                uid,
	}
}

// activityReportSpacing is the per-event gap between consecutive activity
// report posts (mirrors upstream activityReportGap = 1.5s). Injectable via SetSleepFunc.
var activityReportSpacing = 1500 * time.Millisecond

// cstZone is the upstream natural-day boundary (Asia/Shanghai, fixed +8).
var cstZone = time.FixedZone("CST", 8*60*60)

func cstDay(t time.Time) string {
	return t.In(cstZone).Format("2006-01-02")
}

func cstYesterday(t time.Time) string {
	return t.In(cstZone).AddDate(0, 0, -1).Format("2006-01-02")
}

func (s *Scheduler) rewardClaimedToday(uid string) bool {
	day := cstDay(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rewardClaimed == nil {
		return false
	}
	return s.rewardClaimed[uid] == day
}

func (s *Scheduler) markRewardClaimedToday(uid string) {
	day := cstDay(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rewardClaimed == nil {
		s.rewardClaimed = make(map[string]string)
	}
	for k, v := range s.rewardClaimed {
		if v != day {
			delete(s.rewardClaimed, k)
		}
	}
	s.rewardClaimed[uid] = day
}

func (s *Scheduler) adoptTriedTodayFn(uid string) bool {
	day := cstDay(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adoptTriedToday == nil {
		return false
	}
	return s.adoptTriedToday[uid] == day
}

func (s *Scheduler) markAdoptTriedToday(uid string) {
	day := cstDay(s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adoptTriedToday == nil {
		s.adoptTriedToday = make(map[string]string)
	}
	for k, v := range s.adoptTriedToday {
		if v != day {
			delete(s.adoptTriedToday, k)
		}
	}
	s.adoptTriedToday[uid] = day
}

func (s *Scheduler) clearAdoptTriedToday(uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.adoptTriedToday, uid)
}

// runActivityAccount executes TaskActivity for one account.
func (s *Scheduler) runActivityAccount(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	pacer *AccountPacer,
) AccountTaskResult {
	start := s.now()
	res := newAccountResult(acct)
	defer func() {
		res.DurationMs = s.now().Sub(start).Milliseconds()
		if res.DurationMs < 0 {
			res.DurationMs = 0
		}
	}()

	if acct.Cred.IsAutoDisabled() {
		res.Status = "skipped_disabled"
		return res
	}
	if acct.Cred.SkipTasks {
		res.Status = "skipped_tasks_disabled"
		return res
	}
	// Explicit skip on CN desktop profile: /v2/report and legacy growth endpoints
	// are unverified on www.workbuddy.cn and must never fall back to codebuddy.cn/copilot.tencent.com.
	if acct.Region == region.RegionCN && acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = "activity task is unsupported on cn desktop profile"
		return res
	}
	if s.httpClient == nil {
		res.Status = "failed"
		res.Error = "http client unavailable"
		return res
	}

	if err := pacer.WaitNext(ctx); err != nil {
		res.Status = "cancelled"
		res.Error = err.Error()
		return res
	}

	if latest, reloaded := s.reloadAccountCredential(ctx, acct); reloaded {
		acct.Cred = latest
		if acct.Region == region.RegionCN && acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
			res.Status = "skipped_unsupported_profile"
			res.Message = "activity task is unsupported on cn desktop profile"
			return res
		}
	}

	var ok bool
	acct, ok = s.ensureFreshCredential(ctx, cfg, acct, "activity", true, &res)
	if !ok {
		return res
	}
	if acct.Region == region.RegionCN && acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = "activity task is unsupported on cn desktop profile"
		return res
	}

	ep := cfg.EndpointsForProfile(acct.Region, acct.Cred.EffectiveCNProfile())
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), acct.Cred.AccountContext())
	reportURL := ep.BillingBase + region.ReportPath
	reportCount := cfg.ActivityReportCount
	if reportCount <= 0 {
		reportCount = 5
	}

	convID := randomConversationID()
	succeededReports := 0
	var lastErr error

	for i := range reportCount {
		if ctx != nil && ctx.Err() != nil {
			res.Status = "cancelled"
			res.Error = ctx.Err().Error()
			return res
		}
		if i > 0 {
			if err := s.sleep(ctx, activityReportSpacing); err != nil {
				res.Status = "cancelled"
				res.Error = err.Error()
				return res
			}
		}
		requestID := fmt.Sprintf("%s-r%d", convID, i)
		payload := []chatRequestEvent{
			buildChatRequestEvent(convID, requestID, acct.Cred.UID, s.now().UnixMilli()),
		}
		body, _ := json.Marshal(payload)
		resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodPost,
			URL:     reportURL,
			Headers: headers,
			Body:    body,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				res.Status = "cancelled"
				res.Error = err.Error()
				return res
			}
			lastErr = err
			break
		}
		code, _ := parseAPICodeMessage(resp.Body)
		if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "activity report", reportURL, resp); matched {
			res.Status = authStatus
			res.Error = authErrMsg
			return res
		}
		// code == -1 (empty/non-JSON body) is never treated as success.
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && code == 0 {
			succeededReports++
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			lastErr = fmt.Errorf("activity report business failure (code=%d)", code)
		} else {
			lastErr = fmt.Errorf("activity report failed (status=%d code=%d)", resp.StatusCode, code)
		}
		// Stop on failure: streak/adopt/reward chain is skipped when ok < count.
		break
	}

	details := map[string]any{
		"reports_sent":      succeededReports,
		"reports_requested": reportCount,
	}

	// CN-ONLY post-report chain: streak check + reward chain + forced buddy adoption.
	// Strictly gated so Global makes 0 streak/reward/buddy calls.
	if succeededReports == reportCount && acct.Region == region.RegionCN {
		if ctx != nil && ctx.Err() != nil {
			res.Status = "cancelled"
			res.Error = ctx.Err().Error()
			return res
		}
		streakState, streakStatus := s.checkActivityStreak(ctx, cfg, acct, ep, headers, details)
		if streakStatus != "" {
			// Auth failure in streak check: record status/error and abort the chain.
			res.Status = streakStatus
			if e, ok := details["auth_error"].(string); ok && e != "" {
				res.Error = e
			}
			res.Details = details
			return res
		}

		// Forced adoption for buddy-less CN accounts right after a full report
		// (bypasses same-day adoptTriedToday debounce).
		adoptStatus, adoptErr := s.tryAdoptFirstBuddy(ctx, cfg, acct, ep, headers, true)
		details["adopt_status"] = adoptStatus
		if adoptErr != nil {
			details["adopt_error"] = adoptErr.Error()
		}
		if adoptStatus == "auto_disabled" || adoptStatus == "auth_failed" {
			// The forced buddy/first call rejected auth and handleAuthFailure
			// already recorded the failure (and possibly auto-disabled the
			// account). Surface that outcome instead of reporting success.
			res.Status = adoptStatus
			res.Details = details
			if adoptErr != nil {
				res.Error = adoptErr.Error()
			}
			return res
		}

		s.runCNRewardChain(ctx, cfg, acct, ep, headers, streakState, details)
	}

	res.Details = details
	if succeededReports == 0 || succeededReports < reportCount {
		res.Status = "failed"
		if lastErr != nil {
			res.Error = lastErr.Error()
		} else if succeededReports == 0 {
			res.Error = "all activity reports failed"
		} else {
			res.Error = fmt.Sprintf("activity reports incomplete: %d/%d", succeededReports, reportCount)
		}
		return res
	}
	res.Status = "reported"
	return res
}

// checkActivityStreak reads GET /activity/growth/streak and records days/makeup_cards
// into details. Returns the parsed streak state (nil when the call failed) and an
// optional auth-failure status ("" when not an auth failure).
func (s *Scheduler) checkActivityStreak(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	details map[string]any,
) (*streakRewardState, string) {
	streakResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/streak",
		Headers: headers,
	})
	if err != nil {
		s.log(ctx, "warn", "activity streak check failed (report OK)", map[string]any{
			"account": acct.Key,
			"error":   err.Error(),
		})
		return nil, ""
	}
	code, _ := parseAPICodeMessage(streakResp.Body)
	if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "activity streak", ep.ChatBase+"/activity/growth/streak", streakResp); matched {
		details["auth_error"] = authErrMsg
		return nil, authStatus
	}
	if streakResp.StatusCode < 200 || streakResp.StatusCode >= 300 {
		s.log(ctx, "warn", "activity streak check non-2xx (report OK)", map[string]any{
			"account": acct.Key,
			"status":  streakResp.StatusCode,
			"code":    code,
		})
		return nil, ""
	}
	if code != 0 {
		s.log(ctx, "warn", "activity streak check business failure (report OK)", map[string]any{
			"account": acct.Key,
			"status":  streakResp.StatusCode,
			"code":    code,
		})
		return nil, ""
	}
	st := parseStreakRewardState(streakResp.Body)
	details["streak_checked"] = true
	details["streak_days"] = st.Days
	if st.MakeupCardsBalance > 0 {
		details["makeup_cards_balance"] = st.MakeupCardsBalance
	}
	if st.Days == 0 {
		s.log(ctx, "warn", "report OK but streak.days=0 (silent drop?)", map[string]any{
			"account": acct.Key,
		})
	}
	return st, ""
}

// streakRewardState is the parsed GET /activity/growth/streak payload.
type streakRewardState struct {
	Days               int
	MakeupCardsBalance int
	MakeupCardsMax     int
	CheckedInToday     bool
	Redemption         redemptionStatus
}

type redemptionStatus struct {
	Tier7dStatus  string           `json:"tier_7d_status"`
	Tier14dStatus string           `json:"tier_14d_status"`
	Tier28dStatus string           `json:"tier_28d_status"`
	Tiers         []redemptionTier `json:"tiers"`
	RemainingDays int              `json:"remaining_days"`
}

type redemptionTier struct {
	Tier    string `json:"tier"`
	Days    int    `json:"days"`
	Credit  int    `json:"credit"`
	Energy  int    `json:"energy"`
	Cards   int    `json:"cards"`
	Chances int    `json:"chances"`
}

func (r *redemptionStatus) claimed(tier string) bool {
	switch tier {
	case "7d":
		return r.Tier7dStatus == "claimed"
	case "14d":
		return r.Tier14dStatus == "claimed"
	case "28d":
		return r.Tier28dStatus == "claimed"
	}
	return false
}

// eligibleTier picks the highest eligible unclaimed milestone tier for days.
func (r *redemptionStatus) eligibleTier(days int) string {
	if r == nil {
		return ""
	}
	for i := len(r.Tiers) - 1; i >= 0; i-- {
		sp := r.Tiers[i]
		if sp.Tier == "" {
			continue
		}
		if days >= sp.Days && !r.claimed(sp.Tier) {
			return sp.Tier
		}
	}
	// Fallback when tiers array is absent: known 7d/14d/28d milestones.
	defaults := []struct {
		tier string
		days int
	}{{"28d", 28}, {"14d", 14}, {"7d", 7}}
	for _, d := range defaults {
		if days >= d.days && !r.claimed(d.tier) {
			return d.tier
		}
	}
	return ""
}

func parseStreakRewardState(body []byte) *streakRewardState {
	out := &streakRewardState{}
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return out
	}
	target := root
	if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		target = dataMap
	}
	if streakMap, ok := target["streak"].(map[string]any); ok && streakMap != nil {
		if v, ok := anyToInt(streakMap["days"]); ok {
			out.Days = v
		}
	}
	if v, ok := anyToInt(target["days"]); ok && out.Days == 0 {
		out.Days = v
	}
	if v, ok := anyToBool(target["checked_in_today"]); ok {
		out.CheckedInToday = v
	} else if v, ok := anyToBool(target["checkedInToday"]); ok {
		out.CheckedInToday = v
	} else if v, ok := anyToBool(target["checked_in"]); ok {
		out.CheckedInToday = v
	} else if v, ok := anyToBool(target["checkedIn"]); ok {
		out.CheckedInToday = v
	}
	if mc, ok := target["makeup_cards"].(map[string]any); ok && mc != nil {
		if v, ok := anyToInt(mc["balance"]); ok {
			out.MakeupCardsBalance = v
		}
		if v, ok := anyToInt(mc["max"]); ok {
			out.MakeupCardsMax = v
		}
	}
	if raw, ok := target["redemption_status"]; ok && raw != nil {
		if b, err := json.Marshal(raw); err == nil {
			_ = json.Unmarshal(b, &out.Redemption)
		}
	}
	return out
}

// runCNRewardChain performs the complete CN-only daily reward chain with
// per-account daily idempotency: gift/compensation → reward-state → makeup →
// redeem → lottery draw. Business errors are silently skipped; auth failures
// abort the chain without altering the already-successful report status.
func (s *Scheduler) runCNRewardChain(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	streakState *streakRewardState,
	details map[string]any,
) {
	if s.rewardClaimedToday(acct.Cred.UID) {
		details["reward_chain_skipped"] = "already_claimed_today"
		return
	}

	// a) Gift + compensation (billingBase, no /v2). Business errors silent.
	s.claimBillingGift(ctx, acct, ep, headers, details)

	// b) Reward state: GET /activity/growth/reward-state with fallback to streak data.
	state := s.fetchRewardState(ctx, cfg, acct, ep, headers, streakState)
	if state == nil {
		// Could not obtain any state; still record the attempt and skip redeem.
		details["reward_state_failed"] = true
	} else {
		details["reward_days"] = state.Days
		// c) Makeup card for yesterday's missed day (heatmap score==0 + balance>0).
		if s.makeupYesterday(ctx, cfg, acct, ep, headers, state, details) {
			if st2 := s.fetchRewardState(ctx, cfg, acct, ep, headers, nil); st2 != nil {
				state = st2
			}
		}
		// d) Redeem highest eligible unclaimed tier.
		if tier := state.Redemption.eligibleTier(state.Days); tier != "" {
			s.redeemTier(ctx, cfg, acct, ep, headers, tier, details)
		}
	}

	// e) Lottery chances + draw.
	s.claimLottery(ctx, cfg, acct, ep, headers, details)

	// Mark the account as handled for today (all outcomes; avoids write storms).
	s.markRewardClaimedToday(acct.Cred.UID)
}

func (s *Scheduler) claimBillingGift(ctx context.Context, acct loadedAccount, ep region.Endpoints, headers http.Header, details map[string]any) {
	giftResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.BillingBase + "/billing/meter/claim-gift",
		Headers: headers,
		Body:    []byte("{}"),
	})
	if err == nil {
		code, _ := parseAPICodeMessage(giftResp.Body)
		if giftResp.StatusCode >= 200 && giftResp.StatusCode < 300 && code == 0 {
			details["gift_claimed"] = true
			if credit, ok := parseDataInt64(giftResp.Body, "credit"); ok {
				details["gift_credit"] = credit
			}
		}
	}
	compResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.BillingBase + "/billing/meter/claim-compensation",
		Headers: headers,
		Body:    []byte("{}"),
	})
	if err == nil {
		code, _ := parseAPICodeMessage(compResp.Body)
		if compResp.StatusCode >= 200 && compResp.StatusCode < 300 && code == 0 {
			details["compensation_claimed"] = true
			if credit, ok := parseDataInt64(compResp.Body, "credit"); ok {
				details["compensation_credit"] = credit
			}
		}
	}
}

// fetchRewardState calls GET /activity/growth/reward-state; on non-2xx / non-zero
// business code it falls back to the streak response fields.
func (s *Scheduler) fetchRewardState(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	streakState *streakRewardState,
) *streakRewardState {
	resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/reward-state",
		Headers: headers,
	})
	if err == nil {
		code, _ := parseAPICodeMessage(resp.Body)
		codeStr := ""
		if code > 0 {
			codeStr = strconv.Itoa(code)
		}
		if authstore.ClassifyAuth401(resp.StatusCode, resp.Headers, resp.Body, codeStr).Kind != authstore.Auth401None {
			// Do not auto-disable here; treat as unavailable state fallback.
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 && code == 0 {
			st := parseStreakRewardState(resp.Body)
			if st.Days > 0 || len(st.Redemption.Tiers) > 0 || st.Redemption.Tier7dStatus != "" {
				return st
			}
		}
	}
	if streakState != nil {
		return streakState
	}
	return nil
}

func (s *Scheduler) redeemTier(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	tier string,
	details map[string]any,
) {
	token := fmt.Sprintf("redeem-%s-%s", tier, randomHexToken(16))
	body, _ := json.Marshal(map[string]any{"tier": tier, "client_token": token})
	resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.ChatBase + "/activity/growth/redeem",
		Headers: headers,
		Body:    body,
	})
	if err != nil {
		return
	}
	code, msg := parseAPICodeMessage(resp.Body)
	if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusForbidden ||
		containsAnyMarker(msg, "duplicate", "已领取", "连续登录天数不足") {
		details["redeem_skipped"] = tier
		return
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && code == 0 {
		details["redeem_tier"] = tier
		details["redeem_ok"] = true
		return
	}
	details["redeem_error"] = fmt.Sprintf("http=%d code=%d", resp.StatusCode, code)
}

func (s *Scheduler) makeupYesterday(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	state *streakRewardState,
	details map[string]any,
) bool {
	heatResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/heatmap",
		Headers: headers,
	})
	if err != nil {
		return false
	}
	code, _ := parseAPICodeMessage(heatResp.Body)
	if heatResp.StatusCode < 200 || heatResp.StatusCode >= 300 || code != 0 {
		return false
	}
	yesterday := cstYesterday(s.now())
	score, ok := heatmapDayScore(heatResp.Body, yesterday)
	if !ok || score != 0 {
		return false
	}
	if state == nil || state.MakeupCardsBalance <= 0 {
		return false
	}
	body, _ := json.Marshal(map[string]any{"target_date": yesterday})
	resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.ChatBase + "/activity/growth/makeup-cards/use",
		Headers: headers,
		Body:    body,
	})
	if err != nil {
		return false
	}
	code, _ = parseAPICodeMessage(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || code != 0 {
		return false
	}
	details["makeup_used"] = yesterday
	return true
}

func (s *Scheduler) claimLottery(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	details map[string]any,
) {
	resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/lottery/chances",
		Headers: headers,
	})
	if err != nil {
		return
	}
	code, _ := parseAPICodeMessage(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || code != 0 {
		return
	}
	chances, ok := parseDataInt(resp.Body, "balance")
	if !ok || chances <= 0 {
		details["lottery_chances"] = 0
		return
	}
	details["lottery_chances"] = chances
	body, _ := json.Marshal(map[string]any{"client_token": "draw-" + randomHexToken(16)})
	drawResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.ChatBase + "/activity/growth/lottery/draw",
		Headers: headers,
		Body:    body,
	})
	if err != nil {
		return
	}
	drawCode, drawMsg := parseAPICodeMessage(drawResp.Body)
	if drawResp.StatusCode == http.StatusBadRequest ||
		containsAnyMarker(drawMsg, "insufficient lottery chance balance", "lottery disabled") {
		details["lottery_skipped"] = true
		return
	}
	if drawResp.StatusCode >= 200 && drawResp.StatusCode < 300 && drawCode == 0 {
		details["lottery_drawn"] = true
	}
}

func containsAnyMarker(s string, markers ...string) bool {
	lower := strings.ToLower(s)
	for _, m := range markers {
		if strings.Contains(lower, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

func heatmapDayScore(body []byte, date string) (int, bool) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return 0, false
	}
	var cells []any
	if raw, ok := root["cells"].([]any); ok {
		cells = raw
	} else if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		if raw, ok := dataMap["cells"].([]any); ok {
			cells = raw
		}
	}
	for _, c := range cells {
		m, ok := c.(map[string]any)
		if !ok || m == nil {
			continue
		}
		cd := anyToString(m["date"])
		if len(cd) >= 10 {
			cd = cd[:10]
		}
		if cd != date {
			continue
		}
		score, _ := anyToInt(m["score"])
		return score, true
	}
	return 0, false
}

func parseDataInt(body []byte, key string) (int, bool) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return 0, false
	}
	target := root
	if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		target = dataMap
	}
	return anyToInt(target[key])
}

func parseDataInt64(body []byte, key string) (int64, bool) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return 0, false
	}
	target := root
	if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		target = dataMap
	}
	return anyToInt64(target[key])
}

func randomHexToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// runTravelAccount executes TaskTravel for one account (strictly CN-only).
func (s *Scheduler) runTravelAccount(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	pacer *AccountPacer,
) AccountTaskResult {
	start := s.now()
	res := newAccountResult(acct)
	defer func() {
		res.DurationMs = s.now().Sub(start).Milliseconds()
		if res.DurationMs < 0 {
			res.DurationMs = 0
		}
	}()

	if acct.Cred.IsAutoDisabled() {
		res.Status = "skipped_disabled"
		return res
	}
	if acct.Cred.SkipTasks {
		res.Status = "skipped_tasks_disabled"
		return res
	}
	// Strict CN-only gate: zero buddy HTTP requests and zero pacer wait for Global.
	if !acct.Region.SupportsTravel() {
		res.Status = "skipped_global"
		res.Message = "buddy travel is CN-only"
		return res
	}
	if acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = "travel task is unsupported on cn desktop profile"
		return res
	}
	if s.httpClient == nil {
		res.Status = "failed"
		res.Error = "http client unavailable"
		return res
	}

	if err := pacer.WaitNext(ctx); err != nil {
		res.Status = "cancelled"
		res.Error = err.Error()
		return res
	}

	if latest, reloaded := s.reloadAccountCredential(ctx, acct); reloaded {
		acct.Cred = latest
		if acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
			res.Status = "skipped_unsupported_profile"
			res.Message = "travel task is unsupported on cn desktop profile"
			return res
		}
	}

	var ok bool
	acct, ok = s.ensureFreshCredential(ctx, cfg, acct, "travel", true, &res)
	if !ok {
		return res
	}
	if acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = "travel task is unsupported on cn desktop profile"
		return res
	}

	ep := cfg.EndpointsForProfile(acct.Region, acct.Cred.EffectiveCNProfile())
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), acct.Cred.AccountContext())
	adoptAttempted := false
	adoptOnce := func(force bool) (string, error) {
		if adoptAttempted {
			return "", nil
		}
		adoptAttempted = true
		return s.tryAdoptFirstBuddy(ctx, cfg, acct, ep, headers, force)
	}

	statusResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/buddy/travel/status",
		Headers: headers,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			res.Status = "cancelled"
			res.Error = err.Error()
			return res
		}
		res.Status = "failed"
		res.Error = err.Error()
		return res
	}

	code, _ := parseAPICodeMessage(statusResp.Body)
	if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "travel status", ep.ChatBase+"/activity/growth/buddy/travel/status", statusResp); matched {
		res.Status = authStatus
		res.Error = authErrMsg
		return res
	}
	travelState := parseTravelStatus(statusResp.Body)

	// If no buddy appears to exist (or status response indicates missing buddy), check /buddy/info and adopt if null.
	if statusResp.StatusCode == http.StatusNotFound || travelState.NoBuddy || (code != 0 && travelState.Status == "" && travelState.RecordID == 0) {
		adoptStatus, err := adoptOnce(false)
		// Auth rejection from buddy/first returns a non-nil error alongside the
		// "auto_disabled"/"auth_failed" status; surface it before generic failure.
		if adoptStatus == "auto_disabled" || adoptStatus == "auth_failed" {
			res.Status = adoptStatus
			if err != nil {
				res.Error = err.Error()
			} else {
				res.Error = "buddy first auth rejected"
			}
			return res
		}
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
		}
		switch adoptStatus {
		case "adopted":
			res.Status = "adopted"
			res.Message = "adopted first CN buddy"
			return res
		case "skipped_first_buddy_precondition":
			// Expected: conversation threshold not reached yet; debounced same-day.
			res.Status = "skipped_first_buddy_precondition"
			res.Message = "first_buddy task not completed yet"
			return res
		}
		if statusResp.StatusCode < 200 || statusResp.StatusCode >= 300 || code != 0 {
			res.Status = "failed"
			res.Error = fmt.Sprintf("travel status failed (http=%d code=%d)", statusResp.StatusCode, code)
			return res
		}
	}

	if statusResp.StatusCode < 200 || statusResp.StatusCode >= 300 {
		res.Status = "failed"
		res.Error = fmt.Sprintf("travel status failed (http=%d code=%d)", statusResp.StatusCode, code)
		return res
	}

	// Completed trip with record_id > 0 -> claim reward.
	if travelState.Completed && travelState.RecordID > 0 {
		claimBody, _ := json.Marshal(map[string]any{"record_id": travelState.RecordID})
		claimResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodPost,
			URL:     ep.ChatBase + "/activity/growth/buddy/travel/claim",
			Headers: headers,
			Body:    claimBody,
		})
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
		}
		claimCode, _ := parseAPICodeMessage(claimResp.Body)
		if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "travel claim", ep.ChatBase+"/activity/growth/buddy/travel/claim", claimResp); matched {
			res.Status = authStatus
			res.Error = authErrMsg
			return res
		}
		if claimResp.StatusCode < 200 || claimResp.StatusCode >= 300 || claimCode != 0 {
			res.Status = "failed"
			res.Error = fmt.Sprintf("travel claim failed (http=%d code=%d)", claimResp.StatusCode, claimCode)
			return res
		}
		details := map[string]any{"record_id": travelState.RecordID}
		if credit, ok := parseDataInt64(claimResp.Body, "reward_credit"); ok {
			details["reward_credit"] = credit
		} else if travelState.RewardCredit > 0 {
			details["reward_credit"] = travelState.RewardCredit
		}
		res.Status = "claimed"
		res.Details = details
		return res
	}

	// Idle and daily limit not reached -> depart location 4 (古镇客栈).
	if travelState.Idle && !travelState.DailyLimitReached {
		departBody, _ := json.Marshal(map[string]any{"location_id": 4})
		departResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodPost,
			URL:     ep.ChatBase + "/activity/growth/buddy/travel/depart",
			Headers: headers,
			Body:    departBody,
		})
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
		}
		departCode, departMsg := parseAPICodeMessage(departResp.Body)
		if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "travel depart", ep.ChatBase+"/activity/growth/buddy/travel/depart", departResp); matched {
			res.Status = authStatus
			res.Error = authErrMsg
			return res
		}
		if departResp.StatusCode == http.StatusForbidden ||
			containsAnyMarker(departMsg, "no active buddy", "no active buddy") {
			res.Status = "skipped_no_active_buddy"
			res.Message = "no active buddy"
			return res
		}
		if departResp.StatusCode < 200 || departResp.StatusCode >= 300 || departCode != 0 {
			res.Status = "failed"
			res.Error = fmt.Sprintf("travel depart failed (http=%d code=%d)", departResp.StatusCode, departCode)
			return res
		}
		res.Status = "departed"
		res.Details = map[string]any{"location_id": 4}
		return res
	}

	// Traveling -> skip cleanly.
	if travelState.Status == "traveling" {
		res.Status = "skipped_traveling"
		res.Message = "buddy is traveling"
		return res
	}

	// Check buddy/info when status is empty/ambiguous.
	if travelState.Status == "" && !travelState.DailyLimitReached {
		adoptStatus, err := adoptOnce(false)
		// Auth rejection from buddy/first carries a non-nil error; surface it
		// before any generic success/failure handling.
		if adoptStatus == "auto_disabled" || adoptStatus == "auth_failed" {
			res.Status = adoptStatus
			if err != nil {
				res.Error = err.Error()
			} else {
				res.Error = "buddy first auth rejected"
			}
			return res
		}
		if err == nil && adoptStatus == "adopted" {
			res.Status = "adopted"
			res.Message = "adopted first CN buddy"
			return res
		}
		if err == nil && adoptStatus == "skipped_first_buddy_precondition" {
			res.Status = "skipped_first_buddy_precondition"
			res.Message = "first_buddy task not completed yet"
			return res
		}
	}

	res.Status = "idle"
	if travelState.DailyLimitReached {
		res.Message = "daily travel limit reached"
	} else if travelState.Status != "" {
		res.Message = travelState.Status
	}
	return res
}

// tryAdoptFirstBuddy adopts the first buddy when none exists.
// It returns a status string: "adopted", "skipped_first_buddy_precondition",
// "skipped_has_buddy", or "" (no action). A non-nil error is a transport error.
func (s *Scheduler) tryAdoptFirstBuddy(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	ep region.Endpoints,
	headers http.Header,
	force bool,
) (string, error) {
	infoResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/buddy/info",
		Headers: headers,
	})
	if err != nil {
		return "", err
	}
	if infoResp.StatusCode < 200 || infoResp.StatusCode >= 300 {
		return "", nil
	}
	if !buddyInfoMissingBuddy(infoResp.Body) {
		return "skipped_has_buddy", nil
	}
	// Same-day adoptTriedToday debounce (CST date), bypassed by force.
	if !force && s.adoptTriedTodayFn(acct.Cred.UID) {
		return "skipped_first_buddy_precondition", nil
	}
	// Agreement is idempotent and must precede buddy/first.
	agreeBody, _ := json.Marshal(map[string]any{"agree": true})
	if _, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.ChatBase + "/activity/growth/buddy/agreement",
		Headers: headers,
		Body:    agreeBody,
	}); err != nil {
		return "", err
	}
	firstResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.ChatBase + "/activity/growth/buddy/first",
		Headers: headers,
		Body:    []byte("{}"),
	})
	if err != nil {
		return "", err
	}
	code, msg := parseAPICodeMessage(firstResp.Body)
	if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "buddy first", ep.ChatBase+"/activity/growth/buddy/first", firstResp); matched {
		return authStatus, errors.New(authErrMsg)
	}
	if firstResp.StatusCode == http.StatusBadRequest && containsAnyMarker(msg, "first_buddy task not completed yet") {
		s.markAdoptTriedToday(acct.Cred.UID)
		return "skipped_first_buddy_precondition", nil
	}
	if firstResp.StatusCode >= 200 && firstResp.StatusCode < 300 && code == 0 {
		s.clearAdoptTriedToday(acct.Cred.UID)
		return "adopted", nil
	}
	if firstResp.StatusCode >= 200 && firstResp.StatusCode < 300 {
		return "", fmt.Errorf("buddy first failed (code=%d)", code)
	}
	return "", fmt.Errorf("buddy first failed (http=%d code=%d)", firstResp.StatusCode, code)
}

// runExperimentalAccount executes TaskExperimental for one account (strictly opt-in & CN-only).
func (s *Scheduler) runExperimentalAccount(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	pacer *AccountPacer,
) AccountTaskResult {
	start := s.now()
	res := newAccountResult(acct)
	defer func() {
		res.DurationMs = s.now().Sub(start).Milliseconds()
		if res.DurationMs < 0 {
			res.DurationMs = 0
		}
	}()

	if acct.Cred.IsAutoDisabled() {
		res.Status = "skipped_disabled"
		return res
	}
	if acct.Cred.SkipTasks {
		res.Status = "skipped_tasks_disabled"
		return res
	}
	if acct.Region != region.RegionCN {
		res.Status = "skipped_global"
		res.Message = "experimental seasonal tasks are CN-only"
		return res
	}
	if acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = "experimental task is unsupported on cn desktop profile"
		return res
	}
	if s.httpClient == nil {
		res.Status = "failed"
		res.Error = "http client unavailable"
		return res
	}

	if err := pacer.WaitNext(ctx); err != nil {
		res.Status = "cancelled"
		res.Error = err.Error()
		return res
	}

	if latest, reloaded := s.reloadAccountCredential(ctx, acct); reloaded {
		acct.Cred = latest
		if acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
			res.Status = "skipped_unsupported_profile"
			res.Message = "experimental task is unsupported on cn desktop profile"
			return res
		}
	}

	var ok bool
	acct, ok = s.ensureFreshCredential(ctx, cfg, acct, "experimental", true, &res)
	if !ok {
		return res
	}
	if acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		res.Status = "skipped_unsupported_profile"
		res.Message = "experimental task is unsupported on cn desktop profile"
		return res
	}

	ep := cfg.EndpointsForProfile(acct.Region, acct.Cred.EffectiveCNProfile())
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), acct.Cred.AccountContext())
	claimedGrowth := 0
	claimedSchool := 0

	// 1. Safe claim-only probe on /v2/activity/growth/tasks.
	growthResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/v2/activity/growth/tasks",
		Headers: headers,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			res.Status = "cancelled"
			res.Error = err.Error()
			return res
		}
		res.Status = "failed"
		res.Error = err.Error()
		return res
	}
	code, msg := parseAPICodeMessage(growthResp.Body)
	if authStatus, authErrMsg, matched := s.classifyTaskAuthResponse(ctx, cfg, acct, "experimental tasks", ep.ChatBase+"/v2/activity/growth/tasks", growthResp); matched {
		res.Status = authStatus
		res.Error = authErrMsg
		return res
	}
	_ = msg
	growthObserved := false
	growthTotal, growthClaimable := 0, 0
	growthClaimCodes := []string(nil)
	if growthResp.StatusCode >= 200 && growthResp.StatusCode < 300 && code == 0 {
		var summaryObserved bool
		growthTotal, growthClaimable, growthClaimCodes, summaryObserved = summarizeGrowthTasks(growthResp.Body)
		growthObserved = summaryObserved
		for _, taskCode := range growthClaimCodes {
			claimURL := fmt.Sprintf("%s/activity/growth/tasks/%s/claim", ep.ChatBase, url.PathEscape(taskCode))
			cResp, cErr := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
				Method:  http.MethodPost,
				URL:     claimURL,
				Headers: headers,
				Body:    []byte("{}"),
			})
			if cErr != nil {
				continue
			}
			if cResp.StatusCode == http.StatusBadRequest {
				// Skip on HTTP 400 rather than switching to Chrome Web UA on another domain.
				continue
			}
			cCode, _ := parseAPICodeMessage(cResp.Body)
			if cResp.StatusCode >= 200 && cResp.StatusCode < 300 && cCode == 0 {
				claimedGrowth++
			}
		}
	}
	// 2. Safe claim-only probe on school seasonal tasks (only when in_period == true).
	schoolURL := defaultSchoolTasksBaseURL + "/portal/activity/school/tasks"
	schoolResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     schoolURL,
		Headers: headers,
	})
	if err == nil && schoolResp.StatusCode >= 200 && schoolResp.StatusCode < 300 {
		if schoolInPeriod(schoolResp.Body) {
			for _, taskCode := range extractClaimableTaskCodes(schoolResp.Body) {
				claimURL := fmt.Sprintf("%s/portal/activity/school/tasks/%s/claim", defaultSchoolTasksBaseURL, url.PathEscape(taskCode))
				cResp, cErr := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
					Method:  http.MethodPost,
					URL:     claimURL,
					Headers: headers,
					Body:    []byte("{}"),
				})
				if cErr == nil && cResp.StatusCode >= 200 && cResp.StatusCode < 300 {
					cCode, _ := parseAPICodeMessage(cResp.Body)
					if cCode == 0 {
						claimedSchool++
					}
				}
			}
		}
	}

	res.Status = "completed"
	res.Details = map[string]any{
		"growth_claimed": claimedGrowth,
		"school_claimed": claimedSchool,
	}
	if growthObserved {
		res.Details["growth_tasks_claimable"] = growthClaimable
		res.Details["growth_tasks_total"] = growthTotal
	}
	return res
}

// --- JSON & response parsing helpers ---

func parseAPICodeMessage(body []byte) (int, string) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return -1, ""
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return -1, ""
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return -1, ""
	}
	code := -1
	if raw, ok := obj["code"]; ok {
		if v, ok := strictJSONInt(raw); ok {
			code = v
		}
	}
	msg := firstNonEmpty(
		anyToString(obj["msg"]),
		anyToString(obj["message"]),
		anyToString(obj["error"]),
	)
	return code, msg
}

func strictJSONInt(v any) (int, bool) {
	switch t := v.(type) {
	case json.Number:
		s := strings.TrimSpace(t.String())
		if s == "" {
			return 0, false
		}
		start := 0
		if s[0] == '-' {
			if len(s) == 1 {
				return 0, false
			}
			start = 1
		}
		for i := start; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0, false
			}
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, false
		}
		return n, true
	case int:
		return t, true
	case int64:
		return int(t), true
	default:
		return 0, false
	}
}

type parsedTravelStatus struct {
	Status            string
	RecordID          int64
	RewardCredit      int64
	LocationID        string
	Completed         bool
	Idle              bool
	DailyLimitReached bool
	NoBuddy           bool
}

func parseTravelStatus(body []byte) parsedTravelStatus {
	var out parsedTravelStatus
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return out
	}

	target := root
	if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		target = dataMap
	}

	if hasBuddy, exists := anyToBool(target["has_buddy"]); exists && !hasBuddy {
		out.NoBuddy = true
	}
	if hasBuddy, exists := anyToBool(target["hasBuddy"]); exists && !hasBuddy {
		out.NoBuddy = true
	}
	if buddyVal, exists := target["buddy"]; exists && buddyVal == nil {
		out.NoBuddy = true
	}

	out.Status = strings.ToLower(strings.TrimSpace(firstNonEmpty(
		anyToString(target["status"]),
		anyToString(target["state"]),
		anyToString(target["travel_status"]),
	)))

	for _, key := range []string{"record_id", "recordId", "trip_id", "tripId"} {
		if v, ok := anyToInt64(target[key]); ok && v > 0 {
			out.RecordID = v
			break
		}
	}
	if out.RecordID == 0 {
		for _, nestedKey := range []string{"current_trip", "trip", "record", "latest_record"} {
			if m, ok := target[nestedKey].(map[string]any); ok && m != nil {
				for _, key := range []string{"record_id", "recordId", "id"} {
					if v, ok := anyToInt64(m[key]); ok && v > 0 {
						out.RecordID = v
						break
					}
				}
				if out.Status == "" {
					out.Status = strings.ToLower(strings.TrimSpace(anyToString(m["status"])))
				}
			}
		}
	}

	if v, ok := anyToBool(target["daily_limit_reached"]); ok {
		out.DailyLimitReached = v
	} else if v, ok := anyToBool(target["dailyLimitReached"]); ok {
		out.DailyLimitReached = v
	}

	if v, ok := anyToInt64(target["reward_credit"]); ok && v > 0 {
		out.RewardCredit = v
	} else if v, ok := anyToInt64(target["rewardCredit"]); ok && v > 0 {
		out.RewardCredit = v
	}

	for _, key := range []string{"location_id", "locationId"} {
		if s := firstNonEmpty(anyToString(target[key]), anyToString(target["current_location"]), anyToString(target["location"])); s != "" {
			out.LocationID = s
			break
		}
	}
	if out.LocationID == "" {
		for _, nestedKey := range []string{"current_trip", "trip", "record", "latest_record"} {
			if m, ok := target[nestedKey].(map[string]any); ok && m != nil {
				for _, key := range []string{"location_id", "locationId", "location"} {
					if s := anyToString(m[key]); s != "" {
						out.LocationID = s
						break
					}
				}
				if out.LocationID != "" {
					break
				}
			}
		}
	}

	if v, ok := anyToBool(target["can_claim"]); ok && v {
		out.Completed = true
	}
	if v, ok := anyToBool(target["completed"]); ok && v {
		out.Completed = true
	}
	switch out.Status {
	case "completed", "complete", "finished", "claimable", "can_claim", "arrived", "reward_pending":
		out.Completed = true
	case "idle", "ready", "free", "none":
		out.Idle = true
	case "no_buddy", "unadopted":
		out.NoBuddy = true
	}

	return out
}

func buddyInfoMissingBuddy(body []byte) bool {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return false
	}
	dataVal, hasData := root["data"]
	if hasData && dataVal == nil {
		return true
	}
	target := root
	if dataMap, ok := dataVal.(map[string]any); ok {
		target = dataMap
		if len(target) == 0 {
			return true
		}
	}
	if buddyVal, exists := target["buddy"]; exists {
		if buddyVal == nil {
			return true
		}
		if m, ok := buddyVal.(map[string]any); ok && len(m) == 0 {
			return true
		}
		return false
	}
	if hasBuddy, exists := anyToBool(target["has_buddy"]); exists {
		return !hasBuddy
	}
	if hasBuddy, exists := anyToBool(target["hasBuddy"]); exists {
		return !hasBuddy
	}
	return false
}

func schoolInPeriod(body []byte) bool {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return false
	}
	if v, ok := anyToBool(root["in_period"]); ok {
		return v
	}
	if v, ok := anyToBool(root["inPeriod"]); ok {
		return v
	}
	if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		if v, ok := anyToBool(dataMap["in_period"]); ok {
			return v
		}
		if v, ok := anyToBool(dataMap["inPeriod"]); ok {
			return v
		}
	}
	return false
}

// extractClaimableTaskCodes returns the claimable task codes.
func extractClaimableTaskCodes(body []byte) []string {
	_, _, codes, _ := summarizeGrowthTasks(body)
	return codes
}

// summarizeGrowthTasks extracts the total growth task count, the number of
// claimable tasks, and the claimable task codes from a /v2/activity/growth/tasks
// payload. Observed reports true only when a task list was present in the body.
func summarizeGrowthTasks(body []byte) (total, claimable int, codes []string, observed bool) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return 0, 0, nil, false
	}

	var items []any
	if rawList, ok := root["tasks"].([]any); ok {
		items = rawList
	} else if dataList, ok := root["data"].([]any); ok {
		items = dataList
	} else if dataMap, ok := root["data"].(map[string]any); ok && dataMap != nil {
		for _, key := range []string{"tasks", "list", "items"} {
			if rawList, ok := dataMap[key].([]any); ok {
				items = rawList
				break
			}
		}
	}
	if items == nil {
		return 0, 0, nil, false
	}

	seen := make(map[string]struct{})
	codes = make([]string, 0)
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			continue
		}
		total++
		if !isTaskClaimable(m) {
			continue
		}
		code := firstNonEmpty(
			anyToString(m["code"]),
			anyToString(m["task_code"]),
			anyToString(m["taskCode"]),
			anyToString(m["id"]),
		)
		claimable++
		if code == "" {
			continue
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		codes = append(codes, code)
	}
	return total, claimable, codes, true
}

func isTaskClaimable(m map[string]any) bool {
	if claimed, ok := anyToBool(m["claimed"]); ok && claimed {
		return false
	}
	if received, ok := anyToBool(m["received"]); ok && received {
		return false
	}
	acceptStatus := strings.ToLower(strings.TrimSpace(firstNonEmpty(
		anyToString(m["accept_status"]),
		anyToString(m["acceptStatus"]),
		anyToString(m["status"]),
		anyToString(m["state"]),
	)))
	// Already claimed/received states are terminal.
	switch acceptStatus {
	case "claimed", "received", "rewarded", "already_claimed":
		return false
	}

	// Explicit completion/claimable markers.
	switch acceptStatus {
	case "completed", "complete", "finished", "unaccepted_completed",
		"unclaimed", "claimable", "can_claim", "ready_to_claim":
		return true
	}
	if canClaim, ok := anyToBool(m["can_claim"]); ok && canClaim {
		return true
	}
	if canClaim, ok := anyToBool(m["canClaim"]); ok && canClaim {
		return true
	}

	// progress.current >= progress.target > 0 with a not-yet-claimed status.
	return curTargetComplete(m)
}

// curTargetComplete reports whether progress.current >= progress.target > 0.
func curTargetComplete(m map[string]any) bool {
	progress, ok := m["progress"].(map[string]any)
	if !ok || progress == nil {
		return false
	}
	cur, curOK := anyToInt(progress["current"])
	tgt, tgtOK := anyToInt(progress["target"])
	return curOK && tgtOK && tgt > 0 && cur >= tgt
}

func anyToString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%v", t)
	case int:
		return fmt.Sprintf("%d", t)
	case int64:
		return fmt.Sprintf("%d", t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func anyToInt(v any) (int, bool) {
	n, ok := anyToInt64(v)
	return int(n), ok
}

func anyToFloat64(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func anyToInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		return int64(t), true
	case int:
		return int64(t), true
	case int64:
		return t, true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func anyToBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func randomConversationID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("conv-%d", time.Now().UnixNano())
	}
	return "conv-" + hex.EncodeToString(b[:])
}
