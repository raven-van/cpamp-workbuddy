package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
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
	FetchedAt      time.Time `json:"fetched_at"`
}

// TokenRefresher decouples scheduler refresh calls from internal/oauth.
type TokenRefresher interface {
	RefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error)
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
	SkipTasks               bool                   `json:"skip_tasks"`
	ConsecutiveAuthFailures int                    `json:"consecutive_auth_failures"`
	Balance                 *BalanceSnapshot       `json:"balance,omitempty"`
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
		authIndex := strings.TrimSpace(entry.AuthIndex)
		if authIndex == "" {
			authIndex = strings.TrimSpace(entry.ID)
		}
		if authIndex == "" {
			authIndex = strings.TrimSpace(entry.Name)
		}
		if authIndex == "" {
			continue
		}

		getResp, err := s.authHost.AuthGet(ctx, authIndex)
		if err != nil {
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

		accounts = append(accounts, loadedAccount{
			Key:          accountKey(cred, fileName),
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
	cp := cred
	if cred.Extra != nil {
		cp.Extra = make(map[string]any, len(cred.Extra))
		for k, v := range cred.Extra {
			cp.Extra[k] = v
		}
	}
	return cp
}

// mutateCredential serializes credential read-modify-write updates per account.
// It reloads the latest persisted credential JSON, applies mutate to that copy,
// and persists the result so concurrent token rotation or user Extra edits are
// never clobbered by a stale in-memory snapshot.
func (s *Scheduler) mutateCredential(
	ctx context.Context,
	acct loadedAccount,
	mutate func(latest *authstore.Credential),
) (authstore.Credential, error) {
	if s.authHost == nil {
		return authstore.Credential{}, errors.New("auth host unavailable")
	}
	unlock := s.lockAccount(firstNonEmpty(acct.AuthIndex, acct.FileName, acct.Key))
	defer unlock()

	latest := cloneCredential(acct.Cred)
	if resp, err := s.authHost.AuthGet(ctx, acct.AuthIndex); err != nil {
		s.log(ctx, "warn", "scheduler failed to reload latest credential before save; using snapshot", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
			"error":      err.Error(),
		})
	} else if parsed, handled, parseErr := authstore.Parse(resp.JSON, acct.Provider); parseErr != nil || !handled {
		s.log(ctx, "warn", "scheduler failed to parse latest credential before save; using snapshot", map[string]any{
			"account":    acct.Key,
			"auth_index": acct.AuthIndex,
		})
	} else {
		latest = parsed
	}

	if mutate != nil {
		mutate(&latest)
	}
	if err := s.persistCredential(ctx, acct.FileName, latest); err != nil {
		return latest, err
	}
	return latest, nil
}

// applyRefreshedToken merges a refreshed token delta onto the latest on-disk credential,
// preserving concurrent user edits to Extra and newer token rotations.
func applyRefreshedToken(latest *authstore.Credential, acctCred, refreshed authstore.Credential, now int64) {
	if latest.LastRefreshAt > acctCred.LastRefreshAt &&
		latest.AccessToken != acctCred.AccessToken &&
		refreshed.LastRefreshAt <= latest.LastRefreshAt {
		// A newer token was already persisted by another writer; do not regress it,
		// but still clear stale failure state from this successful refresh.
		latest.ConsecutiveAuthFailures = 0
		latest.Disabled = false
		latest.DisabledReason = ""
		return
	}
	latest.AccessToken = refreshed.AccessToken
	latest.RefreshToken = refreshed.RefreshToken
	latest.ExpiresAt = refreshed.ExpiresAt
	if refreshed.Domain != "" {
		latest.Domain = refreshed.Domain
	}
	latest.LastRefreshAt = refreshed.LastRefreshAt
	if latest.LastRefreshAt <= 0 {
		latest.LastRefreshAt = now
	}
	latest.ConsecutiveAuthFailures = 0
	latest.Disabled = false
	latest.DisabledReason = ""
}

func (s *Scheduler) handleAuthFailure(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	cred authstore.Credential,
	kind RefreshErrorKind,
	cause error,
) (authstore.Credential, bool, error) {
	threshold := cfg.AuthFailureDisableThreshold
	if threshold <= 0 {
		threshold = 3
	}
	autoDisabled := false
	updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) {
		latest.ConsecutiveAuthFailures++
		if cfg.AutoDisableOnAuthRejected && latest.ConsecutiveAuthFailures >= threshold {
			latest.Disabled = true
			latest.DisabledReason = fmt.Sprintf(
				"auto-disabled after %d consecutive auth failures (%s): %s",
				latest.ConsecutiveAuthFailures,
				string(kind),
				truncateText(cause.Error(), 160),
			)
			autoDisabled = true
		}
	})
	if saveErr != nil {
		s.log(ctx, "error", "scheduler failed to persist auth failure state", map[string]any{
			"account":       acct.Key,
			"auto_disabled": autoDisabled,
			"error":         saveErr.Error(),
		})
	}
	return updated, autoDisabled, saveErr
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

	if acct.Disabled {
		res.Status = "skipped_disabled"
		return res
	}
	if acct.Cred.SkipTasks {
		res.Status = "skipped_tasks_disabled"
		return res
	}

	// Global accounts explicitly skip daily check-in and only perform 1 read-only balance fetch.
	if acct.Region == region.RegionGlobal {
		res.Status = "skipped_global"
		res.Message = "daily check-in not supported on global region; fetched read-only balance"
		if s.balances != nil {
			if err := pacer.WaitNext(ctx); err != nil {
				res.Status = "cancelled"
				res.Error = err.Error()
				return res
			}
			snap, err := s.balances.FetchBalance(ctx, acct.Cred)
			if err != nil {
				res.Error = err.Error()
				return res
			}
			if snap.FetchedAt.IsZero() {
				snap.FetchedAt = s.now()
			}
			s.storeBalance(acct.Key, snap)
			snapCopy := snap
			res.Balance = &snapCopy
		}
		return res
	}

	// CN account: requires upstream requests.
	if err := pacer.WaitNext(ctx); err != nil {
		res.Status = "cancelled"
		res.Error = err.Error()
		return res
	}

	cred := acct.Cred
	now := s.now()
	if cred.NeedsRefresh(now, checkinProactiveRefreshSkew) && s.refresher != nil {
		refreshed, err := s.refresher.RefreshCredential(ctx, cred)
		if err != nil {
			kind := s.classifyRefreshError(err)
			switch kind {
			case RefreshErrorRateLimit:
				res.Status = "skipped_rate_limited"
				res.Error = err.Error()
				return res
			case RefreshErrorSessionDead, RefreshErrorAuthRejected:
				_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, cred, kind, err)
				if autoDisabled {
					res.Status = "auto_disabled"
				} else {
					res.Status = "auth_failed"
				}
				res.Error = err.Error()
				return res
			default:
				if cred.NeedsRefresh(now, 0) {
					res.Status = "failed"
					res.Error = fmt.Sprintf("proactive refresh failed: %v", err)
					return res
				}
				s.log(ctx, "warn", "proactive pre-checkin refresh failed; continuing with valid token", map[string]any{
					"account": acct.Key,
					"error":   err.Error(),
				})
			}
		} else {
			updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) {
				applyRefreshedToken(latest, acct.Cred, refreshed, now.Unix())
			})
			if saveErr != nil {
				s.log(ctx, "warn", "failed to persist proactively refreshed credential", map[string]any{
					"account": acct.Key,
					"error":   saveErr.Error(),
				})
			}
			if updated.AccessToken != "" {
				cred = updated
			} else {
				cred = refreshed
			}
		}
	}

	if s.httpClient == nil {
		res.Status = "failed"
		res.Error = "http client unavailable"
		return res
	}

	ep := cfg.Endpoints(acct.Region)
	checkinURL := ep.BillingBase + "/v2/billing/meter/daily-checkin"
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), cred.AccountContext())
	retryDelays := s.getCheckinRetryDelays()

	var lastErr error
	checkedIn := false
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
			break
		}

		code, msg := parseAPICodeMessage(resp.Body)

		// Detect auth rejection / dead session first.
		if isHTTPAuthFailure(resp.StatusCode, code, msg, resp.Body) {
			errKind := RefreshErrorAuthRejected
			if code == 12153 || containsSessionDeadMarker(msg) || containsSessionDeadMarker(string(resp.Body)) {
				errKind = RefreshErrorSessionDead
			}
			authErr := fmt.Errorf("checkin auth rejected: status=%d code=%d msg=%s", resp.StatusCode, code, msg)
			_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, cred, errKind, authErr)
			if autoDisabled {
				res.Status = "auto_disabled"
			} else {
				res.Status = "auth_failed"
			}
			res.Error = authErr.Error()
			return res
		}

		// HTTP 2xx business code interpretation.
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if code == 0 {
				res.Status = "checked_in"
				res.Message = msg
				checkedIn = true
				break
			}
			if (code == 10001 || code == 14001) && containsAlreadyCheckedInMarker(msg) {
				res.Status = "already_checked_in"
				res.Message = msg
				checkedIn = true
				break
			}
			if code == 10001 {
				lastErr = fmt.Errorf("checkin transient code 10001: %s", msg)
				if attempt < len(retryDelays) {
					continue
				}
				break
			}
			res.Status = "failed"
			res.Error = fmt.Sprintf("checkin failed: code=%d msg=%s", code, msg)
			return res
		}

		// Retryable HTTP 429 or 5xx.
		if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
			lastErr = fmt.Errorf("checkin retryable status %d: %s", resp.StatusCode, firstNonEmpty(msg, truncateText(string(resp.Body), 120)))
			if attempt < len(retryDelays) {
				continue
			}
			break
		}

		res.Status = "failed"
		res.Error = fmt.Sprintf("checkin http %d: %s", resp.StatusCode, firstNonEmpty(msg, truncateText(string(resp.Body), 120)))
		return res
	}

	if !checkedIn {
		res.Status = "failed"
		if lastErr != nil {
			res.Error = lastErr.Error()
		} else {
			res.Error = "checkin failed after retries"
		}
		return res
	}

	// Best-effort balance fetch after CN check-in.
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
) AccountTaskResult {
	start := s.now()
	res := newAccountResult(acct)
	defer func() {
		res.DurationMs = s.now().Sub(start).Milliseconds()
		if res.DurationMs < 0 {
			res.DurationMs = 0
		}
	}()

	if acct.Disabled {
		res.Status = "skipped_disabled"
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

	refreshed, err := s.refresher.RefreshCredential(ctx, acct.Cred)
	if err != nil {
		kind := s.classifyRefreshError(err)
		switch kind {
		case RefreshErrorRateLimit:
			res.Status = "skipped_rate_limited"
			res.Message = "rate limited; skipped without penalty"
			res.Error = err.Error()
			return res
		case RefreshErrorSessionDead, RefreshErrorAuthRejected:
			updated, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, kind, err)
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

	updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) {
		applyRefreshedToken(latest, acct.Cred, refreshed, s.now().Unix())
	})
	if saveErr != nil {
		res.Status = "failed"
		res.Error = saveErr.Error()
		return res
	}

	res.Status = "refreshed"
	res.Message = reason
	res.Details = map[string]any{
		"reason":     reason,
		"expires_at": updated.ExpiresAt,
	}
	return res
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

	if acct.Disabled {
		res.Status = "skipped_disabled"
		return res
	}
	if acct.Cred.SkipTasks {
		res.Status = "skipped_tasks_disabled"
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

	ep := cfg.Endpoints(acct.Region)
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), acct.Cred.AccountContext())
	reportURL := ep.BillingBase + region.ReportPath

	reportCount := cfg.ActivityReportCount
	if reportCount <= 0 {
		reportCount = 5
	}

	convID := randomConversationID()
	succeededReports := 0
	var lastErr error

	for range reportCount {
		if ctx != nil && ctx.Err() != nil {
			res.Status = "cancelled"
			res.Error = ctx.Err().Error()
			return res
		}
		payload := []map[string]any{
			{
				"eventCode":        "chat_request_send",
				"mode":             "craft",
				"requestModelId":   "deepseek-v4-flash",
				"requestModelName": "DeepSeek V4 Flash",
				"userId":           acct.Cred.UID,
				"conversationId":   convID,
				"timestamp":        s.now().UnixMilli(),
			},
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
			continue
		}
		code, msg := parseAPICodeMessage(resp.Body)
		if isHTTPAuthFailure(resp.StatusCode, code, msg, resp.Body) {
			errKind := RefreshErrorAuthRejected
			if code == 12153 || containsSessionDeadMarker(msg) || containsSessionDeadMarker(string(resp.Body)) {
				errKind = RefreshErrorSessionDead
			}
			authErr := fmt.Errorf("activity report auth rejected: status=%d code=%d msg=%s", resp.StatusCode, code, msg)
			_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, errKind, authErr)
			if autoDisabled {
				res.Status = "auto_disabled"
			} else {
				res.Status = "auth_failed"
			}
			res.Error = authErr.Error()
			return res
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && (code == 0 || code == -1) {
			succeededReports++
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			lastErr = fmt.Errorf("activity report business failure: code=%d msg=%s", code, msg)
		} else {
			lastErr = fmt.Errorf("activity report status %d: %s", resp.StatusCode, firstNonEmpty(msg, truncateText(string(resp.Body), 120)))
		}
	}

	details := map[string]any{
		"reports_sent":      succeededReports,
		"reports_requested": reportCount,
	}

	// CN-ONLY post-report growth streak + gift/compensation claims.
	// Strictly gated so Global makes 0 streak/gift calls.
	if acct.Region == region.RegionCN {
		if ctx != nil && ctx.Err() != nil {
			res.Status = "cancelled"
			res.Error = ctx.Err().Error()
			return res
		}
		streakResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodGet,
			URL:     ep.ChatBase + "/activity/growth/streak",
			Headers: headers,
		})
		if err == nil {
			code, msg := parseAPICodeMessage(streakResp.Body)
			if isHTTPAuthFailure(streakResp.StatusCode, code, msg, streakResp.Body) {
				return s.failActivityAuth(ctx, cfg, acct, res, "activity streak", streakResp.StatusCode, code, msg, streakResp.Body)
			}
			if streakResp.StatusCode >= 200 && streakResp.StatusCode < 300 {
				details["streak_checked"] = true
			}
		}

		if ctx != nil && ctx.Err() != nil {
			res.Status = "cancelled"
			res.Error = ctx.Err().Error()
			return res
		}
		giftResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodPost,
			URL:     ep.BillingBase + "/billing/meter/claim-gift",
			Headers: headers,
			Body:    []byte("{}"),
		})
		if err == nil {
			code, msg := parseAPICodeMessage(giftResp.Body)
			if isHTTPAuthFailure(giftResp.StatusCode, code, msg, giftResp.Body) {
				return s.failActivityAuth(ctx, cfg, acct, res, "activity claim-gift", giftResp.StatusCode, code, msg, giftResp.Body)
			}
			if giftResp.StatusCode >= 200 && giftResp.StatusCode < 300 {
				details["gift_claimed"] = code == 0
			}
		}

		if ctx != nil && ctx.Err() != nil {
			res.Status = "cancelled"
			res.Error = ctx.Err().Error()
			return res
		}
		compResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodPost,
			URL:     ep.BillingBase + "/billing/meter/claim-compensation",
			Headers: headers,
			Body:    []byte("{}"),
		})
		if err == nil {
			code, msg := parseAPICodeMessage(compResp.Body)
			if isHTTPAuthFailure(compResp.StatusCode, code, msg, compResp.Body) {
				return s.failActivityAuth(ctx, cfg, acct, res, "activity claim-compensation", compResp.StatusCode, code, msg, compResp.Body)
			}
			if compResp.StatusCode >= 200 && compResp.StatusCode < 300 {
				details["compensation_claimed"] = code == 0
			}
		}
	}

	res.Details = details
	if succeededReports == 0 {
		res.Status = "failed"
		if lastErr != nil {
			res.Error = lastErr.Error()
		} else {
			res.Error = "all activity reports failed"
		}
		return res
	}
	res.Status = "reported"
	return res
}

func (s *Scheduler) failActivityAuth(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	res AccountTaskResult,
	label string,
	statusCode, code int,
	msg string,
	body []byte,
) AccountTaskResult {
	errKind := RefreshErrorAuthRejected
	if code == 12153 || containsSessionDeadMarker(msg) || containsSessionDeadMarker(string(body)) {
		errKind = RefreshErrorSessionDead
	}
	authErr := fmt.Errorf("%s auth rejected: status=%d code=%d msg=%s", label, statusCode, code, msg)
	_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, errKind, authErr)
	if autoDisabled {
		res.Status = "auto_disabled"
	} else {
		res.Status = "auth_failed"
	}
	res.Error = authErr.Error()
	return res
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

	if acct.Disabled {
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

	ep := cfg.Endpoints(acct.Region)
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), acct.Cred.AccountContext())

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

	code, msg := parseAPICodeMessage(statusResp.Body)
	if isHTTPAuthFailure(statusResp.StatusCode, code, msg, statusResp.Body) {
		errKind := RefreshErrorAuthRejected
		if code == 12153 || containsSessionDeadMarker(msg) || containsSessionDeadMarker(string(statusResp.Body)) {
			errKind = RefreshErrorSessionDead
		}
		authErr := fmt.Errorf("travel status auth rejected: status=%d code=%d msg=%s", statusResp.StatusCode, code, msg)
		_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, errKind, authErr)
		if autoDisabled {
			res.Status = "auto_disabled"
		} else {
			res.Status = "auth_failed"
		}
		res.Error = authErr.Error()
		return res
	}

	travelState := parseTravelStatus(statusResp.Body)

	// If no buddy appears to exist (or status response indicates missing buddy), check /buddy/info and adopt if null.
	if statusResp.StatusCode == http.StatusNotFound || travelState.NoBuddy || (code != 0 && travelState.Status == "" && travelState.RecordID == 0) {
		adopted, err := s.tryAdoptFirstBuddy(ctx, ep, headers)
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
		}
		if adopted {
			res.Status = "adopted"
			res.Message = "adopted first CN buddy"
			return res
		}
		if statusResp.StatusCode < 200 || statusResp.StatusCode >= 300 || code != 0 {
			res.Status = "failed"
			res.Error = fmt.Sprintf("travel status failed: http=%d code=%d msg=%s", statusResp.StatusCode, code, msg)
			return res
		}
	}

	if statusResp.StatusCode < 200 || statusResp.StatusCode >= 300 {
		res.Status = "failed"
		res.Error = fmt.Sprintf("travel status http %d: %s", statusResp.StatusCode, firstNonEmpty(msg, truncateText(string(statusResp.Body), 120)))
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
		claimCode, claimMsg := parseAPICodeMessage(claimResp.Body)
		if isHTTPAuthFailure(claimResp.StatusCode, claimCode, claimMsg, claimResp.Body) {
			errKind := RefreshErrorAuthRejected
			if claimCode == 12153 || containsSessionDeadMarker(claimMsg) || containsSessionDeadMarker(string(claimResp.Body)) {
				errKind = RefreshErrorSessionDead
			}
			authErr := fmt.Errorf("travel claim auth rejected: status=%d code=%d msg=%s", claimResp.StatusCode, claimCode, claimMsg)
			_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, errKind, authErr)
			if autoDisabled {
				res.Status = "auto_disabled"
			} else {
				res.Status = "auth_failed"
			}
			res.Error = authErr.Error()
			return res
		}
		if claimResp.StatusCode < 200 || claimResp.StatusCode >= 300 || (claimCode != 0 && claimCode != -1) {
			res.Status = "failed"
			res.Error = fmt.Sprintf("travel claim failed: http=%d code=%d msg=%s", claimResp.StatusCode, claimCode, claimMsg)
			return res
		}
		res.Status = "claimed"
		res.Details = map[string]any{"record_id": travelState.RecordID}
		return res
	}

	// Idle and daily limit not reached -> depart location 1.
	if travelState.Idle && !travelState.DailyLimitReached {
		departBody, _ := json.Marshal(map[string]any{"location_id": 1})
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
		if isHTTPAuthFailure(departResp.StatusCode, departCode, departMsg, departResp.Body) {
			errKind := RefreshErrorAuthRejected
			if departCode == 12153 || containsSessionDeadMarker(departMsg) || containsSessionDeadMarker(string(departResp.Body)) {
				errKind = RefreshErrorSessionDead
			}
			authErr := fmt.Errorf("travel depart auth rejected: status=%d code=%d msg=%s", departResp.StatusCode, departCode, departMsg)
			_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, errKind, authErr)
			if autoDisabled {
				res.Status = "auto_disabled"
			} else {
				res.Status = "auth_failed"
			}
			res.Error = authErr.Error()
			return res
		}
		if departResp.StatusCode < 200 || departResp.StatusCode >= 300 || (departCode != 0 && departCode != -1) {
			res.Status = "failed"
			res.Error = fmt.Sprintf("travel depart failed: http=%d code=%d msg=%s", departResp.StatusCode, departCode, departMsg)
			return res
		}
		res.Status = "departed"
		res.Details = map[string]any{"location_id": 1}
		return res
	}

	// Check buddy/info when status is empty/ambiguous.
	if travelState.Status == "" && !travelState.DailyLimitReached {
		adopted, err := s.tryAdoptFirstBuddy(ctx, ep, headers)
		if err == nil && adopted {
			res.Status = "adopted"
			res.Message = "adopted first CN buddy"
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

func (s *Scheduler) tryAdoptFirstBuddy(ctx context.Context, ep region.Endpoints, headers http.Header) (bool, error) {
	infoResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     ep.ChatBase + "/activity/growth/buddy/info",
		Headers: headers,
	})
	if err != nil {
		return false, err
	}
	if infoResp.StatusCode < 200 || infoResp.StatusCode >= 300 {
		return false, nil
	}
	if !buddyInfoMissingBuddy(infoResp.Body) {
		return false, nil
	}
	firstResp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     ep.ChatBase + "/activity/growth/buddy/first",
		Headers: headers,
		Body:    []byte("{}"),
	})
	if err != nil {
		return false, err
	}
	if firstResp.StatusCode < 200 || firstResp.StatusCode >= 300 {
		return false, nil
	}
	code, _ := parseAPICodeMessage(firstResp.Body)
	return code == 0 || code == -1, nil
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

	if acct.Disabled {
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

	ep := cfg.Endpoints(acct.Region)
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
	if isHTTPAuthFailure(growthResp.StatusCode, code, msg, growthResp.Body) {
		errKind := RefreshErrorAuthRejected
		if code == 12153 || containsSessionDeadMarker(msg) || containsSessionDeadMarker(string(growthResp.Body)) {
			errKind = RefreshErrorSessionDead
		}
		authErr := fmt.Errorf("experimental tasks auth rejected: status=%d code=%d msg=%s", growthResp.StatusCode, code, msg)
		_, autoDisabled, _ := s.handleAuthFailure(ctx, cfg, acct, acct.Cred, errKind, authErr)
		if autoDisabled {
			res.Status = "auto_disabled"
		} else {
			res.Status = "auth_failed"
		}
		res.Error = authErr.Error()
		return res
	}
	if growthResp.StatusCode >= 200 && growthResp.StatusCode < 300 {
		for _, taskCode := range extractClaimableTaskCodes(growthResp.Body) {
			claimURL := fmt.Sprintf("%s/v2/activity/growth/tasks/%s/claim", ep.ChatBase, url.PathEscape(taskCode))
			cResp, cErr := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
				Method:  http.MethodPost,
				URL:     claimURL,
				Headers: headers,
				Body:    []byte("{}"),
			})
			if cErr == nil && cResp.StatusCode >= 200 && cResp.StatusCode < 300 {
				cCode, _ := parseAPICodeMessage(cResp.Body)
				if cCode == 0 || cCode == -1 {
					claimedGrowth++
				}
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
					if cCode == 0 || cCode == -1 {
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
	return res
}

// --- JSON & response parsing helpers ---

func parseAPICodeMessage(body []byte) (int, string) {
	if len(body) == 0 {
		return -1, ""
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return -1, ""
	}
	code := -1
	if raw, ok := obj["code"]; ok {
		if v, ok := anyToInt(raw); ok {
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

func isHTTPAuthFailure(statusCode, code int, msg string, body []byte) bool {
	if statusCode >= 200 && statusCode < 300 && code == 0 {
		return false
	}
	if statusCode == http.StatusUnauthorized {
		return true
	}
	if code == 12153 {
		return true
	}
	if containsSessionDeadMarker(msg) {
		return true
	}
	if len(body) > 0 && containsSessionDeadMarker(string(body)) {
		return true
	}
	return false
}

type parsedTravelStatus struct {
	Status            string
	RecordID          int64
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

func extractClaimableTaskCodes(body []byte) []string {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil || root == nil {
		return nil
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

	seen := make(map[string]struct{})
	codes := make([]string, 0)
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			continue
		}
		if !isTaskClaimable(m) {
			continue
		}
		code := firstNonEmpty(
			anyToString(m["code"]),
			anyToString(m["task_code"]),
			anyToString(m["taskCode"]),
			anyToString(m["id"]),
		)
		if code == "" {
			continue
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		codes = append(codes, code)
	}
	return codes
}

func isTaskClaimable(m map[string]any) bool {
	if claimed, ok := anyToBool(m["claimed"]); ok && claimed {
		return false
	}
	if received, ok := anyToBool(m["received"]); ok && received {
		return false
	}
	if canClaim, ok := anyToBool(m["can_claim"]); ok {
		return canClaim
	}
	if canClaim, ok := anyToBool(m["canClaim"]); ok {
		return canClaim
	}
	status := strings.ToLower(strings.TrimSpace(firstNonEmpty(
		anyToString(m["status"]),
		anyToString(m["state"]),
	)))
	switch status {
	case "claimable", "can_claim", "completed", "complete", "finished", "unclaimed", "ready_to_claim":
		return true
	default:
		return false
	}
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
	default:
		return ""
	}
}

func anyToInt(v any) (int, bool) {
	n, ok := anyToInt64(v)
	return int(n), ok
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

func truncateText(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func randomConversationID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("conv-%d", time.Now().UnixNano())
	}
	return "conv-" + hex.EncodeToString(b[:])
}
