package scheduler

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	maxHistoryRecords          = 200
	memAuthStateMaxAccounts    = 256
	memAuthStateMaxGenerations = 8
	memAuthStateTTL            = 24 * time.Hour
)

// AccountCounts summarizes discovered WorkBuddy accounts by region and enabled status.
type AccountCounts struct {
	Total    int `json:"total"`
	CN       int `json:"cn"`
	Global   int `json:"global"`
	Disabled int `json:"disabled"`
}

// StatusSnapshot reports current scheduler state, upcoming fire slots, and recent per-task runs.
type StatusSnapshot struct {
	Running                bool                   `json:"running"`
	SchedulerEnabled       bool                   `json:"scheduler_enabled"`
	ExperimentalEnabled    bool                   `json:"experimental_enabled"`
	RunningTasks           []TaskKind             `json:"running_tasks,omitempty"`
	NextRuns               map[TaskKind]time.Time `json:"next_runs"`
	LastRuns               map[TaskKind]RunRecord `json:"last_runs"`
	AccountCounts          AccountCounts          `json:"account_counts"`
	SessionRevokedAccounts int                    `json:"session_revoked_accounts"`
}

type accountRuntimeMeta struct {
	lastTaskAt     map[TaskKind]time.Time
	lastTaskStatus map[TaskKind]string
	growth         *AccountGrowthSnapshot
}

type accountMemAuthGen struct {
	consecutiveAuthFailures int
	revoked                 bool
	sessionRevokedAt        int64
	updatedAt               time.Time
}

type accountMemAuthBucket struct {
	gens      map[string]accountMemAuthGen
	updatedAt time.Time
}
type revocationChecker interface {
	IsSessionRevoked(cred authstore.Credential) bool
}

// CNRevocationBreaker abstracts the CN cascading revocation circuit breaker
// without coupling internal/scheduler to internal/executor.
type CNRevocationBreaker interface {
	IsOpen(reg region.Region) bool
	RecordRevocation(reg region.Region, uid string) bool
}

type cnBreakerRemainingProvider interface {
	RemainingPause(reg region.Region) time.Duration
}

type cnBreakerTimestampedRecorder interface {
	RecordRevocationAt(reg region.Region, uid string, observedAt time.Time) bool
}

type cachedAccountMeta struct {
	provider     string
	uid          string
	fileName     string
	runtimeEntry pluginapi.HostAuthFileEntry
}

// Scheduler orchestrates periodic and manual background tasks for WorkBuddy CN and Global accounts.
type Scheduler struct {
	authHost   hostclient.AuthHost
	httpClient hostclient.HTTPClient
	refresher  TokenRefresher
	balances   BalanceFetcher
	logger     hostclient.Logger

	mu                 sync.Mutex
	cfg                config.Config
	clock              func() time.Time
	sleepFn            func(context.Context, time.Duration) error
	checkinRetryDelays []time.Duration
	accountBaseGap     time.Duration
	randIntn           func(int) int
	errClassifier      RefreshErrorClassifier

	// Lifecycle coordination (zero-goroutine-leak drain).
	started            bool
	quiesced           bool
	shutDown           bool
	deferredStopCh     chan struct{}
	deferredStopClosed bool
	taskBaseCtx        context.Context
	taskBaseCancel     context.CancelFunc
	loopRunning        bool
	loopStopping       bool
	loopCancel         context.CancelFunc
	loopDone           chan struct{}
	reconfigCh         chan struct{}
	activeTasks        int
	tasksIdleCh        chan struct{}
	runningTasks       map[TaskKind]bool
	// runningAccountTasks tracks per-account single-account runs keyed by
	// accountKey + ":" + taskKind, so a manual account run does not overlap
	// with another run of the same kind on the same account.
	runningAccountTasks map[string]bool

	// Schedule tracking, caches, and bounded history.
	lastFired        map[TaskKind]map[string]struct{}
	lastRuns         map[TaskKind]RunRecord
	history          []RunRecord
	balanceCache     map[string]BalanceSnapshot
	balanceAttemptAt map[string]time.Time
	accountMeta      map[string]*accountRuntimeMeta
	accountCounts    AccountCounts
	runSeq           atomic.Uint64

	// Per-account lock registry serializing read-modify-write credential saves.
	acctLocksMu sync.Mutex
	acctLocks   map[string]*sync.Mutex

	// disableMu serializes the auto-disable threshold check + pool-empty guard
	// + credential persistence so concurrent tasks cannot race to empty a
	// provider/region pool.
	disableMu sync.Mutex

	// Daily per-account (uid → CST date YYYY-MM-DD) idempotency markers.
	rewardClaimed   map[string]string
	adoptTriedToday map[string]string

	// autoDisabledProbeAt is the per-account probe cooldown for keepalive
	// recovery of scheduler auto-disabled credentials (key → last attempt).
	autoDisabledProbeAt map[string]time.Time

	// Credential-wide quota exhaustion recovery. Populated by the executor's
	// quota observer and by balance snapshots; cleared after one successful
	// host.routing.reset_cooldown request or on the next CST day rollover.
	// Keyed by auth_index. quotaExhaustedByKey mirrors the same markers by
	// accountKey so balance observers (which only know the credential) can
	// resolve a credential to its auth_index.
	quotaExhausted      map[string]time.Time
	quotaExhaustedByKey map[string]time.Time
	quotaResetAttempt   map[string]int
	quotaResetDay       string
	quotaResetLastAt    map[string]time.Time
	// keyToAuthIndex maps accountKey → auth_index, learned from
	// enumerateAccounts / RecordBalance so recovery can resolve the host
	// auth_index without a full auth listing on the hot path.
	keyToAuthIndex map[string]string
	// keyDisabled records the last observed disabled state for an account key
	// (from enumerateAccounts), so balance-triggered recovery never acts on a
	// disabled credential.
	keyDisabled map[string]bool
	// authIDToIndex maps the credential identifiers CPA passes to executors
	// (auth.ID = credential file ID/name) to the runtime auth_index used by
	// host.routing.reset_cooldown. ExecutorRequest.AuthID is auth.ID, not
	// auth.Index, so 14018 markers must be translated through this map.
	authIDToIndex map[string]string
	// authMetaByIndex caches lightweight file/runtime metadata learned during
	// enumerateAccounts so external auth failure persistence can resolve a
	// loadedAccount without repeating AuthList on the hot path.
	authMetaByIndex map[string]cachedAccountMeta
	// memAuthState tracks bounded per-(accountKey, generationFP) auth failure
	// counts and confirmed session revocations in memory so default mode
	// (AutoDisableOnAuthRejected=false) never writes physical auth JSON.
	memAuthState map[string]*accountMemAuthBucket
	// sessionRevokedAccounts caches the last observed count of accounts with
	// confirmed session revocation (disk, memory, or refresher).
	sessionRevokedAccounts int
	// hostAuthDir records the CPA host AuthDir when observed via RPC so opt-in
	// host.auth.save paths can refuse blind writes to subdirectory auth files.
	hostAuthDir            string
	unsupportedResetLogged bool
	cnBreaker              CNRevocationBreaker
	reloginTracker         *authstore.ReloginTracker
	// inflightExternalAuth deduplicates concurrent RecordExternalAuthFailureAsync
	// dispatches keyed by accountKey + ":" + authErrorKind + ":" + generationKey.
	inflightExternalAuth map[string]struct{}

	// Independent CN desktop 5.13.x online session lifecycle loop state.
	sessionClient            SessionLifecycleClient
	sessionLoopRunning       bool
	sessionLoopStopping      bool
	sessionLoopCancel        context.CancelFunc
	sessionLoopDone          chan struct{}
	sessionReconfigCh        chan struct{}
	sessionHeartbeatInterval time.Duration
	sessionStartupDelay      time.Duration
	sessionStartupStagger    time.Duration
	sessionPollInterval      time.Duration
	sessionStates            map[string]*sessionAccountState
}

// New constructs a Scheduler with the given narrow host/domain dependencies and config.
func New(
	authHost hostclient.AuthHost,
	httpClient hostclient.HTTPClient,
	refresher TokenRefresher,
	balances BalanceFetcher,
	logger hostclient.Logger,
	cfg config.Config,
) *Scheduler {
	taskCtx, taskCancel := context.WithCancel(context.Background())
	delays := make([]time.Duration, len(defaultCheckinRetryDelays))
	copy(delays, defaultCheckinRetryDelays)

	return &Scheduler{
		authHost:                 authHost,
		httpClient:               httpClient,
		refresher:                refresher,
		balances:                 balances,
		logger:                   logger,
		cfg:                      cloneConfig(cfg),
		clock:                    time.Now,
		sleepFn:                  SleepWithContext,
		checkinRetryDelays:       delays,
		accountBaseGap:           0,
		randIntn:                 cryptoRandIntn,
		errClassifier:            RefreshErrorClassifierFunc(ClassifyRefreshError),
		deferredStopCh:           make(chan struct{}),
		taskBaseCtx:              taskCtx,
		taskBaseCancel:           taskCancel,
		reconfigCh:               make(chan struct{}, 1),
		runningTasks:             make(map[TaskKind]bool),
		runningAccountTasks:      make(map[string]bool),
		lastFired:                make(map[TaskKind]map[string]struct{}),
		lastRuns:                 make(map[TaskKind]RunRecord),
		history:                  make([]RunRecord, 0, 32),
		balanceCache:             make(map[string]BalanceSnapshot),
		balanceAttemptAt:         make(map[string]time.Time),
		accountMeta:              make(map[string]*accountRuntimeMeta),
		acctLocks:                make(map[string]*sync.Mutex),
		rewardClaimed:            make(map[string]string),
		adoptTriedToday:          make(map[string]string),
		autoDisabledProbeAt:      make(map[string]time.Time),
		quotaExhausted:           make(map[string]time.Time),
		quotaExhaustedByKey:      make(map[string]time.Time),
		quotaResetAttempt:        make(map[string]int),
		quotaResetLastAt:         make(map[string]time.Time),
		keyToAuthIndex:           make(map[string]string),
		keyDisabled:              make(map[string]bool),
		authIDToIndex:            make(map[string]string),
		authMetaByIndex:          make(map[string]cachedAccountMeta),
		memAuthState:             make(map[string]*accountMemAuthBucket),
		inflightExternalAuth:     make(map[string]struct{}),
		sessionReconfigCh:        make(chan struct{}, 1),
		sessionHeartbeatInterval: defaultSessionHeartbeatInterval,
		sessionStartupDelay:      defaultSessionStartupDelay,
		sessionStartupStagger:    defaultSessionStartupStagger,
		sessionPollInterval:      defaultSessionPollInterval,
		sessionStates:            make(map[string]*sessionAccountState),
	}
}

// SetCNRevocationBreaker attaches the shared CN cascading revocation circuit breaker.
func (s *Scheduler) SetCNRevocationBreaker(b CNRevocationBreaker) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cnBreaker = b
	s.mu.Unlock()
}

func (s *Scheduler) isCNBreakerOpen() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	b := s.cnBreaker
	s.mu.Unlock()
	return b != nil && b.IsOpen(region.RegionCN)
}

func (s *Scheduler) cnBreakerRemaining() time.Duration {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	b := s.cnBreaker
	s.mu.Unlock()
	if rp, ok := b.(cnBreakerRemainingProvider); ok && rp != nil {
		return rp.RemainingPause(region.RegionCN)
	}
	return 0
}

func (s *Scheduler) recordCNBreakerRevocationAt(reg region.Region, uid string, observedAt time.Time) {
	if s == nil || reg != region.RegionCN {
		return
	}
	s.mu.Lock()
	b := s.cnBreaker
	s.mu.Unlock()
	if b == nil {
		return
	}
	if tr, ok := b.(cnBreakerTimestampedRecorder); ok && tr != nil {
		tr.RecordRevocationAt(reg, uid, observedAt)
		return
	}
	b.RecordRevocation(reg, uid)
}

// SetReloginTracker attaches a shared tracker recording completed OAuth
// re-logins so delayed revocation persistence never overwrites newer tokens.
func (s *Scheduler) SetReloginTracker(t *authstore.ReloginTracker) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.reloginTracker = t
	s.mu.Unlock()
}

func (s *Scheduler) getReloginTracker() *authstore.ReloginTracker {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	t := s.reloginTracker
	s.mu.Unlock()
	return t
}

func (s *Scheduler) lockReloginAccount(reg region.Region, uid string) func() {
	t := s.getReloginTracker()
	if t == nil || !reg.Valid() || strings.TrimSpace(uid) == "" {
		return func() {}
	}
	return t.LockAccount(reg, uid)
}

func (s *Scheduler) hasNewerRelogin(reg region.Region, uid, staleGenKey string, observedAt time.Time) bool {
	t := s.getReloginTracker()
	return t != nil && t.HasNewerRelogin(reg, uid, staleGenKey, observedAt)
}

func (s *Scheduler) supersededWindowRemaining(reg region.Region, uid, staleGenKey string, at time.Time) (time.Duration, bool) {
	t := s.getReloginTracker()
	if t == nil {
		return 0, false
	}
	return t.SupersededRemaining(reg, uid, staleGenKey, at)
}

func (s *Scheduler) supersededWindow() time.Duration {
	t := s.getReloginTracker()
	if t == nil {
		return 0
	}
	return t.SupersededWindow()
}

func (s *Scheduler) ensureDeferredStopChLocked() <-chan struct{} {
	if s.deferredStopCh == nil {
		s.deferredStopCh = make(chan struct{})
		if s.quiesced || s.shutDown {
			close(s.deferredStopCh)
			s.deferredStopClosed = true
		}
	}
	return s.deferredStopCh
}

func (s *Scheduler) closeDeferredStopLocked() {
	if s.deferredStopCh == nil {
		s.deferredStopCh = make(chan struct{})
	}
	if !s.deferredStopClosed {
		close(s.deferredStopCh)
		s.deferredStopClosed = true
	}
}

// SetHostAuthDir records the resolved CPA AuthDir for opt-in write-path validation.
func (s *Scheduler) SetHostAuthDir(dir string) {
	if s == nil {
		return
	}
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return
	}
	s.mu.Lock()
	s.hostAuthDir = trimmed
	s.mu.Unlock()
}

func (s *Scheduler) getHostAuthDir() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	dir := s.hostAuthDir
	s.mu.Unlock()
	return dir
}

// authGenerationFingerprint returns the canonical generation key isolating
// in-memory auth failure and revocation state (bare "<sha256>" when RefreshToken
// is present, otherwise "at:<sha256>" for AT-only credentials).
func authGenerationFingerprint(cred authstore.Credential) string {
	return cred.SessionRevocationFingerprint()
}

func (s *Scheduler) nowLocked() time.Time {
	if s != nil && s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

func (s *Scheduler) pruneMemoryAuthStateLocked(now time.Time) {
	if len(s.memAuthState) == 0 {
		return
	}
	if now.IsZero() {
		now = s.nowLocked()
	}
	for acctKey, bucket := range s.memAuthState {
		if bucket == nil || len(bucket.gens) == 0 {
			delete(s.memAuthState, acctKey)
			continue
		}
		var latest time.Time
		for genFP, entry := range bucket.gens {
			if !entry.updatedAt.IsZero() && now.Sub(entry.updatedAt) >= memAuthStateTTL {
				delete(bucket.gens, genFP)
				continue
			}
			if entry.updatedAt.After(latest) {
				latest = entry.updatedAt
			}
		}
		if len(bucket.gens) == 0 {
			delete(s.memAuthState, acctKey)
			continue
		}
		if !latest.IsZero() {
			bucket.updatedAt = latest
		}
	}
	for len(s.memAuthState) > memAuthStateMaxAccounts {
		s.evictOldestMemAuthAccountLocked()
	}
}

func (s *Scheduler) evictOldestMemAuthAccountLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range s.memAuthState {
		var ts time.Time
		if b != nil {
			ts = b.updatedAt
		}
		if first || ts.Before(oldestTime) || (ts.Equal(oldestTime) && k < oldestKey) {
			first = false
			oldestKey = k
			oldestTime = ts
		}
	}
	if !first {
		delete(s.memAuthState, oldestKey)
	}
}

func evictOldestMemAuthGenLocked(bucket *accountMemAuthBucket) {
	if bucket == nil || len(bucket.gens) == 0 {
		return
	}
	var oldestFP string
	var oldestTime time.Time
	first := true
	for fp, entry := range bucket.gens {
		if first || entry.updatedAt.Before(oldestTime) || (entry.updatedAt.Equal(oldestTime) && fp < oldestFP) {
			first = false
			oldestFP = fp
			oldestTime = entry.updatedAt
		}
	}
	if !first {
		delete(bucket.gens, oldestFP)
	}
}

func (s *Scheduler) recordMemoryAuthFailure(acctKey, genFP string, baseDiskFailures int, kind RefreshErrorKind, now time.Time) accountMemAuthGen {
	acctKey = strings.TrimSpace(acctKey)
	genFP = strings.ToLower(strings.TrimSpace(genFP))
	if s == nil || acctKey == "" || genFP == "" {
		return accountMemAuthGen{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.IsZero() {
		now = s.nowLocked()
	}
	if s.memAuthState == nil {
		s.memAuthState = make(map[string]*accountMemAuthBucket)
	}
	s.pruneMemoryAuthStateLocked(now)

	bucket, exists := s.memAuthState[acctKey]
	if !exists || bucket == nil {
		for len(s.memAuthState) >= memAuthStateMaxAccounts {
			s.evictOldestMemAuthAccountLocked()
		}
		bucket = &accountMemAuthBucket{
			gens:      make(map[string]accountMemAuthGen),
			updatedAt: now,
		}
		s.memAuthState[acctKey] = bucket
	}

	st, genExists := bucket.gens[genFP]
	if !genExists {
		for len(bucket.gens) >= memAuthStateMaxGenerations {
			evictOldestMemAuthGenLocked(bucket)
		}
	}
	if st.consecutiveAuthFailures < baseDiskFailures {
		st.consecutiveAuthFailures = baseDiskFailures
	}
	st.consecutiveAuthFailures++
	if kind == RefreshErrorSessionDead {
		st.revoked = true
		st.sessionRevokedAt = now.Unix()
	}
	st.updatedAt = now
	bucket.gens[genFP] = st
	bucket.updatedAt = now
	return st
}

func (s *Scheduler) clearMemoryAuthState(acctKey string) {
	if s == nil || strings.TrimSpace(acctKey) == "" {
		return
	}
	s.mu.Lock()
	delete(s.memAuthState, acctKey)
	s.mu.Unlock()
}

func (s *Scheduler) lookupMemoryAuthStateLocked(acctKey, genFP string, now time.Time) (accountMemAuthGen, bool) {
	acctKey = strings.TrimSpace(acctKey)
	genFP = strings.ToLower(strings.TrimSpace(genFP))
	if s == nil || acctKey == "" || genFP == "" {
		return accountMemAuthGen{}, false
	}
	bucket := s.memAuthState[acctKey]
	if bucket == nil {
		return accountMemAuthGen{}, false
	}
	st, ok := bucket.gens[genFP]
	if !ok {
		return accountMemAuthGen{}, false
	}
	if now.IsZero() {
		now = s.nowLocked()
	}
	if !st.updatedAt.IsZero() && now.Sub(st.updatedAt) >= memAuthStateTTL {
		delete(bucket.gens, genFP)
		if len(bucket.gens) == 0 {
			delete(s.memAuthState, acctKey)
		}
		return accountMemAuthGen{}, false
	}
	return st, true
}

func (s *Scheduler) isRevokedInMemoryLocked(acctKey string, cred authstore.Credential, now time.Time) bool {
	genFP := authGenerationFingerprint(cred)
	st, ok := s.lookupMemoryAuthStateLocked(acctKey, genFP, now)
	return ok && st.revoked
}

func (s *Scheduler) isRevokedInMemory(acctKey string, cred authstore.Credential) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	revoked := s.isRevokedInMemoryLocked(acctKey, cred, s.nowLocked())
	s.mu.Unlock()
	return revoked
}

func (s *Scheduler) isSessionRevoked(acctKey string, cred authstore.Credential) bool {
	if cred.IsRevokedForCurrentRT() {
		return true
	}
	if s == nil {
		return false
	}
	if s.isRevokedInMemory(acctKey, cred) {
		return true
	}
	if rc, ok := s.refresher.(revocationChecker); ok && rc != nil && rc.IsSessionRevoked(cred) {
		return true
	}
	return false
}

// IsSessionRevoked reports whether cred is confirmed session-revoked on disk,
// in scheduler memory, or in the attached token refresher.
func (s *Scheduler) IsSessionRevoked(cred authstore.Credential) bool {
	if cred.IsRevokedForCurrentRT() {
		return true
	}
	if s == nil {
		return false
	}
	return s.isSessionRevoked(accountKey(cred, ""), cred)
}

// RecordExternalAuthFailureAsync persists an external executor/oauth auth
// failure asynchronously under scheduler lifecycle tracking with a 3-second
// detached timeout so request error responses are never blocked.
// observedAt is captured synchronously at failure observation time so delayed
// persistence still detects any re-login completed after observation.
func (s *Scheduler) RecordExternalAuthFailureAsync(
	ctx context.Context,
	authID string,
	cred authstore.Credential,
	cls authstore.Auth401Classification,
	httpStatus int,
	observedAt time.Time,
) {
	if s == nil {
		return
	}
	if cls.Kind != authstore.Auth401SessionRevoked && cls.Kind != authstore.Auth401TokenRejected {
		return
	}
	if observedAt.IsZero() {
		observedAt = s.now()
	}
	dedupKey := accountKey(cred, authID) + ":" + string(cls.Kind) + ":" + cred.GenerationKey()
	s.mu.Lock()
	if s.shutDown {
		s.mu.Unlock()
		return
	}
	if s.inflightExternalAuth == nil {
		s.inflightExternalAuth = make(map[string]struct{})
	}
	if _, active := s.inflightExternalAuth[dedupKey]; active {
		s.mu.Unlock()
		return
	}
	s.inflightExternalAuth[dedupKey] = struct{}{}
	baseCtx := s.taskBaseCtx
	deferredStopCh := s.ensureDeferredStopChLocked()
	s.beginActiveTaskLocked()
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.inflightExternalAuth, dedupKey)
			s.endActiveTaskLocked()
			s.mu.Unlock()
		}()
		parent := ctx
		if parent == nil {
			parent = context.Background()
		}
		detached := context.WithoutCancel(parent)

		runOnce := func(obsAt time.Time) bool {
			runCtx, cancel := context.WithTimeout(detached, 3*time.Second)
			defer cancel()
			if baseCtx != nil {
				stop := context.AfterFunc(baseCtx, cancel)
				defer stop()
			}
			return s.recordExternalAuthFailureInternal(runCtx, authID, cred, cls, httpStatus, obsAt)
		}

		persisted := runOnce(observedAt)
		if persisted || cls.Kind != authstore.Auth401SessionRevoked {
			return
		}

		// Confirmed revocation did not persist for cred on attempt 1 (either
		// deferred by errAbortedByNewerRelogin or skipped because a cold-cache
		// read observed a transient newer generation that CPA may still roll
		// back, e.g. object-store/DB upload failure). Whenever cred itself is
		// still inside an active PollLogin superseded commit window, hold
		// dedupKey across a single bounded wait until window expiry, then
		// re-verify disk state once with a fresh AT/RT guard.
		rem, pending := s.supersededWindowRemaining(cred.RegionEnum(), cred.UID, cred.GenerationKey(), observedAt)
		if !pending {
			return
		}

		margin := 50 * time.Millisecond
		if win := s.supersededWindow(); win > 0 && win < 200*time.Millisecond {
			margin = 10 * time.Millisecond
		}

		expAt := observedAt.Add(rem)
		wait := rem + margin
		if now := s.now(); now.After(observedAt) {
			if now.After(expAt) {
				wait = 0
			} else {
				wait = expAt.Sub(now) + margin
			}
		}

		if wait > 0 {
			timer := time.NewTimer(wait)
			var baseDone <-chan struct{}
			if baseCtx != nil {
				baseDone = baseCtx.Done()
			}
			select {
			case <-timer.C:
			case <-deferredStopCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			case <-baseDone:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
		}

		select {
		case <-deferredStopCh:
			return
		default:
		}
		if baseCtx != nil && baseCtx.Err() != nil {
			return
		}

		retryObservedAt := s.now()
		if minRetryAt := expAt.Add(margin); retryObservedAt.Before(minRetryAt) {
			retryObservedAt = minRetryAt
		}
		_ = runOnce(retryObservedAt)
	}()
}

// quotaResetMaxAttemptsPerDay bounds how many host.routing.reset_cooldown
// attempts are made for one credential between CST day rollovers.
const quotaResetMaxAttemptsPerDay = 3

// quotaResetRetryBackoff is the minimum delay between two failed
// host.routing.reset_cooldown attempts for the same credential, preventing a
// tight retry loop. A real credit recovery (0 → >0) is never delayed by this:
// it only applies after a ResetCooldown call returns an error.
const quotaResetRetryBackoff = 5 * time.Minute

// MarkQuotaExhausted records that a credential hit credential-wide quota
// exhaustion (upstream PHX code 14018) at the scheduler clock time. Marking is
// idempotent: while a credential remains marked, repeated 14018 observations
// do not extend the recovery timer or reset the day's attempt budget.
func (s *Scheduler) MarkQuotaExhausted(authID string) {
	if s == nil {
		return
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	now := s.now()
	day := cstDay(now)
	s.mu.Lock()
	s.ensureQuotaMapsLocked()
	s.rollQuotaBudgetLocked(day)
	// The executor passes ExecutorRequest.AuthID, which CPA sets to auth.ID
	// (the credential record ID / file name), NOT auth.Index. Translate it to
	// the runtime auth_index so recovery can hand the right index to
	// host.routing.reset_cooldown. Fall back to storing the raw identifier when
	// no mapping is known yet.
	authIndex := s.resolveAuthIndexLocked(authID)
	if _, ok := s.quotaExhausted[authIndex]; !ok {
		s.quotaExhausted[authIndex] = now
	}
	// Mirror by accountKey when the auth_index ↔ accountKey mapping is known,
	// so a subsequent balance recovery can find this marker from the credential
	// alone.
	for key, idx := range s.keyToAuthIndex {
		if idx != authIndex {
			continue
		}
		if _, ok := s.quotaExhaustedByKey[key]; !ok {
			s.quotaExhaustedByKey[key] = now
		}
		break
	}
	s.mu.Unlock()
}

// resolveAuthIndexLocked maps any credential identifier CPA may pass
// (auth.ID / file name / auth_index) to the runtime auth_index. Must be called
// with s.mu held.
func (s *Scheduler) resolveAuthIndexLocked(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if idx, ok := s.authIDToIndex[id]; ok && idx != "" {
		return idx
	}
	for _, idx := range s.keyToAuthIndex {
		if idx == id {
			return id
		}
	}
	return id
}

// ClearQuotaExhausted removes a credential from quota-exhaustion recovery
// (called after a successful reset_cooldown request or when quota is
// replenished). The day's attempt budget is kept until the next CST day.
func (s *Scheduler) ClearQuotaExhausted(authIndex string) {
	if s == nil {
		return
	}
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return
	}
	s.mu.Lock()
	delete(s.quotaExhausted, authIndex)
	for key, idx := range s.keyToAuthIndex {
		if idx == authIndex {
			delete(s.quotaExhaustedByKey, key)
		}
	}
	s.mu.Unlock()
}

func (s *Scheduler) ensureQuotaMapsLocked() {
	if s.quotaExhausted == nil {
		s.quotaExhausted = make(map[string]time.Time)
	}
	if s.quotaExhaustedByKey == nil {
		s.quotaExhaustedByKey = make(map[string]time.Time)
	}
	if s.quotaResetAttempt == nil {
		s.quotaResetAttempt = make(map[string]int)
	}
	if s.quotaResetLastAt == nil {
		s.quotaResetLastAt = make(map[string]time.Time)
	}
}

func (s *Scheduler) rollQuotaBudgetLocked(day string) {
	if s.quotaResetDay != day {
		// New CST day: start a fresh recovery budget.
		s.quotaResetDay = day
		s.quotaResetAttempt = make(map[string]int)
	}
}

// quotaExhaustedAtLocked reports whether authIndex is currently marked
// quota-exhausted and, if so, when the marker was first recorded.
func (s *Scheduler) quotaExhaustedAtLocked(authIndex string) (time.Time, bool) {
	if t, ok := s.quotaExhausted[authIndex]; ok {
		return t, true
	}
	for key, idx := range s.keyToAuthIndex {
		if idx == authIndex {
			if t, ok := s.quotaExhaustedByKey[key]; ok {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// quotaExhaustedAtByKeyLocked reports whether accountKey is currently marked
// quota-exhausted and, if so, when the marker was first recorded.
func (s *Scheduler) quotaExhaustedAtByKeyLocked(key string) (time.Time, bool) {
	if t, ok := s.quotaExhaustedByKey[key]; ok {
		return t, true
	}
	if idx := s.keyToAuthIndex[key]; idx != "" {
		if t, ok := s.quotaExhausted[idx]; ok {
			return t, true
		}
	}
	return time.Time{}, false
}

// markQuotaExhaustedByKey records quota exhaustion for an account key (used
// when a balance snapshot observes zero remaining credit on an enabled
// account). Marking is idempotent and also mirrors to the resolved auth_index.
func (s *Scheduler) markQuotaExhaustedByKey(key string) {
	if s == nil || key == "" {
		return
	}
	now := s.now()
	day := cstDay(now)
	s.mu.Lock()
	s.ensureQuotaMapsLocked()
	s.rollQuotaBudgetLocked(day)
	if _, ok := s.quotaExhaustedByKey[key]; !ok {
		s.quotaExhaustedByKey[key] = now
	}
	if idx := s.keyToAuthIndex[key]; idx != "" {
		if _, ok := s.quotaExhausted[idx]; !ok {
			s.quotaExhausted[idx] = now
		}
	}
	s.mu.Unlock()
}

// resolveAuthIndexForAccount resolves the host auth_index for key. The mapping
// is learned from enumerateAccounts / RecordBalance; when it is missing (for
// example a quota observer that fired before any account enumeration), it
// performs one host.auth.list lookup.
func (s *Scheduler) resolveAuthIndexForAccount(ctx context.Context, key string) (string, error) {
	if s == nil || key == "" {
		return "", nil
	}
	s.mu.Lock()
	idx := s.keyToAuthIndex[key]
	s.mu.Unlock()
	if idx != "" {
		return idx, nil
	}
	if s.authHost == nil {
		return "", nil
	}
	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		return "", err
	}
	for _, acct := range accounts {
		if acct.Key == key {
			s.mu.Lock()
			idx = s.keyToAuthIndex[key]
			s.mu.Unlock()
			return idx, nil
		}
	}
	return "", nil
}

// maybeRecoverQuotaExhausted triggers host.routing.reset_cooldown only when
// all of the following hold:
//   - the credential is enabled (not disabled by the user or by auto-disable);
//   - it was previously marked quota-exhausted (14018 or a zero-credit balance);
//   - a fresh balance snapshot now reports credit recovery (Remaining > 0 or
//     Unlimited), passed through recovered;
//   - the daily attempt budget is not spent, and either no prior attempt
//     failed within quotaResetRetryBackoff.
//
// It is a no-op when the host client does not expose ResetCooldown.
func (s *Scheduler) maybeRecoverQuotaExhausted(ctx context.Context, authIndex string, disabled, recovered bool) {
	if s == nil || s.authHost == nil {
		return
	}
	if disabled || !recovered {
		return
	}
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return
	}
	// Check the host capability before touching any budget or state: hosts
	// that do not implement ResetCooldown must not burn attempts or start a
	// retry backoff.
	resetter, ok := s.authHost.(interface {
		ResetCooldown(context.Context, string) (*pluginapi.HostRoutingResetCooldownResponse, error)
	})
	if !ok {
		s.ClearQuotaExhausted(authIndex)
		return
	}
	// If a previous call already latched that this CPA host does not implement
	// reset_cooldown, do not burn attempt budget or spam "requested" logs.
	if u, ok := s.authHost.(interface{ ResetCooldownUnsupported() bool }); ok && u.ResetCooldownUnsupported() {
		s.ClearQuotaExhausted(authIndex)
		return
	}

	now := s.now()
	day := cstDay(now)
	s.mu.Lock()
	s.ensureQuotaMapsLocked()
	s.rollQuotaBudgetLocked(day)
	if _, marked := s.quotaExhaustedAtLocked(authIndex); !marked {
		s.mu.Unlock()
		return
	}
	attempts := s.quotaResetAttempt[authIndex]
	if attempts >= quotaResetMaxAttemptsPerDay {
		s.mu.Unlock()
		return
	}
	if last, ok := s.quotaResetLastAt[authIndex]; ok && now.Before(last.Add(quotaResetRetryBackoff)) {
		s.mu.Unlock()
		return
	}
	s.quotaResetAttempt[authIndex] = attempts + 1
	s.mu.Unlock()

	resp, err := resetter.ResetCooldown(ctx, authIndex)
	if err != nil {
		// Keep the marker and start the retry backoff: a later recovery pass
		// may succeed once the host is healthy again.
		s.mu.Lock()
		s.quotaResetLastAt[authIndex] = now
		s.mu.Unlock()
		s.log(ctx, "warn", "scheduler quota reset_cooldown attempt failed", map[string]any{
			"auth_index": authIndex,
			"attempt":    attempts + 1,
			"error":      err.Error(),
		})
		return
	}
	// Successful reset: clear both the marker and the failed-attempt backoff so
	// a fresh exhaustion + recovery cycle is never suppressed by a prior success.
	s.mu.Lock()
	delete(s.quotaResetLastAt, authIndex)
	s.mu.Unlock()
	// Older CPA hosts silently no-op ResetCooldown (returning nil, nil). The
	// host client latches that state; surface a one-time diagnostic through the
	// scheduler's logger since the client's own logger is usually unset in
	// production, and treat the no-op as a non-reset (no "requested" log).
	if u, ok := s.authHost.(interface{ ResetCooldownUnsupported() bool }); ok && u.ResetCooldownUnsupported() {
		s.logUnsupportedResetCooldownOnce(ctx, authIndex)
		s.ClearQuotaExhausted(authIndex)
		return
	}
	models := 0
	if resp != nil {
		models = len(resp.Models)
	}
	s.log(ctx, "info", "scheduler quota reset_cooldown requested", map[string]any{
		"auth_index": authIndex,
		"attempt":    attempts + 1,
		"models":     models,
	})
	s.ClearQuotaExhausted(authIndex)
}

// logUnsupportedResetCooldownOnce emits a single warning when the CPA host does
// not implement host.routing.reset_cooldown.
func (s *Scheduler) logUnsupportedResetCooldownOnce(ctx context.Context, authIndex string) {
	s.mu.Lock()
	already := s.unsupportedResetLogged
	s.unsupportedResetLogged = true
	s.mu.Unlock()
	if already {
		return
	}
	s.log(ctx, "warn", "host.routing.reset_cooldown unsupported by this CPA host; continuing without cooldown reset", map[string]any{
		"auth_index": authIndex,
	})
}

// QuotaExhaustedIndices returns a snapshot of credential auth indices currently
// tracked in quota-exhaustion recovery (for diagnostics/tests).
func (s *Scheduler) QuotaExhaustedIndices() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.quotaExhausted))
	for idx := range s.quotaExhausted {
		out = append(out, idx)
	}
	sort.Strings(out)
	return out
}

// --- Test & runtime injection hooks ---

// SetClock replaces the clock source used for scheduling and timestamps.
func (s *Scheduler) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.clock = time.Now
		return
	}
	s.clock = fn
}

// SetSleepFunc replaces the context-aware sleep helper used for retries and per-account pacing.
func (s *Scheduler) SetSleepFunc(fn func(context.Context, time.Duration) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.sleepFn = SleepWithContext
		return
	}
	s.sleepFn = fn
}

// SetCheckinRetryDelays overrides the retry backoff schedule for CN daily check-in throttling.
func (s *Scheduler) SetCheckinRetryDelays(delays []time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]time.Duration, len(delays))
	copy(cp, delays)
	s.checkinRetryDelays = cp
}

// SetAccountBaseGap configures the fixed base gap added to scheduled per-account stagger delays.
func (s *Scheduler) SetAccountBaseGap(gap time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gap < 0 {
		gap = 0
	}
	s.accountBaseGap = gap
}

// SetRandIntn replaces the RNG function used for per-account stagger jitter.
func (s *Scheduler) SetRandIntn(fn func(int) int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.randIntn = cryptoRandIntn
		return
	}
	s.randIntn = fn
}

// SetRefreshErrorClassifier replaces the refresh error classifier.
func (s *Scheduler) SetRefreshErrorClassifier(c RefreshErrorClassifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == nil {
		s.errClassifier = RefreshErrorClassifierFunc(ClassifyRefreshError)
		return
	}
	s.errClassifier = c
}

// --- Lifecycle ---

// Start activates the background scheduler loop (if SchedulerEnabled is true)
// and the independent CN desktop session lifecycle loop (if configured).
// Calling Start multiple times is idempotent.
func (s *Scheduler) Start() {
	for {
		s.mu.Lock()
		if s.shutDown || s.quiesced {
			s.mu.Unlock()
			return
		}
		s.started = true
		if s.cfg.SchedulerEnabled {
			if s.loopRunning && s.loopStopping {
				done := s.loopDone
				s.mu.Unlock()
				<-done
				continue
			}
			if !s.loopRunning {
				s.startLoopLocked()
			}
		}
		s.mu.Unlock()
		break
	}
	s.syncSessionLoop()
}

// Reconfigure atomically applies a new configuration.
// If SchedulerEnabled is toggled off, the background loop stops cleanly.
// If SchedulerEnabled is toggled on after Start, the background loop starts cleanly.
// If the loop is already running, it wakes immediately to recompute next fire times.
func (s *Scheduler) Reconfigure(cfg config.Config) {
	s.mu.Lock()
	s.cfg = cloneConfig(cfg)
	if s.shutDown || s.quiesced {
		s.mu.Unlock()
		return
	}

	if !s.cfg.SchedulerEnabled {
		var done chan struct{}
		if s.loopRunning {
			s.loopStopping = true
			s.loopCancel()
			done = s.loopDone
		}
		s.mu.Unlock()
		if done != nil {
			<-done
		}
		s.syncSessionLoop()
		return
	}

	for {
		if s.shutDown || s.quiesced || !s.cfg.SchedulerEnabled {
			s.mu.Unlock()
			break
		}
		if s.loopRunning && s.loopStopping {
			done := s.loopDone
			s.mu.Unlock()
			<-done
			s.mu.Lock()
			continue
		}
		if s.started && !s.loopRunning {
			s.startLoopLocked()
			s.mu.Unlock()
			break
		}
		if s.loopRunning {
			s.signalReconfigLocked()
		}
		s.mu.Unlock()
		break
	}
	s.syncSessionLoop()
}

// Quiesce stops scheduling new task runs and waits for the loop and all currently
// in-flight task runs to complete, bounded by ctx.
func (s *Scheduler) Quiesce(ctx context.Context) error {
	s.mu.Lock()
	s.quiesced = true
	s.closeDeferredStopLocked()
	var loopDone, sessDone chan struct{}
	if s.loopRunning {
		s.loopStopping = true
		s.loopCancel()
		loopDone = s.loopDone
	}
	if s.sessionLoopRunning {
		s.sessionLoopStopping = true
		s.sessionLoopCancel()
		sessDone = s.sessionLoopDone
	}
	s.mu.Unlock()

	if err := waitChannel(ctx, loopDone); err != nil {
		return err
	}
	if err := waitChannel(ctx, sessDone); err != nil {
		return err
	}
	return s.waitTasksIdle(ctx)
}

// Shutdown cancels the lifecycle context for all running tasks, stops the scheduler loop,
// and waits for every goroutine owned by the scheduler to exit.
func (s *Scheduler) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.shutDown = true
	s.quiesced = true
	s.closeDeferredStopLocked()
	var loopDone, sessDone chan struct{}
	if s.loopRunning {
		s.loopStopping = true
		s.loopCancel()
		loopDone = s.loopDone
	}
	if s.sessionLoopRunning {
		s.sessionLoopStopping = true
		s.sessionLoopCancel()
		sessDone = s.sessionLoopDone
	}
	cancelTasks := s.taskBaseCancel
	s.mu.Unlock()

	if cancelTasks != nil {
		cancelTasks()
	}

	if err := waitChannel(ctx, loopDone); err != nil {
		return err
	}
	if err := waitChannel(ctx, sessDone); err != nil {
		return err
	}
	return s.waitTasksIdle(ctx)
}

func (s *Scheduler) startLoopLocked() {
	loopCtx, loopCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.loopRunning = true
	s.loopStopping = false
	s.loopCancel = loopCancel
	s.loopDone = done
	// Drain any stale reconfigure notification before starting.
	select {
	case <-s.reconfigCh:
	default:
	}
	go s.runLoop(loopCtx, done)
}

func (s *Scheduler) signalReconfigLocked() {
	select {
	case s.reconfigCh <- struct{}{}:
	default:
	}
}

func (s *Scheduler) waitTasksIdle(ctx context.Context) error {
	for {
		s.mu.Lock()
		ch := s.tasksIdleCh
		idle := s.activeTasks == 0
		s.mu.Unlock()
		if idle || ch == nil {
			return nil
		}
		if err := waitChannel(ctx, ch); err != nil {
			return err
		}
	}
}

func waitChannel(ctx context.Context, ch <-chan struct{}) error {
	if ch == nil {
		return nil
	}
	if ctx == nil {
		<-ch
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// --- Background loop ---

type scheduledCandidate struct {
	kind    TaskKind
	fireAt  time.Time
	slotKey string
}

func (s *Scheduler) runLoop(loopCtx context.Context, done chan struct{}) {
	defer func() {
		s.mu.Lock()
		if s.loopDone == done {
			s.loopRunning = false
			s.loopStopping = false
			s.loopCancel = nil
			s.loopDone = nil
		}
		s.mu.Unlock()
		close(done)
	}()

	for {
		if loopCtx.Err() != nil {
			return
		}

		now := s.now()
		s.mu.Lock()
		cfg := cloneConfig(s.cfg)
		if !cfg.SchedulerEnabled || s.quiesced || s.shutDown {
			s.mu.Unlock()
			return
		}
		s.pruneLastFiredLocked(now)
		candidates := s.computeCandidatesLocked(cfg, now)
		s.mu.Unlock()

		if len(candidates) == 0 {
			select {
			case <-loopCtx.Done():
				return
			case <-s.reconfigCh:
				continue
			}
		}

		earliest := candidates[0].fireAt
		for _, c := range candidates[1:] {
			if c.fireAt.Before(earliest) {
				earliest = c.fireAt
			}
		}

		wait := earliest.Sub(now)
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-loopCtx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			case <-s.reconfigCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				continue
			case <-timer.C:
			}
		}

		// Re-check loopCtx and current config at wake time before dispatching.
		if loopCtx.Err() != nil {
			return
		}

		wakeNow := s.now()
		s.mu.Lock()
		cfg = cloneConfig(s.cfg)
		if !cfg.SchedulerEnabled || s.quiesced || s.shutDown {
			s.mu.Unlock()
			return
		}
		due := s.dueCandidatesLocked(cfg, wakeNow)
		var busySkipped []scheduledCandidate
		for _, item := range due {
			s.markFiredLocked(item.kind, item.slotKey)
			if s.runningTasks[item.kind] {
				busySkipped = append(busySkipped, item)
				continue
			}
			s.acquireTaskLocked(item.kind)
			taskCfg := cloneConfig(cfg)
			taskKind := item.kind
			taskSlot := item.slotKey
			taskBaseCtx := s.taskBaseCtx
			go func() {
				defer s.releaseTask(taskKind)
				accounts, err := s.enumerateAccounts(taskBaseCtx)
				s.finishTask(taskBaseCtx, taskCfg, taskKind, true, taskSlot, accounts, err)
			}()
		}
		s.mu.Unlock()
		for _, item := range busySkipped {
			s.log(context.Background(), "info", "skipping scheduled task because previous run is still active", map[string]any{
				"task":     string(item.kind),
				"slot_key": item.slotKey,
			})
		}
	}
}

func (s *Scheduler) computeCandidatesLocked(cfg config.Config, now time.Time) []scheduledCandidate {
	type taskSpec struct {
		kind    TaskKind
		enabled bool
		hours   []int
	}
	specs := []taskSpec{
		{TaskCheckin, cfg.CheckinEnabled, cfg.CheckinHours},
		{TaskKeepalive, cfg.KeepaliveEnabled, cfg.KeepaliveHours},
		{TaskActivity, cfg.ActivityEnabled, cfg.ActivityHours},
		{TaskTravel, cfg.TravelEnabled, cfg.TravelHours},
		// Experimental tasks are strictly gated by ExperimentalActivityTasksEnabled.
		{TaskExperimental, cfg.ExperimentalActivityTasksEnabled, cfg.ExperimentalHours},
	}

	out := make([]scheduledCandidate, 0, len(specs))
	for _, spec := range specs {
		if !spec.enabled {
			continue
		}
		fireAt, key, ok := NextScheduledFire(
			now,
			cfg.RandomDelaySeed,
			spec.hours,
			spec.kind,
			cfg.RandomDelayMinutes,
			s.lastFired[spec.kind],
		)
		if !ok {
			continue
		}
		out = append(out, scheduledCandidate{
			kind:    spec.kind,
			fireAt:  fireAt,
			slotKey: key,
		})
	}
	return out
}

func (s *Scheduler) dueCandidatesLocked(cfg config.Config, now time.Time) []scheduledCandidate {
	candidates := s.computeCandidatesLocked(cfg, now)
	due := make([]scheduledCandidate, 0, len(candidates))
	for _, c := range candidates {
		if !c.fireAt.After(now) {
			due = append(due, c)
		}
	}
	return due
}

func (s *Scheduler) markFiredLocked(kind TaskKind, slotKey string) {
	if s.lastFired[kind] == nil {
		s.lastFired[kind] = make(map[string]struct{})
	}
	s.lastFired[kind][slotKey] = struct{}{}
}

func (s *Scheduler) pruneLastFiredLocked(now time.Time) {
	cutoff := now.AddDate(0, 0, -2).Format("2006-01-02")
	for _, slots := range s.lastFired {
		for key := range slots {
			if len(key) >= 10 && key[:10] < cutoff {
				delete(slots, key)
			}
		}
	}
}

// --- Manual trigger & task execution ---

// TriggerNow runs kind immediately as a manual (non-staggered) execution.
// Returns ErrExperimentalDisabled if kind is TaskExperimental and experimental tasks are disabled.
// Returns ErrTaskBusy if an execution of kind is already in flight.
func (s *Scheduler) TriggerNow(ctx context.Context, kind TaskKind) (RunRecord, error) {
	if !ValidTaskKind(kind) {
		return RunRecord{}, fmt.Errorf("%w: %q", ErrUnknownTask, string(kind))
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.shutDown || s.quiesced {
		s.mu.Unlock()
		return RunRecord{}, ErrSchedulerStopped
	}
	cfg := cloneConfig(s.cfg)
	if kind == TaskExperimental && !cfg.ExperimentalActivityTasksEnabled {
		s.mu.Unlock()
		return RunRecord{}, ErrExperimentalDisabled
	}
	if s.runningTasks[kind] {
		s.mu.Unlock()
		return RunRecord{}, fmt.Errorf("%w: %s", ErrTaskBusy, string(kind))
	}
	s.acquireTaskLocked(kind)
	taskBaseCtx := s.taskBaseCtx
	s.mu.Unlock()

	defer s.releaseTask(kind)

	runCtx, cancel := context.WithCancel(ctx)
	stopCancelBridge := context.AfterFunc(taskBaseCtx, cancel)
	defer func() {
		stopCancelBridge()
		cancel()
	}()

	rec := s.executeTask(runCtx, cfg, kind, false, "")
	if runCtx.Err() != nil && rec.Error == "" {
		return rec, runCtx.Err()
	}
	return rec, nil
}

// SetAccountSkipTasks persists the per-account skip_tasks toggle and returns the
// refreshed account snapshot. It never touches Global-only or runtime-only
// credentials: an unknown auth_index yields ErrAccountNotFound, and a credential
// without a writable file yields ErrAccountReadOnly.
func (s *Scheduler) SetAccountSkipTasks(ctx context.Context, authIndex string, skipTasks bool) (AccountSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return AccountSnapshot{}, ErrAccountNotFound
	}
	if s == nil {
		return AccountSnapshot{}, ErrAccountNotFound
	}
	s.mu.Lock()
	stopped := s.shutDown || s.quiesced
	s.mu.Unlock()
	if stopped {
		return AccountSnapshot{}, ErrSchedulerStopped
	}
	if s.authHost == nil {
		return AccountSnapshot{}, ErrAccountNotFound
	}

	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		return AccountSnapshot{}, err
	}
	acct, found := findAccountByAuthIndex(accounts, authIndex)
	if !found {
		// The account may be listed but never enumerated: a runtime-only entry
		// has no AuthGet payload, and a listed WorkBuddy credential whose
		// payload is missing or unparseable cannot be persisted to, so both are
		// read-only rather than missing.
		entries, listErr := s.authHost.AuthList(ctx)
		if listErr != nil {
			return AccountSnapshot{}, fmt.Errorf("list host auth files: %w", listErr)
		}
		for _, entry := range entries {
			if entryAuthIndex(entry) != authIndex {
				continue
			}
			if _, ok := isWorkBuddyEntry(entry); !ok {
				break
			}
			if entry.RuntimeOnly {
				return AccountSnapshot{}, ErrAccountReadOnly
			}
			resp, getErr := s.authHost.AuthGet(ctx, authIndex)
			if getErr != nil {
				if ctx.Err() != nil {
					return AccountSnapshot{}, ctx.Err()
				}
				return AccountSnapshot{}, ErrAccountReadOnly
			}
			if len(bytes.TrimSpace(resp.JSON)) == 0 {
				return AccountSnapshot{}, ErrAccountReadOnly
			}
			_, handled, parseErr := authstore.Parse(resp.JSON, firstNonEmpty(entry.Provider, entry.Type))
			if parseErr != nil || !handled {
				return AccountSnapshot{}, ErrAccountReadOnly
			}
			break
		}
		return AccountSnapshot{}, ErrAccountNotFound
	}
	if acct.RuntimeEntry.RuntimeOnly {
		return AccountSnapshot{}, ErrAccountReadOnly
	}

	unlock := s.lockAccount(firstNonEmpty(acct.AuthIndex, acct.FileName, acct.Key))
	resp, err := s.authHost.AuthGet(ctx, acct.AuthIndex)
	if err != nil {
		unlock()
		if ctx.Err() != nil {
			return AccountSnapshot{}, ctx.Err()
		}
		return AccountSnapshot{}, ErrAccountNotFound
	}
	if len(bytes.TrimSpace(resp.JSON)) == 0 {
		// Runtime-only credential: no persisted JSON payload to edit.
		unlock()
		return AccountSnapshot{}, ErrAccountReadOnly
	}
	cred, handled, parseErr := authstore.Parse(resp.JSON, acct.Provider)
	if parseErr != nil || !handled {
		unlock()
		return AccountSnapshot{}, ErrAccountReadOnly
	}
	if s.isSubdirectoryAuthFile(acct, resp) {
		unlock()
		return AccountSnapshot{}, ErrAccountReadOnly
	}
	// Never fall back to cred.FileName(): that would synthesize a new physical
	// auth file for a credential that had no backing file name.
	fileName := firstNonEmpty(resp.Name, acct.FileName)
	if strings.TrimSpace(fileName) == "" {
		unlock()
		return AccountSnapshot{}, ErrAccountReadOnly
	}
	cred.SkipTasks = skipTasks
	saveErr := s.persistCredential(ctx, fileName, cred)
	unlock()
	if saveErr != nil {
		return AccountSnapshot{}, saveErr
	}

	// Reflect the freshly reloaded credential (concurrent token rotation,
	// disable state, failures) in the returned snapshot.
	acct.Cred = cred
	acct.FileName = fileName
	acct.Disabled = cred.Disabled || acct.RuntimeEntry.Disabled
	return s.buildAccountSnapshot(acct), nil
}

// findAccountByAuthIndex locates one enumerated account by its runtime auth_index.
func findAccountByAuthIndex(accounts []loadedAccount, authIndex string) (loadedAccount, bool) {
	for _, acct := range accounts {
		if acct.AuthIndex == authIndex {
			return acct, true
		}
	}
	return loadedAccount{}, false
}

// RefreshAccountGrowth performs a strictly read-only live probe of the CN
// growth endpoints for one account and caches the observed state into its
// AccountSnapshot.Growth. It only issues HTTP GET requests: it never mutates
// check-in, buddy adoption, travel depart/claim, lottery, or task claims.
//
// Global, CN enterprise, and CN desktop accounts make zero upstream growth
// calls and simply return their current snapshot. Disabled accounts return
// their current snapshot without calling upstream. An unknown auth_index
// yields ErrAccountNotFound; a quiesced or shut down scheduler yields
// ErrSchedulerStopped.
func (s *Scheduler) RefreshAccountGrowth(ctx context.Context, authIndex string) (AccountSnapshot, error) {
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return AccountSnapshot{}, ErrAccountNotFound
	}
	if s == nil {
		return AccountSnapshot{}, ErrAccountNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if s.shutDown || s.quiesced {
		s.mu.Unlock()
		return AccountSnapshot{}, ErrSchedulerStopped
	}
	s.beginActiveTaskLocked()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.endActiveTaskLocked()
		s.mu.Unlock()
	}()

	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		return AccountSnapshot{}, err
	}
	acct, found := findAccountByAuthIndex(accounts, authIndex)
	if !found {
		return AccountSnapshot{}, ErrAccountNotFound
	}

	// Global, CN enterprise, and CN desktop accounts have no verified personal
	// growth surface: zero upstream calls, just the current snapshot.
	if acct.Region != region.RegionCN ||
		strings.TrimSpace(acct.Cred.EnterpriseID) != "" ||
		acct.Cred.EffectiveCNProfile() == region.CNProfileDesktop {
		return s.buildAccountSnapshot(acct), nil
	}
	if s.httpClient == nil {
		return s.buildAccountSnapshot(acct), nil
	}

	unlock := s.lockAccount(firstNonEmpty(acct.AuthIndex, acct.FileName, acct.Key))
	defer unlock()

	cfg := s.snapshotConfig()
	ep := cfg.EndpointsForProfile(acct.Region, acct.Cred.EffectiveCNProfile())
	headers := region.BillingHeaders(acct.Region, ep, cfg.HeaderOptions(), acct.Cred.AccountContext())
	probed := 0
	lastErr := ""
	get := func(url string) (pluginapi.HTTPResponse, bool) {
		resp, err := s.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodGet,
			URL:     url,
			Headers: headers,
		})
		if err != nil {
			if ctx.Err() != nil {
				lastErr = ctx.Err().Error()
			} else {
				lastErr = err.Error()
			}
			return pluginapi.HTTPResponse{}, false
		}
		// Never auto-disable or mutate credentials on a read-only probe:
		// 401/403 just counts as a failed probe.
		code, _ := parseAPICodeMessage(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || code != 0 {
			lastErr = fmt.Sprintf("status=%d code=%d", resp.StatusCode, code)
			return pluginapi.HTTPResponse{}, false
		}
		return resp, true
	}

	now := s.now()
	g := &AccountGrowthSnapshot{}
	changed := false

	// Probe 1: streak + makeup cards (+ today's checked-in marker when present).
	if resp, ok := get(ep.ChatBase + "/activity/growth/streak"); ok {
		st := parseStreakRewardState(resp.Body)
		probed++
		details := map[string]any{"streak_days": st.Days}
		if st.MakeupCardsBalance > 0 {
			details["makeup_cards_balance"] = st.MakeupCardsBalance
		}
		if updateActivityGrowth(g, AccountTaskResult{Status: "probed", Details: details}, now) {
			changed = true
		}
		if st.CheckedInToday {
			g.CheckedInDate = cstDay(now)
			changed = true
		}
	}

	// Probe 1b: heatmap (read-only, non-fatal) to observe whether the account
	// already logged activity today even when streak omits checked_in_today.
	if resp, ok := get(ep.ChatBase + "/activity/growth/heatmap"); ok {
		probed++
		if score, found := heatmapDayScore(resp.Body, cstDay(now)); found && score > 0 {
			g.ActiveDate = cstDay(now)
			changed = true
		}
	}

	// Probe 2: buddy travel status (normalized like the travel task).
	if resp, ok := get(ep.ChatBase + "/activity/growth/buddy/travel/status"); ok {
		ts := parseTravelStatus(resp.Body)
		probed++
		details := map[string]any{}
		if ts.RewardCredit > 0 {
			details["reward_credit"] = ts.RewardCredit
		}
		if ts.LocationID != "" {
			details["location_id"] = ts.LocationID
		}
		probeStatus := deriveTravelProbeStatus(ts)
		if updateTravelGrowth(g, AccountTaskResult{Status: probeStatus, Details: details}, details) {
			changed = true
		}
	}

	// Probe 3: growth tasks (claimable/total counts only; never claims).
	if resp, ok := get(ep.ChatBase + "/v2/activity/growth/tasks"); ok {
		total, claimable, _, observed := summarizeGrowthTasks(resp.Body)
		probed++
		if observed {
			g.GrowthTasksClaimable = new(claimable)
			g.GrowthTasksTotal = new(total)
			changed = true
		}
	}
	if probed == 0 {
		if lastErr == "" {
			lastErr = "growth probe failed"
		}
		return AccountSnapshot{}, fmt.Errorf("growth probe failed: %s", lastErr)
	}

	if changed {
		g.UpdatedAt = now
		s.mu.Lock()
		meta := s.accountMeta[acct.Key]
		if meta == nil {
			meta = &accountRuntimeMeta{
				lastTaskAt:     make(map[TaskKind]time.Time),
				lastTaskStatus: make(map[TaskKind]string),
			}
			s.accountMeta[acct.Key] = meta
		}
		merged := cloneAccountGrowthSnapshot(meta.growth)
		if merged == nil {
			merged = &AccountGrowthSnapshot{}
		}
		mergeGrowthSnapshot(merged, g)
		merged.UpdatedAt = now
		meta.growth = merged
		s.mu.Unlock()
	}
	return s.buildAccountSnapshot(acct), nil
}

func (s *Scheduler) snapshotConfig() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneConfig(s.cfg)
}

// mergeGrowthSnapshot overlays probed fields onto the cached growth summary.
// Fields the probe did not observe are preserved.
func mergeGrowthSnapshot(dst, src *AccountGrowthSnapshot) {
	if dst == nil || src == nil {
		return
	}
	if src.CheckedInDate != "" {
		dst.CheckedInDate = src.CheckedInDate
	}
	if src.ActiveDate != "" {
		dst.ActiveDate = src.ActiveDate
	}
	if src.StreakDays != nil {
		dst.StreakDays = new(*src.StreakDays)
	}
	if src.MakeupCards != nil {
		dst.MakeupCards = new(*src.MakeupCards)
	}
	if src.TravelStatus != "" {
		dst.TravelStatus = src.TravelStatus
		if src.TravelReward != nil {
			v := *src.TravelReward
			dst.TravelReward = &v
		} else {
			dst.TravelReward = nil
		}
		dst.TravelLocation = src.TravelLocation
	}
	if src.GrowthTasksClaimable != nil {
		dst.GrowthTasksClaimable = new(*src.GrowthTasksClaimable)
	}
	if src.GrowthTasksTotal != nil {
		dst.GrowthTasksTotal = new(*src.GrowthTasksTotal)
	}
	if src.RewardSummary != "" {
		dst.RewardSummary = src.RewardSummary
	}
}

// entryAuthIndex resolves the runtime auth_index for a listed host entry using
// the same fallback chain as enumerateAccounts.
func entryAuthIndex(entry pluginapi.HostAuthFileEntry) string {
	if idx := strings.TrimSpace(entry.AuthIndex); idx != "" {
		return idx
	}
	if idx := strings.TrimSpace(entry.ID); idx != "" {
		return idx
	}
	return strings.TrimSpace(entry.Name)
}

// TriggerAccountTask runs kind immediately against a single account identified
// by its runtime auth_index. It returns ErrAccountNotFound for unknown indices,
// ErrUnknownTask for unrecognized kinds, ErrExperimentalDisabled when the
// experimental toggle is off, ErrTaskBusy when an overlapping run is active,
// and ErrSchedulerStopped once the scheduler is quiescing or shut down.
func (s *Scheduler) TriggerAccountTask(ctx context.Context, authIndex string, kind TaskKind) (RunRecord, error) {
	if !ValidTaskKind(kind) {
		return RunRecord{}, fmt.Errorf("%w: %q", ErrUnknownTask, string(kind))
	}
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return RunRecord{}, ErrAccountNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.shutDown || s.quiesced {
		s.mu.Unlock()
		return RunRecord{}, ErrSchedulerStopped
	}
	cfg := cloneConfig(s.cfg)
	if kind == TaskExperimental && !cfg.ExperimentalActivityTasksEnabled {
		s.mu.Unlock()
		return RunRecord{}, ErrExperimentalDisabled
	}
	if s.runningTasks[kind] {
		s.mu.Unlock()
		return RunRecord{}, fmt.Errorf("%w: %s", ErrTaskBusy, string(kind))
	}
	taskBaseCtx := s.taskBaseCtx
	s.mu.Unlock()

	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		return RunRecord{}, err
	}
	acct, found := findAccountByAuthIndex(accounts, authIndex)
	if !found {
		return RunRecord{}, ErrAccountNotFound
	}
	acctKey := accountRunKey(acct.Key, kind)

	s.mu.Lock()
	if s.shutDown || s.quiesced {
		s.mu.Unlock()
		return RunRecord{}, ErrSchedulerStopped
	}
	// Re-clone after enumeration: a concurrent Reconfigure may have toggled
	// the experimental gate or scheduling options while we awaited the host.
	cfg = cloneConfig(s.cfg)
	if kind == TaskExperimental && !cfg.ExperimentalActivityTasksEnabled {
		s.mu.Unlock()
		return RunRecord{}, ErrExperimentalDisabled
	}
	if s.runningTasks[kind] || s.runningAccountTasks[acctKey] {
		s.mu.Unlock()
		return RunRecord{}, fmt.Errorf("%w: %s", ErrTaskBusy, string(kind))
	}
	s.acquireAccountTaskLocked(kind, acctKey)
	s.mu.Unlock()

	defer s.releaseAccountTask(kind, acctKey)

	runCtx, cancel := context.WithCancel(ctx)
	stopCancelBridge := context.AfterFunc(taskBaseCtx, cancel)
	defer func() {
		stopCancelBridge()
		cancel()
	}()

	rec := s.finishSingleAccountTask(runCtx, cfg, kind, acct)
	if runCtx.Err() != nil && rec.Error == "" {
		return rec, runCtx.Err()
	}
	return rec, nil
}

func accountRunKey(key string, kind TaskKind) string {
	return key + ":" + string(kind)
}

func (s *Scheduler) acquireTaskLocked(kind TaskKind) {
	s.runningTasks[kind] = true
	s.beginActiveTaskLocked()
}

func (s *Scheduler) releaseTask(kind TaskKind) {
	s.mu.Lock()
	delete(s.runningTasks, kind)
	s.endActiveTaskLocked()
	s.mu.Unlock()
}

func (s *Scheduler) acquireAccountTaskLocked(kind TaskKind, acctKey string) {
	if s.runningAccountTasks == nil {
		s.runningAccountTasks = make(map[string]bool)
	}
	s.runningAccountTasks[acctKey] = true
	s.runningTasks[kind] = true
	s.beginActiveTaskLocked()
}

func (s *Scheduler) releaseAccountTask(kind TaskKind, acctKey string) {
	s.mu.Lock()
	delete(s.runningAccountTasks, acctKey)
	delete(s.runningTasks, kind)
	s.endActiveTaskLocked()
	s.mu.Unlock()
}

func (s *Scheduler) beginActiveTaskLocked() {
	if s.activeTasks == 0 {
		s.tasksIdleCh = make(chan struct{})
	}
	s.activeTasks++
}

func (s *Scheduler) endActiveTaskLocked() {
	s.activeTasks--
	if s.activeTasks <= 0 {
		s.activeTasks = 0
		if s.tasksIdleCh != nil {
			close(s.tasksIdleCh)
			s.tasksIdleCh = nil
		}
	}
}

func (s *Scheduler) runAccountTask(
	ctx context.Context,
	cfg config.Config,
	kind TaskKind,
	acct loadedAccount,
	pacer *AccountPacer,
	manual bool,
) AccountTaskResult {
	if acct.Region == region.RegionCN && s.isCNBreakerOpen() {
		acctRes := newAccountResult(acct)
		acctRes.Status = "skipped_circuit_open"
		acctRes.Message = "CN revocation circuit breaker is open"
		return acctRes
	}
	switch kind {
	case TaskCheckin:
		return s.runCheckinAccount(ctx, cfg, acct, pacer)
	case TaskKeepalive:
		return s.runKeepaliveAccount(ctx, cfg, acct, pacer, manual)
	case TaskActivity:
		return s.runActivityAccount(ctx, cfg, acct, pacer)
	case TaskTravel:
		return s.runTravelAccount(ctx, cfg, acct, pacer)
	case TaskExperimental:
		return s.runExperimentalAccount(ctx, cfg, acct, pacer)
	default:
		acctRes := newAccountResult(acct)
		acctRes.Status = "failed"
		acctRes.Error = ErrUnknownTask.Error()
		return acctRes
	}
}

// executeTask enumerates accounts and completes a multi-account run record.
// It is the direct entry point used by tests and by TriggerNow.
func (s *Scheduler) executeTask(
	ctx context.Context,
	cfg config.Config,
	kind TaskKind,
	scheduled bool,
	slotKey string,
) RunRecord {
	startedAt := s.now()
	if kind == TaskExperimental && !cfg.ExperimentalActivityTasksEnabled {
		trigger := "manual"
		if scheduled {
			trigger = "scheduled"
		}
		rec := RunRecord{
			ID:        fmt.Sprintf("%s-%d-%d", string(kind), startedAt.Unix(), s.runSeq.Add(1)),
			Task:      kind,
			Trigger:   trigger,
			SlotKey:   slotKey,
			StartedAt: startedAt,
		}
		rec.FinishedAt = s.now()
		rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
		rec.Error = ErrExperimentalDisabled.Error()
		s.recordRun(rec)
		return rec
	}
	accounts, err := s.enumerateAccounts(ctx)
	return s.finishTask(ctx, cfg, kind, scheduled, slotKey, accounts, err)
}

// finishTask completes a multi-account run record after accounts have been enumerated.
func (s *Scheduler) finishTask(
	ctx context.Context,
	cfg config.Config,
	kind TaskKind,
	scheduled bool,
	slotKey string,
	accounts []loadedAccount,
	enumErr error,
) RunRecord {
	startedAt := s.now()
	trigger := "manual"
	if scheduled {
		trigger = "scheduled"
	}
	rec := RunRecord{
		ID:        fmt.Sprintf("%s-%d-%d", string(kind), startedAt.Unix(), s.runSeq.Add(1)),
		Task:      kind,
		Trigger:   trigger,
		SlotKey:   slotKey,
		StartedAt: startedAt,
	}

	// Defense-in-depth gate: never execute experimental tasks unless explicitly enabled.
	if kind == TaskExperimental && !cfg.ExperimentalActivityTasksEnabled {
		rec.FinishedAt = s.now()
		rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
		rec.Error = ErrExperimentalDisabled.Error()
		s.recordRun(rec)
		return rec
	}
	if enumErr != nil {
		rec.FinishedAt = s.now()
		rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
		rec.Error = enumErr.Error()
		s.recordRun(rec)
		return rec
	}

	s.updateAccountCounts(accounts)
	rec.TotalAccounts = len(accounts)
	rec.Results = make([]AccountTaskResult, 0, len(accounts))

	pacer := s.newAccountPacer(scheduled, cfg)
	runAccounts := accounts
	if scheduled && len(accounts) > 1 {
		runAccounts = append([]loadedAccount(nil), accounts...)
		s.shuffleAccounts(runAccounts)
	}

	for _, acct := range runAccounts {
		if ctx != nil && ctx.Err() != nil {
			rec.Error = ctx.Err().Error()
			break
		}

		acctRes := s.runAccountTask(ctx, cfg, kind, acct, pacer, false)
		rec.Results = append(rec.Results, acctRes)
		countTaskResult(&rec, acctRes.Status)

		now := s.now()
		s.recordAccountTaskOutcome(acct.Key, kind, now, acctRes.Status)
		s.recordAccountGrowth(acct, kind, acctRes, now)
	}

	rec.FinishedAt = s.now()
	rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
	s.recordRun(rec)
	return rec
}

// finishSingleAccountTask runs kind for one account and records the result.
func (s *Scheduler) finishSingleAccountTask(
	ctx context.Context,
	cfg config.Config,
	kind TaskKind,
	acct loadedAccount,
) RunRecord {
	startedAt := s.now()
	rec := RunRecord{
		ID:        fmt.Sprintf("%s-%d-%d", string(kind), startedAt.Unix(), s.runSeq.Add(1)),
		Task:      kind,
		Trigger:   "manual_account",
		StartedAt: startedAt,
	}

	if kind == TaskExperimental && !cfg.ExperimentalActivityTasksEnabled {
		rec.FinishedAt = s.now()
		rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
		rec.Error = ErrExperimentalDisabled.Error()
		s.recordRun(rec)
		return rec
	}

	pacer := s.newAccountPacer(false, cfg)
	rec.TotalAccounts = 1
	acctRes := s.runAccountTask(ctx, cfg, kind, acct, pacer, true)
	rec.Results = []AccountTaskResult{acctRes}
	countTaskResult(&rec, acctRes.Status)

	now := s.now()
	s.recordAccountTaskOutcome(acct.Key, kind, now, acctRes.Status)
	s.recordAccountGrowth(acct, kind, acctRes, now)

	rec.FinishedAt = s.now()
	rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
	s.recordRun(rec)
	return rec
}

func countTaskResult(rec *RunRecord, status string) {
	switch {
	case isSkippedStatus(status):
		rec.Skipped++
	case status == "failed" || status == "auth_failed" || status == "auto_disabled" || status == "cancelled":
		rec.Failed++
	default:
		rec.Succeeded++
	}
}

// --- Observability ---

// Status returns a snapshot of current scheduler state, next scheduled runs, and last runs.
func (s *Scheduler) Status() StatusSnapshot {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	cfg := s.cfg
	nextRuns := make(map[TaskKind]time.Time)
	if cfg.SchedulerEnabled && !s.shutDown && !s.quiesced {
		for _, cand := range s.computeCandidatesLocked(cfg, now) {
			nextRuns[cand.kind] = cand.fireAt
		}
	}

	lastRuns := make(map[TaskKind]RunRecord, len(s.lastRuns))
	for k, v := range s.lastRuns {
		lastRuns[k] = cloneRunRecord(v)
	}

	runningTasks := make([]TaskKind, 0, len(s.runningTasks))
	for k, active := range s.runningTasks {
		if active {
			runningTasks = append(runningTasks, k)
		}
	}
	sort.Slice(runningTasks, func(i, j int) bool { return runningTasks[i] < runningTasks[j] })

	return StatusSnapshot{
		Running:                s.loopRunning,
		SchedulerEnabled:       cfg.SchedulerEnabled,
		ExperimentalEnabled:    cfg.ExperimentalActivityTasksEnabled,
		RunningTasks:           runningTasks,
		NextRuns:               nextRuns,
		LastRuns:               lastRuns,
		AccountCounts:          s.accountCounts,
		SessionRevokedAccounts: s.sessionRevokedAccounts,
	}
}

// History returns recent execution records ordered newest first, capped at limit.
func (s *Scheduler) History(limit int) []RunRecord {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(s.history)
	if n == 0 {
		return []RunRecord{}
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]RunRecord, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, cloneRunRecord(s.history[i]))
	}
	return out
}

// Accounts enumerates live WorkBuddy accounts via authHost and overlays cached credit balances
// and last task timestamps. It never returns raw access, refresh, or device tokens.
func (s *Scheduler) Accounts(ctx context.Context) []AccountSnapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		s.log(ctx, "warn", "scheduler failed to enumerate accounts", map[string]any{
			"error": err.Error(),
		})
		return []AccountSnapshot{}
	}

	s.updateAccountCounts(accounts)

	out := make([]AccountSnapshot, 0, len(accounts))
	for _, acct := range accounts {
		out = append(out, s.buildAccountSnapshot(acct))
	}
	return out
}

// buildAccountSnapshot overlays cached runtime metadata (balance, last task
// outcomes, growth) onto an enumerated account without exposing secrets.
func (s *Scheduler) buildAccountSnapshot(acct loadedAccount) AccountSnapshot {
	refresherRevoked := false
	if rc, ok := s.refresher.(revocationChecker); ok && rc != nil {
		refresherRevoked = rc.IsSessionRevoked(acct.Cred)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowLocked()
	consecutiveFailures := acct.Cred.ConsecutiveAuthFailures
	genFP := authGenerationFingerprint(acct.Cred)
	if mem, ok := s.lookupMemoryAuthStateLocked(acct.Key, genFP, now); ok {
		if mem.consecutiveAuthFailures > consecutiveFailures {
			consecutiveFailures = mem.consecutiveAuthFailures
		}
	}
	sessionRevoked := acct.Cred.IsRevokedForCurrentRT() ||
		s.isRevokedInMemoryLocked(acct.Key, acct.Cred, now) ||
		refresherRevoked
	snap := AccountSnapshot{
		AccountKey:              acct.Key,
		AuthIndex:               acct.AuthIndex,
		FileName:                acct.FileName,
		Region:                  acct.Region,
		Provider:                acct.Provider,
		MaskedUID:               acct.Cred.MaskedUID(),
		Label:                   acct.Cred.Label(),
		Nickname:                acct.Cred.Nickname,
		ExpiresAt:               acct.Cred.ExpiresAt,
		LastRefreshAt:           acct.Cred.LastRefreshAt,
		Disabled:                acct.Disabled,
		DisabledReason:          acct.Cred.DisabledReason,
		DisabledBy:              acct.Cred.DisabledBy,
		IsEnterprise:            strings.TrimSpace(acct.Cred.EnterpriseID) != "",
		CNProfile:               acct.Cred.EffectiveCNProfile(),
		SessionRevoked:          sessionRevoked,
		SkipTasks:               acct.Cred.SkipTasks,
		ConsecutiveAuthFailures: consecutiveFailures,
	}
	if bal, ok := s.balanceCache[acct.Key]; ok {
		balCopy := bal
		snap.Balance = &balCopy
	}
	if meta, ok := s.accountMeta[acct.Key]; ok && meta != nil {
		if len(meta.lastTaskAt) > 0 {
			snap.LastTaskAt = make(map[TaskKind]time.Time, len(meta.lastTaskAt))
			for k, v := range meta.lastTaskAt {
				snap.LastTaskAt[k] = v
			}
		}
		if len(meta.lastTaskStatus) > 0 {
			snap.LastTaskStatus = make(map[TaskKind]string, len(meta.lastTaskStatus))
			for k, v := range meta.lastTaskStatus {
				snap.LastTaskStatus[k] = v
			}
		}
		if acct.Region == region.RegionCN {
			snap.Growth = cloneAccountGrowthSnapshot(meta.growth)
		}
	}
	return snap
}

// --- Internal helpers ---

func (s *Scheduler) now() time.Time {
	s.mu.Lock()
	fn := s.clock
	s.mu.Unlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func (s *Scheduler) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	fn := s.sleepFn
	s.mu.Unlock()
	if fn == nil {
		return SleepWithContext(ctx, d)
	}
	return fn(ctx, d)
}

func (s *Scheduler) getCheckinRetryDelays() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]time.Duration, len(s.checkinRetryDelays))
	copy(cp, s.checkinRetryDelays)
	return cp
}

func (s *Scheduler) classifyRefreshError(err error) RefreshErrorKind {
	s.mu.Lock()
	c := s.errClassifier
	s.mu.Unlock()
	if c == nil {
		return ClassifyRefreshError(err)
	}
	return c.ClassifyRefreshError(err)
}

func (s *Scheduler) newAccountPacer(scheduled bool, cfg config.Config) *AccountPacer {
	s.mu.Lock()
	baseGap := s.accountBaseGap
	sleepFn := s.sleepFn
	randIntn := s.randIntn
	s.mu.Unlock()
	return NewAccountPacer(
		scheduled,
		baseGap,
		cfg.AccountDelayMinSeconds,
		cfg.AccountDelayMaxSeconds,
		sleepFn,
		randIntn,
	)
}

// shuffleAccounts performs an in-place Fisher-Yates shuffle using the scheduler's RNG.
func (s *Scheduler) shuffleAccounts(accounts []loadedAccount) {
	if len(accounts) <= 1 {
		return
	}
	s.mu.Lock()
	randFn := s.randIntn
	s.mu.Unlock()
	if randFn == nil {
		randFn = cryptoRandIntn
	}
	for i := len(accounts) - 1; i > 0; i-- {
		j := randFn(i + 1)
		if j < 0 {
			j = -j
		}
		j = j % (i + 1)
		accounts[i], accounts[j] = accounts[j], accounts[i]
	}
}

func (s *Scheduler) storeBalance(key string, snap BalanceSnapshot) {
	s.mu.Lock()
	s.balanceCache[key] = snap
	s.mu.Unlock()
}

// observeBalanceForRecovery records quota-exhaustion / credit-recovery state
// from a fresh balance snapshot and triggers a bounded
// host.routing.reset_cooldown when an enabled, previously exhausted credential
// observes credit recovery (Remaining > 0 or Unlimited).
//
// Rules:
//   - Remaining <= 0 && !Unlimited on an enabled account marks it
//     quota-exhausted (mirroring 14018 recovery eligibility).
//   - Remaining > 0 || Unlimited is the ONLY trigger for recovery, and only
//     when the credential was previously marked. Routine balance refreshes on
//     healthy credentials never call ResetCooldown.
//   - Disabled accounts are never acted on.
func (s *Scheduler) observeBalanceForRecovery(
	ctx context.Context,
	key string,
	authIndex string,
	disabled bool,
	snap BalanceSnapshot,
) {
	if s == nil || key == "" {
		return
	}
	recovered := snap.Remaining > 0 || snap.Unlimited
	if !disabled && !recovered {
		s.markQuotaExhaustedByKey(key)
		return
	}
	if disabled || !recovered {
		return
	}
	s.mu.Lock()
	_, marked := s.quotaExhaustedAtByKeyLocked(key)
	s.mu.Unlock()
	if !marked {
		return
	}
	if authIndex == "" {
		authIndex = s.keyToAuthIndexFor(key)
	}
	if authIndex == "" {
		resolved, err := s.resolveAuthIndexForAccount(ctx, key)
		if err != nil {
			s.log(ctx, "warn", "scheduler quota recovery could not resolve auth_index", map[string]any{
				"account": key,
				"error":   err.Error(),
			})
			return
		}
		authIndex = resolved
	}
	if authIndex == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	recoverCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Re-check live disabled state before acting: a user may have disabled the
	// credential in CPA since the last enumeration. Only runs on actual
	// recovery, so the extra AuthGet is bounded. If the live state cannot be
	// confirmed, do not issue a reset (the next recovery pass will retry).
	if s.authHost != nil {
		resp, err := s.authHost.AuthGet(recoverCtx, authIndex)
		if err != nil {
			s.log(recoverCtx, "warn", "scheduler quota recovery skipped: could not re-check live credential state", map[string]any{
				"account":    key,
				"auth_index": authIndex,
				"error":      err.Error(),
			})
			return
		}
		live, handled, parseErr := authstore.Parse(resp.JSON, "")
		if parseErr != nil || !handled {
			return
		}
		s.mu.Lock()
		if s.keyDisabled == nil {
			s.keyDisabled = make(map[string]bool)
		}
		s.keyDisabled[key] = live.Disabled
		s.mu.Unlock()
		if live.Disabled {
			return
		}
	}
	s.maybeRecoverQuotaExhausted(recoverCtx, authIndex, disabled, true)
}

func (s *Scheduler) keyToAuthIndexFor(key string) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keyToAuthIndex[key]
}

// RecordBalance caches a credit balance snapshot fetched outside the scheduler
// (for example, by on-demand QuotaProvider queries) so status views immediately
// reflect live balances. It also feeds quota-exhaustion / credit-recovery state
// (marking zero-credit accounts and triggering reset_cooldown on recovery).
func (s *Scheduler) RecordBalance(cred authstore.Credential, fileName string, snap BalanceSnapshot) {
	if s == nil {
		return
	}
	key := accountKey(cred, fileName)
	s.storeBalance(key, snap)
	s.observeBalanceForRecovery(context.Background(), key, s.keyToAuthIndexFor(key), cred.Disabled, snap)
}

// RecordBalanceAndRecover caches a credit balance snapshot and, when the
// credential was previously quota-exhausted and now shows credit recovery
// (Remaining > 0 or Unlimited) while enabled, immediately issues one bounded
// host.routing.reset_cooldown so CPA's runtime cooldown clears without waiting
// for the next scheduled task pass.
func (s *Scheduler) RecordBalanceAndRecover(ctx context.Context, cred authstore.Credential, fileName string, snap BalanceSnapshot) {
	if s == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	key := accountKey(cred, fileName)
	s.storeBalance(key, snap)
	s.observeBalanceForRecovery(ctx, key, s.keyToAuthIndexFor(key), cred.Disabled, snap)
}

// WarmMissingBalances performs a bounded best-effort balance fetch for active
// accounts that do not yet have a cached balance snapshot (for example right
// after a gateway restart), using a 60-second failure cooldown per account.
func (s *Scheduler) WarmMissingBalances(ctx context.Context) {
	if s == nil || s.balances == nil || s.authHost == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	accounts, err := s.enumerateAccounts(ctx)
	if err != nil || len(accounts) == 0 {
		return
	}

	now := s.now()
	const retryCooldown = time.Minute
	var missing []loadedAccount
	s.mu.Lock()
	for _, acct := range accounts {
		if acct.Cred.IsAutoDisabled() {
			continue
		}
		if _, ok := s.balanceCache[acct.Key]; ok {
			continue
		}
		if lastAttempt, ok := s.balanceAttemptAt[acct.Key]; ok && now.Sub(lastAttempt) < retryCooldown {
			continue
		}
		s.balanceAttemptAt[acct.Key] = now
		missing = append(missing, acct)
	}
	s.mu.Unlock()

	if len(missing) == 0 {
		return
	}

	warmCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, acct := range missing {
		acct := acct
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-warmCtx.Done():
				return
			}
			snap, fetchErr := s.balances.FetchBalance(warmCtx, acct.Cred)
			if fetchErr != nil {
				return
			}
			s.storeBalance(acct.Key, snap)
			s.observeBalanceForRecovery(warmCtx, acct.Key, acct.AuthIndex, acct.Disabled, snap)
		}()
	}
	wg.Wait()
}

// normalizeTravelStatus maps raw task/status values to the compact travel_status vocabulary.
// Unrecognized values (including failure/cancellation statuses) return "" so a
// transient failed run never clobbers a previously observed travel state.
func normalizeTravelStatus(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "adopted", "traveling", "claimed", "departed", "no_active_buddy", "ready", "idle":
		return v
	case "no_buddy", "unadopted", "skipped_no_active_buddy", "skipped_first_buddy_precondition":
		return "no_active_buddy"
	case "skipped_traveling":
		return "traveling"
	case "", "free", "none":
		return "idle"
	case "completed", "complete", "finished", "claimable", "can_claim", "arrived", "reward_pending":
		return "claimed"
	case "depart", "departing", "on_trip", "on_the_way":
		return "traveling"
	default:
		return ""
	}
}

// summarizeGrowthRewards builds a short human-readable reward summary from
// activity task details. Returns "" when no reward detail is available.
func summarizeGrowthRewards(details map[string]any) string {
	if len(details) == 0 {
		return ""
	}
	var parts []string
	if v, ok := anyToInt64(details["gift_credit"]); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("gift +%d", v))
	}
	if v, ok := anyToInt64(details["compensation_credit"]); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("compensation +%d", v))
	}
	if v, ok := details["redeem_tier"].(string); ok && v != "" {
		parts = append(parts, "redeem "+v)
	}
	if v, ok := details["lottery_drawn"].(bool); ok && v {
		parts = append(parts, "lottery")
	}
	return strings.Join(parts, ", ")
}

// recordAccountGrowth updates the CN-only cached growth/travel runtime summary
// after a task completes. Global accounts are ignored, and the growth object is
// only allocated once a field actually changes.
func (s *Scheduler) recordAccountGrowth(acct loadedAccount, kind TaskKind, res AccountTaskResult, at time.Time) {
	if acct.Region != region.RegionCN {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	meta := s.accountMeta[acct.Key]
	if meta == nil {
		meta = &accountRuntimeMeta{
			lastTaskAt:     make(map[TaskKind]time.Time),
			lastTaskStatus: make(map[TaskKind]string),
		}
		s.accountMeta[acct.Key] = meta
	}
	// Clone-then-commit: a failed or no-op run must leave the cached growth
	// summary untouched, including never materializing an empty object.
	g := cloneAccountGrowthSnapshot(meta.growth)
	if g == nil {
		g = &AccountGrowthSnapshot{}
	}
	changed := false

	switch kind {
	case TaskCheckin:
		if res.Status == "checked_in" || res.Status == "already_checked_in" {
			g.CheckedInDate = cstDay(at)
			changed = true
		}
	case TaskActivity:
		changed = updateActivityGrowth(g, res, at)
	case TaskTravel:
		changed = updateTravelGrowth(g, res, res.Details)
	case TaskExperimental:
		if res.Details != nil {
			if v, ok := anyToInt(res.Details["growth_tasks_claimable"]); ok {
				g.GrowthTasksClaimable = new(v)
				changed = true
			}
			if v, ok := anyToInt(res.Details["growth_tasks_total"]); ok {
				g.GrowthTasksTotal = new(v)
				changed = true
			}
		}
	}
	if !changed {
		return
	}
	g.UpdatedAt = at
	meta.growth = g
}

func updateActivityGrowth(g *AccountGrowthSnapshot, res AccountTaskResult, at time.Time) bool {
	changed := false
	details := res.Details
	if len(details) > 0 {
		if v, ok := anyToInt(details["streak_days"]); ok {
			g.StreakDays = intPtr(v)
			changed = true
		}
		if v, ok := anyToInt(details["makeup_cards_balance"]); ok {
			g.MakeupCards = intPtr(v)
			changed = true
		}
		if summary := summarizeGrowthRewards(details); summary != "" {
			g.RewardSummary = summary
			changed = true
		}
		if adoptStatus, _ := details["adopt_status"].(string); adoptStatus == "skipped_has_buddy" {
			if g.TravelStatus == "" || g.TravelStatus == "idle" {
				g.TravelStatus = "ready"
				changed = true
			}
		}
	}
	if res.Status == "reported" {
		g.ActiveDate = cstDay(at)
		changed = true
	}
	// A run on a new CST day replaces the previous day's reward summary.
	// completed is true for a full activity report and for a read-only probe.
	completed := res.Status == "reported" || res.Status == "probed"
	if completed && g.RewardSummary != "" && !g.UpdatedAt.IsZero() && cstDay(g.UpdatedAt) != cstDay(at) {
		g.RewardSummary = ""
		changed = true
	}
	return changed
}

func updateTravelGrowth(g *AccountGrowthSnapshot, res AccountTaskResult, details map[string]any) bool {
	status := normalizeTravelStatus(res.Status)
	if status == "" {
		return false
	}
	if details == nil {
		details = res.Details
	}
	g.TravelStatus = status
	// Reward and location belong to the run that produced them: clear them on
	// transitions that do not carry a fresh value.
	var reward float64
	if details != nil {
		if v, ok := anyToInt64(details["reward_credit"]); ok && v > 0 {
			reward = float64(v)
		} else if v, ok := anyToFloat64(details["reward_credit"]); ok && v > 0 {
			reward = v
		}
	}
	if reward > 0 {
		g.TravelReward = &reward
	} else {
		g.TravelReward = nil
	}
	g.TravelLocation = ""
	if details != nil {
		if s, ok := details["location_id"].(string); ok && strings.TrimSpace(s) != "" {
			g.TravelLocation = strings.TrimSpace(s)
		} else if v, ok := anyToInt64(details["location_id"]); ok && v > 0 {
			g.TravelLocation = fmt.Sprintf("%d", v)
		}
	}
	return true
}

// deriveTravelProbeStatus maps a parsed travel status payload to the compact
// growth_status vocabulary without mutating anything (probe path). It mirrors
// runTravelAccount's claim/depart/traveling/idle decision tree.
func deriveTravelProbeStatus(ts parsedTravelStatus) string {
	if ts.Completed {
		return "claimed"
	}
	if ts.NoBuddy {
		return "no_active_buddy"
	}
	if ts.Status == "traveling" {
		return "traveling"
	}
	if ts.Idle {
		return "ready"
	}
	if ts.Status != "" {
		if norm := normalizeTravelStatus(ts.Status); norm != "" {
			if norm == "idle" {
				return "ready"
			}
			return norm
		}
	}
	return "ready"
}

func intPtr(v int) *int { return &v }

func (s *Scheduler) recordAccountTaskOutcome(key string, kind TaskKind, at time.Time, status string) {
	s.mu.Lock()
	meta := s.accountMeta[key]
	if meta == nil {
		meta = &accountRuntimeMeta{
			lastTaskAt:     make(map[TaskKind]time.Time),
			lastTaskStatus: make(map[TaskKind]string),
		}
		s.accountMeta[key] = meta
	}
	meta.lastTaskAt[kind] = at
	meta.lastTaskStatus[kind] = status
	s.mu.Unlock()
}

func (s *Scheduler) updateAccountCounts(accounts []loadedAccount) {
	counts := AccountCounts{Total: len(accounts)}
	revokedCount := 0
	for _, a := range accounts {
		switch a.Region {
		case region.RegionCN:
			counts.CN++
		case region.RegionGlobal:
			counts.Global++
		}
		if a.Disabled {
			counts.Disabled++
		}
		if s.isSessionRevoked(a.Key, a.Cred) {
			revokedCount++
		}
	}
	s.mu.Lock()
	s.accountCounts = counts
	s.sessionRevokedAccounts = revokedCount
	s.mu.Unlock()
}

func (s *Scheduler) recordRun(rec RunRecord) {
	cp := cloneRunRecord(rec)
	s.mu.Lock()
	s.lastRuns[rec.Task] = cp
	if len(s.history) >= maxHistoryRecords {
		copy(s.history, s.history[1:])
		s.history[len(s.history)-1] = cp
	} else {
		s.history = append(s.history, cp)
	}
	s.mu.Unlock()
}

func (s *Scheduler) log(ctx context.Context, level, msg string, fields map[string]any) {
	if s.logger == nil {
		return
	}
	s.logger.Log(ctx, level, msg, fields)
}

func nonNegativeMs(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Milliseconds()
}

func cloneConfig(cfg config.Config) config.Config {
	cp := cfg
	cp.CheckinHours = append([]int(nil), cfg.CheckinHours...)
	cp.KeepaliveHours = append([]int(nil), cfg.KeepaliveHours...)
	cp.ActivityHours = append([]int(nil), cfg.ActivityHours...)
	cp.TravelHours = append([]int(nil), cfg.TravelHours...)
	cp.ExperimentalHours = append([]int(nil), cfg.ExperimentalHours...)
	if cfg.CNModelMapping != nil {
		cp.CNModelMapping = make(map[string]string, len(cfg.CNModelMapping))
		for k, v := range cfg.CNModelMapping {
			cp.CNModelMapping[k] = v
		}
	}
	if cfg.GlobalModelMapping != nil {
		cp.GlobalModelMapping = make(map[string]string, len(cfg.GlobalModelMapping))
		for k, v := range cfg.GlobalModelMapping {
			cp.GlobalModelMapping[k] = v
		}
	}
	return cp
}

func cloneRunRecord(rec RunRecord) RunRecord {
	cp := rec
	if len(rec.Results) > 0 {
		cp.Results = make([]AccountTaskResult, len(rec.Results))
		for i, r := range rec.Results {
			rc := r
			if r.Balance != nil {
				b := *r.Balance
				rc.Balance = &b
			}
			if r.Details != nil {
				rc.Details = make(map[string]any, len(r.Details))
				for k, v := range r.Details {
					rc.Details[k] = v
				}
			}
			cp.Results[i] = rc
		}
	}
	return cp
}
