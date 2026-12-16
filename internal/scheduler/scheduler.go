package scheduler

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	maxHistoryRecords = 200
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
	Running             bool                   `json:"running"`
	SchedulerEnabled    bool                   `json:"scheduler_enabled"`
	ExperimentalEnabled bool                   `json:"experimental_enabled"`
	RunningTasks        []TaskKind             `json:"running_tasks,omitempty"`
	NextRuns            map[TaskKind]time.Time `json:"next_runs"`
	LastRuns            map[TaskKind]RunRecord `json:"last_runs"`
	AccountCounts       AccountCounts          `json:"account_counts"`
}

type accountRuntimeMeta struct {
	lastTaskAt     map[TaskKind]time.Time
	lastTaskStatus map[TaskKind]string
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
	started        bool
	quiesced       bool
	shutDown       bool
	taskBaseCtx    context.Context
	taskBaseCancel context.CancelFunc
	loopRunning    bool
	loopStopping   bool
	loopCancel     context.CancelFunc
	loopDone       chan struct{}
	reconfigCh     chan struct{}
	activeTasks    int
	tasksIdleCh    chan struct{}
	runningTasks   map[TaskKind]bool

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
		authHost:           authHost,
		httpClient:         httpClient,
		refresher:          refresher,
		balances:           balances,
		logger:             logger,
		cfg:                cloneConfig(cfg),
		clock:              time.Now,
		sleepFn:            SleepWithContext,
		checkinRetryDelays: delays,
		accountBaseGap:     0,
		randIntn:           cryptoRandIntn,
		errClassifier:      RefreshErrorClassifierFunc(ClassifyRefreshError),
		taskBaseCtx:        taskCtx,
		taskBaseCancel:     taskCancel,
		reconfigCh:         make(chan struct{}, 1),
		runningTasks:       make(map[TaskKind]bool),
		lastFired:          make(map[TaskKind]map[string]struct{}),
		lastRuns:           make(map[TaskKind]RunRecord),
		history:            make([]RunRecord, 0, 32),
		balanceCache:       make(map[string]BalanceSnapshot),
		balanceAttemptAt:   make(map[string]time.Time),
		accountMeta:        make(map[string]*accountRuntimeMeta),
		acctLocks:          make(map[string]*sync.Mutex),
	}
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

// Start activates the background scheduler loop if SchedulerEnabled is true.
// Calling Start multiple times is idempotent.
func (s *Scheduler) Start() {
	for {
		s.mu.Lock()
		if s.shutDown || s.quiesced {
			s.mu.Unlock()
			return
		}
		s.started = true
		if !s.cfg.SchedulerEnabled {
			s.mu.Unlock()
			return
		}
		if s.loopRunning && s.loopStopping {
			done := s.loopDone
			s.mu.Unlock()
			<-done
			continue
		}
		if !s.loopRunning {
			s.startLoopLocked()
		}
		s.mu.Unlock()
		return
	}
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
		return
	}

	for {
		if s.shutDown || s.quiesced || !s.cfg.SchedulerEnabled {
			s.mu.Unlock()
			return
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
			return
		}
		if s.loopRunning {
			s.signalReconfigLocked()
		}
		s.mu.Unlock()
		return
	}
}

// Quiesce stops scheduling new task runs and waits for the loop and all currently
// in-flight task runs to complete, bounded by ctx.
func (s *Scheduler) Quiesce(ctx context.Context) error {
	s.mu.Lock()
	s.quiesced = true
	var loopDone chan struct{}
	if s.loopRunning {
		s.loopStopping = true
		s.loopCancel()
		loopDone = s.loopDone
	}
	s.mu.Unlock()

	if err := waitChannel(ctx, loopDone); err != nil {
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
	var loopDone chan struct{}
	if s.loopRunning {
		s.loopStopping = true
		s.loopCancel()
		loopDone = s.loopDone
	}
	cancelTasks := s.taskBaseCancel
	s.mu.Unlock()

	if cancelTasks != nil {
		cancelTasks()
	}

	if err := waitChannel(ctx, loopDone); err != nil {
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
				s.executeTask(taskBaseCtx, taskCfg, taskKind, true, taskSlot)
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

func (s *Scheduler) acquireTaskLocked(kind TaskKind) {
	s.runningTasks[kind] = true
	if s.activeTasks == 0 {
		s.tasksIdleCh = make(chan struct{})
	}
	s.activeTasks++
}

func (s *Scheduler) releaseTask(kind TaskKind) {
	s.mu.Lock()
	delete(s.runningTasks, kind)
	s.activeTasks--
	if s.activeTasks <= 0 {
		s.activeTasks = 0
		if s.tasksIdleCh != nil {
			close(s.tasksIdleCh)
			s.tasksIdleCh = nil
		}
	}
	s.mu.Unlock()
}

func (s *Scheduler) executeTask(
	ctx context.Context,
	cfg config.Config,
	kind TaskKind,
	scheduled bool,
	slotKey string,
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

	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		rec.FinishedAt = s.now()
		rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
		rec.Error = err.Error()
		s.recordRun(rec)
		return rec
	}

	s.updateAccountCounts(accounts)
	rec.TotalAccounts = len(accounts)
	rec.Results = make([]AccountTaskResult, 0, len(accounts))

	pacer := s.newAccountPacer(scheduled, cfg)

	for _, acct := range accounts {
		if ctx != nil && ctx.Err() != nil {
			rec.Error = ctx.Err().Error()
			break
		}

		var acctRes AccountTaskResult
		switch kind {
		case TaskCheckin:
			acctRes = s.runCheckinAccount(ctx, cfg, acct, pacer)
		case TaskKeepalive:
			acctRes = s.runKeepaliveAccount(ctx, cfg, acct, pacer)
		case TaskActivity:
			acctRes = s.runActivityAccount(ctx, cfg, acct, pacer)
		case TaskTravel:
			acctRes = s.runTravelAccount(ctx, cfg, acct, pacer)
		case TaskExperimental:
			acctRes = s.runExperimentalAccount(ctx, cfg, acct, pacer)
		default:
			acctRes = newAccountResult(acct)
			acctRes.Status = "failed"
			acctRes.Error = ErrUnknownTask.Error()
		}

		rec.Results = append(rec.Results, acctRes)
		switch {
		case isSkippedStatus(acctRes.Status):
			rec.Skipped++
		case acctRes.Status == "failed" || acctRes.Status == "auth_failed" || acctRes.Status == "auto_disabled" || acctRes.Status == "cancelled":
			rec.Failed++
		default:
			rec.Succeeded++
		}

		s.recordAccountTaskOutcome(acct.Key, kind, s.now(), acctRes.Status)
	}

	rec.FinishedAt = s.now()
	rec.DurationMs = nonNegativeMs(rec.FinishedAt.Sub(startedAt))
	s.recordRun(rec)
	return rec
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
		Running:             s.loopRunning,
		SchedulerEnabled:    cfg.SchedulerEnabled,
		ExperimentalEnabled: cfg.ExperimentalActivityTasksEnabled,
		RunningTasks:        runningTasks,
		NextRuns:            nextRuns,
		LastRuns:            lastRuns,
		AccountCounts:       s.accountCounts,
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

	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]AccountSnapshot, 0, len(accounts))
	for _, acct := range accounts {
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
			SkipTasks:               acct.Cred.SkipTasks,
			ConsecutiveAuthFailures: acct.Cred.ConsecutiveAuthFailures,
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
		}
		out = append(out, snap)
	}
	return out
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

func (s *Scheduler) storeBalance(key string, snap BalanceSnapshot) {
	s.mu.Lock()
	s.balanceCache[key] = snap
	s.mu.Unlock()
}

// RecordBalance caches a credit balance snapshot fetched outside the scheduler
// (for example, by on-demand QuotaProvider queries) so status views immediately
// reflect live balances.
func (s *Scheduler) RecordBalance(cred authstore.Credential, fileName string, snap BalanceSnapshot) {
	if s == nil {
		return
	}
	key := accountKey(cred, fileName)
	s.storeBalance(key, snap)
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
		if acct.Disabled {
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
		}()
	}
	wg.Wait()
}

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
	}
	s.mu.Lock()
	s.accountCounts = counts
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
