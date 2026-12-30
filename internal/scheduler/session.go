package scheduler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	defaultSessionHeartbeatInterval = 3600 * time.Second
	defaultSessionStartupDelay      = 5 * time.Second
	defaultSessionStartupStagger    = 2 * time.Second
	defaultSessionPollInterval      = 60 * time.Second
)

// SessionLifecycleOutcome describes the outcome of a 5.13.x CN desktop
// sessions/report or sessions/heartbeat call.
type SessionLifecycleOutcome struct {
	Active         bool
	Revoked        bool
	HTTPStatus     int
	UpstreamCode   string
	Classification authstore.Auth401Classification
}

// SessionLifecycleClient performs CN desktop 5.13.x session report and heartbeat calls.
type SessionLifecycleClient interface {
	ReportSession(ctx context.Context, cred authstore.Credential) (SessionLifecycleOutcome, error)
	HeartbeatSession(ctx context.Context, cred authstore.Credential) (SessionLifecycleOutcome, error)
}

type sessionAccountState struct {
	reported        bool
	genFP           string
	nextHeartbeatAt time.Time
}

// SetSessionLifecycleClient attaches the CN desktop 5.13.x session lifecycle
// client. When the scheduler has already started and cn_session_lifecycle_enabled
// is true, the independent session lifecycle loop starts automatically.
func (s *Scheduler) SetSessionLifecycleClient(c SessionLifecycleClient) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.sessionClient = c
	s.mu.Unlock()
	s.syncSessionLoop()
}

// SetSessionHeartbeatInterval overrides the base CN desktop session heartbeat
// interval (default 3600s, with ±10% jitter). Primarily for tests.
func (s *Scheduler) SetSessionHeartbeatInterval(d time.Duration) {
	if s == nil {
		return
	}
	if d <= 0 {
		d = defaultSessionHeartbeatInterval
	}
	s.mu.Lock()
	s.sessionHeartbeatInterval = d
	if s.sessionPollInterval > d/2 && d/2 > 0 {
		s.sessionPollInterval = d / 2
	}
	s.mu.Unlock()
}

// SetSessionStartupDelay overrides the initial delay before the first startup
// session lifecycle tick runs (default 5s). Primarily for tests.
func (s *Scheduler) SetSessionStartupDelay(d time.Duration) {
	if s == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	s.mu.Lock()
	s.sessionStartupDelay = d
	s.mu.Unlock()
}

// SetSessionStartupStagger overrides the per-account stagger delay between
// startup ReportSession calls (default 2s). Primarily for tests.
func (s *Scheduler) SetSessionStartupStagger(d time.Duration) {
	if s == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	s.mu.Lock()
	s.sessionStartupStagger = d
	s.mu.Unlock()
}

// SetSessionPollInterval overrides the maximum wait between session lifecycle
// discovery ticks. Primarily for tests.
func (s *Scheduler) SetSessionPollInterval(d time.Duration) {
	if s == nil {
		return
	}
	if d <= 0 {
		d = defaultSessionPollInterval
	}
	s.mu.Lock()
	s.sessionPollInterval = d
	s.mu.Unlock()
}

// syncSessionLoop reconciles the independent CN desktop session lifecycle loop
// against (started, shutDown, quiesced, cfg.CNSessionLifecycleEnabled, sessionClient).
func (s *Scheduler) syncSessionLoop() {
	if s == nil {
		return
	}
	for {
		s.mu.Lock()
		if s.shutDown || s.quiesced {
			s.mu.Unlock()
			return
		}
		want := s.started && s.cfg.SchedulerEnabled && s.cfg.CNSessionLifecycleEnabled && s.sessionClient != nil
		if !want {
			var done chan struct{}
			if s.sessionLoopRunning {
				s.sessionLoopStopping = true
				s.sessionLoopCancel()
				done = s.sessionLoopDone
			}
			s.mu.Unlock()
			if done != nil {
				<-done
			}
			return
		}
		if s.sessionLoopRunning && s.sessionLoopStopping {
			done := s.sessionLoopDone
			s.mu.Unlock()
			<-done
			continue
		}
		if !s.sessionLoopRunning {
			s.startSessionLoopLocked()
		} else {
			s.signalSessionReconfigLocked()
		}
		s.mu.Unlock()
		return
	}
}

func (s *Scheduler) startSessionLoopLocked() {
	loopCtx, loopCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.sessionLoopRunning = true
	s.sessionLoopStopping = false
	s.sessionLoopCancel = loopCancel
	s.sessionLoopDone = done
	if s.sessionReconfigCh == nil {
		s.sessionReconfigCh = make(chan struct{}, 1)
	}
	select {
	case <-s.sessionReconfigCh:
	default:
	}
	go s.runSessionLoop(loopCtx, done)
}

func (s *Scheduler) signalSessionReconfigLocked() {
	if s.sessionReconfigCh == nil {
		return
	}
	select {
	case s.sessionReconfigCh <- struct{}{}:
	default:
	}
}

func (s *Scheduler) runSessionLoop(loopCtx context.Context, done chan struct{}) {
	defer func() {
		s.mu.Lock()
		if s.sessionLoopDone == done {
			s.sessionLoopRunning = false
			s.sessionLoopStopping = false
			s.sessionLoopCancel = nil
			s.sessionLoopDone = nil
		}
		s.mu.Unlock()
		close(done)
	}()

	s.mu.Lock()
	startupDelay := s.sessionStartupDelay
	s.mu.Unlock()
	if startupDelay > 0 {
		timer := time.NewTimer(startupDelay)
		select {
		case <-loopCtx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
		}
	}

	for {
		if loopCtx.Err() != nil {
			return
		}

		s.mu.Lock()
		cfg := cloneConfig(s.cfg)
		client := s.sessionClient
		stopped := s.shutDown || s.quiesced
		s.mu.Unlock()
		if stopped || !cfg.SchedulerEnabled || !cfg.CNSessionLifecycleEnabled || client == nil {
			return
		}

		aborted := s.RunSessionLifecycleTick(loopCtx)

		if loopCtx.Err() != nil {
			return
		}
		wait := s.nextSessionLoopWait(s.now(), aborted)
		if wait <= 0 {
			wait = s.effectiveSessionPollInterval()
		}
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
		case <-s.sessionReconfigCh:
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
}

func (s *Scheduler) effectiveSessionPollIntervalLocked() time.Duration {
	poll := s.sessionPollInterval
	if poll <= 0 {
		poll = defaultSessionPollInterval
	}
	base := s.sessionHeartbeatInterval
	if base <= 0 {
		base = defaultSessionHeartbeatInterval
	}
	if poll > base {
		poll = base
	}
	return poll
}

func (s *Scheduler) effectiveSessionPollInterval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.effectiveSessionPollIntervalLocked()
}

func (s *Scheduler) nextSessionLoopWait(now time.Time, aborted bool) time.Duration {
	poll := s.effectiveSessionPollInterval()
	if s.isCNBreakerOpen() {
		wait := poll
		if rem := s.cnBreakerRemaining(); rem > 0 && rem < wait {
			wait = rem
		}
		if wait < time.Second {
			wait = time.Second
		}
		return wait
	}
	if aborted {
		return poll
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	poll = s.effectiveSessionPollIntervalLocked()
	wait := poll
	for _, st := range s.sessionStates {
		if st == nil || st.nextHeartbeatAt.IsZero() {
			continue
		}
		d := st.nextHeartbeatAt.Sub(now)
		if d <= 0 {
			// Residual overdue entry could not advance during this tick; back off
			// to sessionPollInterval rather than spinning.
			return poll
		}
		if d < wait {
			wait = d
		}
	}
	return wait
}

// nextSessionHeartbeatDelay returns base ± 10% jitter using the scheduler's
// injectable RNG so tests can deterministically verify bounds and spread.
func (s *Scheduler) nextSessionHeartbeatDelay(base time.Duration) time.Duration {
	if base <= 0 {
		base = defaultSessionHeartbeatInterval
	}
	tenth := base / 10
	if tenth <= 0 {
		return base
	}
	// Total jitter span is [-10%, +10%] = 2 * tenth.
	span := 2 * tenth
	spanMs := int(span / time.Millisecond)
	if spanMs <= 0 {
		// Sub-millisecond test intervals: jitter in nanoseconds.
		spanNs := int(span)
		if spanNs <= 0 {
			return base
		}
		offset := time.Duration(s.randInt(spanNs + 1))
		return base - tenth + offset
	}
	offsetMs := s.randInt(spanMs + 1)
	return base - tenth + time.Duration(offsetMs)*time.Millisecond
}

func (s *Scheduler) randInt(n int) int {
	if n <= 1 {
		return 0
	}
	s.mu.Lock()
	fn := s.randIntn
	s.mu.Unlock()
	if fn == nil {
		return cryptoRandIntn(n)
	}
	v := fn(n)
	if v < 0 {
		v = 0
	}
	if v >= n {
		v = n - 1
	}
	return v
}

// RunSessionLifecycleTick executes one bounded pass of the CN desktop 5.13.x
// online session lifecycle (startup ReportSession + periodic HeartbeatSession).
// Global and non-desktop CN accounts are strictly ignored.
// Returns aborted=true when the tick exits early (for example open CN breaker,
// enumeration error, or context cancellation) so runSessionLoop backs off
// instead of spinning on residual overdue entries.
func (s *Scheduler) RunSessionLifecycleTick(ctx context.Context) (aborted bool) {
	if s == nil {
		return true
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	cfg := cloneConfig(s.cfg)
	client := s.sessionClient
	baseInterval := s.sessionHeartbeatInterval
	stagger := s.sessionStartupStagger
	stopped := s.shutDown || s.quiesced
	s.mu.Unlock()

	if stopped || !cfg.CNSessionLifecycleEnabled || client == nil {
		return true
	}
	if s.isCNBreakerOpen() {
		return true
	}

	accounts, err := s.enumerateAccounts(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log(ctx, "warn", "session lifecycle failed to enumerate accounts", map[string]any{"error": err.Error()})
		}
		return true
	}

	activeKeys := make(map[string]struct{}, len(accounts))
	eligible := make([]loadedAccount, 0, len(accounts))
	for _, acct := range accounts {
		// Strictly CN desktop only: Global and CN legacy/cli-linux never invoke
		// any 5.13.x session lifecycle endpoints.
		if acct.Region != region.RegionCN || acct.Cred.EffectiveCNProfile() != region.CNProfileDesktop {
			continue
		}
		if acct.Disabled || s.isSessionRevoked(acct.Key, acct.Cred) {
			continue
		}
		activeKeys[acct.Key] = struct{}{}
		eligible = append(eligible, acct)
	}

	s.mu.Lock()
	if s.sessionStates == nil {
		s.sessionStates = make(map[string]*sessionAccountState)
	}
	for k := range s.sessionStates {
		if _, ok := activeKeys[k]; !ok {
			delete(s.sessionStates, k)
		}
	}
	s.mu.Unlock()

	reportsSent := 0
	for _, acct := range eligible {
		if ctx.Err() != nil {
			return true
		}
		if s.isCNBreakerOpen() {
			return true
		}

		// Ensure deterministic device_id fallback when an existing CN desktop
		// credential lacks one; persist only when root auth-dir is writable
		// (mutateCredential enforces the subdirectory read-only guard).
		cred := acct.Cred
		if strings.TrimSpace(cred.DeviceID) == "" && strings.TrimSpace(cred.UID) != "" {
			if updated, saveErr := s.mutateCredential(ctx, acct, func(latest *authstore.Credential) bool {
				return latest.EnsureDeviceID(cfg.CNDeviceName)
			}); saveErr == nil {
				cred = updated
				acct.Cred = updated
			} else {
				if !errors.Is(saveErr, ErrSubdirectoryAuthReadOnly) {
					s.log(ctx, "warn", "session lifecycle device_id persistence failed; using in-memory fallback", map[string]any{
						"account":    acct.Key,
						"uid_masked": cred.MaskedUID(),
						"error":      saveErr.Error(),
					})
				}
				cred.EnsureDeviceID(cfg.CNDeviceName)
				acct.Cred = cred
			}
		}

		genFP := authGenerationFingerprint(cred)
		now := s.now()

		s.mu.Lock()
		st := s.sessionStates[acct.Key]
		needReport := st == nil || !st.reported || (genFP != "" && st.genFP != genFP)
		needHeartbeat := !needReport && !st.nextHeartbeatAt.IsZero() && !now.Before(st.nextHeartbeatAt)
		s.mu.Unlock()

		if !needReport && !needHeartbeat {
			continue
		}

		if needReport {
			if reportsSent > 0 && stagger > 0 {
				if err := s.sleep(ctx, stagger); err != nil {
					return true
				}
				if s.isCNBreakerOpen() {
					return true
				}
			}
			reportsSent++
			outcome, callErr := client.ReportSession(ctx, cred)
			s.handleSessionOutcome(ctx, cfg, acct, cred, genFP, "report", outcome, callErr, baseInterval)
			continue
		}

		outcome, callErr := client.HeartbeatSession(ctx, cred)
		s.handleSessionOutcome(ctx, cfg, acct, cred, genFP, "heartbeat", outcome, callErr, baseInterval)
	}
	return false
}

func (s *Scheduler) handleSessionOutcome(
	ctx context.Context,
	cfg config.Config,
	acct loadedAccount,
	cred authstore.Credential,
	genFP string,
	op string,
	outcome SessionLifecycleOutcome,
	callErr error,
	baseInterval time.Duration,
) {
	isRevoked := outcome.Revoked || outcome.Classification.Kind == authstore.Auth401SessionRevoked
	if isRevoked {
		status := outcome.HTTPStatus
		if status == 0 {
			status = http.StatusUnauthorized
		}
		code := outcome.UpstreamCode
		if code == "" {
			code = outcome.Classification.UpstreamCode
		}
		if code == "" {
			code = "12153"
		}
		_, _, _ = s.handleAuthFailureMeta(ctx, cfg, acct, cred, RefreshErrorSessionDead, code, status, true, s.now())
		s.mu.Lock()
		delete(s.sessionStates, acct.Key)
		s.mu.Unlock()
		return
	}

	delay := s.nextSessionHeartbeatDelay(baseInterval)
	nextAt := s.now().Add(delay)
	if callErr != nil {
		// Non-fatal degradation on 404/429/5xx/network: warn and wait for next cycle (no retry storm).
		s.log(ctx, "warn", "workbuddy cn desktop session "+op+" failed; waiting next cycle", map[string]any{
			"account":     acct.Key,
			"uid_masked":  cred.MaskedUID(),
			"http_status": outcome.HTTPStatus,
			"next_in_sec": int(delay.Seconds()),
			"error":       callErr.Error(),
		})
	}
	s.mu.Lock()
	if s.sessionStates == nil {
		s.sessionStates = make(map[string]*sessionAccountState)
	}
	s.sessionStates[acct.Key] = &sessionAccountState{
		reported:        true,
		genFP:           genFP,
		nextHeartbeatAt: nextAt,
	}
	s.mu.Unlock()
}
