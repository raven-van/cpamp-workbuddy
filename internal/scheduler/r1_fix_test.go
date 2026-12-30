package scheduler

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type stubBreakerWithRemaining struct {
	mu        sync.Mutex
	open      bool
	remaining time.Duration
	checks    atomic.Int32
}

func (b *stubBreakerWithRemaining) IsOpen(reg region.Region) bool {
	if reg != region.RegionCN {
		return false
	}
	b.checks.Add(1)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.open
}

func (b *stubBreakerWithRemaining) RecordRevocation(region.Region, string) bool { return false }

func (b *stubBreakerWithRemaining) RemainingPause(reg region.Region) time.Duration {
	if reg != region.RegionCN {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return 0
	}
	return b.remaining
}

type failingEnumAuthHost struct {
	*fakeAuthHost
	listErr   atomic.Bool
	listCalls atomic.Int32
}

func (h *failingEnumAuthHost) AuthList(ctx context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	h.listCalls.Add(1)
	if h.listErr.Load() {
		return nil, errors.New("temporary auth list failure")
	}
	return h.fakeAuthHost.AuthList(ctx)
}

func TestRunSessionLoopNoBusySpinWhenBreakerOpenOrEnumerateErrors(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-nospin",
		AccessToken:  "at-nospin",
		RefreshToken: "rt-nospin",
		CNProfile:    region.CNProfileDesktop,
		DeviceID:     "dev-nospin",
	}

	t.Run("overdue_heartbeat_while_breaker_open_does_not_spin", func(t *testing.T) {
		host := newFakeAuthHost()
		host.addCredential("idx-nospin", cred.FileName(), cred, nil)
		cfg := config.Default()
		cfg.SchedulerEnabled = true
		cfg.CNSessionLifecycleEnabled = true
		cfg.CheckinEnabled = false
		cfg.ActivityEnabled = false
		cfg.TravelEnabled = false

		breaker := &stubBreakerWithRemaining{open: true, remaining: 5 * time.Minute}
		sessClient := &stubSessionClient{}
		s := New(host, nil, nil, nil, nil, cfg)
		s.SetClock(func() time.Time { return now })
		s.SetSessionStartupDelay(0)
		s.SetSessionStartupStagger(0)
		s.SetSessionPollInterval(50 * time.Millisecond)
		s.SetCNRevocationBreaker(breaker)
		s.SetSessionLifecycleClient(sessClient)

		// Seed an overdue nextHeartbeatAt in sessionStates.
		s.mu.Lock()
		s.sessionStates[accountKey(cred, cred.FileName())] = &sessionAccountState{
			reported:        true,
			genFP:           authGenerationFingerprint(cred),
			nextHeartbeatAt: now.Add(-10 * time.Minute),
		}
		s.mu.Unlock()

		// Verify nextSessionLoopWait clamps breaker wait >= 1s (never 10ms).
		if w := s.nextSessionLoopWait(now, true); w != time.Second {
			t.Fatalf("nextSessionLoopWait(breaker open, poll=50ms, rem=5m) = %v, want 1s", w)
		}
		// With production poll=60s and rem=20s -> min(60s, 20s) = 20s.
		s.SetSessionPollInterval(60 * time.Second)
		breaker.mu.Lock()
		breaker.remaining = 20 * time.Second
		breaker.mu.Unlock()
		if w := s.nextSessionLoopWait(now, true); w != 20*time.Second {
			t.Fatalf("nextSessionLoopWait(breaker open, poll=60s, rem=20s) = %v, want 20s", w)
		}
		// With production poll=60s and rem=200ms -> clamped >= 1s.
		breaker.mu.Lock()
		breaker.remaining = 200 * time.Millisecond
		breaker.mu.Unlock()
		if w := s.nextSessionLoopWait(now, true); w != time.Second {
			t.Fatalf("nextSessionLoopWait(breaker open, rem=200ms) = %v, want 1s", w)
		}

		// Run the REAL runSessionLoop for 150ms: if it spun at 10ms, breaker.checks would be ~30+.
		// With >= 1s backoff, it runs the initial tick only (<= 4 IsOpen checks total).
		breaker.checks.Store(0)
		s.SetSessionPollInterval(50 * time.Millisecond)
		s.Start()
		time.Sleep(150 * time.Millisecond)
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown error: %v", err)
		}
		if checks := breaker.checks.Load(); checks > 5 {
			t.Fatalf("session loop spun while CN breaker was open: IsOpen checks = %d in 150ms", checks)
		}
	})

	t.Run("overdue_heartbeat_while_enumerate_errors_backs_off_to_poll_interval", func(t *testing.T) {
		baseHost := newFakeAuthHost()
		baseHost.addCredential("idx-nospin", cred.FileName(), cred, nil)
		host := &failingEnumAuthHost{fakeAuthHost: baseHost}
		host.listErr.Store(true)

		cfg := config.Default()
		cfg.SchedulerEnabled = true
		cfg.CNSessionLifecycleEnabled = true
		cfg.CheckinEnabled = false
		cfg.ActivityEnabled = false
		cfg.TravelEnabled = false

		sessClient := &stubSessionClient{}
		s := New(host, nil, nil, nil, nil, cfg)
		s.SetClock(func() time.Time { return now })
		s.SetSessionStartupDelay(0)
		s.SetSessionStartupStagger(0)
		s.SetSessionPollInterval(80 * time.Millisecond)
		s.SetSessionLifecycleClient(sessClient)

		// Seed an overdue nextHeartbeatAt.
		s.mu.Lock()
		s.sessionStates[accountKey(cred, cred.FileName())] = &sessionAccountState{
			reported:        true,
			genFP:           authGenerationFingerprint(cred),
			nextHeartbeatAt: now.Add(-10 * time.Minute),
		}
		s.mu.Unlock()

		// Also verify residual overdue entry when !aborted backs off to poll interval (not 10ms).
		if w := s.nextSessionLoopWait(now, false); w != 80*time.Millisecond {
			t.Fatalf("nextSessionLoopWait(residual overdue, !aborted) = %v, want 80ms", w)
		}

		// Run the REAL runSessionLoop for 220ms with 80ms poll interval:
		// expects ~3 AuthList calls (NOT ~22 calls from 10ms spinning!).
		s.Start()
		time.Sleep(220 * time.Millisecond)
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown error: %v", err)
		}
		calls := host.listCalls.Load()
		if calls < 2 || calls > 5 {
			t.Fatalf("enumerateAccounts calls in 220ms (poll=80ms) = %d, want 2..5 (no 10ms busy spin)", calls)
		}
	})
}

func TestReloginTrackerAbortsStaleRevocationSave(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	credOld := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-relogin-race",
		AccessToken:  "at-old",
		RefreshToken: "rt-old",
	}
	host := newFakeAuthHost()
	host.addCredential("idx-relogin", credOld.FileName(), credOld, nil)

	tracker := authstore.NewReloginTracker()
	cfg := config.Default()
	cfg.AutoDisableOnSessionRevoked = true

	s := New(host, nil, nil, nil, nil, cfg)
	s.SetClock(func() time.Time { return now })
	s.SetReloginTracker(tracker)

	// Record a newer re-login with a different generation key for the same (region, uid).
	credNew := credOld.Clone()
	credNew.AccessToken = "at-new"
	credNew.RefreshToken = "rt-new"
	tracker.Record(region.RegionCN, credOld.UID, credNew.GenerationKey(), now.Add(time.Second))

	// Delayed revocation persistence for credOld arrives before CPA overwrote disk file.
	s.RecordExternalAuthFailure(context.Background(), credOld.FileName(), credOld, authstore.Auth401Classification{
		Kind:         authstore.Auth401SessionRevoked,
		UpstreamCode: "12153",
	}, http.StatusUnauthorized, now)

	host.mu.Lock()
	saves := len(host.saves)
	host.mu.Unlock()
	if saves != 0 {
		t.Fatalf("stale revocation save must be aborted when newer relogin is tracked, got %d saves", saves)
	}
}

func TestAsyncDedupAndAlreadyRevokedShortCircuitAndAutoDisabledKeepalive12153(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("async_dedup_and_already_revoked_short_circuit", func(t *testing.T) {
		cred := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-dedup-1",
			AccessToken:  "at-dedup-1",
			RefreshToken: "rt-dedup-1",
		}
		host := newFakeAuthHost()
		host.addCredential("idx-dedup-1", cred.FileName(), cred, nil)

		// Wrap host to pause first AuthGet so concurrent burst overlaps cleanly.
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var getCount atomic.Int32
		slowHost := &blockingGetAuthHost{
			fakeAuthHost: host,
			onGet: func() {
				if getCount.Add(1) == 1 {
					select {
					case entered <- struct{}{}:
					default:
					}
					<-release
				}
			},
		}

		cfg := config.Default()
		cfg.AutoDisableOnSessionRevoked = true
		s := New(slowHost, nil, nil, nil, nil, cfg)
		s.SetClock(func() time.Time { return now })

		cls := authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"}
		// First async dispatch enters AuthGet and pauses.
		s.RecordExternalAuthFailureAsync(context.Background(), cred.FileName(), cred, cls, http.StatusUnauthorized, now)
		<-entered

		// Concurrent burst of 10 identical calls must be deduplicated in flight.
		for range 10 {
			s.RecordExternalAuthFailureAsync(context.Background(), cred.FileName(), cred, cls, http.StatusUnauthorized, now)
		}
		close(release)

		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.Quiesce(shutCtx); err != nil {
			t.Fatalf("Quiesce error: %v", err)
		}
		host.mu.Lock()
		savesAfterBurst := len(host.saves)
		host.mu.Unlock()
		if savesAfterBurst != 1 {
			t.Fatalf("concurrent 401 burst produced %d saves, want 1", savesAfterBurst)
		}

		// Subsequent synchronous call on already-revoked & disabled file must skip redundant write.
		s.RecordExternalAuthFailure(context.Background(), cred.FileName(), cred, cls, http.StatusUnauthorized, now)
		host.mu.Lock()
		savesAfterRepeat := len(host.saves)
		host.mu.Unlock()
		if savesAfterRepeat != 1 {
			t.Fatalf("already-revoked credential must skip redundant disk write, got %d saves", savesAfterRepeat)
		}
	})

	t.Run("keepalive_auto_disabled_probe_persists_revoked_rt_fp_even_when_auto_disable_on_auth_rejected_false", func(t *testing.T) {
		cred := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          "uid-autodis-12153",
			AccessToken:  "at-ad-1",
			RefreshToken: "rt-ad-1",
			Disabled:     true,
			DisabledBy:   authstore.DisabledBySchedulerAuth,
		}
		host := newFakeAuthHost()
		host.addCredential("idx-ad-12153", cred.FileName(), cred, nil)

		ref := &fakeRefresher{
			fn: func(context.Context, authstore.Credential) (authstore.Credential, error) {
				return authstore.Credential{}, errors.New("12153 Offline user session not found")
			},
		}
		cfg := config.Default()
		cfg.KeepaliveEnabled = true
		cfg.AutoDisableOnAuthRejected = false

		s := New(host, nil, ref, nil, nil, cfg)
		s.SetClock(func() time.Time { return now })
		s.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

		rec, err := s.TriggerNow(context.Background(), TaskKeepalive)
		if err != nil {
			t.Fatalf("TriggerNow(keepalive) error: %v", err)
		}
		if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_disabled_probe_failed" {
			t.Fatalf("unexpected keepalive result: %+v", rec.Results)
		}

		gotResp, err := host.AuthGet(context.Background(), "idx-ad-12153")
		if err != nil {
			t.Fatalf("AuthGet error: %v", err)
		}
		persisted, _, _ := authstore.Parse(gotResp.JSON, region.ProviderCN)
		if !persisted.IsRevokedForCurrentRT() || persisted.SessionRevokedAt == 0 {
			t.Fatalf("auto-disabled probe 12153 must persist revoked_rt_fp regardless of AutoDisableOnAuthRejected: %+v", persisted)
		}
	})
}

func TestAsyncDedupGenerationKeyAllowsNewGenerationWhileOldInFlight(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	credG0 := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-gen-dedup",
		AccessToken:  "at-g0",
		RefreshToken: "rt-g0",
	}
	credG1 := credG0.Clone()
	credG1.AccessToken = "at-g1"
	credG1.RefreshToken = "rt-g1"

	host := newFakeAuthHost()
	host.addCredential("idx-gen-dedup", credG0.FileName(), credG0, nil)

	// Block G0's AuthGet (inside mutateCredentialWithReloginGuard) until G1 is
	// committed to disk and G1's 12153 async save has been dispatched.
	g0InFlight := make(chan struct{}, 1)
	releaseG0 := make(chan struct{})
	var armBlock atomic.Bool
	slowHost := &blockingGetAuthHost{
		fakeAuthHost: host,
		onGet: func() {
			if armBlock.CompareAndSwap(true, false) {
				select {
				case g0InFlight <- struct{}{}:
				default:
				}
				<-releaseG0
			}
		},
	}

	cfg := config.Default()
	cfg.AutoDisableOnSessionRevoked = true
	s := New(slowHost, nil, nil, nil, nil, cfg)
	s.SetClock(func() time.Time { return now })

	// Pre-populate cached metadata so G0 reaches mutateCredentialWithReloginGuard -> AuthGet directly.
	if _, err := s.enumerateAccounts(context.Background()); err != nil {
		t.Fatalf("enumerateAccounts error: %v", err)
	}
	armBlock.Store(true)

	cls := authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"}
	// 1. Dispatch G0 revocation async and wait until it is actively in-flight inside AuthGet.
	s.RecordExternalAuthFailureAsync(context.Background(), credG0.FileName(), credG0, cls, http.StatusUnauthorized, now)
	<-g0InFlight

	// 2. Commit freshly re-logged G1 onto disk while G0 is still in-flight.
	rawG1, err := authstore.Marshal(credG1)
	if err != nil {
		t.Fatalf("Marshal(credG1) error: %v", err)
	}
	host.mu.Lock()
	host.payload["idx-gen-dedup"] = rawG1
	host.mu.Unlock()

	// 3. Trigger 12153 on G1 while G0 is still in-flight: must NOT be dropped by dedup!
	s.RecordExternalAuthFailureAsync(context.Background(), credG1.FileName(), credG1, cls, http.StatusUnauthorized, now.Add(time.Second))

	// 4. Release G0 and wait for both async tasks to finish.
	close(releaseG0)
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.Quiesce(shutCtx); err != nil {
		t.Fatalf("Quiesce error: %v", err)
	}

	// G0 must have skipped writing (AT/RT generation guard saw G1 on disk),
	// while G1 must NOT have been deduped and must have persisted revoked_rt_fp + disabled=true.
	host.mu.Lock()
	saves := len(host.saves)
	host.mu.Unlock()
	if saves != 1 {
		t.Fatalf("expected exactly 1 save (G1 persisted, G0 skipped), got %d", saves)
	}
	resp, err := host.AuthGet(context.Background(), "idx-gen-dedup")
	if err != nil {
		t.Fatalf("AuthGet error: %v", err)
	}
	persisted, _, err := authstore.Parse(resp.JSON, region.ProviderCN)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if persisted.AccessToken != "at-g1" || persisted.RefreshToken != "rt-g1" {
		t.Fatalf("disk tokens corrupted: at=%q rt=%q", persisted.AccessToken, persisted.RefreshToken)
	}
	if !persisted.IsRevokedForCurrentRT() || persisted.RevokedRTFingerprint != authstore.TokenFingerprint("rt-g1") {
		t.Fatalf("G1 revoked_rt_fp not persisted: %+v", persisted)
	}
	if !persisted.Disabled || persisted.DisabledBy != authstore.DisabledBySchedulerAuth {
		t.Fatalf("G1 not auto-disabled: disabled=%v by=%q", persisted.Disabled, persisted.DisabledBy)
	}
}

type blockingGetAuthHost struct {
	*fakeAuthHost
	onGet func()
}

func (h *blockingGetAuthHost) AuthGet(ctx context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	if h.onGet != nil {
		h.onGet()
	}
	return h.fakeAuthHost.AuthGet(ctx, authIndex)
}
