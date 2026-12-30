package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type stubSessionClient struct {
	mu          sync.Mutex
	reportCalls []authstore.Credential
	hbCalls     []authstore.Credential
	reportFn    func(ctx context.Context, cred authstore.Credential) (SessionLifecycleOutcome, error)
	hbFn        func(ctx context.Context, cred authstore.Credential) (SessionLifecycleOutcome, error)
}

func (c *stubSessionClient) ReportSession(ctx context.Context, cred authstore.Credential) (SessionLifecycleOutcome, error) {
	c.mu.Lock()
	c.reportCalls = append(c.reportCalls, cred.Clone())
	fn := c.reportFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, cred)
	}
	return SessionLifecycleOutcome{Active: true, HTTPStatus: http.StatusOK}, nil
}

func (c *stubSessionClient) HeartbeatSession(ctx context.Context, cred authstore.Credential) (SessionLifecycleOutcome, error) {
	c.mu.Lock()
	c.hbCalls = append(c.hbCalls, cred.Clone())
	fn := c.hbFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, cred)
	}
	return SessionLifecycleOutcome{Active: true, HTTPStatus: http.StatusOK}, nil
}

type stubCNBreaker struct {
	mu      sync.Mutex
	open    bool
	revoked []string
}

func (b *stubCNBreaker) IsOpen(reg region.Region) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return reg == region.RegionCN && b.open
}

func (b *stubCNBreaker) RecordRevocation(reg region.Region, uid string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if reg == region.RegionCN {
		b.revoked = append(b.revoked, uid)
	}
	return false
}

func TestSessionLifecycleStartupReportJitterHeartbeatAndGuards(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clockFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	// Build 5 accounts:
	// 1. CN desktop root (no device_id -> must deterministically derive and persist)
	// 2. CN desktop subdirectory (no device_id -> read-only guard: NO save, still reports in memory)
	// 3. CN desktop disabled (must be skipped)
	// 4. CN legacy enabled (must NEVER invoke 5.13.x endpoints)
	// 5. Global enabled (must NEVER invoke 5.13.x endpoints)
	deskRoot := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-desk-root",
		AccessToken:  "at-dr",
		RefreshToken: "rt-dr",
		CNProfile:    region.CNProfileDesktop,
	}
	deskSub := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-desk-sub",
		AccessToken:  "at-ds",
		RefreshToken: "rt-ds",
		CNProfile:    region.CNProfileDesktop,
	}
	deskDis := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-desk-dis",
		AccessToken:  "at-dd",
		RefreshToken: "rt-dd",
		Disabled:     true,
		CNProfile:    region.CNProfileDesktop,
	}
	cnLegacy := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-cn-leg",
		AccessToken:  "at-leg",
		RefreshToken: "rt-leg",
		CNProfile:    region.CNProfileLegacy,
	}
	glAcct := authstore.Credential{
		Type:         region.ProviderGlobal,
		Realm:        string(region.RegionGlobal),
		UID:          "uid-gl",
		AccessToken:  "at-gl",
		RefreshToken: "rt-gl",
	}

	host := newFakeAuthHost()
	host.addCredential("idx-desk-root", deskRoot.FileName(), deskRoot, &pluginapi.HostAuthFileEntry{
		ID:        deskRoot.FileName(),
		AuthIndex: "idx-desk-root",
		Name:      deskRoot.FileName(),
		Path:      "/data/auth/" + deskRoot.FileName(),
		Provider:  region.ProviderCN,
		Type:      region.ProviderCN,
	})
	host.addCredential("idx-desk-sub", deskSub.FileName(), deskSub, &pluginapi.HostAuthFileEntry{
		ID:        deskSub.FileName(),
		AuthIndex: "idx-desk-sub",
		Name:      deskSub.FileName(),
		Path:      "/data/auth/nested/" + deskSub.FileName(),
		Provider:  region.ProviderCN,
		Type:      region.ProviderCN,
	})
	host.addCredential("idx-desk-dis", deskDis.FileName(), deskDis, nil)
	host.addCredential("idx-cn-leg", cnLegacy.FileName(), cnLegacy, nil)
	host.addCredential("idx-gl", glAcct.FileName(), glAcct, nil)

	cfg := config.Default()
	cfg.CNSessionLifecycleEnabled = true
	cfg.CNDeviceName = "MacBook-Pro"

	sessClient := &stubSessionClient{}
	breaker := &stubCNBreaker{}

	s := New(host, nil, nil, nil, nil, cfg)
	s.SetHostAuthDir("/data/auth")
	s.SetClock(clockFn)
	s.SetSleepFunc(func(context.Context, time.Duration) error { return nil })
	s.SetSessionStartupStagger(0)
	// Pin RNG to 0 -> jitter lands at -10% (3240s).
	s.SetRandIntn(func(int) int { return 0 })
	s.SetCNRevocationBreaker(breaker)
	s.SetSessionLifecycleClient(sessClient)

	// Verify 3600s ± 10% jitter bounds.
	s.SetRandIntn(func(int) int { return 0 })
	if d := s.nextSessionHeartbeatDelay(3600 * time.Second); d != 3240*time.Second {
		t.Fatalf("min jitter delay = %v, want 3240s", d)
	}
	s.SetRandIntn(func(n int) int { return n - 1 })
	if d := s.nextSessionHeartbeatDelay(3600 * time.Second); d != 3960*time.Second {
		t.Fatalf("max jitter delay = %v, want 3960s", d)
	}
	// Reset to midpoint (3600s) for tick test.
	s.SetRandIntn(func(n int) int { return n / 2 })

	// Tick 1: Startup ReportSession runs for deskRoot and deskSub ONLY.
	s.RunSessionLifecycleTick(context.Background())

	sessClient.mu.Lock()
	if len(sessClient.reportCalls) != 2 {
		t.Fatalf("startup ReportSession calls = %d, want 2 (got %+v)", len(sessClient.reportCalls), sessClient.reportCalls)
	}
	if len(sessClient.hbCalls) != 0 {
		t.Fatalf("expected 0 heartbeats on startup tick, got %d", len(sessClient.hbCalls))
	}
	reportedUIDs := map[string]string{}
	for _, c := range sessClient.reportCalls {
		reportedUIDs[c.UID] = c.DeviceID
	}
	sessClient.mu.Unlock()

	wantRootDevID := authstore.DeterministicDeviceID("uid-desk-root")
	wantSubDevID := authstore.DeterministicDeviceID("uid-desk-sub")
	if reportedUIDs["uid-desk-root"] != wantRootDevID {
		t.Fatalf("deskRoot reported device_id = %q, want %q", reportedUIDs["uid-desk-root"], wantRootDevID)
	}
	if reportedUIDs["uid-desk-sub"] != wantSubDevID {
		t.Fatalf("deskSub reported device_id = %q, want %q", reportedUIDs["uid-desk-sub"], wantSubDevID)
	}
	if _, leaked := reportedUIDs["uid-cn-leg"]; leaked {
		t.Fatal("CN legacy account must NEVER invoke ReportSession")
	}
	if _, leaked := reportedUIDs["uid-gl"]; leaked {
		t.Fatal("Global account must NEVER invoke ReportSession")
	}

	// Root auth file persisted deterministic device_id; subdirectory auth file was NOT written.
	host.mu.Lock()
	rootRaw := host.payload["idx-desk-root"]
	saveNames := make(map[string]int, len(host.saves))
	for _, sv := range host.saves {
		saveNames[sv.Name]++
	}
	host.mu.Unlock()

	if saveNames[deskRoot.FileName()] != 1 {
		t.Fatalf("expected 1 AuthSave for root CN desktop cred, got %d", saveNames[deskRoot.FileName()])
	}
	if saveNames[deskSub.FileName()] != 0 {
		t.Fatalf("subdirectory auth file must NOT be saved (read-only guard), got %d", saveNames[deskSub.FileName()])
	}
	persistedRoot, _, _ := authstore.Parse(rootRaw, region.ProviderCN)
	if persistedRoot.DeviceID != wantRootDevID {
		t.Fatalf("persisted root device_id = %q, want %q", persistedRoot.DeviceID, wantRootDevID)
	}

	// Tick 2 before heartbeat due (+30m): no new report or heartbeat.
	advance(30 * time.Minute)
	s.RunSessionLifecycleTick(context.Background())
	sessClient.mu.Lock()
	if len(sessClient.reportCalls) != 2 || len(sessClient.hbCalls) != 0 {
		t.Fatalf("unexpected calls before heartbeat due: reports=%d hb=%d", len(sessClient.reportCalls), len(sessClient.hbCalls))
	}
	sessClient.mu.Unlock()

	// Tick 3 while CN breaker is OPEN (even after due): skipped completely!
	advance(40 * time.Minute) // total +70m > 60m
	breaker.mu.Lock()
	breaker.open = true
	breaker.mu.Unlock()
	s.RunSessionLifecycleTick(context.Background())
	sessClient.mu.Lock()
	if len(sessClient.hbCalls) != 0 {
		t.Fatalf("breaker-open tick must skip heartbeats, got %d", len(sessClient.hbCalls))
	}
	sessClient.mu.Unlock()

	// Tick 4 after breaker closes: HeartbeatSession fires for both CN desktop accounts.
	breaker.mu.Lock()
	breaker.open = false
	breaker.mu.Unlock()
	s.RunSessionLifecycleTick(context.Background())
	sessClient.mu.Lock()
	if len(sessClient.hbCalls) != 2 {
		t.Fatalf("expected 2 heartbeats after due + breaker closed, got %d", len(sessClient.hbCalls))
	}
	sessClient.mu.Unlock()
}

func TestSessionHeartbeatNonFatalDegradationAnd12153RevocationPersistence(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	clockFn := func() time.Time { return now }

	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-hb-12153",
		AccessToken:  "at-hb-1",
		RefreshToken: "rt-hb-1",
		CNProfile:    region.CNProfileDesktop,
		DeviceID:     "dev-hb-1",
	}
	host := newFakeAuthHost()
	host.addCredential("idx-hb-12153", cred.FileName(), cred, nil)
	cfg := config.Default()
	cfg.CNSessionLifecycleEnabled = true
	cfg.AutoDisableOnSessionRevoked = true

	breaker := &stubCNBreaker{}
	sessClient := &stubSessionClient{
		reportFn: func(ctx context.Context, c authstore.Credential) (SessionLifecycleOutcome, error) {
			// Simulate 404 non-fatal degradation on startup report.
			return SessionLifecycleOutcome{HTTPStatus: http.StatusNotFound}, errors.New("upstream status 404")
		},
		hbFn: func(ctx context.Context, c authstore.Credential) (SessionLifecycleOutcome, error) {
			// Simulate 12153 confirmed revocation on heartbeat.
			return SessionLifecycleOutcome{
				Revoked:      true,
				HTTPStatus:   http.StatusUnauthorized,
				UpstreamCode: "12153",
				Classification: authstore.Auth401Classification{
					Kind:         authstore.Auth401SessionRevoked,
					UpstreamCode: "12153",
				},
			}, errors.New("workbuddy session dead")
		},
	}

	s := New(host, nil, nil, nil, nil, cfg)
	s.SetClock(clockFn)
	s.SetSleepFunc(func(context.Context, time.Duration) error { return nil })
	s.SetSessionStartupStagger(0)
	s.SetRandIntn(func(n int) int { return n / 2 }) // exact 3600s
	s.SetCNRevocationBreaker(breaker)
	s.SetSessionLifecycleClient(sessClient)

	// Tick 1: ReportSession gets 404 -> non-fatal degradation (zero saves, no breaker trigger).
	s.RunSessionLifecycleTick(context.Background())
	// Immediate Tick 1b: must NOT retry storm!
	s.RunSessionLifecycleTick(context.Background())
	sessClient.mu.Lock()
	if len(sessClient.reportCalls) != 1 || len(sessClient.hbCalls) != 0 {
		t.Fatalf("404 report must not retry storm: reports=%d hb=%d", len(sessClient.reportCalls), len(sessClient.hbCalls))
	}
	sessClient.mu.Unlock()
	host.mu.Lock()
	if len(host.saves) != 0 {
		t.Fatalf("404 report must not persist revocation/disable, got %d saves", len(host.saves))
	}
	host.mu.Unlock()

	// Advance 61 minutes -> HeartbeatSession runs and receives 12153 -> persists revocation + auto-disables + notifies breaker!
	now = now.Add(61 * time.Minute)
	s.RunSessionLifecycleTick(context.Background())

	host.mu.Lock()
	rawSaved := host.payload["idx-hb-12153"]
	saveCount := len(host.saves)
	host.mu.Unlock()
	if saveCount != 1 {
		t.Fatalf("expected 1 revocation persistence save after 12153 heartbeat, got %d", saveCount)
	}
	var savedObj map[string]any
	_ = json.Unmarshal(rawSaved, &savedObj)
	persisted, _, _ := authstore.Parse(rawSaved, region.ProviderCN)
	if !persisted.IsRevokedForCurrentRT() || persisted.SessionRevokedAt == 0 || !persisted.Disabled || persisted.DisabledBy != authstore.DisabledBySchedulerAuth {
		t.Fatalf("12153 heartbeat did not persist full Pack 1.2 revocation metadata: %+v", persisted)
	}
	breaker.mu.Lock()
	revokedUIDs := append([]string(nil), breaker.revoked...)
	breaker.mu.Unlock()
	if len(revokedUIDs) != 1 || revokedUIDs[0] != "uid-hb-12153" {
		t.Fatalf("12153 heartbeat did not notify Pack 2A breaker: %v", revokedUIDs)
	}

	// Next tick after revocation skips the revoked account completely.
	now = now.Add(2 * time.Hour)
	s.RunSessionLifecycleTick(context.Background())
	sessClient.mu.Lock()
	if len(sessClient.hbCalls) != 1 {
		t.Fatalf("revoked account must be skipped on subsequent ticks, hbCalls=%d", len(sessClient.hbCalls))
	}
	sessClient.mu.Unlock()
}

func TestSessionLifecycleLoopStartReconfigureShutdown(t *testing.T) {
	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-loop-1",
		AccessToken:  "at-loop-1",
		RefreshToken: "rt-loop-1",
		CNProfile:    region.CNProfileDesktop,
		DeviceID:     "dev-loop-1",
	}
	host := newFakeAuthHost()
	host.addCredential("idx-loop-1", cred.FileName(), cred, nil)
	cfg := config.Default()
	cfg.SchedulerEnabled = true
	cfg.CNSessionLifecycleEnabled = true
	cfg.CheckinEnabled = false
	cfg.ActivityEnabled = false
	cfg.TravelEnabled = false

	reportDone := make(chan struct{}, 1)
	sessClient := &stubSessionClient{
		reportFn: func(ctx context.Context, c authstore.Credential) (SessionLifecycleOutcome, error) {
			select {
			case reportDone <- struct{}{}:
			default:
			}
			return SessionLifecycleOutcome{Active: true, HTTPStatus: http.StatusOK}, nil
		},
	}

	s := New(host, nil, nil, nil, nil, cfg)
	s.SetSessionStartupDelay(0)
	s.SetSessionStartupStagger(0)
	s.SetSessionHeartbeatInterval(time.Hour)
	s.SetSessionLifecycleClient(sessClient)
	s.Start()

	select {
	case <-reportDone:
	case <-time.After(2 * time.Second):
		t.Fatal("background session lifecycle loop did not execute startup ReportSession")
	}

	// Disable via Reconfigure -> stops session loop cleanly.
	cfgOff := cfg
	cfgOff.CNSessionLifecycleEnabled = false
	s.Reconfigure(cfgOff)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}
}
