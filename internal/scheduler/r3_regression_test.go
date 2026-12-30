package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type pathAuthHost struct {
	*fakeAuthHost
	paths map[string]string
	ids   map[string]string
}

func (p *pathAuthHost) AuthList(ctx context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	entries, err := p.fakeAuthHost.AuthList(ctx)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if id, ok := p.ids[entries[i].AuthIndex]; ok && id != "" {
			entries[i].ID = id
		}
		if path, ok := p.paths[entries[i].AuthIndex]; ok && path != "" {
			entries[i].Path = path
		}
	}
	return entries, nil
}

func (p *pathAuthHost) AuthGet(ctx context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	resp, err := p.fakeAuthHost.AuthGet(ctx, authIndex)
	if err != nil {
		return resp, err
	}
	if path, ok := p.paths[authIndex]; ok && path != "" {
		resp.Path = path
	}
	return resp, nil
}

// R3 P1-1/P1-2: Default mode zero AuthSave, in-memory revocation guard for
// poolEmptyGuard & keepalive, and subdirectory write refusal in opt-in mode.
func TestR3DefaultZeroAuthSaveMemoryRevocationAndSubdirRefusal(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	t.Run("default_mode_zero_auth_save_and_memory_pool_guard", func(t *testing.T) {
		host := newFakeAuthHost()
		c1 := cnCred("uid-mem-rev-1", now.Add(time.Hour).Unix())
		c1.RefreshToken = "rt-mem-1"
		c2 := cnCred("uid-mem-rev-2", now.Add(10*24*time.Hour).Unix())
		c2.RefreshToken = "rt-mem-2"
		c2.LastRefreshAt = now.Unix()
		host.addCredential("idx-mem-1", "", c1, nil)
		host.addCredential("idx-mem-2", "", c2, nil)
		httpClient := &fakeHTTPClient{
			handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				if req.Headers.Get("X-User-Id") == "uid-mem-rev-1" {
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusUnauthorized,
						Body:       []byte(`{"code":12153,"msg":"Offline user session not found"}`),
					}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
			},
		}

		// Default config has AutoDisableOnAuthRejected=false, AutoDisableOnSessionRevoked=true, KeepaliveEnabled=false, ProactiveRefreshEnabled=false.
		// Setting AutoDisableOnSessionRevoked=false here exercises the persisted-revocation-without-disable + poolEmptyGuard path.
		cfg := config.Default()
		if cfg.AutoDisableOnAuthRejected || !cfg.AutoDisableOnSessionRevoked || cfg.KeepaliveEnabled || cfg.ProactiveRefreshEnabled {
			t.Fatalf("defaults violated: %+v", cfg)
		}
		cfg.AutoDisableOnSessionRevoked = false
		var refCalls atomic.Int32
		ref := &fakeRefresher{
			fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
				refCalls.Add(1)
				cred.AccessToken = "at-new"
				cred.RefreshToken = "rt-new"
				cred.ExpiresAt = now.Add(24 * time.Hour).Unix()
				return cred, nil
			},
		}
		sched := New(host, httpClient, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })
		sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

		// 1. Trigger checkin on c1 -> confirmed 12153 always persists revocation metadata
		//    (even when AutoDisableOnAuthRejected=false) without disabling when AutoDisableOnSessionRevoked=false.
		rec, err := sched.TriggerAccountTask(context.Background(), "idx-mem-1", TaskCheckin)
		if err != nil {
			t.Fatalf("TriggerAccountTask checkin: %v", err)
		}
		if len(rec.Results) != 1 || rec.Results[0].Status != "auth_failed" {
			t.Fatalf("checkin results = %+v, want auth_failed", rec.Results)
		}
		if len(host.savedCalls()) != 1 {
			t.Fatalf("confirmed 12153 must persist revocation metadata via AuthSave, got %d", len(host.savedCalls()))
		}

		// 2. Snapshot reflects SessionRevoked=true for c1.
		snaps := sched.Accounts(context.Background())
		var snap1 AccountSnapshot
		for _, s := range snaps {
			if s.AuthIndex == "idx-mem-1" {
				snap1 = s
			}
		}
		if !snap1.SessionRevoked || snap1.ConsecutiveAuthFailures != 1 {
			t.Fatalf("expected in-memory SessionRevoked=true & failures=1, got %+v", snap1)
		}

		// 3. poolEmptyGuard excludes c1 because c1 is revoked in memory (so c2 cannot be auto-disabled!).
		accounts, _ := sched.enumerateAccounts(context.Background())
		var acct2 loadedAccount
		for _, a := range accounts {
			if a.AuthIndex == "idx-mem-2" {
				acct2 = a
			}
		}
		guardStatus, guardOK := sched.poolEmptyGuard(context.Background(), acct2)
		if guardOK || guardStatus != poolGuardProtected {
			t.Fatalf("poolEmptyGuard failed to exclude in-memory revoked c1: status=%v ok=%v", guardStatus, guardOK)
		}

		// 4. Default mode (KeepaliveEnabled=false) skips keepalive with 0 refresher calls and 0 AuthSave.
		kaRec, err := sched.TriggerNow(context.Background(), TaskKeepalive)
		if err != nil {
			t.Fatalf("TriggerNow keepalive: %v", err)
		}
		kaByKey := indexResultsByKey(kaRec.Results)
		if kaByKey["workbuddy-cn:uid-mem-rev-1"].Status != "skipped_keepalive_disabled" {
			t.Fatalf("default mode keepalive status = %q, want skipped_keepalive_disabled", kaByKey["workbuddy-cn:uid-mem-rev-1"].Status)
		}
		if refCalls.Load() != 0 {
			t.Fatalf("keepalive probed under default disabled config: refCalls=%d", refCalls.Load())
		}
		if len(host.savedCalls()) != 1 {
			t.Fatalf("default mode keepalive must make 0 additional AuthSave calls, got %d total", len(host.savedCalls()))
		}

		// 4b. Even when KeepaliveEnabled=true, scheduled keepalive skips c1 in memory with 0 refresher calls.
		cfgKA := cfg
		cfgKA.KeepaliveEnabled = true
		sched.Reconfigure(cfgKA)
		kaRec2, err := sched.TriggerNow(context.Background(), TaskKeepalive)
		if err != nil {
			t.Fatalf("TriggerNow keepalive (opt-in): %v", err)
		}
		kaByKey2 := indexResultsByKey(kaRec2.Results)
		if kaByKey2["workbuddy-cn:uid-mem-rev-1"].Status != "skipped_session_revoked" {
			t.Fatalf("opt-in keepalive status for in-memory revoked c1 = %q, want skipped_session_revoked", kaByKey2["workbuddy-cn:uid-mem-rev-1"].Status)
		}
		if refCalls.Load() != 0 {
			t.Fatalf("keepalive probed in-memory revoked account: refCalls=%d", refCalls.Load())
		}

		// 5. Replacing RT1 -> RT-fresh automatically lifts in-memory revocation.
		c1Fresh := c1.Clone()
		c1Fresh.RefreshToken = "rt-mem-fresh"
		rawFresh, _ := authstore.Marshal(c1Fresh)
		host.mu.Lock()
		host.payload["idx-mem-1"] = rawFresh
		host.mu.Unlock()
		snapsAfter := sched.Accounts(context.Background())
		for _, s := range snapsAfter {
			if s.AuthIndex == "idx-mem-1" && s.SessionRevoked {
				t.Fatalf("expected SessionRevoked=false after RT rotation, got %+v", s)
			}
		}
	})

	t.Run("opt_in_refuses_blind_auth_save_for_subdirectory_files", func(t *testing.T) {
		base := newFakeAuthHost()
		cSub1 := cnCred("uid-subdir-1", now.Add(time.Hour).Unix())
		cSub2 := cnCred("uid-subdir-2", now.Add(time.Hour).Unix())
		base.addCredential("idx-sub-id", "", cSub1, nil)
		base.addCredential("idx-sub-path", "", cSub2, nil)

		host := &pathAuthHost{
			fakeAuthHost: base,
			ids: map[string]string{
				"idx-sub-id": "team-a/" + cSub1.FileName(),
			},
			paths: map[string]string{
				"idx-sub-id":   "/var/lib/cpa/auths/team-a/" + cSub1.FileName(),
				"idx-sub-path": "/var/lib/cpa/auths/team-b/" + cSub2.FileName(),
			},
		}

		cfg := config.Default()
		cfg.AutoDisableOnAuthRejected = true
		sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetHostAuthDir("/var/lib/cpa/auths")

		accounts, err := sched.enumerateAccounts(context.Background())
		if err != nil || len(accounts) != 2 {
			t.Fatalf("enumerateAccounts: len=%d err=%v", len(accounts), err)
		}
		for _, acct := range accounts {
			if _, err := sched.mutateCredential(context.Background(), acct, func(latest *authstore.Credential) bool {
				latest.ConsecutiveAuthFailures++
				return true
			}); !errors.Is(err, ErrSubdirectoryAuthReadOnly) {
				t.Fatalf("mutateCredential(%s) err = %v, want ErrSubdirectoryAuthReadOnly", acct.AuthIndex, err)
			}
			if _, err := sched.SetAccountSkipTasks(context.Background(), acct.AuthIndex, true); !errors.Is(err, ErrAccountReadOnly) {
				t.Fatalf("SetAccountSkipTasks(%s) err = %v, want ErrAccountReadOnly", acct.AuthIndex, err)
			}
		}
		if len(base.savedCalls()) != 0 {
			t.Fatalf("subdirectory files must make 0 AuthSave calls, got %d", len(base.savedCalls()))
		}
	})
}

// Neon P2-1: checkActivityStreak must never log raw upstream msg (only status and code).
func TestR3CheckActivityStreakLogsStructuredStatusCodeWithoutMsg(t *testing.T) {
	const secretMsg = "SYNTHETIC_SECRET_STREAK_MSG_9985"
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"non_2xx", http.StatusBadRequest, `{"code":4001,"msg":"bad streak ` + secretMsg + `"}`},
		{"biz_error_200", http.StatusOK, `{"code":5002,"msg":"biz err ` + secretMsg + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := &captureSchedLogger{}
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{
						StatusCode: tc.status,
						Body:       []byte(tc.body),
					}, nil
				},
			}
			sched := New(newFakeAuthHost(), httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, logger, config.Default())
			sched.SetClock(func() time.Time { return now })

			acct := loadedAccount{
				Key:    "workbuddy-cn:uid-streak-log",
				Region: region.RegionCN,
				Cred:   cnCred("uid-streak-log", now.Add(time.Hour).Unix()),
			}
			cfg := config.Default()
			ep := cfg.EndpointsForProfile(region.RegionCN, region.CNProfileLegacy)
			details := map[string]any{}
			st, authStatus := sched.checkActivityStreak(context.Background(), cfg, acct, ep, http.Header{}, details)
			if st != nil || authStatus != "" {
				t.Fatalf("unexpected return: st=%+v authStatus=%q", st, authStatus)
			}
			if len(logger.entries) == 0 {
				t.Fatal("expected warning log entry")
			}
			for _, fields := range logger.entries {
				if _, hasMsg := fields["msg"]; hasMsg {
					t.Fatalf("checkActivityStreak log must NOT include raw msg field: %+v", fields)
				}
				if _, hasStatus := fields["status"]; !hasStatus {
					t.Fatalf("checkActivityStreak log missing structured status: %+v", fields)
				}
				if _, hasCode := fields["code"]; !hasCode {
					t.Fatalf("checkActivityStreak log missing structured code: %+v", fields)
				}
				raw, _ := json.Marshal(fields)
				if strings.Contains(string(raw), secretMsg) {
					t.Fatalf("checkActivityStreak log leaked secret msg: %s", string(raw))
				}
			}
		})
	}
}

// Neon P2-2: RefreshAccountGrowth short-circuits for CN Desktop accounts with 0 upstream HTTP calls.
func TestR3RefreshAccountGrowthShortCircuitsCNDesktop(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	host := newFakeAuthHost()
	desktop := cnCred("uid-cn-desktop-growth", now.Add(48*time.Hour).Unix())
	desktop.EnterpriseID = ""
	desktop.CNProfile = region.CNProfileDesktop
	host.addCredential("idx-cn-desktop", "", desktop, nil)

	var httpCalls atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			httpCalls.Add(1)
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
		},
	}

	sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	snap, err := sched.RefreshAccountGrowth(context.Background(), "idx-cn-desktop")
	if err != nil {
		t.Fatalf("RefreshAccountGrowth(desktop): %v", err)
	}
	if snap.AuthIndex != "idx-cn-desktop" || snap.CNProfile != region.CNProfileDesktop || snap.Growth != nil {
		t.Fatalf("unexpected desktop growth snapshot: %+v", snap)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("CN Desktop RefreshAccountGrowth must make 0 upstream calls, got %d", httpCalls.Load())
	}
}

// GPT P2-8: Even with proactive_refresh_enabled=true and a near-expiry legacy
// credential, switching to cn_profile=desktop during pacer wait must skip BEFORE
// ensureFreshCredential — 0 refresh calls AND 0 upstream HTTP calls.
func TestR3SideEffectTasksSwitchToDesktopWithProactiveRefreshMakesZeroCalls(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	legacyNearExpiry := cnCred("uid-switch-proactive", now.Add(2*time.Minute).Unix())
	legacyNearExpiry.CNProfile = region.CNProfileLegacy
	desktopNearExpiry := legacyNearExpiry.Clone()
	desktopNearExpiry.CNProfile = region.CNProfileDesktop

	for _, kind := range []TaskKind{TaskActivity, TaskTravel, TaskExperimental} {
		t.Run(string(kind), func(t *testing.T) {
			base := newFakeAuthHost()
			base.addCredential("idx-switch-proactive", "", legacyNearExpiry, nil)
			// 1st AuthGet is during enumerateAccounts (returns legacy near-expiry);
			// 2nd AuthGet inside run*Account after pacer wait returns desktop!
			host := &switchingAuthGetHost{
				fakeAuthHost:    base,
				switchAfterGets: 1,
				switchCred:      desktopNearExpiry,
			}
			var refreshCalls atomic.Int32
			refresher := &fakeRefresher{
				fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
					refreshCalls.Add(1)
					return cred, nil
				},
			}
			var httpCalls atomic.Int32
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					httpCalls.Add(1)
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
				},
			}
			cfg := config.Default()
			cfg.ProactiveRefreshEnabled = true
			cfg.ExperimentalActivityTasksEnabled = true
			sched := New(host, httpClient, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })
			sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-switch-proactive", kind)
			if err != nil {
				t.Fatalf("TriggerAccountTask(%s): %v", kind, err)
			}
			if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_unsupported_profile" {
				t.Fatalf("%s results = %+v, want skipped_unsupported_profile", kind, rec.Results)
			}
			if refreshCalls.Load() != 0 {
				t.Fatalf("%s triggered %d proactive refresh calls after switching to desktop, want 0", kind, refreshCalls.Load())
			}
			if httpCalls.Load() != 0 {
				t.Fatalf("%s made %d upstream HTTP calls after switching to desktop, want 0", kind, httpCalls.Load())
			}
		})
	}
}
