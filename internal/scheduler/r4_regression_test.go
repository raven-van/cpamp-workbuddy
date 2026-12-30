package scheduler

import (
	"context"
	"errors"
	"fmt"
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

// R4 P1-1: Under default config (keepalive_enabled=false), both batch and
// single-account manual keepalive on due root credentials and auto-disabled
// credentials MUST skip with skipped_keepalive_disabled, 0 refresh calls, and
// 0 host.auth.save calls.
func TestR4DefaultModeManualKeepaliveZeroRefreshAndZeroSave(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	host := newFakeAuthHost()

	dueRoot := cnCred("uid-due-root", now.Add(-1*time.Hour).Unix())
	dueRoot.RefreshToken = "rt-due-root"
	host.addCredential("idx-due-root", "", dueRoot, nil)

	autoDis := cnCred("uid-auto-dis", now.Add(-1*time.Hour).Unix())
	autoDis.RefreshToken = "rt-auto-dis"
	autoDis.Disabled = true
	autoDis.DisabledBy = authstore.DisabledBySchedulerAuth
	autoDis.DisabledReason = "auto-disabled"
	host.addCredential("idx-auto-dis", "", autoDis, nil)

	var refreshCalls atomic.Int32
	refresher := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			refreshCalls.Add(1)
			cred.AccessToken = "refreshed-at"
			cred.RefreshToken = "refreshed-rt"
			cred.ExpiresAt = now.Add(48 * time.Hour).Unix()
			return cred, nil
		},
	}

	cfg := config.Default()
	if cfg.KeepaliveEnabled || cfg.ProactiveRefreshEnabled || cfg.AutoDisableOnAuthRejected {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	sched := New(host, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	// 1. Batch manual keepalive.
	batchRec, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("TriggerNow(keepalive): %v", err)
	}
	if len(batchRec.Results) != 2 {
		t.Fatalf("batch results len = %d, want 2", len(batchRec.Results))
	}
	for _, r := range batchRec.Results {
		if r.Status != "skipped_keepalive_disabled" {
			t.Fatalf("batch account %s status = %q, want skipped_keepalive_disabled", r.AuthIndex, r.Status)
		}
	}

	// 2. Single-account manual keepalive for both accounts.
	for _, idx := range []string{"idx-due-root", "idx-auto-dis"} {
		rec, err := sched.TriggerAccountTask(context.Background(), idx, TaskKeepalive)
		if err != nil {
			t.Fatalf("TriggerAccountTask(%s, keepalive): %v", idx, err)
		}
		if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_keepalive_disabled" {
			t.Fatalf("single account %s results = %+v, want skipped_keepalive_disabled", idx, rec.Results)
		}
	}

	if refreshCalls.Load() != 0 {
		t.Fatalf("default mode manual keepalive triggered %d refresh calls, want 0", refreshCalls.Load())
	}
	if len(host.savedCalls()) != 0 {
		t.Fatalf("default mode manual keepalive triggered %d AuthSave calls, want 0", len(host.savedCalls()))
	}
}

// R4 P1-2: Subdirectory write protection:
//  1. Unknown hostAuthDir + absolute resp.Path + basename ID -> conservative refusal.
//  2. Known hostAuthDir + subdirectory file under opt-in keepalive & proactive
//     refresh -> pre-refresh check skips with 0 refresh calls and 0 AuthSave calls.
func TestR4SubdirectoryConservativeRefusalAndPreRefreshCheck(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	t.Run("unknown_host_auth_dir_conservatively_refuses_abs_path", func(t *testing.T) {
		base := newFakeAuthHost()
		cSub := cnCred("uid-unknown-dir", now.Add(-1*time.Hour).Unix())
		base.addCredential("idx-sub-abs", "workbuddy-cn-1.json", cSub, nil)

		host := &pathAuthHost{
			fakeAuthHost: base,
			ids: map[string]string{
				"idx-sub-abs": "workbuddy-cn-1.json",
			},
			paths: map[string]string{
				"idx-sub-abs": "/data/auth/sub/workbuddy-cn-1.json",
			},
		}

		cfg := config.Default()
		cfg.AutoDisableOnAuthRejected = true
		cfg.KeepaliveEnabled = true
		cfg.ProactiveRefreshEnabled = true
		var refreshCalls atomic.Int32
		refresher := &fakeRefresher{
			fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
				refreshCalls.Add(1)
				return cred, nil
			},
		}
		// Intentionally do NOT call SetHostAuthDir.
		sched := New(host, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })

		accounts, err := sched.enumerateAccounts(context.Background())
		if err != nil || len(accounts) != 1 {
			t.Fatalf("enumerateAccounts: len=%d err=%v", len(accounts), err)
		}
		if sched.canSafelyPersistAccount(context.Background(), accounts[0]) {
			t.Fatal("expected canSafelyPersistAccount=false when hostAuthDir is unknown and path is absolute")
		}
		if _, err := sched.mutateCredential(context.Background(), accounts[0], func(latest *authstore.Credential) bool {
			latest.ConsecutiveAuthFailures++
			return true
		}); !errors.Is(err, ErrSubdirectoryAuthReadOnly) {
			t.Fatalf("mutateCredential err = %v, want ErrSubdirectoryAuthReadOnly", err)
		}
		if _, err := sched.SetAccountSkipTasks(context.Background(), "idx-sub-abs", true); !errors.Is(err, ErrAccountReadOnly) {
			t.Fatalf("SetAccountSkipTasks err = %v, want ErrAccountReadOnly", err)
		}
		if len(base.savedCalls()) != 0 {
			t.Fatalf("expected 0 AuthSave calls, got %d", len(base.savedCalls()))
		}
	})

	t.Run("known_auth_dir_subdir_skips_before_refresh_in_opt_in_keepalive_and_proactive", func(t *testing.T) {
		base := newFakeAuthHost()
		cDue := cnCred("uid-sub-due", now.Add(2*time.Minute).Unix())
		cDue.RefreshToken = "rt-sub-due"
		base.addCredential("idx-sub-due", "workbuddy-cn-1.json", cDue, nil)

		cAuto := cnCred("uid-sub-auto", now.Add(-1*time.Hour).Unix())
		cAuto.RefreshToken = "rt-sub-auto"
		cAuto.Disabled = true
		cAuto.DisabledBy = authstore.DisabledBySchedulerAuth
		base.addCredential("idx-sub-auto", "workbuddy-cn-2.json", cAuto, nil)

		host := &pathAuthHost{
			fakeAuthHost: base,
			ids: map[string]string{
				"idx-sub-due":  "workbuddy-cn-1.json",
				"idx-sub-auto": "workbuddy-cn-2.json",
			},
			paths: map[string]string{
				"idx-sub-due":  "/data/auth/sub/workbuddy-cn-1.json",
				"idx-sub-auto": "/data/auth/sub/workbuddy-cn-2.json",
			},
		}

		var refreshCalls atomic.Int32
		refresher := &fakeRefresher{
			fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
				refreshCalls.Add(1)
				cred.AccessToken = "should-never-happen"
				cred.RefreshToken = "should-never-happen-rt"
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
		cfg.KeepaliveEnabled = true
		cfg.ProactiveRefreshEnabled = true
		cfg.AutoDisableOnAuthRejected = true
		sched := New(host, httpClient, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })
		sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })
		sched.SetHostAuthDir("/data/auth")

		// 1. Batch keepalive.
		kaBatch, err := sched.TriggerNow(context.Background(), TaskKeepalive)
		if err != nil {
			t.Fatalf("TriggerNow(keepalive): %v", err)
		}
		for _, r := range kaBatch.Results {
			if r.Status != "skipped_readonly_subdir" {
				t.Fatalf("batch keepalive %s status = %q, want skipped_readonly_subdir", r.AuthIndex, r.Status)
			}
		}

		// 2. Single-account keepalive (manual) for both normal and auto-disabled.
		for _, idx := range []string{"idx-sub-due", "idx-sub-auto"} {
			kaOne, err := sched.TriggerAccountTask(context.Background(), idx, TaskKeepalive)
			if err != nil {
				t.Fatalf("TriggerAccountTask(%s, keepalive): %v", idx, err)
			}
			if len(kaOne.Results) != 1 || kaOne.Results[0].Status != "skipped_readonly_subdir" {
				t.Fatalf("single keepalive %s results = %+v, want skipped_readonly_subdir", idx, kaOne.Results)
			}
		}

		// 3. Maintenance proactive refresh via checkin.
		ckRec, err := sched.TriggerAccountTask(context.Background(), "idx-sub-due", TaskCheckin)
		if err != nil {
			t.Fatalf("TriggerAccountTask(checkin): %v", err)
		}
		if len(ckRec.Results) != 1 || ckRec.Results[0].Status != "skipped_readonly_subdir" {
			t.Fatalf("checkin proactive refresh results = %+v, want skipped_readonly_subdir", ckRec.Results)
		}

		if refreshCalls.Load() != 0 {
			t.Fatalf("subdirectory credentials triggered %d refresh calls, want 0", refreshCalls.Load())
		}
		if httpCalls.Load() != 0 {
			t.Fatalf("subdirectory proactive skip triggered %d upstream HTTP calls, want 0", httpCalls.Load())
		}
		if len(base.savedCalls()) != 0 {
			t.Fatalf("subdirectory credentials triggered %d AuthSave calls, want 0", len(base.savedCalls()))
		}
	})
}

// R4 P1-4: Via real task entry (runCheckinAccount), fractional {"code":12153.5}
// on HTTP 401 and HTTP 200 must NEVER classify as SessionRevoked or write a
// memory/disk revocation guard; {"code":12153,"data":{"code":0}} MUST be
// recognized as 12153 SessionRevoked.
func TestR4CheckinStrictJSONCodeRejectsFractionalAndPrefersNonZero(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name              string
		httpStatus        int
		body              string
		autoDisableOptIn  bool
		wantRevoked       bool
		wantStatus        string
		wantErrorContains string
	}{
		{
			name:              "401_fractional_12153_5_default",
			httpStatus:        http.StatusUnauthorized,
			body:              `{"code":12153.5,"msg":"bad"}`,
			autoDisableOptIn:  false,
			wantRevoked:       false,
			wantStatus:        "auth_failed",
			wantErrorContains: "auth rejected (code=none",
		},
		{
			name:              "401_fractional_12153_5_opt_in",
			httpStatus:        http.StatusUnauthorized,
			body:              `{"code":12153.5,"msg":"bad"}`,
			autoDisableOptIn:  true,
			wantRevoked:       false,
			wantStatus:        "auth_failed",
			wantErrorContains: "auth rejected (code=none",
		},
		{
			name:              "200_fractional_12153_5_default",
			httpStatus:        http.StatusOK,
			body:              `{"code":12153.5,"msg":"bad"}`,
			autoDisableOptIn:  false,
			wantRevoked:       false,
			wantStatus:        "failed",
			wantErrorContains: "code=-1",
		},
		{
			name:              "200_top_12153_beats_nested_zero",
			httpStatus:        http.StatusOK,
			body:              `{"code":12153,"data":{"code":0}}`,
			autoDisableOptIn:  false,
			wantRevoked:       true,
			wantStatus:        "auto_disabled",
			wantErrorContains: "session revoked (code=12153",
		},
		{
			name:              "401_top_12153_beats_nested_zero",
			httpStatus:        http.StatusUnauthorized,
			body:              `{"code":12153,"data":{"code":0}}`,
			autoDisableOptIn:  true,
			wantRevoked:       true,
			wantStatus:        "auto_disabled",
			wantErrorContains: "session revoked (code=12153",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeAuthHost()
			c := cnCred("uid-strict-"+tc.name, now.Add(48*time.Hour).Unix())
			c.RefreshToken = "rt-strict-" + tc.name
			host.addCredential("idx-strict", "", c, nil)

			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{
						StatusCode: tc.httpStatus,
						Headers:    http.Header{"Content-Type": []string{"application/json"}},
						Body:       []byte(tc.body),
					}, nil
				},
			}
			cfg := config.Default()
			cfg.AutoDisableOnAuthRejected = tc.autoDisableOptIn
			cfg.AuthFailureDisableThreshold = 3
			sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })
			sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-strict", TaskCheckin)
			if err != nil {
				t.Fatalf("TriggerAccountTask checkin: %v", err)
			}
			if len(rec.Results) != 1 {
				t.Fatalf("results len = %d, want 1", len(rec.Results))
			}
			gotRes := rec.Results[0]
			if gotRes.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (err=%q)", gotRes.Status, tc.wantStatus, gotRes.Error)
			}
			if tc.wantErrorContains != "" && !strings.Contains(gotRes.Error, tc.wantErrorContains) {
				t.Fatalf("error = %q, want substring %q", gotRes.Error, tc.wantErrorContains)
			}

			snaps := sched.Accounts(context.Background())
			if len(snaps) != 1 {
				t.Fatalf("snaps len = %d, want 1", len(snaps))
			}
			if snaps[0].SessionRevoked != tc.wantRevoked {
				t.Fatalf("snapshot SessionRevoked = %v, want %v", snaps[0].SessionRevoked, tc.wantRevoked)
			}
			diskResp, _ := host.AuthGet(context.Background(), "idx-strict")
			diskCred, _, _ := authstore.Parse(diskResp.JSON, region.ProviderCN)
			if tc.wantRevoked {
				if !diskCred.IsRevokedForCurrentRT() || diskCred.SessionRevokedAt == 0 || !diskCred.Disabled {
					t.Fatalf("confirmed 12153 must persist revocation & auto-disable: %+v", diskCred)
				}
			} else if tc.autoDisableOptIn {
				if diskCred.IsRevokedForCurrentRT() {
					t.Fatalf("disk IsRevokedForCurrentRT = true, want false")
				}
			} else if len(host.savedCalls()) != 0 {
				t.Fatalf("default mode non-revoked failure wrote %d AuthSave calls, want 0", len(host.savedCalls()))
			}
		})
	}
}

// R4 P2-1 (Neon P2-1): Under default mode (proactive_refresh_enabled=false),
// a confirmed session-revoked account executing checkin MUST return
// skipped_session_revoked with 0 upstream HTTP requests.
func TestR4DefaultModeCheckinSkipsRevokedAccountWithZeroHTTP(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	for _, mode := range []string{"memory_revoked", "disk_revoked"} {
		t.Run(mode, func(t *testing.T) {
			host := newFakeAuthHost()
			c := cnCred("uid-rev-skip-"+mode, now.Add(48*time.Hour).Unix())
			c.RefreshToken = "rt-rev-skip-" + mode
			if mode == "disk_revoked" {
				c.MarkSessionRevoked(now)
			}
			host.addCredential("idx-rev-skip", "", c, nil)

			var httpCalls atomic.Int32
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					httpCalls.Add(1)
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
				},
			}
			cfg := config.Default()
			sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })
			sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

			if mode == "memory_revoked" {
				sched.recordMemoryAuthFailure("workbuddy-cn:uid-rev-skip-"+mode, authGenerationFingerprint(c), 0, RefreshErrorSessionDead, now)
			}

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-rev-skip", TaskCheckin)
			if err != nil {
				t.Fatalf("TriggerAccountTask(checkin): %v", err)
			}
			if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_session_revoked" {
				t.Fatalf("checkin results = %+v, want skipped_session_revoked", rec.Results)
			}
			if httpCalls.Load() != 0 {
				t.Fatalf("revoked account checkin made %d upstream HTTP calls, want 0", httpCalls.Load())
			}
		})
	}
}

// R4 P2-2 (GPT P2-8 residual): Enumeration AND first reload both return Legacy,
// while the second reload inside ensureFreshCredential switches to near-expiry
// Desktop (with proactive_refresh_enabled=true) -> all three side-effect tasks
// (activity/travel/experimental) make 0 proactive refreshes and 0 upstream HTTP calls.
func TestR4SideEffectTasksSecondReloadSwitchesToDesktopZeroCalls(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	legacyNearExpiry := cnCred("uid-switch-2nd", now.Add(2*time.Minute).Unix())
	legacyNearExpiry.CNProfile = region.CNProfileLegacy
	desktopNearExpiry := legacyNearExpiry.Clone()
	desktopNearExpiry.CNProfile = region.CNProfileDesktop

	for _, kind := range []TaskKind{TaskActivity, TaskTravel, TaskExperimental} {
		t.Run(string(kind), func(t *testing.T) {
			base := newFakeAuthHost()
			base.addCredential("idx-switch-2nd", "", legacyNearExpiry, nil)
			// AuthGet #1 (enumerateAccounts): Legacy
			// AuthGet #2 (run*Account first reload after pacer): Legacy
			// AuthGet #3 (ensureFreshCredential reload): near-expiry Desktop!
			host := &switchingAuthGetHost{
				fakeAuthHost:    base,
				switchAfterGets: 2,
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

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-switch-2nd", kind)
			if err != nil {
				t.Fatalf("TriggerAccountTask(%s): %v", kind, err)
			}
			if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_unsupported_profile" {
				t.Fatalf("%s results = %+v, want skipped_unsupported_profile", kind, rec.Results)
			}
			if refreshCalls.Load() != 0 {
				t.Fatalf("%s made %d proactive refreshes on 2nd-reload desktop switch, want 0", kind, refreshCalls.Load())
			}
			if httpCalls.Load() != 0 {
				t.Fatalf("%s made %d upstream HTTP calls on 2nd-reload desktop switch, want 0", kind, httpCalls.Load())
			}
		})
	}
}

// R4 P2-3 (Neon P2-2): Opt-in AutoDisableOnAuthRejected=true + subdirectory
// credential receiving 401/12153 refuses AuthSave yet still records in-memory
// failure/revocation so snapshot exposes session_revoked=true.
func TestR4OptInSubdirectoryTask12153RecordsMemoryRevocation(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	base := newFakeAuthHost()
	cSub := cnCred("uid-sub-rev-mem", now.Add(48*time.Hour).Unix())
	cSub.RefreshToken = "rt-sub-rev-mem"
	base.addCredential("idx-sub-rev", "workbuddy-cn-sub.json", cSub, nil)

	host := &pathAuthHost{
		fakeAuthHost: base,
		ids: map[string]string{
			"idx-sub-rev": "workbuddy-cn-sub.json",
		},
		paths: map[string]string{
			"idx-sub-rev": "/data/auth/sub/workbuddy-cn-sub.json",
		},
	}

	var httpCalls atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			httpCalls.Add(1)
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				Body:       []byte(`{"code":12153,"msg":"Offline user session not found"}`),
			}, nil
		},
	}

	cfg := config.Default()
	cfg.AutoDisableOnAuthRejected = true
	sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })
	sched.SetHostAuthDir("/data/auth")

	rec, err := sched.TriggerAccountTask(context.Background(), "idx-sub-rev", TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerAccountTask(checkin): %v", err)
	}
	if len(rec.Results) != 1 || rec.Results[0].Status != "failed" {
		t.Fatalf("results = %+v, want failed (persist failed)", rec.Results)
	}
	if len(base.savedCalls()) != 0 {
		t.Fatalf("subdirectory file must make 0 AuthSave calls, got %d", len(base.savedCalls()))
	}

	snaps := sched.Accounts(context.Background())
	if len(snaps) != 1 || !snaps[0].SessionRevoked || snaps[0].ConsecutiveAuthFailures != 1 {
		t.Fatalf("expected snapshot SessionRevoked=true & failures=1 after subdir 12153, got %+v", snaps)
	}
	if st := sched.Status(); st.SessionRevokedAccounts != 1 {
		t.Fatalf("Status.SessionRevokedAccounts = %d, want 1", st.SessionRevokedAccounts)
	}

	// Next checkin skips immediately with 0 additional HTTP calls.
	rec2, err := sched.TriggerAccountTask(context.Background(), "idx-sub-rev", TaskCheckin)
	if err != nil {
		t.Fatalf("2nd TriggerAccountTask(checkin): %v", err)
	}
	if len(rec2.Results) != 1 || rec2.Results[0].Status != "skipped_session_revoked" {
		t.Fatalf("2nd checkin results = %+v, want skipped_session_revoked", rec2.Results)
	}
	if httpCalls.Load() != 1 {
		t.Fatalf("2nd checkin after subdir revocation made extra HTTP calls: total=%d", httpCalls.Load())
	}
}

// R4 P2-4 (Neon P2-3): Bounded memAuthState (max 8 generations/account, max 256
// accounts, 24h TTL, oldest eviction) and exact generation isolation without
// wildcard leakage when an AT-only credential transitions to an RT credential.
func TestR4BoundedMemAuthStateEvictionTTLAndATOnlyIsolation(t *testing.T) {
	baseNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curNow := baseNow

	t.Run("at_only_isolated_from_subsequent_rt_and_rotated_at", func(t *testing.T) {
		host := newFakeAuthHost()
		atOnly := cnCred("uid-at-only", baseNow.Add(48*time.Hour).Unix())
		atOnly.AccessToken = "at-only-v1"
		atOnly.RefreshToken = ""
		host.addCredential("idx-at-only", "", atOnly, nil)

		sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
		sched.SetClock(func() time.Time { return curNow })

		sched.recordMemoryAuthFailure("workbuddy-cn:uid-at-only", authGenerationFingerprint(atOnly), 0, RefreshErrorSessionDead, curNow)
		snaps1 := sched.Accounts(context.Background())
		if len(snaps1) != 1 || snaps1[0].ConsecutiveAuthFailures != 1 || !snaps1[0].SessionRevoked {
			t.Fatalf("AT-only cred should observe its own memory state: %+v", snaps1)
		}

		// Re-login supplies a real RT -> must NOT inherit AT-only failure count or revocation.
		withRT := atOnly.Clone()
		withRT.AccessToken = "at-with-rt-v2"
		withRT.RefreshToken = "rt-brand-new"
		rawWithRT, _ := authstore.Marshal(withRT)
		host.mu.Lock()
		host.payload["idx-at-only"] = rawWithRT
		host.mu.Unlock()

		snaps2 := sched.Accounts(context.Background())
		if len(snaps2) != 1 || snaps2[0].ConsecutiveAuthFailures != 0 || snaps2[0].SessionRevoked {
			t.Fatalf("RT credential erroneously inherited AT-only failure/revocation state: %+v", snaps2)
		}
	})

	t.Run("per_account_max_8_generations_and_24h_ttl", func(t *testing.T) {
		sched := New(newFakeAuthHost(), &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
		sched.SetClock(func() time.Time { return curNow })

		for i := range 12 {
			ts := baseNow.Add(time.Duration(i) * time.Minute)
			sched.recordMemoryAuthFailure("acct-gen-cap", fmt.Sprintf("rt-fp-%02d", i), 0, RefreshErrorAuthRejected, ts)
		}
		sched.mu.Lock()
		bucket := sched.memAuthState["acct-gen-cap"]
		genCount := len(bucket.gens)
		_, oldestKept := bucket.gens["rt-fp-00"]
		_, newestKept := bucket.gens["rt-fp-11"]
		sched.mu.Unlock()

		if genCount != memAuthStateMaxGenerations {
			t.Fatalf("per-account generation count = %d, want %d", genCount, memAuthStateMaxGenerations)
		}
		if oldestKept {
			t.Fatal("expected oldest generation rt-fp-00 to be evicted")
		}
		if !newestKept {
			t.Fatal("expected newest generation rt-fp-11 to be retained")
		}

		// Advance clock past 24h TTL -> entry expires on lookup.
		curNow = baseNow.Add(memAuthStateTTL + time.Hour)
		sched.mu.Lock()
		_, stillThere := sched.lookupMemoryAuthStateLocked("acct-gen-cap", "rt-fp-11", curNow)
		sched.mu.Unlock()
		if stillThere {
			t.Fatal("expected entry to expire after 24h TTL")
		}
		curNow = baseNow
	})

	t.Run("global_max_256_accounts_oldest_evicted", func(t *testing.T) {
		sched := New(newFakeAuthHost(), &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
		sched.SetClock(func() time.Time { return baseNow })

		for i := range 300 {
			ts := baseNow.Add(time.Duration(i) * time.Second)
			sched.recordMemoryAuthFailure(fmt.Sprintf("acct-%03d", i), "rt-fp-1", 0, RefreshErrorAuthRejected, ts)
		}
		sched.mu.Lock()
		acctCount := len(sched.memAuthState)
		_, oldestPresent := sched.memAuthState["acct-000"]
		_, newestPresent := sched.memAuthState["acct-299"]
		sched.mu.Unlock()

		if acctCount != memAuthStateMaxAccounts {
			t.Fatalf("global account bucket count = %d, want %d", acctCount, memAuthStateMaxAccounts)
		}
		if oldestPresent {
			t.Fatal("expected oldest account acct-000 to be evicted")
		}
		if !newestPresent {
			t.Fatal("expected newest account acct-299 to be retained")
		}
	})
}
