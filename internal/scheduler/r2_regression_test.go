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

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type failingAuthSaveHost struct {
	*fakeAuthHost
	saveErr error
}

func (f *failingAuthSaveHost) AuthSave(ctx context.Context, name string, raw json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	if f.saveErr != nil {
		return pluginapi.HostAuthSaveResponse{}, f.saveErr
	}
	return f.fakeAuthHost.AuthSave(ctx, name, raw)
}

type switchingAuthGetHost struct {
	*fakeAuthHost
	switchAfterGets int32
	gets            atomic.Int32
	switchCred      authstore.Credential
}

func (s *switchingAuthGetHost) AuthGet(ctx context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	n := s.gets.Add(1)
	if n > s.switchAfterGets {
		raw, err := authstore.Marshal(s.switchCred)
		if err != nil {
			return pluginapi.HostAuthGetResponse{}, err
		}
		return pluginapi.HostAuthGetResponse{Name: s.switchCred.FileName(), JSON: json.RawMessage(raw)}, nil
	}
	return s.fakeAuthHost.AuthGet(ctx, authIndex)
}

// P1-6: Barriered concurrent host RT2 commit during Scheduler refresh failure/success,
// saveErr never reports auto_disabled, and poolEmptyGuard excludes revoked dead accounts.
func TestR2SchedulerGenerationIsolationSaveFailureAndPoolGuard(t *testing.T) {
	now := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)

	t.Run("handleAuthFailure_skips_when_host_commits_RT2_concurrently", func(t *testing.T) {
		host := newFakeAuthHost()
		c1 := cnCred("uid-race-fail", now.Add(time.Hour).Unix())
		c1.AccessToken = "at-gen1"
		c1.RefreshToken = "rt-gen1"
		host.addCredential("idx-race-fail", "", c1, nil)

		refreshEntered := make(chan struct{})
		hostCommitted := make(chan struct{})
		refresher := &fakeRefresher{
			fn: func(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
				close(refreshEntered)
				<-hostCommitted
				return authstore.Credential{}, errors.New("workbuddy session revoked (12153)")
			},
		}

		cfg := config.Default()
		cfg.KeepaliveEnabled = true
		cfg.AutoDisableOnAuthRejected = true
		cfg.AuthFailureDisableThreshold = 1
		sched := New(host, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })

		done := make(chan error, 1)
		go func() {
			_, err := sched.TriggerNow(context.Background(), TaskKeepalive)
			done <- err
		}()

		<-refreshEntered
		c2 := c1.Clone()
		c2.AccessToken = "at-gen2"
		c2.RefreshToken = "rt-gen2"
		raw2, _ := authstore.Marshal(c2)
		if _, err := host.AuthSave(context.Background(), c1.FileName(), json.RawMessage(raw2)); err != nil {
			t.Fatalf("host commit RT2: %v", err)
		}
		savesAfterHost := len(host.savedCalls())
		close(hostCommitted)

		if err := <-done; err != nil {
			t.Fatalf("TriggerNow keepalive err: %v", err)
		}
		if len(host.savedCalls()) != savesAfterHost {
			t.Fatalf("scheduler wrote over RT2 after stale failure: before=%d after=%d", savesAfterHost, len(host.savedCalls()))
		}
		gotResp, _ := host.AuthGet(context.Background(), "idx-race-fail")
		got, _, _ := authstore.Parse(gotResp.JSON, region.ProviderCN)
		if got.RefreshToken != "rt-gen2" || got.ConsecutiveAuthFailures != 0 || got.Disabled || got.IsRevokedForCurrentRT() {
			t.Fatalf("RT2 polluted by stale RT1 failure: %+v", got)
		}
	})

	t.Run("applyRefreshedToken_never_clears_newer_generation_state", func(t *testing.T) {
		acctCred := cnCred("uid-apply-iso", now.Add(time.Hour).Unix())
		acctCred.AccessToken = "at-1"
		acctCred.RefreshToken = "rt-1"

		latest := acctCred.Clone()
		latest.AccessToken = "at-2"
		latest.RefreshToken = "rt-2"
		latest.ConsecutiveAuthFailures = 2
		latest.MarkSessionRevoked(now)
		latest.Disabled = true
		latest.DisabledBy = authstore.DisabledBySchedulerAuth

		refreshed := acctCred.Clone()
		refreshed.AccessToken = "at-1-stale"
		refreshed.RefreshToken = "rt-1-stale"

		changed := applyRefreshedToken(&latest, acctCred, refreshed, now.Unix())
		if changed {
			t.Fatal("applyRefreshedToken must return changed=false when latest rotated")
		}
		if latest.RefreshToken != "rt-2" || latest.ConsecutiveAuthFailures != 2 || !latest.IsRevokedForCurrentRT() || !latest.Disabled {
			t.Fatalf("applyRefreshedToken mutated newer generation: %+v", latest)
		}
	})

	t.Run("saveErr_never_reports_auto_disabled_or_sets_keyDisabled", func(t *testing.T) {
		base := newFakeAuthHost()
		c1 := cnCred("uid-save-err-1", now.Add(time.Hour).Unix())
		c2 := cnCred("uid-save-err-2", now.Add(48*time.Hour).Unix())
		base.addCredential("idx-se-1", "", c1, nil)
		base.addCredential("idx-se-2", "", c2, nil)

		host := &failingAuthSaveHost{fakeAuthHost: base, saveErr: errors.New("disk full")}
		refresher := &fakeRefresher{
			fn: func(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
				return authstore.Credential{}, errors.New("workbuddy session revoked (12153)")
			},
		}
		cfg := config.Default()
		cfg.KeepaliveEnabled = true
		cfg.AutoDisableOnAuthRejected = true
		cfg.AuthFailureDisableThreshold = 1
		sched := New(host, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })

		rec, err := sched.TriggerAccountTask(context.Background(), "idx-se-1", TaskKeepalive)
		if err != nil {
			t.Fatalf("TriggerAccountTask err: %v", err)
		}
		if len(rec.Results) != 1 {
			t.Fatalf("results len=%d, want 1", len(rec.Results))
		}
		if rec.Results[0].Status == "auto_disabled" {
			t.Fatalf("save failure must never report auto_disabled: %+v", rec.Results[0])
		}
		if rec.Results[0].Status != "failed" {
			t.Fatalf("status = %q, want failed", rec.Results[0].Status)
		}
		sched.mu.Lock()
		disabledInMem := sched.keyDisabled["workbuddy-cn:uid-save-err-1"]
		sched.mu.Unlock()
		if disabledInMem {
			t.Fatal("save failure must not mark keyDisabled in memory")
		}
	})

	t.Run("poolEmptyGuard_excludes_revoked_dead_account", func(t *testing.T) {
		host := newFakeAuthHost()
		dead := cnCred("uid-dead-backup", now.Add(48*time.Hour).Unix())
		dead.MarkSessionRevoked(now) // Disabled=false, but confirmed SessionRevoked!
		healthy := cnCred("uid-only-healthy", now.Add(time.Hour).Unix())
		host.addCredential("idx-dead", "", dead, nil)
		host.addCredential("idx-healthy", "", healthy, nil)

		cfg := config.Default()
		cfg.AutoDisableOnAuthRejected = true
		cfg.AuthFailureDisableThreshold = 1
		sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })

		accounts, _ := sched.enumerateAccounts(context.Background())
		var target loadedAccount
		for _, a := range accounts {
			if a.Cred.UID == "uid-only-healthy" {
				target = a
			}
		}
		updated, autoDisabled, err := sched.handleAuthFailure(
			context.Background(),
			cfg,
			target,
			target.Cred,
			RefreshErrorAuthRejected,
			errors.New("401 rejected"),
		)
		if err != nil {
			t.Fatalf("handleAuthFailure err: %v", err)
		}
		if autoDisabled || updated.Disabled {
			t.Fatalf("poolEmptyGuard failed to exclude revoked dead account: autoDisabled=%v disabled=%v", autoDisabled, updated.Disabled)
		}
	})
}

// P1-7: Growth probe and checkin task history never leak synthetic secrets.
func TestR2SchedulerGrowthAndCheckinNeverLeakSecrets(t *testing.T) {
	const (
		secretAT = "SYNTHETIC_SECRET_AT_9981"
		secretRT = "SYNTHETIC_SECRET_RT_9982"
	)
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	host := newFakeAuthHost()
	c := cnCred("uid-secret-sched", now.Add(48*time.Hour).Unix())
	c.EnterpriseID = ""
	c.AccessToken = secretAT
	c.RefreshToken = secretRT
	host.addCredential("idx-secret-sched", "", c, nil)

	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusBadRequest,
				Body:       []byte(`{"code":4001,"msg":"upstream failed ` + secretAT + ` ` + secretRT + `"}`),
			}, nil
		},
	}

	sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	if _, err := sched.RefreshAccountGrowth(context.Background(), "idx-secret-sched"); err == nil {
		t.Fatal("expected RefreshAccountGrowth error")
	} else if strings.Contains(err.Error(), secretAT) || strings.Contains(err.Error(), secretRT) {
		t.Fatalf("RefreshAccountGrowth leaked secret: %q", err.Error())
	}

	rec, err := sched.TriggerAccountTask(context.Background(), "idx-secret-sched", TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerAccountTask checkin err: %v", err)
	}
	rawRec, _ := json.Marshal(rec)
	if strings.Contains(string(rawRec), secretAT) || strings.Contains(string(rawRec), secretRT) {
		t.Fatalf("checkin task record leaked secret: %s", string(rawRec))
	}
}

// P1-9: activity, travel, and experimental re-check Desktop profile after wait/reload
// and return skipped_unsupported_profile with 0 upstream HTTP calls.
func TestR2SideEffectTasksRecheckDesktopProfileAfterReload(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	legacy := cnCred("uid-switch-desktop", now.Add(48*time.Hour).Unix())
	legacy.CNProfile = region.CNProfileLegacy
	desktop := legacy.Clone()
	desktop.CNProfile = region.CNProfileDesktop

	for _, kind := range []TaskKind{TaskActivity, TaskTravel, TaskExperimental} {
		t.Run(string(kind), func(t *testing.T) {
			base := newFakeAuthHost()
			base.addCredential("idx-switch", "", legacy, nil)
			// 1st AuthGet happens during loadAccounts (returns legacy);
			// subsequent AuthGet inside the task after pacer.WaitNext returns desktop.
			host := &switchingAuthGetHost{
				fakeAuthHost:    base,
				switchAfterGets: 1,
				switchCred:      desktop,
			}
			var httpCalls atomic.Int32
			httpClient := &fakeHTTPClient{
				handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					httpCalls.Add(1)
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
				},
			}
			cfg := config.Default()
			cfg.ExperimentalActivityTasksEnabled = true
			sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-switch", kind)
			if err != nil {
				t.Fatalf("TriggerAccountTask(%s) err: %v", kind, err)
			}
			if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_unsupported_profile" {
				t.Fatalf("%s results = %+v, want skipped_unsupported_profile", kind, rec.Results)
			}
			if httpCalls.Load() != 0 {
				t.Fatalf("%s made %d upstream HTTP calls after switching to desktop, want 0", kind, httpCalls.Load())
			}
		})
	}
}
