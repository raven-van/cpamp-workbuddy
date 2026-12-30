package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type failingAuthGetHost struct {
	*fakeAuthHost
	getErr     error
	corruptRaw []byte
}

func (f *failingAuthGetHost) AuthGet(ctx context.Context, index string) (pluginapi.HostAuthGetResponse, error) {
	if f.getErr != nil {
		return pluginapi.HostAuthGetResponse{}, f.getErr
	}
	if f.corruptRaw != nil {
		return pluginapi.HostAuthGetResponse{JSON: f.corruptRaw}, nil
	}
	return f.fakeAuthHost.AuthGet(ctx, index)
}

func TestOptionADefaultsNoProactiveRefreshAndReadOnlyGrowth(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	nearExpiry := now.Add(2 * time.Minute).Unix()

	def := config.Default()
	if def.KeepaliveEnabled || def.ProactiveRefreshEnabled {
		t.Fatalf("Option A defaults violated: KeepaliveEnabled=%v ProactiveRefreshEnabled=%v", def.KeepaliveEnabled, def.ProactiveRefreshEnabled)
	}

	authHost := newFakeAuthHost()
	cred := cnCred("uid-opt-a", nearExpiry)
	authHost.addCredential("idx-opt-a", "", cred, nil)

	var refreshCalls atomic.Int32
	refresher := &fakeRefresher{
		fn: func(_ context.Context, c authstore.Credential) (authstore.Credential, error) {
			refreshCalls.Add(1)
			return c, nil
		},
	}
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"tasks":[]}}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ExperimentalActivityTasksEnabled = true
	cfg.ActivityReportCount = 1
	cfg.AccountDelayMinSeconds = 0
	cfg.AccountDelayMaxSeconds = 0
	sched := New(authHost, httpClient, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	for _, kind := range []TaskKind{TaskCheckin, TaskActivity, TaskTravel, TaskExperimental} {
		if _, err := sched.TriggerAccountTask(context.Background(), "idx-opt-a", kind); err != nil {
			t.Fatalf("TriggerAccountTask(%s) error: %v", kind, err)
		}
	}
	if refreshCalls.Load() != 0 {
		t.Fatalf("default config must NOT proactively refresh RT during maintenance tasks, got %d calls", refreshCalls.Load())
	}

	// RefreshAccountGrowth must be strictly read-only: 0 AuthSave and 0 RefreshCredential calls.
	savesBefore := len(authHost.savedCalls())
	if _, err := sched.RefreshAccountGrowth(context.Background(), "idx-opt-a"); err != nil {
		t.Fatalf("RefreshAccountGrowth error: %v", err)
	}
	if len(authHost.savedCalls()) != savesBefore {
		t.Fatalf("RefreshAccountGrowth must NEVER call AuthSave (before=%d after=%d)", savesBefore, len(authHost.savedCalls()))
	}
	if refreshCalls.Load() != 0 {
		t.Fatalf("RefreshAccountGrowth must NEVER call RefreshCredential, got %d", refreshCalls.Load())
	}
}

func TestMutateCredentialAbortsOnAuthGetAndParseError(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	base := newFakeAuthHost()
	cred := cnCred("uid-mutate-safe", now.Add(time.Hour).Unix())
	base.addCredential("idx-mutate", "", cred, nil)

	acct := loadedAccount{
		Key:       "workbuddy-cn:uid-mutate-safe",
		AuthIndex: "idx-mutate",
		FileName:  cred.FileName(),
		Provider:  region.ProviderCN,
		Region:    region.RegionCN,
		Cred:      cred,
	}

	// 1. AuthGet failure -> must abort with error and 0 AuthSave calls.
	hostErr := &failingAuthGetHost{fakeAuthHost: base, getErr: errors.New("disk IO timeout")}
	sched1 := New(hostErr, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	if _, err := sched1.mutateCredential(context.Background(), acct, func(latest *authstore.Credential) bool {
		latest.ConsecutiveAuthFailures = 99
		return true
	}); err == nil {
		t.Fatal("expected mutateCredential error on AuthGet failure")
	}
	if len(base.savedCalls()) != 0 {
		t.Fatalf("AuthGet failure must abort save (0 AuthSave calls), got %d", len(base.savedCalls()))
	}

	// 2. Corrupt JSON on disk -> must abort with error and 0 AuthSave calls.
	hostCorrupt := &failingAuthGetHost{fakeAuthHost: base, corruptRaw: []byte(`{corrupt json`)}
	sched2 := New(hostCorrupt, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	if _, err := sched2.mutateCredential(context.Background(), acct, func(latest *authstore.Credential) bool {
		latest.ConsecutiveAuthFailures = 99
		return true
	}); err == nil {
		t.Fatal("expected mutateCredential error on corrupt JSON")
	}
	if len(base.savedCalls()) != 0 {
		t.Fatalf("corrupt JSON must abort save (0 AuthSave calls), got %d", len(base.savedCalls()))
	}
}

func TestApplyRefreshedTokenSameSecondAndManualDisable(t *testing.T) {
	nowSec := int64(1_798_000_000)

	// Case 1: Another writer rotated tokens in the SAME second (LastRefreshAt equal).
	snapshot := cnCred("uid-same-sec", nowSec+3600)
	snapshot.AccessToken = "at-1"
	snapshot.RefreshToken = "rt-1"
	snapshot.LastRefreshAt = nowSec

	latest := snapshot.Clone()
	latest.AccessToken = "at-newer-same-sec"
	latest.RefreshToken = "rt-newer-same-sec"
	latest.LastRefreshAt = nowSec
	latest.Disabled = true
	latest.DisabledBy = "" // manual disable

	refreshed := snapshot.Clone()
	refreshed.AccessToken = "at-older-worker"
	refreshed.RefreshToken = "rt-older-worker"
	refreshed.LastRefreshAt = nowSec

	applyRefreshedToken(&latest, snapshot, refreshed, nowSec)
	if latest.AccessToken != "at-newer-same-sec" || latest.RefreshToken != "rt-newer-same-sec" {
		t.Fatalf("same-second concurrent rotation was clobbered: %+v", latest)
	}
	if !latest.Disabled {
		t.Fatal("manual Disabled must NEVER be cleared by applyRefreshedToken")
	}
}

func TestKeepaliveSessionRevokedDeadAccountGuardAndReloginRecovery(t *testing.T) {
	now := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	// Single CN account -> protected by pool-empty guard (remains Disabled: false).
	deadCred := cnCred("uid-revoked-solo", now.Add(1*time.Hour).Unix())
	deadCred.RefreshToken = "rt-dead-v1"
	authHost.addCredential("idx-revoked", "", deadCred, nil)

	var refCalls atomic.Int32
	ref := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			refCalls.Add(1)
			if cred.RefreshToken == "rt-dead-v1" {
				return authstore.Credential{}, &pluginabi.Error{
					Code:       "authentication_error",
					HTTPStatus: http.StatusUnauthorized,
					Message:    "code 12153 Offline user session not found",
				}
			}
			cred.AccessToken = "at-recovered-v2"
			cred.RefreshToken = "rt-recovered-v3"
			cred.ExpiresAt = now.Add(24 * time.Hour).Unix()
			cred.LastRefreshAt = now.Unix()
			return cred, nil
		},
	}

	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnSessionRevoked = false
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	// Run 1: hits confirmed 12153 -> persists RevokedRTFingerprint + SessionRevokedAt.
	rec1, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive run 1 error: %v", err)
	}
	if rec1.Results[0].Status != "auth_failed" {
		t.Fatalf("run 1 status = %q, want auth_failed", rec1.Results[0].Status)
	}
	got1Resp, _ := authHost.AuthGet(context.Background(), "idx-revoked")
	got1, _, _ := authstore.Parse(got1Resp.JSON, region.ProviderCN)
	if !got1.IsRevokedForCurrentRT() || got1.SessionRevokedAt == 0 {
		t.Fatalf("expected persisted revoked_rt_fp and session_revoked_at, got %+v", got1)
	}

	// Run 2 (scheduled / batch keepalive even 2 hours later, even though pool-empty guard kept Disabled=false):
	// MUST skip with skipped_session_revoked and ZERO additional refresher calls!
	now = now.Add(2 * time.Hour)
	rec2, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive run 2 error: %v", err)
	}
	if rec2.Results[0].Status != "skipped_session_revoked" {
		t.Fatalf("run 2 status = %q, want skipped_session_revoked", rec2.Results[0].Status)
	}
	if refCalls.Load() != 1 {
		t.Fatalf("dead-account guard failed: refresher calls = %d, want 1", refCalls.Load())
	}

	// Re-login replaces RT with rt-new-v2 on the existing credential file -> guard clears automatically and keepalive refreshes!
	relogged := got1.Clone()
	relogged.RefreshToken = "rt-new-v2"
	reloggedRaw, _ := authstore.Marshal(relogged)
	if _, err := authHost.AuthSave(context.Background(), relogged.FileName(), reloggedRaw); err != nil {
		t.Fatalf("AuthSave relogged error: %v", err)
	}
	rec3, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive run 3 after relogin error: %v", err)
	}
	if rec3.Results[0].Status != "refreshed" {
		t.Fatalf("run 3 after relogin status = %q, want refreshed", rec3.Results[0].Status)
	}
	if refCalls.Load() != 2 {
		t.Fatalf("expected 2 total refresher calls after relogin, got %d", refCalls.Load())
	}
}

type captureSchedLogger struct {
	mu      sync.Mutex
	entries []map[string]any
}

func (l *captureSchedLogger) Log(_ context.Context, _, _ string, fields map[string]any) {
	cp := make(map[string]any, len(fields))
	for k, v := range fields {
		cp[k] = v
	}
	l.mu.Lock()
	l.entries = append(l.entries, cp)
	l.mu.Unlock()
}

func TestSchedulerSanitizedDisabledReasonAndLogsZeroSecretLeak(t *testing.T) {
	const secretAT = "SYNTHETIC_SECRET_AT_9981"
	const secretRT = "SYNTHETIC_SECRET_RT_9982"

	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	c1 := cnCred("u998", now.Add(24*time.Hour).Unix())
	c1.AccessToken = secretAT
	c1.RefreshToken = secretRT
	c1.ConsecutiveAuthFailures = 2 // next auth failure reaches threshold 3 -> auto-disable
	authHost.addCredential("idx-1", "", c1, nil)
	// Second healthy CN account so pool-empty guard permits auto-disable of idx-1.
	authHost.addCredential("idx-2", "", cnCred("uid-healthy-2", now.Add(24*time.Hour).Unix()), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers: http.Header{
					"Content-Type":     []string{"text/html"},
					"WWW-Authenticate": []string{`Bearer error="invalid_token", error_description="Session has been revoked ` + secretRT + `"`},
				},
				Body: []byte(`<html>openresty ` + secretAT + ` ` + secretRT + `</html>`),
			}, nil
		},
	}

	logger := &captureSchedLogger{}
	cfg := config.Default()
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, logger, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerAccountTask(context.Background(), "idx-1", TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerAccountTask(checkin) error: %v", err)
	}
	if rec.Results[0].Status != "auto_disabled" {
		t.Fatalf("status = %q, want auto_disabled", rec.Results[0].Status)
	}
	if strings.Contains(rec.Results[0].Error, secretAT) || strings.Contains(rec.Results[0].Error, secretRT) {
		t.Fatalf("AccountTaskResult.Error leaked secret: %q", rec.Results[0].Error)
	}

	savedResp, _ := authHost.AuthGet(context.Background(), "idx-1")
	saved, _, _ := authstore.Parse(savedResp.JSON, region.ProviderCN)
	if !saved.Disabled || saved.DisabledReason == "" {
		t.Fatalf("expected auto-disabled with safe DisabledReason, got %+v", saved)
	}
	if strings.Contains(saved.DisabledReason, secretAT) || strings.Contains(saved.DisabledReason, secretRT) || strings.Contains(saved.DisabledReason, "openresty") {
		t.Fatalf("DisabledReason leaked secret/raw body: %q", saved.DisabledReason)
	}
	for _, entry := range logger.entries {
		raw, _ := json.Marshal(entry)
		if strings.Contains(string(raw), secretAT) || strings.Contains(string(raw), secretRT) {
			t.Fatalf("scheduler log leaked secret: %s", string(raw))
		}
	}
}

func TestSchedulerCNDesktopProfileRoutingAndExplicitSkips(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	desk := cnCred("uid-desk-sched", now.Add(24*time.Hour).Unix())
	desk.CNProfile = region.CNProfileDesktop
	desk.Domain = "www.workbuddy.cn"
	authHost.addCredential("idx-desk", "", desk, nil)

	var seen []pluginapi.HTTPRequest
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			seen = append(seen, req)
			if strings.Contains(req.URL, "copilot.tencent.com") || strings.Contains(req.URL, "codebuddy.cn") {
				t.Errorf("desktop account must NEVER hit legacy domain: %s", req.URL)
			}
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{}}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ExperimentalActivityTasksEnabled = true
	cfg.AccountDelayMinSeconds = 0
	cfg.AccountDelayMaxSeconds = 0
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	// 1. activity, travel, experimental MUST explicitly return skipped_unsupported_profile with 0 HTTP requests.
	for _, kind := range []TaskKind{TaskActivity, TaskTravel, TaskExperimental} {
		rec, err := sched.TriggerAccountTask(context.Background(), "idx-desk", kind)
		if err != nil {
			t.Fatalf("TriggerAccountTask(%s) error: %v", kind, err)
		}
		if len(rec.Results) != 1 || rec.Results[0].Status != "skipped_unsupported_profile" {
			t.Fatalf("desktop %s status = %+v, want skipped_unsupported_profile", kind, rec.Results)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("desktop unsupported tasks must make 0 HTTP calls, got %d: %+v", len(seen), seen)
	}

	// 2. daily-checkin on desktop MUST go to https://www.workbuddy.cn/v2/billing/meter/daily-checkin with desktop headers.
	recCheckin, err := sched.TriggerAccountTask(context.Background(), "idx-desk", TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerAccountTask(checkin) error: %v", err)
	}
	if recCheckin.Results[0].Status != "checked_in" {
		t.Fatalf("desktop checkin status = %+v, want checked_in", recCheckin.Results)
	}
	if len(seen) != 1 || seen[0].URL != "https://www.workbuddy.cn/v2/billing/meter/daily-checkin" {
		t.Fatalf("desktop checkin URL = %+v", seen)
	}
	if seen[0].Headers.Get("User-Agent") != region.DesktopUA || seen[0].Headers.Get("Origin") != "" || seen[0].Headers.Get("Referer") != "" {
		t.Fatalf("desktop checkin headers mismatch: %v", seen[0].Headers)
	}
}
