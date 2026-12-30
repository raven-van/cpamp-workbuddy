package scheduler

import (
	"context"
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

func TestGlobalDailyCheckin404FallbackIdempotentRetryAndNo429Retry(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	t.Run("404_fallback_and_balance_fetch_zero_cn_calls", func(t *testing.T) {
		host := newFakeAuthHost()
		host.addCredential("idx-gl-fb", "", globalCred("uid-gl-fb", farExpiry), nil)

		var urls []string
		httpClient := &fakeHTTPClient{
			handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				urls = append(urls, req.URL)
				if strings.HasSuffix(req.URL, "/v2/billing/meter/daily-checkin") {
					return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound, Body: []byte("not found")}, nil
				}
				if strings.HasSuffix(req.URL, "/billing/meter/daily-checkin") {
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: 500}, nil
			},
		}
		balances := &fakeBalanceFetcher{
			fn: func(_ context.Context, _ authstore.Credential) (BalanceSnapshot, error) {
				return BalanceSnapshot{Remaining: 250, Total: 500, ActivePackages: 1, FetchedAt: now}, nil
			},
		}
		sched := New(host, httpClient, &fakeRefresher{}, balances, &fakeLogger{}, config.Default())
		sched.SetClock(func() time.Time { return now })
		sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

		rec, err := sched.TriggerAccountTask(context.Background(), "idx-gl-fb", TaskCheckin)
		if err != nil {
			t.Fatalf("TriggerAccountTask: %v", err)
		}
		if len(rec.Results) != 1 || rec.Results[0].Status != "checked_in" {
			t.Fatalf("results = %+v, want checked_in", rec.Results)
		}
		if rec.Results[0].Balance == nil || rec.Results[0].Balance.Remaining != 250 {
			t.Fatalf("balance not refreshed after global checkin: %+v", rec.Results[0].Balance)
		}
		if len(urls) != 2 || !strings.HasSuffix(urls[0], "/v2/billing/meter/daily-checkin") || !strings.HasSuffix(urls[1], "/billing/meter/daily-checkin") {
			t.Fatalf("unexpected global checkin URL sequence: %v", urls)
		}
		for _, u := range urls {
			if strings.Contains(u, "/activity/") || strings.Contains(u, "/buddy/") || strings.Contains(u, "workbuddy.cn") || strings.Contains(u, "codebuddy.cn") {
				t.Fatalf("Global checkin made forbidden CN growth/travel call: %q", u)
			}
		}
		if balances.callCountFor("uid-gl-fb") != 1 {
			t.Fatalf("FetchBalance count = %d, want 1", balances.callCountFor("uid-gl-fb"))
		}
	})

	t.Run("already_checked_in_5xx_10001_retry_and_no_429_retry", func(t *testing.T) {
		host := newFakeAuthHost()
		host.addCredential("idx-gl-already", "", globalCred("uid-gl-already", farExpiry), nil)
		host.addCredential("idx-gl-retry", "", globalCred("uid-gl-retry", farExpiry), nil)
		host.addCredential("idx-gl-429", "", globalCred("uid-gl-429", farExpiry), nil)

		var retryCount, hit429 atomic.Int32
		httpClient := &fakeHTTPClient{
			handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch req.Headers.Get("X-User-Id") {
				case "uid-gl-already":
					return pluginapi.HTTPResponse{StatusCode: http.StatusConflict, Body: []byte(`{"code":10001,"msg":"already checked in today"}`)}, nil
				case "uid-gl-retry":
					n := retryCount.Add(1)
					switch n {
					case 1:
						return pluginapi.HTTPResponse{StatusCode: http.StatusServiceUnavailable, Body: []byte(`{"code":503}`)}, nil
					case 2:
						return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":10001,"msg":"busy"}`)}, nil
					default:
						return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
					}
				case "uid-gl-429":
					hit429.Add(1)
					return pluginapi.HTTPResponse{StatusCode: http.StatusTooManyRequests, Body: []byte(`{"code":6004,"msg":"too many requests"}`)}, nil
				default:
					return pluginapi.HTTPResponse{StatusCode: 404}, nil
				}
			},
		}
		balances := &fakeBalanceFetcher{
			fn: func(_ context.Context, _ authstore.Credential) (BalanceSnapshot, error) {
				return BalanceSnapshot{Remaining: 100, Total: 500, FetchedAt: now}, nil
			},
		}
		sched := New(host, httpClient, &fakeRefresher{}, balances, &fakeLogger{}, config.Default())
		sched.SetClock(func() time.Time { return now })
		sched.SetCheckinRetryDelays([]time.Duration{time.Millisecond, 2 * time.Millisecond})
		sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

		rec, err := sched.TriggerNow(context.Background(), TaskCheckin)
		if err != nil {
			t.Fatalf("TriggerNow: %v", err)
		}
		byKey := indexResultsByKey(rec.Results)
		if byKey["workbuddy-global:uid-gl-already"].Status != "already_checked_in" {
			t.Fatalf("already status = %q", byKey["workbuddy-global:uid-gl-already"].Status)
		}
		if byKey["workbuddy-global:uid-gl-retry"].Status != "checked_in" || retryCount.Load() != 3 {
			t.Fatalf("retry status=%q attempts=%d, want checked_in / 3", byKey["workbuddy-global:uid-gl-retry"].Status, retryCount.Load())
		}
		if byKey["workbuddy-global:uid-gl-429"].Status != "failed" || hit429.Load() != 1 {
			t.Fatalf("429 must not retry: status=%q hits=%d, want failed / 1", byKey["workbuddy-global:uid-gl-429"].Status, hit429.Load())
		}
		// Read-only FetchBalance runs even after 429 business failure.
		if balances.callCountFor("uid-gl-429") != 1 {
			t.Fatalf("balance fetch after 429 = %d, want 1", balances.callCountFor("uid-gl-429"))
		}
	})
}

func TestRecordExternalAuthFailurePersistenceAndGuards(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	t.Run("default_config_single_account_12153_persists_and_auto_disables_exempt_from_pool_guard", func(t *testing.T) {
		host := newFakeAuthHost()
		c := cnCred("uid-ext-single", now.Add(24*time.Hour).Unix())
		c.RefreshToken = "rt-ext-single"
		host.addCredential("idx-ext-single", "", c, nil)

		cfg := config.Default() // AutoDisableOnAuthRejected=false, AutoDisableOnSessionRevoked=true
		sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })

		// 1. Gateway HTML 401 -> zero saves, zero penalty.
		sched.RecordExternalAuthFailure(context.Background(), c.FileName(), c, authstore.Auth401Classification{
			Kind: authstore.Auth401GatewayHTML,
		}, http.StatusUnauthorized, now)
		if len(host.savedCalls()) != 0 {
			t.Fatalf("GatewayHTML wrote %d saves, want 0", len(host.savedCalls()))
		}

		// 2. Ordinary TokenRejected 401 -> 0 saves (Option A preserved).
		sched.RecordExternalAuthFailure(context.Background(), c.FileName(), c, authstore.Auth401Classification{
			Kind:         authstore.Auth401TokenRejected,
			UpstreamCode: "401",
		}, http.StatusUnauthorized, now)
		if len(host.savedCalls()) != 0 {
			t.Fatalf("TokenRejected with AutoDisableOnAuthRejected=false wrote %d saves, want 0", len(host.savedCalls()))
		}

		// 3. Confirmed SessionRevoked 12153 -> ALWAYS persists + auto-disables single account.
		sched.RecordExternalAuthFailure(context.Background(), c.FileName(), c, authstore.Auth401Classification{
			Kind:         authstore.Auth401SessionRevoked,
			UpstreamCode: "12153",
		}, http.StatusUnauthorized, now)

		if len(host.savedCalls()) != 1 {
			t.Fatalf("SessionRevoked saves = %d, want 1", len(host.savedCalls()))
		}
		resp, _ := host.AuthGet(context.Background(), "idx-ext-single")
		disk, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
		if !disk.IsRevokedForCurrentRT() || disk.SessionRevokedAt != now.Unix() || disk.ConsecutiveAuthFailures != 1 {
			t.Fatalf("persisted revocation metadata mismatch: %+v", disk)
		}
		if !disk.Disabled || disk.DisabledBy != authstore.DisabledBySchedulerAuth || !strings.Contains(disk.DisabledReason, "12153") {
			t.Fatalf("expected auto-disabled by scheduler_auth, got disabled=%v by=%q reason=%q", disk.Disabled, disk.DisabledBy, disk.DisabledReason)
		}
	})

	t.Run("auto_disable_on_session_revoked_false_persists_metadata_without_disabling", func(t *testing.T) {
		host := newFakeAuthHost()
		c := cnCred("uid-ext-nodis", now.Add(24*time.Hour).Unix())
		c.RefreshToken = "rt-ext-nodis"
		host.addCredential("idx-ext-nodis", "", c, nil)

		cfg := config.Default()
		cfg.AutoDisableOnSessionRevoked = false
		sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
		sched.SetClock(func() time.Time { return now })

		sched.RecordExternalAuthFailure(context.Background(), c.FileName(), c, authstore.Auth401Classification{
			Kind:         authstore.Auth401SessionRevoked,
			UpstreamCode: "12153",
		}, http.StatusUnauthorized, now)

		resp, _ := host.AuthGet(context.Background(), "idx-ext-nodis")
		disk, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
		if !disk.IsRevokedForCurrentRT() || disk.SessionRevokedAt != now.Unix() || disk.ConsecutiveAuthFailures != 1 {
			t.Fatalf("revocation metadata must still persist: %+v", disk)
		}
		if disk.Disabled {
			t.Fatalf("disabled must remain false when auto_disable_on_session_revoked=false: %+v", disk)
		}
	})

	t.Run("preserves_manual_disable_and_enforces_generation_and_subdir_guards", func(t *testing.T) {
		base := newFakeAuthHost()
		// Manual disabled account.
		cMan := cnCred("uid-ext-manual", now.Add(24*time.Hour).Unix())
		cMan.RefreshToken = "rt-ext-manual"
		cMan.Disabled = true
		cMan.DisabledBy = "user"
		cMan.DisabledReason = "operator paused"
		base.addCredential("idx-ext-manual", "", cMan, nil)

		// Rotated token account (stale generation in memory vs newer on disk).
		cNew := cnCred("uid-ext-gen", now.Add(24*time.Hour).Unix())
		cNew.AccessToken = "at-new-gen"
		cNew.RefreshToken = "rt-new-gen"
		base.addCredential("idx-ext-gen", "", cNew, nil)

		// Subdirectory read-only account.
		cSub := cnCred("uid-ext-sub", now.Add(24*time.Hour).Unix())
		cSub.RefreshToken = "rt-ext-sub"
		base.addCredential("idx-ext-sub", "", cSub, nil)

		host := &pathAuthHost{
			fakeAuthHost: base,
			ids: map[string]string{
				"idx-ext-sub": "team-a/" + cSub.FileName(),
			},
			paths: map[string]string{
				"idx-ext-sub": "/data/auth/team-a/" + cSub.FileName(),
			},
		}

		sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
		sched.SetClock(func() time.Time { return now })
		sched.SetHostAuthDir("/data/auth")

		// 1. Manual disable provenance must not be overwritten.
		sched.RecordExternalAuthFailure(context.Background(), cMan.FileName(), cMan, authstore.Auth401Classification{
			Kind:         authstore.Auth401SessionRevoked,
			UpstreamCode: "12153",
		}, http.StatusUnauthorized, now)
		respMan, _ := host.AuthGet(context.Background(), "idx-ext-manual")
		diskMan, _, _ := authstore.Parse(respMan.JSON, region.ProviderCN)
		if !diskMan.IsRevokedForCurrentRT() || diskMan.ConsecutiveAuthFailures != 1 {
			t.Fatalf("manual-disabled account must still record revocation metadata: %+v", diskMan)
		}
		if !diskMan.Disabled || diskMan.DisabledBy != "user" || diskMan.DisabledReason != "operator paused" {
			t.Fatalf("manual disable provenance overwritten: disabled=%v by=%q reason=%q", diskMan.Disabled, diskMan.DisabledBy, diskMan.DisabledReason)
		}

		// 2. Stale AT/RT generation must not overwrite newer rotated tokens.
		cStale := cNew.Clone()
		cStale.AccessToken = "at-old-gen"
		cStale.RefreshToken = "rt-old-gen"
		sched.RecordExternalAuthFailure(context.Background(), cNew.FileName(), cStale, authstore.Auth401Classification{
			Kind:         authstore.Auth401SessionRevoked,
			UpstreamCode: "12153",
		}, http.StatusUnauthorized, now)
		respGen, _ := host.AuthGet(context.Background(), "idx-ext-gen")
		diskGen, _, _ := authstore.Parse(respGen.JSON, region.ProviderCN)
		if diskGen.Disabled || diskGen.IsRevokedForCurrentRT() || diskGen.RefreshToken != "rt-new-gen" {
			t.Fatalf("stale generation corrupted newer token: %+v", diskGen)
		}

		// 3. Subdirectory auth file must refuse blind AuthSave yet record in-memory revocation.
		savesBefore := len(base.savedCalls())
		sched.RecordExternalAuthFailure(context.Background(), "team-a/"+cSub.FileName(), cSub, authstore.Auth401Classification{
			Kind:         authstore.Auth401SessionRevoked,
			UpstreamCode: "12153",
		}, http.StatusUnauthorized, now)
		if len(base.savedCalls()) != savesBefore {
			t.Fatalf("subdirectory auth file must not call AuthSave")
		}
		if !sched.IsSessionRevoked(cSub) {
			t.Fatal("subdirectory auth file must still be marked revoked in memory")
		}
	})
}
