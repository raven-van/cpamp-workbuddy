package scheduler

import (
	"context"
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

type fakeCNBreaker struct {
	mu       sync.Mutex
	open     bool
	recorded []string
}

func (f *fakeCNBreaker) IsOpen(reg region.Region) bool {
	if reg != region.RegionCN {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}

func (f *fakeCNBreaker) RecordRevocation(reg region.Region, uid string) bool {
	if reg != region.RegionCN || uid == "" {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recorded = append(f.recorded, uid)
	seen := make(map[string]struct{}, len(f.recorded))
	for _, u := range f.recorded {
		seen[u] = struct{}{}
	}
	if len(seen) >= 2 {
		f.open = true
	}
	return f.open
}

func TestSchedulerSkipsCNTasksWhileBreakerOpenAndRunsGlobalNormally(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	host := newFakeAuthHost()
	host.addCredential("idx-cn-1", "", cnCred("uid-cn-1", farExpiry), nil)
	host.addCredential("idx-gl-1", "", globalCred("uid-gl-1", farExpiry), nil)

	var cnHTTP, glHTTP atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if req.Headers.Get("X-Domain") == "www.workbuddy.ai" {
				glHTTP.Add(1)
			} else {
				cnHTTP.Add(1)
			}
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
		},
	}
	balances := &fakeBalanceFetcher{
		fn: func(_ context.Context, _ authstore.Credential) (BalanceSnapshot, error) {
			return BalanceSnapshot{Remaining: 100, Total: 200, ActivePackages: 1, FetchedAt: now}, nil
		},
	}

	cfg := config.Default()
	cfg.AccountDelayMinSeconds = 0
	cfg.AccountDelayMaxSeconds = 0
	sched := New(host, httpClient, &fakeRefresher{}, balances, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	breaker := &fakeCNBreaker{open: true}
	sched.SetCNRevocationBreaker(breaker)

	rec := sched.executeTask(context.Background(), cfg, TaskCheckin, true, "2026-12-30-09")
	if rec.TotalAccounts != 2 || rec.Skipped != 1 || rec.Succeeded != 1 || rec.Failed != 0 {
		t.Fatalf("checkin while CN breaker open: total=%d skipped=%d succeeded=%d failed=%d results=%+v",
			rec.TotalAccounts, rec.Skipped, rec.Succeeded, rec.Failed, rec.Results)
	}
	byAuth := make(map[string]AccountTaskResult, len(rec.Results))
	for _, r := range rec.Results {
		byAuth[r.AuthIndex] = r
	}
	if byAuth["idx-cn-1"].Status != "skipped_circuit_open" {
		t.Fatalf("CN account status = %q, want skipped_circuit_open", byAuth["idx-cn-1"].Status)
	}
	if byAuth["idx-gl-1"].Status != "checked_in" {
		t.Fatalf("Global account status = %q, want checked_in", byAuth["idx-gl-1"].Status)
	}
	if cnHTTP.Load() != 0 {
		t.Fatalf("CN upstream HTTP calls while breaker open = %d, want 0", cnHTTP.Load())
	}
	if glHTTP.Load() == 0 {
		t.Fatal("Global account must still run upstream checkin while CN breaker is open")
	}

	// Closing breaker allows CN tasks to execute again.
	breaker.mu.Lock()
	breaker.open = false
	breaker.mu.Unlock()

	rec2 := sched.executeTask(context.Background(), cfg, TaskCheckin, false, "")
	if rec2.Succeeded != 2 || rec2.Skipped != 0 {
		t.Fatalf("checkin after breaker reset: succeeded=%d skipped=%d results=%+v", rec2.Succeeded, rec2.Skipped, rec2.Results)
	}
	if cnHTTP.Load() == 0 {
		t.Fatal("CN account should run upstream checkin once breaker closes")
	}
}

func TestSchedulerTask12153RecordsIntoCNBreaker(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	host := newFakeAuthHost()
	host.addCredential("idx-cn-a", "", cnCred("uid-cn-a", farExpiry), nil)
	host.addCredential("idx-cn-b", "", cnCred("uid-cn-b", farExpiry), nil)
	host.addCredential("idx-cn-c", "", cnCred("uid-cn-c", farExpiry), nil)

	var cnHTTP atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			cnHTTP.Add(1)
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				Body:       []byte(`{"code":12153,"msg":"session revoked"}`),
			}, nil
		},
	}

	cfg := config.Default()
	cfg.AccountDelayMinSeconds = 0
	cfg.AccountDelayMaxSeconds = 0
	sched := New(host, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	breaker := &fakeCNBreaker{}
	sched.SetCNRevocationBreaker(breaker)

	// Running checkin across 3 CN accounts: first 2 return 12153 and trip the breaker,
	// so the 3rd CN account is immediately protected with skipped_circuit_open and 0 HTTP calls!
	rec := sched.executeTask(context.Background(), cfg, TaskCheckin, false, "")
	if !breaker.IsOpen(region.RegionCN) {
		t.Fatal("expected CN breaker to open after 2 distinct CN accounts hit 12153 in scheduler")
	}
	if cnHTTP.Load() != 2 {
		t.Fatalf("expected 3rd CN account to be spared after breaker tripped: http calls = %d, want 2", cnHTTP.Load())
	}
	if len(rec.Results) != 3 || rec.Results[2].Status != "skipped_circuit_open" {
		t.Fatalf("3rd CN account result = %+v, want skipped_circuit_open", rec.Results)
	}
}
