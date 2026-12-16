package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// --- Offline test fakes ---

type fakeAuthHost struct {
	mu      sync.Mutex
	entries []pluginapi.HostAuthFileEntry
	payload map[string][]byte
	runtime map[string]pluginapi.HostAuthFileEntry
	saves   []savedAuthCall
}

type savedAuthCall struct {
	Name string
	Raw  []byte
}

func newFakeAuthHost() *fakeAuthHost {
	return &fakeAuthHost{
		payload: make(map[string][]byte),
		runtime: make(map[string]pluginapi.HostAuthFileEntry),
	}
}

func (f *fakeAuthHost) addCredential(authIndex, fileName string, cred authstore.Credential, rt *pluginapi.HostAuthFileEntry) {
	raw, err := authstore.Marshal(cred)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if fileName == "" {
		fileName = cred.FileName()
	}
	entry := pluginapi.HostAuthFileEntry{
		ID:        authIndex,
		AuthIndex: authIndex,
		Name:      fileName,
		Type:      cred.ProviderID(),
		Provider:  cred.ProviderID(),
		Disabled:  cred.Disabled,
	}
	if rt != nil {
		entry.LastRefresh = rt.LastRefresh
		entry.UpdatedAt = rt.UpdatedAt
		entry.ModTime = rt.ModTime
		if rt.Disabled {
			entry.Disabled = true
		}
		f.runtime[authIndex] = *rt
	} else {
		f.runtime[authIndex] = entry
	}
	f.entries = append(f.entries, entry)
	f.payload[authIndex] = raw
}

func (f *fakeAuthHost) addNonWorkBuddy(authIndex, provider string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append(f.entries, pluginapi.HostAuthFileEntry{
		ID:        authIndex,
		AuthIndex: authIndex,
		Name:      provider + ".json",
		Type:      provider,
		Provider:  provider,
	})
	f.payload[authIndex] = []byte(`{"type":"` + provider + `","token":"secret"}`)
}

func (f *fakeAuthHost) AuthList(_ context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]pluginapi.HostAuthFileEntry, len(f.entries))
	copy(cp, f.entries)
	return cp, nil
}

func (f *fakeAuthHost) AuthGet(_ context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, ok := f.payload[authIndex]
	if !ok {
		return pluginapi.HostAuthGetResponse{}, fmt.Errorf("auth %s not found", authIndex)
	}
	var name string
	for _, e := range f.entries {
		if e.AuthIndex == authIndex {
			name = e.Name
			break
		}
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return pluginapi.HostAuthGetResponse{
		AuthIndex: authIndex,
		Name:      name,
		JSON:      cp,
	}, nil
}

func (f *fakeAuthHost) AuthGetRuntime(_ context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt, ok := f.runtime[authIndex]
	if !ok {
		return pluginapi.HostAuthFileEntry{}, fmt.Errorf("runtime %s not found", authIndex)
	}
	return rt, nil
}

func (f *fakeAuthHost) AuthSave(_ context.Context, name string, rawJSON json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(rawJSON))
	copy(cp, rawJSON)
	f.saves = append(f.saves, savedAuthCall{Name: name, Raw: cp})
	// Update stored payload so subsequent runs observe persisted fields.
	for i, e := range f.entries {
		if e.Name == name {
			f.payload[e.AuthIndex] = cp
			if parsed, handled, err := authstore.Parse(cp, e.Provider); err == nil && handled {
				f.entries[i].Disabled = parsed.Disabled
				rt := f.runtime[e.AuthIndex]
				rt.Disabled = parsed.Disabled
				f.runtime[e.AuthIndex] = rt
			}
			break
		}
	}
	return pluginapi.HostAuthSaveResponse{Name: name, Path: "/tmp/" + name}, nil
}

func (f *fakeAuthHost) savedCalls() []savedAuthCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]savedAuthCall, len(f.saves))
	copy(cp, f.saves)
	return cp
}

type fakeHTTPClient struct {
	mu       sync.Mutex
	requests []pluginapi.HTTPRequest
	handler  func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

func (f *fakeHTTPClient) HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	f.mu.Lock()
	bodyCopy := append([]byte(nil), req.Body...)
	hdrCopy := req.Headers.Clone()
	f.requests = append(f.requests, pluginapi.HTTPRequest{
		Method:  req.Method,
		URL:     req.URL,
		Headers: hdrCopy,
		Body:    bodyCopy,
	})
	h := f.handler
	f.mu.Unlock()

	if h == nil {
		return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
	}
	return h(ctx, req)
}

func (f *fakeHTTPClient) HTTPDoStream(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	return nil, errors.New("streaming unused in scheduler")
}

func (f *fakeHTTPClient) recordedRequests() []pluginapi.HTTPRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]pluginapi.HTTPRequest, len(f.requests))
	copy(cp, f.requests)
	return cp
}

type fakeRefresher struct {
	mu    sync.Mutex
	calls []authstore.Credential
	fn    func(ctx context.Context, cred authstore.Credential) (authstore.Credential, error)
}

func (f *fakeRefresher) RefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
	f.mu.Lock()
	f.calls = append(f.calls, cred)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		cred.AccessToken = "refreshed-" + cred.UID
		cred.ExpiresAt = time.Now().Add(7 * 24 * time.Hour).Unix()
		return cred, nil
	}
	return fn(ctx, cred)
}

func (f *fakeRefresher) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeBalanceFetcher struct {
	mu    sync.Mutex
	calls []authstore.Credential
	fn    func(ctx context.Context, cred authstore.Credential) (BalanceSnapshot, error)
}

func (f *fakeBalanceFetcher) FetchBalance(ctx context.Context, cred authstore.Credential) (BalanceSnapshot, error) {
	f.mu.Lock()
	f.calls = append(f.calls, cred)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return BalanceSnapshot{
			Remaining:      120.5,
			Used:           79.5,
			Total:          200,
			ActivePackages: 2,
			ExpiringSoon:   10,
			FetchedAt:      time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC),
		}, nil
	}
	return fn(ctx, cred)
}

func (f *fakeBalanceFetcher) callCountFor(uid string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.UID == uid {
			n++
		}
	}
	return n
}

type fakeLogger struct {
	mu   sync.Mutex
	logs []string
}

func (f *fakeLogger) Log(_ context.Context, level, msg string, _ map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, level+": "+msg)
}

type customRateLimitErr struct {
	retryAfter time.Duration
}

func (e customRateLimitErr) Error() string                     { return "upstream throttled" }
func (e customRateLimitErr) RetryAfterDuration() time.Duration { return e.retryAfter }

type customRateLimitBoolErr struct{}

func (customRateLimitBoolErr) Error() string     { return "slow down" }
func (customRateLimitBoolErr) IsRateLimit() bool { return true }

func cnCred(uid string, expiresAt int64) authstore.Credential {
	return authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		AccessToken:  "cn-secret-access-" + uid,
		RefreshToken: "cn-secret-refresh-" + uid,
		DeviceToken:  "cn-secret-device-" + uid,
		ExpiresAt:    expiresAt,
		UID:          uid,
		EnterpriseID: "ent-" + uid,
		Domain:       "tencent.com",
		Nickname:     "CN-" + uid,
	}
}

func globalCred(uid string, expiresAt int64) authstore.Credential {
	return authstore.Credential{
		Type:         region.ProviderGlobal,
		Realm:        string(region.RegionGlobal),
		AccessToken:  "global-secret-access-" + uid,
		RefreshToken: "global-secret-refresh-" + uid,
		DeviceToken:  "global-secret-device-" + uid,
		ExpiresAt:    expiresAt,
		UID:          uid,
		Domain:       "www.workbuddy.ai",
		Nickname:     "GL-" + uid,
	}
}

// --- 1. Deterministic Daily Random Delay & Slot Calculation ---

func TestScheduledSlotDeterminismAndBounds(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	day := time.Date(2026, 12, 16, 14, 33, 21, 0, loc)

	// delayMinutes == 0 yields exact hour.
	exact := ScheduledSlot("seed-alpha", day, 9, TaskCheckin, 0)
	wantExact := time.Date(2026, 12, 16, 9, 0, 0, 0, loc)
	if !exact.Equal(wantExact) {
		t.Fatalf("delay=0: got %v, want %v", exact, wantExact)
	}
	if neg := ScheduledSlot("seed-alpha", day, 9, TaskCheckin, -5); !neg.Equal(wantExact) {
		t.Fatalf("delay<0: got %v, want %v", neg, wantExact)
	}

	// Deterministic across calls/restarts for identical (seed, date, hour, kind).
	s1 := ScheduledSlot("deploy-seed", day, 9, TaskCheckin, 30)
	s2 := ScheduledSlot("deploy-seed", day.Add(2*time.Hour), 9, TaskCheckin, 30)
	if !s1.Equal(s2) {
		t.Fatalf("expected deterministic slot for same date/hour/kind/seed: %v vs %v", s1, s2)
	}

	// Varies across dates, hours, kinds, seeds.
	otherDay := ScheduledSlot("deploy-seed", day.AddDate(0, 0, 1), 9, TaskCheckin, 30)
	otherHour := ScheduledSlot("deploy-seed", day, 21, TaskCheckin, 30)
	otherKind := ScheduledSlot("deploy-seed", day, 9, TaskTravel, 30)
	otherSeed := ScheduledSlot("other-seed", day, 9, TaskCheckin, 30)
	if s1.Sub(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) == otherDay.Sub(time.Date(2026, 12, 17, 9, 0, 0, 0, loc)) &&
		s1.Sub(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) == otherHour.Sub(time.Date(2026, 12, 16, 21, 0, 0, 0, loc)) &&
		s1.Sub(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) == otherKind.Sub(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) &&
		s1.Sub(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) == otherSeed.Sub(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) {
		t.Fatalf("slots failed to vary across day/hour/kind/seed")
	}

	// Clamp check: delayMinutes=60 (and >60) NEVER crosses hour or day boundary (<= 3599s).
	for i := range 200 {
		d := day.AddDate(0, 0, i)
		seed := fmt.Sprintf("seed-%d", i)
		for _, delay := range []int{60, 120} {
			slot := ScheduledSlot(seed, d, 23, TaskKeepalive, delay)
			base := time.Date(d.Year(), d.Month(), d.Day(), 23, 0, 0, 0, loc)
			diff := slot.Sub(base)
			if diff < 0 || diff > 3599*time.Second {
				t.Fatalf("slot offset out of [0,3599s]: %v (slot=%v base=%v)", diff, slot, base)
			}
			if slot.Day() != d.Day() || slot.Hour() != 23 {
				t.Fatalf("slot crossed hour/day boundary: got %v for day %v hour 23", slot, d)
			}
		}
	}
}

func TestNextScheduledFire(t *testing.T) {
	loc := time.UTC

	// 1. Future slot today.
	now := time.Date(2026, 12, 16, 8, 30, 0, 0, loc)
	fireAt, key, ok := NextScheduledFire(now, "seed", []int{21, 9}, TaskCheckin, 0, nil)
	if !ok || key != "2026-12-16-09" || !fireAt.Equal(time.Date(2026, 12, 16, 9, 0, 0, 0, loc)) {
		t.Fatalf("future slot today: got (%v, %q, %v)", fireAt, key, ok)
	}

	// 2. Slot in past within current hour & NOT fired yet -> fires immediately.
	now = time.Date(2026, 12, 16, 9, 25, 0, 0, loc)
	fireAt, key, ok = NextScheduledFire(now, "seed", []int{9, 21}, TaskCheckin, 0, nil)
	if !ok || key != "2026-12-16-09" || !fireAt.Equal(now) {
		t.Fatalf("current-hour catchup: got (%v, %q, %v), want (%v, 2026-12-16-09, true)", fireAt, key, ok, now)
	}

	// 3. Same current-hour slot already in lastFired -> skips to hour 21.
	fired := map[string]struct{}{"2026-12-16-09": {}}
	fireAt, key, ok = NextScheduledFire(now, "seed", []int{9, 21}, TaskCheckin, 0, fired)
	if !ok || key != "2026-12-16-21" || !fireAt.Equal(time.Date(2026, 12, 16, 21, 0, 0, 0, loc)) {
		t.Fatalf("already fired today-09: got (%v, %q, %v)", fireAt, key, ok)
	}

	// 4. Past the hour -> schedules tomorrow's earliest slot.
	now = time.Date(2026, 12, 16, 22, 5, 0, 0, loc)
	fireAt, key, ok = NextScheduledFire(now, "seed", []int{9, 21}, TaskCheckin, 0, nil)
	if !ok || key != "2026-12-17-09" || !fireAt.Equal(time.Date(2026, 12, 17, 9, 0, 0, 0, loc)) {
		t.Fatalf("past all today hours: got (%v, %q, %v)", fireAt, key, ok)
	}

	// 5. Empty hours -> ok=false.
	if _, _, ok := NextScheduledFire(now, "seed", nil, TaskCheckin, 0, nil); ok {
		t.Fatal("expected ok=false for empty hours")
	}
}

// --- 2. Per-Account Stagger ---

func TestAccountPacerBehavior(t *testing.T) {
	var sleeps []time.Duration
	sleepFn := func(ctx context.Context, d time.Duration) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sleeps = append(sleeps, d)
		return nil
	}
	randVals := []int{0, 3, 5}
	randIdx := 0
	randFn := func(n int) int {
		v := randVals[randIdx%len(randVals)]
		randIdx++
		return v % n
	}

	// Scheduled with min=5, max=10, baseGap=2s.
	pacer := NewAccountPacer(true, 2*time.Second, 5, 10, sleepFn, randFn)
	ctx := context.Background()
	for range 4 {
		if err := pacer.WaitNext(ctx); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	// First waits 0, next 3 wait: 2+5+0=7s, 2+5+3=10s, 2+5+5=12s.
	want := []time.Duration{7 * time.Second, 10 * time.Second, 12 * time.Second}
	if len(sleeps) != len(want) {
		t.Fatalf("sleeps=%v, want %v", sleeps, want)
	}
	for i := range want {
		if sleeps[i] != want[i] {
			t.Fatalf("sleep[%d]=%v, want %v", i, sleeps[i], want[i])
		}
	}

	// Manual trigger skips stagger completely.
	sleeps = nil
	manualPacer := NewAccountPacer(false, 2*time.Second, 5, 10, sleepFn, randFn)
	for range 3 {
		if err := manualPacer.WaitNext(ctx); err != nil {
			t.Fatalf("manual wait error: %v", err)
		}
	}
	if len(sleeps) != 0 {
		t.Fatalf("expected 0 sleeps on manual trigger, got %v", sleeps)
	}

	// Context cancellation during sleep aborts promptly.
	cancelCtx, cancel := context.WithCancel(context.Background())
	realPacer := NewAccountPacer(true, 0, 30, 60, SleepWithContext, func(int) int { return 0 })
	if err := realPacer.WaitNext(cancelCtx); err != nil {
		t.Fatalf("first wait should not block: %v", err)
	}
	cancel()
	if err := realPacer.WaitNext(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestScheduledStaggerSkipsInactiveAndBypassedOnManual(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	disabled := cnCred("cn-00-disabled", farExpiry)
	disabled.Disabled = true
	authHost.addCredential("idx-0", "", disabled, nil)

	skipTasks := cnCred("cn-01-skip", farExpiry)
	skipTasks.SkipTasks = true
	authHost.addCredential("idx-1", "", skipTasks, nil)

	authHost.addCredential("idx-2", "", cnCred("cn-02-active", farExpiry), nil)
	authHost.addCredential("idx-3", "", cnCred("cn-03-active", farExpiry), nil)
	authHost.addCredential("idx-4", "", cnCred("cn-04-active", farExpiry), nil)

	httpClient := &fakeHTTPClient{}
	balances := &fakeBalanceFetcher{}
	cfg := config.Default()
	cfg.AccountDelayMinSeconds = 4
	cfg.AccountDelayMaxSeconds = 6

	sched := New(authHost, httpClient, &fakeRefresher{}, balances, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetAccountBaseGap(1 * time.Second)
	sched.SetRandIntn(func(int) int { return 1 }) // selects min+1 = 5s -> total 6s

	var sleepMu sync.Mutex
	var sleeps []time.Duration
	sched.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		sleepMu.Lock()
		sleeps = append(sleeps, d)
		sleepMu.Unlock()
		return nil
	})

	// Manual trigger: 0 sleeps despite 3 active accounts.
	rec, err := sched.TriggerNow(context.Background(), TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerNow failed: %v", err)
	}
	if rec.Succeeded != 3 || rec.Skipped != 2 {
		t.Fatalf("manual checkin counts: succeeded=%d skipped=%d", rec.Succeeded, rec.Skipped)
	}
	if len(sleeps) != 0 {
		t.Fatalf("expected 0 stagger sleeps on manual run, got %v", sleeps)
	}

	// Scheduled execution: 3 active accounts => exactly 2 stagger waits (skipped accounts do not trigger waits).
	schedRec := sched.executeTask(context.Background(), cfg, TaskCheckin, true, "2026-12-16-09")
	if schedRec.Succeeded != 3 || schedRec.Skipped != 2 {
		t.Fatalf("scheduled checkin counts: succeeded=%d skipped=%d", schedRec.Succeeded, schedRec.Skipped)
	}
	sleepMu.Lock()
	gotSleeps := append([]time.Duration(nil), sleeps...)
	sleepMu.Unlock()
	if len(gotSleeps) != 2 || gotSleeps[0] != 6*time.Second || gotSleeps[1] != 6*time.Second {
		t.Fatalf("expected 2 sleeps of 6s for 3 active accounts, got %v", gotSleeps)
	}
}

// --- 3. Refresh Error Classification ---

func TestClassifyRefreshError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want RefreshErrorKind
	}{
		{"nil", nil, RefreshErrorNone},
		{"retryAfterInterface", customRateLimitErr{retryAfter: 30 * time.Second}, RefreshErrorRateLimit},
		{"isRateLimitInterface", customRateLimitBoolErr{}, RefreshErrorRateLimit},
		{"pluginabi429", &pluginabi.Error{Code: pluginabi.ErrorCodeTransientRateLimit, HTTPStatus: 429, RetryAfterSeconds: 15, Message: "too many"}, RefreshErrorRateLimit},
		{"string429", errors.New("upstream returned HTTP 429"), RefreshErrorRateLimit},
		{"stringRateLimit", errors.New("Rate Limit exceeded"), RefreshErrorRateLimit},
		{"sessionDead12153", errors.New("upstream error code 12153"), RefreshErrorSessionDead},
		{"sessionDeadPhrase", errors.New("Offline user session not found"), RefreshErrorSessionDead},
		{"pluginabiSessionDead", &pluginabi.Error{Code: "session_dead", HTTPStatus: 401, Message: "12153"}, RefreshErrorSessionDead},
		{"pluginabi401", &pluginabi.Error{Code: "authentication_error", HTTPStatus: 401, Message: "bad token"}, RefreshErrorAuthRejected},
		{"string401", errors.New("HTTP 401 unauthorized"), RefreshErrorAuthRejected},
		{"stringAuthRejected", errors.New("auth rejected by upstream"), RefreshErrorAuthRejected},
		{"other", errors.New("dial tcp timeout"), RefreshErrorOther},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyRefreshError(tc.err); got != tc.want {
				t.Fatalf("ClassifyRefreshError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}

	if d := RetryAfterFromError(customRateLimitErr{retryAfter: 45 * time.Second}); d != 45*time.Second {
		t.Fatalf("RetryAfterFromError custom = %v, want 45s", d)
	}
	if d := RetryAfterFromError(&pluginabi.Error{HTTPStatus: 429, RetryAfterSeconds: 20}); d != 20*time.Second {
		t.Fatalf("RetryAfterFromError pluginabi = %v, want 20s", d)
	}
}

// --- 4. Daily Check-in ---

func TestCheckinCNThrottleRetryAlreadyIdempotentAndGlobalReadOnlyBalance(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	// CN account 1: expires in 5m (triggers proactive refresh), then hits 502 -> 429 -> transient 10001 -> 0!
	authHost.addCredential("idx-cn-retry", "", cnCred("uid-cn-1", now.Add(5*time.Minute).Unix()), nil)
	// CN account 2: returns already checked in (10001 + 今日已签到) -> 0 retries!
	authHost.addCredential("idx-cn-already", "", cnCred("uid-cn-2", farExpiry), nil)
	// Global account: must skip check-in with 0 checkin HTTP calls and exactly 1 FetchBalance call!
	authHost.addCredential("idx-gl-1", "", globalCred("uid-gl-1", farExpiry), nil)
	// Unrelated provider must be ignored completely.
	authHost.addNonWorkBuddy("idx-openai", "openai")

	var retryAttempts atomic.Int32
	var alreadyAttempts atomic.Int32
	var globalCheckinHits atomic.Int32

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			if strings.Contains(req.URL, "workbuddy.ai") || uid == "uid-gl-1" {
				globalCheckinHits.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 500}, nil
			}
			switch uid {
			case "uid-cn-1":
				if req.Headers.Get("Authorization") != "Bearer fresh-cn-1" {
					return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":401,"msg":"stale token"}`)}, nil
				}
				n := retryAttempts.Add(1)
				switch n {
				case 1:
					return pluginapi.HTTPResponse{StatusCode: 502, Body: []byte("bad gateway")}, nil
				case 2:
					return pluginapi.HTTPResponse{StatusCode: 429, Body: []byte(`{"code":429,"msg":"rate limit"}`)}, nil
				case 3:
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":10001,"msg":"system busy, try again"}`)}, nil
				default:
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
				}
			case "uid-cn-2":
				alreadyAttempts.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":10001,"msg":"今日已签到"}`)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 404}, nil
			}
		},
	}

	refresher := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			cred.AccessToken = "fresh-cn-1"
			cred.ExpiresAt = now.Add(7 * 24 * time.Hour).Unix()
			return cred, nil
		},
	}

	balances := &fakeBalanceFetcher{
		fn: func(_ context.Context, cred authstore.Credential) (BalanceSnapshot, error) {
			rem := 50.0
			if cred.UID == "uid-gl-1" {
				rem = 333.0
			}
			return BalanceSnapshot{Remaining: rem, Total: 500, ActivePackages: 1, FetchedAt: now}, nil
		},
	}

	sched := New(authHost, httpClient, refresher, balances, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	sched.SetCheckinRetryDelays([]time.Duration{1 * time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond})

	var backoffSleeps []time.Duration
	sched.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		backoffSleeps = append(backoffSleeps, d)
		return nil
	})

	rec, err := sched.TriggerNow(context.Background(), TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerNow(checkin) error: %v", err)
	}
	if rec.TotalAccounts != 3 || rec.Succeeded != 2 || rec.Skipped != 1 || rec.Failed != 0 {
		t.Fatalf("unexpected summary: total=%d ok=%d skip=%d fail=%d results=%+v",
			rec.TotalAccounts, rec.Succeeded, rec.Skipped, rec.Failed, rec.Results)
	}

	if retryAttempts.Load() != 4 {
		t.Fatalf("CN retry account expected 4 total attempts (3 retries), got %d", retryAttempts.Load())
	}
	if len(backoffSleeps) != 3 || backoffSleeps[0] != 1*time.Millisecond || backoffSleeps[2] != 3*time.Millisecond {
		t.Fatalf("expected 3 retry backoff sleeps [1ms 2ms 3ms], got %v", backoffSleeps)
	}
	if alreadyAttempts.Load() != 1 {
		t.Fatalf("CN already-checked-in expected 1 attempt (0 retries), got %d", alreadyAttempts.Load())
	}
	if globalCheckinHits.Load() != 0 {
		t.Fatalf("Global must make 0 check-in HTTP calls, got %d", globalCheckinHits.Load())
	}
	if balances.callCountFor("uid-gl-1") != 1 {
		t.Fatalf("Global must make exactly 1 FetchBalance call, got %d", balances.callCountFor("uid-gl-1"))
	}
	if refresher.callCount() != 1 {
		t.Fatalf("expected 1 proactive refresh call for expiring CN account, got %d", refresher.callCount())
	}

	byUID := make(map[string]AccountTaskResult)
	for _, r := range rec.Results {
		byUID[r.AccountKey] = r
	}
	if byUID["workbuddy-cn:uid-cn-1"].Status != "checked_in" {
		t.Fatalf("cn-1 status=%q, want checked_in", byUID["workbuddy-cn:uid-cn-1"].Status)
	}
	if byUID["workbuddy-cn:uid-cn-2"].Status != "already_checked_in" {
		t.Fatalf("cn-2 status=%q, want already_checked_in", byUID["workbuddy-cn:uid-cn-2"].Status)
	}
	if byUID["workbuddy-global:uid-gl-1"].Status != "skipped_global" {
		t.Fatalf("gl-1 status=%q, want skipped_global", byUID["workbuddy-global:uid-gl-1"].Status)
	}
	if byUID["workbuddy-global:uid-gl-1"].Balance == nil || byUID["workbuddy-global:uid-gl-1"].Balance.Remaining != 333.0 {
		t.Fatalf("gl-1 balance not populated: %+v", byUID["workbuddy-global:uid-gl-1"].Balance)
	}

	// Verify Accounts(ctx) overlays cached balance and redacts all raw tokens.
	accts := sched.Accounts(context.Background())
	if len(accts) != 3 {
		t.Fatalf("Accounts() returned %d, want 3", len(accts))
	}
	rawJSON, _ := json.Marshal(accts)
	if strings.Contains(string(rawJSON), "secret-access") ||
		strings.Contains(string(rawJSON), "secret-refresh") ||
		strings.Contains(string(rawJSON), "secret-device") ||
		strings.Contains(string(rawJSON), "fresh-cn-1") {
		t.Fatalf("Accounts() leaked raw token in JSON: %s", string(rawJSON))
	}
	foundGlobalBal := false
	for _, a := range accts {
		if a.AccountKey == "workbuddy-global:uid-gl-1" && a.Balance != nil && a.Balance.Remaining == 333.0 {
			foundGlobalBal = true
		}
	}
	if !foundGlobalBal {
		t.Fatalf("Global cached balance missing from Accounts(): %+v", accts)
	}
}

// --- 5. Token Keepalive ---

func TestKeepaliveRefreshDueConditions(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	// 1. Expiring within 72h -> due.
	if due, _ := KeepaliveRefreshDue(cnCred("u1", now.Add(71*time.Hour).Unix()), pluginapi.HostAuthFileEntry{}, now); !due {
		t.Fatal("expected due when expiring within 72h")
	}
	// Already expired -> due.
	if due, _ := KeepaliveRefreshDue(cnCred("u1", now.Add(-1*time.Hour).Unix()), pluginapi.HostAuthFileEntry{}, now); !due {
		t.Fatal("expected due when already expired")
	}

	// 2. Unknown expiry (ExpiresAt <= 0):
	//    - no update timestamp -> due
	if due, _ := KeepaliveRefreshDue(cnCred("u2", 0), pluginapi.HostAuthFileEntry{}, now); !due {
		t.Fatal("expected due when expires_at=0 and no update timestamp")
	}
	//    - recent update (< 24h) -> NOT due
	if due, _ := KeepaliveRefreshDue(cnCred("u2", 0), pluginapi.HostAuthFileEntry{ModTime: now.Add(-12 * time.Hour)}, now); due {
		t.Fatal("expected NOT due when expires_at=0 and updated 12h ago")
	}
	//    - stale update (>= 24h) -> due
	if due, _ := KeepaliveRefreshDue(cnCred("u2", 0), pluginapi.HostAuthFileEntry{ModTime: now.Add(-24 * time.Hour)}, now); !due {
		t.Fatal("expected due when expires_at=0 and updated 24h ago")
	}

	// 3. Last refresh >= 14 days ago -> due even when expiry is far out.
	c14 := cnCred("u3", now.Add(30*24*time.Hour).Unix())
	c14.LastRefreshAt = now.Add(-14 * 24 * time.Hour).Unix()
	if due, _ := KeepaliveRefreshDue(c14, pluginapi.HostAuthFileEntry{}, now); !due {
		t.Fatal("expected due when last refresh >= 14d ago")
	}

	// Healthy fresh credential -> NOT due.
	healthy := cnCred("u4", now.Add(30*24*time.Hour).Unix())
	healthy.LastRefreshAt = now.Add(-2 * 24 * time.Hour).Unix()
	if due, _ := KeepaliveRefreshDue(healthy, pluginapi.HostAuthFileEntry{}, now); due {
		t.Fatal("expected NOT due for fresh credential expiring in 30d")
	}
}

func TestKeepaliveRateLimitAutoDisableAndOptOut(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	// Account 1: healthy, not due -> skipped_not_due.
	notDue := cnCred("uid-notdue", now.Add(30*24*time.Hour).Unix())
	notDue.LastRefreshAt = now.Add(-1 * 24 * time.Hour).Unix()
	authHost.addCredential("idx-notdue", "", notDue, nil)

	// Account 2: due, hits 429 rate limit -> skipped_rate_limited, no penalty, no save.
	rateLimited := globalCred("uid-rl", now.Add(10*time.Hour).Unix())
	authHost.addCredential("idx-rl", "", rateLimited, nil)

	// Account 3: due, hits 12153 session dead repeatedly -> auto-disabled at threshold 3.
	failing := cnCred("uid-fail", now.Add(10*time.Hour).Unix())
	authHost.addCredential("idx-fail", "", failing, nil)

	// Account 4: due, succeeds -> resets ConsecutiveAuthFailures to 0 and saves.
	recovering := globalCred("uid-ok", now.Add(10*time.Hour).Unix())
	recovering.ConsecutiveAuthFailures = 2
	authHost.addCredential("idx-ok", "", recovering, nil)

	refresher := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			switch cred.UID {
			case "uid-rl":
				return authstore.Credential{}, customRateLimitErr{retryAfter: 60 * time.Second}
			case "uid-fail":
				return authstore.Credential{}, &pluginabi.Error{
					Code:       "session_dead",
					HTTPStatus: 401,
					Message:    "code 12153 Offline user session not found",
				}
			case "uid-ok":
				cred.AccessToken = "new-ok-token"
				cred.ExpiresAt = now.Add(30 * 24 * time.Hour).Unix()
				cred.LastRefreshAt = now.Unix()
				return cred, nil
			default:
				return cred, nil
			}
		},
	}

	cfg := config.Default()
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	// Run 1: fail count 1 (not disabled yet); rl skipped without save; ok resets failures to 0.
	rec1, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive run 1 error: %v", err)
	}
	res1 := indexResultsByKey(rec1.Results)
	if res1["workbuddy-cn:uid-notdue"].Status != "skipped_not_due" {
		t.Fatalf("notdue status=%q", res1["workbuddy-cn:uid-notdue"].Status)
	}
	if res1["workbuddy-global:uid-rl"].Status != "skipped_rate_limited" {
		t.Fatalf("rl status=%q", res1["workbuddy-global:uid-rl"].Status)
	}
	if res1["workbuddy-cn:uid-fail"].Status != "auth_failed" {
		t.Fatalf("fail run 1 status=%q, want auth_failed", res1["workbuddy-cn:uid-fail"].Status)
	}
	if res1["workbuddy-global:uid-ok"].Status != "refreshed" {
		t.Fatalf("ok run 1 status=%q, want refreshed", res1["workbuddy-global:uid-ok"].Status)
	}

	// Verify uid-rl was NOT saved or penalized.
	for _, sc := range authHost.savedCalls() {
		if strings.Contains(sc.Name, "uid-rl") {
			t.Fatalf("rate-limited account must not be saved/penalized: %+v", sc)
		}
	}
	// Verify uid-ok persisted consecutive_auth_failures == 0.
	okResp, _ := authHost.AuthGet(context.Background(), "idx-ok")
	okParsed, _, _ := authstore.Parse(okResp.JSON, region.ProviderGlobal)
	if okParsed.ConsecutiveAuthFailures != 0 || okParsed.AccessToken != "new-ok-token" {
		t.Fatalf("uid-ok did not reset failures/persist token: %+v", okParsed)
	}

	// Run 2: fail count reaches 2 (still not disabled).
	rec2, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive run 2 error: %v", err)
	}
	res2 := indexResultsByKey(rec2.Results)
	if res2["workbuddy-cn:uid-fail"].Status != "auth_failed" {
		t.Fatalf("fail run 2 status=%q, want auth_failed", res2["workbuddy-cn:uid-fail"].Status)
	}

	// Run 3: fail count reaches 3 -> auto-disabled persisted!
	rec3, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive run 3 error: %v", err)
	}
	res3 := indexResultsByKey(rec3.Results)
	if res3["workbuddy-cn:uid-fail"].Status != "auto_disabled" {
		t.Fatalf("fail run 3 status=%q, want auto_disabled", res3["workbuddy-cn:uid-fail"].Status)
	}

	failResp, _ := authHost.AuthGet(context.Background(), "idx-fail")
	failParsed, _, _ := authstore.Parse(failResp.JSON, region.ProviderCN)
	if !failParsed.Disabled || failParsed.ConsecutiveAuthFailures != 3 || failParsed.DisabledReason == "" {
		t.Fatalf("expected persisted disabled=true, failures=3, reason!=empty; got %+v", failParsed)
	}

	// Now verify auto_disable_on_auth_rejected: false does NOT disable account even past threshold!
	authHost2 := newFakeAuthHost()
	cNoDisable := cnCred("uid-nodisable", now.Add(1*time.Hour).Unix())
	cNoDisable.ConsecutiveAuthFailures = 5
	authHost2.addCredential("idx-nodisable", "", cNoDisable, nil)

	cfgNoDisable := config.Default()
	cfgNoDisable.AutoDisableOnAuthRejected = false
	cfgNoDisable.AuthFailureDisableThreshold = 3

	ref401 := &fakeRefresher{
		fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
			return authstore.Credential{}, errors.New("HTTP 401 auth rejected")
		},
	}
	sched2 := New(authHost2, &fakeHTTPClient{}, ref401, &fakeBalanceFetcher{}, &fakeLogger{}, cfgNoDisable)
	sched2.SetClock(func() time.Time { return now })

	recND, err := sched2.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive no-disable error: %v", err)
	}
	if recND.Results[0].Status != "auth_failed" {
		t.Fatalf("expected auth_failed when auto-disable is off, got %q", recND.Results[0].Status)
	}
	ndResp, _ := authHost2.AuthGet(context.Background(), "idx-nodisable")
	ndParsed, _, _ := authstore.Parse(ndResp.JSON, region.ProviderCN)
	if ndParsed.Disabled || ndParsed.ConsecutiveAuthFailures != 6 {
		t.Fatalf("expected disabled=false and failures=6, got disabled=%v failures=%d", ndParsed.Disabled, ndParsed.ConsecutiveAuthFailures)
	}
}

// --- 6. Activity & Buddy Travel ---

func TestActivityReportsBothRegionsAndGatesGlobalStreakGift(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-act", farExpiry), nil)
	authHost.addCredential("idx-gl", "", globalCred("uid-gl-act", farExpiry), nil)

	httpClient := &fakeHTTPClient{}
	cfg := config.Default()
	cfg.ActivityReportCount = 3

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskActivity)
	if err != nil {
		t.Fatalf("TriggerNow(activity) error: %v", err)
	}
	if rec.Succeeded != 2 || rec.Failed != 0 {
		t.Fatalf("activity counts: ok=%d fail=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
	}

	var cnReports, glReports, cnStreak, cnGift, cnComp, glNonReport int
	for _, req := range httpClient.recordedRequests() {
		uid := req.Headers.Get("X-User-Id")
		switch {
		case strings.HasSuffix(req.URL, "/v2/report"):
			var events []map[string]any
			if err := json.Unmarshal(req.Body, &events); err != nil || len(events) != 1 {
				t.Fatalf("invalid report body %s: %v", string(req.Body), err)
			}
			if events[0]["eventCode"] != "chat_request_send" ||
				events[0]["mode"] != "craft" ||
				events[0]["requestModelId"] != "deepseek-v4-flash" ||
				events[0]["userId"] != uid {
				t.Fatalf("unexpected report payload: %+v", events[0])
			}
			if uid == "uid-cn-act" {
				cnReports++
			} else if uid == "uid-gl-act" {
				glReports++
			}
		case uid == "uid-gl-act":
			glNonReport++
		case strings.HasSuffix(req.URL, "/activity/growth/streak"):
			cnStreak++
		case strings.HasSuffix(req.URL, "/billing/meter/claim-gift"):
			cnGift++
		case strings.HasSuffix(req.URL, "/billing/meter/claim-compensation"):
			cnComp++
		}
	}

	if cnReports != 3 || glReports != 3 {
		t.Fatalf("expected 3 reports each for CN and Global, got cn=%d gl=%d", cnReports, glReports)
	}
	if cnStreak != 1 || cnGift != 1 || cnComp != 1 {
		t.Fatalf("expected CN streak=1 gift=1 comp=1, got %d/%d/%d", cnStreak, cnGift, cnComp)
	}
	if glNonReport != 0 {
		t.Fatalf("Global must make 0 streak/gift/buddy calls, got %d", glNonReport)
	}
}

func TestTravelCNClaimDepartAdoptAndGlobalZeroCalls(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-claim", "", cnCred("uid-cn-claim", farExpiry), nil)
	authHost.addCredential("idx-cn-depart", "", cnCred("uid-cn-depart", farExpiry), nil)
	authHost.addCredential("idx-cn-adopt", "", cnCred("uid-cn-adopt", farExpiry), nil)
	authHost.addCredential("idx-gl", "", globalCred("uid-gl-travel", farExpiry), nil)

	var claimedRecordID float64
	var departedLocationID float64
	var adoptedFirst bool
	var globalHits atomic.Int32

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			if uid == "uid-gl-travel" || strings.Contains(req.URL, "workbuddy.ai") {
				globalHits.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 500}, nil
			}
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
				switch uid {
				case "uid-cn-claim":
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"completed","record_id":77,"daily_limit_reached":false}}`)}, nil
				case "uid-cn-depart":
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"idle","daily_limit_reached":false}}`)}, nil
				case "uid-cn-adopt":
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"has_buddy":false}}`)}, nil
				}
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/claim"):
				var body map[string]any
				_ = json.Unmarshal(req.Body, &body)
				claimedRecordID, _ = body["record_id"].(float64)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/depart"):
				var body map[string]any
				_ = json.Unmarshal(req.Body, &body)
				departedLocationID, _ = body["location_id"].(float64)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":null}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/first"):
				adoptedFirst = true
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskTravel)
	if err != nil {
		t.Fatalf("TriggerNow(travel) error: %v", err)
	}
	if globalHits.Load() != 0 {
		t.Fatalf("Global must make 0 buddy HTTP calls, got %d", globalHits.Load())
	}
	if claimedRecordID != 77 {
		t.Fatalf("expected claim record_id=77, got %v", claimedRecordID)
	}
	if departedLocationID != 1 {
		t.Fatalf("expected depart location_id=1, got %v", departedLocationID)
	}
	if !adoptedFirst {
		t.Fatal("expected buddy/first adoption call for CN account without buddy")
	}

	res := indexResultsByKey(rec.Results)
	if res["workbuddy-cn:uid-cn-claim"].Status != "claimed" ||
		res["workbuddy-cn:uid-cn-depart"].Status != "departed" ||
		res["workbuddy-cn:uid-cn-adopt"].Status != "adopted" ||
		res["workbuddy-global:uid-gl-travel"].Status != "skipped_global" {
		t.Fatalf("unexpected travel results: %+v", res)
	}
}

// --- 7. Experimental Tasks ---

func TestExperimentalTasksStrictlyGatedAndClaimOnly(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-exp", farExpiry), nil)
	authHost.addCredential("idx-gl", "", globalCred("uid-gl-exp", farExpiry), nil)

	var claimedPaths []string
	var mu sync.Mutex
	inPeriod := true

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if req.Headers.Get("X-User-Id") == "uid-gl-exp" {
				t.Errorf("experimental task must not call upstream for Global")
			}
			switch {
			case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks"):
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body: []byte(`{"code":0,"data":{"tasks":[
						{"code":"daily_chat","status":"claimable"},
						{"code":"pending_task","status":"in_progress"},
						{"code":"done_task","status":"completed","claimed":true}
					]}}`),
				}, nil
			case strings.HasSuffix(req.URL, "/portal/activity/school/tasks"):
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body:       []byte(fmt.Sprintf(`{"code":0,"data":{"in_period":%v,"tasks":[{"code":"campus_01","status":"completed"},{"code":"campus_02","status":"pending"}]}}`, inPeriod)),
				}, nil
			case strings.HasSuffix(req.URL, "/claim"):
				mu.Lock()
				claimedPaths = append(claimedPaths, req.URL)
				mu.Unlock()
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	// Default config: experimental disabled.
	cfg := config.Default()
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	if _, err := sched.TriggerNow(context.Background(), TaskExperimental); !errors.Is(err, ErrExperimentalDisabled) {
		t.Fatalf("expected ErrExperimentalDisabled by default, got %v", err)
	}
	if _, exists := sched.Status().NextRuns[TaskExperimental]; exists {
		t.Fatal("TaskExperimental must not appear in NextRuns when disabled")
	}
	if len(httpClient.recordedRequests()) != 0 {
		t.Fatalf("expected 0 HTTP requests when experimental disabled, got %d", len(httpClient.recordedRequests()))
	}

	// Enable experimental explicitly.
	cfg.ExperimentalActivityTasksEnabled = true
	sched.Reconfigure(cfg)
	if _, exists := sched.Status().NextRuns[TaskExperimental]; !exists {
		t.Fatal("TaskExperimental should appear in NextRuns when explicitly enabled")
	}

	rec, err := sched.TriggerNow(context.Background(), TaskExperimental)
	if err != nil {
		t.Fatalf("TriggerNow(experimental) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)
	if res["workbuddy-global:uid-gl-exp"].Status != "skipped_global" {
		t.Fatalf("expected Global skipped_global, got %q", res["workbuddy-global:uid-gl-exp"].Status)
	}
	if res["workbuddy-cn:uid-cn-exp"].Status != "completed" {
		t.Fatalf("expected CN completed, got %q", res["workbuddy-cn:uid-cn-exp"].Status)
	}
	if len(claimedPaths) != 2 ||
		!strings.HasSuffix(claimedPaths[0], "/v2/activity/growth/tasks/daily_chat/claim") ||
		!strings.HasSuffix(claimedPaths[1], "/portal/activity/school/tasks/campus_01/claim") {
		t.Fatalf("expected only claimable growth & in-period school tasks claimed, got %v", claimedPaths)
	}

	// When school in_period == false, school tasks must NOT be claimed.
	claimedPaths = nil
	inPeriod = false
	if _, err := sched.TriggerNow(context.Background(), TaskExperimental); err != nil {
		t.Fatalf("second experimental run error: %v", err)
	}
	if len(claimedPaths) != 1 || !strings.HasSuffix(claimedPaths[0], "/v2/activity/growth/tasks/daily_chat/claim") {
		t.Fatalf("expected 0 school claims when in_period=false, got %v", claimedPaths)
	}
}

// --- 8. Single-Flight, Ring Buffer, Lifecycle & Zero Goroutine Leak ---

func TestSingleFlightAndHistoryRingBuffer(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-sf", now.Add(30*24*time.Hour).Unix()), nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	var blockOnce sync.Once

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			blockOnce.Do(func() {
				close(entered)
				<-release
			})
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	done := make(chan error, 1)
	go func() {
		_, err := sched.TriggerNow(context.Background(), TaskCheckin)
		done <- err
	}()

	<-entered
	if _, err := sched.TriggerNow(context.Background(), TaskCheckin); !errors.Is(err, ErrTaskBusy) {
		t.Fatalf("expected ErrTaskBusy for concurrent manual trigger, got %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first TriggerNow failed: %v", err)
	}

	// Verify bounded ring buffer of 200 records returned newest first.
	sched2 := New(newFakeAuthHost(), &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, nil, config.Default())
	seq := 0
	sched2.SetClock(func() time.Time {
		seq++
		return now.Add(time.Duration(seq) * time.Second)
	})
	for range maxHistoryRecords + 15 {
		if _, err := sched2.TriggerNow(context.Background(), TaskCheckin); err != nil {
			t.Fatalf("ring buffer trigger failed: %v", err)
		}
	}
	all := sched2.History(0)
	if len(all) != maxHistoryRecords {
		t.Fatalf("expected %d history records, got %d", maxHistoryRecords, len(all))
	}
	if !all[0].StartedAt.After(all[len(all)-1].StartedAt) {
		t.Fatalf("history must be newest first: first=%v last=%v", all[0].StartedAt, all[len(all)-1].StartedAt)
	}
	top5 := sched2.History(5)
	if len(top5) != 5 || top5[0].ID != all[0].ID {
		t.Fatalf("History(5) mismatch: len=%d", len(top5))
	}
}

func TestLifecycleStartReconfigureQuiesceShutdownAndNoGoroutineLeak(t *testing.T) {
	// Let background runtime settle before recording baseline.
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	now := time.Date(2026, 12, 16, 9, 10, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-life", now.Add(30*24*time.Hour).Unix()), nil)

	scheduledFired := make(chan struct{}, 1)
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			select {
			case scheduledFired <- struct{}{}:
			default:
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.SchedulerEnabled = true
	cfg.CheckinEnabled = true
	cfg.CheckinHours = []int{9} // current hour -> fires immediately on Start!
	cfg.KeepaliveEnabled = false
	cfg.ActivityEnabled = false
	cfg.TravelEnabled = false

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	sched.Start()
	sched.Start() // idempotent

	select {
	case <-scheduledFired:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scheduled check-in fire")
	}

	// Wait briefly for task completion to appear in history.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h := sched.History(1); len(h) > 0 && h[0].Trigger == "scheduled" && h[0].SlotKey == "2026-12-16-09" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	hist := sched.History(1)
	if len(hist) == 0 || hist[0].Trigger != "scheduled" || hist[0].SlotKey != "2026-12-16-09" {
		t.Fatalf("expected scheduled run record for slot 2026-12-16-09, got %+v", hist)
	}

	// Reconfigure toggle OFF -> loop stops cleanly.
	cfgOff := cfg
	cfgOff.SchedulerEnabled = false
	sched.Reconfigure(cfgOff)
	if st := sched.Status(); st.Running || st.SchedulerEnabled || len(st.NextRuns) != 0 {
		t.Fatalf("expected stopped status after toggle off: %+v", st)
	}

	// Reconfigure toggle ON with changed hours & random delay -> loop restarts cleanly.
	cfgOn := cfg
	cfgOn.SchedulerEnabled = true
	cfgOn.CheckinHours = []int{15}
	cfgOn.RandomDelayMinutes = 30
	cfgOn.RandomDelaySeed = "reconfig-seed"
	sched.Reconfigure(cfgOn)

	st := sched.Status()
	if !st.Running || !st.SchedulerEnabled {
		t.Fatalf("expected running status after toggle on: %+v", st)
	}
	wantSlot := ScheduledSlot("reconfig-seed", now, 15, TaskCheckin, 30)
	if got := st.NextRuns[TaskCheckin]; !got.Equal(wantSlot) {
		t.Fatalf("reconfigured NextRuns[checkin]=%v, want %v", got, wantSlot)
	}

	// Verify Quiesce waits for an in-flight task without cancelling it.
	inFlightStarted := make(chan struct{})
	inFlightRelease := make(chan struct{})
	httpClient.mu.Lock()
	httpClient.handler = func(ctx context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		close(inFlightStarted)
		select {
		case <-inFlightRelease:
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		case <-ctx.Done():
			return pluginapi.HTTPResponse{}, ctx.Err()
		}
	}
	httpClient.mu.Unlock()

	manualDone := make(chan RunRecord, 1)
	go func() {
		r, _ := sched.TriggerNow(context.Background(), TaskCheckin)
		manualDone <- r
	}()
	<-inFlightStarted

	quiesceDone := make(chan error, 1)
	go func() {
		quiesceDone <- sched.Quiesce(context.Background())
	}()

	// Ensure Quiesce is waiting (not cancelling the in-flight task prematurely).
	select {
	case err := <-quiesceDone:
		t.Fatalf("Quiesce returned before in-flight task completed: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	// New manual triggers must be rejected once quiescing.
	if _, err := sched.TriggerNow(context.Background(), TaskActivity); !errors.Is(err, ErrSchedulerStopped) {
		t.Fatalf("expected ErrSchedulerStopped during quiesce, got %v", err)
	}

	close(inFlightRelease)
	if err := <-quiesceDone; err != nil {
		t.Fatalf("Quiesce failed: %v", err)
	}
	completedRec := <-manualDone
	if completedRec.Succeeded != 1 {
		t.Fatalf("expected in-flight task to succeed during Quiesce, got %+v", completedRec)
	}

	if err := sched.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	// Separate instance: Shutdown must cancel a blocked task and drain all goroutines.
	blockedStarted := make(chan struct{})
	blockingHTTP := &fakeHTTPClient{
		handler: func(ctx context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			close(blockedStarted)
			<-ctx.Done()
			return pluginapi.HTTPResponse{}, ctx.Err()
		},
	}
	sched2 := New(authHost, blockingHTTP, &fakeRefresher{}, &fakeBalanceFetcher{}, nil, cfgOn)
	sched2.SetClock(func() time.Time { return now })
	sched2.Start()

	taskDone := make(chan error, 1)
	go func() {
		_, err := sched2.TriggerNow(context.Background(), TaskCheckin)
		taskDone <- err
	}()
	<-blockedStarted

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sched2.Shutdown(shutCtx); err != nil {
		t.Fatalf("sched2.Shutdown failed: %v", err)
	}
	<-taskDone

	// Verify zero goroutine leaks back to baseline.
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseline {
		t.Fatalf("goroutine leak detected: baseline=%d after=%d", baseline, after)
	}
}

func TestHandleAuthFailureReloadsLatestCredentialAndPreservesConcurrentEdits(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-stale", "", cnCred("uid-stale", now.Add(30*24*time.Hour).Unix()), nil)

	sched := New(authHost, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	accounts, err := sched.enumerateAccounts(context.Background())
	if err != nil || len(accounts) != 1 {
		t.Fatalf("enumerateAccounts = %v, %v", accounts, err)
	}
	acct := accounts[0]

	// Simulate a concurrent writer rotating tokens and editing user Extra fields
	// after this scheduler captured its stale account snapshot.
	rotated := acct.Cred
	rotated.AccessToken = "rotated-access"
	rotated.RefreshToken = "rotated-refresh"
	rotated.Extra = map[string]any{
		"proxy_url": "http://127.0.0.1:8080",
		"prefix":    "team-",
	}
	raw, err := authstore.Marshal(rotated)
	if err != nil {
		t.Fatalf("marshal rotated credential: %v", err)
	}
	if _, err := authHost.AuthSave(context.Background(), acct.FileName, json.RawMessage(raw)); err != nil {
		t.Fatalf("AuthSave rotated credential: %v", err)
	}

	updated, autoDisabled, err := sched.handleAuthFailure(
		context.Background(),
		config.Default(),
		acct,
		acct.Cred,
		RefreshErrorAuthRejected,
		errors.New("HTTP 401 auth rejected"),
	)
	if err != nil {
		t.Fatalf("handleAuthFailure error: %v", err)
	}
	if autoDisabled {
		t.Fatal("handleAuthFailure unexpectedly auto-disabled below threshold")
	}
	if updated.ConsecutiveAuthFailures != 1 {
		t.Fatalf("updated failures=%d, want 1", updated.ConsecutiveAuthFailures)
	}
	if updated.AccessToken != "rotated-access" || updated.RefreshToken != "rotated-refresh" {
		t.Fatalf("stale snapshot clobbered rotated tokens: access=%q refresh=%q", updated.AccessToken, updated.RefreshToken)
	}
	if updated.Extra["proxy_url"] != "http://127.0.0.1:8080" || updated.Extra["prefix"] != "team-" {
		t.Fatalf("stale snapshot clobbered Extra: %#v", updated.Extra)
	}

	resp, err := authHost.AuthGet(context.Background(), "idx-cn-stale")
	if err != nil {
		t.Fatalf("AuthGet persisted: %v", err)
	}
	persisted, handled, err := authstore.Parse(resp.JSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse persisted: handled=%v err=%v", handled, err)
	}
	if persisted.AccessToken != "rotated-access" || persisted.RefreshToken != "rotated-refresh" {
		t.Fatalf("persisted tokens regressed: access=%q refresh=%q", persisted.AccessToken, persisted.RefreshToken)
	}
	if persisted.ConsecutiveAuthFailures != 1 {
		t.Fatalf("persisted failures=%d, want 1", persisted.ConsecutiveAuthFailures)
	}
	if persisted.Extra["proxy_url"] != "http://127.0.0.1:8080" {
		t.Fatalf("persisted Extra lost proxy_url: %#v", persisted.Extra)
	}
}

func TestKeepaliveRefreshPreservesConcurrentExtraEdits(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	due := cnCred("uid-refresh-edit", now.Add(10*time.Hour).Unix())
	authHost.addCredential("idx-refresh-edit", "", due, nil)

	var authHostRef = authHost
	refresher := &fakeRefresher{
		fn: func(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
			concurrent := cred
			concurrent.Nickname = "UserEdited"
			concurrent.Extra = map[string]any{
				"proxy_url": "http://127.0.0.1:9090",
				"prefix":    "saved-",
			}
			raw, err := authstore.Marshal(concurrent)
			if err != nil {
				return authstore.Credential{}, err
			}
			if _, err := authHostRef.AuthSave(ctx, cred.FileName(), json.RawMessage(raw)); err != nil {
				return authstore.Credential{}, err
			}
			// Returned credential carries stale user fields but refreshed tokens.
			cred.AccessToken = "new-access"
			cred.RefreshToken = "new-refresh"
			cred.ExpiresAt = now.Add(30 * 24 * time.Hour).Unix()
			cred.LastRefreshAt = now.Unix()
			cred.Extra = nil
			return cred, nil
		},
	}

	sched := New(authHost, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("TriggerNow(keepalive) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)
	if res["workbuddy-cn:uid-refresh-edit"].Status != "refreshed" {
		t.Fatalf("keepalive status=%q, want refreshed", res["workbuddy-cn:uid-refresh-edit"].Status)
	}

	resp, err := authHost.AuthGet(context.Background(), "idx-refresh-edit")
	if err != nil {
		t.Fatalf("AuthGet persisted: %v", err)
	}
	persisted, handled, err := authstore.Parse(resp.JSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse persisted: handled=%v err=%v", handled, err)
	}
	if persisted.AccessToken != "new-access" || persisted.RefreshToken != "new-refresh" {
		t.Fatalf("refreshed tokens not persisted: access=%q refresh=%q", persisted.AccessToken, persisted.RefreshToken)
	}
	if persisted.LastRefreshAt != now.Unix() || persisted.ConsecutiveAuthFailures != 0 {
		t.Fatalf("refresh metadata wrong: last_refresh=%d failures=%d", persisted.LastRefreshAt, persisted.ConsecutiveAuthFailures)
	}
	if persisted.Extra["proxy_url"] != "http://127.0.0.1:9090" || persisted.Extra["prefix"] != "saved-" {
		t.Fatalf("refresh clobbered concurrent Extra edits: %#v", persisted.Extra)
	}
	if persisted.Nickname != "UserEdited" {
		t.Fatalf("refresh clobbered concurrent nickname edit: %q", persisted.Nickname)
	}
}

func TestKeepaliveRefreshDoesNotRegressNewerConcurrentToken(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	due := cnCred("uid-refresh-newer", now.Add(10*time.Hour).Unix())
	authHost.addCredential("idx-refresh-newer", "", due, nil)

	var authHostRef = authHost
	refresher := &fakeRefresher{
		fn: func(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
			concurrent := cred
			concurrent.AccessToken = "concurrent-newer-access"
			concurrent.RefreshToken = "concurrent-newer-refresh"
			concurrent.ExpiresAt = now.Add(60 * 24 * time.Hour).Unix()
			concurrent.LastRefreshAt = now.Add(10 * time.Minute).Unix()
			concurrent.ConsecutiveAuthFailures = 2
			concurrent.Disabled = true
			concurrent.DisabledReason = "stale failure"
			raw, err := authstore.Marshal(concurrent)
			if err != nil {
				return authstore.Credential{}, err
			}
			if _, err := authHostRef.AuthSave(ctx, cred.FileName(), json.RawMessage(raw)); err != nil {
				return authstore.Credential{}, err
			}
			cred.AccessToken = "stale-refreshed-access"
			cred.RefreshToken = "stale-refreshed-refresh"
			cred.ExpiresAt = now.Add(24 * time.Hour).Unix()
			cred.LastRefreshAt = now.Unix()
			return cred, nil
		},
	}

	sched := New(authHost, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	if _, err := sched.TriggerNow(context.Background(), TaskKeepalive); err != nil {
		t.Fatalf("TriggerNow(keepalive) error: %v", err)
	}

	resp, err := authHost.AuthGet(context.Background(), "idx-refresh-newer")
	if err != nil {
		t.Fatalf("AuthGet persisted: %v", err)
	}
	persisted, handled, err := authstore.Parse(resp.JSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse persisted: handled=%v err=%v", handled, err)
	}
	if persisted.AccessToken != "concurrent-newer-access" || persisted.RefreshToken != "concurrent-newer-refresh" {
		t.Fatalf("newer concurrent token regressed: access=%q refresh=%q", persisted.AccessToken, persisted.RefreshToken)
	}
	if persisted.LastRefreshAt != now.Add(10*time.Minute).Unix() {
		t.Fatalf("newer LastRefreshAt regressed: got %d", persisted.LastRefreshAt)
	}
	if persisted.ConsecutiveAuthFailures != 0 || persisted.Disabled || persisted.DisabledReason != "" {
		t.Fatalf("successful refresh did not clear failure state: failures=%d disabled=%v reason=%q",
			persisted.ConsecutiveAuthFailures, persisted.Disabled, persisted.DisabledReason)
	}
}

func TestCheckinRetriesCode10001WithEmptyMessage(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-10001-empty", "", cnCred("uid-10001-empty", farExpiry), nil)

	var attempts atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			n := attempts.Add(1)
			if n == 1 {
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":10001}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	sched.SetCheckinRetryDelays([]time.Duration{time.Millisecond})
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerNow(checkin) error: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts (retry on empty 10001), got %d", attempts.Load())
	}
	res := indexResultsByKey(rec.Results)
	got := res["workbuddy-cn:uid-10001-empty"].Status
	if got != "checked_in" {
		t.Fatalf("status=%q, want checked_in (must not be already_checked_in)", got)
	}
}

func TestActivityReportRejectsHTTP200NonZeroBusinessCode(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-act-5001", "", cnCred("uid-act-5001", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.HasSuffix(req.URL, "/v2/report") {
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":5001,"msg":"rejected"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ActivityReportCount = 2
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskActivity)
	if err != nil {
		t.Fatalf("TriggerNow(activity) error: %v", err)
	}
	if rec.Failed != 1 || rec.Succeeded != 0 {
		t.Fatalf("activity counts: succeeded=%d failed=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-act-5001"]
	if res.Status != "failed" {
		t.Fatalf("status=%q, want failed", res.Status)
	}
	if sent, ok := res.Details["reports_sent"].(int); !ok || sent != 0 {
		t.Fatalf("reports_sent=%v, want 0", res.Details["reports_sent"])
	}
	if !strings.Contains(res.Error, "5001") {
		t.Fatalf("error=%q, want business code 5001", res.Error)
	}
}

func TestTravelClaimAndDepartAuthFailuresIncrementFailureCount(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-claim-auth", "", cnCred("uid-cn-claim-auth", farExpiry), nil)
	authHost.addCredential("idx-cn-depart-auth", "", cnCred("uid-cn-depart-auth", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
				if uid == "uid-cn-claim-auth" {
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"completed","record_id":91,"daily_limit_reached":false}}`)}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"idle","daily_limit_reached":false}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/claim"),
				strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/depart"):
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":401,"msg":"unauthorized"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskTravel)
	if err != nil {
		t.Fatalf("TriggerNow(travel) error: %v", err)
	}
	if rec.Failed != 2 || rec.Succeeded != 0 {
		t.Fatalf("travel counts: succeeded=%d failed=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
	}
	res := indexResultsByKey(rec.Results)
	for _, key := range []string{"workbuddy-cn:uid-cn-claim-auth", "workbuddy-cn:uid-cn-depart-auth"} {
		if res[key].Status != "auth_failed" {
			t.Fatalf("%s status=%q, want auth_failed", key, res[key].Status)
		}
	}
	for _, authIndex := range []string{"idx-cn-claim-auth", "idx-cn-depart-auth"} {
		resp, err := authHost.AuthGet(context.Background(), authIndex)
		if err != nil {
			t.Fatalf("AuthGet %s: %v", authIndex, err)
		}
		parsed, handled, err := authstore.Parse(resp.JSON, region.ProviderCN)
		if err != nil || !handled {
			t.Fatalf("Parse %s: handled=%v err=%v", authIndex, handled, err)
		}
		if parsed.ConsecutiveAuthFailures != 1 {
			t.Fatalf("%s ConsecutiveAuthFailures=%d, want 1", authIndex, parsed.ConsecutiveAuthFailures)
		}
	}
}

func indexResultsByKey(results []AccountTaskResult) map[string]AccountTaskResult {
	out := make(map[string]AccountTaskResult, len(results))
	for _, r := range results {
		out[r.AccountKey] = r
	}
	return out
}
