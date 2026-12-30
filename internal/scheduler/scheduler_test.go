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

// addCredentialWithID registers a credential whose CPA auth.ID (credential
// record ID, passed to executors as ExecutorRequest.AuthID) differs from its
// runtime auth_index (used by host.routing.reset_cooldown).
func (f *fakeAuthHost) addCredentialWithID(authID, authIndex, fileName string, cred authstore.Credential) {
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
		ID:        authID,
		AuthIndex: authIndex,
		Name:      fileName,
		Type:      cred.ProviderID(),
		Provider:  cred.ProviderID(),
		Disabled:  cred.Disabled,
	}
	f.runtime[authIndex] = entry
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
	disabled.DisabledBy = authstore.DisabledBySchedulerAuth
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
	// CN account 1: expires in 5m (triggers proactive refresh), then hits 502 -> 503 -> transient 10001 -> 0!
	authHost.addCredential("idx-cn-retry", "", cnCred("uid-cn-1", now.Add(5*time.Minute).Unix()), nil)
	// CN account 2: returns already checked in (10001 + 今日已签到) -> 0 retries!
	authHost.addCredential("idx-cn-already", "", cnCred("uid-cn-2", farExpiry), nil)
	// Global account: performs daily check-in followed by 1 read-only FetchBalance call.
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
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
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
					return pluginapi.HTTPResponse{StatusCode: 503, Body: []byte(`{"code":503,"msg":"unavailable"}`)}, nil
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
	cfgCheckin := config.Default()
	cfgCheckin.ProactiveRefreshEnabled = true
	sched := New(authHost, httpClient, refresher, balances, &fakeLogger{}, cfgCheckin)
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
	if rec.TotalAccounts != 3 || rec.Succeeded != 3 || rec.Skipped != 0 || rec.Failed != 0 {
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
	if globalCheckinHits.Load() != 1 {
		t.Fatalf("Global expected 1 check-in HTTP call, got %d", globalCheckinHits.Load())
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
	if byUID["workbuddy-global:uid-gl-1"].Status != "checked_in" {
		t.Fatalf("gl-1 status=%q, want checked_in", byUID["workbuddy-global:uid-gl-1"].Status)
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
					Code:       "authentication_error",
					HTTPStatus: 401,
					Message:    "HTTP 401 access rejected",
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
	cfg.KeepaliveEnabled = true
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
	if failParsed.DisabledBy != authstore.DisabledBySchedulerAuth || !failParsed.IsAutoDisabled() {
		t.Fatalf("expected scheduler auto-disable provenance, got disabled_by=%q", failParsed.DisabledBy)
	}

	// Now verify auto_disable_on_auth_rejected: false does NOT disable account even past threshold!
	authHost2 := newFakeAuthHost()
	cNoDisable := cnCred("uid-nodisable", now.Add(1*time.Hour).Unix())
	cNoDisable.ConsecutiveAuthFailures = 5
	authHost2.addCredential("idx-nodisable", "", cNoDisable, nil)

	cfgNoDisable := config.Default()
	cfgNoDisable.KeepaliveEnabled = true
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
	if len(authHost2.savedCalls()) != 0 {
		t.Fatalf("expected 0 AuthSave calls when auto_disable_on_auth_rejected=false, got %d", len(authHost2.savedCalls()))
	}
	ndResp, _ := authHost2.AuthGet(context.Background(), "idx-nodisable")
	ndParsed, _, _ := authstore.Parse(ndResp.JSON, region.ProviderCN)
	if ndParsed.Disabled || ndParsed.ConsecutiveAuthFailures != 5 {
		t.Fatalf("expected disk untouched (disabled=false, failures=5), got disabled=%v failures=%d", ndParsed.Disabled, ndParsed.ConsecutiveAuthFailures)
	}
	snapsND := sched2.Accounts(context.Background())
	if len(snapsND) != 1 || snapsND[0].Disabled || snapsND[0].ConsecutiveAuthFailures != 6 {
		t.Fatalf("expected in-memory snapshot disabled=false failures=6, got %+v", snapsND)
	}
}

// --- Pool-empty guard on scheduler auto-disable ---

func TestAutoDisablePoolEmptyGuardSingleAccount(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-solo", "", cnCred("uid-solo", now.Add(1*time.Hour).Unix()), nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
			return authstore.Credential{}, &pluginabi.Error{
				Code:       "authentication_error",
				HTTPStatus: 401,
				Message:    "HTTP 401 access rejected",
			}
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	for i := 0; i < 4; i++ {
		if _, err := sched.TriggerNow(context.Background(), TaskKeepalive); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}

	resp, _ := authHost.AuthGet(context.Background(), "idx-solo")
	parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
	if parsed.ConsecutiveAuthFailures != 4 {
		t.Fatalf("ConsecutiveAuthFailures=%d, want 4", parsed.ConsecutiveAuthFailures)
	}
	if parsed.Disabled {
		t.Fatalf("single enabled account must NOT be auto-disabled (pool-empty guard); disabled_by=%q", parsed.DisabledBy)
	}
	if parsed.DisabledBy != "" {
		t.Fatalf("DisabledBy=%q, want empty for pool-empty-protected account", parsed.DisabledBy)
	}
}

func TestAutoDisablePoolEmptyGuardTwoAccountsAndIsolation(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-a", "", cnCred("uid-a", now.Add(1*time.Hour).Unix()), nil)
	authHost.addCredential("idx-b", "", cnCred("uid-b", now.Add(1*time.Hour).Unix()), nil)
	authHost.addCredential("idx-gl", "", globalCred("uid-gl", now.Add(1*time.Hour).Unix()), nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
			return authstore.Credential{}, &pluginabi.Error{
				Code:       "authentication_error",
				HTTPStatus: 401,
				Message:    "HTTP 401 access rejected",
			}
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	// Drive 3 keepalive runs: all three accounts hit auth failures.
	for i := 0; i < 3; i++ {
		if _, err := sched.TriggerNow(context.Background(), TaskKeepalive); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}

	get := func(idx string) authstore.Credential {
		resp, _ := authHost.AuthGet(context.Background(), idx)
		parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
		return parsed
	}
	a := get("idx-a")
	b := get("idx-b")
	gl := get("idx-gl")

	// Both CN accounts reached the threshold on the same run. One of them must
	// be auto-disabled and the other protected by the pool-empty guard.
	cnDisabled := 0
	for _, c := range []authstore.Credential{a, b} {
		if c.Disabled && c.IsAutoDisabled() {
			cnDisabled++
		}
	}
	if cnDisabled != 1 {
		t.Fatalf("expected exactly one CN account auto-disabled (pool-empty guard for the other), got %d (a=%+v b=%+v)", cnDisabled, a, b)
	}

	// Global has a single account: pool-empty guard must keep it enabled.
	if gl.Disabled {
		t.Fatalf("global single account must NOT be auto-disabled, got %+v", gl)
	}
}

func TestAutoDisablePoolEmptyGuardConcurrentRace(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-r1", "", cnCred("uid-r1", now.Add(1*time.Hour).Unix()), nil)
	authHost.addCredential("idx-r2", "", cnCred("uid-r2", now.Add(1*time.Hour).Unix()), nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
			return authstore.Credential{}, &pluginabi.Error{
				Code:       "authentication_error",
				HTTPStatus: 401,
				Message:    "HTTP 401 access rejected",
			}
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	for i := 0; i < 3; i++ {
		if _, err := sched.TriggerNow(context.Background(), TaskKeepalive); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}

	get := func(idx string) authstore.Credential {
		resp, _ := authHost.AuthGet(context.Background(), idx)
		parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
		return parsed
	}
	enabledCN := 0
	for _, idx := range []string{"idx-r1", "idx-r2"} {
		c := get(idx)
		if c.ConsecutiveAuthFailures < 3 {
			t.Fatalf("%s failures=%d, want >=3", idx, c.ConsecutiveAuthFailures)
		}
		if !c.Disabled {
			enabledCN++
		}
	}
	if enabledCN < 1 {
		t.Fatalf("pool emptied by concurrent auto-disable: both CN accounts disabled")
	}
	if enabledCN > 1 {
		t.Fatalf("expected one CN account auto-disabled, got %d enabled", enabledCN)
	}
}

// --- Keepalive auto-disabled recovery probe ---

func TestKeepaliveManualDisabledRunsWithoutReEnabling(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	// Legacy/manual: disabled=true, no disabled_by.
	legacy := cnCred("uid-legacy", now.Add(-1*time.Hour).Unix())
	legacy.Disabled = true
	legacy.ConsecutiveAuthFailures = 5
	authHost.addCredential("idx-legacy", "", legacy, nil)

	// Explicit user provenance (Global).
	userDis := globalCred("uid-user", now.Add(-1*time.Hour).Unix())
	userDis.Disabled = true
	userDis.DisabledBy = authstore.DisabledByUser
	authHost.addCredential("idx-user", "", userDis, nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			cred.AccessToken = "refreshed-" + cred.UID
			cred.ExpiresAt = now.Add(30 * 24 * time.Hour).Unix()
			cred.LastRefreshAt = now.Unix()
			return cred, nil
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive: %v", err)
	}
	if ref.callCount() != 2 || rec.Succeeded != 2 || rec.Skipped != 0 {
		t.Fatalf("manual-disabled accounts should refresh keepalive: calls=%d ok=%d skip=%d results=%+v", ref.callCount(), rec.Succeeded, rec.Skipped, rec.Results)
	}
	for _, tc := range []struct {
		idx       string
		wantBy    string
		wantToken string
	}{
		{"idx-legacy", "", "refreshed-uid-legacy"},
		{"idx-user", authstore.DisabledByUser, "refreshed-uid-user"},
	} {
		resp, _ := authHost.AuthGet(context.Background(), tc.idx)
		parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
		if !parsed.Disabled || parsed.DisabledBy != tc.wantBy {
			t.Fatalf("%s must stay manually disabled (disabled=%v by=%q)", tc.idx, parsed.Disabled, parsed.DisabledBy)
		}
		if parsed.AccessToken != tc.wantToken {
			t.Fatalf("%s token=%q, want %q", tc.idx, parsed.AccessToken, tc.wantToken)
		}
	}
}

func TestKeepaliveManualDisabledAuthFailureNeverHijacksProvenance(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	// One enabled account so pool-empty guard permits auto-disable, plus one manual-disabled.
	authHost.addCredential("idx-enabled", "", cnCred("uid-enabled", now.Add(30*24*time.Hour).Unix()), nil)
	userDis := cnCred("uid-user", now.Add(-1*time.Hour).Unix())
	userDis.Disabled = true
	userDis.DisabledBy = authstore.DisabledByUser
	userDis.DisabledReason = "manual pause"
	userDis.ConsecutiveAuthFailures = 2
	authHost.addCredential("idx-user", "", userDis, nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
			return authstore.Credential{}, &pluginabi.Error{Code: "session_dead", HTTPStatus: 401, Message: "401 unauthorized"}
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3
	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	if _, err := sched.TriggerAccountTask(context.Background(), "idx-user", TaskKeepalive); err != nil {
		t.Fatalf("TriggerAccountTask: %v", err)
	}
	resp, _ := authHost.AuthGet(context.Background(), "idx-user")
	parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
	if !parsed.Disabled || parsed.DisabledBy != authstore.DisabledByUser || parsed.DisabledReason != "manual pause" {
		t.Fatalf("manual disable provenance overwritten: %+v", parsed)
	}
	if parsed.ConsecutiveAuthFailures != 3 {
		t.Fatalf("ConsecutiveAuthFailures=%d, want 3", parsed.ConsecutiveAuthFailures)
	}
}

func TestKeepaliveAutoDisabledManualTriggerBypassesCooldown(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)
	authHost := newFakeAuthHost()
	auto := globalCred("uid-auto-manual", now.Add(-1*time.Hour).Unix())
	auto.Disabled = true
	auto.DisabledBy = authstore.DisabledBySchedulerAuth
	authHost.addCredential("idx-auto", "", auto, nil)

	attempt := 0
	ref := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			attempt++
			if attempt == 1 {
				return authstore.Credential{}, &pluginabi.Error{Code: "session_dead", HTTPStatus: 401, Message: "401"}
			}
			cred.AccessToken = "recovered-now"
			cred.ExpiresAt = now.Add(30 * 24 * time.Hour).Unix()
			cred.LastRefreshAt = now.Unix()
			return cred, nil
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	rec1, _ := sched.TriggerNow(context.Background(), TaskKeepalive)
	if rec1.Results[0].Status != "skipped_disabled_probe_failed" {
		t.Fatalf("first probe status=%q, want skipped_disabled_probe_failed", rec1.Results[0].Status)
	}
	// Immediately click manual keepalive inside 1h cooldown: must bypass cooldown and recover.
	rec2, err := sched.TriggerAccountTask(context.Background(), "idx-auto", TaskKeepalive)
	if err != nil {
		t.Fatalf("manual TriggerAccountTask: %v", err)
	}
	if rec2.Results[0].Status != "recovered_auto_disabled" {
		t.Fatalf("manual trigger status=%q, want recovered_auto_disabled", rec2.Results[0].Status)
	}
}

func TestKeepaliveAutoDisabledProbeRecoversAndCooldowns(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	auto := cnCred("uid-auto", now.Add(-1*time.Hour).Unix())
	auto.Disabled = true
	auto.DisabledBy = authstore.DisabledBySchedulerAuth
	auto.DisabledReason = "auto-disabled after 3 consecutive auth failures"
	auto.ConsecutiveAuthFailures = 3
	authHost.addCredential("idx-auto", "", auto, nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, cred authstore.Credential) (authstore.Credential, error) {
			cred.AccessToken = "recovered-token"
			cred.ExpiresAt = now.Add(30 * 24 * time.Hour).Unix()
			cred.LastRefreshAt = now.Unix()
			return cred, nil
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	rec, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive: %v", err)
	}
	if rec.Succeeded != 1 || rec.Failed != 0 {
		t.Fatalf("recovery probe counts: ok=%d fail=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
	}
	if rec.Results[0].Status != "recovered_auto_disabled" {
		t.Fatalf("status=%q, want recovered_auto_disabled", rec.Results[0].Status)
	}
	resp, _ := authHost.AuthGet(context.Background(), "idx-auto")
	parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
	if parsed.Disabled || parsed.DisabledBy != "" || parsed.ConsecutiveAuthFailures != 0 {
		t.Fatalf("expected recovered credential: %+v", parsed)
	}
	if parsed.AccessToken != "recovered-token" {
		t.Fatalf("token not persisted: %q", parsed.AccessToken)
	}
}

func TestKeepaliveAutoDisabledProbeFailureCooldown(t *testing.T) {
	now := time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)

	authHost := newFakeAuthHost()
	auto := cnCred("uid-auto-fail", now.Add(-1*time.Hour).Unix())
	auto.Disabled = true
	auto.DisabledBy = authstore.DisabledBySchedulerAuth
	auto.DisabledReason = "auto-disabled after 3 consecutive auth failures"
	auto.ConsecutiveAuthFailures = 3
	authHost.addCredential("idx-auto-fail", "", auto, nil)

	ref := &fakeRefresher{
		fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
			return authstore.Credential{}, &pluginabi.Error{
				Code:       "authentication_error",
				HTTPStatus: 401,
				Message:    "HTTP 401 access rejected",
			}
		},
	}
	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	cfg.AutoDisableOnAuthRejected = true
	cfg.AuthFailureDisableThreshold = 3

	sched := New(authHost, &fakeHTTPClient{}, ref, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })

	rec1, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive 1: %v", err)
	}
	if rec1.Results[0].Status != "skipped_disabled_probe_failed" {
		t.Fatalf("status=%q, want skipped_disabled_probe_failed", rec1.Results[0].Status)
	}
	if ref.callCount() != 1 {
		t.Fatalf("refresher calls=%d, want 1", ref.callCount())
	}
	// Failure must not increment failures or clear the reason.
	resp, _ := authHost.AuthGet(context.Background(), "idx-auto-fail")
	parsed, _, _ := authstore.Parse(resp.JSON, region.ProviderCN)
	if parsed.ConsecutiveAuthFailures != 3 || parsed.DisabledReason == "" || !parsed.Disabled {
		t.Fatalf("probe failure must not mutate auth-failure state: %+v", parsed)
	}

	// Within one hour: cooldown skips probing.
	now = now.Add(30 * time.Minute)
	rec2, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive 2: %v", err)
	}
	if rec2.Results[0].Status != "skipped_disabled_probe_cooldown" {
		t.Fatalf("status=%q, want skipped_disabled_probe_cooldown", rec2.Results[0].Status)
	}
	if ref.callCount() != 1 {
		t.Fatalf("refresher calls during cooldown=%d, want 1", ref.callCount())
	}

	// After one hour: probe allowed again.
	now = now.Add(40 * time.Minute)
	rec3, err := sched.TriggerNow(context.Background(), TaskKeepalive)
	if err != nil {
		t.Fatalf("keepalive 3: %v", err)
	}
	if rec3.Results[0].Status != "skipped_disabled_probe_failed" {
		t.Fatalf("status=%q, want skipped_disabled_probe_failed after cooldown", rec3.Results[0].Status)
	}
	if ref.callCount() != 2 {
		t.Fatalf("refresher calls after cooldown=%d, want 2", ref.callCount())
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
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskActivity)
	if err != nil {
		t.Fatalf("TriggerNow(activity) error: %v", err)
	}
	if rec.Succeeded != 2 || rec.Failed != 0 {
		t.Fatalf("activity counts: ok=%d fail=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
	}

	var cnReports, glReports, cnStreak, cnGift, cnComp, glNonReport int
	var cnBuddyInfo int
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
		case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
			cnBuddyInfo++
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
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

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
	if departedLocationID != 4 {
		t.Fatalf("expected depart location_id=4, got %v", departedLocationID)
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
		!strings.HasSuffix(claimedPaths[0], "/activity/growth/tasks/daily_chat/claim") ||
		strings.Contains(claimedPaths[0], "/v2/") ||
		!strings.HasSuffix(claimedPaths[1], "/portal/activity/school/tasks/campus_01/claim") {
		t.Fatalf("expected only claimable growth & in-period school tasks claimed, got %v", claimedPaths)
	}

	// When school in_period == false, school tasks must NOT be claimed.
	claimedPaths = nil
	inPeriod = false
	if _, err := sched.TriggerNow(context.Background(), TaskExperimental); err != nil {
		t.Fatalf("second experimental run error: %v", err)
	}
	if len(claimedPaths) != 1 || !strings.HasSuffix(claimedPaths[0], "/activity/growth/tasks/daily_chat/claim") {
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
	cfg.CheckinHours = []int{9} // current hour -> fires immediately on Start when random delay is 0
	cfg.RandomDelayMinutes = 0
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

func TestScheduledRunShufflesAccountsAndAppliesDefaultStagger(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()
	authHost := newFakeAuthHost()
	for _, id := range []string{"idx-a", "idx-b", "idx-c", "idx-d"} {
		authHost.addCredential(id, "", cnCred("uid-"+id, farExpiry), nil)
	}

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	var sleeps []time.Duration
	cfg := config.Default() // uses default AccountDelayMinSeconds=5, AccountDelayMaxSeconds=15
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	})
	// Deterministic RNG picking index 0 in Fisher-Yates rotates [a,b,c,d] -> [b,c,d,a].
	sched.SetRandIntn(func(_ int) int { return 0 })

	rec := sched.executeTask(context.Background(), cfg, TaskCheckin, true, "2026-12-16-09")
	if rec.Succeeded != 4 || rec.Failed != 0 {
		t.Fatalf("scheduled checkin failed: %+v", rec)
	}
	gotScheduled := make([]string, 0, len(rec.Results))
	for _, r := range rec.Results {
		gotScheduled = append(gotScheduled, r.AuthIndex)
	}
	if got := strings.Join(gotScheduled, ","); got != "idx-b,idx-c,idx-d,idx-a" {
		t.Fatalf("scheduled order = %q, want shuffled \"idx-b,idx-c,idx-d,idx-a\"", got)
	}
	// Default [5s, 15s] stagger with randIntn=0 -> 3 sleeps of 5s for 4 active accounts.
	if len(sleeps) != 3 {
		t.Fatalf("default scheduled stagger sleeps = %v, want 3 delays", sleeps)
	}
	for i, d := range sleeps {
		if d != 5*time.Second {
			t.Fatalf("sleep[%d] = %v, want 5s", i, d)
		}
	}

	// Manual TriggerNow (scheduled=false) preserves deterministic enumeration order and zero stagger.
	sleeps = nil
	manualRec, err := sched.TriggerNow(context.Background(), TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerNow: %v", err)
	}
	gotManual := make([]string, 0, len(manualRec.Results))
	for _, r := range manualRec.Results {
		gotManual = append(gotManual, r.AuthIndex)
	}
	if got := strings.Join(gotManual, ","); got != "idx-a,idx-b,idx-c,idx-d" {
		t.Fatalf("manual order = %q, want unshuffled \"idx-a,idx-b,idx-c,idx-d\"", got)
	}
	if len(sleeps) != 0 {
		t.Fatalf("manual run must not sleep, got %v", sleeps)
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

	// 1. Concurrent user Extra edit on the SAME token generation: handleAuthFailure
	// must increment failure count while preserving the concurrent Extra edit.
	extraEdited := acct.Cred.Clone()
	extraEdited.Extra = map[string]any{
		"proxy_url": "http://127.0.0.1:8080",
		"prefix":    "team-",
	}
	rawExtra, err := authstore.Marshal(extraEdited)
	if err != nil {
		t.Fatalf("marshal extraEdited credential: %v", err)
	}
	if _, err := authHost.AuthSave(context.Background(), acct.FileName, json.RawMessage(rawExtra)); err != nil {
		t.Fatalf("AuthSave extraEdited credential: %v", err)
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
	if updated.Extra["proxy_url"] != "http://127.0.0.1:8080" || updated.Extra["prefix"] != "team-" {
		t.Fatalf("stale snapshot clobbered Extra: %#v", updated.Extra)
	}

	// 2. Concurrent token rotation (newer generation committed by host/re-login):
	// handleAuthFailure on the stale snapshot MUST skip mutation (0 AuthSave, 0 penalty).
	rotated := extraEdited.Clone()
	rotated.AccessToken = "rotated-access"
	rotated.RefreshToken = "rotated-refresh"
	rotated.ConsecutiveAuthFailures = 0
	rawRot, err := authstore.Marshal(rotated)
	if err != nil {
		t.Fatalf("marshal rotated credential: %v", err)
	}
	if _, err := authHost.AuthSave(context.Background(), acct.FileName, json.RawMessage(rawRot)); err != nil {
		t.Fatalf("AuthSave rotated credential: %v", err)
	}
	savesBefore := len(authHost.savedCalls())

	updated2, autoDisabled2, err := sched.handleAuthFailure(
		context.Background(),
		config.Default(),
		acct,
		acct.Cred,
		RefreshErrorAuthRejected,
		errors.New("HTTP 401 auth rejected"),
	)
	if err != nil {
		t.Fatalf("handleAuthFailure on rotated cred error: %v", err)
	}
	if autoDisabled2 {
		t.Fatal("stale failure must never auto-disable rotated generation")
	}
	if len(authHost.savedCalls()) != savesBefore {
		t.Fatalf("stale failure must not call AuthSave on rotated generation: before=%d after=%d", savesBefore, len(authHost.savedCalls()))
	}
	if updated2.ConsecutiveAuthFailures != 0 {
		t.Fatalf("rotated generation failures = %d, want 0", updated2.ConsecutiveAuthFailures)
	}
	if updated2.AccessToken != "rotated-access" || updated2.RefreshToken != "rotated-refresh" {
		t.Fatalf("rotated tokens regressed: access=%q refresh=%q", updated2.AccessToken, updated2.RefreshToken)
	}
	if updated2.Extra["proxy_url"] != "http://127.0.0.1:8080" {
		t.Fatalf("rotated Extra lost proxy_url: %#v", updated2.Extra)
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

	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	sched := New(authHost, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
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
			concurrent.DisabledBy = authstore.DisabledBySchedulerAuth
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

	cfg := config.Default()
	cfg.KeepaliveEnabled = true
	sched := New(authHost, &fakeHTTPClient{}, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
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
	// Strict generation isolation (P1-6): discarding a stale refresh result MUST NOT
	// overwrite or clear the newer generation's failure/disable/revocation state.
	if persisted.ConsecutiveAuthFailures != 2 || !persisted.Disabled || persisted.DisabledReason != "stale failure" {
		t.Fatalf("stale refresh clobbered newer generation failure state: failures=%d disabled=%v reason=%q",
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

func TestActivityForcedAdoptionAuthFailureSurfacesInResult(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-act-adopt-auth", "", cnCred("uid-cn-act-adopt-auth", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/v2/report"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/streak"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"days":3}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":null}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/agreement"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/first"):
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":12153,"msg":"Offline user session not found"}`)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			}
		},
	}

	cfg := config.Default()
	cfg.ActivityReportCount = 1
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskActivity)
	if err != nil {
		t.Fatalf("TriggerNow(activity) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-act-adopt-auth"]
	if res.Status != "auto_disabled" {
		t.Fatalf("status=%q, want auto_disabled (confirmed 12153 session revocation must persist and auto-disable)", res.Status)
	}
	if len(authHost.savedCalls()) != 1 {
		t.Fatalf("confirmed 12153 must persist revocation via AuthSave, got %d saves", len(authHost.savedCalls()))
	}
	snaps := sched.Accounts(context.Background())
	if len(snaps) != 1 || snaps[0].ConsecutiveAuthFailures != 1 || !snaps[0].SessionRevoked || !snaps[0].Disabled {
		t.Fatalf("expected persisted ConsecutiveAuthFailures=1, SessionRevoked=true, Disabled=true, got %+v", snaps)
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
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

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
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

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
	if len(authHost.savedCalls()) != 0 {
		t.Fatalf("default mode must make 0 AuthSave calls, got %d", len(authHost.savedCalls()))
	}
	snapsByIdx := make(map[string]AccountSnapshot)
	for _, s := range sched.Accounts(context.Background()) {
		snapsByIdx[s.AuthIndex] = s
	}
	for _, authIndex := range []string{"idx-cn-claim-auth", "idx-cn-depart-auth"} {
		if snapsByIdx[authIndex].ConsecutiveAuthFailures != 1 {
			t.Fatalf("%s snapshot ConsecutiveAuthFailures=%d, want 1", authIndex, snapsByIdx[authIndex].ConsecutiveAuthFailures)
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

type fakeResetCooldownHost struct {
	*fakeAuthHost
	mu                 sync.Mutex
	resetCalls         []string
	resetErr           error
	resp               *pluginapi.HostRoutingResetCooldownResponse
	unsupported        bool
	unsupportedLatched bool
}

func (f *fakeResetCooldownHost) ResetCooldown(_ context.Context, authIndex string) (*pluginapi.HostRoutingResetCooldownResponse, error) {
	f.mu.Lock()
	f.resetCalls = append(f.resetCalls, authIndex)
	unsupported := f.unsupported
	if unsupported {
		f.unsupportedLatched = true
	}
	f.mu.Unlock()
	if unsupported {
		return nil, nil
	}
	if f.resetErr != nil {
		return nil, f.resetErr
	}
	if f.resp != nil {
		return f.resp, nil
	}
	return &pluginapi.HostRoutingResetCooldownResponse{AuthIndex: authIndex, Models: []string{"deepseek-v4-flash"}}, nil
}

func (f *fakeResetCooldownHost) ResetCooldownUnsupported() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unsupportedLatched
}

func (f *fakeResetCooldownHost) resetCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.resetCalls)
}

func (f *fakeResetCooldownHost) resetCallIndices() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.resetCalls...)
}

func newQuotaRecoveryScheduler(t *testing.T, now *time.Time) (*Scheduler, *fakeResetCooldownHost) {
	t.Helper()
	base := newFakeAuthHost()
	base.addCredential("idx-quota", "", cnCred("uid-quota", (*now).Add(30*24*time.Hour).Unix()), nil)
	host := &fakeResetCooldownHost{fakeAuthHost: base}
	sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return *now })
	return sched, host
}

func quotaExhaustedReset(t *testing.T, sched *Scheduler, authIndex string) {
	t.Helper()
	sched.mu.Lock()
	exhaustedAt, marked := sched.quotaExhaustedAtLocked(authIndex)
	if !marked {
		sched.mu.Unlock()
		t.Fatalf("%s not marked quota-exhausted", authIndex)
	}
	sched.quotaResetLastAt[authIndex] = exhaustedAt.Add(-quotaResetRetryBackoff)
	sched.mu.Unlock()
}

func TestQuotaExhaustedWithZeroBalanceDoesNotReset(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	sched, host := newQuotaRecoveryScheduler(t, &now)
	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")

	// Balance still at zero: recovery must NOT fire.
	sched.RecordBalance(cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), "", BalanceSnapshot{
		Remaining: 0, Used: 100, Total: 100, FetchedAt: now,
	})
	if host.resetCallCount() != 0 {
		t.Fatalf("reset calls with zero balance = %v, want none", host.resetCallIndices())
	}

	// Disabled account: recovery must NEVER fire.
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", true, true)
	if host.resetCallCount() != 0 {
		t.Fatalf("reset calls for disabled account = %v, want none", host.resetCallIndices())
	}
}

func TestQuotaExhaustedBalanceRecoveryTriggersResetOnce(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	sched, host := newQuotaRecoveryScheduler(t, &now)
	sched.enumerateAccounts(context.Background())
	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")

	// Fresh balance snapshot observes credit recovery: ResetCooldown called once.
	sched.RecordBalanceAndRecover(context.Background(), cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), "", BalanceSnapshot{
		Remaining: 40, Used: 60, Total: 100, FetchedAt: now,
	})
	if host.resetCallCount() != 1 || host.resetCallIndices()[0] != "idx-quota" {
		t.Fatalf("reset calls after balance recovery = %v, want [idx-quota]", host.resetCallIndices())
	}
	if got := sched.QuotaExhaustedIndices(); len(got) != 0 {
		t.Fatalf("exhausted indices after recovery reset = %v, want empty", got)
	}

	// Marker cleared: a second routine balance refresh must NOT call ResetCooldown.
	sched.RecordBalanceAndRecover(context.Background(), cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), "", BalanceSnapshot{
		Remaining: 55, Used: 45, Total: 100, FetchedAt: now.Add(time.Minute),
	})
	if host.resetCallCount() != 1 {
		t.Fatalf("reset calls after second refresh = %v, want still 1", host.resetCallIndices())
	}
}

func TestQuotaExhaustedUnlimitedCountsAsRecovery(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	sched, host := newQuotaRecoveryScheduler(t, &now)
	// Seed the accountKey -> auth_index mapping (as enumeration does in prod).
	sched.mu.Lock()
	sched.keyToAuthIndex["workbuddy-cn:uid-quota"] = "idx-quota"
	sched.mu.Unlock()
	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")

	sched.RecordBalanceAndRecover(context.Background(), cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), "", BalanceSnapshot{
		Remaining: 0, Unlimited: true, FetchedAt: now,
	})
	if host.resetCallCount() != 1 || host.resetCallIndices()[0] != "idx-quota" {
		t.Fatalf("reset calls for unlimited recovery = %v, want [idx-quota]", host.resetCallIndices())
	}
}

func TestHealthyAccountRoutineBalanceNeverResets(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	sched, host := newQuotaRecoveryScheduler(t, &now)
	sched.enumerateAccounts(context.Background())

	sched.RecordBalanceAndRecover(context.Background(), cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), "", BalanceSnapshot{
		Remaining: 88, Used: 12, Total: 100, FetchedAt: now,
	})
	if host.resetCallCount() != 0 {
		t.Fatalf("reset calls for never-exhausted account = %v, want none", host.resetCallIndices())
	}
}

func TestQuotaRecoveryBoundedPerDayAndResetsNextCSTDay(t *testing.T) {
	// CST day 2026-12-18 starts at 2026-12-17T16:00Z.
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, cstZone)
	sched, host := newQuotaRecoveryScheduler(t, &now)
	host.resetErr = errors.New("temporary host failure")

	for attempt := 0; attempt < quotaResetMaxAttemptsPerDay+3; attempt++ {
		sched.MarkQuotaExhausted("idx-quota")
		quotaExhaustedReset(t, sched, "idx-quota")
		now = now.Add(quotaResetRetryBackoff + time.Second)
		sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	}
	if len(host.resetCalls) != quotaResetMaxAttemptsPerDay {
		t.Fatalf("reset calls on CST day 1 = %d, want %d", len(host.resetCalls), quotaResetMaxAttemptsPerDay)
	}

	// Next CST day: fresh attempt budget even though still marked.
	now = time.Date(2026, 12, 19, 0, 0, 0, 0, cstZone)
	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")
	now = now.Add(quotaResetRetryBackoff + time.Second)
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	if len(host.resetCalls) != quotaResetMaxAttemptsPerDay+1 {
		t.Fatalf("reset calls on CST day 2 = %d, want %d", len(host.resetCalls), quotaResetMaxAttemptsPerDay+1)
	}
}

func TestQuotaRecoveryNoOpWithoutResetterCapability(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	base := newFakeAuthHost()
	base.addCredential("idx-quota", "", cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), nil)
	sched := New(base, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	if got := sched.QuotaExhaustedIndices(); len(got) != 0 {
		t.Fatalf("exhausted indices = %v, want cleared when host lacks ResetCooldown", got)
	}
}

func TestQuotaRecoverySuccessfulResetDoesNotSuppressNextRecovery(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	sched, host := newQuotaRecoveryScheduler(t, &now)

	// First exhaustion + recovery: reset succeeds.
	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	if host.resetCallCount() != 1 {
		t.Fatalf("reset calls after first recovery = %d, want 1", host.resetCallCount())
	}

	// Fresh exhaustion + recovery within the 5m retry window: the prior
	// successful reset must not suppress it.
	sched.MarkQuotaExhausted("idx-quota")
	now = now.Add(30 * time.Second)
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	if host.resetCallCount() != 2 {
		t.Fatalf("reset calls after second recovery within 5m = %d, want 2", host.resetCallCount())
	}
}

func TestQuotaRecoveryWithoutResetterCapabilityDoesNotBurnBudget(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	// Host without ResetCooldown capability.
	base := newFakeAuthHost()
	base.addCredential("idx-quota", "", cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), nil)
	sched := New(base, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	if got := sched.QuotaExhaustedIndices(); len(got) != 0 {
		t.Fatalf("exhausted indices = %v, want cleared when host lacks ResetCooldown", got)
	}
	sched.mu.Lock()
	attempts := sched.quotaResetAttempt["idx-quota"]
	sched.mu.Unlock()
	if attempts != 0 {
		t.Fatalf("attempts=%d after capability-missing no-op, want 0 (must not burn budget)", attempts)
	}
}

func TestQuotaRecoveryUnsupportedHostLogsOneTimeWarning(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	base := newFakeAuthHost()
	base.addCredential("idx-quota", "", cnCred("uid-quota", now.Add(30*24*time.Hour).Unix()), nil)
	host := &fakeResetCooldownHost{fakeAuthHost: base, unsupported: true}
	logger := &fakeLogger{}
	sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, logger, config.Default())
	sched.SetClock(func() time.Time { return now })

	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	if got := sched.QuotaExhaustedIndices(); len(got) != 0 {
		t.Fatalf("exhausted indices = %v, want cleared when host is unsupported", got)
	}

	logger.mu.Lock()
	warnings := 0
	for _, line := range logger.logs {
		if strings.Contains(line, "reset_cooldown unsupported") {
			warnings++
		}
	}
	logger.mu.Unlock()
	if warnings != 1 {
		t.Fatalf("unsupported reset_cooldown warnings = %d, want exactly 1", warnings)
	}

	// A second recovery on the same unsupported host must not log again.
	sched.MarkQuotaExhausted("idx-quota")
	quotaExhaustedReset(t, sched, "idx-quota")
	sched.maybeRecoverQuotaExhausted(context.Background(), "idx-quota", false, true)
	logger.mu.Lock()
	warnings = 0
	for _, line := range logger.logs {
		if strings.Contains(line, "reset_cooldown unsupported") {
			warnings++
		}
	}
	logger.mu.Unlock()
	if warnings != 1 {
		t.Fatalf("unsupported reset_cooldown warnings after second recovery = %d, want still 1", warnings)
	}
}

func TestQuotaExhaustedMarkerFromAuthIDResolvesToAuthIndex(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	cred := cnCred("uid-quota", now.Add(30*24*time.Hour).Unix())
	base := newFakeAuthHost()
	// CPA passes auth.ID (credential record ID) as ExecutorRequest.AuthID, while
	// host.routing.reset_cooldown resolves strictly by auth_index.
	base.addCredentialWithID("workbuddy-cn-uid-quota.json", "hash-auth-index-1", "workbuddy-cn-uid-quota.json", cred)
	host := &fakeResetCooldownHost{fakeAuthHost: base}
	sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	// Establish the auth.ID -> auth_index mapping as enumeration does in prod.
	if _, err := sched.enumerateAccounts(context.Background()); err != nil {
		t.Fatalf("enumerateAccounts: %v", err)
	}

	// Executor reports 14018 using req.AuthID (the file/record ID, not the index).
	sched.MarkQuotaExhausted("workbuddy-cn-uid-quota.json")
	if got := sched.QuotaExhaustedIndices(); len(got) != 1 || got[0] != "hash-auth-index-1" {
		t.Fatalf("exhausted indices = %v, want [hash-auth-index-1] (auth.ID translated to auth_index)", got)
	}

	quotaExhaustedReset(t, sched, "hash-auth-index-1")
	// Fresh balance snapshot observes credit recovery -> ResetCooldown with real auth_index.
	sched.RecordBalanceAndRecover(context.Background(), cred, "", BalanceSnapshot{
		Remaining: 40, Used: 60, Total: 100, FetchedAt: now,
	})
	if host.resetCallCount() != 1 || host.resetCallIndices()[0] != "hash-auth-index-1" {
		t.Fatalf("reset calls = %v, want [hash-auth-index-1]", host.resetCallIndices())
	}
}

func TestQuotaExhaustedMarkerFromAuthIDBeforeEnumerationStillRecovers(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	cred := cnCred("uid-quota", now.Add(30*24*time.Hour).Unix())
	base := newFakeAuthHost()
	base.addCredentialWithID("workbuddy-cn-uid-quota.json", "hash-auth-index-2", "workbuddy-cn-uid-quota.json", cred)
	host := &fakeResetCooldownHost{fakeAuthHost: base}
	sched := New(host, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	// 14018 arrives before any enumeration established the mapping.
	sched.MarkQuotaExhausted("workbuddy-cn-uid-quota.json")
	// Enumeration later re-keys the raw-ID marker to the runtime auth_index.
	if _, err := sched.enumerateAccounts(context.Background()); err != nil {
		t.Fatalf("enumerateAccounts: %v", err)
	}
	if got := sched.QuotaExhaustedIndices(); len(got) != 1 || got[0] != "hash-auth-index-2" {
		t.Fatalf("exhausted indices after enumeration = %v, want [hash-auth-index-2]", got)
	}
	quotaExhaustedReset(t, sched, "hash-auth-index-2")
	sched.RecordBalanceAndRecover(context.Background(), cred, "", BalanceSnapshot{
		Remaining: 10, Used: 90, Total: 100, FetchedAt: now,
	})
	if host.resetCallCount() != 1 || host.resetCallIndices()[0] != "hash-auth-index-2" {
		t.Fatalf("reset calls = %v, want [hash-auth-index-2]", host.resetCallIndices())
	}
}

func TestTravelAdoptionAuthFailureSurfacesStatus(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()
	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-travel-adopt-auth", "", cnCred("uid-cn-travel-adopt-auth", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
				return pluginapi.HTTPResponse{StatusCode: 404, Body: []byte(`{"code":404,"msg":"not found"}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":null}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/agreement"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/first"):
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":12153,"msg":"Offline user session not found"}`)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			}
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskTravel)
	if err != nil {
		t.Fatalf("TriggerNow(travel) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-travel-adopt-auth"]
	if res.Status != "auto_disabled" {
		t.Fatalf("status=%q, want auto_disabled (confirmed 12153 session revocation must persist and auto-disable)", res.Status)
	}
	if res.Error == "" {
		t.Fatalf("error empty, want upstream auth rejection detail")
	}
	if len(authHost.savedCalls()) != 1 {
		t.Fatalf("confirmed 12153 must persist revocation via AuthSave, got %d saves", len(authHost.savedCalls()))
	}
	snaps := sched.Accounts(context.Background())
	if len(snaps) != 1 || snaps[0].ConsecutiveAuthFailures != 1 || !snaps[0].SessionRevoked || !snaps[0].Disabled {
		t.Fatalf("expected persisted ConsecutiveAuthFailures=1, SessionRevoked=true, Disabled=true, got %+v", snaps)
	}
}

// --- 10. Slice 5: experimental growth claim endpoint/parsing, activity chain, travel, checkin ---

func TestExperimentalGrowthClaimEndpointAndRealisticPayload(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-exp2", farExpiry), nil)

	var claimed []string
	var mu sync.Mutex
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks"):
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body: []byte(`{"code":0,"data":{"tasks":[
						{"task_code":"t_completed_unclaimed","accept_status":"completed","progress":{"current":3,"target":3}},
						{"task_code":"t_progress_done","accept_status":"accepted","progress":{"current":5,"target":5}},
						{"task_code":"t_in_progress","accept_status":"accepted","progress":{"current":1,"target":5}},
						{"task_code":"t_claimed","accept_status":"claimed","progress":{"current":5,"target":5}},
						{"task_code":"t_received","accept_status":"completed","received":true},
						{"task_code":"t_legacy","status":"claimable"}
					]}}`),
				}, nil
			case strings.HasSuffix(req.URL, "/portal/activity/school/tasks"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"in_period":true,"tasks":[{"task_code":"school_done","accept_status":"completed"}]}}`)}, nil
			case strings.HasSuffix(req.URL, "/claim"):
				mu.Lock()
				claimed = append(claimed, req.URL)
				mu.Unlock()
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"credit":10}}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	cfg := config.Default()
	cfg.ExperimentalActivityTasksEnabled = true
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskExperimental)
	if err != nil {
		t.Fatalf("TriggerNow(experimental) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-exp2"]
	if res.Status != "completed" {
		t.Fatalf("status=%q, want completed", res.Status)
	}
	if len(claimed) != 4 {
		t.Fatalf("expected 4 claims (3 growth + 1 school), got %v", claimed)
	}
	for _, u := range claimed {
		if strings.Contains(u, "/v2/activity/growth/tasks/") {
			t.Fatalf("claim must NOT use /v2 path: %s", u)
		}
	}
	if !strings.HasSuffix(claimed[0], "/activity/growth/tasks/t_completed_unclaimed/claim") ||
		!strings.HasSuffix(claimed[1], "/activity/growth/tasks/t_progress_done/claim") ||
		!strings.HasSuffix(claimed[2], "/activity/growth/tasks/t_legacy/claim") ||
		!strings.HasSuffix(claimed[3], "/portal/activity/school/tasks/school_done/claim") {
		t.Fatalf("unexpected claim order: %v", claimed)
	}
	if got, _ := res.Details["growth_claimed"].(int); got != 3 {
		t.Fatalf("growth_claimed=%v want 3", res.Details["growth_claimed"])
	}
	if got, _ := res.Details["school_claimed"].(int); got != 1 {
		t.Fatalf("school_claimed=%v want 1", res.Details["school_claimed"])
	}
}

func TestExperimentalClaim400FallsBackToWebDomain(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-exp-web", farExpiry), nil)

	var webReq *pluginapi.HTTPRequest
	var mu sync.Mutex
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks"):
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body:       []byte(`{"code":0,"data":{"tasks":[{"task_code":"web_task","accept_status":"completed"}]}}`),
				}, nil
			case strings.Contains(req.URL, "www.workbuddy.cn") && strings.HasSuffix(req.URL, "/activity/growth/tasks/web_task/claim"):
				cp := req
				mu.Lock()
				webReq = &cp
				mu.Unlock()
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"credit":5}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/tasks/web_task/claim"):
				return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"code":400,"msg":"web domain required"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	cfg := config.Default()
	cfg.ExperimentalActivityTasksEnabled = true
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskExperimental)
	if err != nil {
		t.Fatalf("TriggerNow(experimental) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-exp-web"]
	if got, _ := res.Details["growth_claimed"].(int); got != 0 {
		t.Fatalf("growth_claimed=%v want 0 (HTTP 400 must skip without web UA fallback)", res.Details["growth_claimed"])
	}
	if webReq != nil {
		t.Fatalf("unexpected web fallback claim request on HTTP 400: %+v", webReq)
	}
}

func TestExperimentalNonZeroBusinessAndAuthFailure(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-biz", "", cnCred("uid-cn-exp-biz", farExpiry), nil)
	authHost.addCredential("idx-cn-auth", "", cnCred("uid-cn-exp-auth", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			if uid == "uid-cn-exp-auth" {
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":401,"msg":"unauthorized"}`)}, nil
			}
			switch {
			case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks"):
				return pluginapi.HTTPResponse{
					StatusCode: 200,
					Body:       []byte(`{"code":0,"data":{"tasks":[{"task_code":"biz_task","accept_status":"completed"}]}}`),
				}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/tasks/biz_task/claim"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":5001,"msg":"already claimed"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ExperimentalActivityTasksEnabled = true
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskExperimental)
	if err != nil {
		t.Fatalf("TriggerNow(experimental) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)
	if got, _ := res["workbuddy-cn:uid-cn-exp-biz"].Details["growth_claimed"].(int); got != 0 {
		t.Fatalf("non-zero business code must not count as claimed, got %d", got)
	}
	authRes := res["workbuddy-cn:uid-cn-exp-auth"]
	if authRes.Status != "auth_failed" && authRes.Status != "auto_disabled" {
		t.Fatalf("expected auth failure status, got %q", authRes.Status)
	}
}

func TestActivityFullEventPayloadAndSpacing(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-act-payload", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ActivityReportCount = 3
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	var sleeps []time.Duration
	sched.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	})

	if _, err := sched.TriggerNow(context.Background(), TaskActivity); err != nil {
		t.Fatalf("TriggerNow(activity) error: %v", err)
	}

	var reportBodies [][]map[string]any
	for _, req := range httpClient.recordedRequests() {
		if strings.HasSuffix(req.URL, "/v2/report") {
			var events []map[string]any
			if err := json.Unmarshal(req.Body, &events); err != nil || len(events) != 1 {
				t.Fatalf("invalid report body: %v", err)
			}
			reportBodies = append(reportBodies, events)
		}
	}
	if len(reportBodies) != 3 {
		t.Fatalf("expected 3 reports, got %d", len(reportBodies))
	}
	if len(sleeps) < 2 {
		t.Fatalf("expected >=2 spacing sleeps, got %v", sleeps)
	}
	for i, d := range sleeps {
		if d != 1500*time.Millisecond {
			t.Fatalf("sleep[%d]=%v, want 1.5s", i, d)
		}
	}
	convID := reportBodies[0][0]["conversationId"].(string)
	seenReq := make(map[string]bool)
	for _, evs := range reportBodies {
		ev := evs[0]
		for _, key := range []string{
			"eventCode", "timestamp", "reportDelay", "mode", "conversationId", "requestId",
			"inputLength", "requestModelId", "requestModelName", "isPlan", "isAutoExecuteTerminal",
			"isAutoModify", "codebaseEnable", "maxToken", "maxSteps", "temperature", "maxRetries",
			"mentionContexts", "knowledgeId", "knowledgeName", "codebaseId", "mentionContextCount",
			"command", "expertId", "recommendId", "skillId", "skillCount", "totalCount", "fileUri",
			"presentAt", "traceId", "rootRequestId", "parentConversationId", "agentName", "agentType",
			"userId",
		} {
			if _, ok := ev[key]; !ok {
				t.Fatalf("event missing field %q: %+v", key, ev)
			}
		}
		if ev["conversationId"] != convID || ev["rootRequestId"] != convID || ev["parentConversationId"] != convID {
			t.Fatalf("conversation ids must be shared: %+v", ev)
		}
		rid, _ := ev["requestId"].(string)
		if rid == "" || seenReq[rid] {
			t.Fatalf("requestId must be unique per event, got %q", rid)
		}
		seenReq[rid] = true
		if ev["inputLength"] != float64(12) || ev["agentName"] != "default" ||
			ev["agentType"] != "conversation" || ev["requestModelName"] != "DeepSeek V4 Flash" ||
			ev["userId"] != "uid-cn-act-payload" {
			t.Fatalf("unexpected event values: %+v", ev)
		}
		if arr, ok := ev["mentionContexts"].([]any); !ok || len(arr) != 0 {
			t.Fatalf("mentionContexts must be empty array: %+v", ev["mentionContexts"])
		}
	}
}

func TestActivityReportCodeMinusOneOrNonJSONFailsAndSkipsChain(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"empty_body", 200, ""},
		{"non_json", 200, "<html>not json</html>"},
		{"missing_code", 200, `{"msg":"ok"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authHost := newFakeAuthHost()
			authHost.addCredential("idx-cn", "", cnCred("uid-cn-act-fail", farExpiry), nil)
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					if strings.HasSuffix(req.URL, "/v2/report") {
						return pluginapi.HTTPResponse{StatusCode: tc.status, Body: []byte(tc.body)}, nil
					}
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
				},
			}
			cfg := config.Default()
			cfg.ActivityReportCount = 2
			sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })
			sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

			rec, err := sched.TriggerNow(context.Background(), TaskActivity)
			if err != nil {
				t.Fatalf("TriggerNow(activity) error: %v", err)
			}
			if rec.Failed != 1 || rec.Succeeded != 0 {
				t.Fatalf("counts ok=%d fail=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
			}
			res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-act-fail"]
			if res.Status != "failed" {
				t.Fatalf("status=%q, want failed", res.Status)
			}
			if got, _ := res.Details["reports_sent"].(int); got != 0 {
				t.Fatalf("reports_sent=%v, want 0", res.Details["reports_sent"])
			}
			// Chain must be skipped: no streak/reward/buddy requests.
			for _, req := range httpClient.recordedRequests() {
				if strings.Contains(req.URL, "/activity/growth") || strings.Contains(req.URL, "/billing/meter") {
					t.Fatalf("chain must be skipped on report failure, got %s", req.URL)
				}
			}
		})
	}
}

func TestActivityCNStreakRewardChainAndGlobalZeroCalls(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-chain", farExpiry), nil)
	authHost.addCredential("idx-gl", "", globalCred("uid-gl-chain", farExpiry), nil)

	var mu sync.Mutex
	var called []string
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			mu.Lock()
			called = append(called, uid+" "+req.Method+" "+req.URL)
			mu.Unlock()
			switch {
			case strings.HasSuffix(req.URL, "/v2/report"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/streak"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"streak":{"days":8},"makeup_cards":{"balance":2,"max":3},"redemption_status":{"tier_7d_status":"available","tier_14d_status":"available","tier_28d_status":"locked","tiers":[{"tier":"7d","days":7,"credit":10,"energy":2,"cards":1,"chances":1},{"tier":"14d","days":14,"credit":50,"energy":3,"cards":1,"chances":1}]}}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/reward-state"):
				return pluginapi.HTTPResponse{StatusCode: 404, Body: []byte(`{"code":404,"msg":"not found"}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/heatmap"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"cells":[{"date":"2026-12-15","score":0}]}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/makeup-cards/use"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/redeem"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"credit_granted":10,"energy_granted":2,"chances_granted":1}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/lottery/chances"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"balance":1}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/lottery/draw"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"prize_name":"10 积分","prize_type":"credit","credit_amount":10}}`)}, nil
			case strings.HasSuffix(req.URL, "/billing/meter/claim-gift"),
				strings.HasSuffix(req.URL, "/billing/meter/claim-compensation"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"credit":5}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":{"id":1,"name":"喵"}}}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	cfg := config.Default()
	cfg.ActivityReportCount = 1
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskActivity)
	if err != nil {
		t.Fatalf("TriggerNow(activity) error: %v", err)
	}
	if rec.Succeeded != 2 {
		t.Fatalf("activity counts: ok=%d fail=%d results=%+v", rec.Succeeded, rec.Failed, rec.Results)
	}

	cnPaths := make(map[string]int)
	for _, c := range called {
		if strings.HasPrefix(c, "uid-cn-chain ") {
			cnPaths[strings.SplitN(c, " ", 3)[2]]++
		}
		if strings.HasPrefix(c, "uid-gl-chain ") {
			if !strings.HasSuffix(c, "/v2/report") {
				t.Fatalf("Global must only report, got %s", c)
			}
		}
	}
	for _, path := range []string{
		"/activity/growth/streak",
		"/activity/growth/reward-state",
		"/activity/growth/heatmap",
		"/activity/growth/makeup-cards/use",
		"/activity/growth/redeem",
		"/activity/growth/lottery/chances",
		"/activity/growth/lottery/draw",
		"/billing/meter/claim-gift",
		"/billing/meter/claim-compensation",
	} {
		found := false
		for p := range cnPaths {
			if strings.HasSuffix(p, path) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing CN chain call %s; called=%v", path, cnPaths)
		}
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-chain"]
	if got, _ := res.Details["streak_days"].(int); got != 8 {
		t.Fatalf("streak_days=%v want 8", res.Details["streak_days"])
	}
	if got, _ := res.Details["makeup_used"].(string); got != "2026-12-15" {
		t.Fatalf("makeup_used=%v want 2026-12-15 (CST yesterday of 2026-12-16 10:00 UTC is 2026-12-15)", res.Details["makeup_used"])
	}
	if got, _ := res.Details["redeem_tier"].(string); got != "7d" {
		t.Fatalf("redeem_tier=%v want 7d", res.Details["redeem_tier"])
	}
	if res.Details["lottery_drawn"] != true {
		t.Fatalf("lottery_drawn=%v want true", res.Details["lottery_drawn"])
	}
	if res.Details["gift_claimed"] != true || res.Details["compensation_claimed"] != true {
		t.Fatalf("gift/comp not claimed: %+v", res.Details)
	}
}

func TestActivityCNRewardChainDailyIdempotency(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-idem", farExpiry), nil)

	var giftCalls, redeemCalls, streakCalls atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/streak"):
				streakCalls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"streak":{"days":8},"makeup_cards":{"balance":0},"redemption_status":{"tier_7d_status":"available","tiers":[{"tier":"7d","days":7}]}}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/reward-state"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"streak":{"days":8},"redemption_status":{"tier_7d_status":"available","tiers":[{"tier":"7d","days":7}]}}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/heatmap"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"cells":[{"date":"2026-12-15","score":5}]}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/redeem"):
				redeemCalls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/billing/meter/claim-gift"):
				giftCalls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/billing/meter/claim-compensation"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/lottery/chances"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"balance":0}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":{"id":1}}}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ActivityReportCount = 1
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	if _, err := sched.TriggerNow(context.Background(), TaskActivity); err != nil {
		t.Fatalf("first activity run: %v", err)
	}
	if giftCalls.Load() != 1 || redeemCalls.Load() != 1 || streakCalls.Load() != 1 {
		t.Fatalf("first run calls: gift=%d redeem=%d streak=%d", giftCalls.Load(), redeemCalls.Load(), streakCalls.Load())
	}
	if _, err := sched.TriggerNow(context.Background(), TaskActivity); err != nil {
		t.Fatalf("second activity run: %v", err)
	}
	if giftCalls.Load() != 1 || redeemCalls.Load() != 1 {
		t.Fatalf("second same-day run must skip reward chain: gift=%d redeem=%d", giftCalls.Load(), redeemCalls.Load())
	}
	if streakCalls.Load() != 2 {
		t.Fatalf("streak check still runs on second report: got %d", streakCalls.Load())
	}
}

func TestTravelBuddyAgreementBeforeFirstAndPreconditionSkip(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-precond", farExpiry), nil)

	var order []string
	var mu sync.Mutex
	var firstCalls atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"has_buddy":false}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":null}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/agreement"):
				mu.Lock()
				order = append(order, "agreement")
				mu.Unlock()
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/first"):
				mu.Lock()
				order = append(order, "first")
				mu.Unlock()
				firstCalls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"code":400,"msg":"first_buddy task not completed yet"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskTravel)
	if err != nil {
		t.Fatalf("TriggerNow(travel) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)["workbuddy-cn:uid-cn-precond"]
	if res.Status != "skipped_first_buddy_precondition" {
		t.Fatalf("status=%q, want skipped_first_buddy_precondition", res.Status)
	}
	if rec.Failed != 0 || rec.Skipped != 1 {
		t.Fatalf("precondition skip must not be failed: failed=%d skipped=%d", rec.Failed, rec.Skipped)
	}
	if len(order) != 2 || order[0] != "agreement" || order[1] != "first" {
		t.Fatalf("expected agreement before first, got %v", order)
	}
	if firstCalls.Load() != 1 {
		t.Fatalf("first calls=%d want 1", firstCalls.Load())
	}

	// Same-day second run: adoptTriedToday debounce skips /buddy/first entirely.
	if _, err := sched.TriggerNow(context.Background(), TaskTravel); err != nil {
		t.Fatalf("second TriggerNow(travel): %v", err)
	}
	if firstCalls.Load() != 1 {
		t.Fatalf("same-day debounce must skip buddy/first; calls=%d", firstCalls.Load())
	}
}

func TestTravelDepart403NoActiveBuddyAndRewardCreditAndTraveling(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-403", "", cnCred("uid-cn-403", farExpiry), nil)
	authHost.addCredential("idx-cn-reward", "", cnCred("uid-cn-reward", farExpiry), nil)
	authHost.addCredential("idx-cn-traveling", "", cnCred("uid-cn-traveling", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
				switch uid {
				case "uid-cn-403":
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"idle","daily_limit_reached":false}}`)}, nil
				case "uid-cn-reward":
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"arrived","record_id":55,"reward_credit":120}}`)}, nil
				case "uid-cn-traveling":
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"state":"traveling","record_id":9}}`)}, nil
				}
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/depart"):
				return pluginapi.HTTPResponse{StatusCode: 403, Body: []byte(`{"code":403,"msg":"no active buddy"}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/claim"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"reward_credit":120}}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskTravel)
	if err != nil {
		t.Fatalf("TriggerNow(travel) error: %v", err)
	}
	res := indexResultsByKey(rec.Results)
	if res["workbuddy-cn:uid-cn-403"].Status != "skipped_no_active_buddy" {
		t.Fatalf("403 no active buddy status=%q, want skipped_no_active_buddy", res["workbuddy-cn:uid-cn-403"].Status)
	}
	if rec.Failed != 0 || rec.Skipped != 2 || rec.Succeeded != 1 {
		t.Fatalf("counts ok=%d fail=%d skip=%d results=%+v", rec.Succeeded, rec.Failed, rec.Skipped, rec.Results)
	}
	if got, _ := res["workbuddy-cn:uid-cn-reward"].Details["reward_credit"].(int64); got != 120 {
		t.Fatalf("reward_credit=%v want 120 (details=%+v)", res["workbuddy-cn:uid-cn-reward"].Details, res["workbuddy-cn:uid-cn-reward"].Details)
	}
	if res["workbuddy-cn:uid-cn-traveling"].Status != "skipped_traveling" {
		t.Fatalf("traveling status=%q, want skipped_traveling", res["workbuddy-cn:uid-cn-traveling"].Status)
	}
}

func TestActivityForcesBuddyAdoptionForBuddyLessCNAccount(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn", "", cnCred("uid-cn-force", farExpiry), nil)

	var firstCalls, agreementCalls atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/info"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"buddy":null}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/agreement"):
				agreementCalls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/first"):
				firstCalls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/streak"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"streak":{"days":8},"redemption_status":{"tier_7d_status":"claimed"}}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/reward-state"):
				return pluginapi.HTTPResponse{StatusCode: 404, Body: []byte(`{}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/heatmap"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"cells":[{"date":"2026-12-15","score":1}]}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/lottery/chances"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"balance":0}}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0}`)}, nil
		},
	}

	cfg := config.Default()
	cfg.ActivityReportCount = 1
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
	sched.SetClock(func() time.Time { return now })
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })

	// Simulate same-day debounce already set (travel ran earlier and hit precondition).
	sched.markAdoptTriedToday("uid-cn-force")

	if _, err := sched.TriggerNow(context.Background(), TaskActivity); err != nil {
		t.Fatalf("TriggerNow(activity): %v", err)
	}
	if firstCalls.Load() != 1 {
		t.Fatalf("forced adoption must bypass same-day debounce and call buddy/first once, got %d", firstCalls.Load())
	}
	if agreementCalls.Load() != 1 {
		t.Fatalf("expected agreement call before first, got %d", agreementCalls.Load())
	}
}

func TestCheckin429NotRetriedAndBalanceRefreshedAfterBusinessFailure(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-429", "", cnCred("uid-cn-429", farExpiry), nil)
	authHost.addCredential("idx-cn-bizfail", "", cnCred("uid-cn-bizfail", farExpiry), nil)

	var attempt429 atomic.Int32
	var attemptBizFail atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			uid := req.Headers.Get("X-User-Id")
			switch uid {
			case "uid-cn-429":
				attempt429.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 429, Body: []byte(`{"code":429,"msg":"rate limit"}`)}, nil
			case "uid-cn-bizfail":
				attemptBizFail.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":5001,"msg":"business error"}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		},
	}

	balances := &fakeBalanceFetcher{}
	sched := New(authHost, httpClient, &fakeRefresher{}, balances, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	sched.SetCheckinRetryDelays([]time.Duration{time.Millisecond, time.Millisecond})
	var sleeps int
	sched.SetSleepFunc(func(context.Context, time.Duration) error { sleeps++; return nil })

	rec, err := sched.TriggerNow(context.Background(), TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerNow(checkin): %v", err)
	}
	if attempt429.Load() != 1 {
		t.Fatalf("HTTP 429 must not be retried, got %d attempts", attempt429.Load())
	}
	if attemptBizFail.Load() != 1 {
		t.Fatalf("business failure must not be retried, got %d attempts", attemptBizFail.Load())
	}
	if sleeps != 0 {
		t.Fatalf("no backoff sleeps expected for 429/business failure, got %d", sleeps)
	}
	res := indexResultsByKey(rec.Results)
	if res["workbuddy-cn:uid-cn-429"].Status != "failed" {
		t.Fatalf("429 status=%q, want failed", res["workbuddy-cn:uid-cn-429"].Status)
	}
	if res["workbuddy-cn:uid-cn-bizfail"].Status != "failed" {
		t.Fatalf("bizfail status=%q, want failed", res["workbuddy-cn:uid-cn-bizfail"].Status)
	}
	if balances.callCountFor("uid-cn-429") != 1 || balances.callCountFor("uid-cn-bizfail") != 1 {
		t.Fatalf("balance refresh must run even after failure: 429=%d bizfail=%d",
			balances.callCountFor("uid-cn-429"), balances.callCountFor("uid-cn-bizfail"))
	}
	if res["workbuddy-cn:uid-cn-bizfail"].Balance == nil {
		t.Fatal("balance must be populated after business failure")
	}
}

// --- Account snapshot enrichment, skip-tasks toggle, and single-account triggers ---

func TestAccountsEnrichedFieldsAndEarliestExpiry(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	cn := cnCred("uid-cn-enriched", farExpiry)
	cn.DisabledBy = authstore.DisabledBySchedulerAuth
	authHost.addCredential("idx-cn-enriched", "", cn, nil)
	gl := globalCred("uid-gl-enriched", farExpiry)
	gl.DisabledBy = authstore.DisabledByUser
	authHost.addCredential("idx-gl-enriched", "", gl, nil)

	expiry := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	balances := &fakeBalanceFetcher{
		fn: func(_ context.Context, cred authstore.Credential) (BalanceSnapshot, error) {
			return BalanceSnapshot{
				Remaining:      42,
				Total:          100,
				ActivePackages: 1,
				EarliestExpiry: expiry,
				FetchedAt:      now,
			}, nil
		},
	}
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, balances, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	if _, err := sched.TriggerNow(context.Background(), TaskCheckin); err != nil {
		t.Fatalf("TriggerNow(checkin): %v", err)
	}

	snaps := sched.Accounts(context.Background())
	if len(snaps) != 2 {
		t.Fatalf("Accounts() = %d, want 2", len(snaps))
	}
	byKey := make(map[string]AccountSnapshot, len(snaps))
	for _, snap := range snaps {
		byKey[snap.AccountKey] = snap
	}
	cnSnap, ok := byKey["workbuddy-cn:uid-cn-enriched"]
	if !ok {
		t.Fatalf("missing CN snapshot: %+v", byKey)
	}
	if !cnSnap.IsEnterprise || cnSnap.DisabledBy != authstore.DisabledBySchedulerAuth {
		t.Fatalf("CN enrichment mismatch: %+v", cnSnap)
	}
	if cnSnap.Balance == nil || !cnSnap.Balance.EarliestExpiry.Equal(expiry) {
		t.Fatalf("CN EarliestExpiry not carried: %+v", cnSnap.Balance)
	}
	if cnSnap.Growth == nil || cnSnap.Growth.CheckedInDate != cstDay(now) {
		t.Fatalf("CN growth missing checked_in_date: %+v", cnSnap.Growth)
	}
	if len(cnSnap.LastTaskAt) == 0 || cnSnap.LastTaskStatus[TaskCheckin] != "checked_in" {
		t.Fatalf("CN last task metadata missing: at=%v status=%v", cnSnap.LastTaskAt, cnSnap.LastTaskStatus)
	}
	if !cnSnap.LastTaskAt[TaskCheckin].Equal(now) {
		t.Fatalf("CN last_task_at = %v, want %v", cnSnap.LastTaskAt[TaskCheckin], now)
	}

	glSnap, ok := byKey["workbuddy-global:uid-gl-enriched"]
	if !ok {
		t.Fatalf("missing Global snapshot: %+v", byKey)
	}
	if glSnap.IsEnterprise {
		t.Fatal("Global snapshot must not be enterprise")
	}
	if glSnap.DisabledBy != authstore.DisabledByUser {
		t.Fatalf("Global DisabledBy = %q", glSnap.DisabledBy)
	}
	if glSnap.Growth != nil {
		t.Fatalf("Global snapshot must omit growth: %+v", glSnap.Growth)
	}
}

func TestSetAccountSkipTasksSuccessPersistAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-skip", "", cnCred("uid-cn-skip", farExpiry), nil)
	authHost.addCredential("idx-cn-other", "", cnCred("uid-cn-other", farExpiry), nil)
	// Runtime-only credential: listed as WorkBuddy but with an unparseable
	// payload (no writable credential fields), rejected as read-only.
	authHost.addCredential("idx-ro", "runtime-only.json", cnCred("uid-cn-ro", farExpiry), nil)
	authHost.mu.Lock()
	authHost.payload["idx-ro"] = []byte(`{}`)
	authHost.mu.Unlock()

	sched := New(authHost, &fakeHTTPClient{}, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	// Success: toggles skip_tasks, persists, returns updated snapshot.
	snap, err := sched.SetAccountSkipTasks(context.Background(), "idx-cn-skip", true)
	if err != nil {
		t.Fatalf("SetAccountSkipTasks(true): %v", err)
	}
	if !snap.SkipTasks {
		t.Fatalf("returned snapshot SkipTasks = false, want true")
	}
	if snap.AuthIndex != "idx-cn-skip" || snap.AccountKey != "workbuddy-cn:uid-cn-skip" {
		t.Fatalf("returned snapshot identity mismatch: %+v", snap)
	}
	saves := authHost.savedCalls()
	if len(saves) != 1 {
		t.Fatalf("expected 1 persisted save, got %d", len(saves))
	}
	persisted, handled, parseErr := authstore.Parse(saves[0].Raw, region.ProviderCN)
	if parseErr != nil || !handled || !persisted.SkipTasks {
		t.Fatalf("persisted credential SkipTasks not true: handled=%v err=%v cred=%+v", handled, parseErr, persisted)
	}
	// Other account untouched.
	other, _ := sched.SetAccountSkipTasks(context.Background(), "idx-cn-other", false)
	if other.SkipTasks {
		t.Fatal("other account skip_tasks unexpectedly true")
	}
	if got := len(authHost.savedCalls()); got != 2 {
		t.Fatalf("expected 2 saves after second toggle, got %d", got)
	}

	// Toggle back off persists false.
	snapOff, err := sched.SetAccountSkipTasks(context.Background(), "idx-cn-skip", false)
	if err != nil || snapOff.SkipTasks {
		t.Fatalf("SetAccountSkipTasks(false): snap=%+v err=%v", snapOff, err)
	}
	saves = authHost.savedCalls()
	persisted, _, _ = authstore.Parse(saves[len(saves)-1].Raw, region.ProviderCN)
	if persisted.SkipTasks {
		t.Fatal("persisted SkipTasks not cleared")
	}

	// Not found: unknown auth_index and empty auth_index.
	if _, err := sched.SetAccountSkipTasks(context.Background(), "idx-missing", true); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("unknown auth_index err = %v, want ErrAccountNotFound", err)
	}
	if _, err := sched.SetAccountSkipTasks(context.Background(), "  ", true); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("empty auth_index err = %v, want ErrAccountNotFound", err)
	}

	// Read-only runtime credential (unparseable payload).
	if _, err := sched.SetAccountSkipTasks(context.Background(), "idx-ro", true); !errors.Is(err, ErrAccountReadOnly) {
		t.Fatalf("runtime-only err = %v, want ErrAccountReadOnly", err)
	}

	// Runtime-only host entry with no backing file and no AuthGet payload must
	// be rejected as read-only (400) instead of not-found (404), and must never
	// synthesize a new physical auth file.
	savesBefore := len(authHost.savedCalls())
	authHost.mu.Lock()
	authHost.entries = append(authHost.entries, pluginapi.HostAuthFileEntry{
		ID:          "idx-runtime-only-id",
		AuthIndex:   "idx-runtime-only",
		Name:        "runtime-memory-session",
		Type:        region.ProviderCN,
		Provider:    region.ProviderCN,
		RuntimeOnly: true,
	})
	delete(authHost.payload, "idx-runtime-only")
	authHost.mu.Unlock()
	if _, err := sched.SetAccountSkipTasks(context.Background(), "idx-runtime-only", true); !errors.Is(err, ErrAccountReadOnly) {
		t.Fatalf("runtime-only entry err = %v, want ErrAccountReadOnly", err)
	}
	if got := len(authHost.savedCalls()); got != savesBefore {
		t.Fatalf("runtime-only entry must not persist, saves %d -> %d", savesBefore, got)
	}

	// Runtime-only flag on an enumerated credential is also read-only even when
	// its in-memory payload parses.
	authHost.addCredential("idx-ro-flagged", "file-named-but-runtime.json", cnCred("uid-cn-ro-flagged", farExpiry), nil)
	authHost.mu.Lock()
	for i := range authHost.entries {
		if authHost.entries[i].AuthIndex == "idx-ro-flagged" {
			authHost.entries[i].RuntimeOnly = true
		}
	}
	if rt, ok := authHost.runtime["idx-ro-flagged"]; ok {
		rt.RuntimeOnly = true
		authHost.runtime["idx-ro-flagged"] = rt
	}
	authHost.mu.Unlock()
	savesBefore = len(authHost.savedCalls())
	if _, err := sched.SetAccountSkipTasks(context.Background(), "idx-ro-flagged", true); !errors.Is(err, ErrAccountReadOnly) {
		t.Fatalf("runtime-only flagged err = %v, want ErrAccountReadOnly", err)
	}
	if got := len(authHost.savedCalls()); got != savesBefore {
		t.Fatalf("runtime-only flagged credential must not persist, saves %d -> %d", savesBefore, got)
	}

	// Stopped scheduler.
	if err := sched.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, err := sched.SetAccountSkipTasks(context.Background(), "idx-cn-skip", true); !errors.Is(err, ErrSchedulerStopped) {
		t.Fatalf("stopped err = %v, want ErrSchedulerStopped", err)
	}
}

func TestTriggerAccountTaskSingleAccountCheckinAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-one", "", cnCred("uid-cn-one", farExpiry), nil)
	authHost.addCredential("idx-cn-two", "", cnCred("uid-cn-two", farExpiry), nil)
	authHost.addCredential("idx-gl-one", "", globalCred("uid-gl-one", farExpiry), nil)

	var cnHits atomic.Int32
	var glHits atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if req.Headers.Get("X-User-Id") == "uid-gl-one" {
				glHits.Add(1)
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
			}
			cnHits.Add(1)
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
		},
	}
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	// CN single-account checkin runs only that account.
	rec, err := sched.TriggerAccountTask(context.Background(), "idx-cn-one", TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerAccountTask(cn checkin): %v", err)
	}
	if rec.Trigger != "manual_account" || rec.TotalAccounts != 1 || len(rec.Results) != 1 {
		t.Fatalf("unexpected record shape: %+v", rec)
	}
	if rec.Task != TaskCheckin || rec.SlotKey != "" {
		t.Fatalf("unexpected task/slot: task=%q slot=%q", rec.Task, rec.SlotKey)
	}
	if rec.Results[0].AccountKey != "workbuddy-cn:uid-cn-one" || rec.Results[0].Status != "checked_in" {
		t.Fatalf("unexpected result: %+v", rec.Results[0])
	}
	if rec.Succeeded != 1 || rec.Skipped != 0 || rec.Failed != 0 {
		t.Fatalf("unexpected counters: ok=%d skip=%d fail=%d", rec.Succeeded, rec.Skipped, rec.Failed)
	}
	if cnHits.Load() != 1 {
		t.Fatalf("CN checkin hits = %d, want 1", cnHits.Load())
	}

	// Global single-account checkin: performs daily check-in and omits CN growth.
	recGl, err := sched.TriggerAccountTask(context.Background(), "idx-gl-one", TaskCheckin)
	if err != nil {
		t.Fatalf("TriggerAccountTask(global checkin): %v", err)
	}
	if len(recGl.Results) != 1 || recGl.Results[0].Status != "checked_in" {
		t.Fatalf("unexpected global result: %+v", recGl.Results)
	}
	if recGl.Skipped != 0 || recGl.Succeeded != 1 {
		t.Fatalf("unexpected global counters: ok=%d skip=%d fail=%d", recGl.Succeeded, recGl.Skipped, recGl.Failed)
	}
	if glHits.Load() != 1 {
		t.Fatalf("Global checkin HTTP hits = %d, want 1", glHits.Load())
	}

	// Growth is populated for CN (checked_in_date) and omitted for Global.
	snaps := sched.Accounts(context.Background())
	byKey := make(map[string]AccountSnapshot, len(snaps))
	for _, s := range snaps {
		byKey[s.AccountKey] = s
	}
	if g := byKey["workbuddy-cn:uid-cn-one"].Growth; g == nil || g.CheckedInDate != cstDay(now) {
		t.Fatalf("CN growth missing checked_in_date: %+v", g)
	}
	if byKey["workbuddy-cn:uid-cn-two"].Growth != nil {
		t.Fatalf("untouched CN account should have nil growth: %+v", byKey["workbuddy-cn:uid-cn-two"].Growth)
	}
	if byKey["workbuddy-global:uid-gl-one"].Growth != nil {
		t.Fatalf("Global account must omit growth: %+v", byKey["workbuddy-global:uid-gl-one"].Growth)
	}

	// Unknown kind.
	if _, err := sched.TriggerAccountTask(context.Background(), "idx-cn-one", TaskKind("bogus")); !errors.Is(err, ErrUnknownTask) {
		t.Fatalf("unknown kind err = %v, want ErrUnknownTask", err)
	}
	// Empty auth_index -> not found.
	if _, err := sched.TriggerAccountTask(context.Background(), "", TaskCheckin); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("empty auth_index err = %v, want ErrAccountNotFound", err)
	}
	// Unknown account.
	if _, err := sched.TriggerAccountTask(context.Background(), "idx-nope", TaskCheckin); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("unknown account err = %v, want ErrAccountNotFound", err)
	}
	// Experimental disabled by default.
	if _, err := sched.TriggerAccountTask(context.Background(), "idx-cn-one", TaskExperimental); !errors.Is(err, ErrExperimentalDisabled) {
		t.Fatalf("experimental disabled err = %v, want ErrExperimentalDisabled", err)
	}

	// Stopped.
	if err := sched.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, err := sched.TriggerAccountTask(context.Background(), "idx-cn-one", TaskCheckin); !errors.Is(err, ErrSchedulerStopped) {
		t.Fatalf("stopped err = %v, want ErrSchedulerStopped", err)
	}
}

func TestTriggerAccountTaskBusyAndActiveTasksDrainOnShutdown(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-busy", "", cnCred("uid-cn-busy", farExpiry), nil)
	authHost.addCredential("idx-cn-other", "", cnCred("uid-cn-other", farExpiry), nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			once.Do(func() {
				close(entered)
				<-release
			})
			select {
			case <-ctx.Done():
				return pluginapi.HTTPResponse{}, ctx.Err()
			default:
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
		},
	}
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	done := make(chan error, 1)
	go func() {
		_, err := sched.TriggerAccountTask(context.Background(), "idx-cn-busy", TaskCheckin)
		done <- err
	}()
	<-entered

	// Same kind on a different account is busy while the global kind lock is held.
	if _, err := sched.TriggerAccountTask(context.Background(), "idx-cn-other", TaskCheckin); !errors.Is(err, ErrTaskBusy) {
		t.Fatalf("overlapping account task err = %v, want ErrTaskBusy", err)
	}
	// Same kind via TriggerNow is also busy.
	if _, err := sched.TriggerNow(context.Background(), TaskCheckin); !errors.Is(err, ErrTaskBusy) {
		t.Fatalf("overlapping TriggerNow err = %v, want ErrTaskBusy", err)
	}
	// A different kind is allowed and records its own per-account lock.
	if rec, err := sched.TriggerAccountTask(context.Background(), "idx-cn-other", TaskKeepalive); err != nil {
		t.Fatalf("different kind on other account failed: %v (rec=%+v)", err, rec)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first TriggerAccountTask failed: %v", err)
	}

	// Verify activeTasks drains via Shutdown even with a long-running in-flight run.
	entered2 := make(chan struct{})
	release2 := make(chan struct{})
	var once2 sync.Once
	httpClient2 := &fakeHTTPClient{
		handler: func(ctx context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			once2.Do(func() {
				close(entered2)
				<-release2
			})
			<-ctx.Done()
			return pluginapi.HTTPResponse{}, ctx.Err()
		},
	}
	sched2 := New(authHost, httpClient2, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched2.SetClock(func() time.Time { return now })
	done2 := make(chan error, 1)
	go func() {
		_, err := sched2.TriggerAccountTask(context.Background(), "idx-cn-busy", TaskCheckin)
		done2 <- err
	}()
	<-entered2

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownDone <- sched2.Shutdown(ctx)
	}()
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned before active account task drained: %v", err)
	default:
	}
	close(release2)
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown did not drain activeTasks: %v", err)
	}
	if err := <-done2; err == nil {
		t.Fatal("expected cancelled in-flight account task after Shutdown")
	}
}

func TestTriggerAccountTaskTravelAndActivityGrowth(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	authHost.addCredential("idx-cn-growth", "", cnCred("uid-cn-growth", farExpiry), nil)

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.Contains(req.URL, "/activity/growth/streak"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"streak":{"days":12},"makeup_cards":{"balance":2,"max":3}}}`)}, nil
			case strings.Contains(req.URL, "/buddy/travel/status"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"idle"}}`)}, nil
			case strings.Contains(req.URL, "/buddy/travel/depart"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
			}
		},
	}
	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })
	// Suppress the activity report spacing sleep.
	sched.SetSleepFunc(func(context.Context, time.Duration) error { return nil })
	// Short-circuit the streak reward chain network calls with a claimed marker.
	sched.markRewardClaimedToday("uid-cn-growth")

	// A keepalive run that is not due must not materialize an empty growth object.
	if _, err := sched.TriggerAccountTask(context.Background(), "idx-cn-growth", TaskKeepalive); err != nil {
		t.Fatalf("keepalive: %v", err)
	}
	pre := sched.Accounts(context.Background())
	if len(pre) != 1 || pre[0].Growth != nil {
		t.Fatalf("keepalive must not materialize growth: %+v", pre)
	}

	if rec, err := sched.TriggerAccountTask(context.Background(), "idx-cn-growth", TaskActivity); err != nil {
		t.Fatalf("activity: %v (rec=%+v)", err, rec)
	} else if len(rec.Results) != 1 || rec.Results[0].Status != "reported" {
		t.Fatalf("unexpected activity result: %+v", rec.Results)
	}
	postAct := sched.Accounts(context.Background())
	if len(postAct) != 1 || postAct[0].Growth == nil {
		t.Fatalf("growth missing after activity: %+v", postAct)
	}
	if postAct[0].Growth.ActiveDate != "2026-12-16" {
		t.Fatalf("active_date after activity = %q, want 2026-12-16", postAct[0].Growth.ActiveDate)
	}
	if postAct[0].Growth.TravelStatus != "ready" {
		t.Fatalf("travel_status after activity with skipped_has_buddy = %q, want ready", postAct[0].Growth.TravelStatus)
	}

	recTravel, err := sched.TriggerAccountTask(context.Background(), "idx-cn-growth", TaskTravel)
	if err != nil {
		t.Fatalf("travel: %v", err)
	}
	if recTravel.Results[0].Status != "departed" {
		t.Fatalf("travel status = %q, want departed", recTravel.Results[0].Status)
	}

	snaps := sched.Accounts(context.Background())
	if len(snaps) != 1 || snaps[0].Growth == nil {
		t.Fatalf("growth not populated: %+v", snaps)
	}
	g := snaps[0].Growth
	if g.StreakDays == nil || *g.StreakDays != 12 {
		t.Fatalf("streak_days = %v, want 12", g.StreakDays)
	}
	if g.MakeupCards == nil || *g.MakeupCards != 2 {
		t.Fatalf("makeup_cards = %v, want 2", g.MakeupCards)
	}
	if g.TravelStatus != "departed" || g.TravelLocation != "4" {
		t.Fatalf("travel growth = %+v", g)
	}
	if !g.UpdatedAt.Equal(now) {
		t.Fatalf("growth updated_at = %v, want %v", g.UpdatedAt, now)
	}

	// While the buddy is traveling the raw status is skipped_traveling; the
	// growth cache must normalize it to traveling and drop the stale location.
	travelingClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.Contains(req.URL, "/buddy/travel/status") {
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"traveling"}}`)}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"msg":"ok"}`)}, nil
		},
	}
	schedTraveling := New(authHost, travelingClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	schedTraveling.SetClock(func() time.Time { return now })
	recTrav, err := schedTraveling.TriggerAccountTask(context.Background(), "idx-cn-growth", TaskTravel)
	if err != nil {
		t.Fatalf("traveling run: %v", err)
	}
	if recTrav.Results[0].Status != "skipped_traveling" {
		t.Fatalf("traveling run status = %q, want skipped_traveling", recTrav.Results[0].Status)
	}
	snaps = schedTraveling.Accounts(context.Background())
	if len(snaps) != 1 || snaps[0].Growth == nil {
		t.Fatalf("traveling growth missing: %+v", snaps)
	}
	if snaps[0].Growth.TravelStatus != "traveling" || snaps[0].Growth.TravelLocation != "" || snaps[0].Growth.TravelReward != nil {
		t.Fatalf("traveling growth = %+v, want traveling with no stale location/reward", snaps[0].Growth)
	}
}

// --- 13. Read-only CN growth probe ---

func TestRefreshAccountGrowthReadOnlyCNProbe(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	authHost := newFakeAuthHost()
	cnPersonal := cnCred("uid-cn-growth-probe", farExpiry)
	cnPersonal.EnterpriseID = ""
	authHost.addCredential("idx-cn-personal", "", cnPersonal, nil)
	cnEnterprise := cnCred("uid-cn-ent-probe", farExpiry)
	cnEnterprise.EnterpriseID = "ent-123"
	authHost.addCredential("idx-cn-enterprise", "", cnEnterprise, nil)
	gl := globalCred("uid-gl-probe", farExpiry)
	authHost.addCredential("idx-gl-probe", "", gl, nil)
	cnDisabled := cnCred("uid-cn-disabled-probe", farExpiry)
	cnDisabled.EnterpriseID = ""
	cnDisabled.Disabled = true
	authHost.addCredential("idx-cn-disabled", "", cnDisabled, nil)

	var mu sync.Mutex
	var calls []pluginapi.HTTPRequest

	httpClient := &fakeHTTPClient{
		handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			mu.Lock()
			calls = append(calls, req)
			mu.Unlock()
			if req.Method != http.MethodGet {
				return pluginapi.HTTPResponse{StatusCode: 500, Body: []byte(`{"code":500,"msg":"mutation forbidden"}`)}, nil
			}
			switch {
			case strings.HasSuffix(req.URL, "/activity/growth/streak"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"days":17,"checked_in_today":true,"makeup_cards":{"balance":3,"max":5}}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/heatmap"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"cells":[{"date":"2026-12-16","score":5}]}}`)}, nil
			case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"claimable","reward_credit":15,"location_id":4}}`)}, nil
			case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks"):
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"tasks":[
					{"code":"daily_chat","status":"claimable"},
					{"code":"read_doc","status":"completed","can_claim":true},
					{"code":"weekly_login","status":"in_progress"},
					{"code":"done_task","status":"completed","claimed":true}
				]}}`)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: 404, Body: []byte(`{"code":404,"msg":"not found"}`)}, nil
			}
		},
	}

	sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
	sched.SetClock(func() time.Time { return now })

	// Global account: zero upstream calls, returns current snapshot.
	snap, err := sched.RefreshAccountGrowth(context.Background(), "idx-gl-probe")
	if err != nil {
		t.Fatalf("RefreshAccountGrowth(global) error: %v", err)
	}
	if snap.AuthIndex != "idx-gl-probe" || snap.Growth != nil {
		t.Fatalf("unexpected global snapshot: %+v", snap)
	}
	if len(calls) != 0 {
		t.Fatalf("global account must make 0 upstream calls, got %d", len(calls))
	}

	// CN enterprise account: zero upstream calls.
	snap, err = sched.RefreshAccountGrowth(context.Background(), "idx-cn-enterprise")
	if err != nil {
		t.Fatalf("RefreshAccountGrowth(enterprise) error: %v", err)
	}
	if snap.AuthIndex != "idx-cn-enterprise" || snap.Growth != nil {
		t.Fatalf("unexpected enterprise snapshot: %+v", snap)
	}
	if len(calls) != 0 {
		t.Fatalf("enterprise account must make 0 upstream calls, got %d", len(calls))
	}

	// Manually disabled CN personal account: RefreshAccountGrowth still probes read-only endpoints.
	snap, err = sched.RefreshAccountGrowth(context.Background(), "idx-cn-disabled")
	if err != nil {
		t.Fatalf("RefreshAccountGrowth(disabled) error: %v", err)
	}
	if snap.AuthIndex != "idx-cn-disabled" || snap.Growth == nil {
		t.Fatalf("expected growth populated for manually disabled CN personal account: %+v", snap)
	}
	if len(calls) == 0 {
		t.Fatal("manually disabled CN personal account should probe read-only growth endpoints")
	}
	calls = nil
	// Unknown account.
	if _, err := sched.RefreshAccountGrowth(context.Background(), "idx-missing"); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("missing account error = %v, want ErrAccountNotFound", err)
	}
	if _, err := sched.RefreshAccountGrowth(context.Background(), "  "); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("empty authIndex error = %v, want ErrAccountNotFound", err)
	}

	// CN personal account: probes all 3 GET endpoints, never any POST.
	snap, err = sched.RefreshAccountGrowth(context.Background(), "idx-cn-personal")
	if err != nil {
		t.Fatalf("RefreshAccountGrowth(personal) error: %v", err)
	}
	if snap.Growth == nil {
		t.Fatal("expected growth populated for CN personal account")
	}
	g := snap.Growth
	if g.StreakDays == nil || *g.StreakDays != 17 {
		t.Fatalf("streak_days = %v, want 17", g.StreakDays)
	}
	if g.MakeupCards == nil || *g.MakeupCards != 3 {
		t.Fatalf("makeup_cards = %v, want 3", g.MakeupCards)
	}
	if g.CheckedInDate != "2026-12-16" {
		t.Fatalf("checked_in_date = %q, want 2026-12-16", g.CheckedInDate)
	}
	if g.ActiveDate != "2026-12-16" {
		t.Fatalf("active_date = %q, want 2026-12-16", g.ActiveDate)
	}
	if g.TravelStatus != "claimed" {
		t.Fatalf("travel_status = %q, want claimed", g.TravelStatus)
	}
	if g.TravelReward == nil || *g.TravelReward != 15 {
		t.Fatalf("travel_reward = %v, want 15", g.TravelReward)
	}
	if g.TravelLocation != "4" {
		t.Fatalf("travel_location = %q, want 4", g.TravelLocation)
	}
	if g.GrowthTasksClaimable == nil || *g.GrowthTasksClaimable != 2 {
		t.Fatalf("growth_tasks_claimable = %v, want 2", g.GrowthTasksClaimable)
	}
	if g.GrowthTasksTotal == nil || *g.GrowthTasksTotal != 4 {
		t.Fatalf("growth_tasks_total = %v, want 4", g.GrowthTasksTotal)
	}
	if !g.UpdatedAt.Equal(now) {
		t.Fatalf("growth.updated_at = %v, want %v", g.UpdatedAt, now)
	}

	// Only the 4 CN personal GET probes happened; never a POST/claim call.
	wantPaths := []string{
		"/activity/growth/streak",
		"/activity/growth/heatmap",
		"/activity/growth/buddy/travel/status",
		"/v2/activity/growth/tasks",
	}
	if len(calls) != len(wantPaths) {
		t.Fatalf("probe call count = %d, want %d (%+v)", len(calls), len(wantPaths), calls)
	}
	seen := map[string]bool{}
	for _, req := range calls {
		if req.Method != http.MethodGet {
			t.Fatalf("read-only probe issued non-GET %s %s", req.Method, req.URL)
		}
		for _, p := range wantPaths {
			if strings.HasSuffix(req.URL, p) {
				seen[p] = true
			}
		}
	}
	for _, p := range wantPaths {
		if !seen[p] {
			t.Fatalf("missing probe endpoint %s in %+v", p, calls)
		}
	}

	// A second refresh with a stale travel payload clears transition reward/location.
	calls = nil
	httpClient.mu.Lock()
	httpClient.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(req.URL, "/activity/growth/streak"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"days":18,"checked_in_today":false}}`)}, nil
		case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"status":"idle"}}`)}, nil
		case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"tasks":[]}}`)}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		}
	}
	httpClient.mu.Unlock()
	snap, err = sched.RefreshAccountGrowth(context.Background(), "idx-cn-personal")
	if err != nil {
		t.Fatalf("second RefreshAccountGrowth error: %v", err)
	}
	g = snap.Growth
	if g.TravelStatus != "ready" || g.TravelReward != nil || g.TravelLocation != "" {
		t.Fatalf("stale travel state not cleared / expected ready: %+v", g)
	}
	if g.StreakDays == nil || *g.StreakDays != 18 || g.GrowthTasksTotal == nil || *g.GrowthTasksTotal != 0 {
		t.Fatalf("second probe values wrong: %+v", g)
	}
	if g.CheckedInDate != "2026-12-16" {
		t.Fatalf("checked_in_date changed unexpectedly: %q", g.CheckedInDate)
	}

	// A response explicitly indicating no buddy maps to no_active_buddy.
	httpClient.mu.Lock()
	httpClient.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(req.URL, "/activity/growth/buddy/travel/status"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{"has_buddy":false,"status":"idle"}}`)}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: 404}, nil
		}
	}
	httpClient.mu.Unlock()
	snap, err = sched.RefreshAccountGrowth(context.Background(), "idx-cn-personal")
	if err != nil {
		t.Fatalf("third RefreshAccountGrowth error: %v", err)
	}
	if snap.Growth == nil || snap.Growth.TravelStatus != "no_active_buddy" {
		t.Fatalf("expected no_active_buddy when has_buddy=false, got %+v", snap.Growth)
	}
}

func TestSummarizeGrowthTasksCountsAndDedup(t *testing.T) {
	body := []byte(`{"code":0,"data":{"tasks":[
		{"code":"daily_chat","status":"claimable"},
		{"code":"daily_chat","status":"claimable"},
		{"code":"read_doc","status":"completed","can_claim":true},
		{"code":"pending_task","status":"in_progress"},
		{"code":"done_task","status":"completed","claimed":true},
		{"status":"claimable"}
	]}}`)
	total, claimable, codes, observed := summarizeGrowthTasks(body)
	if !observed {
		t.Fatal("observed = false, want true")
	}
	if total != 6 {
		t.Fatalf("total = %d, want 6", total)
	}
	if claimable != 4 {
		t.Fatalf("claimable = %d, want 4 (2 daily_chat dupes + read_doc + codeless)", claimable)
	}
	if len(codes) != 2 || codes[0] != "daily_chat" || codes[1] != "read_doc" {
		t.Fatalf("codes = %v, want [daily_chat read_doc]", codes)
	}
	if _, _, _, ok := summarizeGrowthTasks([]byte(`{"code":0,"data":{}}`)); ok {
		t.Fatal("observed = true when no task list present")
	}
}

func TestCheckinHTTP400AlreadyCheckedInUpdatesGrowth(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC) // 17:00 CST
	farExpiry := now.Add(30 * 24 * time.Hour).Unix()

	cases := []struct {
		name           string
		status         int
		body           string
		wantStatus     string
		wantSucceeded  int
		wantFailed     int
		wantCheckedDay string
	}{
		{
			name:           "http400_json_already_checked_in",
			status:         http.StatusBadRequest,
			body:           `{"code":10001,"msg":"今天已签到，请明天再来"}`,
			wantStatus:     "already_checked_in",
			wantSucceeded:  1,
			wantFailed:     0,
			wantCheckedDay: "2026-12-21",
		},
		{
			name:           "http400_plain_text_already_checked_in",
			status:         http.StatusBadRequest,
			body:           "今天已签到，请明天再来",
			wantStatus:     "already_checked_in",
			wantSucceeded:  1,
			wantFailed:     0,
			wantCheckedDay: "2026-12-21",
		},
		{
			name:           "http409_english_already_checked_in",
			status:         http.StatusConflict,
			body:           `{"code":14001,"msg":"already checked in today"}`,
			wantStatus:     "already_checked_in",
			wantSucceeded:  1,
			wantFailed:     0,
			wantCheckedDay: "2026-12-21",
		},
		{
			name:           "http400_real_error_still_fails",
			status:         http.StatusBadRequest,
			body:           `{"code":400,"msg":"invalid parameter"}`,
			wantStatus:     "failed",
			wantSucceeded:  0,
			wantFailed:     1,
			wantCheckedDay: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authHost := newFakeAuthHost()
			cred := cnCred("uid-cn-400-"+tc.name, farExpiry)
			authHost.addCredential("idx-"+tc.name, "", cred, nil)

			var attempts atomic.Int32
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					if strings.HasSuffix(req.URL, "/v2/billing/meter/daily-checkin") {
						attempts.Add(1)
						return pluginapi.HTTPResponse{StatusCode: tc.status, Body: []byte(tc.body)}, nil
					}
					return pluginapi.HTTPResponse{StatusCode: 404}, nil
				},
			}

			sched := New(authHost, httpClient, &fakeRefresher{}, &fakeBalanceFetcher{}, &fakeLogger{}, config.Default())
			sched.SetClock(func() time.Time { return now })

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-"+tc.name, TaskCheckin)
			if err != nil {
				t.Fatalf("TriggerAccountTask error: %v", err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("attempts = %d, want 1 (no retry)", attempts.Load())
			}
			if rec.Succeeded != tc.wantSucceeded || rec.Failed != tc.wantFailed {
				t.Fatalf("counts succeeded=%d failed=%d, want %d/%d", rec.Succeeded, rec.Failed, tc.wantSucceeded, tc.wantFailed)
			}
			if len(rec.Results) != 1 || rec.Results[0].Status != tc.wantStatus {
				t.Fatalf("results = %+v, want status %q", rec.Results, tc.wantStatus)
			}

			accts := sched.Accounts(context.Background())
			if len(accts) != 1 {
				t.Fatalf("Accounts len=%d, want 1", len(accts))
			}
			gotDay := ""
			if accts[0].Growth != nil {
				gotDay = accts[0].Growth.CheckedInDate
			}
			if gotDay != tc.wantCheckedDay {
				t.Fatalf("CheckedInDate = %q, want %q", gotDay, tc.wantCheckedDay)
			}
		})
	}
}

func TestProactiveRefreshForActivityTravelExperimental(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	nearExpiry := now.Add(2 * time.Minute).Unix()
	expiredAt := now.Add(-5 * time.Minute).Unix()
	refreshedExpiry := now.Add(24 * time.Hour).Unix()

	tasks := []struct {
		kind TaskKind
		url  string
		body string
	}{
		{TaskActivity, "/v2/plugin/report/chat", `{"code":0}`},
		{TaskTravel, "/activity/growth/buddy/travel/status", `{"code":0,"data":{"status":1}}`},
		{TaskExperimental, "/v2/activity/growth/tasks", `{"code":0,"data":{"tasks":[]}}`},
	}

	for _, tc := range tasks {
		t.Run(string(tc.kind)+"/refreshes_before_upstream_call", func(t *testing.T) {
			authHost := newFakeAuthHost()
			cred := cnCred("uid-prerefresh-"+string(tc.kind), nearExpiry)
			cred.AccessToken = "old-token"
			authHost.addCredential("idx-"+string(tc.kind), "", cred, nil)

			var refreshCalls atomic.Int32
			refresher := &fakeRefresher{
				fn: func(_ context.Context, c authstore.Credential) (authstore.Credential, error) {
					refreshCalls.Add(1)
					c.AccessToken = "fresh-token"
					c.ExpiresAt = refreshedExpiry
					c.LastRefreshAt = now.Unix()
					return c, nil
				},
			}
			var seenAuth []string
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					seenAuth = append(seenAuth, req.Headers.Get("Authorization"))
					if strings.Contains(req.URL, tc.url) {
						return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(tc.body)}, nil
					}
					return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":0,"data":{}}`)}, nil
				},
			}
			cfg := config.Default()
			cfg.ProactiveRefreshEnabled = true
			cfg.ExperimentalActivityTasksEnabled = true
			cfg.ActivityReportCount = 1
			cfg.AccountDelayMinSeconds = 0
			cfg.AccountDelayMaxSeconds = 0
			sched := New(authHost, httpClient, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-"+string(tc.kind), tc.kind)
			if err != nil {
				t.Fatalf("TriggerAccountTask(%s) error: %v", tc.kind, err)
			}
			if refreshCalls.Load() != 1 {
				t.Fatalf("refreshCalls = %d, want 1", refreshCalls.Load())
			}
			if len(seenAuth) == 0 {
				t.Fatalf("expected at least 1 upstream HTTP call")
			}
			for i, hdr := range seenAuth {
				if hdr != "Bearer fresh-token" {
					t.Fatalf("call %d Authorization = %q, want Bearer fresh-token", i, hdr)
				}
			}
			if rec.Failed != 0 {
				t.Fatalf("unexpected task failure: %+v", rec.Results)
			}
			savedResp, _ := authHost.AuthGet(context.Background(), "idx-"+string(tc.kind))
			saved, _, _ := authstore.Parse(savedResp.JSON, region.ProviderCN)
			if saved.AccessToken != "fresh-token" {
				t.Fatalf("persisted AccessToken = %q, want fresh-token", saved.AccessToken)
			}
		})

		t.Run(string(tc.kind)+"/expired_transient_refresh_fail_skips_upstream", func(t *testing.T) {
			authHost := newFakeAuthHost()
			cred := cnCred("uid-expired-"+string(tc.kind), expiredAt)
			cred.AccessToken = "expired-token"
			authHost.addCredential("idx-exp-"+string(tc.kind), "", cred, nil)

			refresher := &fakeRefresher{
				fn: func(_ context.Context, _ authstore.Credential) (authstore.Credential, error) {
					return authstore.Credential{}, errors.New("temporary network timeout")
				},
			}
			var upstreamCalls atomic.Int32
			httpClient := &fakeHTTPClient{
				handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					upstreamCalls.Add(1)
					return pluginapi.HTTPResponse{StatusCode: 401}, nil
				},
			}
			cfg := config.Default()
			cfg.ProactiveRefreshEnabled = true
			cfg.ExperimentalActivityTasksEnabled = true
			cfg.ActivityReportCount = 1
			cfg.AccountDelayMinSeconds = 0
			cfg.AccountDelayMaxSeconds = 0
			sched := New(authHost, httpClient, refresher, &fakeBalanceFetcher{}, &fakeLogger{}, cfg)
			sched.SetClock(func() time.Time { return now })

			rec, err := sched.TriggerAccountTask(context.Background(), "idx-exp-"+string(tc.kind), tc.kind)
			if err != nil {
				t.Fatalf("TriggerAccountTask(%s) error: %v", tc.kind, err)
			}
			if upstreamCalls.Load() != 0 {
				t.Fatalf("upstreamCalls = %d, want 0 (must not send expired token and trigger false 401)", upstreamCalls.Load())
			}
			if len(rec.Results) != 1 || rec.Results[0].Status != "failed" {
				t.Fatalf("results = %+v, want status=failed", rec.Results)
			}
			savedResp, _ := authHost.AuthGet(context.Background(), "idx-exp-"+string(tc.kind))
			saved, _, _ := authstore.Parse(savedResp.JSON, region.ProviderCN)
			if saved.ConsecutiveAuthFailures != 0 {
				t.Fatalf("ConsecutiveAuthFailures = %d, want 0 on transient refresh error", saved.ConsecutiveAuthFailures)
			}
		})
	}
}
