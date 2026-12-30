package executor

import (
	"context"
	"errors"
	"net/http"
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

func TestCNRateLimiterSpacingJitterAndWaitBudget(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var slept []time.Duration

	rl := NewCNRateLimiter(6, 15) // 6 RPM -> 10s base interval, 15s max wait
	rl.SetClock(func() time.Time { return now })
	rl.SetJitterFunc(func() float64 { return 0 }) // deterministic 0% jitter -> exact 10s
	rl.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	})

	// 1st CN request passes immediately with 0 wait.
	if err := rl.Wait(context.Background(), region.RegionCN, "uid-1"); err != nil {
		t.Fatalf("1st Wait error: %v", err)
	}
	if len(slept) != 0 {
		t.Fatalf("1st Wait unexpectedly slept: %v", slept)
	}

	// 2nd CN request at same timestamp needs 10s <= 15s -> waits 10s and succeeds.
	if err := rl.Wait(context.Background(), region.RegionCN, "uid-1"); err != nil {
		t.Fatalf("2nd Wait error: %v", err)
	}
	if len(slept) != 1 || slept[0] != 10*time.Second {
		t.Fatalf("2nd Wait sleeps = %v, want [10s]", slept)
	}

	// 3rd CN request at same timestamp needs 20s > 15s -> returns 429 transient_rate_limit immediately.
	err := rl.Wait(context.Background(), region.RegionCN, "uid-1")
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("3rd Wait error = %v, want *pluginabi.Error", err)
	}
	if abiErr.Code != pluginabi.ErrorCodeTransientRateLimit ||
		abiErr.HTTPStatus != http.StatusTooManyRequests ||
		!abiErr.Retryable ||
		abiErr.CredentialScoped ||
		abiErr.RetryAfterSeconds != 20 {
		t.Fatalf("3rd Wait abiErr = %+v, want 429 transient_rate_limit Retryable=true CredentialScoped=false RetryAfterSeconds=20", abiErr)
	}
	if len(slept) != 1 {
		t.Fatalf("rejected 3rd Wait must not sleep: %v", slept)
	}

	// Different CN UID is completely independent and passes immediately.
	if err := rl.Wait(context.Background(), region.RegionCN, "uid-2"); err != nil {
		t.Fatalf("uid-2 Wait error: %v", err)
	}

	// Verify ±15% jitter bounds (6 RPM -> 10s * 0.85 = 8.5s and 10s * 1.15 = 11.5s).
	rlJitter := NewCNRateLimiter(6, 20)
	rlJitter.SetClock(func() time.Time { return now })
	var jitterSleeps []time.Duration
	rlJitter.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		jitterSleeps = append(jitterSleeps, d)
		return nil
	})
	rlJitter.SetJitterFunc(func() float64 { return -1.0 })
	_ = rlJitter.Wait(context.Background(), region.RegionCN, "uid-min")
	_ = rlJitter.Wait(context.Background(), region.RegionCN, "uid-min")

	rlJitter.SetJitterFunc(func() float64 { return +1.0 })
	_ = rlJitter.Wait(context.Background(), region.RegionCN, "uid-max")
	_ = rlJitter.Wait(context.Background(), region.RegionCN, "uid-max")

	if len(jitterSleeps) != 2 || jitterSleeps[0] != 8500*time.Millisecond || jitterSleeps[1] != 11500*time.Millisecond {
		t.Fatalf("jitter sleeps = %v, want [8.5s, 11.5s]", jitterSleeps)
	}
}

func TestCNRateLimiterZeroMaxWaitZeroRPMAndContextCancel(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// max_wait = 0: no waiting, immediate 429 on second call.
	rl := NewCNRateLimiter(6, 0)
	rl.SetClock(func() time.Time { return now })
	rl.SetJitterFunc(func() float64 { return 0 })
	var sleepCalls int
	rl.SetSleepFunc(func(_ context.Context, _ time.Duration) error {
		sleepCalls++
		return nil
	})
	if err := rl.Wait(context.Background(), region.RegionCN, "uid-zero-wait"); err != nil {
		t.Fatalf("1st Wait error: %v", err)
	}
	err := rl.Wait(context.Background(), region.RegionCN, "uid-zero-wait")
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusTooManyRequests || abiErr.Code != pluginabi.ErrorCodeTransientRateLimit || abiErr.RetryAfterSeconds != 10 {
		t.Fatalf("max_wait=0 2nd Wait = %+v, want 429 RetryAfterSeconds=10", err)
	}
	if sleepCalls != 0 {
		t.Fatalf("max_wait=0 must never sleep, got %d calls", sleepCalls)
	}

	// Reconfigure to maxRPM = 0 disables limiter dynamically.
	rl.Reconfigure(0, 0)
	for i := range 5 {
		if err := rl.Wait(context.Background(), region.RegionCN, "uid-zero-wait"); err != nil {
			t.Fatalf("disabled limiter call %d failed: %v", i, err)
		}
	}

	// Context cancellation during wait returns ctx.Err() and rolls back the reserved tail slot.
	rlCancel := NewCNRateLimiter(6, 15)
	rlCancel.SetClock(func() time.Time { return now })
	rlCancel.SetJitterFunc(func() float64 { return 0 })
	var recordedWaits []time.Duration
	rlCancel.SetSleepFunc(func(ctx context.Context, d time.Duration) error {
		recordedWaits = append(recordedWaits, d)
		<-ctx.Done()
		return ctx.Err()
	})
	if err := rlCancel.Wait(context.Background(), region.RegionCN, "uid-cancel"); err != nil {
		t.Fatalf("1st Wait error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled -> returns immediately before reserving
	if err := rlCancel.Wait(ctx, region.RegionCN, "uid-cancel"); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Wait = %v, want context.Canceled", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() { cancel2() }()
	if err := rlCancel.Wait(ctx2, region.RegionCN, "uid-cancel"); !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-wait canceled Wait = %v, want context.Canceled", err)
	}

	// Because canceled slot was rolled back, next caller only needs 10s (not 20s!).
	rlCancel.SetSleepFunc(func(_ context.Context, d time.Duration) error {
		recordedWaits = append(recordedWaits, d)
		return nil
	})
	if err := rlCancel.Wait(context.Background(), region.RegionCN, "uid-cancel"); err != nil {
		t.Fatalf("post-cancel Wait error: %v", err)
	}
	if len(recordedWaits) != 2 || recordedWaits[1] != 10*time.Second {
		t.Fatalf("post-cancel wait = %v, want rollback to 10s", recordedWaits)
	}
}

func TestCNRateLimiterGlobalBypassAndExecutorIntegration(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	var upstreamCalls atomic.Int32
	sse := "data: {\"id\":\"chatcmpl-rl\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	httpClient := &fakeHTTP{
		do: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			upstreamCalls.Add(1)
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       []byte(sse),
			}, nil
		},
		doStream: func(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			upstreamCalls.Add(1)
			return hostclient.NewInlineHTTPStream(http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte(sse)), nil
		},
	}

	var cfgMu sync.RWMutex
	cfg := config.Default()
	cfg.CNMaxRPM = 6
	cfg.CNRateLimitMaxWaitSeconds = 0 // immediate 429 on 2nd CN call

	exec := New(httpClient, nil, &fakeResolver{}, &captureLogger{}, func() config.Config {
		cfgMu.RLock()
		defer cfgMu.RUnlock()
		return cfg
	})
	exec.RateLimiter().SetClock(func() time.Time { return now })
	exec.RateLimiter().SetJitterFunc(func() float64 { return 0 })

	var authObserverCalls atomic.Int32
	exec.SetAuthErrorObserver(func(context.Context, string, authstore.Credential, authstore.Auth401Classification, int, time.Time) {
		authObserverCalls.Add(1)
	})

	cnCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-cn-rl",
		AccessToken:  "at-cn",
		RefreshToken: "rt-cn",
	}
	rawCN, _ := authstore.Marshal(cnCred)
	cnReq := pluginapi.ExecutorRequest{
		AuthID:       cnCred.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCN,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}

	glCred := authstore.Credential{
		Type:         region.ProviderGlobal,
		Realm:        string(region.RegionGlobal),
		UID:          "uid-gl-rl",
		AccessToken:  "at-gl",
		RefreshToken: "rt-gl",
	}
	rawGL, _ := authstore.Marshal(glCred)
	glReq := pluginapi.ExecutorRequest{
		AuthID:       glCred.FileName(),
		AuthProvider: region.ProviderGlobal,
		Model:        "gpt-6-astra",
		StorageJSON:  rawGL,
		Payload:      []byte(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hi"}]}`),
	}

	// Global bypasses limiter completely across rapid burst calls (Execute & ExecuteStreamWithID).
	for i := range 10 {
		if _, err := exec.Execute(context.Background(), glReq); err != nil {
			t.Fatalf("Global Execute burst #%d failed: %v", i, err)
		}
		if _, err := exec.ExecuteStreamWithID(context.Background(), glReq, ""); err != nil {
			t.Fatalf("Global ExecuteStreamWithID burst #%d failed: %v", i, err)
		}
	}

	// CN 1st call succeeds.
	if _, err := exec.Execute(context.Background(), cnReq); err != nil {
		t.Fatalf("CN 1st Execute failed: %v", err)
	}
	callsBeforeLimit := upstreamCalls.Load()

	// CN 2nd call (Execute) immediately returns 429 transient_rate_limit with 0 upstream HTTP calls.
	_, err := exec.Execute(context.Background(), cnReq)
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusTooManyRequests || abiErr.Code != pluginabi.ErrorCodeTransientRateLimit || !abiErr.Retryable || abiErr.CredentialScoped {
		t.Fatalf("CN 2nd Execute err = %+v, want 429 transient_rate_limit CredentialScoped=false", err)
	}

	// CN ExecuteStreamWithID also enforces the limiter before upstream HTTP call.
	_, err = exec.ExecuteStreamWithID(context.Background(), cnReq, "")
	abiErr = nil
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusTooManyRequests || abiErr.Code != pluginabi.ErrorCodeTransientRateLimit || abiErr.CredentialScoped {
		t.Fatalf("CN ExecuteStreamWithID err = %+v, want 429 transient_rate_limit", err)
	}
	if upstreamCalls.Load() != callsBeforeLimit {
		t.Fatalf("rate-limited CN calls must not reach upstream: before=%d after=%d", callsBeforeLimit, upstreamCalls.Load())
	}
	if authObserverCalls.Load() != 0 || exec.Breaker().IsOpen(region.RegionCN) {
		t.Fatalf("soft rate limit must never mark credential auth-failed or trip breaker")
	}

	// Dynamic reconfigure disables rate limiting immediately.
	cfgMu.Lock()
	cfg.CNMaxRPM = 0
	cfgMu.Unlock()
	exec.Reconfigure(cfg)
	if _, err := exec.Execute(context.Background(), cnReq); err != nil {
		t.Fatalf("CN Execute after Reconfigure(cn_max_rpm=0) failed: %v", err)
	}
}
