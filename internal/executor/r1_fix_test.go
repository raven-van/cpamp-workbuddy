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

func TestSSEHTTP200Code12153TriggersRevocationBreakerAndShortCircuit(t *testing.T) {
	sseRevoked := "data: {\"code\":12153,\"msg\":\"Offline user session not found\"}\n\n"

	for _, mode := range []string{"execute", "stream_sync", "stream_async"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Default()
			cfg.CNMaxRPM = 0
			cfg.CNRevocationBreakerEnabled = true
			cfg.CNRevocationBreakerThreshold = 2

			var upstreamCalls atomic.Int32
			httpMock := &fakeHTTP{
				do: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					upstreamCalls.Add(1)
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
						Body:       []byte(sseRevoked),
					}, nil
				},
				doStream: func(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
					upstreamCalls.Add(1)
					return hostclient.NewInlineHTTPStream(
						http.StatusOK,
						http.Header{"Content-Type": []string{"text/event-stream"}},
						[]byte(sseRevoked),
					), nil
				},
			}

			bridge := &fakeBridge{}
			exec := New(httpMock, bridge, &fakeResolver{}, &captureLogger{}, func() config.Config { return cfg })

			// Pre-seed 1 distinct CN UID so this credential's 12153 trips the breaker.
			exec.Breaker().RecordRevocation(region.RegionCN, "uid-prior-cn")

			var (
				revMu         sync.Mutex
				revokedFPs    = map[string]bool{}
				observerCalls atomic.Int32
			)
			exec.SetRevocationChecker(func(c authstore.Credential) bool {
				revMu.Lock()
				defer revMu.Unlock()
				return revokedFPs[c.SessionRevocationFingerprint()]
			})
			exec.SetAuthErrorObserver(func(_ context.Context, _ string, c authstore.Credential, cls authstore.Auth401Classification, status int, _ time.Time) {
				if cls.Kind == authstore.Auth401SessionRevoked && status == http.StatusUnauthorized {
					revMu.Lock()
					revokedFPs[c.SessionRevocationFingerprint()] = true
					revMu.Unlock()
					observerCalls.Add(1)
				}
			})

			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				UID:          "uid-sse-12153-" + mode,
				AccessToken:  "at-sse-" + mode,
				RefreshToken: "rt-sse-" + mode,
				CNProfile:    region.CNProfileDesktop,
			}
			raw, _ := authstore.Marshal(cred)
			req := pluginapi.ExecutorRequest{
				AuthID:       cred.FileName(),
				AuthProvider: region.ProviderCN,
				Model:        "deepseek-v4.1-flash",
				StorageJSON:  raw,
				Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
			}

			switch mode {
			case "execute":
				_, err := exec.Execute(context.Background(), req)
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) || abiErr.Code != ErrorCodeTerminalUnauthorized {
					t.Fatalf("Execute err = %+v, want terminal_unauthorized", err)
				}
			case "stream_sync":
				_, err := exec.ExecuteStreamWithID(context.Background(), req, "")
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) || abiErr.Code != ErrorCodeTerminalUnauthorized {
					t.Fatalf("ExecuteStreamWithID(sync) err = %+v, want terminal_unauthorized", err)
				}
			case "stream_async":
				if _, err := exec.ExecuteStreamWithID(context.Background(), req, "stream-sse-12153"); err != nil {
					t.Fatalf("ExecuteStreamWithID(async) start err = %v", err)
				}
				drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if err := exec.Drain(drainCtx); err != nil {
					t.Fatalf("Drain err: %v", err)
				}
				bridge.mu.Lock()
				var closeErr *pluginabi.Error
				if len(bridge.closes) > 0 {
					closeErr = bridge.closes[len(bridge.closes)-1].err
				}
				bridge.mu.Unlock()
				if closeErr == nil || closeErr.Code != ErrorCodeTerminalUnauthorized {
					t.Fatalf("async StreamClose err = %+v, want terminal_unauthorized", closeErr)
				}
			}

			if observerCalls.Load() != 1 {
				t.Fatalf("observer calls = %d, want 1", observerCalls.Load())
			}
			if !exec.Breaker().IsOpen(region.RegionCN) {
				t.Fatal("expected CN breaker to open on HTTP 200 SSE 12153")
			}
			if upstreamCalls.Load() != 1 {
				t.Fatalf("initial upstream calls = %d, want 1", upstreamCalls.Load())
			}

			// Reset breaker so we specifically prove credential revocation short-circuits with 0 upstream calls.
			exec.Breaker().Reset()
			_, err2 := exec.Execute(context.Background(), req)
			var abiErr2 *pluginabi.Error
			if !errors.As(err2, &abiErr2) || abiErr2.Code != ErrorCodeTerminalUnauthorized {
				t.Fatalf("2nd Execute err = %+v, want terminal_unauthorized", err2)
			}
			if upstreamCalls.Load() != 1 {
				t.Fatalf("subsequent call after SSE 12153 must make 0 upstream HTTP calls, got %d", upstreamCalls.Load())
			}
		})
	}
}

func TestPostRateLimitWaitRechecksBreakerAndRevocation(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		stream   bool
		trigger  string
		wantCode string
	}{
		{"execute_breaker_opened_during_wait", false, "breaker", ErrorCodeCNPoolCircuitOpen},
		{"execute_revoked_during_wait", false, "revoked", ErrorCodeTerminalUnauthorized},
		{"stream_breaker_opened_during_wait", true, "breaker", ErrorCodeCNPoolCircuitOpen},
		{"stream_revoked_during_wait", true, "revoked", ErrorCodeTerminalUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.CNMaxRPM = 6
			cfg.CNRateLimitMaxWaitSeconds = 30
			cfg.CNRevocationBreakerEnabled = true
			cfg.CNRevocationBreakerThreshold = 2

			var upstreamCalls atomic.Int32
			httpMock := &fakeHTTP{
				do: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					upstreamCalls.Add(1)
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte("data: [DONE]\n\n")}, nil
				},
				doStream: func(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
					upstreamCalls.Add(1)
					return hostclient.NewInlineHTTPStream(http.StatusOK, nil, []byte("data: [DONE]\n\n")), nil
				},
			}

			exec := New(httpMock, &fakeBridge{}, &fakeResolver{}, &captureLogger{}, func() config.Config { return cfg })
			exec.RateLimiter().SetClock(func() time.Time { return now })
			exec.RateLimiter().SetJitterFunc(func() float64 { return 0 })

			enteredWait := make(chan struct{})
			releaseWait := make(chan struct{})
			exec.RateLimiter().SetSleepFunc(func(ctx context.Context, _ time.Duration) error {
				close(enteredWait)
				select {
				case <-releaseWait:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})

			var revoked atomic.Bool
			exec.SetRevocationChecker(func(authstore.Credential) bool {
				return revoked.Load()
			})

			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				UID:          "uid-rl-race",
				AccessToken:  "at-rl",
				RefreshToken: "rt-rl",
			}
			raw, _ := authstore.Marshal(cred)
			req := pluginapi.ExecutorRequest{
				AuthID:       cred.FileName(),
				AuthProvider: region.ProviderCN,
				Model:        "deepseek-v4.1-flash",
				StorageJSON:  raw,
				Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
			}

			// Consume initial slot so the next call enters CNRateLimiter sleep.
			if err := exec.RateLimiter().Wait(context.Background(), region.RegionCN, cred.UID); err != nil {
				t.Fatalf("seed limiter wait error: %v", err)
			}

			errCh := make(chan error, 1)
			go func() {
				var err error
				if tc.stream {
					_, err = exec.ExecuteStreamWithID(context.Background(), req, "")
				} else {
					_, err = exec.Execute(context.Background(), req)
				}
				errCh <- err
			}()

			select {
			case <-enteredWait:
			case <-time.After(time.Second):
				t.Fatal("request did not enter rate limiter wait")
			}

			// Mutate breaker or revocation while request is waiting in limiter.
			if tc.trigger == "breaker" {
				exec.Breaker().RecordRevocation(region.RegionCN, "uid-other-1")
				exec.Breaker().RecordRevocation(region.RegionCN, "uid-other-2")
			} else {
				revoked.Store(true)
			}
			close(releaseWait)

			select {
			case err := <-errCh:
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) || abiErr.Code != tc.wantCode {
					t.Fatalf("got err = %+v, want code %q", err, tc.wantCode)
				}
			case <-time.After(time.Second):
				t.Fatal("request did not finish after limiter released")
			}

			if upstreamCalls.Load() != 0 {
				t.Fatalf("aborted post-wait request must send 0 upstream HTTP calls, got %d", upstreamCalls.Load())
			}
		})
	}
}

func TestCNRevocationBreakerIgnoresStaleEventsAtOrBeforeManualReset(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	b := NewCNRevocationBreaker(CNBreakerConfig{
		Enabled:   true,
		Threshold: 2,
		Window:    60 * time.Second,
		Pause:     30 * time.Minute,
	})
	b.SetClock(func() time.Time { return now })

	t0 := now
	b.RecordRevocationAt(region.RegionCN, "uid-1", t0)
	b.RecordRevocationAt(region.RegionCN, "uid-2", t0)
	if !b.IsOpen(region.RegionCN) {
		t.Fatal("expected breaker open")
	}

	now = now.Add(5 * time.Second)
	b.Reset()
	if b.IsOpen(region.RegionCN) {
		t.Fatal("expected breaker closed after Reset")
	}

	// Stale events observed before or at Reset() must be ignored.
	b.RecordRevocationAt(region.RegionCN, "uid-1", t0)
	b.RecordRevocationAt(region.RegionCN, "uid-2", now)
	if b.IsOpen(region.RegionCN) || b.Snapshot().TriggeredAccounts != 0 {
		t.Fatalf("stale events re-opened or polluted reset breaker: %+v", b.Snapshot())
	}

	// Fresh events strictly after Reset() still trip normally.
	now = now.Add(time.Second)
	b.RecordRevocation(region.RegionCN, "uid-3")
	b.RecordRevocation(region.RegionCN, "uid-4")
	if !b.IsOpen(region.RegionCN) {
		t.Fatal("fresh post-reset events should open breaker")
	}
}

func TestCNRateLimiterOutOfOrderConcurrentCancellationReclaimsSlots(t *testing.T) {
	for _, cancelAFirst := range []bool{true, false} {
		name := "cancel_B_then_A"
		if cancelAFirst {
			name = "cancel_A_then_B"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
			rl := NewCNRateLimiter(6, 30) // 10s interval, 30s max wait
			rl.SetClock(func() time.Time { return now })
			rl.SetJitterFunc(func() float64 { return 0 })

			entered := make(chan time.Duration, 4)
			var mu sync.Mutex
			var recordedWaits []time.Duration
			rl.SetSleepFunc(func(ctx context.Context, d time.Duration) error {
				mu.Lock()
				recordedWaits = append(recordedWaits, d)
				mu.Unlock()
				entered <- d
				<-ctx.Done()
				return ctx.Err()
			})

			// Req 0 consumes immediate slot (committedNext = t+10s).
			if err := rl.Wait(context.Background(), region.RegionCN, "uid-q"); err != nil {
				t.Fatalf("seed Wait error: %v", err)
			}

			ctxA, cancelA := context.WithCancel(context.Background())
			ctxB, cancelB := context.WithCancel(context.Background())
			doneA := make(chan error, 1)
			doneB := make(chan error, 1)

			// Reserve A (waits 10s).
			go func() { doneA <- rl.Wait(ctxA, region.RegionCN, "uid-q") }()
			if d := <-entered; d != 10*time.Second {
				t.Fatalf("A wait = %v, want 10s", d)
			}

			// Reserve B (waits 20s).
			go func() { doneB <- rl.Wait(ctxB, region.RegionCN, "uid-q") }()
			if d := <-entered; d != 20*time.Second {
				t.Fatalf("B wait = %v, want 20s", d)
			}

			if cancelAFirst {
				cancelA()
				if err := <-doneA; !errors.Is(err, context.Canceled) {
					t.Fatalf("A err = %v, want context.Canceled", err)
				}
				cancelB()
				if err := <-doneB; !errors.Is(err, context.Canceled) {
					t.Fatalf("B err = %v, want context.Canceled", err)
				}
			} else {
				cancelB()
				if err := <-doneB; !errors.Is(err, context.Canceled) {
					t.Fatalf("B err = %v, want context.Canceled", err)
				}
				cancelA()
				if err := <-doneA; !errors.Is(err, context.Canceled) {
					t.Fatalf("A err = %v, want context.Canceled", err)
				}
			}

			// Next caller C must wait ONLY 10s (both A and B reclaimed, no bogus 20s/30s wait!).
			var waitC time.Duration
			rl.SetSleepFunc(func(_ context.Context, d time.Duration) error {
				waitC = d
				return nil
			})
			if err := rl.Wait(context.Background(), region.RegionCN, "uid-q"); err != nil {
				t.Fatalf("C Wait error: %v", err)
			}
			if waitC != 10*time.Second {
				t.Fatalf("C wait after %s = %v, want 10s", name, waitC)
			}
		})
	}
}

func TestBuildRequestEnsureDeviceIDAndConversationIDAuthIDFallback(t *testing.T) {
	cfg := config.Default()
	cfg.CNMaxRPM = 0
	cfg.CNDeviceName = "Fallback-Device"

	var seenHeaders []http.Header
	httpMock := &fakeHTTP{
		do: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			seenHeaders = append(seenHeaders, req.Headers.Clone())
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte("data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}
	exec := New(httpMock, &fakeBridge{}, &fakeResolver{}, nil, func() config.Config { return cfg })

	// 1. CN desktop cred without persisted DeviceID still sends deterministic X-Device-Id.
	credNoDev := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-dev-fallback",
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
		CNProfile:    region.CNProfileDesktop,
	}
	rawNoDev, _ := authstore.Marshal(credNoDev)
	if _, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthID:       "auth-dev-1",
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawNoDev,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}); err != nil {
		t.Fatalf("Execute error: %v", err)
	}
	wantDevID := authstore.DeterministicDeviceID("uid-dev-fallback")
	if got := seenHeaders[0].Get("X-Device-Id"); got != wantDevID {
		t.Fatalf("X-Device-Id = %q, want %q", got, wantDevID)
	}

	// 2. conversationIDFor falls back to req.AuthID when cred.UID is empty, isolating accounts.
	credEmptyUID := authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		AccessToken: "at-no-uid",
	}
	seed := conversationMessageSeed{FirstUser: "same prompt"}
	id1 := conversationIDFor(pluginapi.ExecutorRequest{AuthID: "auth-file-A.json", Metadata: map[string]any{"canonical_session_id": "s1"}}, "", seed, region.RegionCN, credEmptyUID)
	id2 := conversationIDFor(pluginapi.ExecutorRequest{AuthID: "auth-file-B.json", Metadata: map[string]any{"canonical_session_id": "s1"}}, "", seed, region.RegionCN, credEmptyUID)
	if id1 == "" || id2 == "" || id1 == id2 {
		t.Fatalf("empty UID must isolate conversation IDs by req.AuthID: id1=%q id2=%q", id1, id2)
	}
	id3 := conversationIDFor(pluginapi.ExecutorRequest{AuthID: "auth-file-A.json"}, "", seed, region.RegionCN, credEmptyUID)
	id4 := conversationIDFor(pluginapi.ExecutorRequest{AuthID: "auth-file-B.json"}, "", seed, region.RegionCN, credEmptyUID)
	if id3 == "" || id4 == "" || id3 == id4 {
		t.Fatalf("message-seed conversation IDs with empty UID must isolate by req.AuthID: id3=%q id4=%q", id3, id4)
	}
}
