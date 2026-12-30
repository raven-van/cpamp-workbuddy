package executor

import (
	"context"
	"errors"
	"net/http"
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

func TestCNRevocationBreakerLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	b := NewCNRevocationBreaker(CNBreakerConfig{
		Enabled:   true,
		Threshold: 2,
		Window:    60 * time.Second,
		Pause:     30 * time.Minute,
	})
	b.SetClock(func() time.Time { return now })

	// Global revocations are completely ignored.
	b.RecordRevocation(region.RegionGlobal, "gl-1")
	b.RecordRevocation(region.RegionGlobal, "gl-2")
	if b.IsOpen(region.RegionCN) || b.IsOpen(region.RegionGlobal) {
		t.Fatal("Global revocations must never trip CN breaker")
	}

	// Single-account CN pool: repeated revocations of same UID never trip threshold=2.
	for range 5 {
		if opened := b.RecordRevocation(region.RegionCN, "cn-uid-1"); opened {
			t.Fatal("single distinct CN UID must never trip threshold=2")
		}
	}
	snap := b.Snapshot()
	if snap.Open || snap.TriggeredAccounts != 1 || snap.OpenedAt != nil || snap.ResumeAt != nil || snap.RemainingSeconds != 0 {
		t.Fatalf("snapshot after 1 UID = %+v", snap)
	}

	// Window expiry: advance 60s -> cn-uid-1 expires; recording cn-uid-2 alone must NOT trip.
	now = now.Add(60 * time.Second)
	if opened := b.RecordRevocation(region.RegionCN, "cn-uid-2"); opened {
		t.Fatal("expired first UID must not combine with second UID to trip")
	}
	if b.IsOpen(region.RegionCN) {
		t.Fatal("breaker must still be closed after window expiry")
	}

	// Within window (30s later), a 2nd distinct CN UID trips the breaker for 30 minutes.
	now = now.Add(30 * time.Second)
	tripTime := now
	if opened := b.RecordRevocation(region.RegionCN, "cn-uid-3"); !opened {
		t.Fatal("2nd distinct CN UID within window must trip breaker")
	}

	// Check error contract for CN vs Global.
	cnErr := b.Check(region.RegionCN)
	if cnErr == nil ||
		cnErr.Code != ErrorCodeCNPoolCircuitOpen ||
		cnErr.HTTPStatus != http.StatusServiceUnavailable ||
		cnErr.Retryable ||
		cnErr.CredentialScoped {
		t.Fatalf("CN Check() = %+v, want 503 cn_pool_circuit_open Retryable=false CredentialScoped=false", cnErr)
	}
	if glErr := b.Check(region.RegionGlobal); glErr != nil {
		t.Fatalf("Global Check() = %+v, want nil", glErr)
	}

	// Snapshot reports full metadata while open.
	now = tripTime.Add(10 * time.Minute)
	snap = b.Snapshot()
	if !snap.Open || snap.TriggeredAccounts != 2 || snap.OpenedAt == nil || !snap.OpenedAt.Equal(tripTime) ||
		snap.ResumeAt == nil || !snap.ResumeAt.Equal(tripTime.Add(30*time.Minute)) || snap.RemainingSeconds != 20*60 {
		t.Fatalf("open snapshot = %+v", snap)
	}

	// Auto-resume once pause duration elapses.
	now = tripTime.Add(30 * time.Minute)
	if b.IsOpen(region.RegionCN) {
		t.Fatal("breaker must auto-close after pause_minutes elapse")
	}
	snap = b.Snapshot()
	if snap.Open || snap.TriggeredAccounts != 0 || snap.OpenedAt != nil || snap.ResumeAt != nil || snap.RemainingSeconds != 0 {
		t.Fatalf("post-expiry snapshot = %+v", snap)
	}

	// Trip again and verify manual Reset() immediately closes it.
	b.RecordRevocation(region.RegionCN, "cn-uid-a")
	b.RecordRevocation(region.RegionCN, "cn-uid-b")
	if !b.IsOpen(region.RegionCN) {
		t.Fatal("expected breaker open before Reset")
	}
	resetSnap := b.Reset()
	if resetSnap.Open || resetSnap.TriggeredAccounts != 0 || resetSnap.RemainingSeconds != 0 {
		t.Fatalf("Reset() snapshot = %+v", resetSnap)
	}
	if b.IsOpen(region.RegionCN) {
		t.Fatal("breaker must be closed after Reset()")
	}
}

func TestExecutorTripsCNBreakerAndShortCircuitsOnlyCN(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	var cnUpstreamCalls, glUpstreamCalls atomic.Int32
	sseOK := "data: {\"id\":\"chatcmpl-ok\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-6-astra\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	httpClient := &fakeHTTP{
		do: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if req.Headers.Get("X-Domain") == "www.workbuddy.ai" {
				glUpstreamCalls.Add(1)
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       []byte(sseOK),
				}, nil
			}
			cnUpstreamCalls.Add(1)
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				Body:       []byte(`{"code":12153,"msg":"session revoked"}`),
			}, nil
		},
		doStream: func(_ context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			if req.Headers.Get("X-Domain") == "www.workbuddy.ai" {
				glUpstreamCalls.Add(1)
				return hostclient.NewInlineHTTPStream(http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte(sseOK)), nil
			}
			cnUpstreamCalls.Add(1)
			return hostclient.NewInlineHTTPStream(http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"session revoked"}`)), nil
		},
	}

	cfg := config.Default()
	cfg.CNMaxRPM = 0
	exec := New(httpClient, nil, &fakeResolver{}, &captureLogger{}, func() config.Config { return cfg })
	exec.Breaker().SetClock(func() time.Time { return now })

	makeCNReq := func(uid string) pluginapi.ExecutorRequest {
		cred := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-" + uid,
			RefreshToken: "rt-" + uid,
		}
		raw, _ := authstore.Marshal(cred)
		return pluginapi.ExecutorRequest{
			AuthID:       cred.FileName(),
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  raw,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		}
	}

	// 1st distinct CN UID gets 12153 -> breaker still closed.
	_, err := exec.Execute(context.Background(), makeCNReq("cn-1"))
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.Code != ErrorCodeTerminalUnauthorized {
		t.Fatalf("1st CN 12153 err = %+v, want terminal_unauthorized", err)
	}
	if exec.Breaker().IsOpen(region.RegionCN) {
		t.Fatal("breaker must not open after 1st distinct CN UID")
	}

	// 2nd distinct CN UID gets 12153 via stream -> trips breaker!
	_, err = exec.ExecuteStreamWithID(context.Background(), makeCNReq("cn-2"), "")
	abiErr = nil
	if !errors.As(err, &abiErr) || abiErr.Code != ErrorCodeTerminalUnauthorized {
		t.Fatalf("2nd CN 12153 err = %+v, want terminal_unauthorized", err)
	}
	if !exec.Breaker().IsOpen(region.RegionCN) {
		t.Fatal("breaker must be open after 2nd distinct CN UID 12153")
	}
	if cnUpstreamCalls.Load() != 2 {
		t.Fatalf("CN upstream calls = %d, want 2", cnUpstreamCalls.Load())
	}

	// 3rd healthy CN UID is short-circuited BEFORE upstream HTTP call on both Execute and ExecuteStreamWithID.
	req3 := makeCNReq("cn-3-healthy")
	for _, stream := range []bool{false, true} {
		var callErr error
		if stream {
			_, callErr = exec.ExecuteStreamWithID(context.Background(), req3, "")
		} else {
			_, callErr = exec.Execute(context.Background(), req3)
		}
		var bErr *pluginabi.Error
		if !errors.As(callErr, &bErr) || bErr.Code != ErrorCodeCNPoolCircuitOpen || bErr.HTTPStatus != http.StatusServiceUnavailable || bErr.Retryable || bErr.CredentialScoped {
			t.Fatalf("stream=%v breaker short-circuit err = %+v, want 503 cn_pool_circuit_open", stream, callErr)
		}
	}
	if cnUpstreamCalls.Load() != 2 {
		t.Fatalf("short-circuited CN calls must not reach upstream: got %d", cnUpstreamCalls.Load())
	}

	// Global requests continue succeeding normally while CN breaker is open.
	glCred := authstore.Credential{
		Type:         region.ProviderGlobal,
		Realm:        string(region.RegionGlobal),
		UID:          "gl-healthy",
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
	if _, err := exec.Execute(context.Background(), glReq); err != nil {
		t.Fatalf("Global Execute failed while CN breaker open: %v", err)
	}
	if _, err := exec.ExecuteStreamWithID(context.Background(), glReq, ""); err != nil {
		t.Fatalf("Global ExecuteStreamWithID failed while CN breaker open: %v", err)
	}
	if glUpstreamCalls.Load() != 2 {
		t.Fatalf("Global upstream calls = %d, want 2", glUpstreamCalls.Load())
	}
}

func TestCNRevocationBreakerDoesNotOverwriteNewerTimestampWithOlderEvent(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	now := t0.Add(4 * time.Minute)

	b := NewCNRevocationBreaker(CNBreakerConfig{
		Enabled:   true,
		Threshold: 2,
		Window:    5 * time.Minute,
		Pause:     10 * time.Minute,
	})
	b.SetClock(func() time.Time { return now })

	// 1. Record uid-1 at t0+4m (expires at t0+9m).
	if b.RecordRevocationAt(region.RegionCN, "uid-1", t0.Add(4*time.Minute)) {
		t.Fatal("breaker should stay closed after 1st UID")
	}

	// 2. Late older event for uid-1 arrives at now=t0+4m30s with observedAt=t0+1m
	//    (which would expire at t0+6m if it overwrote the newer timestamp).
	now = t0.Add(4*time.Minute + 30*time.Second)
	if b.RecordRevocationAt(region.RegionCN, "uid-1", t0.Add(1*time.Minute)) {
		t.Fatal("duplicate UID must not trip breaker")
	}

	// 3. Advance to t0+6m30s: past t0+1m+5m, but still within t0+4m+5m!
	//    A 2nd distinct UID must still trip the breaker because uid-1 kept t0+4m.
	now = t0.Add(6*time.Minute + 30*time.Second)
	if !b.RecordRevocationAt(region.RegionCN, "uid-2", now) {
		t.Fatal("breaker must trip: late older event for uid-1 must not pull its expiry earlier")
	}
	if !b.IsOpen(region.RegionCN) {
		t.Fatal("expected CN breaker to be open")
	}
}
