package oauth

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

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type r2CaptureLogger struct {
	mu      sync.Mutex
	entries []map[string]any
}

func (l *r2CaptureLogger) Log(_ context.Context, level, msg string, fields map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := map[string]any{"level": level, "msg": msg}
	for k, v := range fields {
		entry[k] = v
	}
	l.entries = append(l.entries, entry)
}

type memoryAuthHost struct {
	mu      sync.Mutex
	entries map[string]pluginapi.HostAuthFileEntry
	files   map[string][]byte
	saves   int
}

func newMemoryAuthHost() *memoryAuthHost {
	return &memoryAuthHost{
		entries: make(map[string]pluginapi.HostAuthFileEntry),
		files:   make(map[string][]byte),
	}
}

func (m *memoryAuthHost) put(authIndex, fileName, provider string, cred authstore.Credential) error {
	raw, err := authstore.Marshal(cred)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[authIndex] = pluginapi.HostAuthFileEntry{
		ID:        fileName,
		Name:      fileName,
		AuthIndex: authIndex,
		Provider:  provider,
		Type:      provider,
	}
	m.files[fileName] = raw
	return nil
}

func (m *memoryAuthHost) AuthList(ctx context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]pluginapi.HostAuthFileEntry, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, e)
	}
	return out, nil
}

func (m *memoryAuthHost) AuthGet(ctx context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[authIndex]
	if !ok {
		return pluginapi.HostAuthGetResponse{}, errors.New("not found")
	}
	raw := append([]byte(nil), m.files[e.Name]...)
	return pluginapi.HostAuthGetResponse{Name: e.Name, JSON: json.RawMessage(raw)}, nil
}

func (m *memoryAuthHost) AuthSave(ctx context.Context, name string, raw json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = append([]byte(nil), raw...)
	m.saves++
	return pluginapi.HostAuthSaveResponse{Name: name}, nil
}

func (m *memoryAuthHost) AuthGetRuntime(ctx context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[authIndex]
	if !ok {
		return pluginapi.HostAuthFileEntry{}, errors.New("not found")
	}
	return e, nil
}

func (m *memoryAuthHost) getCred(t *testing.T, fileName, provider string) authstore.Credential {
	t.Helper()
	m.mu.Lock()
	raw := append([]byte(nil), m.files[fileName]...)
	m.mu.Unlock()
	c, handled, err := authstore.Parse(raw, provider)
	if err != nil || !handled {
		t.Fatalf("Parse(%s): handled=%v err=%v", fileName, handled, err)
	}
	return c
}

// P1-2 (1): Blocking concurrent RT1 vs RT2 on the same UID must execute independently.
func TestRefreshFlightSeparatesDifferentRTGenerationsConcurrently(t *testing.T) {
	rt1Started := make(chan struct{})
	rt1Release := make(chan struct{})
	var rt1Calls, rt2Calls atomic.Int32

	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			rt := req.Headers.Get("X-Refresh-Token")
			switch rt {
			case "rt-gen-1":
				rt1Calls.Add(1)
				close(rt1Started)
				<-rt1Release
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusUnauthorized,
					Body:       []byte(`{"code":12153,"msg":"offline user session not found"}`),
				}, nil
			case "rt-gen-2":
				rt2Calls.Add(1)
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-gen-2-new","refreshToken":"rt-gen-2-new","expiresIn":3600}}`),
				}, nil
			default:
				t.Errorf("unexpected refresh token: %q", rt)
				return pluginapi.HTTPResponse{StatusCode: http.StatusInternalServerError}, nil
			}
		},
	}

	p := New(httpClient, &r2CaptureLogger{}, config.Default)
	base := authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		UID:         "uid-same-concurrent",
		AccessToken: "at-old",
		CNProfile:   region.CNProfileDesktop,
	}
	cred1 := base
	cred1.RefreshToken = "rt-gen-1"
	cred2 := base
	cred2.RefreshToken = "rt-gen-2"

	err1Ch := make(chan error, 1)
	go func() {
		_, err := p.RefreshCredential(context.Background(), cred1)
		err1Ch <- err
	}()

	<-rt1Started

	// RT2 enters while RT1 is blocked mid-flight and MUST complete immediately with its own token.
	got2, err2 := p.RefreshCredential(context.Background(), cred2)
	if err2 != nil {
		t.Fatalf("RT2 RefreshCredential failed while RT1 in flight: %v", err2)
	}
	if got2.AccessToken != "at-gen-2-new" || got2.RefreshToken != "rt-gen-2-new" {
		t.Fatalf("RT2 received wrong credential: %+v", got2)
	}

	close(rt1Release)
	err1 := <-err1Ch
	if !errors.Is(err1, ErrSessionDead) {
		t.Fatalf("RT1 err = %v, want ErrSessionDead", err1)
	}
	if rt1Calls.Load() != 1 || rt2Calls.Load() != 1 {
		t.Fatalf("upstream calls rt1=%d rt2=%d, want 1 and 1", rt1Calls.Load(), rt2Calls.Load())
	}
}

// P1-2 (2): RT1 uncertain -> RT2 arrives -> RT1 arrives again must keep RT1 guarded.
func TestRT2DoesNotClearRT1UncertainOrRevokedGuard(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var rt1Calls, rt2Calls atomic.Int32

	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch req.Headers.Get("X-Refresh-Token") {
			case "rt-1":
				rt1Calls.Add(1)
				return pluginapi.HTTPResponse{StatusCode: http.StatusBadGateway, Body: []byte("502 gateway error")}, nil
			case "rt-2":
				rt2Calls.Add(1)
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-2-new","refreshToken":"rt-2-new","expiresIn":3600}}`),
				}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: http.StatusInternalServerError}, nil
			}
		},
	}

	p := New(httpClient, &r2CaptureLogger{}, config.Default)
	p.SetClock(func() time.Time { return now })

	c1 := authstore.Credential{Type: region.ProviderCN, Realm: "cn", UID: "uid-iso", AccessToken: "at-1", RefreshToken: "rt-1"}
	c2 := authstore.Credential{Type: region.ProviderCN, Realm: "cn", UID: "uid-iso", AccessToken: "at-2", RefreshToken: "rt-2"}

	// Step 1: RT1 gets 502 -> marked uncertain.
	if _, err := p.RefreshCredential(context.Background(), c1); !errors.Is(err, ErrRefreshUncertain) {
		t.Fatalf("RT1 first err = %v, want ErrRefreshUncertain", err)
	}
	// Step 2: RT2 arrives and succeeds.
	if _, err := p.RefreshCredential(context.Background(), c2); err != nil {
		t.Fatalf("RT2 err = %v", err)
	}
	// Step 3: RT1 arrives again -> MUST still be blocked with ErrRefreshUncertain (0 second upstream hit).
	if _, err := p.RefreshCredential(context.Background(), c1); !errors.Is(err, ErrRefreshUncertain) {
		t.Fatalf("RT1 second err = %v, want ErrRefreshUncertain", err)
	}
	if rt1Calls.Load() != 1 {
		t.Fatalf("RT1 upstream calls = %d, want 1", rt1Calls.Load())
	}
	if rt2Calls.Load() != 1 {
		t.Fatalf("RT2 upstream calls = %d, want 1", rt2Calls.Load())
	}
}

// P1-2 (3): Chained rotation RT1->RT2->RT3 keeps RT1 reuse window intact for 20s and scrubs on expiry.
func TestChainedRotationPreservesEarlierReuseWindowAndScrubsOnExpiry(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32

	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls.Add(1)
			switch req.Headers.Get("X-Refresh-Token") {
			case "rt-1":
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-2","refreshToken":"rt-2","expiresIn":3600}}`),
				}, nil
			case "rt-2":
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-3","refreshToken":"rt-3","expiresIn":3600}}`),
				}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: http.StatusUnauthorized}, nil
			}
		},
	}

	p := New(httpClient, &r2CaptureLogger{}, config.Default)
	p.SetClock(func() time.Time { return now })

	c1 := authstore.Credential{Type: region.ProviderCN, Realm: "cn", UID: "uid-chain", AccessToken: "at-1", RefreshToken: "rt-1"}
	c2, err := p.RefreshCredential(context.Background(), c1)
	if err != nil {
		t.Fatalf("RT1->RT2 error: %v", err)
	}
	if _, err := p.RefreshCredential(context.Background(), c2); err != nil {
		t.Fatalf("RT2->RT3 error: %v", err)
	}

	// Within 20s window, stale RT1 arrives again -> MUST hit RT1 reuse window (0 extra upstream calls).
	now = now.Add(5 * time.Second)
	reused, err := p.RefreshCredential(context.Background(), c1)
	if err != nil {
		t.Fatalf("RT1 reuse error: %v", err)
	}
	if reused.RefreshToken != "rt-2" {
		t.Fatalf("reused RT = %q, want rt-2", reused.RefreshToken)
	}
	if calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2", calls.Load())
	}

	// Advance past 20s reuse window -> cached credential must be scrubbed and entry pruned.
	now = now.Add(25 * time.Second)
	_, _, hit := p.checkGenState(refreshAccountKey(region.RegionCN, c1), authstore.TokenFingerprint("rt-1"), now, false)
	if hit {
		t.Fatal("expired reuse entry should not hit")
	}
	p.genMu.Lock()
	remaining := len(p.gen)
	p.genMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expired reuse entries were not pruned/scrubbed: len(p.gen)=%d", remaining)
	}
}

// P1-2 (4): Waiter context cancellation unblocks immediately without waiting for leader.
func TestRefreshCredentialWaiterCancelsImmediately(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			close(started)
			<-release
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"code":0,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":3600}}`),
			}, nil
		},
	}

	p := New(httpClient, &r2CaptureLogger{}, config.Default)
	cred := authstore.Credential{Type: region.ProviderCN, Realm: "cn", UID: "uid-cancel", AccessToken: "at-1", RefreshToken: "rt-1"}

	leaderErr := make(chan error, 1)
	go func() {
		_, err := p.RefreshCredential(context.Background(), cred)
		leaderErr <- err
	}()
	<-started

	wCtx, cancel := context.WithCancel(context.Background())
	waiterErr := make(chan error, 1)
	go func() {
		_, err := p.RefreshCredential(wCtx, cred)
		waiterErr <- err
	}()
	time.Sleep(15 * time.Millisecond)
	cancel()

	select {
	case err := <-waiterErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiter did not unblock on ctx cancellation")
	}

	close(release)
	if err := <-leaderErr; err != nil {
		t.Fatalf("leader err = %v", err)
	}
}

// P1-3: 2xx truncated JSON / missing AT / cross-region domain / 502 containing "12153"
// all mark rtFP uncertain, map to safe 503, and block replay (strictly 1 upstream HTTP call).
func TestRefreshUncertainCasesBlockReplayAndReturnSafe503(t *testing.T) {
	cases := []struct {
		name string
		resp pluginapi.HTTPResponse
	}{
		{
			name: "200_truncated_json",
			resp: pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"accessToken":"trunc`)},
		},
		{
			name: "200_missing_access_token",
			resp: pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"refreshToken":"rt-next"}}`)},
		},
		{
			name: "200_cross_region_domain",
			resp: pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"accessToken":"at-x","refreshToken":"rt-x","domain":"www.workbuddy.ai"}}`)},
		},
		{
			name: "502_contains_12153_text",
			resp: pluginapi.HTTPResponse{StatusCode: http.StatusBadGateway, Body: []byte(`<html>502 Bad Gateway error 12153</html>`)},
		},
		{
			name: "200_unknown_nonzero_code",
			resp: pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":99999,"msg":"internal hiccup"}`)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			httpClient := &fakeHTTPClient{
				handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					calls.Add(1)
					return tc.resp, nil
				},
			}
			p := New(httpClient, &r2CaptureLogger{}, config.Default)
			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				UID:          "uid-" + tc.name,
				AccessToken:  "at-orig",
				RefreshToken: "rt-" + tc.name,
			}
			raw, err := authstore.Marshal(cred)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			req := pluginapi.AuthRefreshRequest{
				AuthID:       cred.FileName(),
				AuthProvider: region.ProviderCN,
				StorageJSON:  raw,
			}

			// First call hits upstream once -> maps to safe 503 upstream_temporary (NOT 401!).
			_, err1 := p.RefreshAuth(context.Background(), req)
			var pe1 *pluginabi.Error
			if !errors.As(err1, &pe1) || pe1.HTTPStatus != http.StatusServiceUnavailable || pe1.Code != "upstream_temporary" {
				t.Fatalf("first RefreshAuth err = %#v, want 503 upstream_temporary", err1)
			}

			// Second call with same RT MUST be blocked by uncertain guard -> 503, 0 extra upstream calls.
			_, err2 := p.RefreshAuth(context.Background(), req)
			var pe2 *pluginabi.Error
			if !errors.As(err2, &pe2) || pe2.HTTPStatus != http.StatusServiceUnavailable || pe2.Code != "upstream_temporary" {
				t.Fatalf("second RefreshAuth err = %#v, want 503 upstream_temporary", err2)
			}
			if calls.Load() != 1 {
				t.Fatalf("upstream calls = %d, want strictly 1", calls.Load())
			}
		})
	}
}

// P1-4: End-to-end RefreshAuth confirms revocation -> persists revoked_rt_fp ->
// new Provider instance (restart) makes 0 upstream calls -> re-login RT2 recovers ->
// ForceRefreshCredential allows explicit manual probe.
// R3 P1-1/P1-2: RefreshAuth records confirmed revocation strictly in bounded
// in-process generation state (zero host.auth.save writes), short-circuits
// subsequent automatic refreshes for the same RT, recovers on new RT, respects
// pre-existing disk revoked_rt_fp (read-only backward compatibility), and allows
// manual single-account ForceRefreshCredential probes.
func TestRefreshAuthInProcessRevocationGuardReadOnlyDiskCompatAndManualProbe(t *testing.T) {
	now := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	cred1 := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rev-persist",
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
		ExpiresAt:    now.Add(time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}

	var calls atomic.Int32
	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls.Add(1)
			if req.Headers.Get("X-Refresh-Token") == "rt-2" {
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-2-new","refreshToken":"rt-2-new","expiresIn":3600}}`),
				}, nil
			}
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Body:       []byte(`{"code":12153,"msg":"offline user session not found"}`),
			}, nil
		},
	}

	p1 := New(httpClient, &r2CaptureLogger{}, config.Default)
	p1.SetClock(func() time.Time { return now })

	raw1, _ := authstore.Marshal(cred1)
	_, err := p1.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthID:       cred1.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  raw1,
	})
	var pe *pluginabi.Error
	if !errors.As(err, &pe) || pe.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("RefreshAuth err = %#v, want 401", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls after first refresh = %d, want 1", calls.Load())
	}
	if !p1.IsSessionRevoked(cred1) {
		t.Fatal("expected in-process IsSessionRevoked(cred1) == true after confirmed 12153")
	}

	// Second automatic RefreshAuth with same RT1 short-circuits with 0 upstream calls.
	if _, err := p1.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthID:       cred1.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  raw1,
	}); !errors.As(err, &pe) || pe.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("second RefreshAuth err = %#v, want 401", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("repeat automatic refresh for same RT must make 0 upstream calls, total=%d", calls.Load())
	}

	// Pre-existing disk credential carrying revoked_rt_fp (read-only backward
	// compatibility across restart) still short-circuits with 0 upstream calls.
	persisted := cred1.Clone()
	persisted.MarkSessionRevoked(now)
	p2 := New(httpClient, &r2CaptureLogger{}, config.Default)
	p2.SetClock(func() time.Time { return now.Add(time.Hour) })
	if _, err := p2.RefreshCredential(context.Background(), persisted); !errors.Is(err, ErrSessionDead) {
		t.Fatalf("post-restart RefreshCredential err = %v, want ErrSessionDead", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("pre-existing disk revoked_rt_fp must make 0 upstream calls, total calls=%d", calls.Load())
	}

	// Re-login with RT2 clears revocation guard automatically.
	relogged := persisted.Clone()
	relogged.RefreshToken = "rt-2"
	if p1.IsSessionRevoked(relogged) {
		t.Fatal("IsSessionRevoked must return false for rotated RT2")
	}
	got2, err := p1.RefreshCredential(context.Background(), relogged)
	if err != nil {
		t.Fatalf("relogged RT2 refresh error: %v", err)
	}
	if got2.AccessToken != "at-2-new" || got2.IsRevokedForCurrentRT() {
		t.Fatalf("unexpected relogged result: %+v", got2)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 1 call for RT2, total calls=%d", calls.Load())
	}

	// Explicit manual single-account probe on revoked cred1 IS allowed to hit upstream.
	if _, err := p2.ForceRefreshCredential(context.Background(), persisted); !errors.Is(err, ErrSessionDead) {
		t.Fatalf("ForceRefreshCredential err = %v, want ErrSessionDead", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("manual ForceRefreshCredential must probe upstream once, total calls=%d", calls.Load())
	}
}

// P1-7: Synthetic secrets in login Start/Poll, fetchAccount, post-login checkin, and Global trial
// must never leak into returned errors, poll messages, or logs.
func TestOAuthErrorAndLogExitsNeverLeakSyntheticSecrets(t *testing.T) {
	const (
		secretAT = "SYNTHETIC_SECRET_AT_9981"
		secretRT = "SYNTHETIC_SECRET_RT_9982"
	)
	logger := &r2CaptureLogger{}
	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.Contains(req.URL, "/auth/state"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusUnauthorized,
					Body:       []byte(`{"code":401,"msg":"expired ` + secretAT + ` ` + secretRT + `"}`),
				}, nil
			case strings.Contains(req.URL, "/auth/token"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusUnauthorized,
					Body:       []byte(`{"code":401,"msg":"login expired ` + secretAT + ` ` + secretRT + `"}`),
				}, nil
			case strings.Contains(req.URL, region.AuthAccountPath):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":5001,"msg":"bad account ` + secretAT + `"}`),
				}, nil
			case strings.Contains(req.URL, "/daily-checkin"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":9001,"msg":"checkin err ` + secretRT + `"}`),
				}, nil
			case strings.Contains(req.URL, "/trial"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusInternalServerError,
					Body:       []byte(`raw body ` + secretAT + ` ` + secretRT),
				}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
			}
		},
	}

	p := New(httpClient, logger, config.Default)
	_, startErr := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if startErr == nil {
		t.Fatal("expected StartLogin error")
	}
	if strings.Contains(startErr.Error(), secretAT) || strings.Contains(startErr.Error(), secretRT) {
		t.Fatalf("StartLogin error leaked secret: %q", startErr.Error())
	}

	p.sessionsMu.Lock()
	p.sessions["state-secret"] = &loginSession{
		provider:      region.RegionCN,
		cnProfile:     region.CNProfileDesktop,
		upstreamState: "state-secret",
		expiresAt:     time.Now().Add(time.Minute),
	}
	p.sessionsMu.Unlock()

	pollResp, pollErr := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    "state-secret",
	})
	if pollErr != nil {
		t.Fatalf("PollLogin unexpected err: %v", pollErr)
	}
	if strings.Contains(pollResp.Message, secretAT) || strings.Contains(pollResp.Message, secretRT) {
		t.Fatalf("PollLogin message leaked secret: %q", pollResp.Message)
	}

	ep := config.Default().EndpointsForProfile(region.RegionCN, region.CNProfileLegacy)
	p.fetchAccount(context.Background(), region.RegionCN, region.CNProfileLegacy, ep, "state-secret", secretAT, "")
	p.runCNPostLoginCheckin(context.Background(), ep, region.HeaderOptions{}, region.AccountContext{UID: "uid-1", AccessToken: secretAT})
	p.runGlobalTrial(context.Background(), config.Default().Endpoints(region.RegionGlobal), http.Header{"Authorization": []string{"Bearer " + secretAT}})

	logger.mu.Lock()
	defer logger.mu.Unlock()
	for _, entry := range logger.entries {
		raw, _ := json.Marshal(entry)
		s := string(raw)
		if strings.Contains(s, secretAT) || strings.Contains(s, secretRT) {
			t.Fatalf("oauth log leaked secret: %s", s)
		}
	}
}

// P2-2: Enterprise account domain from /account overrides generic /token domain.
func TestPollLoginEnterpriseAccountDomainOverridesGenericTokenDomain(t *testing.T) {
	httpClient := &fakeHTTPClient{
		handler: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.Contains(req.URL, "/auth/token"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-ent","refreshToken":"rt-ent","expiresIn":3600,"domain":"www.codebuddy.cn","userId":"uid-ent-1"}}`),
				}, nil
			case strings.Contains(req.URL, region.AuthAccountPath):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"uid":"uid-ent-1","nickname":"CorpUser","enterpriseId":"ent-777","domain":"corp.example.cn"}}`),
				}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0}`)}, nil
			}
		},
	}

	cfg := config.Default()
	cfg.PostLoginCheckin = false
	p := New(httpClient, &r2CaptureLogger{}, func() config.Config { return cfg })
	p.sessionsMu.Lock()
	p.sessions["state-ent"] = &loginSession{
		provider:      region.RegionCN,
		cnProfile:     region.CNProfileLegacy,
		upstreamState: "state-ent",
		expiresAt:     time.Now().Add(time.Minute),
	}
	p.sessionsMu.Unlock()

	resp, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    "state-ent",
	})
	if err != nil {
		t.Fatalf("PollLogin error: %v", err)
	}
	if resp.Status != pluginapi.AuthLoginStatusSuccess || len(resp.Auth.StorageJSON) == 0 {
		t.Fatalf("PollLogin status=%s msg=%q", resp.Status, resp.Message)
	}
	cred, handled, err := authstore.Parse(resp.Auth.StorageJSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse error: handled=%v err=%v", handled, err)
	}
	if cred.EnterpriseID != "ent-777" {
		t.Fatalf("EnterpriseID = %q, want ent-777", cred.EnterpriseID)
	}
	if cred.Domain != "corp.example.cn" {
		t.Fatalf("Domain = %q, want corp.example.cn (enterprise domain from /account)", cred.Domain)
	}
}
