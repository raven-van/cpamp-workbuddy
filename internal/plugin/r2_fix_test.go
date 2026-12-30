package plugin_test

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

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/oauth"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/raven-van/cpamp-workbuddy/internal/scheduler"
)

type r2RaceAuthHost struct {
	mu           sync.Mutex
	entries      []pluginapi.HostAuthFileEntry
	files        map[string]json.RawMessage
	saves        []json.RawMessage
	onList       func()
	onGet        func(authIndex string)
	onSave       func(name string, raw json.RawMessage)
	getCallCount atomic.Int32
}

func (h *r2RaceAuthHost) AuthList(_ context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	if h.onList != nil {
		h.onList()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]pluginapi.HostAuthFileEntry, len(h.entries))
	copy(out, h.entries)
	return out, nil
}

func (h *r2RaceAuthHost) AuthGet(_ context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	h.getCallCount.Add(1)
	if h.onGet != nil {
		h.onGet(authIndex)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	raw := h.files[authIndex]
	name := authIndex
	for _, e := range h.entries {
		if e.AuthIndex == authIndex {
			name = e.Name
			break
		}
	}
	return pluginapi.HostAuthGetResponse{
		AuthIndex: authIndex,
		Name:      name,
		JSON:      append(json.RawMessage(nil), raw...),
	}, nil
}

func (h *r2RaceAuthHost) AuthGetRuntime(_ context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.entries {
		if e.AuthIndex == authIndex {
			return e, nil
		}
	}
	return pluginapi.HostAuthFileEntry{AuthIndex: authIndex, Name: authIndex}, nil
}

func (h *r2RaceAuthHost) AuthSave(_ context.Context, name string, raw json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	if h.onSave != nil {
		h.onSave(name, raw)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := append(json.RawMessage(nil), raw...)
	h.saves = append(h.saves, cp)
	for _, e := range h.entries {
		if e.Name == name || e.AuthIndex == name {
			h.files[e.AuthIndex] = cp
		}
	}
	return pluginapi.HostAuthSaveResponse{Name: name}, nil
}

type r2StubHTTP struct {
	doFn func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

func (s *r2StubHTTP) HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	return s.doFn(ctx, req)
}

func (s *r2StubHTTP) HTTPDoStream(context.Context, pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	return nil, errors.New("unexpected stream")
}

func TestPollLoginAndStaleRevocationSerializedByReloginTracker(t *testing.T) {
	t.Run("poll_login_wins_lock_and_stale_async_revocation_aborts_using_sync_observedAt", func(t *testing.T) {
		t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		t1 := t0.Add(2 * time.Second)
		t2 := t0.Add(10 * time.Second) // scheduler wall clock has moved past PollLogin completion

		uid := "uid-r2-race-1"
		credG0 := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-g0",
			RefreshToken: "rt-g0",
			CNProfile:    region.CNProfileDesktop,
		}
		rawG0, _ := authstore.Marshal(credG0)

		// Hold G0's async resolveExternalAccount (AuthList) until PollLogin has
		// acquired LockAccount inside applyReloginExistingState, then release G0
		// while PollLogin is still holding LockAccount to verify serialization.
		pollInLock := make(chan struct{}, 1)
		releasePoll := make(chan struct{})
		g0ListReached := make(chan struct{}, 1)
		releaseG0List := make(chan struct{})

		var pollPhase atomic.Bool
		host := &r2RaceAuthHost{
			entries: []pluginapi.HostAuthFileEntry{{
				ID:        credG0.FileName(),
				AuthIndex: "idx-race-1",
				Name:      credG0.FileName(),
				Provider:  region.ProviderCN,
			}},
			files: map[string]json.RawMessage{
				"idx-race-1": rawG0,
			},
			onList: func() {
				if !pollPhase.Load() {
					select {
					case g0ListReached <- struct{}{}:
					default:
					}
					<-releaseG0List
				}
			},
			onGet: func(_ string) {
				if pollPhase.Load() {
					select {
					case pollInLock <- struct{}{}:
					default:
					}
					<-releasePoll
				}
			},
		}

		cfg := config.Default()
		cfg.CNProfile = region.CNProfileDesktop
		cfg.AutoDisableOnSessionRevoked = true
		cfg.PostLoginCheckin = false
		cfg.CNSessionLifecycleEnabled = false

		tracker := authstore.NewReloginTracker()

		sched := scheduler.New(host, nil, nil, nil, nil, cfg)
		// Even though scheduler clock is t2 (> t1), observedAt=t0 was captured
		// synchronously at failure observation time!
		sched.SetClock(func() time.Time { return t2 })
		sched.SetReloginTracker(tracker)

		httpMock := &r2StubHTTP{
			doFn: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"state":"st-race-1","authUrl":"https://www.workbuddy.cn/login?state=st-race-1"}}`)}, nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"accessToken":"at-g1","refreshToken":"rt-g1","expiresIn":3600,"domain":"www.workbuddy.cn","uid":"` + uid + `"}}`)}, nil
				case strings.HasSuffix(req.URL, "/v2/plugin/account"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"uid":"` + uid + `","domain":"www.workbuddy.cn"}}`)}, nil
				default:
					return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
				}
			},
		}
		prov := oauth.New(httpMock, nil, func() config.Config { return cfg })
		prov.SetClock(func() time.Time { return t1 })
		prov.SetAuthHost(host)
		prov.SetReloginTracker(tracker)

		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}

		// 1. Dispatch stale G0 revocation with synchronously captured observedAt=t0;
		//    pause it in resolveExternalAccount (AuthList).
		sched.RecordExternalAuthFailureAsync(
			context.Background(),
			credG0.FileName(),
			credG0,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			t0,
		)
		<-g0ListReached

		// 2. Start PollLogin for G1; wait until it enters applyReloginExistingState under LockAccount.
		pollPhase.Store(true)
		pollDone := make(chan pluginapi.AuthLoginPollResponse, 1)
		pollErrCh := make(chan error, 1)
		go func() {
			resp, pollErr := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
				Provider: region.ProviderCN,
				State:    startResp.State,
			})
			pollDone <- resp
			pollErrCh <- pollErr
		}()
		<-pollInLock

		// 3. Release G0 so it races to acquire LockAccount while PollLogin holds it.
		close(releaseG0List)
		// Give G0 a brief window to contend on LockAccount; PollLogin still holds it so 0 saves must happen.
		time.Sleep(30 * time.Millisecond)
		host.mu.Lock()
		savesWhileLocked := len(host.saves)
		host.mu.Unlock()
		if savesWhileLocked != 0 {
			t.Fatalf("G0 saved while PollLogin held LockAccount: %d saves", savesWhileLocked)
		}

		// 4. Release PollLogin: it finishes recording G1 at t1 and releases LockAccount.
		//    Disk STILL holds G0 (simulating CPA not yet flushing G1 to disk).
		close(releasePoll)
		if err := <-pollErrCh; err != nil {
			t.Fatalf("PollLogin error: %v", err)
		}
		pollResp := <-pollDone
		if pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin status = %q, want success", pollResp.Status)
		}

		// 5. Wait for G0 async revocation goroutine to complete.
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := sched.Quiesce(shutCtx); err != nil {
			t.Fatalf("Quiesce error: %v", err)
		}

		// G0 must have observed G1 in ReloginTracker (using t0 <= t1) and aborted with 0 saves!
		host.mu.Lock()
		finalSaves := len(host.saves)
		host.mu.Unlock()
		if finalSaves != 0 {
			t.Fatalf("stale G0 revocation must abort after PollLogin recorded G1, got %d saves", finalSaves)
		}
	})

	t.Run("g0_wins_lock_first_then_poll_login_sees_auto_disable_and_clears_it", func(t *testing.T) {
		t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		t1 := t0.Add(time.Second)

		uid := "uid-r2-race-2"
		credG0 := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-g0",
			RefreshToken: "rt-g0",
			CNProfile:    region.CNProfileDesktop,
		}
		rawG0, _ := authstore.Marshal(credG0)

		g0InLock := make(chan struct{}, 1)
		releaseG0 := make(chan struct{})
		var getSeq atomic.Int32

		host := &r2RaceAuthHost{
			entries: []pluginapi.HostAuthFileEntry{{
				ID:        credG0.FileName(),
				AuthIndex: "idx-race-2",
				Name:      credG0.FileName(),
				Provider:  region.ProviderCN,
			}},
			files: map[string]json.RawMessage{
				"idx-race-2": rawG0,
			},
			onGet: func(_ string) {
				// AuthGet #1 is resolveExternalAccount -> enumerateAccounts (outside LockAccount);
				// AuthGet #2 is inside mutateCredentialWithReloginGuard while holding LockAccount.
				if getSeq.Add(1) == 2 {
					select {
					case g0InLock <- struct{}{}:
					default:
					}
					<-releaseG0
				}
			},
		}

		cfg := config.Default()
		cfg.CNProfile = region.CNProfileDesktop
		cfg.AutoDisableOnSessionRevoked = true
		cfg.PostLoginCheckin = false
		cfg.CNSessionLifecycleEnabled = false

		tracker := authstore.NewReloginTracker()
		sched := scheduler.New(host, nil, nil, nil, nil, cfg)
		sched.SetClock(func() time.Time { return t0 })
		sched.SetReloginTracker(tracker)

		httpMock := &r2StubHTTP{
			doFn: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"state":"st-race-2","authUrl":"https://www.workbuddy.cn/login?state=st-race-2"}}`)}, nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"accessToken":"at-g1","refreshToken":"rt-g1","expiresIn":3600,"domain":"www.workbuddy.cn","uid":"` + uid + `"}}`)}, nil
				case strings.HasSuffix(req.URL, "/v2/plugin/account"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"uid":"` + uid + `","domain":"www.workbuddy.cn"}}`)}, nil
				default:
					return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
				}
			},
		}
		prov := oauth.New(httpMock, nil, func() config.Config { return cfg })
		prov.SetClock(func() time.Time { return t1 })
		prov.SetAuthHost(host)
		prov.SetReloginTracker(tracker)

		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}

		// 1. G0 enters mutateCredentialWithReloginGuard and holds LockAccount across AuthGet.
		sched.RecordExternalAuthFailureAsync(
			context.Background(),
			credG0.FileName(),
			credG0,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			t0,
		)
		<-g0InLock

		// 2. Start PollLogin concurrently: it must wait on LockAccount until G0 finishes AuthSave.
		pollDone := make(chan pluginapi.AuthLoginPollResponse, 1)
		pollErrCh := make(chan error, 1)
		go func() {
			resp, pollErr := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
				Provider: region.ProviderCN,
				State:    startResp.State,
			})
			pollDone <- resp
			pollErrCh <- pollErr
		}()

		select {
		case <-pollDone:
			t.Fatal("PollLogin completed while G0 still held LockAccount")
		case <-time.After(30 * time.Millisecond):
		}

		// 3. Release G0 -> writes auto-disable to disk -> releases LockAccount ->
		//    PollLogin acquires LockAccount, reads G0's auto-disable, and sets disabled=false!
		close(releaseG0)
		if err := <-pollErrCh; err != nil {
			t.Fatalf("PollLogin error: %v", err)
		}
		pollResp := <-pollDone
		if pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin status = %q, want success", pollResp.Status)
		}

		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := sched.Quiesce(shutCtx); err != nil {
			t.Fatalf("Quiesce error: %v", err)
		}

		disabledVal, hasDisabled := pollResp.Auth.Metadata["disabled"]
		if !hasDisabled || disabledVal != false {
			t.Fatalf("PollLogin after serialized G0 auto-disable must emit Metadata[disabled]=false to recover account, got %+v", pollResp.Auth.Metadata)
		}
		if by, hasBy := pollResp.Auth.Metadata["disabled_by"]; !hasBy || by != "" {
			t.Fatalf("PollLogin after serialized G0 auto-disable must clear Metadata[disabled_by], got %+v", pollResp.Auth.Metadata)
		}
	})
}
