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

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/executor"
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
	cp := append(json.RawMessage(nil), raw...)
	h.mu.Lock()
	h.saves = append(h.saves, cp)
	for _, e := range h.entries {
		if e.Name == name || e.AuthIndex == name {
			h.files[e.AuthIndex] = cp
		}
	}
	onSave := h.onSave
	h.mu.Unlock()
	if onSave != nil {
		onSave(name, cp)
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
		// acquired LockAccount inside applyReloginExistingDisableState (its 2nd
		// AuthGet after applyReloginExistingDevice), then release G0 while
		// PollLogin is still holding LockAccount to verify serialization.
		pollInLock := make(chan struct{}, 1)
		releasePoll := make(chan struct{})
		g0ListReached := make(chan struct{}, 1)
		releaseG0List := make(chan struct{})

		var pollPhase atomic.Bool
		var pollGetSeq atomic.Int32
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
				// PollLogin AuthGet #1 is pre-hook applyReloginExistingDevice;
				// AuthGet #2 is post-hook applyReloginExistingDisableState under LockAccount.
				if pollPhase.Load() && pollGetSeq.Add(1) == 2 {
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

		// 2. Start PollLogin for G1; wait until it enters applyReloginExistingDisableState under LockAccount.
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

	t.Run("superseded_g0_late_12153_after_poll_login_aborts_before_disk_commit_and_g1_12153_persists", func(t *testing.T) {
		t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		t2 := t1.Add(2 * time.Second)       // strictly AFTER PollLogin RecordedAt (t1), inside 15s window
		tLateG0 := t1.Add(20 * time.Second) // past 15s commit window after CPA commits G1 to disk
		t3 := t1.Add(25 * time.Second)      // G1's own revocation after CPA commits G1 to disk

		uid := "uid-r3-superseded-race"
		credG0 := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-g0-sup",
			RefreshToken: "rt-g0-sup",
			CNProfile:    region.CNProfileDesktop,
			DeviceID:     "dev-sup-1",
		}
		rawG0, _ := authstore.Marshal(credG0)

		host := &r2RaceAuthHost{
			entries: []pluginapi.HostAuthFileEntry{{
				ID:        credG0.FileName(),
				AuthIndex: "idx-sup-1",
				Name:      credG0.FileName(),
				Provider:  region.ProviderCN,
			}},
			files: map[string]json.RawMessage{
				"idx-sup-1": rawG0,
			},
		}

		cfg := config.Default()
		cfg.CNProfile = region.CNProfileDesktop
		cfg.AutoDisableOnSessionRevoked = true
		cfg.PostLoginCheckin = false
		cfg.CNSessionLifecycleEnabled = false

		tracker := authstore.NewReloginTracker()
		var clockMu sync.RWMutex
		nowVal := t2
		sched := scheduler.New(host, nil, nil, nil, nil, cfg)
		sched.SetClock(func() time.Time {
			clockMu.RLock()
			defer clockMu.RUnlock()
			return nowVal
		})
		sched.SetReloginTracker(tracker)

		httpMock := &r2StubHTTP{
			doFn: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"state":"st-sup-1","authUrl":"https://www.workbuddy.cn/login?state=st-sup-1"}}`)}, nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"accessToken":"at-g1-sup","refreshToken":"rt-g1-sup","expiresIn":3600,"domain":"www.workbuddy.cn","uid":"` + uid + `"}}`)}, nil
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

		// 1. G1 PollLogin completes at t1, records RecordWithPrevious(..., G0, G1, t1),
		//    and releases LockAccount. Disk STILL holds G0 (simulating the window
		//    before CPA commits G1 to disk).
		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}
		pollResp, err := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
			Provider: region.ProviderCN,
			State:    startResp.State,
		})
		if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
		}
		credG1, handled, parseErr := authstore.Parse(pollResp.Auth.StorageJSON, region.ProviderCN)
		if parseErr != nil || !handled {
			t.Fatalf("Parse PollLogin StorageJSON failed: handled=%v err=%v", handled, parseErr)
		}

		// Sanity-check tracker directly: G0 is superseded within the 15s commit window at t2 > t1,
		// while G1 is active at t3 > t1.
		if !tracker.HasNewerRelogin(region.RegionCN, uid, credG0.GenerationKey(), t2) {
			t.Fatal("HasNewerRelogin(G0, t2>t1) must return true for explicitly superseded G0")
		}
		if tracker.HasNewerRelogin(region.RegionCN, uid, credG1.GenerationKey(), t3) {
			t.Fatal("HasNewerRelogin(G1, t3>t1) must return false for active G1")
		}

		// 2. BEFORE CPA commits G1 to disk (host.files still returns G0 on AuthGet),
		//    a late G0 request observes 12153 at t2 > t1.
		sched.RecordExternalAuthFailure(
			context.Background(),
			credG0.FileName(),
			credG0,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			t2,
		)

		host.mu.Lock()
		savesAfterStaleG0 := len(host.saves)
		rawOnDisk := append(json.RawMessage(nil), host.files["idx-sup-1"]...)
		host.mu.Unlock()
		if savesAfterStaleG0 != 0 {
			t.Fatalf("late G0 12153 at t2>t1 must abort AuthSave when G0 is superseded, got %d saves", savesAfterStaleG0)
		}
		diskCred, _, _ := authstore.Parse(rawOnDisk, region.ProviderCN)
		if diskCred.Disabled || diskCred.IsRevokedForCurrentRT() {
			t.Fatalf("disk credential must remain untouched after aborted G0 save, got %+v", diskCred)
		}

		// 3. CPA commits G1 to disk. Even past the 15s commit window (t1 + 20s),
		//    a late G0 12153 is STILL rejected by the disk AT/RT generation mismatch
		//    guard and never overwrites G1.
		host.mu.Lock()
		host.files["idx-sup-1"] = append(json.RawMessage(nil), pollResp.Auth.StorageJSON...)
		host.mu.Unlock()

		if tracker.HasNewerRelogin(region.RegionCN, uid, credG0.GenerationKey(), tLateG0) {
			t.Fatal("HasNewerRelogin(G0, t1+20s) must return false past 15s commit window")
		}

		clockMu.Lock()
		nowVal = tLateG0
		clockMu.Unlock()

		sched.RecordExternalAuthFailure(
			context.Background(),
			credG0.FileName(),
			credG0,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			tLateG0,
		)

		host.mu.Lock()
		savesAfterLateG0PostCommit := len(host.saves)
		rawAfterLateG0PostCommit := append(json.RawMessage(nil), host.files["idx-sup-1"]...)
		host.mu.Unlock()
		if savesAfterLateG0PostCommit != 0 {
			t.Fatalf("late G0 12153 at t1+20s after G1 commit must still be rejected by disk generation mismatch, got %d saves", savesAfterLateG0PostCommit)
		}
		diskAfterLateG0, _, _ := authstore.Parse(rawAfterLateG0PostCommit, region.ProviderCN)
		if diskAfterLateG0.Disabled || diskAfterLateG0.IsRevokedForCurrentRT() ||
			diskAfterLateG0.AccessToken != credG1.AccessToken || diskAfterLateG0.RefreshToken != credG1.RefreshToken {
			t.Fatalf("committed G1 must remain active and untouched after late G0 12153, got %+v", diskAfterLateG0)
		}

		// 4. Now G1 itself observes 12153 at t3 > t1;
		//    HasNewerRelogin(G1, t3) returns false and G1 revocation persists normally.
		clockMu.Lock()
		nowVal = t3
		clockMu.Unlock()

		sched.RecordExternalAuthFailure(
			context.Background(),
			credG1.FileName(),
			credG1,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			t3,
		)

		host.mu.Lock()
		savesAfterG1 := len(host.saves)
		rawAfterG1 := append(json.RawMessage(nil), host.files["idx-sup-1"]...)
		host.mu.Unlock()
		if savesAfterG1 != 1 {
			t.Fatalf("G1's own 12153 at t3>t1 must persist revocation normally, got %d saves", savesAfterG1)
		}
		persistedG1, _, _ := authstore.Parse(rawAfterG1, region.ProviderCN)
		if !persistedG1.Disabled || persistedG1.DisabledBy != authstore.DisabledBySchedulerAuth || !persistedG1.IsRevokedForCurrentRT() {
			t.Fatalf("expected persisted G1 auto-disabled & revoked, got %+v", persistedG1)
		}
		if persistedG1.AccessToken != credG1.AccessToken || persistedG1.RefreshToken != credG1.RefreshToken {
			t.Fatalf("persisted credential must remain G1, got AT=%q RT=%q", persistedG1.AccessToken, persistedG1.RefreshToken)
		}
	})

	t.Run("superseded_g0_pending_window_then_uncommitted_cpa_abort_allows_future_12153", func(t *testing.T) {
		t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		tInWindow := t1.Add(5 * time.Second)
		tPastWindow := t1.Add(20 * time.Second)

		uid := "uid-r4-uncommitted-abort"
		credG0 := authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-g0-uncommitted",
			RefreshToken: "rt-g0-uncommitted",
			CNProfile:    region.CNProfileDesktop,
			DeviceID:     "dev-uncommitted-1",
		}
		rawG0, _ := authstore.Marshal(credG0)

		host := &r2RaceAuthHost{
			entries: []pluginapi.HostAuthFileEntry{{
				ID:        credG0.FileName(),
				AuthIndex: "idx-uncommitted-1",
				Name:      credG0.FileName(),
				Provider:  region.ProviderCN,
			}},
			files: map[string]json.RawMessage{
				"idx-uncommitted-1": rawG0,
			},
		}

		cfg := config.Default()
		cfg.CNProfile = region.CNProfileDesktop
		cfg.AutoDisableOnSessionRevoked = true
		cfg.PostLoginCheckin = false
		cfg.CNSessionLifecycleEnabled = false

		tracker := authstore.NewReloginTracker()
		var clockMu sync.RWMutex
		nowVal := tInWindow
		sched := scheduler.New(host, nil, nil, nil, nil, cfg)
		sched.SetClock(func() time.Time {
			clockMu.RLock()
			defer clockMu.RUnlock()
			return nowVal
		})
		sched.SetReloginTracker(tracker)

		httpMock := &r2StubHTTP{
			doFn: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"state":"st-uncommitted-1","authUrl":"https://www.workbuddy.cn/login?state=st-uncommitted-1"}}`)}, nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{"accessToken":"at-g1-uncommitted","refreshToken":"rt-g1-uncommitted","expiresIn":3600,"domain":"www.workbuddy.cn","uid":"` + uid + `"}}`)}, nil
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

		// 1. PollLogin for G1 completes at t1, records RecordWithPrevious(..., G0, G1, t1),
		//    and releases lock. Simulate CPA abort/write failure so G1 is NEVER written
		//    to disk (host.files still holds G0).
		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}
		pollResp, err := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
			Provider: region.ProviderCN,
			State:    startResp.State,
		})
		if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
		}

		// 2. At t1 + 5s (inside 15s commit window): G0 12153 is blocked (AuthSave NOT called).
		sched.RecordExternalAuthFailure(
			context.Background(),
			credG0.FileName(),
			credG0,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			tInWindow,
		)

		host.mu.Lock()
		savesInWindow := len(host.saves)
		host.mu.Unlock()
		if savesInWindow != 0 {
			t.Fatalf("G0 12153 inside 15s commit window (t1+5s) must be blocked, got %d saves", savesInWindow)
		}

		// 3. At t1 + 20s (past 15s commit window, disk still has G0 because CPA never committed G1):
		//    new G0 12153 IS persisted with revoked_rt_fp and disabled=true.
		clockMu.Lock()
		nowVal = tPastWindow
		clockMu.Unlock()

		sched.RecordExternalAuthFailure(
			context.Background(),
			credG0.FileName(),
			credG0,
			authstore.Auth401Classification{Kind: authstore.Auth401SessionRevoked, UpstreamCode: "12153"},
			http.StatusUnauthorized,
			tPastWindow,
		)

		host.mu.Lock()
		savesPastWindow := len(host.saves)
		rawAfterPastWindow := append(json.RawMessage(nil), host.files["idx-uncommitted-1"]...)
		host.mu.Unlock()
		if savesPastWindow != 1 {
			t.Fatalf("G0 12153 past 15s commit window (t1+20s) on uncommitted disk G0 must persist, got %d saves", savesPastWindow)
		}
		persistedG0, handled, parseErr := authstore.Parse(rawAfterPastWindow, region.ProviderCN)
		if parseErr != nil || !handled {
			t.Fatalf("Parse persisted G0 failed: handled=%v err=%v", handled, parseErr)
		}
		if !persistedG0.Disabled || persistedG0.DisabledBy != authstore.DisabledBySchedulerAuth {
			t.Fatalf("expected persisted G0 auto-disabled, got disabled=%v by=%q", persistedG0.Disabled, persistedG0.DisabledBy)
		}
		wantFP := credG0.SessionRevocationFingerprint()
		if persistedG0.RevokedRTFingerprint != wantFP || !persistedG0.IsRevokedForCurrentRT() {
			t.Fatalf("expected persisted G0 revoked_rt_fp=%q, got %q", wantFP, persistedG0.RevokedRTFingerprint)
		}
		if persistedG0.AccessToken != credG0.AccessToken || persistedG0.RefreshToken != credG0.RefreshToken {
			t.Fatalf("persisted credential must remain G0, got AT=%q RT=%q", persistedG0.AccessToken, persistedG0.RefreshToken)
		}
	})
}

type r2StubModelResolver struct{}

func (r2StubModelResolver) ResolveForRegion(reg region.Region, requestedModel string) (executor.ModelResolution, error) {
	return executor.ModelResolution{
		Region:     reg,
		ExternalID: requestedModel,
		UpstreamID: requestedModel,
	}, nil
}

func TestSingle12153DeferredPersistenceAcrossCommitWindow(t *testing.T) {
	newWiredStack := func(
		t *testing.T,
		uid string,
		authIndex string,
		window time.Duration,
		onSave func(name string, raw json.RawMessage),
		onGet func(authIndex string),
		onList func(),
	) (
		credG0 authstore.Credential,
		rawG0 json.RawMessage,
		host *r2RaceAuthHost,
		tracker *authstore.ReloginTracker,
		prov *oauth.Provider,
		sched *scheduler.Scheduler,
		exec *executor.Executor,
		execUpstreamCalls *atomic.Int32,
		observerCalls *atomic.Int32,
	) {
		t.Helper()
		credG0 = authstore.Credential{
			Type:         region.ProviderCN,
			Realm:        string(region.RegionCN),
			UID:          uid,
			AccessToken:  "at-g0-" + uid,
			RefreshToken: "rt-g0-" + uid,
			CNProfile:    region.CNProfileDesktop,
			DeviceID:     "dev-" + uid,
		}
		var err error
		rawG0, err = authstore.Marshal(credG0)
		if err != nil {
			t.Fatalf("Marshal(credG0) error: %v", err)
		}

		host = &r2RaceAuthHost{
			entries: []pluginapi.HostAuthFileEntry{{
				ID:        credG0.FileName(),
				AuthIndex: authIndex,
				Name:      credG0.FileName(),
				Provider:  region.ProviderCN,
			}},
			files: map[string]json.RawMessage{
				authIndex: rawG0,
			},
			onSave: onSave,
			onGet:  onGet,
			onList: onList,
		}

		cfg := config.Default()
		cfg.CNProfile = region.CNProfileDesktop
		cfg.AutoDisableOnSessionRevoked = true
		cfg.PostLoginCheckin = false
		cfg.CNSessionLifecycleEnabled = false
		cfg.CNMaxRPM = 0
		cfgFn := func() config.Config { return cfg }

		tracker = authstore.NewReloginTracker()
		tracker.SetSupersededWindow(window)

		execUpstreamCalls = &atomic.Int32{}
		observerCalls = &atomic.Int32{}

		httpMock := &r2StubHTTP{
			doFn: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body:       []byte(`{"code":0,"data":{"state":"st-` + uid + `","authUrl":"https://www.workbuddy.cn/login?state=st-` + uid + `"}}`),
					}, nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body:       []byte(`{"code":0,"data":{"accessToken":"at-g1-` + uid + `","refreshToken":"rt-g1-` + uid + `","expiresIn":3600,"domain":"www.workbuddy.cn","uid":"` + uid + `"}}`),
					}, nil
				case strings.HasSuffix(req.URL, "/v2/plugin/account"):
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body:       []byte(`{"code":0,"data":{"uid":"` + uid + `","domain":"www.workbuddy.cn"}}`),
					}, nil
				default:
					execUpstreamCalls.Add(1)
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusUnauthorized,
						Headers:    http.Header{"Content-Type": []string{"application/json"}},
						Body:       []byte(`{"code":12153,"msg":"Offline user session not found"}`),
					}, nil
				}
			},
		}

		// Production wiring identical to rpc.go:195-217.
		prov = oauth.New(httpMock, nil, cfgFn)
		prov.SetAuthHost(host)
		prov.SetReloginTracker(tracker)

		exec = executor.New(httpMock, nil, r2StubModelResolver{}, nil, cfgFn)
		sched = scheduler.New(host, httpMock, nil, nil, nil, cfg)
		sched.SetCNRevocationBreaker(exec.Breaker())
		sched.SetReloginTracker(tracker)

		exec.SetRevocationChecker(func(cred authstore.Credential) bool {
			if prov.IsSessionRevoked(cred) {
				return true
			}
			if sched.IsSessionRevoked(cred) {
				return true
			}
			return false
		})
		exec.SetAuthErrorObserver(func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time) {
			observerCalls.Add(1)
			if cls.Kind == authstore.Auth401SessionRevoked {
				prov.MarkSessionRevoked(cred)
			}
			sched.RecordExternalAuthFailureAsync(ctx, authID, cred, cls, httpStatus, observedAt)
		})
		return
	}

	t.Run("uncommitted_g1_single_12153_persists_after_window", func(t *testing.T) {
		savedCh := make(chan json.RawMessage, 2)
		credG0, rawG0, host, _, prov, sched, exec, execUpstreamCalls, observerCalls := newWiredStack(
			t,
			"uid-single-12153-abort",
			"idx-single-abort",
			120*time.Millisecond,
			func(_ string, raw json.RawMessage) {
				savedCh <- append(json.RawMessage(nil), raw...)
			},
			nil,
			nil,
		)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = sched.Shutdown(shutCtx)
			_ = exec.Shutdown(shutCtx)
		}()

		// 1. PollLogin completes G1 and records RecordWithPrevious(..., G0, G1, t1).
		//    CPA does NOT commit G1 to disk (host.files still holds G0).
		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}
		pollResp, err := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
			Provider: region.ProviderCN,
			State:    startResp.State,
		})
		if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
		}

		// 2. Single in-flight G0 Executor.Execute receives upstream HTTP 401 12153
		//    inside the 120ms window -> observer calls MarkSessionRevoked(G0) and
		//    RecordExternalAuthFailureAsync ONCE.
		reqG0 := pluginapi.ExecutorRequest{
			AuthID:       credG0.FileName(),
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawG0,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		}
		_, err = exec.Execute(context.Background(), reqG0)
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) || abiErr.Code != executor.ErrorCodeTerminalUnauthorized {
			t.Fatalf("first G0 Execute err = %+v, want terminal_unauthorized", err)
		}
		if got := execUpstreamCalls.Load(); got != 1 {
			t.Fatalf("upstream calls after first G0 Execute = %d, want 1", got)
		}
		if got := observerCalls.Load(); got != 1 {
			t.Fatalf("observer calls after first G0 Execute = %d, want 1", got)
		}

		// 3. Immediately inside the 120ms window: AuthSave has NOT written yet AND a
		//    subsequent Executor.Execute for G0 short-circuits with zero upstream calls.
		host.mu.Lock()
		savesInWindow := len(host.saves)
		host.mu.Unlock()
		if savesInWindow != 0 {
			t.Fatalf("AuthSave must not write inside the 120ms commit window, got %d saves", savesInWindow)
		}
		_, err2 := exec.Execute(context.Background(), reqG0)
		var abiErr2 *pluginabi.Error
		if !errors.As(err2, &abiErr2) || abiErr2.Code != executor.ErrorCodeTerminalUnauthorized {
			t.Fatalf("second G0 Execute err = %+v, want terminal_unauthorized short-circuit", err2)
		}
		if got := execUpstreamCalls.Load(); got != 1 {
			t.Fatalf("second G0 Execute must short-circuit with 0 upstream HTTP calls, got %d total", got)
		}
		if got := observerCalls.Load(); got != 1 {
			t.Fatalf("second G0 Execute must not trigger a second observer call, got %d total", got)
		}

		// 4. Wait for the 120ms window + single deferred retry to persist G0.
		select {
		case rawSaved := <-savedCh:
			persisted, handled, parseErr := authstore.Parse(rawSaved, region.ProviderCN)
			if parseErr != nil || !handled {
				t.Fatalf("Parse persisted G0 failed: handled=%v err=%v", handled, parseErr)
			}
			wantFP := credG0.SessionRevocationFingerprint()
			if persisted.RevokedRTFingerprint != wantFP || !persisted.IsRevokedForCurrentRT() {
				t.Fatalf("persisted G0 revoked_rt_fp = %q, want %q", persisted.RevokedRTFingerprint, wantFP)
			}
			if !persisted.Disabled || persisted.DisabledBy != authstore.DisabledBySchedulerAuth {
				t.Fatalf("persisted G0 disabled=%v disabled_by=%q, want true / %q", persisted.Disabled, persisted.DisabledBy, authstore.DisabledBySchedulerAuth)
			}
			if persisted.AccessToken != credG0.AccessToken || persisted.RefreshToken != credG0.RefreshToken {
				t.Fatalf("persisted credential must remain G0, got AT=%q RT=%q", persisted.AccessToken, persisted.RefreshToken)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for deferred single-12153 persistence of uncommitted G0")
		}

		// Confirm exactly one write occurred.
		host.mu.Lock()
		totalSaves := len(host.saves)
		host.mu.Unlock()
		if totalSaves != 1 {
			t.Fatalf("expected exactly 1 AuthSave from single 12153, got %d", totalSaves)
		}
	})

	t.Run("committed_g1_single_12153_never_writes_and_keeps_g1_intact", func(t *testing.T) {
		var execPhase atomic.Bool
		var g1Committed atomic.Bool
		attempt1Entered := make(chan struct{}, 1)
		retryCheckedG1 := make(chan struct{}, 1)
		var trackerRef *authstore.ReloginTracker
		var g0Key string

		credG0, rawG0, host, tracker, prov, sched, exec, _, _ := newWiredStack(
			t,
			"uid-single-12153-commit",
			"idx-single-commit",
			120*time.Millisecond,
			nil,
			func(_ string) {
				if !execPhase.Load() {
					return
				}
				if !g1Committed.Load() {
					select {
					case attempt1Entered <- struct{}{}:
					default:
					}
					return
				}
				// Signal only when the deferred retry executes AuthGet after
				// both G1 commit and 120ms window expiry.
				if trackerRef != nil && !trackerRef.HasNewerRelogin(region.RegionCN, "uid-single-12153-commit", g0Key, time.Now()) {
					select {
					case retryCheckedG1 <- struct{}{}:
					default:
					}
				}
			},
			nil,
		)
		trackerRef = tracker
		g0Key = credG0.GenerationKey()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = sched.Shutdown(shutCtx)
			_ = exec.Shutdown(shutCtx)
		}()

		// 1. PollLogin completes G1.
		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}
		pollResp, err := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
			Provider: region.ProviderCN,
			State:    startResp.State,
		})
		if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
		}
		credG1, handled, parseErr := authstore.Parse(pollResp.Auth.StorageJSON, region.ProviderCN)
		if parseErr != nil || !handled {
			t.Fatalf("Parse PollLogin G1 failed: handled=%v err=%v", handled, parseErr)
		}

		// 2. Single G0 12153 inside the 120ms window; let attempt 1 observe G0 on
		//    disk and enter the deferred wait before CPA writes G1.
		execPhase.Store(true)
		reqG0 := pluginapi.ExecutorRequest{
			AuthID:       credG0.FileName(),
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawG0,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		}
		_, err = exec.Execute(context.Background(), reqG0)
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) || abiErr.Code != executor.ErrorCodeTerminalUnauthorized {
			t.Fatalf("G0 Execute err = %+v, want terminal_unauthorized", err)
		}
		select {
		case <-attempt1Entered:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for async attempt 1 to inspect G0")
		}
		time.Sleep(20 * time.Millisecond)

		// 3. Still inside the 120ms window, simulate CPA committing G1 to disk.
		host.mu.Lock()
		host.files["idx-single-commit"] = append(json.RawMessage(nil), pollResp.Auth.StorageJSON...)
		host.mu.Unlock()
		g1Committed.Store(true)

		// 4. Wait until the deferred retry fires after the 120ms window and reloads G1.
		select {
		case <-retryCheckedG1:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for deferred retry to inspect committed G1 on disk")
		}

		// Drain async goroutine cleanly before inspecting disk state.
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := sched.Quiesce(shutCtx); err != nil {
			t.Fatalf("Quiesce error: %v", err)
		}

		host.mu.Lock()
		totalSaves := len(host.saves)
		rawOnDisk := append(json.RawMessage(nil), host.files["idx-single-commit"]...)
		host.mu.Unlock()
		if totalSaves != 0 {
			t.Fatalf("deferred retry must NOT write after CPA committed G1, got %d saves", totalSaves)
		}
		diskCred, _, _ := authstore.Parse(rawOnDisk, region.ProviderCN)
		if diskCred.Disabled || diskCred.IsRevokedForCurrentRT() ||
			diskCred.AccessToken != credG1.AccessToken || diskCred.RefreshToken != credG1.RefreshToken {
			t.Fatalf("committed G1 on disk must remain intact and enabled, got %+v", diskCred)
		}
	})

	t.Run("cold_cache_transient_g1_then_cpa_rollback_to_g0_persists_single_12153", func(t *testing.T) {
		// Reproduces stock CPA object-store/DB rollback within the 15s window:
		// 1. PollLogin records G1 superseding G0.
		// 2. CPA writes transient local mirror G1 before remote upload.
		// 3. With cold scheduler metadata cache, single in-flight G0 12153
		//    enumerates disk and observes transient G1 (attempt 1 no-ops on
		//    AT/RT mismatch instead of errAbortedByNewerRelogin).
		// 4. Remote upload fails and CPA atomically rolls disk back to G0.
		// 5. After window expiry, the single deferred retry reloads rolled-back
		//    G0 and persists revoked_rt_fp + disabled=true without any second 12153.
		var execPhase atomic.Bool
		var rolledBack atomic.Bool
		attempt1SawTransientG1 := make(chan struct{}, 1)
		releaseAttempt1 := make(chan struct{})
		savedCh := make(chan json.RawMessage, 2)

		credG0, rawG0, host, _, prov, sched, exec, execUpstreamCalls, observerCalls := newWiredStack(
			t,
			"uid-single-12153-rollback",
			"idx-single-rollback",
			120*time.Millisecond,
			func(_ string, raw json.RawMessage) {
				savedCh <- append(json.RawMessage(nil), raw...)
			},
			func(_ string) {
				if !execPhase.Load() || rolledBack.Load() {
					return
				}
				select {
				case attempt1SawTransientG1 <- struct{}{}:
				default:
				}
				<-releaseAttempt1
			},
			nil,
		)
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = sched.Shutdown(shutCtx)
			_ = exec.Shutdown(shutCtx)
		}()

		// 1. PollLogin completes G1 (marks G0 superseded for 120ms).
		startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin error: %v", err)
		}
		pollResp, err := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
			Provider: region.ProviderCN,
			State:    startResp.State,
		})
		if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
		}

		// 2. CPA writes transient local mirror G1 before remote backend upload.
		host.mu.Lock()
		host.files["idx-single-rollback"] = append(json.RawMessage(nil), pollResp.Auth.StorageJSON...)
		host.mu.Unlock()

		// 3. Single in-flight G0 12153 arrives while scheduler cache is cold.
		execPhase.Store(true)
		reqG0 := pluginapi.ExecutorRequest{
			AuthID:       credG0.FileName(),
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawG0,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		}
		_, err = exec.Execute(context.Background(), reqG0)
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) || abiErr.Code != executor.ErrorCodeTerminalUnauthorized {
			t.Fatalf("first G0 Execute err = %+v, want terminal_unauthorized", err)
		}
		if got := execUpstreamCalls.Load(); got != 1 {
			t.Fatalf("upstream calls = %d, want 1", got)
		}
		if got := observerCalls.Load(); got != 1 {
			t.Fatalf("observer calls = %d, want 1", got)
		}

		// Wait until attempt 1 has actually observed transient G1 on disk, then
		// let attempt 1 finish its no-op AT/RT mismatch before rolling back.
		select {
		case <-attempt1SawTransientG1:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for cold-cache attempt 1 to observe transient G1")
		}
		close(releaseAttempt1)
		time.Sleep(15 * time.Millisecond)

		// 4. Simulate CPA remote upload failure restoring G0 atomically on disk
		//    still within the 120ms window.
		host.mu.Lock()
		host.files["idx-single-rollback"] = append(json.RawMessage(nil), rawG0...)
		savesBeforeExpiry := len(host.saves)
		host.mu.Unlock()
		rolledBack.Store(true)
		if savesBeforeExpiry != 0 {
			t.Fatalf("expected 0 saves before window expiry, got %d", savesBeforeExpiry)
		}

		// Confirm a second G0 Execute short-circuits in memory (0 upstream, 0 extra observer).
		_, err2 := exec.Execute(context.Background(), reqG0)
		var abiErr2 *pluginabi.Error
		if !errors.As(err2, &abiErr2) || abiErr2.Code != executor.ErrorCodeTerminalUnauthorized {
			t.Fatalf("second G0 Execute err = %+v, want terminal_unauthorized short-circuit", err2)
		}
		if got := execUpstreamCalls.Load(); got != 1 || observerCalls.Load() != 1 {
			t.Fatalf("second G0 Execute must short-circuit, upstream=%d observer=%d", execUpstreamCalls.Load(), observerCalls.Load())
		}

		// 5. After window expiry, deferred retry reloads rolled-back G0 and
		//    persists revoked_rt_fp + disabled=true from the single 12153.
		select {
		case rawSaved := <-savedCh:
			persisted, handled, parseErr := authstore.Parse(rawSaved, region.ProviderCN)
			if parseErr != nil || !handled {
				t.Fatalf("Parse persisted rolled-back G0 failed: handled=%v err=%v", handled, parseErr)
			}
			wantFP := credG0.SessionRevocationFingerprint()
			if persisted.RevokedRTFingerprint != wantFP || !persisted.IsRevokedForCurrentRT() {
				t.Fatalf("persisted G0 revoked_rt_fp = %q, want %q", persisted.RevokedRTFingerprint, wantFP)
			}
			if !persisted.Disabled || persisted.DisabledBy != authstore.DisabledBySchedulerAuth {
				t.Fatalf("persisted G0 disabled=%v disabled_by=%q, want true / %q", persisted.Disabled, persisted.DisabledBy, authstore.DisabledBySchedulerAuth)
			}
			if persisted.AccessToken != credG0.AccessToken || persisted.RefreshToken != credG0.RefreshToken {
				t.Fatalf("persisted credential must be rolled-back G0, got AT=%q RT=%q", persisted.AccessToken, persisted.RefreshToken)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for deferred retry to persist rolled-back G0 after transient G1")
		}

		host.mu.Lock()
		totalSaves := len(host.saves)
		rawOnDisk := append(json.RawMessage(nil), host.files["idx-single-rollback"]...)
		host.mu.Unlock()
		if totalSaves != 1 {
			t.Fatalf("expected exactly 1 AuthSave after rollback, got %d", totalSaves)
		}
		diskCred, _, _ := authstore.Parse(rawOnDisk, region.ProviderCN)
		if !diskCred.Disabled || !diskCred.IsRevokedForCurrentRT() {
			t.Fatalf("disk G0 must remain persisted as revoked & disabled, got %+v", diskCred)
		}
	})

	t.Run("shutdown_during_pending_deferred_wait_returns_promptly", func(t *testing.T) {
		for _, mode := range []string{"shutdown", "quiesce"} {
			t.Run(mode, func(t *testing.T) {
				attempt1Listed := make(chan struct{}, 1)
				var listPhase atomic.Bool

				credG0, rawG0, host, _, prov, sched, exec, _, _ := newWiredStack(
					t,
					"uid-single-12153-"+mode,
					"idx-single-"+mode,
					10*time.Second,
					nil,
					nil,
					func() {
						if listPhase.Load() {
							select {
							case attempt1Listed <- struct{}{}:
							default:
							}
						}
					},
				)
				defer func() {
					shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_ = sched.Shutdown(shutCtx)
					_ = exec.Shutdown(shutCtx)
				}()

				startResp, err := prov.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
				if err != nil {
					t.Fatalf("StartLogin error: %v", err)
				}
				pollResp, err := prov.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
					Provider: region.ProviderCN,
					State:    startResp.State,
				})
				if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
					t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
				}

				listPhase.Store(true)
				reqG0 := pluginapi.ExecutorRequest{
					AuthID:       credG0.FileName(),
					AuthProvider: region.ProviderCN,
					Model:        "deepseek-v4.1-flash",
					StorageJSON:  rawG0,
					Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
				}
				_, err = exec.Execute(context.Background(), reqG0)
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) || abiErr.Code != executor.ErrorCodeTerminalUnauthorized {
					t.Fatalf("G0 Execute err = %+v, want terminal_unauthorized", err)
				}

				// Wait until attempt 1 has started (and quickly enters the 10s deferred timer).
				select {
				case <-attempt1Listed:
				case <-time.After(time.Second):
					t.Fatal("timed out waiting for async attempt 1 to begin")
				}
				time.Sleep(20 * time.Millisecond)

				stopStart := time.Now()
				stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if mode == "shutdown" {
					err = sched.Shutdown(stopCtx)
				} else {
					err = sched.Quiesce(stopCtx)
				}
				elapsed := time.Since(stopStart)
				if err != nil {
					t.Fatalf("%s during pending 10s deferred wait failed: %v (elapsed=%v)", mode, err, elapsed)
				}
				if elapsed >= time.Second {
					t.Fatalf("%s took %v, want < 1s", mode, elapsed)
				}

				host.mu.Lock()
				saves := len(host.saves)
				host.mu.Unlock()
				if saves != 0 {
					t.Fatalf("expected 0 saves when cancelled during pending wait, got %d", saves)
				}
			})
		}
	})
}
