package oauth

import (
	"context"
	"encoding/json"
	"errors"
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

type stubAuthHost struct {
	entries  []pluginapi.HostAuthFileEntry
	payloads map[string]json.RawMessage
}

func (h *stubAuthHost) AuthList(_ context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	return h.entries, nil
}

func (h *stubAuthHost) AuthGet(_ context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	return pluginapi.HostAuthGetResponse{
		AuthIndex: authIndex,
		JSON:      h.payloads[authIndex],
	}, nil
}

func (h *stubAuthHost) AuthGetRuntime(_ context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error) {
	for _, e := range h.entries {
		if e.AuthIndex == authIndex {
			return e, nil
		}
	}
	return pluginapi.HostAuthFileEntry{}, nil
}

func (h *stubAuthHost) AuthSave(_ context.Context, name string, _ json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	return pluginapi.HostAuthSaveResponse{Name: name}, nil
}

func TestGlobalPostLoginCheckinFallbackIdempotentAndFailureNonFatal(t *testing.T) {
	const (
		globalChat    = "https://global-chat.test"
		globalBilling = "https://global-billing.test"
	)

	t.Run("404_fallback_to_legacy_path_succeeds", func(t *testing.T) {
		cfg := cfgWithGlobalBases(globalChat, globalBilling)
		cfg.PostLoginCheckin = true
		client := &fakeHTTPClient{}
		logger := &fakeLogger{}
		p := New(client, logger, func() config.Config { return cfg })

		var v2Hits, legacyHits atomic.Int32
		client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.Contains(req.URL, "/v2/plugin/auth/state"):
				return jsonResp(200, envOK(map[string]any{"state": "st-fb", "authUrl": "https://login.global"})), nil
			case strings.Contains(req.URL, "/v2/plugin/auth/token"):
				return jsonResp(200, envOK(map[string]any{"accessToken": "at-fb", "refreshToken": "rt-fb", "expiresIn": 3600, "domain": "www.workbuddy.ai"})), nil
			case strings.Contains(req.URL, "/v2/plugin/login/account"):
				return jsonResp(200, envOK(map[string]any{"uid": "gl-fb"})), nil
			case strings.Contains(req.URL, "/overseas/user/register"):
				return jsonResp(200, envOK(map[string]any{"registered": true})), nil
			case strings.Contains(req.URL, "/billing/ide/trial"):
				return jsonResp(200, envCode(14051, "already claimed", nil)), nil
			case strings.HasSuffix(req.URL, "/v2/billing/meter/daily-checkin"):
				v2Hits.Add(1)
				return jsonResp(404, "not found"), nil
			case strings.HasSuffix(req.URL, "/billing/meter/daily-checkin"):
				legacyHits.Add(1)
				return jsonResp(200, envCode(10001, "already checked in today", nil)), nil
			default:
				return jsonResp(404, "unexpected"), nil
			}
		}

		start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderGlobal})
		if err != nil {
			t.Fatalf("StartLogin: %v", err)
		}
		poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderGlobal, State: start.State})
		if err != nil || poll.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", poll.Status, err)
		}
		if v2Hits.Load() != 1 || legacyHits.Load() != 1 {
			t.Fatalf("expected v2=1 then legacy=1 fallback, got v2=%d legacy=%d", v2Hits.Load(), legacyHits.Load())
		}
		logger.mu.Lock()
		defer logger.mu.Unlock()
		foundInfo := false
		for i, lvl := range logger.levels {
			if lvl == "warn" && strings.Contains(logger.logs[i], "checkin") {
				t.Fatalf("already-checked-in must not log warn: %q", logger.logs[i])
			}
			if lvl == "info" && strings.Contains(logger.logs[i], "global post-login checkin already done") {
				foundInfo = true
			}
		}
		if !foundInfo {
			t.Fatalf("expected info log for already-checked-in, got levels=%v logs=%v", logger.levels, logger.logs)
		}
	})

	t.Run("checkin_failure_logs_warn_and_never_fails_login", func(t *testing.T) {
		cfg := cfgWithGlobalBases(globalChat, globalBilling)
		cfg.PostLoginCheckin = true
		client := &fakeHTTPClient{}
		logger := &fakeLogger{}
		p := New(client, logger, func() config.Config { return cfg })

		client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			switch {
			case strings.Contains(req.URL, "/v2/plugin/auth/state"):
				return jsonResp(200, envOK(map[string]any{"state": "st-fail", "authUrl": "https://login.global"})), nil
			case strings.Contains(req.URL, "/v2/plugin/auth/token"):
				return jsonResp(200, envOK(map[string]any{"accessToken": "at-fail", "refreshToken": "rt-fail", "expiresIn": 3600, "domain": "www.workbuddy.ai"})), nil
			case strings.Contains(req.URL, "/v2/plugin/login/account"):
				return jsonResp(200, envOK(map[string]any{"uid": "gl-fail"})), nil
			case strings.Contains(req.URL, "/overseas/user/register"):
				return jsonResp(200, envOK(map[string]any{"registered": true})), nil
			case strings.Contains(req.URL, "/billing/ide/trial"):
				return jsonResp(200, envOK(map[string]any{"ok": true})), nil
			case strings.Contains(req.URL, "/daily-checkin"):
				return jsonResp(500, "internal error"), nil
			default:
				return jsonResp(404, "unexpected"), nil
			}
		}

		start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderGlobal})
		poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderGlobal, State: start.State})
		if err != nil || poll.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("checkin failure must not fail login: status=%q err=%v", poll.Status, err)
		}
		logger.mu.Lock()
		defer logger.mu.Unlock()
		foundWarn := false
		for i, lvl := range logger.levels {
			if lvl == "warn" && strings.Contains(logger.logs[i], "global post-login checkin failed") {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected warn log on checkin failure, got levels=%v logs=%v", logger.levels, logger.logs)
		}
	})
}

func TestMarkSessionRevokedAndRevocationObserver(t *testing.T) {
	var httpCalls atomic.Int32
	client := &fakeHTTPClient{
		handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			httpCalls.Add(1)
			return jsonResp(http.StatusUnauthorized, `{"code":12153,"msg":"Offline user session not found"}`), nil
		},
	}
	p := New(client, &fakeLogger{}, config.Default)

	cred1 := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-mark-1",
		AccessToken:  "at-mark-1",
		RefreshToken: "rt-mark-1",
	}
	if p.IsSessionRevoked(cred1) {
		t.Fatal("fresh credential must not be revoked")
	}
	p.MarkSessionRevoked(cred1)
	if !p.IsSessionRevoked(cred1) {
		t.Fatal("MarkSessionRevoked must immediately mark cred revoked in memory")
	}
	if _, err := p.RefreshCredential(context.Background(), cred1); !errors.Is(err, ErrSessionDead) {
		t.Fatalf("RefreshCredential after MarkSessionRevoked err = %v, want ErrSessionDead", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls after MarkSessionRevoked, got %d", httpCalls.Load())
	}

	// Verify revocationObserver fires on refreshOnce confirmed 12153.
	var observedAuthID string
	var observedKind authstore.Auth401Kind
	var observedStatus int
	var observedAt time.Time
	var obsCalls atomic.Int32
	p.SetRevocationObserver(func(_ context.Context, authID string, _ authstore.Credential, cls authstore.Auth401Classification, httpStatus int, at time.Time) {
		obsCalls.Add(1)
		observedAuthID = authID
		observedKind = cls.Kind
		observedStatus = httpStatus
		observedAt = at
	})

	cred2 := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-obs-2",
		AccessToken:  "at-obs-2",
		RefreshToken: "rt-obs-2",
	}
	rawCred2, _ := authstore.Marshal(cred2)
	_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthID:       cred2.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCred2,
	})
	if err == nil {
		t.Fatal("expected RefreshAuth error on 12153")
	}
	if obsCalls.Load() != 1 || observedAuthID != cred2.FileName() || observedKind != authstore.Auth401SessionRevoked || observedStatus != http.StatusUnauthorized || observedAt.IsZero() {
		t.Fatalf("unexpected observer invocation: calls=%d authID=%q kind=%q status=%d observedAt=%v", obsCalls.Load(), observedAuthID, observedKind, observedStatus, observedAt)
	}

	// WithSuppressRevocationObserver must suppress observer notification.
	cred3 := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-obs-3",
		AccessToken:  "at-obs-3",
		RefreshToken: "rt-obs-3",
	}
	_, err = p.RefreshCredential(WithSuppressRevocationObserver(context.Background()), cred3)
	if !errors.Is(err, ErrSessionDead) {
		t.Fatalf("expected ErrSessionDead, got %v", err)
	}
	if obsCalls.Load() != 1 {
		t.Fatalf("WithSuppressRevocationObserver should suppress observer, calls=%d", obsCalls.Load())
	}
}

func TestPollLoginClearAutoDisabledVsManualDisable(t *testing.T) {
	runLogin := func(t *testing.T, existingCred authstore.Credential) pluginapi.AuthData {
		t.Helper()
		cfg := config.Default()
		cfg.PostLoginCheckin = false

		existingRaw, err := authstore.Marshal(existingCred)
		if err != nil {
			t.Fatalf("marshal existing: %v", err)
		}
		ah := &stubAuthHost{
			entries: []pluginapi.HostAuthFileEntry{
				{
					ID:        existingCred.FileName(),
					AuthIndex: "idx-existing",
					Name:      existingCred.FileName(),
					Provider:  region.ProviderCN,
					Type:      region.ProviderCN,
					Disabled:  existingCred.Disabled,
				},
			},
			payloads: map[string]json.RawMessage{
				"idx-existing": existingRaw,
			},
		}

		client := &fakeHTTPClient{
			handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return jsonResp(200, envOK(map[string]any{"state": "st-relogin", "authUrl": "https://login.cn"})), nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return jsonResp(200, envOK(map[string]any{
						"accessToken":  "at-new-relogin",
						"refreshToken": "rt-new-relogin",
						"expiresIn":    7200,
						"domain":       "www.codebuddy.cn",
					})), nil
				case strings.Contains(req.URL, "/v2/plugin/login/account"):
					return jsonResp(200, envOK(map[string]any{"uid": existingCred.UID, "nickname": "Alice"})), nil
				default:
					return jsonResp(404, "unexpected"), nil
				}
			},
		}

		p := New(client, &fakeLogger{}, func() config.Config { return cfg })
		p.SetAuthHost(ah)
		p.SetClock(func() time.Time { return time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC) })

		start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
		if err != nil {
			t.Fatalf("StartLogin: %v", err)
		}
		poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
		if err != nil || poll.Status != pluginapi.AuthLoginStatusSuccess {
			t.Fatalf("PollLogin failed: status=%q err=%v", poll.Status, err)
		}
		return poll.Auth
	}

	t.Run("scheduler_auth_auto_disabled_sets_ClearAutoDisabled", func(t *testing.T) {
		existing := authstore.Credential{
			Type:           region.ProviderCN,
			Realm:          string(region.RegionCN),
			UID:            "uid-relogin-auto",
			AccessToken:    "at-old",
			RefreshToken:   "rt-old",
			Disabled:       true,
			DisabledBy:     authstore.DisabledBySchedulerAuth,
			DisabledReason: "auto-disabled after 1 auth failures (kind=session_dead code=12153 status=401)",
		}
		ad := runLogin(t, existing)
		if ad.Disabled {
			t.Fatal("AuthData.Disabled must be false")
		}
		v, ok := ad.Metadata["disabled"]
		if !ok || v != false {
			t.Fatalf("Metadata[disabled] = (%v, %v), want (false, true) so CPA MergeExistingAuthMetadata re-enables account", v, ok)
		}
		if ad.Metadata["disabled_by"] != "" || ad.Metadata["disabled_reason"] != "" {
			t.Fatalf("disabled_by/disabled_reason must be explicitly cleared: %+v", ad.Metadata)
		}
	})

	t.Run("user_manual_disable_preserves_ClearAutoDisabled_false", func(t *testing.T) {
		existing := authstore.Credential{
			Type:           region.ProviderCN,
			Realm:          string(region.RegionCN),
			UID:            "uid-relogin-manual",
			AccessToken:    "at-old",
			RefreshToken:   "rt-old",
			Disabled:       true,
			DisabledBy:     "user",
			DisabledReason: "manually paused",
		}
		ad := runLogin(t, existing)
		if _, exists := ad.Metadata["disabled"]; exists {
			t.Fatalf("Metadata[disabled] must be omitted for manually disabled account so CPA preserves manual disable: %+v", ad.Metadata)
		}
		if _, exists := ad.Metadata["disabled_by"]; exists {
			t.Fatalf("Metadata[disabled_by] must be omitted for manually disabled account: %+v", ad.Metadata)
		}
	})
}
