package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type captureOAuthLogEntry struct {
	level  string
	msg    string
	fields map[string]any
}

type captureOAuthLogger struct {
	mu      sync.Mutex
	entries []captureOAuthLogEntry
}

func (l *captureOAuthLogger) Log(_ context.Context, level, msg string, fields map[string]any) {
	cp := make(map[string]any, len(fields))
	for k, v := range fields {
		cp[k] = v
	}
	l.mu.Lock()
	l.entries = append(l.entries, captureOAuthLogEntry{level: level, msg: msg, fields: cp})
	l.mu.Unlock()
}

func makeOAuthTestJWT(t *testing.T, exp int64) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	raw, _ := json.Marshal(map[string]any{"sub": "wb-user", "exp": exp})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return hdr + "." + payload + ".sig"
}

func TestRefreshExpiryAndRefreshExpiresAtClearing(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	jwtExp := now.Add(6 * time.Hour).Unix()
	jwtAT := makeOAuthTestJWT(t, jwtExp)

	// Case 1: New opaque AT + missing expiresIn -> MUST clear old ExpiresAt to 0;
	//         New RT + missing refreshExpiresIn -> MUST clear old RefreshExpiresAt to 0;
	//         Manual Disabled MUST remain true.
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "opaque-new-at",
			"refreshToken": "new-rt-2",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	cred := makeCred(t, region.ProviderCN, "old-rt-1")
	cred.AccessToken = "old-at-1"
	cred.ExpiresAt = now.Add(24 * time.Hour).Unix()
	cred.RefreshExpiresAt = now.Add(30 * 24 * time.Hour).Unix()
	cred.Disabled = true
	cred.DisabledBy = "" // manual disable

	updated, err := p.RefreshCredential(context.Background(), cred)
	if err != nil {
		t.Fatalf("RefreshCredential error: %v", err)
	}
	if updated.ExpiresAt != 0 {
		t.Fatalf("new opaque AT without expiresIn inherited old ExpiresAt=%d, want 0", updated.ExpiresAt)
	}
	if updated.RefreshExpiresAt != 0 {
		t.Fatalf("new RT without refreshExpiresIn kept old RefreshExpiresAt=%d, want 0", updated.RefreshExpiresAt)
	}
	if !updated.Disabled {
		t.Fatal("manual Disabled must NOT be cleared on refresh success")
	}

	// Case 2: New JWT AT + missing expiresIn + valid refreshExpiresIn -> ExpiresAt from JWT, RefreshExpiresAt set.
	client2 := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"accessToken":      jwtAT,
			"refreshToken":     "new-rt-3",
			"refreshExpiresIn": 86400,
		})), nil
	}}
	p2 := newTestProvider(client2, config.Default(), &now)
	updated2, err := p2.RefreshCredential(context.Background(), cred)
	if err != nil {
		t.Fatalf("RefreshCredential(jwt) error: %v", err)
	}
	if updated2.ExpiresAt != jwtExp {
		t.Fatalf("JWT fallback ExpiresAt = %d, want %d", updated2.ExpiresAt, jwtExp)
	}
	if updated2.RefreshExpiresAt != now.Add(86400*time.Second).Unix() {
		t.Fatalf("RefreshExpiresAt = %d, want %d", updated2.RefreshExpiresAt, now.Add(86400*time.Second).Unix())
	}

	// Case 3: Identical AT returned without expiresIn -> allowed to retain old ExpiresAt.
	client3 := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "old-at-1",
			"refreshToken": "old-rt-1",
		})), nil
	}}
	p3 := newTestProvider(client3, config.Default(), &now)
	updated3, err := p3.RefreshCredential(context.Background(), cred)
	if err != nil {
		t.Fatalf("RefreshCredential(same AT) error: %v", err)
	}
	if updated3.ExpiresAt != cred.ExpiresAt {
		t.Fatalf("same AT ExpiresAt = %d, want preserved %d", updated3.ExpiresAt, cred.ExpiresAt)
	}
}

func TestRefreshCommitGapReuseWindowAndRace(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls.Add(1)
		if req.Headers.Get("X-Refresh-Token") != "rt-gen-1" {
			return jsonResp(401, envCode(12153, "Offline user session not found", nil)), nil
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "at-gen-2",
			"refreshToken": "rt-gen-2",
			"expiresIn":    7200,
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred1 := makeCred(t, region.ProviderCN, "rt-gen-1")
	cred1.UID = "uid-commit-gap"

	// Caller A refreshes RT1 -> RT2.
	gotA, err := p.RefreshCredential(context.Background(), cred1)
	if err != nil {
		t.Fatalf("caller A error: %v", err)
	}
	if gotA.RefreshToken != "rt-gen-2" || gotA.AccessToken != "at-gen-2" {
		t.Fatalf("caller A unexpected cred: %+v", gotA)
	}

	// Host has not yet persisted RT2; Caller B (and concurrent callers) arrive with stale RT1 within reuse window.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gotB, errB := p.RefreshCredential(context.Background(), cred1)
			if errB != nil {
				errs <- errB
				return
			}
			if gotB.RefreshToken != "rt-gen-2" || gotB.AccessToken != "at-gen-2" {
				errs <- errors.New("stale or mismatched cred returned from reuse window")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("reuse window caller failed: %v", e)
	}

	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream HTTP refresh call across commit-gap callers, got %d", calls.Load())
	}
}

func TestRefreshUncertainTimeoutAnd5xxProtection(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var calls atomic.Int32

	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls.Add(1)
		return pluginapi.HTTPResponse{}, context.DeadlineExceeded
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred := makeCred(t, region.ProviderCN, "rt-timeout-1")
	cred.UID = "uid-timeout"

	// Pre-send cancelled ctx must NOT trigger uncertain cooldown or HTTP send.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.RefreshCredential(cancelledCtx, cred); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-send cancelled ctx err = %v, want context.Canceled", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("pre-send cancelled ctx must make 0 HTTP calls, got %d", calls.Load())
	}

	// First real call times out after sending -> ErrRefreshUncertain, RefreshAuth maps to 503 non-401.
	_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, cred),
	})
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusServiceUnavailable || abiErr.Code != ErrorCodeUpstreamTemporary || !abiErr.Retryable {
		t.Fatalf("timeout RefreshAuth err = %+v, want 503 upstream_temporary", err)
	}
	lowerMsg := strings.ToLower(abiErr.Message)
	for _, forbidden := range []string{"401", "unauthorized", "revoked", "invalid_grant", "refresh_outcome_unknown"} {
		if strings.Contains(lowerMsg, forbidden) {
			t.Fatalf("uncertain 503 message %q must not contain terminal token %q", abiErr.Message, forbidden)
		}
	}

	// Second call with SAME RT1 within 60s cooldown must be blocked without sending HTTP!
	_, err2 := p.RefreshCredential(context.Background(), cred)
	if !errors.Is(err2, ErrRefreshUncertain) {
		t.Fatalf("second call during uncertain cooldown err = %v, want ErrRefreshUncertain", err2)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 total HTTP refresh call (no replay during uncertain cooldown), got %d", calls.Load())
	}
}

func TestRefreshSessionRevokedGuardAndReloginRecovery(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var calls atomic.Int32

	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls.Add(1)
		if req.Headers.Get("X-Refresh-Token") == "rt-dead-1" {
			return jsonResp(401, envCode(12153, "Offline user session not found", nil)), nil
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "at-relogin-2",
			"refreshToken": "rt-relogin-3",
			"expiresIn":    3600,
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	deadCred := makeCred(t, region.ProviderCN, "rt-dead-1")
	deadCred.UID = "uid-dead-guard"

	// 1. First call confirms 12153 -> 401 authentication_error CredentialScoped: true.
	_, err1 := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, deadCred),
	})
	var abiErr *pluginabi.Error
	if !errors.As(err1, &abiErr) || abiErr.HTTPStatus != http.StatusUnauthorized || abiErr.Code != "authentication_error" || !abiErr.CredentialScoped {
		t.Fatalf("12153 RefreshAuth err = %+v, want 401 authentication_error CredentialScoped", err1)
	}

	// 2. Subsequent call with SAME rt-dead-1 short-circuits with 0 additional HTTP calls.
	_, err2 := p.RefreshCredential(context.Background(), deadCred)
	if !errors.Is(err2, ErrSessionDead) {
		t.Fatalf("repeat dead RT err = %v, want ErrSessionDead", err2)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call (short-circuited dead RT), got %d", calls.Load())
	}

	// 3. Re-login supplies new RT2 -> guard clears automatically and refresh succeeds.
	relogged := deadCred.Clone()
	relogged.RefreshToken = "rt-relogin-2"
	got, err3 := p.RefreshCredential(context.Background(), relogged)
	if err3 != nil {
		t.Fatalf("relogin RT refresh failed: %v", err3)
	}
	if got.AccessToken != "at-relogin-2" || got.RefreshToken != "rt-relogin-3" {
		t.Fatalf("unexpected relogin cred: %+v", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 total HTTP calls after relogin, got %d", calls.Load())
	}
}

func TestRefreshErrorMappingAndZeroSecretLeakage(t *testing.T) {
	const secretAT = "SYNTHETIC_SECRET_AT_9981"
	const secretRT = "SYNTHETIC_SECRET_RT_9982"

	allowedKeys := map[string]bool{
		"http_status": true, "upstream_code": true, "auth_error_kind": true,
		"challenge_kind": true, "body_len": true, "target_host": true,
		"endpoint_path": true, "region": true, "cn_profile": true,
		"uid_masked": true, "rt_fp12": true, "at_fp12": true,
	}

	cases := []struct {
		name           string
		resp           pluginapi.HTTPResponse
		wantHTTPStatus int
		wantCode       string
		wantCredScoped bool
		forbid401Words bool
	}{
		{
			name: "html_with_revoked_challenge",
			resp: pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers: http.Header{
					"Content-Type":     []string{"text/html"},
					"WWW-Authenticate": []string{`Bearer error="invalid_token", error_description="Session has been revoked ` + secretRT + `"`},
				},
				Body: []byte(`<html>openresty ` + secretAT + `</html>`),
			},
			wantHTTPStatus: http.StatusUnauthorized,
			wantCode:       "authentication_error",
			wantCredScoped: true,
		},
		{
			name: "bare_gateway_html_401",
			resp: pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers:    http.Header{"Content-Type": []string{"text/html"}},
				Body:       []byte(`<html><title>401</title><center>openresty ` + secretAT + ` ` + secretRT + `</center></html>`),
			},
			wantHTTPStatus: http.StatusServiceUnavailable,
			wantCode:       ErrorCodeUpstreamTemporary,
			wantCredScoped: false,
			forbid401Words: true,
		},
		{
			name: "bare_json_401_no_revocation",
			resp: pluginapi.HTTPResponse{
				StatusCode: http.StatusUnauthorized,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				Body:       []byte(`{"code":401,"msg":"bad edge ` + secretAT + ` ` + secretRT + `"}`),
			},
			wantHTTPStatus: http.StatusServiceUnavailable,
			wantCode:       ErrorCodeUpstreamTemporary,
			wantCredScoped: false,
			forbid401Words: true,
		},
		{
			name: "upstream_502_uncertain",
			resp: pluginapi.HTTPResponse{
				StatusCode: http.StatusBadGateway,
				Body:       []byte(`502 bad gateway ` + secretAT + ` ` + secretRT),
			},
			wantHTTPStatus: http.StatusServiceUnavailable,
			wantCode:       ErrorCodeUpstreamTemporary,
			wantCredScoped: false,
			forbid401Words: true,
		},
		{
			name: "rate_limit_429",
			resp: pluginapi.HTTPResponse{
				StatusCode: http.StatusTooManyRequests,
				Headers:    http.Header{"Retry-After": []string{"30"}},
				Body:       []byte(`{"code":42900,"msg":"slow down ` + secretAT + ` ` + secretRT + `"}`),
			},
			wantHTTPStatus: http.StatusTooManyRequests,
			wantCode:       pluginabi.ErrorCodeTransientRateLimit,
			wantCredScoped: false,
		},
	}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logger := &captureOAuthLogger{}
			client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return tc.resp, nil
			}}
			cfg := config.Default()
			p := New(client, logger, func() config.Config { return cfg })
			p.SetClock(func() time.Time { return now })

			cred := authstore.Credential{
				Type:         region.ProviderCN,
				Realm:        string(region.RegionCN),
				AccessToken:  secretAT,
				RefreshToken: secretRT,
				UID:          "u998",
				CNProfile:    region.CNProfileDesktop,
			}
			_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
				AuthProvider: region.ProviderCN,
				StorageJSON:  marshalCred(t, cred),
			})
			var abiErr *pluginabi.Error
			if !errors.As(err, &abiErr) {
				t.Fatalf("expected *pluginabi.Error, got %T: %v", err, err)
			}
			if abiErr.HTTPStatus != tc.wantHTTPStatus || abiErr.Code != tc.wantCode || abiErr.CredentialScoped != tc.wantCredScoped {
				t.Fatalf("abiErr = %+v, want status=%d code=%q credScoped=%v", abiErr, tc.wantHTTPStatus, tc.wantCode, tc.wantCredScoped)
			}
			if strings.Contains(abiErr.Message, secretAT) || strings.Contains(abiErr.Message, secretRT) {
				t.Fatalf("abiErr.Message leaked secret: %q", abiErr.Message)
			}
			if tc.forbid401Words {
				lower := strings.ToLower(abiErr.Message)
				for _, bad := range []string{"401", "unauthorized", "revoked", "invalid_grant", "refresh_outcome_unknown"} {
					if strings.Contains(lower, bad) {
						t.Fatalf("503 message %q contains terminal trigger %q", abiErr.Message, bad)
					}
				}
			}
			for _, entry := range logger.entries {
				raw, _ := json.Marshal(entry.fields)
				if strings.Contains(string(raw), secretAT) || strings.Contains(string(raw), secretRT) || strings.Contains(string(raw), `"u998"`) {
					t.Fatalf("log leaked secret or raw UID: %s", string(raw))
				}
				for k := range entry.fields {
					if !allowedKeys[k] {
						t.Fatalf("non-whitelist log field %q in %+v", k, entry.fields)
					}
				}
			}
		})
	}
}

func TestOAuthCNProfileLoginFreezeCredentialBindingAndGlobalFreeze(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// 1. StartLogin under desktop -> switch global cfg back to legacy mid-login ->
	//    PollLogin & fetchAccount MUST still use frozen desktop profile (www.workbuddy.cn)
	//    and persist cn_profile="desktop".
	var cfgMu sync.Mutex
	curCfg := config.Default()
	curCfg.CNProfile = region.CNProfileDesktop
	curCfg.PostLoginCheckin = true

	var seenReqs []pluginapi.HTTPRequest
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		seenReqs = append(seenReqs, req)
		switch {
		case strings.Contains(req.URL, "/v2/plugin/auth/state"):
			return jsonResp(200, envOK(map[string]any{
				"state":   "st-desktop-1",
				"authUrl": "https://www.workbuddy.cn/login?state=st-desktop-1",
			})), nil
		case strings.Contains(req.URL, "/v2/plugin/auth/token/refresh"):
			return jsonResp(200, envOK(map[string]any{
				"accessToken":      "desk-at-2",
				"refreshToken":     "desk-rt-2",
				"expiresIn":        3600,
				"refreshExpiresIn": 604800,
			})), nil
		case strings.Contains(req.URL, "/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{
				"accessToken":      "desk-at-1",
				"refreshToken":     "desk-rt-1",
				"expiresIn":        3600,
				"refreshExpiresIn": 604800,
				"domain":           "www.workbuddy.cn",
				"uid":              "uid-desk-login",
			})), nil
		case strings.Contains(req.URL, "/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{
				"uid":      "uid-desk-login",
				"nickname": "DeskUser",
				"domain":   "www.workbuddy.cn",
			})), nil
		case strings.Contains(req.URL, "/v2/billing/meter/daily-checkin"):
			return jsonResp(200, envOK(map[string]any{"ok": true})), nil
		default:
			return jsonResp(404, nil), nil
		}
	}}

	p := New(client, nil, func() config.Config {
		cfgMu.Lock()
		defer cfgMu.Unlock()
		return curCfg
	})
	p.SetClock(func() time.Time { return now })

	startResp, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin(desktop) error: %v", err)
	}
	if startResp.Metadata["cn_profile"] != region.CNProfileDesktop {
		t.Fatalf("StartLogin metadata cn_profile = %v, want desktop", startResp.Metadata["cn_profile"])
	}
	if len(seenReqs) != 1 || seenReqs[0].URL != "https://www.workbuddy.cn/v2/plugin/auth/state?platform=workbuddy" {
		t.Fatalf("StartLogin(desktop) URL = %q", seenReqs[0].URL)
	}

	// Mutate global config to legacy BEFORE PollLogin!
	cfgMu.Lock()
	curCfg.CNProfile = region.CNProfileLegacy
	cfgMu.Unlock()

	pollResp, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    startResp.State,
		Metadata: startResp.Metadata,
	})
	if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("PollLogin(desktop) err=%v status=%v msg=%q", err, pollResp.Status, pollResp.Message)
	}
	for _, r := range seenReqs {
		if !strings.HasPrefix(r.URL, "https://www.workbuddy.cn/") {
			t.Fatalf("frozen desktop login leaked request to non-workbuddy.cn URL: %s", r.URL)
		}
	}
	parsed, handled, err := authstore.Parse(pollResp.Auth.StorageJSON, region.ProviderCN)
	if err != nil || !handled || parsed.CNProfile != region.CNProfileDesktop || parsed.RefreshExpiresAt == 0 {
		t.Fatalf("persisted desktop credential mismatch: handled=%v err=%v cred=%+v", handled, err, parsed)
	}

	// 2. RefreshCredential on desktop-bound cred while global config is legacy MUST STILL go to www.workbuddy.cn with body "{}"!
	seenReqs = nil
	_, err = p.RefreshCredential(context.Background(), parsed)
	if err != nil {
		t.Fatalf("RefreshCredential(desktop under legacy cfg) error: %v", err)
	}
	if len(seenReqs) != 1 || seenReqs[0].URL != "https://www.workbuddy.cn/v2/plugin/auth/token/refresh" {
		t.Fatalf("desktop-bound refresh drifted to wrong host: %+v", seenReqs)
	}
	if string(seenReqs[0].Body) != "{}" {
		t.Fatalf("desktop refresh body = %q, want {}", string(seenReqs[0].Body))
	}
	if seenReqs[0].Headers.Get("Authorization") != "" || seenReqs[0].Headers.Get("X-User-Id") != "" {
		t.Fatalf("desktop refresh must not send Authorization/X-User-Id: %v", seenReqs[0].Headers)
	}

	// 3. cli-linux StartLogin appends version=2.191.3 to AuthURL.
	seenReqs = nil
	cfgMu.Lock()
	curCfg.CNProfile = region.CNProfileCLILinux
	cfgMu.Unlock()
	cliStart, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin(cli-linux) error: %v", err)
	}
	u, err := url.Parse(cliStart.URL)
	if err != nil || u.Query().Get("version") != "2.191.3" {
		t.Fatalf("cli-linux AuthURL = %q, want version=2.191.3", cliStart.URL)
	}
	if seenReqs[0].URL != "https://copilot.tencent.com/v2/plugin/auth/state?platform=CLI" {
		t.Fatalf("cli-linux state URL = %q", seenReqs[0].URL)
	}

	// 4. Global refresh remains frozen on www.workbuddy.ai with nil body even when cfg.CNProfile == desktop.
	seenReqs = nil
	cfgMu.Lock()
	curCfg.CNProfile = region.CNProfileDesktop
	cfgMu.Unlock()
	glCred := makeCred(t, region.ProviderGlobal, "gl-rt-1")
	glCred.UID = "uid-gl-freeze"
	_, err = p.RefreshCredential(context.Background(), glCred)
	if err != nil {
		t.Fatalf("Global RefreshCredential error: %v", err)
	}
	if len(seenReqs) != 1 || seenReqs[0].URL != "https://www.workbuddy.ai/v2/plugin/auth/token/refresh" {
		t.Fatalf("Global refresh URL drifted: %+v", seenReqs)
	}
	if seenReqs[0].Body != nil {
		t.Fatalf("Global refresh body = %q, want nil", string(seenReqs[0].Body))
	}
}
