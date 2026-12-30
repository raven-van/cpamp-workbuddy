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

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// fakeHTTPClient routes requests to a handler and records them.
type fakeHTTPClient struct {
	mu       sync.Mutex
	reqs     []pluginapi.HTTPRequest
	handler  func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
	failures []error
}

func (f *fakeHTTPClient) HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	h := f.handler
	f.mu.Unlock()
	return h(ctx, req)
}

func (f *fakeHTTPClient) HTTPDoStream(context.Context, pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	return nil, errors.New("not implemented in fake")
}

func (f *fakeHTTPClient) recorded() []pluginapi.HTTPRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]pluginapi.HTTPRequest, len(f.reqs))
	copy(out, f.reqs)
	return out
}

type fakeLogger struct {
	mu     sync.Mutex
	logs   []string
	levels []string
}

func (l *fakeLogger) Log(_ context.Context, level, message string, _ map[string]any) {
	l.mu.Lock()
	l.logs = append(l.logs, message)
	l.levels = append(l.levels, level)
	l.mu.Unlock()
}

func jsonResp(status int, body any) pluginapi.HTTPResponse {
	var raw []byte
	switch b := body.(type) {
	case string:
		raw = []byte(b)
	case []byte:
		raw = b
	default:
		raw, _ = json.Marshal(b)
	}
	return pluginapi.HTTPResponse{StatusCode: status, Headers: http.Header{}, Body: raw}
}

func envOK(data any) map[string]any {
	raw, _ := json.Marshal(data)
	return map[string]any{"code": 0, "msg": "ok", "data": json.RawMessage(raw)}
}

func envCode(code int, msg string, data any) map[string]any {
	m := map[string]any{"code": code, "msg": msg}
	if data != nil {
		raw, _ := json.Marshal(data)
		m["data"] = json.RawMessage(raw)
	}
	return m
}

func cfgWithGlobalBases(chatBase, billingBase string) config.Config {
	cfg := config.Default()
	cfg.GlobalChatBase = chatBase
	cfg.GlobalBillingBase = billingBase
	cfg.PostLoginCheckin = true
	return cfg
}

func newTestProvider(client hostclient.HTTPClient, cfg config.Config, now *time.Time) *Provider {
	p := New(client, &fakeLogger{}, func() config.Config { return cfg })
	if now != nil {
		fixed := *now
		p.SetClock(func() time.Time { return fixed })
	}
	return p
}

// ---------------------------------------------------------------------------
// Constructor / metadata
// ---------------------------------------------------------------------------

func TestProviderMetadata(t *testing.T) {
	p := New(nil, nil, nil)
	if got := p.Identifier(); got != region.ProviderCN {
		t.Fatalf("Identifier() = %q, want %q", got, region.ProviderCN)
	}
	if got := p.Identifiers(); len(got) != 2 || got[0] != region.ProviderCN || got[1] != region.ProviderGlobal {
		t.Fatalf("Identifiers() = %v", got)
	}
	if got := p.CredentialProviders(); len(got) != 2 || got[0] != region.ProviderCN || got[1] != region.ProviderGlobal {
		t.Fatalf("CredentialProviders() = %v", got)
	}
	entries := p.AuthEntries()
	if len(entries) != 2 {
		t.Fatalf("AuthEntries() len = %d", len(entries))
	}
	if entries[0].Identifier != region.ProviderCN || entries[0].Name != "WorkBuddy CN" {
		t.Fatalf("entry[0] = %+v", entries[0])
	}
	if entries[1].Identifier != region.ProviderGlobal || entries[1].Name != "WorkBuddy Global" {
		t.Fatalf("entry[1] = %+v", entries[1])
	}
	// Compile-time interface assertions.
	var _ pluginapi.AuthProvider = p
	var _ pluginapi.MultiAuthProvider = p
	var _ pluginapi.AuthProviderEntries = p
	var _ interface{ CredentialProviders() []string } = p
}

// ---------------------------------------------------------------------------
// StartLogin
// ---------------------------------------------------------------------------

func TestStartLoginCN(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if req.Method != http.MethodPost {
			t.Errorf("method = %s", req.Method)
		}
		if !strings.HasSuffix(req.URL, "/v2/plugin/auth/state?platform=CLI") {
			t.Errorf("url = %s", req.URL)
		}
		if string(req.Body) != "{}" {
			t.Errorf("body = %q", req.Body)
		}
		if req.Headers.Get("User-Agent") == "" || req.Headers.Get("Origin") == "" {
			t.Errorf("missing login headers: %v", req.Headers)
		}
		return jsonResp(200, envOK(map[string]any{
			"state":   "abc_123.xyz",
			"authUrl": "https://login.example/auth?state=abc_123.xyz",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	resp, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if resp.Provider != region.ProviderCN {
		t.Errorf("provider = %q", resp.Provider)
	}
	if resp.State != "abc_123.xyz" {
		t.Errorf("state = %q", resp.State)
	}
	if resp.URL == "" {
		t.Errorf("url empty")
	}
	if !resp.ExpiresAt.Equal(now.Add(15 * time.Minute)) {
		t.Errorf("expiresAt = %v", resp.ExpiresAt)
	}
	if got := resp.Metadata["upstream_state"]; got != "abc_123.123" && got != "abc_123.xyz" {
		t.Errorf("metadata upstream_state = %v", got)
	}
	if got := resp.Metadata["provider"]; got != region.ProviderCN {
		t.Errorf("metadata provider = %v", got)
	}
	if got := resp.Metadata["region"]; got != "cn" {
		t.Errorf("metadata region = %v", got)
	}
	if got, ok := resp.Metadata["expires_at"].(int64); !ok || got != now.Add(15*time.Minute).Unix() {
		t.Errorf("metadata expires_at = %v", resp.Metadata["expires_at"])
	}
}

func TestStartLoginUnsafeStateSanitized(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	unsafeState := "bad state/with..slashes&chars"
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"state":   unsafeState,
			"authUrl": "https://login.example/auth",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	resp, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if resp.State == unsafeState {
		t.Fatalf("unsafe state returned unchanged: %q", resp.State)
	}
	if !validOAuthState(resp.State) {
		t.Fatalf("sanitized state %q fails CPA ValidateOAuthState", resp.State)
	}
	if !strings.HasPrefix(resp.State, "wb-") {
		t.Errorf("sanitized state %q missing wb- prefix", resp.State)
	}
	if got := resp.Metadata["upstream_state"]; got != unsafeState {
		t.Errorf("metadata upstream_state = %v, want %q", got, unsafeState)
	}

	// Polling with the sanitized state must forward the original upstream state.
	var polledState string
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, "/v2/plugin/auth/token") {
			idx := strings.Index(req.URL, "state=")
			polledState = req.URL[idx+len("state="):]
			return jsonResp(200, envCode(40001, "not yet", nil)), nil
		}
		return jsonResp(500, "unexpected"), nil
	}
	if _, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    resp.State,
	}); err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if !strings.Contains(polledState, "bad") {
		t.Errorf("polled state = %q, expected upstream state forwarded", polledState)
	}
}

func TestStartLoginGlobalPreservesRegionMetadata(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"state":   "global_state_1",
			"authUrl": "https://login.workbuddy.ai/auth",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	resp, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{
		Provider: region.ProviderGlobal,
		Metadata: map[string]any{"country_region": "US", "region": "US"},
	})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if resp.Provider != region.ProviderGlobal {
		t.Errorf("provider = %q", resp.Provider)
	}
	if got := resp.Metadata["country_region"]; got != "US" {
		t.Errorf("country_region = %v", got)
	}
	if got := resp.Metadata["region"]; got != "global" {
		t.Errorf("region = %v, want global", got)
	}
}

func TestStartLoginUnknownProvider(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), nil)
	_, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: "unknown-provider"})
	if err == nil {
		t.Fatal("expected error for unknown provider")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("error type = %T, want *pluginabi.Error", err)
	}
	if abiErr.Code != pluginabi.ErrorCodeRequestScoped || abiErr.HTTPStatus != 400 {
		t.Errorf("abi error = %+v", abiErr)
	}
}

// ---------------------------------------------------------------------------
// PollLogin
// ---------------------------------------------------------------------------

func TestPollLoginCNPendingThenSuccessWithCheckin(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{}
	p := newTestProvider(client, config.Default(), &now)

	// Start login first to seed a session.
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, "/v2/plugin/auth/state") {
			return jsonResp(200, envOK(map[string]any{"state": "cn-state-1", "authUrl": "https://login.cn"})), nil
		}
		return jsonResp(500, "unexpected"), nil
	}
	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}

	// Pending poll: business code != 0 on 2xx.
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envCode(40002, "authorization pending", nil)), nil
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
	if err != nil {
		t.Fatalf("pending PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusPending {
		t.Fatalf("pending status = %q, want pending", poll.Status)
	}

	// Success poll.
	checkinCalled := false
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, "/v2/plugin/auth/token"):
			if !strings.Contains(req.URL, "state=cn-state-1") {
				t.Errorf("token url = %s", req.URL)
			}
			return jsonResp(200, envOK(map[string]any{
				"accessToken":  "cn-access",
				"refreshToken": "cn-refresh",
				"expiresIn":    3600,
				"domain":       "www.codebuddy.cn",
			})), nil
		case strings.Contains(req.URL, "/v2/plugin/login/account"):
			if req.Headers.Get("Authorization") != "Bearer cn-access" {
				t.Errorf("account auth header = %q", req.Headers.Get("Authorization"))
			}
			return jsonResp(200, envOK(map[string]any{
				"uid": "cn-uid", "enterpriseId": "ent-1", "nickname": "Alice",
			})), nil
		case strings.Contains(req.URL, "/v2/billing/meter/daily-checkin"):
			checkinCalled = true
			if req.Method != http.MethodPost {
				t.Errorf("checkin method = %s", req.Method)
			}
			if req.Headers.Get("Authorization") != "Bearer cn-access" {
				t.Errorf("checkin auth = %q", req.Headers.Get("Authorization"))
			}
			return jsonResp(200, envOK(map[string]any{"ok": true})), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}
	success, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
	if err != nil {
		t.Fatalf("success PollLogin: %v", err)
	}
	if success.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q, msg=%q", success.Status, success.Message)
	}
	if !checkinCalled {
		t.Errorf("CN post-login check-in not called")
	}
	cred, handled, err := authstore.Parse(success.Auth.StorageJSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("parse returned auth: %v handled=%v", err, handled)
	}
	if cred.UID != "cn-uid" || cred.Nickname != "Alice" || cred.EnterpriseID != "ent-1" {
		t.Errorf("cred = %+v", cred)
	}
	if cred.AccessToken != "cn-access" || cred.RefreshToken != "cn-refresh" {
		t.Errorf("tokens = %q / %q", cred.AccessToken, cred.RefreshToken)
	}
	if cred.ExpiresAt != now.Add(time.Hour).Unix() {
		t.Errorf("expires_at = %d, want %d", cred.ExpiresAt, now.Add(time.Hour).Unix())
	}
	if cred.Type != region.ProviderCN || cred.Realm != string(region.RegionCN) {
		t.Errorf("type/realm = %q/%q", cred.Type, cred.Realm)
	}
	if cred.LastRefreshAt != now.Unix() {
		t.Errorf("last_refresh_at = %d", cred.LastRefreshAt)
	}
	if success.Auth.Provider != region.ProviderCN {
		t.Errorf("auth provider = %q", success.Auth.Provider)
	}

	// Session deleted after success: re-poll falls back to metadata/state and still works,
	// but the session map must not retain the entry.
	if _, ok := p.getSession(start.State); ok {
		t.Errorf("session not deleted after success")
	}
}

func TestPollLoginGlobalRegistrationAndIdempotentTrial(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	const (
		globalChat    = "https://global-chat.test"
		globalBilling = "https://global-billing.test"
	)
	cfg := cfgWithGlobalBases(globalChat, globalBilling)
	client := &fakeHTTPClient{}
	p := newTestProvider(client, cfg, &now)

	var (
		registerChecked bool
		countryLookedUp bool
		accountPosted   bool
		trialPosted     bool
		accountBody     map[string]any
	)
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
			return jsonResp(200, envOK(map[string]any{"state": "gl-state-1", "authUrl": "https://login.global"})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{
				"accessToken":  "gl-access",
				"refreshToken": "gl-refresh",
				"expiresIn":    7200,
				"domain":       "www.workbuddy.ai",
			})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{
				"uid": "gl-uid", "nickname": "Bob",
			})), nil
		case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
			registerChecked = true
			if !strings.Contains(req.URL, "userId=gl-uid") {
				t.Errorf("register url = %s", req.URL)
			}
			return jsonResp(200, envCode(500, "region not registered", nil)), nil
		case strings.Contains(req.URL, "/billing/area/get-country-code"):
			countryLookedUp = true
			if req.Method != http.MethodPost {
				t.Errorf("country lookup method = %s", req.Method)
			}
			nested, _ := json.Marshal([]map[string]any{
				{"countryCode": "+1", "countryFullName": "United States", "countryName": "US"},
				{"countryCode": "+44", "countryFullName": "United Kingdom", "countryName": "GB"},
			})
			return jsonResp(200, envOK(string(nested))), nil
		case strings.Contains(req.URL, "/console/login/account"):
			accountPosted = true
			_ = json.Unmarshal(req.Body, &accountBody)
			return jsonResp(200, envOK(map[string]any{"ok": true})), nil
		case strings.Contains(req.URL, "/billing/ide/trial"):
			trialPosted = true
			if req.Method != http.MethodPost {
				t.Errorf("trial method = %s", req.Method)
			}
			return jsonResp(200, envCode(14051, "already claimed", nil)), nil
		case strings.Contains(req.URL, "/v2/billing/meter/daily-checkin"):
			return jsonResp(200, envOK(map[string]any{"checkedIn": true})), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}

	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{
		Provider: region.ProviderGlobal,
		Metadata: map[string]any{"country_region": "US"},
	})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderGlobal,
		State:    start.State,
	})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
	}
	if !registerChecked || !countryLookedUp || !accountPosted || !trialPosted {
		t.Errorf("hooks missing: register=%v country=%v account=%v trial=%v",
			registerChecked, countryLookedUp, accountPosted, trialPosted)
	}
	attrs, _ := accountBody["attributes"].(map[string]any)
	if attrs == nil {
		t.Fatalf("account body = %v", accountBody)
	}
	if got := attrs["countryName"]; got == nil {
		t.Errorf("countryName missing in %v", attrs)
	}
	cred, handled, err := authstore.Parse(poll.Auth.StorageJSON, region.ProviderGlobal)
	if err != nil || !handled {
		t.Fatalf("parse: %v handled=%v", err, handled)
	}
	if cred.UID != "gl-uid" || cred.AccessToken != "gl-access" || cred.Domain != "www.workbuddy.ai" {
		t.Errorf("cred = %+v", cred)
	}
}

func TestPollLoginGlobalAlreadyRegisteredSkipsSubmit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	const (
		globalChat    = "https://global-chat.test"
		globalBilling = "https://global-billing.test"
	)
	cfg := cfgWithGlobalBases(globalChat, globalBilling)
	cfg.PostLoginCheckin = false
	client := &fakeHTTPClient{}
	p := newTestProvider(client, cfg, &now)

	submitCalled := false
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
			return jsonResp(200, envOK(map[string]any{"state": "gl-state-2", "authUrl": "https://login.global"})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{"accessToken": "gl-access-2", "refreshToken": "gl-refresh-2", "expiresIn": 7200})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{"uid": "gl-uid-2"})), nil
		case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
			return jsonResp(200, envOK(map[string]any{"registered": true})), nil
		case strings.Contains(req.URL, "/console/login/account"):
			submitCalled = true
			return jsonResp(200, envOK(map[string]any{})), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}
	start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderGlobal})
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderGlobal, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
	}
	if submitCalled {
		t.Errorf("region submit should not run when already registered")
	}
}

func TestPollLoginCrossRegionDomainMismatch(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{}
	p := newTestProvider(client, config.Default(), &now)

	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, "/v2/plugin/auth/state") {
			return jsonResp(200, envOK(map[string]any{"state": "cn-state-x", "authUrl": "https://login.cn"})), nil
		}
		return jsonResp(500, "unexpected"), nil
	}
	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}

	// CN login returns a Global workbuddy.ai token domain.
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.HasPrefix(req.URL, region.DefaultChatBaseCN+"/v2/plugin/auth/token") {
			return jsonResp(200, envOK(map[string]any{
				"accessToken":  "wrong-region-access",
				"refreshToken": "wrong-region-refresh",
				"expiresIn":    3600,
				"domain":       "www.workbuddy.ai",
			})), nil
		}
		t.Errorf("unexpected url: %s", req.URL)
		return jsonResp(500, "unexpected"), nil
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusError {
		t.Fatalf("status = %q, want error", poll.Status)
	}
	if !strings.Contains(strings.ToLower(poll.Message), "mismatch") {
		t.Errorf("message = %q, want cross-region mismatch", poll.Message)
	}
	if _, ok := p.getSession(start.State); ok {
		t.Errorf("cross-region mismatch session not deleted")
	}
}

func TestPollLoginSessionExpired(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{"state": "exp-state", "authUrl": "https://login.cn"})), nil
	}}
	p := New(client, &fakeLogger{}, func() config.Config { return config.Default() })
	current := now
	p.SetClock(func() time.Time { return current })

	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	current = now.Add(16 * time.Minute)
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusError {
		t.Fatalf("status = %q, want error", poll.Status)
	}
	if poll.Message != "login session expired" {
		t.Errorf("message = %q", poll.Message)
	}
	if _, ok := p.getSession(start.State); ok {
		t.Errorf("expired session not deleted")
	}
}

func TestPollLoginTerminalErrorMessage(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, "/v2/plugin/auth/state") {
			return jsonResp(200, envOK(map[string]any{"state": "term-state", "authUrl": "https://login.cn"})), nil
		}
		return jsonResp(400, envCode(40010, "invalid state", nil)), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusError {
		t.Fatalf("status = %q, want error", poll.Status)
	}
	if _, ok := p.getSession(start.State); ok {
		t.Errorf("terminal error session not deleted")
	}
}

func TestPollLoginCallbackRedirectMetadata(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, "/v2/plugin/auth/state") {
			return jsonResp(200, envOK(map[string]any{"state": "cb-upstream", "authUrl": "https://login.cn"})), nil
		}
		return jsonResp(500, "unexpected"), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})

	var seenState string
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if idx := strings.Index(req.URL, "state="); idx >= 0 {
			seenState = req.URL[idx+len("state="):]
		}
		return jsonResp(200, envCode(40002, "pending", nil)), nil
	}
	// Callback metadata carries the upstream state in redirect_url; session exists.
	_, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    start.State,
		Metadata: map[string]any{"redirect_url": "https://callback.example/done?state=cb-upstream&code=abc"},
	})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if seenState != "cb-upstream" {
		t.Errorf("seen state = %q", seenState)
	}
}

func TestPollLoginInvalidProvider(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), nil)
	_, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: "bogus"})
	if err == nil {
		t.Fatal("expected error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != 400 {
		t.Fatalf("err = %v, want 400 *pluginabi.Error", err)
	}
}

func TestPollLoginAccountEndpointFailureNonFatal(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, "/v2/plugin/auth/state") {
			return jsonResp(200, envOK(map[string]any{"state": "acct-fail", "authUrl": "https://login.cn"})), nil
		}
		return jsonResp(500, "unexpected"), nil
	}}
	cfg := config.Default()
	cfg.PostLoginCheckin = false
	p := newTestProvider(client, cfg, &now)
	start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})

	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, "/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{"accessToken": "tok", "refreshToken": "ref", "expiresIn": 100})), nil
		case strings.Contains(req.URL, "/v2/plugin/login/account"):
			return jsonResp(500, "boom"), nil
		default:
			return jsonResp(404, "not found"), nil
		}
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
	}
	cred, handled, err := authstore.Parse(poll.Auth.StorageJSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("parse: %v handled=%v", err, handled)
	}
	if cred.UID == "" {
		t.Errorf("expected fallback uid, got empty")
	}
}

func TestPollLoginGlobalDefaultRegionWhenCountryUnset(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	const (
		globalChat    = "https://global-chat.test"
		globalBilling = "https://global-billing.test"
	)
	cfg := cfgWithGlobalBases(globalChat, globalBilling)
	cfg.GlobalDefaultRegion = "US"
	cfg.PostLoginCheckin = false
	client := &fakeHTTPClient{}
	p := newTestProvider(client, cfg, &now)

	var submitted map[string]any
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
			return jsonResp(200, envOK(map[string]any{"state": "gl-default-state", "authUrl": "https://login.global"})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{
				"accessToken":  "gl-default-access",
				"refreshToken": "gl-default-refresh",
				"expiresIn":    7200,
				"domain":       "www.workbuddy.ai",
			})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{"uid": "gl-default-uid"})), nil
		case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
			return jsonResp(200, envCode(500, "region not registered", nil)), nil
		case strings.Contains(req.URL, "/billing/area/get-country-code"):
			nested, _ := json.Marshal([]map[string]any{
				{"countryCode": "+1", "countryFullName": "United States", "countryName": "US"},
			})
			return jsonResp(200, envOK(string(nested))), nil
		case strings.Contains(req.URL, "/console/login/account"):
			_ = json.Unmarshal(req.Body, &submitted)
			return jsonResp(200, envOK(map[string]any{"ok": true})), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}

	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{
		Provider: region.ProviderGlobal,
		Metadata: map[string]any{"region": "global"},
	})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if got, ok := start.Metadata["country_region"]; ok {
		t.Errorf("country_region should not be derived from realm token: %v", got)
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderGlobal,
		State:    start.State,
		Metadata: map[string]any{"region": "global"},
	})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
	}
	if submitted == nil {
		t.Fatal("global region submit not called")
	}
	attrs, _ := submitted["attributes"].(map[string]any)
	names, _ := attrs["countryName"].([]any)
	if len(names) != 1 || names[0] != "US" {
		t.Fatalf("submitted countryName = %v, want [US] (GlobalDefaultRegion)", names)
	}
	cred, handled, err := authstore.Parse(poll.Auth.StorageJSON, region.ProviderGlobal)
	if err != nil || !handled {
		t.Fatalf("parse: %v handled=%v", err, handled)
	}
	if cred.Region != "" {
		t.Errorf("cred.Region = %q, want empty so GlobalDefaultRegion applies", cred.Region)
	}
}

func TestPollLoginCrossRegionSessionRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{"state": "cn-cross-state", "authUrl": "https://login.cn"})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}

	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Errorf("unexpected upstream request: %s", req.URL)
		return jsonResp(500, "unexpected"), nil
	}
	_, err = p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderGlobal,
		State:    start.State,
	})
	if err == nil {
		t.Fatal("expected cross-region mismatch error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != 400 {
		t.Fatalf("err = %v, want 400 *pluginabi.Error", err)
	}
	if !strings.Contains(strings.ToLower(abiErr.Message), "mismatch") {
		t.Errorf("message = %q, want cross-region mismatch", abiErr.Message)
	}
}

func TestPollLoginStatelessResolvesRegionFromMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		meta map[string]any
	}{
		{name: "provider", meta: map[string]any{"provider": region.ProviderCN}},
		{name: "region", meta: map[string]any{"region": "cn"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0).UTC()
			cfg := config.Default()
			cfg.PostLoginCheckin = false
			client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.HasPrefix(req.URL, region.DefaultChatBaseCN+"/v2/plugin/auth/token"):
					if !strings.Contains(req.URL, "state=stateless-cn") {
						t.Errorf("token url = %s", req.URL)
					}
					return jsonResp(200, envOK(map[string]any{
						"accessToken":  "stateless-access",
						"refreshToken": "stateless-refresh",
						"expiresIn":    3600,
						"domain":       "www.codebuddy.cn",
					})), nil
				case strings.Contains(req.URL, "/v2/plugin/login/account"):
					return jsonResp(500, "account unavailable"), nil
				default:
					t.Errorf("unexpected url: %s", req.URL)
					return jsonResp(404, "not found"), nil
				}
			}}
			p := newTestProvider(client, cfg, &now)
			poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
				State:    "stateless-cn",
				Metadata: tc.meta,
			})
			if err != nil {
				t.Fatalf("PollLogin: %v", err)
			}
			if poll.Status != pluginapi.AuthLoginStatusSuccess {
				t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
			}
			if poll.Auth.Provider != region.ProviderCN {
				t.Errorf("auth provider = %q, want %q", poll.Auth.Provider, region.ProviderCN)
			}
		})
	}
}

func TestPollLoginMismatchedCallbackStateRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{"state": "cb-expected", "authUrl": "https://login.cn"})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}

	upstreamCalled := false
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		upstreamCalled = true
		return jsonResp(500, "unexpected"), nil
	}
	_, err = p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    start.State,
		Metadata: map[string]any{"redirect_url": "https://callback.example/done?state=cb-other&code=abc"},
	})
	if err == nil {
		t.Fatal("expected callback state mismatch error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != 400 {
		t.Fatalf("err = %v, want 400 *pluginabi.Error", err)
	}
	if !strings.Contains(strings.ToLower(abiErr.Message), "callback state") {
		t.Errorf("message = %q, want callback state mismatch", abiErr.Message)
	}
	if upstreamCalled {
		t.Error("upstream should not be called on callback state mismatch")
	}
}

// ---------------------------------------------------------------------------
// ParseAuth
// ---------------------------------------------------------------------------

func TestParseAuthNativeCNGlobal(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), &now)

	for _, tc := range []struct {
		provider string
		raw      string
	}{
		{
			provider: region.ProviderCN,
			raw:      `{"type":"workbuddy-cn","realm":"cn","access_token":"a","refresh_token":"r","uid":"u1","domain":"www.codebuddy.cn"}`,
		},
		{
			provider: region.ProviderGlobal,
			raw:      `{"type":"workbuddy-global","realm":"global","access_token":"a","refresh_token":"r","uid":"u2","domain":"www.workbuddy.ai"}`,
		},
	} {
		resp, err := p.ParseAuth(context.Background(), pluginapi.AuthParseRequest{
			Provider: tc.provider,
			FileName: tc.provider + ".json",
			RawJSON:  []byte(tc.raw),
		})
		if err != nil {
			t.Fatalf("ParseAuth(%s): %v", tc.provider, err)
		}
		if !resp.Handled {
			t.Fatalf("ParseAuth(%s): handled=false", tc.provider)
		}
		if resp.Auth.Provider != tc.provider {
			t.Errorf("provider = %q, want %q", resp.Auth.Provider, tc.provider)
		}
		if resp.Auth.FileName != tc.provider+".json" {
			t.Errorf("filename = %q", resp.Auth.FileName)
		}
	}
}

func TestParseAuthLegacyWorkbuddy2api(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), &now)

	nested := `{"auth":{"accessToken":"at","refreshToken":"rt","expiresAt":1700003600,"domain":"www.workbuddy.ai"},"account":{"uid":"u-nested","enterpriseId":"e1","nickname":"Nick"}}`
	resp, err := p.ParseAuth(context.Background(), pluginapi.AuthParseRequest{Provider: region.ProviderGlobal, RawJSON: []byte(nested)})
	if err != nil {
		t.Fatalf("ParseAuth nested: %v", err)
	}
	if !resp.Handled || resp.Auth.Provider != region.ProviderGlobal {
		t.Fatalf("nested resp = %+v", resp)
	}

	flat := `{"type":"workbuddy-cn","access_token":"at2","refresh_token":"rt2","uid":"u-flat","realm":"cn"}`
	resp, err = p.ParseAuth(context.Background(), pluginapi.AuthParseRequest{Provider: region.ProviderCN, RawJSON: []byte(flat)})
	if err != nil {
		t.Fatalf("ParseAuth flat: %v", err)
	}
	if !resp.Handled || resp.Auth.Provider != region.ProviderCN {
		t.Fatalf("flat resp = %+v", resp)
	}
}

func TestParseAuthUnrelatedProvider(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), nil)
	resp, err := p.ParseAuth(context.Background(), pluginapi.AuthParseRequest{
		Provider: "openai",
		RawJSON:  []byte(`{"type":"openai","api_key":"sk-xxx"}`),
	})
	if err != nil {
		t.Fatalf("ParseAuth: %v", err)
	}
	if resp.Handled {
		t.Fatalf("expected Handled=false for unrelated provider, got %+v", resp)
	}
}

// ---------------------------------------------------------------------------
// RefreshAuth / RefreshCredential
// ---------------------------------------------------------------------------

func makeCred(t *testing.T, provider string, refreshToken string) authstore.Credential {
	t.Helper()
	reg, ok := region.FromProvider(provider)
	if !ok {
		t.Fatalf("bad provider %q", provider)
	}
	domain := "www.codebuddy.cn"
	if reg == region.RegionGlobal {
		domain = "www.workbuddy.ai"
	}
	return authstore.Credential{
		Type:                    provider,
		Realm:                   string(reg),
		AccessToken:             "old-access",
		RefreshToken:            refreshToken,
		ExpiresAt:               1700000000,
		Domain:                  domain,
		UID:                     "uid-" + provider,
		EnterpriseID:            "ent",
		LastRefreshAt:           1600000000,
		ConsecutiveAuthFailures: 2,
		Disabled:                true,
		DisabledReason:          "auth_rejected",
		DisabledBy:              authstore.DisabledBySchedulerAuth,
	}
}

func marshalCred(t *testing.T, cred authstore.Credential) []byte {
	t.Helper()
	raw, err := authstore.Marshal(cred)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

func TestRefreshAuthCNSuccess(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if !strings.HasSuffix(req.URL, "/v2/plugin/auth/token/refresh") {
			t.Errorf("url = %s", req.URL)
		}
		if req.Headers.Get("X-Refresh-Token") != "cn-rt" {
			t.Errorf("X-Refresh-Token = %q", req.Headers.Get("X-Refresh-Token"))
		}
		if req.Headers.Get("X-Auth-Refresh-Source") != "plugin" {
			t.Errorf("X-Auth-Refresh-Source = %q", req.Headers.Get("X-Auth-Refresh-Source"))
		}
		if req.Headers.Get("X-Enterprise-Id") != "ent" {
			t.Errorf("X-Enterprise-Id = %q", req.Headers.Get("X-Enterprise-Id"))
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "new-access",
			"refreshToken": "new-refresh",
			"expiresIn":    3600,
			"domain":       "www.codebuddy.cn",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred := makeCred(t, region.ProviderCN, "cn-rt")
	resp, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthID:       "workbuddy-cn-uid.json",
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, cred),
	})
	if err != nil {
		t.Fatalf("RefreshAuth: %v", err)
	}
	updated, handled, err := authstore.Parse(resp.Auth.StorageJSON, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("parse: %v handled=%v", err, handled)
	}
	if updated.AccessToken != "new-access" || updated.RefreshToken != "new-refresh" {
		t.Errorf("tokens = %q / %q", updated.AccessToken, updated.RefreshToken)
	}
	if updated.ExpiresAt != now.Add(time.Hour).Unix() {
		t.Errorf("expires_at = %d", updated.ExpiresAt)
	}
	if updated.LastRefreshAt != now.Unix() {
		t.Errorf("last_refresh_at = %d", updated.LastRefreshAt)
	}
	if updated.ConsecutiveAuthFailures != 0 {
		t.Errorf("consecutive_auth_failures not reset: %+v", updated)
	}
	if !updated.Disabled || updated.DisabledBy != authstore.DisabledBySchedulerAuth || updated.DisabledReason != "auth_rejected" {
		t.Errorf("auto-disable provenance must be preserved across RefreshAuth for CPA preserveAuthDisabledState: %+v", updated)
	}
	if resp.Auth.Provider != region.ProviderCN {
		t.Errorf("auth provider = %q", resp.Auth.Provider)
	}
	if !resp.NextRefreshAfter.Equal(updated.NextRefreshAfter(now)) {
		t.Errorf("next refresh = %v, want %v", resp.NextRefreshAfter, updated.NextRefreshAfter(now))
	}
}

func TestRefreshAuthGlobalSuccess(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if !strings.HasPrefix(req.URL, region.DefaultChatBaseGlobal+"/v2/plugin/auth/token/refresh") {
			t.Errorf("url = %s", req.URL)
		}
		if req.Headers.Get("X-Refresh-Token") != "gl-rt" {
			t.Errorf("X-Refresh-Token = %q", req.Headers.Get("X-Refresh-Token"))
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken": "new-gl-access",
			"expiresIn":   7200,
			"domain":      "www.workbuddy.ai",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred := makeCred(t, region.ProviderGlobal, "gl-rt")
	resp, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderGlobal,
		StorageJSON:  marshalCred(t, cred),
	})
	if err != nil {
		t.Fatalf("RefreshAuth: %v", err)
	}
	updated, _, err := authstore.Parse(resp.Auth.StorageJSON, region.ProviderGlobal)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if updated.AccessToken != "new-gl-access" {
		t.Errorf("access = %q", updated.AccessToken)
	}
	if updated.RefreshToken != "gl-rt" {
		t.Errorf("refresh should be preserved when absent: %q", updated.RefreshToken)
	}
	if updated.ExpiresAt != now.Add(2*time.Hour).Unix() {
		t.Errorf("expires_at = %d", updated.ExpiresAt)
	}
}

func TestRefreshAuthSessionDead12153(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(400, envCode(12153, "Offline user session not found", nil)), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred := makeCred(t, region.ProviderCN, "dead-rt")
	_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, cred),
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("err type = %T, want *pluginabi.Error", err)
	}
	if abiErr.HTTPStatus != 401 {
		t.Errorf("HTTPStatus = %d, want 401", abiErr.HTTPStatus)
	}
	if abiErr.Code != "authentication_error" {
		t.Errorf("Code = %q, want authentication_error", abiErr.Code)
	}
	if !abiErr.CredentialScoped {
		t.Errorf("CredentialScoped = false, want true")
	}
	// Direct RefreshCredential classifies as ErrSessionDead.
	_, err = p.RefreshCredential(context.Background(), cred)
	if !errors.Is(err, ErrSessionDead) {
		t.Errorf("RefreshCredential err = %v, want ErrSessionDead", err)
	}
}

func TestRefreshAuthSessionDeadBodyOnly(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	// Structured JSON HTTP 200 with non-zero code and revocation message -> ErrSessionDead.
	clientStructured := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envCode(4001, "Offline user session not found", nil)), nil
	}}
	pStructured := newTestProvider(clientStructured, config.Default(), &now)
	cred1 := makeCred(t, region.ProviderCN, "dead-rt-json")
	if _, err := pStructured.RefreshCredential(context.Background(), cred1); !errors.Is(err, ErrSessionDead) {
		t.Errorf("structured JSON 200 err = %v, want ErrSessionDead", err)
	}

	// Malformed/non-JSON HTTP 200 containing revocation text -> ErrRefreshUncertain (NEVER ErrSessionDead).
	clientMalformed := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, "Offline user session not found"), nil
	}}
	pMalformed := newTestProvider(clientMalformed, config.Default(), &now)
	cred2 := makeCred(t, region.ProviderCN, "dead-rt-raw")
	if _, err := pMalformed.RefreshCredential(context.Background(), cred2); !errors.Is(err, ErrRefreshUncertain) {
		t.Errorf("malformed non-JSON 200 err = %v, want ErrRefreshUncertain", err)
	}
}

func TestRefreshAuthPlain401(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(401, envCode(40100, "unauthorized", nil)), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred := makeCred(t, region.ProviderCN, "bad-rt")
	_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, cred),
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("err type = %T", err)
	}
	if abiErr.HTTPStatus != http.StatusServiceUnavailable || abiErr.Code != ErrorCodeUpstreamTemporary || !abiErr.Retryable || abiErr.CredentialScoped {
		t.Fatalf("plain 401 without revocation must map to 503 retryable non-credential-scoped upstream_temporary, got %+v", abiErr)
	}
	lowerMsg := strings.ToLower(abiErr.Message)
	for _, forbidden := range []string{"401", "unauthorized", "revoked", "invalid_grant"} {
		if strings.Contains(lowerMsg, forbidden) {
			t.Fatalf("503 refresh error message %q must not contain terminal trigger %q", abiErr.Message, forbidden)
		}
	}
	_, err = p.RefreshCredential(context.Background(), cred)
	if !errors.Is(err, ErrAuthRejected) {
		t.Errorf("err = %v, want ErrAuthRejected", err)
	}
}

func TestRefreshAuth429RateLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		resp := jsonResp(429, envCode(42900, "too many requests", nil))
		resp.Headers = http.Header{"Retry-After-Ms": []string{"1500"}}
		return resp, nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	cred := makeCred(t, region.ProviderCN, "rl-rt")
	_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, cred),
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("err type = %T", err)
	}
	if abiErr.HTTPStatus != 429 || abiErr.Code != pluginabi.ErrorCodeTransientRateLimit {
		t.Errorf("abi error = %+v", abiErr)
	}
	if abiErr.RetryAfterSeconds != 2 && abiErr.RetryAfterSeconds != 1 {
		t.Errorf("RetryAfterSeconds = %d, want 1 or 2", abiErr.RetryAfterSeconds)
	}

	// Direct RefreshCredential surfaces the typed RateLimitError.
	_, err = p.RefreshCredential(context.Background(), cred)
	var rateErr *RateLimitError
	if !errors.As(err, &rateErr) {
		t.Fatalf("expected RateLimitError, got %T: %v", err, err)
	}
	if rateErr.RetryAfter != 1500*time.Millisecond {
		t.Errorf("RetryAfter = %v, want 1.5s", rateErr.RetryAfter)
	}
}

func TestRefreshAuth429RetryAfterSeconds(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		resp := jsonResp(429, envCode(42900, "slow down", nil))
		resp.Headers = http.Header{"Retry-After": []string{"30"}}
		return resp, nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	cred := makeCred(t, region.ProviderGlobal, "rl-rt")
	_, err := p.RefreshCredential(context.Background(), cred)
	var rateErr *RateLimitError
	if !errors.As(err, &rateErr) {
		t.Fatalf("expected RateLimitError, got %v", err)
	}
	if rateErr.RetryAfter != 30*time.Second {
		t.Errorf("RetryAfter = %v, want 30s", rateErr.RetryAfter)
	}
}

func TestRefreshAuthMissingRefreshToken(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), nil)
	cred := makeCred(t, region.ProviderCN, "")
	_, err := p.RefreshCredential(context.Background(), cred)
	if !errors.Is(err, ErrSessionDead) {
		t.Errorf("err = %v, want ErrSessionDead", err)
	}
}

func TestRefreshAuthCrossRegionMismatch(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, config.Default(), nil)
	cred := makeCred(t, region.ProviderGlobal, "rt")
	_, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  marshalCred(t, cred),
	})
	if err == nil {
		t.Fatal("expected cross-region mismatch error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != 400 {
		t.Fatalf("err = %v, want 400 *pluginabi.Error", err)
	}
}

func TestRefreshCredentialSingleFlight(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	var calls int32
	started := make(chan struct{})
	release := make(chan struct{})
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			close(started)
			<-release
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken": "new-access",
			"expiresIn":   3600,
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	cred := makeCred(t, region.ProviderCN, "rt")

	const workers = 8
	var ready sync.WaitGroup
	ready.Add(workers)
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	results := make(chan authstore.Credential, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready.Done()
			updated, err := p.RefreshCredential(context.Background(), cred)
			if err != nil {
				errs <- err
				return
			}
			results <- updated
		}()
	}
	ready.Wait()
	<-started
	// Give remaining goroutines a brief moment to enter RefreshFlight.Do before releasing.
	time.Sleep(25 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	close(results)
	for err := range errs {
		t.Fatalf("RefreshCredential error: %v", err)
	}
	for updated := range results {
		if updated.AccessToken != "new-access" {
			t.Errorf("access = %q", updated.AccessToken)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("upstream refresh calls = %d, want 1", got)
	}
}
func TestRefreshCredentialEmptyUIDDifferentRefreshTokensDoNotCollide(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	var calls int32
	started := make(chan struct{})
	release := make(chan struct{})
	client := &fakeHTTPClient{handler: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		atomic.AddInt32(&calls, 1)
		if req.Headers.Get("X-Refresh-Token") == "rt-one" {
			close(started)
			<-release
			return jsonResp(200, envOK(map[string]any{
				"accessToken": "access-one",
				"expiresIn":   3600,
				"domain":      "www.codebuddy.cn",
			})), nil
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken": "access-two",
			"expiresIn":   3600,
			"domain":      "www.codebuddy.cn",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)

	credA := makeCred(t, region.ProviderCN, "rt-one")
	credA.UID = ""
	credB := makeCred(t, region.ProviderCN, "rt-two")
	credB.UID = ""

	type refreshResult struct {
		cred authstore.Credential
		err  error
	}
	doneA := make(chan refreshResult, 1)
	go func() {
		updated, err := p.RefreshCredential(context.Background(), credA)
		doneA <- refreshResult{cred: updated, err: err}
	}()
	<-started

	doneB := make(chan refreshResult, 1)
	go func() {
		updated, err := p.RefreshCredential(context.Background(), credB)
		doneB <- refreshResult{cred: updated, err: err}
	}()

	var resB refreshResult
	select {
	case resB = <-doneB:
	case <-time.After(2 * time.Second):
		close(release)
		<-doneA
		t.Fatal("second refresh with a different refresh token blocked on the first (single-flight key collision)")
	}
	close(release)
	resA := <-doneA
	if resA.err != nil {
		t.Fatalf("first refresh error: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("second refresh error: %v", resB.err)
	}
	if resA.cred.AccessToken != "access-one" || resB.cred.AccessToken != "access-two" {
		t.Errorf("tokens = %q / %q", resA.cred.AccessToken, resB.cred.AccessToken)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("upstream refresh calls = %d, want 2", got)
	}
}

func TestRefreshCredentialHTTP200TokenWith12153IsNotSessionDead(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "tok-12153-abc",
			"refreshToken": "rt-12153-next",
			"expiresIn":    3600,
			"domain":       "www.codebuddy.cn",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	cred := makeCred(t, region.ProviderCN, "rt-12153")
	updated, err := p.RefreshCredential(context.Background(), cred)
	if err != nil {
		t.Fatalf("RefreshCredential: unexpected error %v (token value containing 12153 misclassified as session dead)", err)
	}
	if updated.AccessToken != "tok-12153-abc" {
		t.Errorf("access token = %q", updated.AccessToken)
	}
}

func TestRefreshCredentialRejectsCrossRegionDomain(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return jsonResp(200, envOK(map[string]any{
			"accessToken":  "new-access",
			"refreshToken": "new-refresh",
			"expiresIn":    3600,
			"domain":       "www.workbuddy.ai",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	cred := makeCred(t, region.ProviderCN, "cn-rt-cross")
	if _, err := p.RefreshCredential(context.Background(), cred); err == nil {
		t.Fatal("expected cross-region domain refresh error")
	} else if !strings.Contains(strings.ToLower(err.Error()), "cross-region mismatch") {
		t.Errorf("err = %v, want cross-region mismatch", err)
	}
}

func TestRefreshCredentialDetachesFirstCallerCancellation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	started := make(chan struct{})
	release := make(chan struct{})
	client := &fakeHTTPClient{handler: func(ctx context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		close(started)
		<-release
		if err := ctx.Err(); err != nil {
			return pluginapi.HTTPResponse{}, err
		}
		return jsonResp(200, envOK(map[string]any{
			"accessToken": "detached-access",
			"expiresIn":   3600,
			"domain":      "www.codebuddy.cn",
		})), nil
	}}
	p := newTestProvider(client, config.Default(), &now)
	cred := makeCred(t, region.ProviderCN, "rt-detached")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := p.RefreshCredential(ctx, cred)
		done <- err
	}()
	<-started
	cancel()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("RefreshCredential should detach first caller cancellation: %v", err)
	}
}

func TestRefreshAuthPreservesManualDisable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		disabledBy string
	}{
		{name: "empty legacy provenance", disabledBy: ""},
		{name: "explicit user provenance", disabledBy: authstore.DisabledByUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0).UTC()
			client := &fakeHTTPClient{handler: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return jsonResp(200, envOK(map[string]any{
					"accessToken":  "new-access",
					"refreshToken": "new-refresh",
					"expiresIn":    3600,
					"domain":       "www.codebuddy.cn",
				})), nil
			}}
			p := newTestProvider(client, config.Default(), &now)

			cred := makeCred(t, region.ProviderCN, "cn-rt")
			cred.Disabled = true
			cred.DisabledReason = "manual by user"
			cred.DisabledBy = tc.disabledBy
			resp, err := p.RefreshAuth(context.Background(), pluginapi.AuthRefreshRequest{
				AuthID:       "workbuddy-cn-uid.json",
				AuthProvider: region.ProviderCN,
				StorageJSON:  marshalCred(t, cred),
			})
			if err != nil {
				t.Fatalf("RefreshAuth: %v", err)
			}
			updated, handled, err := authstore.Parse(resp.Auth.StorageJSON, region.ProviderCN)
			if err != nil || !handled {
				t.Fatalf("parse: %v handled=%v", err, handled)
			}
			if updated.AccessToken != "new-access" || updated.RefreshToken != "new-refresh" {
				t.Errorf("tokens = %q / %q", updated.AccessToken, updated.RefreshToken)
			}
			if !updated.Disabled {
				t.Error("manual disable must be preserved across refresh")
			}
			if updated.DisabledReason != "manual by user" {
				t.Errorf("DisabledReason = %q, want preserved", updated.DisabledReason)
			}
			if updated.DisabledBy != tc.disabledBy {
				t.Errorf("DisabledBy = %q, want %q", updated.DisabledBy, tc.disabledBy)
			}
			if updated.ConsecutiveAuthFailures != 0 {
				t.Errorf("ConsecutiveAuthFailures = %d, want 0", updated.ConsecutiveAuthFailures)
			}
			if !resp.Auth.Disabled {
				t.Error("AuthData.Disabled = false, want true for manual disable")
			}
		})
	}
}

func TestCheckGlobalRegisteredCode200IsAlreadyRegistered(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	const (
		globalChat    = "https://global-chat.test"
		globalBilling = "https://global-billing.test"
	)
	cfg := cfgWithGlobalBases(globalChat, globalBilling)
	cfg.PostLoginCheckin = false
	client := &fakeHTTPClient{}
	p := newTestProvider(client, cfg, &now)

	submitCalled := false
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
			return jsonResp(200, envOK(map[string]any{"state": "gl-state-200", "authUrl": "https://login.global"})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{"accessToken": "gl-access-200", "refreshToken": "gl-refresh-200", "expiresIn": 7200})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{"uid": "gl-uid-200"})), nil
		case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
			return jsonResp(200, envCode(200, "already registered", nil)), nil
		case strings.Contains(req.URL, "/console/login/account"):
			submitCalled = true
			return jsonResp(200, envOK(map[string]any{})), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}
	start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderGlobal})
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderGlobal, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
	}
	if submitCalled {
		t.Errorf("region submit must not run when register check returns code 200")
	}
}

func TestCheckErrorSkipsGlobalRegionSubmit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler func() (pluginapi.HTTPResponse, error)
	}{
		{
			name: "network error",
			handler: func() (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{}, errors.New("dial tcp: connection refused")
			},
		},
		{
			name: "non-200 HTTP status",
			handler: func() (pluginapi.HTTPResponse, error) {
				return jsonResp(502, "bad gateway"), nil
			},
		},
		{
			name: "unexpected business code",
			handler: func() (pluginapi.HTTPResponse, error) {
				return jsonResp(200, envCode(40001, "upstream busy", nil)), nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0).UTC()
			const (
				globalChat    = "https://global-chat.test"
				globalBilling = "https://global-billing.test"
			)
			cfg := cfgWithGlobalBases(globalChat, globalBilling)
			cfg.PostLoginCheckin = false
			cfg.GlobalDefaultRegion = "US"
			client := &fakeHTTPClient{}
			p := newTestProvider(client, cfg, &now)

			submitCalled := false
			client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
					return jsonResp(200, envOK(map[string]any{"state": "gl-state-err", "authUrl": "https://login.global"})), nil
				case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
					return jsonResp(200, envOK(map[string]any{"accessToken": "gl-access-err", "refreshToken": "gl-refresh-err", "expiresIn": 7200})), nil
				case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
					return jsonResp(200, envOK(map[string]any{"uid": "gl-uid-err"})), nil
				case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
					return tc.handler()
				case strings.Contains(req.URL, "/console/login/account"):
					submitCalled = true
					return jsonResp(200, envOK(map[string]any{})), nil
				default:
					t.Errorf("unexpected url: %s", req.URL)
					return jsonResp(404, "not found"), nil
				}
			}
			start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderGlobal})
			poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderGlobal, State: start.State})
			if err != nil {
				t.Fatalf("PollLogin: %v", err)
			}
			if poll.Status != pluginapi.AuthLoginStatusSuccess {
				t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
			}
			if submitCalled {
				t.Errorf("region submit must not run when register check errored")
			}
		})
	}
}

func TestPollLoginGlobalRealNestedCountryPayload(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	const (
		globalChat    = "https://global-chat.test"
		globalBilling = "https://global-billing.test"
	)
	cfg := cfgWithGlobalBases(globalChat, globalBilling)
	cfg.PostLoginCheckin = false
	client := &fakeHTTPClient{}
	p := newTestProvider(client, cfg, &now)

	var accountBody map[string]any
	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
			return jsonResp(200, envOK(map[string]any{"state": "gl-state-sg", "authUrl": "https://login.global"})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{"accessToken": "gl-access-sg", "refreshToken": "gl-refresh-sg", "expiresIn": 7200, "domain": "www.workbuddy.ai"})), nil
		case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{"uid": "gl-uid-sg"})), nil
		case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
			return jsonResp(200, envCode(500, "region not registered", nil)), nil
		case strings.Contains(req.URL, "/billing/area/get-country-code"):
			// Real upstream: outer envelope `data` is a JSON-encoded string
			// whose object contains a list of IOS2/EnName/Code entries.
			nested, _ := json.Marshal(map[string]any{
				"list": []map[string]any{
					{"IOS2": "US", "EnName": "United States", "Code": "1", "IOS3": "USA", "Name": "美国"},
					{"IOS2": "SG", "EnName": "Singapore", "Code": "65", "IOS3": "SGP", "Name": "新加坡"},
				},
			})
			return jsonResp(200, envOK(string(nested))), nil
		case strings.Contains(req.URL, "/console/login/account"):
			_ = json.Unmarshal(req.Body, &accountBody)
			return jsonResp(200, envOK(map[string]any{"ok": true})), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}
	start, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{
		Provider: region.ProviderGlobal,
		Metadata: map[string]any{"country_region": "sg"},
	})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderGlobal,
		State:    start.State,
	})
	if err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	if poll.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
	}
	attrs, _ := accountBody["attributes"].(map[string]any)
	if attrs == nil {
		t.Fatalf("account body = %v", accountBody)
	}
	assertAttr := func(key, want string) {
		t.Helper()
		vals, _ := attrs[key].([]any)
		if len(vals) != 1 || vals[0] != want {
			t.Errorf("%s = %v, want [%q]", key, attrs[key], want)
		}
	}
	assertAttr("countryCode", "65")
	assertAttr("countryFullName", "Singapore")
	assertAttr("countryName", "SG")
}

func TestPollLoginGlobalTrial14051LoggedCleanly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   any
	}{
		{name: "200 envelope 14051", status: 200, body: envCode(14051, "already claimed", nil)},
		{name: "non-2xx envelope 14051", status: 409, body: envCode(14051, "already claimed", nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0).UTC()
			const (
				globalChat    = "https://global-chat.test"
				globalBilling = "https://global-billing.test"
			)
			cfg := cfgWithGlobalBases(globalChat, globalBilling)
			cfg.PostLoginCheckin = true
			client := &fakeHTTPClient{}
			logger := &fakeLogger{}
			p := New(client, logger, func() config.Config { return cfg })
			p.SetClock(func() time.Time { return now })

			trialPosted := false
			client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case req.URL == globalChat+"/v2/plugin/auth/state?platform=CLI":
					return jsonResp(200, envOK(map[string]any{"state": "gl-state-trial", "authUrl": "https://login.global"})), nil
				case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/auth/token"):
					return jsonResp(200, envOK(map[string]any{"accessToken": "gl-access-trial", "refreshToken": "gl-refresh-trial", "expiresIn": 7200, "domain": "www.workbuddy.ai"})), nil
				case strings.HasPrefix(req.URL, globalChat+"/v2/plugin/login/account"):
					return jsonResp(200, envOK(map[string]any{"uid": "gl-uid-trial"})), nil
				case strings.Contains(req.URL, "/auth/realms/copilot/overseas/user/register"):
					return jsonResp(200, envOK(map[string]any{"registered": true})), nil
				case strings.Contains(req.URL, "/billing/ide/trial"):
					trialPosted = true
					return jsonResp(tc.status, tc.body), nil
				case strings.Contains(req.URL, "/v2/billing/meter/daily-checkin"):
					return jsonResp(200, envOK(map[string]any{"checkedIn": true})), nil
				default:
					t.Errorf("unexpected url: %s", req.URL)
					return jsonResp(404, "not found"), nil
				}
			}
			start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderGlobal})
			poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderGlobal, State: start.State})
			if err != nil {
				t.Fatalf("PollLogin: %v", err)
			}
			if poll.Status != pluginapi.AuthLoginStatusSuccess {
				t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
			}
			if !trialPosted {
				t.Fatal("trial endpoint not called")
			}
			logger.mu.Lock()
			defer logger.mu.Unlock()
			for i, level := range logger.levels {
				if level == "warn" && strings.Contains(logger.logs[i], "trial") {
					t.Errorf("14051 trial must not log a warning: %q (%s)", logger.logs[i], level)
				}
			}
			foundClean := false
			for i, level := range logger.levels {
				if (level == "info" || level == "debug") && strings.Contains(logger.logs[i], "trial") {
					foundClean = true
				}
			}
			if !foundClean {
				t.Errorf("expected an info/debug trial log, got levels=%v logs=%v", logger.levels, logger.logs)
			}
		})
	}
}

func TestPollLoginCNCheckinAlreadyCheckedInLoggedCleanly(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		msg  string
	}{
		{name: "10001 already", code: 10001, msg: "今日已签到"},
		{name: "14001 already", code: 14001, msg: "already checked in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0).UTC()
			cfg := config.Default()
			cfg.PostLoginCheckin = true
			client := &fakeHTTPClient{}
			logger := &fakeLogger{}
			p := New(client, logger, func() config.Config { return cfg })
			p.SetClock(func() time.Time { return now })

			client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(req.URL, "/v2/plugin/auth/state"):
					return jsonResp(200, envOK(map[string]any{"state": "cn-checkin-state", "authUrl": "https://login.cn"})), nil
				case strings.Contains(req.URL, "/v2/plugin/auth/token"):
					return jsonResp(200, envOK(map[string]any{"accessToken": "cn-a", "refreshToken": "cn-r", "expiresIn": 3600, "domain": "www.codebuddy.cn"})), nil
				case strings.Contains(req.URL, "/v2/plugin/login/account"):
					return jsonResp(200, envOK(map[string]any{"uid": "cn-uid-ci"})), nil
				case strings.Contains(req.URL, "/daily-checkin"):
					return jsonResp(200, envCode(tc.code, tc.msg, nil)), nil
				default:
					t.Errorf("unexpected url: %s", req.URL)
					return jsonResp(404, "not found"), nil
				}
			}
			start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
			poll, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State})
			if err != nil {
				t.Fatalf("PollLogin: %v", err)
			}
			if poll.Status != pluginapi.AuthLoginStatusSuccess {
				t.Fatalf("status = %q msg=%q", poll.Status, poll.Message)
			}
			logger.mu.Lock()
			defer logger.mu.Unlock()
			for i, level := range logger.levels {
				if level == "warn" && strings.Contains(logger.logs[i], "checkin") {
					t.Errorf("already-checked-in must not log a warning: %q (%s)", logger.logs[i], level)
				}
			}
			foundClean := false
			for i, level := range logger.levels {
				if (level == "info" || level == "debug") && strings.Contains(logger.logs[i], "checkin") {
					foundClean = true
				}
			}
			if !foundClean {
				t.Errorf("expected an info/debug checkin log, got levels=%v logs=%v", logger.levels, logger.logs)
			}
		})
	}
}

func TestPollLoginCNCheckinOtherCodeWarns(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	cfg := config.Default()
	cfg.PostLoginCheckin = true
	client := &fakeHTTPClient{}
	logger := &fakeLogger{}
	p := New(client, logger, func() config.Config { return cfg })
	p.SetClock(func() time.Time { return now })

	client.handler = func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, "/v2/plugin/auth/state"):
			return jsonResp(200, envOK(map[string]any{"state": "cn-checkin-warn", "authUrl": "https://login.cn"})), nil
		case strings.Contains(req.URL, "/v2/plugin/auth/token"):
			return jsonResp(200, envOK(map[string]any{"accessToken": "cn-a", "refreshToken": "cn-r", "expiresIn": 3600, "domain": "www.codebuddy.cn"})), nil
		case strings.Contains(req.URL, "/v2/plugin/login/account"):
			return jsonResp(200, envOK(map[string]any{"uid": "cn-uid-ci-warn"})), nil
		case strings.Contains(req.URL, "/daily-checkin"):
			return jsonResp(200, envCode(50001, "unexpected failure", nil)), nil
		default:
			t.Errorf("unexpected url: %s", req.URL)
			return jsonResp(404, "not found"), nil
		}
	}
	start, _ := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if _, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{Provider: region.ProviderCN, State: start.State}); err != nil {
		t.Fatalf("PollLogin: %v", err)
	}
	logger.mu.Lock()
	defer logger.mu.Unlock()
	foundWarn := false
	for i, level := range logger.levels {
		if level == "warn" && strings.Contains(logger.logs[i], "checkin") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Errorf("expected warn log for non-idempotent checkin failure, got levels=%v logs=%v", logger.levels, logger.logs)
	}
}

func TestDecodeCountryEntriesHandlesRealAndLegacyShapes(t *testing.T) {
	// Real upstream: nested JSON string containing {"list":[IOS2/EnName/Code]}.
	raw := json.RawMessage(`"{\"list\":[{\"IOS2\":\"SG\",\"EnName\":\"Singapore\",\"Code\":\"65\",\"IOS3\":\"SGP\",\"Name\":\"新加坡\"}]}"`)
	entries, ok := decodeCountryEntries(raw)
	if !ok || len(entries) != 1 {
		t.Fatalf("decodeCountryEntries(real) = %+v ok=%v", entries, ok)
	}
	if entries[0].CountryName != "SG" || entries[0].CountryFullName != "Singapore" || entries[0].CountryCode != "65" {
		t.Errorf("real entry = %+v", entries[0])
	}
	// Direct array (no string wrapping).
	direct := json.RawMessage(`[{"IOS2":"US","EnName":"United States","Code":"1"}]`)
	entries, ok = decodeCountryEntries(direct)
	if !ok || len(entries) != 1 || entries[0].CountryName != "US" {
		t.Errorf("decodeCountryEntries(direct array) = %+v ok=%v", entries, ok)
	}
	// Legacy fields still work and take precedence.
	legacy := json.RawMessage(`"{\"list\":[{\"countryCode\":\"+1\",\"countryFullName\":\"United States\",\"countryName\":\"US\"}]}"`)
	entries, ok = decodeCountryEntries(legacy)
	if !ok || len(entries) != 1 || entries[0].CountryCode != "+1" || entries[0].CountryName != "US" {
		t.Errorf("decodeCountryEntries(legacy) = %+v ok=%v", entries, ok)
	}
}
