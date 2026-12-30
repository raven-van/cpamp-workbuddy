package plugin_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	wbplugin "github.com/raven-van/cpamp-workbuddy/internal/plugin"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func addHostCred(h *fakeHost, authIndex string, cred authstore.Credential) {
	raw, _ := authstore.Marshal(cred)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.authFiles = append(h.authFiles, pluginapi.HostAuthFileEntry{
		ID:        cred.FileName(),
		Name:      cred.FileName(),
		AuthIndex: authIndex,
		Provider:  cred.ProviderID(),
		Type:      cred.ProviderID(),
	})
	h.authPayloads[authIndex] = json.RawMessage(raw)
}

func latestHostCred(t *testing.T, h *fakeHost, authIndex, fileName, provider string) authstore.Credential {
	t.Helper()
	h.mu.Lock()
	raw := h.savedFiles[fileName]
	if len(raw) == 0 {
		raw = h.authPayloads[authIndex]
	}
	rawCopy := append([]byte(nil), raw...)
	h.mu.Unlock()
	c, handled, err := authstore.Parse(rawCopy, provider)
	if err != nil || !handled {
		t.Fatalf("Parse(%s): handled=%v err=%v", fileName, handled, err)
	}
	return c
}

// P1-5: Production Runtime wiring maps bare 401 (ErrAuthRejected) on keepalive
// to a non-penalizing transient error: 0 failure increment, never auto-disabled.
func TestRuntimeBare401NeverPenalizesOrDisablesAccount(t *testing.T) {
	host := newFakeHost()
	var refreshHits atomic.Int32
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "/auth/token/refresh") {
			refreshHits.Add(1)
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":401,"msg":"unauthorized"}`)
		}
		return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{}}`)
	}
	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-bare401",
		AccessToken:  "at-bare401",
		RefreshToken: "rt-bare401",
		ExpiresAt:    time.Now().Add(5 * time.Minute).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	addHostCred(host, "idx-bare401", cred)

	rt := wbplugin.New(hostclient.New(host))
	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\nscheduler_enabled: true\ncheckin_enabled: false\nactivity_enabled: false\ntravel_enabled: false\nkeepalive_enabled: true\nproactive_refresh_enabled: true\nauto_disable_on_auth_rejected: true\nauth_failure_disable_threshold: 1\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	})
	if abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}
	defer func() {
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, nil)
	}()

	for i := range 3 {
		resp, err := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/cpamp-workbuddy/account/task",
			Body:   []byte(`{"auth_index":"idx-bare401","task":"keepalive"}`),
		})
		if err != nil {
			t.Fatalf("keepalive trigger %d ABI err: %+v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("keepalive trigger %d status=%d body=%s", i, resp.StatusCode, string(resp.Body))
		}
	}
	// Also exercise proactive refresh before checkin when token is within proactive window:
	// bare 401 on refresh must still NOT penalize or auto-disable the account.
	if resp, err := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/task",
		Body:   []byte(`{"auth_index":"idx-bare401","task":"checkin"}`),
	}); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("proactive checkin trigger failed: resp=%+v err=%+v", resp, err)
	}

	got := latestHostCred(t, host, "idx-bare401", cred.FileName(), region.ProviderCN)
	if refreshHits.Load() < 4 {
		t.Fatalf("expected >= 4 refresh calls (3 keepalive + 1 proactive), got %d", refreshHits.Load())
	}
	if got.ConsecutiveAuthFailures != 0 || got.Disabled || got.IsRevokedForCurrentRT() {
		t.Fatalf("bare 401 penalized/disabled healthy account: %+v", got)
	}
}

// R3 P1-1/P1-2 + P2-2 + P2-3 + P1-7: Under default Option A config, RefreshAuth
// and maintenance tasks make ZERO host.auth.save calls; in-process revocation
// guard reflects session_revoked in /account/snapshot and short-circuits repeat
// refreshes; CN Desktop growth refresh short-circuits with 0 upstream calls;
// CN Legacy growth error 500 never leaks synthetic secrets.
func TestRuntimeRevocationPersistenceManagementObservabilityAndSecretRedaction(t *testing.T) {
	const secretAT = "SYNTHETIC_SECRET_AT_9981"
	var refreshCalls atomic.Int32
	var growthCalls atomic.Int32

	host := newFakeHost()
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "/auth/token/refresh") {
			refreshCalls.Add(1)
			if headers.Get("X-Refresh-Token") == "rt-obs-2" {
				return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{"accessToken":"at-obs-2","refreshToken":"rt-obs-3","expiresIn":3600}}`)
			}
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"offline user session not found ` + secretAT + `"}`)
		}
		if strings.Contains(rawURL, "/activity/growth/") {
			growthCalls.Add(1)
		}
		return http.StatusInternalServerError, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":500,"msg":"growth secret ` + secretAT + `"}`)
	}
	desktopCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rt-obs",
		AccessToken:  secretAT,
		RefreshToken: "rt-obs-1",
		ExpiresAt:    time.Now().Add(48 * time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	legacyCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rt-legacy",
		AccessToken:  secretAT,
		RefreshToken: "rt-legacy-1",
		ExpiresAt:    time.Now().Add(48 * time.Hour).Unix(),
		CNProfile:    region.CNProfileLegacy,
	}
	addHostCred(host, "idx-rt-obs", desktopCred)
	addHostCred(host, "idx-rt-legacy", legacyCred)

	cfgYAML := []byte("enabled: true\nscheduler_enabled: true\ncn_profile: desktop\nkeepalive_enabled: false\nproactive_refresh_enabled: false\nauto_disable_on_auth_rejected: false\n")

	rt := wbplugin.New(hostclient.New(host))
	if _, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          cfgYAML,
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	}); abiErr != nil {
		t.Fatalf("rt register failed: %+v", abiErr)
	}
	defer func() {
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, nil)
	}()

	rawCred, _ := authstore.Marshal(desktopCred)
	_, refreshErr := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       desktopCred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCred,
	})
	if refreshErr == nil || refreshErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("RefreshAuth err = %+v, want 401", refreshErr)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d, want 1", refreshCalls.Load())
	}

	// Confirmed 12153 asynchronously persists revocation metadata bound to RT1.
	deadline := time.Now().Add(2 * time.Second)
	var savedPayload json.RawMessage
	for time.Now().Before(deadline) {
		host.mu.Lock()
		savedPayload = host.savedFiles[desktopCred.FileName()]
		host.mu.Unlock()
		if len(savedPayload) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(savedPayload) == 0 {
		t.Fatalf("confirmed 12153 RefreshAuth must persist revocation metadata")
	}
	persisted, _, parseErr := authstore.Parse(savedPayload, region.ProviderCN)
	if parseErr != nil || !persisted.IsRevokedForCurrentRT() {
		t.Fatalf("persisted RefreshAuth revocation metadata invalid: cred=%+v err=%v", persisted, parseErr)
	}

	// Second automatic RefreshAuth with same RT1 short-circuits with 0 upstream calls.
	_, refreshErr2 := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       desktopCred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCred,
	})
	if refreshErr2 == nil || refreshErr2.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("repeat RefreshAuth err = %+v, want 401", refreshErr2)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("repeat RefreshAuth must make 0 upstream calls, got total=%d", refreshCalls.Load())
	}

	// /status exposes cn_profile, keepalive_enabled, proactive_refresh_enabled.
	statusResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/cpamp-workbuddy/status",
	})
	if abiErr != nil || statusResp.StatusCode != http.StatusOK {
		t.Fatalf("/status failed: resp=%+v err=%+v", statusResp, abiErr)
	}
	var statusBody map[string]any
	_ = json.Unmarshal(statusResp.Body, &statusBody)
	if statusBody["cn_profile"] != region.CNProfileDesktop {
		t.Fatalf("/status cn_profile = %v, want desktop", statusBody["cn_profile"])
	}
	if statusBody["keepalive_enabled"] != false || statusBody["proactive_refresh_enabled"] != false {
		t.Fatalf("/status keepalive/proactive = %v/%v, want false/false", statusBody["keepalive_enabled"], statusBody["proactive_refresh_enabled"])
	}

	// /account/snapshot reflects in-memory session_revoked=true for desktopCred without disk writes.
	snapResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/cpamp-workbuddy/account/snapshot",
	})
	if abiErr != nil || snapResp.StatusCode != http.StatusOK {
		t.Fatalf("/account/snapshot failed: resp=%+v err=%+v", snapResp, abiErr)
	}
	var snapBody struct {
		CNProfile               string `json:"cn_profile"`
		KeepaliveEnabled        bool   `json:"keepalive_enabled"`
		ProactiveRefreshEnabled bool   `json:"proactive_refresh_enabled"`
		Accounts                []struct {
			AuthIndex      string `json:"auth_index"`
			CNProfile      string `json:"cn_profile"`
			SessionRevoked bool   `json:"session_revoked"`
		} `json:"accounts"`
	}
	_ = json.Unmarshal(snapResp.Body, &snapBody)
	if snapBody.CNProfile != region.CNProfileDesktop || snapBody.KeepaliveEnabled || snapBody.ProactiveRefreshEnabled {
		t.Fatalf("/account/snapshot flags unexpected: %+v", snapBody)
	}
	foundDesktop := false
	for _, a := range snapBody.Accounts {
		if a.AuthIndex == "idx-rt-obs" {
			foundDesktop = true
			if a.CNProfile != region.CNProfileDesktop || !a.SessionRevoked {
				t.Fatalf("/account/snapshot desktop account unexpected: %+v", a)
			}
		}
	}
	if !foundDesktop {
		t.Fatalf("idx-rt-obs missing from /account/snapshot: %+v", snapBody.Accounts)
	}

	// Rotating to RT2 clears revocation guard automatically.
	relogged := desktopCred.Clone()
	relogged.RefreshToken = "rt-obs-2"
	reloggedRaw, _ := authstore.Marshal(relogged)
	refResp, refErr := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       desktopCred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  reloggedRaw,
	})
	if refErr != nil {
		t.Fatalf("relogged RT2 RefreshAuth err = %+v", refErr)
	}
	if refResp.Auth.Metadata["access_token"] != "at-obs-2" {
		t.Fatalf("relogged RT2 access_token = %v, want at-obs-2", refResp.Auth.Metadata["access_token"])
	}

	// Neon P2-2: CN Desktop growth refresh short-circuits with 0 upstream HTTP calls.
	growthDesktopResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/growth/refresh",
		Body:   []byte(`{"auth_index":"idx-rt-obs"}`),
	})
	if abiErr != nil || growthDesktopResp.StatusCode != http.StatusOK {
		t.Fatalf("desktop growth refresh = (%+v, %+v), want 200 snapshot", growthDesktopResp, abiErr)
	}
	if growthCalls.Load() != 0 {
		t.Fatalf("CN Desktop growth refresh must make 0 upstream calls, got %d", growthCalls.Load())
	}

	// P1-7: Management growth refresh 500 error on CN Legacy never leaks synthetic secret.
	growthResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/growth/refresh",
		Body:   []byte(`{"auth_index":"idx-rt-legacy"}`),
	})
	if abiErr != nil {
		t.Fatalf("growth refresh ABI err: %+v", abiErr)
	}
	if growthResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("growth status = %d, want 500", growthResp.StatusCode)
	}
	if strings.Contains(string(growthResp.Body), secretAT) {
		t.Fatalf("management growth error leaked secret: %s", string(growthResp.Body))
	}
}
