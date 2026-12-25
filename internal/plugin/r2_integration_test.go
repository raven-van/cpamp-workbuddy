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

// P1-4 + P2-3 + P1-7: Production Runtime RefreshAuth persists revocation across restart,
// management /status & /account/snapshot expose cn_profile/keepalive/proactive/session_revoked,
// and growth error 500 never leaks synthetic secrets.
func TestRuntimeRevocationPersistenceManagementObservabilityAndSecretRedaction(t *testing.T) {
	const secretAT = "SYNTHETIC_SECRET_AT_9981"
	var refreshCalls atomic.Int32

	host := newFakeHost()
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "/auth/token/refresh") {
			refreshCalls.Add(1)
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"offline user session not found ` + secretAT + `"}`)
		}
		return http.StatusInternalServerError, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":500,"msg":"growth secret ` + secretAT + `"}`)
	}
	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rt-obs",
		AccessToken:  secretAT,
		RefreshToken: "rt-obs-1",
		ExpiresAt:    time.Now().Add(48 * time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	addHostCred(host, "idx-rt-obs", cred)

	cfgYAML := []byte("enabled: true\nscheduler_enabled: true\ncn_profile: desktop\nkeepalive_enabled: false\nproactive_refresh_enabled: false\n")

	rt1 := wbplugin.New(hostclient.New(host))
	if _, abiErr := callRPC[map[string]any](t, rt1, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          cfgYAML,
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	}); abiErr != nil {
		t.Fatalf("rt1 register failed: %+v", abiErr)
	}

	rawCred, _ := authstore.Marshal(cred)
	_, refreshErr := callRPC[pluginapi.AuthRefreshResponse](t, rt1, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       cred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCred,
	})
	if refreshErr == nil || refreshErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("rt1 RefreshAuth err = %+v, want 401", refreshErr)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d, want 1", refreshCalls.Load())
	}
	_, _ = callRPC[map[string]any](t, rt1, pluginabi.MethodPluginShutdown, nil)

	// Simulate CPA saving persisted file into host authPayloads for restart.
	persistedCred := latestHostCred(t, host, "idx-rt-obs", cred.FileName(), region.ProviderCN)
	if !persistedCred.IsRevokedForCurrentRT() {
		t.Fatalf("expected persisted revoked_rt_fp on disk, got %+v", persistedCred)
	}
	persistedRaw, _ := authstore.Marshal(persistedCred)
	host.mu.Lock()
	host.authPayloads["idx-rt-obs"] = json.RawMessage(persistedRaw)
	host.mu.Unlock()

	// Brand-new Runtime instance (simulating restart).
	rt2 := wbplugin.New(hostclient.New(host))
	if _, abiErr := callRPC[map[string]any](t, rt2, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          cfgYAML,
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	}); abiErr != nil {
		t.Fatalf("rt2 register failed: %+v", abiErr)
	}
	defer func() {
		_, _ = callRPC[map[string]any](t, rt2, pluginabi.MethodPluginShutdown, nil)
	}()

	_, refreshErr2 := callRPC[pluginapi.AuthRefreshResponse](t, rt2, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       cred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  persistedRaw,
	})
	if refreshErr2 == nil || refreshErr2.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("rt2 RefreshAuth err = %+v, want 401", refreshErr2)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("post-restart RefreshAuth must make 0 upstream calls, got total=%d", refreshCalls.Load())
	}

	// P2-3: /status exposes cn_profile, keepalive_enabled, proactive_refresh_enabled.
	statusResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt2, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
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

	// P2-3: /account/snapshot exposes config flags + per-account cn_profile & session_revoked.
	snapResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt2, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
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
			Key            string `json:"key"`
			CNProfile      string `json:"cn_profile"`
			SessionRevoked bool   `json:"session_revoked"`
		} `json:"accounts"`
	}
	_ = json.Unmarshal(snapResp.Body, &snapBody)
	if snapBody.CNProfile != region.CNProfileDesktop || snapBody.KeepaliveEnabled || snapBody.ProactiveRefreshEnabled {
		t.Fatalf("/account/snapshot flags unexpected: %+v", snapBody)
	}
	if len(snapBody.Accounts) != 1 || snapBody.Accounts[0].CNProfile != region.CNProfileDesktop || !snapBody.Accounts[0].SessionRevoked {
		t.Fatalf("/account/snapshot accounts unexpected: %+v", snapBody.Accounts)
	}

	// P1-7: Management growth refresh 500 error never leaks synthetic secret.
	growthResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt2, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/growth/refresh",
		Body:   []byte(`{"auth_index":"idx-rt-obs"}`),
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
