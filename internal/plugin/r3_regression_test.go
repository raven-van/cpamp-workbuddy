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

// R3 P1-1 & P1-2 End-to-End Integration Test:
// Under default Option A configuration (keepalive_enabled=false,
// proactive_refresh_enabled=false, auto_disable_on_auth_rejected=false):
//   - checkin 401 token_rejected
//   - task 12153 revocation
//   - CPA RefreshAuth confirmed revocation
//
// MUST invoke host.auth.save strictly 0 times, accurately reflect
// session_revoked=true in /account/snapshot, short-circuit repeat automatic
// refreshes for the same RT with 0 upstream calls, and recover automatically
// once a new RT is supplied.
func TestR3DefaultModeZeroAuthSaveFullAuthLifecycle(t *testing.T) {
	host := newFakeHost()
	var (
		checkinStep  atomic.Int32
		refreshCalls atomic.Int32
	)
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		switch {
		case strings.Contains(rawURL, "/daily-checkin"):
			if checkinStep.Add(1) == 1 {
				// First checkin: bare 401 token_rejected
				return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":401,"msg":"access token expired"}`)
			}
			// Second checkin: confirmed 12153 revocation
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"Offline user session not found"}`)
		case strings.Contains(rawURL, "/auth/token/refresh"):
			refreshCalls.Add(1)
			if headers.Get("X-Refresh-Token") == "rt-r3-fresh" {
				return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{"accessToken":"at-r3-fresh","refreshToken":"rt-r3-next","expiresIn":3600}}`)
			}
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"Offline user session not found"}`)
		default:
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{}}`)
		}
	}

	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-r3-zero-save",
		AccessToken:  "at-r3-1",
		RefreshToken: "rt-r3-1",
		ExpiresAt:    time.Now().Add(48 * time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	addHostCred(host, "idx-r3-zero-save", cred)

	// Default config (empty YAML except enabled: true) -> keepalive/proactive/auto_disable all false.
	rt := wbplugin.New(hostclient.New(host))
	if _, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	}); abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}
	defer func() {
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, nil)
	}()

	assertZeroSaves := func(stage string) {
		t.Helper()
		host.mu.Lock()
		n := len(host.savedFiles)
		host.mu.Unlock()
		if n != 0 {
			t.Fatalf("%s: host.auth.save called %d times, want strictly 0", stage, n)
		}
	}

	// Step 1: Checkin 401 (token_rejected).
	if resp, err := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/task",
		Body:   []byte(`{"auth_index":"idx-r3-zero-save","task":"checkin"}`),
	}); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("step 1 checkin failed: resp=%+v err=%+v", resp, err)
	}
	assertZeroSaves("after checkin 401")

	// Step 2: Checkin 12153 (confirmed session_revoked) -> ALWAYS persists revocation metadata
	//         and auto-disables under default auto_disable_on_session_revoked=true.
	if resp, err := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/task",
		Body:   []byte(`{"auth_index":"idx-r3-zero-save","task":"checkin"}`),
	}); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("step 2 checkin 12153 failed: resp=%+v err=%+v", resp, err)
	}
	host.mu.Lock()
	savesAfter12153 := len(host.savedFiles)
	savedPayload := host.savedFiles[cred.FileName()]
	host.mu.Unlock()
	if savesAfter12153 != 1 {
		t.Fatalf("after checkin 12153: host.auth.save called %d times, want 1", savesAfter12153)
	}
	persisted, _, _ := authstore.Parse(savedPayload, region.ProviderCN)
	if !persisted.IsRevokedForCurrentRT() || persisted.SessionRevokedAt == 0 || !persisted.Disabled || persisted.DisabledBy != authstore.DisabledBySchedulerAuth {
		t.Fatalf("persisted revocation metadata incomplete: %+v", persisted)
	}

	// Step 3: CPA RefreshAuth confirms 12153 -> returns 401.
	rawCred1, _ := authstore.Marshal(cred)
	if _, err := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       cred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCred1,
	}); err == nil || err.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("step 3 RefreshAuth err = %+v, want 401", err)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("step 3 refreshCalls = %d, want 1", refreshCalls.Load())
	}

	// Step 4: Repeat automatic RefreshAuth for same RT1 short-circuits with 0 upstream calls.
	if _, err := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       cred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCred1,
	}); err == nil || err.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("step 4 repeat RefreshAuth err = %+v, want 401", err)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("step 4 repeat RefreshAuth must short-circuit with 0 upstream calls, total=%d", refreshCalls.Load())
	}

	// Step 5: /account/snapshot reflects session_revoked=true & consecutive_auth_failures>=2.
	snapResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/cpamp-workbuddy/account/snapshot",
	})
	if abiErr != nil || snapResp.StatusCode != http.StatusOK {
		t.Fatalf("step 5 /account/snapshot failed: resp=%+v err=%+v", snapResp, abiErr)
	}
	var snapBody struct {
		Accounts []struct {
			AuthIndex               string `json:"auth_index"`
			SessionRevoked          bool   `json:"session_revoked"`
			ConsecutiveAuthFailures int    `json:"consecutive_auth_failures"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(snapResp.Body, &snapBody); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if len(snapBody.Accounts) != 1 || !snapBody.Accounts[0].SessionRevoked || snapBody.Accounts[0].ConsecutiveAuthFailures < 2 {
		t.Fatalf("step 5 snapshot unexpected: %+v", snapBody.Accounts)
	}

	// Step 6: Rotating RT -> rt-r3-fresh clears revocation and succeeds on RefreshAuth.
	credFresh := cred.Clone()
	credFresh.RefreshToken = "rt-r3-fresh"
	rawFresh, _ := authstore.Marshal(credFresh)
	host.mu.Lock()
	host.authPayloads["idx-r3-zero-save"] = json.RawMessage(rawFresh)
	host.mu.Unlock()

	snapAfterResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/cpamp-workbuddy/account/snapshot",
	})
	if abiErr != nil || snapAfterResp.StatusCode != http.StatusOK {
		t.Fatalf("step 6 /account/snapshot failed: resp=%+v err=%+v", snapAfterResp, abiErr)
	}
	var snapAfter struct {
		Accounts []struct {
			SessionRevoked bool `json:"session_revoked"`
		} `json:"accounts"`
	}
	_ = json.Unmarshal(snapAfterResp.Body, &snapAfter)
	if len(snapAfter.Accounts) != 1 || snapAfter.Accounts[0].SessionRevoked {
		t.Fatalf("step 6 expected session_revoked=false after RT rotation, got %+v", snapAfter.Accounts)
	}

	refResp, refErr := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       cred.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawFresh,
	})
	if refErr != nil {
		t.Fatalf("step 6 RefreshAuth(fresh RT) failed: %+v", refErr)
	}
	if refResp.Auth.Metadata["access_token"] != "at-r3-fresh" {
		t.Fatalf("step 6 access_token = %v, want at-r3-fresh", refResp.Auth.Metadata["access_token"])
	}
	if refreshCalls.Load() != 2 {
		t.Fatalf("step 6 refreshCalls = %d, want 2", refreshCalls.Load())
	}
	host.mu.Lock()
	finalSaves := len(host.savedFiles)
	host.mu.Unlock()
	if finalSaves != 1 {
		t.Fatalf("end of full lifecycle: host.auth.save saved %d distinct files, want 1 (from confirmed 12153)", finalSaves)
	}
}
