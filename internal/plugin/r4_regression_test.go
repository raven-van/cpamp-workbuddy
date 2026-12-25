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

// R4 P1-1: Under default config (keepalive_enabled=false), management batch
// keepalive (/tasks/keepalive) and single-account keepalive (/account/task) on
// both an expired root credential and an auto-disabled credential MUST make 0
// upstream HTTP refresh calls and 0 host.auth.save calls.
func TestR4ManagementManualKeepaliveDisabledZeroRefreshAndSave(t *testing.T) {
	host := newFakeHost()
	var refreshCalls atomic.Int32
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "/auth/token/refresh") {
			refreshCalls.Add(1)
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`)
		}
		return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{}}`)
	}

	dueRoot := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-r4-due-root",
		AccessToken:  "at-due",
		RefreshToken: "rt-due",
		ExpiresAt:    time.Now().Add(-1 * time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	autoDis := authstore.Credential{
		Type:           region.ProviderCN,
		Realm:          string(region.RegionCN),
		UID:            "uid-r4-auto-dis",
		AccessToken:    "at-auto",
		RefreshToken:   "rt-auto",
		ExpiresAt:      time.Now().Add(-1 * time.Hour).Unix(),
		Disabled:       true,
		DisabledBy:     authstore.DisabledBySchedulerAuth,
		DisabledReason: "auto-disabled",
		CNProfile:      region.CNProfileDesktop,
	}
	addHostCred(host, "idx-due-root", dueRoot)
	addHostCred(host, "idx-auto-dis", autoDis)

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

	// 1. Batch manual keepalive.
	batchResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/tasks/keepalive",
	})
	if abiErr != nil || batchResp.StatusCode != http.StatusOK {
		t.Fatalf("batch keepalive failed: resp=%+v err=%+v", batchResp, abiErr)
	}
	var batchItem struct {
		Skipped        int `json:"skipped"`
		AccountResults []struct {
			AuthIndex string `json:"auth_index"`
			Status    string `json:"status"`
		} `json:"account_results"`
	}
	if err := json.Unmarshal(batchResp.Body, &batchItem); err != nil {
		t.Fatalf("unmarshal batch keepalive: %v", err)
	}
	if len(batchItem.AccountResults) != 2 || batchItem.Skipped != 2 {
		t.Fatalf("unexpected batch keepalive item: %+v", batchItem)
	}
	for _, r := range batchItem.AccountResults {
		if r.Status != "skipped_keepalive_disabled" {
			t.Fatalf("batch keepalive %s status = %q, want skipped_keepalive_disabled", r.AuthIndex, r.Status)
		}
	}

	// 2. Single-account manual keepalive for both due root and auto-disabled.
	for _, idx := range []string{"idx-due-root", "idx-auto-dis"} {
		oneResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/cpamp-workbuddy/account/task",
			Body:   []byte(`{"auth_index":"` + idx + `","task":"keepalive"}`),
		})
		if abiErr != nil || oneResp.StatusCode != http.StatusOK {
			t.Fatalf("single keepalive %s failed: resp=%+v err=%+v", idx, oneResp, abiErr)
		}
		var body struct {
			Run struct {
				AccountResults []struct {
					Status string `json:"status"`
				} `json:"account_results"`
			} `json:"run"`
		}
		if err := json.Unmarshal(oneResp.Body, &body); err != nil {
			t.Fatalf("unmarshal single keepalive: %v", err)
		}
		if len(body.Run.AccountResults) != 1 || body.Run.AccountResults[0].Status != "skipped_keepalive_disabled" {
			t.Fatalf("single keepalive %s results = %+v, want skipped_keepalive_disabled", idx, body.Run.AccountResults)
		}
	}

	if refreshCalls.Load() != 0 {
		t.Fatalf("default mode manual keepalive made %d upstream refresh calls, want 0", refreshCalls.Load())
	}
	host.mu.Lock()
	saves := len(host.savedFiles)
	host.mu.Unlock()
	if saves != 0 {
		t.Fatalf("default mode manual keepalive made %d host.auth.save calls, want 0", saves)
	}
}

// R4 P1-2: All RPC entries carrying Host.AuthDir (including MethodModelStatic,
// MethodModelForAuth, MethodQuotaFetch, MethodQuotaReset) propagate AuthDir to
// the scheduler so root files can save on opt-in skip-tasks while subdirectory
// files are conservatively rejected before refresh or save.
func TestR4AllRPCEndpointsObserveHostAuthDir(t *testing.T) {
	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-r4-dir-obs",
		AccessToken:  "at-dir-obs",
		RefreshToken: "rt-dir-obs",
		ExpiresAt:    time.Now().Add(48 * time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	rawCred, _ := authstore.Marshal(cred)

	rpcCases := []struct {
		name   string
		invoke func(t *testing.T, rt *wbplugin.Runtime)
	}{
		{
			name: "models_static",
			invoke: func(t *testing.T, rt *wbplugin.Runtime) {
				_, abiErr := callRPC[pluginapi.ModelResponse](t, rt, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
					Host: pluginapi.HostConfigSummary{AuthDir: "/data/auth"},
				})
				if abiErr != nil {
					t.Fatalf("MethodModelStatic: %+v", abiErr)
				}
			},
		},
		{
			name: "models_for_auth",
			invoke: func(t *testing.T, rt *wbplugin.Runtime) {
				_, abiErr := callRPC[pluginapi.ModelResponse](t, rt, pluginabi.MethodModelForAuth, pluginapi.AuthModelRequest{
					AuthID:       cred.FileName(),
					AuthProvider: region.ProviderCN,
					StorageJSON:  rawCred,
					Host:         pluginapi.HostConfigSummary{AuthDir: "/data/auth"},
				})
				if abiErr != nil {
					t.Fatalf("MethodModelForAuth: %+v", abiErr)
				}
			},
		},
		{
			name: "quota_fetch",
			invoke: func(t *testing.T, rt *wbplugin.Runtime) {
				_, _ = callRPC[pluginapi.QuotaFetchResponse](t, rt, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
					AuthIndex:   "idx-root",
					AuthID:      cred.FileName(),
					Provider:    region.ProviderCN,
					StorageJSON: rawCred,
					Host:        pluginapi.HostConfigSummary{AuthDir: "/data/auth"},
				})
			},
		},
		{
			name: "quota_reset",
			invoke: func(t *testing.T, rt *wbplugin.Runtime) {
				_, _ = callRPC[pluginapi.QuotaResetResponse](t, rt, pluginabi.MethodQuotaReset, pluginapi.QuotaResetRequest{
					AuthIndex:   "idx-root",
					AuthID:      cred.FileName(),
					Provider:    region.ProviderCN,
					StorageJSON: rawCred,
					Host:        pluginapi.HostConfigSummary{AuthDir: "/data/auth"},
				})
			},
		},
	}

	for _, tc := range rpcCases {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
				return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{}}`)
			}
			host.mu.Lock()
			host.authFiles = append(host.authFiles, pluginapi.HostAuthFileEntry{
				ID:        cred.FileName(),
				AuthIndex: "idx-root",
				Name:      cred.FileName(),
				Path:      "/data/auth/" + cred.FileName(),
				Provider:  region.ProviderCN,
			})
			host.authPayloads["idx-root"] = json.RawMessage(rawCred)
			host.mu.Unlock()

			rt := wbplugin.New(hostclient.New(host))
			if _, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
				"config_yaml":          []byte("enabled: true\n"),
				"schema_version":       pluginabi.SchemaVersion,
				"multi_auth_providers": true,
			}); abiErr != nil {
				t.Fatalf("register: %+v", abiErr)
			}
			defer func() {
				_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, nil)
			}()

			// Before observing Host.AuthDir, absolute path is conservatively refused.
			preResp, preErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
				Method: http.MethodPost,
				Path:   "/v0/management/cpamp-workbuddy/account/skip-tasks",
				Body:   []byte(`{"auth_index":"idx-root","skip_tasks":true}`),
			})
			if preErr != nil || preResp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 before AuthDir observed, got status=%d err=%+v", preResp.StatusCode, preErr)
			}

			// Observe Host.AuthDir via the RPC endpoint under test.
			tc.invoke(t, rt)

			// Now root file /data/auth/<name> is provably in AuthDir root and allowed!
			postResp, postErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
				Method: http.MethodPost,
				Path:   "/v0/management/cpamp-workbuddy/account/skip-tasks",
				Body:   []byte(`{"auth_index":"idx-root","skip_tasks":true}`),
			})
			if postErr != nil || postResp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 after AuthDir observed via %s, got status=%d body=%s err=%+v", tc.name, postResp.StatusCode, string(postResp.Body), postErr)
			}
		})
	}
}

// R4 P2-4: /status exposes session_revoked_accounts reflecting confirmed
// revocations and drops back to 0 once RT rotates.
func TestR4StatusExposesSessionRevokedAccounts(t *testing.T) {
	host := newFakeHost()
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		if strings.Contains(rawURL, "/daily-checkin") {
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"Offline user session not found"}`)
		}
		return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{}}`)
	}

	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-r4-status-rev",
		AccessToken:  "at-status-1",
		RefreshToken: "rt-status-1",
		ExpiresAt:    time.Now().Add(48 * time.Hour).Unix(),
		CNProfile:    region.CNProfileDesktop,
	}
	addHostCred(host, "idx-status-rev", cred)

	rt := wbplugin.New(hostclient.New(host))
	if _, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	}); abiErr != nil {
		t.Fatalf("register: %+v", abiErr)
	}
	defer func() {
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, nil)
	}()

	getStatusRevoked := func() int {
		t.Helper()
		resp, err := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
			Method: http.MethodGet,
			Path:   "/v0/management/cpamp-workbuddy/status",
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("/status failed: resp=%+v err=%+v", resp, err)
		}
		var body struct {
			SessionRevokedAccounts int `json:"session_revoked_accounts"`
		}
		if err := json.Unmarshal(resp.Body, &body); err != nil {
			t.Fatalf("unmarshal /status: %v", err)
		}
		return body.SessionRevokedAccounts
	}

	if got := getStatusRevoked(); got != 0 {
		t.Fatalf("initial session_revoked_accounts = %d, want 0", got)
	}

	// Trigger checkin -> 12153 records memory revocation.
	if resp, err := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/account/task",
		Body:   []byte(`{"auth_index":"idx-status-rev","task":"checkin"}`),
	}); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("checkin 12153 failed: resp=%+v err=%+v", resp, err)
	}

	if got := getStatusRevoked(); got != 1 {
		t.Fatalf("session_revoked_accounts after 12153 = %d, want 1", got)
	}

	// Rotate RT -> session_revoked_accounts returns to 0.
	fresh := cred.Clone()
	fresh.RefreshToken = "rt-status-fresh"
	rawFresh, _ := authstore.Marshal(fresh)
	host.mu.Lock()
	host.authPayloads["idx-status-rev"] = json.RawMessage(rawFresh)
	host.mu.Unlock()

	if got := getStatusRevoked(); got != 0 {
		t.Fatalf("session_revoked_accounts after RT rotation = %d, want 0", got)
	}
}
