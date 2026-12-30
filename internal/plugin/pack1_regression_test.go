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
	"github.com/raven-van/cpamp-workbuddy/internal/executor"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	wbplugin "github.com/raven-van/cpamp-workbuddy/internal/plugin"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// simulateCPAMergeExistingAuthMetadata mirrors CPA v8.1.37+ MergeExistingAuthMetadata
// + FileTokenStore.Save so relogin auto-reenable vs manual-disable preservation is
// verified end-to-end against AuthData produced by PollLogin.
func simulateCPAMergeExistingAuthMetadata(t *testing.T, ad pluginapi.AuthData, existingRaw []byte) (bool, map[string]any) {
	t.Helper()
	var existing map[string]any
	if err := json.Unmarshal(existingRaw, &existing); err != nil {
		t.Fatalf("unmarshal existing: %v", err)
	}
	targetDisabled := ad.Disabled
	targetMeta := make(map[string]any, len(ad.Metadata)+len(existing))
	for k, v := range ad.Metadata {
		targetMeta[k] = v
	}
	if _, explicitlySet := targetMeta["disabled"]; !explicitlySet {
		if d, ok := existing["disabled"].(bool); ok {
			targetDisabled = d
		}
	}
	for k, v := range existing {
		if _, exists := targetMeta[k]; !exists {
			targetMeta[k] = v
		}
	}
	targetMeta["disabled"] = targetDisabled
	return targetDisabled, targetMeta
}

// TestPack1PHXSessionRevokedEndToEndRegression reproduces the exact PHX
// incident under default config (auto_disable_on_auth_rejected: false,
// auto_disable_on_session_revoked: true):
//  1. Executor.Execute / ExecuteStream receives 401 12153 -> returns
//     terminal_unauthorized (401, CredentialScoped: true).
//  2. Async persistence writes session_revoked_at, revoked_rt_fp,
//     consecutive_auth_failures=1, disabled=true, disabled_by="scheduler_auth".
//  3. Next Executor request with the same credential short-circuits locally
//     with terminal_unauthorized and ZERO upstream HTTP calls.
//  4. RefreshAuth receiving 401 12153 also persists revocation metadata + disabled=true.
//  5. Re-login over scheduler_auth auto-disabled account sets ClearAutoDisabled=true
//     so CPA restores disabled=false; re-login over manually disabled account
//     preserves disabled=true.
//  6. Subdirectory auth file hitting 401 12153 makes 0 AuthSave calls yet still
//     short-circuits the next request with 0 upstream HTTP calls.
func TestPack1PHXSessionRevokedEndToEndRegression(t *testing.T) {
	host := newFakeHost()
	var (
		chatCalls    atomic.Int32
		refreshCalls atomic.Int32
		loginUID     atomic.Value
	)
	loginUID.Store("uid-phx-exec")

	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		switch {
		case strings.Contains(rawURL, "/chat/completions"):
			chatCalls.Add(1)
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"Offline user session not found"}`)
		case strings.Contains(rawURL, "/auth/token/refresh"):
			refreshCalls.Add(1)
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"Offline user session not found"}`)
		case strings.Contains(rawURL, "/v2/plugin/auth/state"):
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{"state":"st-phx","authUrl":"https://login.cn/phx"}}`)
		case strings.Contains(rawURL, "/v2/plugin/auth/token"):
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{"accessToken":"at-phx-relogin","refreshToken":"rt-phx-relogin","expiresIn":7200,"domain":"www.codebuddy.cn"}}`)
		case strings.Contains(rawURL, "/v2/plugin/login/account"):
			uid, _ := loginUID.Load().(string)
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{"uid":"` + uid + `","nickname":"PHXUser"}}`)
		default:
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"data":{}}`)
		}
	}

	credExec := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-phx-exec",
		AccessToken:  "at-phx-1",
		RefreshToken: "rt-phx-1",
		ExpiresAt:    time.Now().Add(24 * time.Hour).Unix(),
	}
	credRef := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-phx-ref",
		AccessToken:  "at-phx-ref-1",
		RefreshToken: "rt-phx-ref-1",
		ExpiresAt:    time.Now().Add(24 * time.Hour).Unix(),
	}
	credManual := authstore.Credential{
		Type:           region.ProviderCN,
		Realm:          string(region.RegionCN),
		UID:            "uid-phx-manual",
		AccessToken:    "at-phx-man-1",
		RefreshToken:   "rt-phx-man-1",
		ExpiresAt:      time.Now().Add(24 * time.Hour).Unix(),
		Disabled:       true,
		DisabledBy:     "user",
		DisabledReason: "manually disabled by operator",
	}
	credSubdir := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-phx-subdir",
		AccessToken:  "at-phx-sub-1",
		RefreshToken: "rt-phx-sub-1",
		ExpiresAt:    time.Now().Add(24 * time.Hour).Unix(),
	}

	addHostCred(host, "idx-phx-exec", credExec)
	addHostCred(host, "idx-phx-ref", credRef)
	addHostCred(host, "idx-phx-manual", credManual)
	// Add subdirectory auth entry with slash in ID so host.auth.save is refused.
	rawSub, _ := authstore.Marshal(credSubdir)
	host.mu.Lock()
	host.authFiles = append(host.authFiles, pluginapi.HostAuthFileEntry{
		ID:        "nested/" + credSubdir.FileName(),
		AuthIndex: "idx-phx-subdir",
		Name:      "nested/" + credSubdir.FileName(),
		Provider:  region.ProviderCN,
		Type:      region.ProviderCN,
	})
	host.authPayloads["idx-phx-subdir"] = rawSub
	host.mu.Unlock()

	rt := wbplugin.New(hostclient.New(host))
	// Default auth-disable config: auto_disable_on_auth_rejected=false, auto_disable_on_session_revoked=true.
	// Disable periodic background schedule loop so wall-clock hour does not fire unrelated tasks.
	if _, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml":          []byte("enabled: true\npost_login_checkin: false\nscheduler_enabled: false\ncn_max_rpm: 0\ncn_revocation_breaker_enabled: false\n"),
		"schema_version":       pluginabi.SchemaVersion,
		"multi_auth_providers": true,
	}); abiErr != nil {
		t.Fatalf("register failed: %+v", abiErr)
	}
	defer func() {
		_, _ = callRPC[map[string]any](t, rt, pluginabi.MethodPluginShutdown, nil)
	}()

	waitSaved := func(fileName string) json.RawMessage {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			host.mu.Lock()
			raw, ok := host.savedFiles[fileName]
			host.mu.Unlock()
			if ok && len(raw) > 0 {
				return raw
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for async AuthSave of %s", fileName)
		return nil
	}

	// 1. Executor.Execute hits 401 12153 -> returns terminal_unauthorized.
	rawExec, _ := authstore.Marshal(credExec)
	_, execErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       credExec.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawExec,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hello"}]}`),
	})
	if execErr == nil || execErr.Code != executor.ErrorCodeTerminalUnauthorized || execErr.HTTPStatus != http.StatusUnauthorized || !execErr.CredentialScoped {
		t.Fatalf("step 1 Execute err = %+v, want 401 terminal_unauthorized CredentialScoped=true", execErr)
	}
	if chatCalls.Load() != 1 {
		t.Fatalf("step 1 chatCalls = %d, want 1", chatCalls.Load())
	}

	// 2. Async persistence writes revoked_rt_fp, session_revoked_at, consecutive_auth_failures=1, disabled=true, disabled_by=scheduler_auth.
	savedExecRaw := waitSaved(credExec.FileName())
	persistedExec, _, err := authstore.Parse(savedExecRaw, region.ProviderCN)
	if err != nil {
		t.Fatalf("parse persisted credExec: %v", err)
	}
	if !persistedExec.IsRevokedForCurrentRT() || persistedExec.SessionRevokedAt == 0 || persistedExec.ConsecutiveAuthFailures != 1 {
		t.Fatalf("step 2 persisted revocation metadata incomplete: %+v", persistedExec)
	}
	if !persistedExec.Disabled || persistedExec.DisabledBy != authstore.DisabledBySchedulerAuth {
		t.Fatalf("step 2 expected disabled=true disabled_by=scheduler_auth, got disabled=%v by=%q", persistedExec.Disabled, persistedExec.DisabledBy)
	}

	// Update fakeHost authPayloads so subsequent PollLogin sees the persisted auto-disabled file.
	host.mu.Lock()
	host.authPayloads["idx-phx-exec"] = savedExecRaw
	host.mu.Unlock()

	// 3. Immediate second request (even using the old StorageJSON without revoked_rt_fp!)
	//    short-circuits with terminal_unauthorized and ZERO upstream HTTP calls.
	_, execErr2 := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       credExec.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawExec,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"second"}]}`),
	})
	if execErr2 == nil || execErr2.Code != executor.ErrorCodeTerminalUnauthorized || execErr2.HTTPStatus != http.StatusUnauthorized || !execErr2.CredentialScoped {
		t.Fatalf("step 3 short-circuit err = %+v, want 401 terminal_unauthorized", execErr2)
	}
	if chatCalls.Load() != 1 {
		t.Fatalf("step 3 short-circuit must make 0 upstream calls, chatCalls=%d", chatCalls.Load())
	}

	// Also verify streaming entrypoint short-circuits with 0 upstream calls.
	_, streamErr := callRPC[map[string]any](t, rt, pluginabi.MethodExecutorExecuteStream, pluginapi.ExecutorRequest{
		AuthID:       credExec.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawExec,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","stream":true,"messages":[{"role":"user","content":"stream"}]}`),
	})
	if streamErr == nil || streamErr.Code != executor.ErrorCodeTerminalUnauthorized || streamErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("step 3 stream short-circuit err = %+v, want 401 terminal_unauthorized", streamErr)
	}
	if chatCalls.Load() != 1 {
		t.Fatalf("step 3 stream short-circuit must make 0 upstream calls, chatCalls=%d", chatCalls.Load())
	}

	// 4. RefreshAuth hitting 12153 on credRef also persists revocation metadata + disabled=true asynchronously.
	rawRef, _ := authstore.Marshal(credRef)
	_, refErr := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       credRef.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawRef,
	})
	if refErr == nil || refErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("step 4 RefreshAuth err = %+v, want 401", refErr)
	}
	savedRefRaw := waitSaved(credRef.FileName())
	persistedRef, _, _ := authstore.Parse(savedRefRaw, region.ProviderCN)
	if !persistedRef.IsRevokedForCurrentRT() || persistedRef.SessionRevokedAt == 0 || !persistedRef.Disabled || persistedRef.DisabledBy != authstore.DisabledBySchedulerAuth {
		t.Fatalf("step 4 RefreshAuth persisted revocation incomplete: %+v", persistedRef)
	}

	// 5a. Re-login over scheduler_auth auto-disabled credExec -> CPA merge restores disabled=false & clears revocation fields.
	loginUID.Store(credExec.UID)
	start1, abiErr := callRPC[pluginapi.AuthLoginStartResponse](t, rt, pluginabi.MethodAuthLoginStart, pluginapi.AuthLoginStartRequest{
		Provider: region.ProviderCN,
	})
	if abiErr != nil {
		t.Fatalf("step 5a StartLogin: %+v", abiErr)
	}
	poll1, abiErr := callRPC[pluginapi.AuthLoginPollResponse](t, rt, pluginabi.MethodAuthLoginPoll, pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    start1.State,
	})
	if abiErr != nil || poll1.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("step 5a PollLogin: status=%q err=%+v", poll1.Status, abiErr)
	}
	finalDisabled1, finalMeta1 := simulateCPAMergeExistingAuthMetadata(t, poll1.Auth, savedExecRaw)
	if finalDisabled1 {
		t.Fatalf("step 5a relogin over scheduler_auth auto-disabled account must re-enable it: meta=%+v", finalMeta1)
	}
	if finalMeta1["disabled_by"] != "" || finalMeta1["disabled_reason"] != "" || finalMeta1["revoked_rt_fp"] != "" || finalMeta1["session_revoked_at"] != "" {
		t.Fatalf("step 5a relogin must clear disabled_by/disabled_reason/revoked_rt_fp/session_revoked_at: %+v", finalMeta1)
	}

	// 5b. Re-login over manually disabled credManual -> CPA merge preserves disabled=true.
	loginUID.Store(credManual.UID)
	start2, abiErr := callRPC[pluginapi.AuthLoginStartResponse](t, rt, pluginabi.MethodAuthLoginStart, pluginapi.AuthLoginStartRequest{
		Provider: region.ProviderCN,
	})
	if abiErr != nil {
		t.Fatalf("step 5b StartLogin: %+v", abiErr)
	}
	poll2, abiErr := callRPC[pluginapi.AuthLoginPollResponse](t, rt, pluginabi.MethodAuthLoginPoll, pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    start2.State,
	})
	if abiErr != nil || poll2.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("step 5b PollLogin: status=%q err=%+v", poll2.Status, abiErr)
	}
	rawManual, _ := authstore.Marshal(credManual)
	finalDisabled2, finalMeta2 := simulateCPAMergeExistingAuthMetadata(t, poll2.Auth, rawManual)
	if !finalDisabled2 {
		t.Fatalf("step 5b relogin over manually disabled account must preserve disabled=true: meta=%+v", finalMeta2)
	}

	// 6. Subdirectory auth file hitting 401 12153 in Executor makes 0 AuthSave calls yet short-circuits next request.
	chatBeforeSub := chatCalls.Load()
	_, subErr1 := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       "nested/" + credSubdir.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawSub,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"subdir1"}]}`),
	})
	if subErr1 == nil || subErr1.Code != executor.ErrorCodeTerminalUnauthorized {
		t.Fatalf("step 6 first subdir request err = %+v, want terminal_unauthorized", subErr1)
	}
	// Quiesce ensures async persistence goroutine finishes cleanly before checking savedFiles.
	if _, qErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginQuiesce, nil); qErr != nil {
		t.Fatalf("step 6 Quiesce err: %+v", qErr)
	}
	host.mu.Lock()
	_, subSavedBase := host.savedFiles[credSubdir.FileName()]
	_, subSavedNested := host.savedFiles["nested/"+credSubdir.FileName()]
	host.mu.Unlock()
	if subSavedBase || subSavedNested {
		t.Fatal("step 6 subdirectory auth file must NEVER be written via host.auth.save")
	}

	_, subErr2 := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       "nested/" + credSubdir.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawSub,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"subdir2"}]}`),
	})
	if subErr2 == nil || subErr2.Code != executor.ErrorCodeTerminalUnauthorized {
		t.Fatalf("step 6 second subdir request err = %+v, want terminal_unauthorized", subErr2)
	}
	if chatCalls.Load() != chatBeforeSub+1 {
		t.Fatalf("step 6 second subdir request must short-circuit with 0 upstream calls: got %d, want %d", chatCalls.Load(), chatBeforeSub+1)
	}
}
