package plugin_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/executor"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/management"
	wbplugin "github.com/raven-van/cpamp-workbuddy/internal/plugin"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestPack2ACNBreakerCrossEntryStatusResetAndReconfigure(t *testing.T) {
	host := newFakeHost()
	var (
		mu             sync.Mutex
		cnChatOK       bool
		cnChatCalls    atomic.Int32
		glChatCalls    atomic.Int32
		cnCheckinCalls atomic.Int32
		glCheckinCalls atomic.Int32
	)

	sseOK := "data: {\"id\":\"chatcmpl-p2a\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	host.httpHandler = func(method, rawURL string, headers http.Header, body []byte) (int, http.Header, []byte) {
		switch {
		case strings.Contains(rawURL, "/chat/completions"):
			if strings.Contains(rawURL, "workbuddy.ai") {
				glChatCalls.Add(1)
				return http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte(sseOK)
			}
			cnChatCalls.Add(1)
			mu.Lock()
			ok := cnChatOK
			mu.Unlock()
			if ok {
				return http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, []byte(sseOK)
			}
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"session revoked"}`)
		case strings.Contains(rawURL, "/auth/token/refresh"):
			return http.StatusUnauthorized, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":12153,"msg":"session revoked"}`)
		case strings.Contains(rawURL, "daily-checkin"):
			if strings.Contains(rawURL, "workbuddy.ai") {
				glCheckinCalls.Add(1)
			} else {
				cnCheckinCalls.Add(1)
			}
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"msg":"ok"}`)
		case strings.Contains(rawURL, "get-user-resource"):
			return http.StatusOK, http.Header{"Content-Type": []string{"application/json"}}, []byte(`{"code":0,"msg":"ok","data":{"Response":{"Data":{"TotalDosage":100,"Accounts":[]}}}}`)
		default:
			return http.StatusNotFound, http.Header{}, []byte(`{"code":404,"msg":"not found"}`)
		}
	}

	farExpiry := time.Now().Add(30 * 24 * time.Hour).Unix()
	makeCred := func(reg region.Region, uid string) (authstore.Credential, []byte) {
		c := authstore.Credential{
			Type:         reg.ProviderID(),
			Realm:        string(reg),
			UID:          uid,
			AccessToken:  "at-" + uid,
			RefreshToken: "rt-" + uid,
			ExpiresAt:    farExpiry,
		}
		raw, _ := authstore.Marshal(c)
		return c, raw
	}

	cn1, rawCN1 := makeCred(region.RegionCN, "uid-p2a-cn-1")
	cn2, rawCN2 := makeCred(region.RegionCN, "uid-p2a-cn-2")
	cn3, rawCN3 := makeCred(region.RegionCN, "uid-p2a-cn-3")
	gl1, rawGL1 := makeCred(region.RegionGlobal, "uid-p2a-gl-1")

	host.authFiles = []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-cn-1", ID: cn1.FileName(), Name: cn1.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
		{AuthIndex: "idx-cn-2", ID: cn2.FileName(), Name: cn2.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
		{AuthIndex: "idx-cn-3", ID: cn3.FileName(), Name: cn3.FileName(), Provider: region.ProviderCN, Type: region.ProviderCN},
		{AuthIndex: "idx-gl-1", ID: gl1.FileName(), Name: gl1.FileName(), Provider: region.ProviderGlobal, Type: region.ProviderGlobal},
	}
	host.authPayloads["idx-cn-1"] = rawCN1
	host.authPayloads["idx-cn-2"] = rawCN2
	host.authPayloads["idx-cn-3"] = rawCN3
	host.authPayloads["idx-gl-1"] = rawGL1

	rt := wbplugin.New(hostclient.New(host))
	defer rt.Shutdown()

	_, abiErr := callRPC[map[string]any](t, rt, pluginabi.MethodPluginRegister, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 0\naccount_delay_min_seconds: 0\naccount_delay_max_seconds: 0\n"),
	})
	if abiErr != nil {
		t.Fatalf("plugin.register failed: %+v", abiErr)
	}

	// Verify management.register declares POST /v0/management/plugins/cpamp-workbuddy/breaker/reset.
	mgmtReg, abiErr := callRPC[struct {
		Routes []pluginapi.ManagementRoute `json:"routes"`
	}](t, rt, pluginabi.MethodManagementRegister, pluginapi.ManagementRegistrationRequest{
		ResourceBasePath: "/v0/resource/plugins/cpamp-workbuddy",
	})
	if abiErr != nil {
		t.Fatalf("management.register failed: %+v", abiErr)
	}
	foundScopedReset := false
	for _, r := range mgmtReg.Routes {
		if r.Method == http.MethodPost && r.Path == "/v0/management/plugins/cpamp-workbuddy/breaker/reset" {
			foundScopedReset = true
			break
		}
	}
	if !foundScopedReset {
		t.Fatalf("management.register missing POST /v0/management/plugins/cpamp-workbuddy/breaker/reset; routes=%+v", mgmtReg.Routes)
	}

	// 1st CN revocation via Executor (uid-p2a-cn-1).
	_, err1 := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       cn1.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCN1,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	})
	if err1 == nil || err1.Code != executor.ErrorCodeTerminalUnauthorized {
		t.Fatalf("1st CN 12153 = %+v, want terminal_unauthorized", err1)
	}

	// 2nd distinct CN revocation via OAuth Refresh (uid-p2a-cn-2) -> trips shared CN breaker!
	_, err2 := callRPC[pluginapi.AuthRefreshResponse](t, rt, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       cn2.FileName(),
		AuthProvider: region.ProviderCN,
		StorageJSON:  rawCN2,
	})
	if err2 == nil || err2.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("2nd CN refresh 12153 = %+v, want 401", err2)
	}

	// Management /status reports breaker open with triggered_accounts=2.
	statusResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/cpamp-workbuddy/status",
	})
	if abiErr != nil || statusResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /status failed: resp=%+v err=%+v", statusResp, abiErr)
	}
	var statusView management.StatusView
	if err := json.Unmarshal(statusResp.Body, &statusView); err != nil {
		t.Fatalf("decode StatusView: %v", err)
	}
	if statusView.CNRevocationBreaker == nil || !statusView.CNRevocationBreaker.Open ||
		statusView.CNRevocationBreaker.TriggeredAccounts != 2 ||
		statusView.CNRevocationBreaker.OpenedAt == nil ||
		statusView.CNRevocationBreaker.ResumeAt == nil ||
		statusView.CNRevocationBreaker.RemainingSeconds <= 0 {
		t.Fatalf("unexpected open breaker status: %+v", statusView.CNRevocationBreaker)
	}

	// 3rd healthy CN account is short-circuited by breaker with 503 cn_pool_circuit_open and 0 upstream calls.
	cnCallsBefore := cnChatCalls.Load()
	_, err3 := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       cn3.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCN3,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	})
	if err3 == nil || err3.Code != executor.ErrorCodeCNPoolCircuitOpen || err3.HTTPStatus != http.StatusServiceUnavailable || err3.Retryable || err3.CredentialScoped {
		t.Fatalf("3rd CN while breaker open = %+v, want 503 cn_pool_circuit_open", err3)
	}
	if cnChatCalls.Load() != cnCallsBefore {
		t.Fatalf("breaker-blocked CN call must not hit upstream: before=%d after=%d", cnCallsBefore, cnChatCalls.Load())
	}

	// Global Executor succeeds normally while CN breaker is open.
	if _, glErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       gl1.FileName(),
		AuthProvider: region.ProviderGlobal,
		Model:        "gpt-6-astra",
		StorageJSON:  rawGL1,
		Payload:      []byte(`{"model":"gpt-6-astra","messages":[{"role":"user","content":"hi"}]}`),
	}); glErr != nil {
		t.Fatalf("Global Execute must succeed while CN breaker open, got %+v", glErr)
	}
	if glChatCalls.Load() != 1 {
		t.Fatalf("Global chat calls = %d, want 1", glChatCalls.Load())
	}

	// Scheduler checkin skips CN accounts while Global account checks in normally.
	taskResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpamp-workbuddy/tasks/checkin",
	})
	if abiErr != nil || taskResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /tasks/checkin failed: resp=%+v err=%+v", taskResp, abiErr)
	}
	if cnCheckinCalls.Load() != 0 {
		t.Fatalf("CN scheduler checkin calls while breaker open = %d, want 0", cnCheckinCalls.Load())
	}
	if glCheckinCalls.Load() == 0 {
		t.Fatal("Global scheduler checkin must run while CN breaker is open")
	}

	// Manual reset via POST /v0/management/plugins/cpamp-workbuddy/breaker/reset closes breaker.
	resetResp, abiErr := callRPC[pluginapi.ManagementResponse](t, rt, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpamp-workbuddy/breaker/reset",
	})
	if abiErr != nil || resetResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /breaker/reset failed: resp=%+v err=%+v", resetResp, abiErr)
	}
	var resetOut struct {
		OK                  bool                           `json:"ok"`
		CNRevocationBreaker management.CNBreakerStatusView `json:"cn_revocation_breaker"`
	}
	if err := json.Unmarshal(resetResp.Body, &resetOut); err != nil {
		t.Fatalf("decode reset response: %v", err)
	}
	if !resetOut.OK || resetOut.CNRevocationBreaker.Open || resetOut.CNRevocationBreaker.TriggeredAccounts != 0 {
		t.Fatalf("unexpected reset response: %+v", resetOut)
	}

	// Subsequent CN Execute succeeds once upstream is healthy again.
	mu.Lock()
	cnChatOK = true
	mu.Unlock()
	if _, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       cn3.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCN3,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}); err != nil {
		t.Fatalf("CN Execute after breaker reset failed: %+v", err)
	}

	// Reconfigure dynamically enables soft rate limiter with max_wait=0 -> 2nd immediate CN call gets 429.
	_, abiErr = callRPC[map[string]any](t, rt, pluginabi.MethodPluginReconfigure, map[string]any{
		"config_yaml": []byte("enabled: true\nscheduler_enabled: false\ncn_max_rpm: 6\ncn_rate_limit_max_wait_seconds: 0\n"),
	})
	if abiErr != nil {
		t.Fatalf("plugin.reconfigure failed: %+v", abiErr)
	}
	if _, err := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       cn3.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCN3,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}); err != nil {
		t.Fatalf("1st CN Execute after reconfigure(cn_max_rpm=6, max_wait=0) failed: %+v", err)
	}
	_, rlErr := callRPC[pluginapi.ExecutorResponse](t, rt, pluginabi.MethodExecutorExecute, pluginapi.ExecutorRequest{
		AuthID:       cn3.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCN3,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	})
	if rlErr == nil || rlErr.Code != pluginabi.ErrorCodeTransientRateLimit || rlErr.HTTPStatus != http.StatusTooManyRequests || !rlErr.Retryable || rlErr.CredentialScoped {
		t.Fatalf("2nd immediate CN Execute after reconfigure = %+v, want 429 transient_rate_limit", rlErr)
	}
}
