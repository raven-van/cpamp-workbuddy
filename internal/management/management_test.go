package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type fakeBackend struct {
	status       StatusView
	accounts     []AccountView
	history      []TaskHistoryItem
	lastLimit    int
	triggerTask  string
	triggerCalls int
	triggerErr   error
	triggerItem  TaskHistoryItem
}

func (f *fakeBackend) Status(context.Context) StatusView { return f.status }

func (f *fakeBackend) Accounts(context.Context) []AccountView { return f.accounts }

func (f *fakeBackend) History(limit int) []TaskHistoryItem {
	f.lastLimit = limit
	if limit >= 0 && limit < len(f.history) {
		return f.history[:limit]
	}
	return f.history
}

func (f *fakeBackend) TriggerTask(_ context.Context, task string) (TaskHistoryItem, error) {
	f.triggerCalls++
	f.triggerTask = task
	if f.triggerErr != nil {
		return TaskHistoryItem{}, f.triggerErr
	}
	item := f.triggerItem
	item.Task = task
	return item, nil
}

func newTestHandler() (*Handler, *fakeBackend) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	remaining := 123.45
	total := 200.0
	backend := &fakeBackend{
		status: StatusView{
			PluginID:            "workbuddy-custom",
			Version:             "1.2.3",
			SchedulerRunning:    true,
			SchedulerEnabled:    true,
			ExperimentalEnabled: false,
			RandomDelayMinutes:  5,
			AccountDelayMinSec:  1,
			AccountDelayMaxSec:  3,
			AccountsCN:          1,
			AccountsGlobal:      1,
			NextRuns: map[string]time.Time{
				TaskCheckin: now.Add(time.Hour),
			},
			LastRuns: map[string]*TaskHistoryItem{
				TaskCheckin: {
					Task:          TaskCheckin,
					Trigger:       "schedule",
					FinishedAt:    now.Add(-time.Hour),
					AccountsTotal: 2,
					Succeeded:     2,
				},
			},
		},
		accounts: []AccountView{
			{
				AuthIndex:        "idx-cn",
				FileName:         "workbuddy-cn-1.json",
				Provider:         "workbuddy-cn",
				Region:           "cn",
				MaskedUID:        "u***1",
				Label:            "CN Primary",
				ExpiresAt:        now.Add(24 * time.Hour).Unix(),
				CreditsRemaining: &remaining,
				CreditsTotal:     &total,
				ActivePackages:   2,
			},
			{
				AuthIndex:      "idx-global",
				FileName:       "workbuddy-global-1.json",
				Provider:       "workbuddy-global",
				Region:         "global",
				MaskedUID:      "g***2",
				Label:          "Global Primary",
				Disabled:       true,
				DisabledReason: "auth rejected",
			},
		},
		history: []TaskHistoryItem{
			{
				Task:          TaskCheckin,
				Trigger:       "manual",
				StartedAt:     now.Add(-time.Hour),
				FinishedAt:    now.Add(-59 * time.Minute),
				AccountsTotal: 2,
				Succeeded:     1,
				Skipped:       1,
				AccountResults: []AccountTaskResult{
					{AuthIndex: "idx-cn", Label: "CN Primary", Region: "cn", Status: "succeeded"},
				},
			},
		},
		triggerItem: TaskHistoryItem{
			Task:          TaskCheckin,
			Trigger:       "manual",
			AccountsTotal: 1,
			Succeeded:     1,
		},
	}
	return New(backend), backend
}

func registerCustom(t *testing.T, h *Handler) pluginapi.ManagementRegistrationResponse {
	t.Helper()
	resp, err := h.RegisterManagement(context.Background(), pluginapi.ManagementRegistrationRequest{
		ResourceBasePath: "/v0/resource/plugins/workbuddy-custom",
	})
	if err != nil {
		t.Fatalf("RegisterManagement() error = %v", err)
	}
	return resp
}

func TestRegisterManagementCustomPluginID(t *testing.T) {
	h, _ := newTestHandler()
	resp := registerCustom(t, h)

	if got := h.PluginID(); got != "workbuddy-custom" {
		t.Fatalf("PluginID() = %q, want workbuddy-custom", got)
	}

	wantRoutes := map[string]bool{
		"GET /workbuddy-custom/status":              false,
		"GET /workbuddy-custom/accounts":            false,
		"GET /workbuddy-custom/history":             false,
		"POST /workbuddy-custom/tasks/checkin":      false,
		"POST /workbuddy-custom/tasks/keepalive":    false,
		"POST /workbuddy-custom/tasks/activity":     false,
		"POST /workbuddy-custom/tasks/travel":       false,
		"POST /workbuddy-custom/tasks/experimental": false,
	}
	if len(resp.Routes) != len(wantRoutes) {
		t.Fatalf("Routes count = %d, want %d", len(resp.Routes), len(wantRoutes))
	}
	for _, r := range resp.Routes {
		key := r.Method + " " + r.Path
		if _, ok := wantRoutes[key]; !ok {
			t.Fatalf("unexpected route %q", key)
		}
		if r.Handler == nil {
			t.Fatalf("route %q has nil handler", key)
		}
		wantRoutes[key] = true
	}
	for key, seen := range wantRoutes {
		if !seen {
			t.Fatalf("missing route %q", key)
		}
	}

	if len(resp.Resources) != 2 {
		t.Fatalf("Resources count = %d, want 2", len(resp.Resources))
	}
	res := resp.Resources[0]
	if res.Path != "/status" {
		t.Fatalf("resource path = %q, want /status", res.Path)
	}
	if strings.TrimSpace(res.Menu) == "" {
		t.Fatalf("resource Menu must be non-empty")
	}
	if strings.ContainsAny(res.Description, "&\"'<>") {
		t.Fatalf("resource Description contains HTML-escaped characters: %q", res.Description)
	}
	if res.Handler == nil {
		t.Fatalf("resource handler is nil")
	}
	logoRes := resp.Resources[1]
	if logoRes.Path != "/logo.svg" || logoRes.Menu != "" || logoRes.Handler == nil {
		t.Fatalf("unexpected logo resource route: %+v", logoRes)
	}
}

func TestLogoResourceRouteAndLocaleSSR(t *testing.T) {
	h, _ := newTestHandler()
	_, _ = h.RegisterManagement(context.Background(), pluginapi.ManagementRegistrationRequest{
		ResourceBasePath: "/v0/resource/plugins/workbuddy",
	})

	logoResp, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/resource/plugins/workbuddy/logo.svg",
	})
	if err != nil {
		t.Fatalf("HandleManagement(/logo.svg) error = %v", err)
	}
	if logoResp.StatusCode != http.StatusOK {
		t.Fatalf("logo status = %d, want 200", logoResp.StatusCode)
	}
	if ct := logoResp.Headers.Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
		t.Fatalf("logo Content-Type = %q", ct)
	}
	if !strings.Contains(string(logoResp.Body), "<svg") || strings.Contains(string(logoResp.Body), "<script") {
		t.Fatalf("unexpected logo SVG body")
	}

	zhResp, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
		Method:  http.MethodGet,
		Path:    "/v0/resource/plugins/workbuddy/status",
		Headers: http.Header{"Accept-Language": []string{"zh-CN,zh;q=0.9,en;q=0.8"}},
	})
	if err != nil || zhResp.StatusCode != http.StatusOK {
		t.Fatalf("status zh-CN failed: status=%d err=%v", zhResp.StatusCode, err)
	}
	if !strings.Contains(string(zhResp.Body), `<html lang="zh-CN"`) {
		t.Fatalf("expected zh-CN lang attribute in SSR status page")
	}
	if !strings.Contains(string(zhResp.Body), `cpamp:plugin-locale`) {
		t.Fatalf("expected forward-compatible cpamp:plugin-locale listener")
	}
}

func TestRegisterManagementDefaultPluginID(t *testing.T) {
	h, _ := newTestHandler()
	if _, err := h.RegisterManagement(context.Background(), pluginapi.ManagementRegistrationRequest{}); err != nil {
		t.Fatalf("RegisterManagement() error = %v", err)
	}
	if got := h.PluginID(); got != DefaultPluginID {
		t.Fatalf("PluginID() = %q, want %q", got, DefaultPluginID)
	}
}

func TestHandleManagementStatus(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	var view StatusView
	if err := json.Unmarshal(resp.Body, &view); err != nil {
		t.Fatalf("Unmarshal status: %v", err)
	}
	if view.PluginID != "workbuddy-custom" || view.Version != "1.2.3" {
		t.Fatalf("unexpected status view: %+v", view)
	}
}

func TestHandleManagementAccounts(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/accounts", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var accounts []AccountView
	if err := json.Unmarshal(resp.Body, &accounts); err != nil {
		t.Fatalf("Unmarshal accounts: %v", err)
	}
	if len(accounts) != 2 {
		t.Fatalf("accounts len = %d, want 2", len(accounts))
	}
}

func TestHandleManagementHistoryLimit(t *testing.T) {
	h, backend := newTestHandler()
	registerCustom(t, h)
	backend.history = make([]TaskHistoryItem, 5)
	for i := range backend.history {
		backend.history[i] = TaskHistoryItem{Task: TaskCheckin}
	}

	resp := handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/history", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if backend.lastLimit != defaultHistoryLimit {
		t.Fatalf("default limit = %d, want %d", backend.lastLimit, defaultHistoryLimit)
	}

	resp = handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/history", url.Values{"limit": {"2"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if backend.lastLimit != 2 {
		t.Fatalf("limit = %d, want 2", backend.lastLimit)
	}
	var items []TaskHistoryItem
	if err := json.Unmarshal(resp.Body, &items); err != nil {
		t.Fatalf("Unmarshal history: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("history len = %d, want 2", len(items))
	}

	// Clamp low and high.
	handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/history", url.Values{"limit": {"0"}})
	if backend.lastLimit != minHistoryLimit {
		t.Fatalf("clamped low limit = %d, want %d", backend.lastLimit, minHistoryLimit)
	}
	handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/history", url.Values{"limit": {"9999"}})
	if backend.lastLimit != maxHistoryLimit {
		t.Fatalf("clamped high limit = %d, want %d", backend.lastLimit, maxHistoryLimit)
	}
}

func TestHandleManagementTriggerTasks(t *testing.T) {
	h, backend := newTestHandler()
	registerCustom(t, h)

	for _, task := range []string{TaskCheckin, TaskKeepalive, TaskActivity, TaskTravel, TaskExperimental} {
		resp := handle(t, h, http.MethodPost, "/v0/management/workbuddy-custom/tasks/"+task, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("task %q status = %d, want 200; body=%s", task, resp.StatusCode, resp.Body)
		}
		if backend.triggerTask != task {
			t.Fatalf("triggered task = %q, want %q", backend.triggerTask, task)
		}
		var item TaskHistoryItem
		if err := json.Unmarshal(resp.Body, &item); err != nil {
			t.Fatalf("Unmarshal task result: %v", err)
		}
		if item.Task != task {
			t.Fatalf("result task = %q, want %q", item.Task, task)
		}
	}
}

func TestHandleManagementTriggerErrors(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{"forbidden", ErrTaskForbidden, http.StatusForbidden},
		{"busy", ErrTaskBusy, http.StatusConflict},
		{"unknown", ErrUnknownTask, http.StatusBadRequest},
		{"scheduler_stopped", ErrSchedulerStopped, http.StatusServiceUnavailable},
		{"internal", errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, backend := newTestHandler()
			registerCustom(t, h)
			backend.triggerErr = tc.err
			resp := handle(t, h, http.MethodPost, "/v0/management/workbuddy-custom/tasks/checkin", nil)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, tc.wantStatus, resp.Body)
			}
			if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Fatalf("Content-Type = %q", ct)
			}
		})
	}
}

func TestHandleManagementUnknownTaskName(t *testing.T) {
	h, backend := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodPost, "/v0/management/workbuddy-custom/tasks/bogus", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if backend.triggerCalls != 0 {
		t.Fatalf("TriggerTask called %d times for unknown task", backend.triggerCalls)
	}
}

func TestHandleManagementUnknownPath(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/nope", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !strings.Contains(string(resp.Body), "error") {
		t.Fatalf("404 body missing error: %s", resp.Body)
	}

	// Wrong plugin ID is also 404.
	resp = handle(t, h, http.MethodGet, "/v0/management/other-plugin/status", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong plugin status = %d, want 404", resp.StatusCode)
	}
}

func TestHandleManagementFallbackPluginID(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	// Registered ID and fallback "workbuddy" both resolve.
	resp := handle(t, h, http.MethodGet, "/v0/management/workbuddy/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback plugin ID status = %d, want 200", resp.StatusCode)
	}
}

func TestStatusResourcePage(t *testing.T) {
	h, backend := newTestHandler()
	registerCustom(t, h)

	// Inject malicious HTML into label, disabled reason, and error to verify escaping.
	backend.accounts[0].Label = `<script>alert("xss-label")</script>`
	backend.accounts[1].DisabledReason = `<img src=x onerror=alert(1)>`
	backend.history[0].Error = `<b onmouseover="evil()">boom</b>`

	resp := handle(t, h, http.MethodGet, "/v0/resource/plugins/workbuddy-custom/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Headers.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	body := string(resp.Body)

	// Rendered CN & Global account data + history.
	for _, want := range []string{
		"WorkBuddy Status",
		"workbuddy-custom",
		"v1.2.3",
		"Global Primary",
		"u***1",
		"g***2",
		"CN",
		"GLOBAL",
		"checkin",
		"manual",
		"123.45",
		"Disabled",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("status page missing %q", want)
		}
	}

	// Malicious HTML must be escaped, never emitted verbatim.
	for _, raw := range []string{
		`<script>alert("xss-label")</script>`,
		`<img src=x onerror=alert(1)>`,
		`<b onmouseover="evil()">boom</b>`,
	} {
		if strings.Contains(body, raw) {
			t.Fatalf("status page contains unescaped HTML: %q", raw)
		}
	}
	// And the escaped forms must be present so the check above is not vacuous.
	for _, escaped := range []string{
		"&lt;script&gt;",
		"&lt;img src=x onerror=alert(1)&gt;",
		"&lt;b onmouseover=&#34;evil()&#34;&gt;boom&lt;/b&gt;",
	} {
		if !strings.Contains(body, escaped) {
			t.Fatalf("status page missing escaped rendering %q", escaped)
		}
	}

	// cpamp:plugin-theme version 1 listener.
	for _, want := range []string{
		"cpamp:plugin-theme",
		`msg.version !== 1`,
		"themeAttribute",
		"hostAttribute",
		"variables",
		"addEventListener(\"message\"",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("status page missing theme listener token %q", want)
		}
	}

	// Opaque-origin sandbox compatibility: forbidden strings must be absent.
	for _, forbidden := range []string{
		"localStorage",
		"sessionStorage",
		"document.cookie",
		"fetch(",
		"XMLHttpRequest",
		"/v0/management/",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("status page contains forbidden token %q", forbidden)
		}
	}

	// No external CDN assets.
	for _, forbidden := range []string{"<link", "<script src", "<img src", "https://", "http://"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("status page contains external asset reference %q", forbidden)
		}
	}
}

func TestStatusResourcePageMethodNotAllowed(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodPost, "/v0/resource/plugins/workbuddy-custom/status", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
}

func TestHandleManagementMethodNotAllowed(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	cases := []struct {
		name   string
		method string
		path   string
	}{
		{"post_status", http.MethodPost, "/v0/management/workbuddy-custom/status"},
		{"delete_accounts", http.MethodDelete, "/v0/management/workbuddy-custom/accounts"},
		{"put_history", http.MethodPut, "/v0/management/workbuddy-custom/history"},
		{"get_task_trigger", http.MethodGet, "/v0/management/workbuddy-custom/tasks/checkin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handle(t, h, tc.method, tc.path, nil)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405; body=%s", resp.StatusCode, resp.Body)
			}
		})
	}

	// Unknown paths still return 404 regardless of method.
	resp := handle(t, h, http.MethodPost, "/v0/management/workbuddy-custom/nope", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status = %d, want 404", resp.StatusCode)
	}
}

func TestHandleManagementSchedulerStoppedMessage(t *testing.T) {
	h, backend := newTestHandler()
	registerCustom(t, h)
	backend.triggerErr = ErrSchedulerStopped

	resp := handle(t, h, http.MethodPost, "/v0/management/workbuddy-custom/tasks/checkin", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", resp.StatusCode, resp.Body)
	}
	if !strings.Contains(string(resp.Body), "scheduler stopped") {
		t.Fatalf("503 body missing scheduler stopped message: %s", resp.Body)
	}
}

func TestStatusResourcePageNilBackendReturnsServiceUnavailable(t *testing.T) {
	h := New(nil)

	resp := handle(t, h, http.MethodGet, "/v0/resource/plugins/workbuddy/status", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", resp.StatusCode, resp.Body)
	}
}

func TestStatusResourcePageThemeMessageHardening(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, "/v0/resource/plugins/workbuddy-custom/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := string(resp.Body)
	for _, want := range []string{
		`event.source !== window.parent`,
		`msg.hostAttribute === "data-cpamp-plugin-host"`,
		`msg.themeAttribute === "dark" || msg.themeAttribute === "white"`,
		`/^--[a-zA-Z0-9_-]+$/`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("status page script missing hardening token %q", want)
		}
	}
	if strings.Contains(body, `k.indexOf("--") === 0`) {
		t.Fatal("status page script still uses loose CSS variable prefix check")
	}
}

func handle(t *testing.T, h *Handler, method, path string, query url.Values) pluginapi.ManagementResponse {
	t.Helper()
	resp, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
		Method: method,
		Path:   path,
		Query:  query,
	})
	if err != nil {
		t.Fatalf("HandleManagement(%s %s) error = %v", method, path, err)
	}
	return resp
}
