package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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
		"GET /workbuddy-custom/status":                           false,
		"GET /workbuddy-custom/accounts":                         false,
		"GET /workbuddy-custom/history":                          false,
		"POST /workbuddy-custom/tasks/checkin":                   false,
		"POST /workbuddy-custom/tasks/keepalive":                 false,
		"POST /workbuddy-custom/tasks/activity":                  false,
		"POST /workbuddy-custom/tasks/travel":                    false,
		"POST /workbuddy-custom/tasks/experimental":              false,
		"GET /v0/management/cpamp-ext/workbuddy-custom/manifest": false,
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

	if len(resp.Resources) != 3 {
		t.Fatalf("Resources count = %d, want 3", len(resp.Resources))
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
	if logoRes.Path != "/logo.svg" || logoRes.Menu != "" || logoRes.Description != "" || logoRes.Handler == nil {
		t.Fatalf("unexpected logo resource route: %+v", logoRes)
	}
	accountTabRes := resp.Resources[2]
	if accountTabRes.Path != "/account-tab.html" || accountTabRes.Menu != "" || accountTabRes.Description != "" || accountTabRes.Handler == nil {
		t.Fatalf("unexpected account-tab resource route: %+v", accountTabRes)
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

// measureJSON walks a decoded JSON value and reports its maximum nesting depth
// (the top-level value has depth 1), total object keys across all objects, and
// total nodes (every JSON scalar, array, and object visited).
func measureJSON(v any) (maxDepth, totalKeys, totalNodes int) {
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		totalNodes++
		if depth > maxDepth {
			maxDepth = depth
		}
		switch typed := node.(type) {
		case map[string]any:
			for _, child := range typed {
				totalKeys++
				walk(child, depth+1)
			}
		case []any:
			for _, child := range typed {
				walk(child, depth+1)
			}
		}
	}
	walk(v, 1)
	return maxDepth, totalKeys, totalNodes
}

// collectJSONProblems recursively inspects a decoded JSON tree for forbidden
// keys, HTML entity sequences, and HTML-significant characters in strings.
func collectJSONProblems(node any, path string, problems *[]string) {
	switch typed := node.(type) {
	case map[string]any:
		for key, child := range typed {
			switch key {
			case "__proto__", "constructor", "prototype":
				*problems = append(*problems, path+"."+key+": forbidden key")
			}
			if strings.ContainsAny(key, "&<>\"'") {
				*problems = append(*problems, path+"."+key+": HTML character in key")
			}
			collectJSONProblems(child, path+"."+key, problems)
		}
	case []any:
		for i, child := range typed {
			collectJSONProblems(child, path+"["+strconv.Itoa(i)+"]", problems)
		}
	case string:
		if strings.ContainsAny(typed, "&<>\"'") {
			*problems = append(*problems, path+": HTML character in string value")
		}
		for _, entity := range []string{"&amp;", "&lt;", "&gt;", "&quot;", "&#"} {
			if strings.Contains(typed, entity) {
				*problems = append(*problems, path+": HTML entity "+entity+" in string value")
				break
			}
		}
	}
}

func assertManifestLocales(t *testing.T, label string, locales map[string]any, maxNameRunes, maxDescRunes int) {
	t.Helper()
	for _, code := range []string{"en", "zh-CN", "zh-TW"} {
		raw, ok := locales[code]
		if !ok {
			t.Fatalf("%s missing locale %q", label, code)
		}
		loc, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("%s locale %q is not an object: %T", label, code, raw)
		}
		name, _ := loc["name"].(string)
		if strings.TrimSpace(name) == "" {
			t.Fatalf("%s locale %q has empty name", label, code)
		}
		if n := utf8.RuneCountInString(name); n > maxNameRunes {
			t.Fatalf("%s locale %q name length = %d, want <= %d", label, code, n, maxNameRunes)
		}
		desc, _ := loc["description"].(string)
		if strings.TrimSpace(desc) == "" {
			t.Fatalf("%s locale %q has empty description", label, code)
		}
		if n := utf8.RuneCountInString(desc); n > maxDescRunes {
			t.Fatalf("%s locale %q description length = %d, want <= %d", label, code, n, maxDescRunes)
		}
	}
}

func assertManifestStringMap(t *testing.T, label string, raw any, maxRunes int) {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object: %T", label, raw)
	}
	for _, code := range []string{"en", "zh-CN", "zh-TW"} {
		value, ok := m[code].(string)
		if !ok {
			t.Fatalf("%s missing locale %q", label, code)
		}
		if strings.TrimSpace(value) == "" {
			t.Fatalf("%s locale %q is empty", label, code)
		}
		if n := utf8.RuneCountInString(value); n > maxRunes {
			t.Fatalf("%s locale %q length = %d, want <= %d", label, code, n, maxRunes)
		}
	}
}

func TestManifestEndpointAndConstraints(t *testing.T) {
	const (
		manifestPath = "/v0/management/cpamp-ext/workbuddy-custom/manifest"
		resourceBase = "/v0/resource/plugins/workbuddy-custom/"
	)
	tabIDPattern := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, manifestPath, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("manifest status = %d, want 200; body=%s", resp.StatusCode, resp.Body)
	}
	if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want application/json; charset=utf-8", ct)
	}
	if cc := resp.Headers.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if ce := resp.Headers.Get("Content-Encoding"); ce != "" {
		t.Fatalf("Content-Encoding = %q, want empty (uncompressed raw JSON)", ce)
	}
	if len(resp.Body) == 0 || len(resp.Body) > ManifestMaxBytes {
		t.Fatalf("manifest size = %d bytes, want 1..%d", len(resp.Body), ManifestMaxBytes)
	}
	var decoded any
	if err := json.Unmarshal(resp.Body, &decoded); err != nil {
		t.Fatalf("Unmarshal manifest: %v", err)
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("manifest root is not an object: %T", decoded)
	}

	// Structural size constraints and prototype-pollution / HTML hardening.
	maxDepth, totalKeys, totalNodes := measureJSON(decoded)
	if maxDepth > 12 {
		t.Fatalf("manifest max depth = %d, want <= 12", maxDepth)
	}
	if totalKeys > 512 {
		t.Fatalf("manifest key count = %d, want <= 512", totalKeys)
	}
	if totalNodes > 2048 {
		t.Fatalf("manifest node count = %d, want <= 2048", totalNodes)
	}
	var problems []string
	collectJSONProblems(decoded, "manifest", &problems)
	for _, p := range problems {
		t.Errorf("manifest JSON problem: %s", p)
	}

	// Schema version.
	if v, ok := root["schemaVersion"].(float64); !ok || v != 1 {
		t.Fatalf("schemaVersion = %v, want 1", root["schemaVersion"])
	}

	// UI kit declaration.
	ui, ok := root["ui"].(map[string]any)
	if !ok {
		t.Fatalf("ui is not an object: %T", root["ui"])
	}
	if nativeKit, _ := ui["nativeKit"].(bool); !nativeKit {
		t.Fatalf("ui.nativeKit = %v, want true", ui["nativeKit"])
	}
	if shell, _ := ui["shell"].(string); shell != "contained" {
		t.Fatalf("ui.shell = %q, want contained", shell)
	}

	// Top-level locales.
	locales, ok := root["locales"].(map[string]any)
	if !ok {
		t.Fatalf("locales is not an object: %T", root["locales"])
	}
	assertManifestLocales(t, "root locales", locales, 64, 240)

	// Providers: exactly workbuddy-cn and workbuddy-global.
	providers, ok := root["providers"].(map[string]any)
	if !ok {
		t.Fatalf("providers is not an object: %T", root["providers"])
	}
	if len(providers) != 2 {
		t.Fatalf("providers count = %d, want 2", len(providers))
	}
	wantRegions := map[string]string{"workbuddy-cn": "CN", "workbuddy-global": "Global"}
	for _, providerID := range []string{"workbuddy-cn", "workbuddy-global"} {
		rawProvider, ok := providers[providerID]
		if !ok {
			t.Fatalf("providers missing %q", providerID)
		}
		provider, ok := rawProvider.(map[string]any)
		if !ok {
			t.Fatalf("provider %q is not an object: %T", providerID, rawProvider)
		}
		name, _ := provider["name"].(string)
		if strings.TrimSpace(name) == "" {
			t.Fatalf("provider %q has empty name", providerID)
		}
		if n := utf8.RuneCountInString(name); n > 64 {
			t.Fatalf("provider %q name length = %d, want <= 64", providerID, n)
		}
		provLocales, ok := provider["locales"].(map[string]any)
		if !ok {
			t.Fatalf("provider %q locales is not an object", providerID)
		}
		assertManifestLocales(t, "provider "+providerID, provLocales, 64, 240)

		wantLogo := resourceBase + "logo.svg"
		for _, field := range []string{"logo", "logoDark"} {
			got, _ := provider[field].(string)
			if got != wantLogo {
				t.Fatalf("provider %q %s = %q, want %q", providerID, field, got, wantLogo)
			}
			if strings.HasPrefix(got, "data:") || strings.HasPrefix(got, "http://") || strings.HasPrefix(got, "https://") {
				t.Fatalf("provider %q %s uses forbidden asset form: %q", providerID, field, got)
			}
			if !strings.HasPrefix(got, resourceBase) {
				t.Fatalf("provider %q %s = %q does not use owned asset path prefix %q", providerID, field, got, resourceBase)
			}
		}

		oauth, ok := provider["oauth"].(map[string]any)
		if !ok {
			t.Fatalf("provider %q oauth is not an object", providerID)
		}
		if flow, _ := oauth["flow"].(string); flow != "browser" {
			t.Fatalf("provider %q oauth.flow = %q, want browser", providerID, flow)
		}
		region, _ := oauth["region"].(string)
		if region != wantRegions[providerID] {
			t.Fatalf("provider %q oauth.region = %q, want %q", providerID, region, wantRegions[providerID])
		}
		if n := utf8.RuneCountInString(region); n > 32 {
			t.Fatalf("provider %q oauth.region length = %d, want <= 32", providerID, n)
		}
		if supports, ok := oauth["supportsCallback"]; !ok {
			t.Fatalf("provider %q oauth is missing supportsCallback", providerID)
		} else if b, ok := supports.(bool); !ok || b {
			t.Fatalf("provider %q oauth.supportsCallback = %v, want false", providerID, supports)
		}
		assertManifestStringMap(t, "provider "+providerID+" oauth.description", oauth["description"], 240)

		// Serialize just this provider so raw-field assertions cannot be fooled
		// by fields elsewhere in the manifest.
		rawProviderJSON, err := json.Marshal(rawProvider)
		if err != nil {
			t.Fatalf("Marshal provider %q: %v", providerID, err)
		}
		providerJSON := string(rawProviderJSON)
		if !strings.Contains(providerJSON, `"supportsCallback":false`) {
			t.Fatalf("provider %q raw JSON missing explicit \"supportsCallback\":false: %s", providerID, providerJSON)
		}
		for _, forbiddenField := range []string{"callbackHint", "callbackPlaceholder"} {
			if strings.Contains(providerJSON, forbiddenField) {
				t.Fatalf("provider %q raw JSON must not contain %q: %s", providerID, forbiddenField, providerJSON)
			}
		}
	}

	// Drawer tabs.
	rawTabs, ok := root["drawerTabs"].([]any)
	if !ok {
		t.Fatalf("drawerTabs is not an array: %T", root["drawerTabs"])
	}
	if len(rawTabs) != 1 {
		t.Fatalf("drawerTabs length = %d, want 1 (<= 3)", len(rawTabs))
	}
	tab, ok := rawTabs[0].(map[string]any)
	if !ok {
		t.Fatalf("drawerTabs[0] is not an object: %T", rawTabs[0])
	}
	tabID, _ := tab["id"].(string)
	if !tabIDPattern.MatchString(tabID) {
		t.Fatalf("drawerTabs[0].id = %q does not match %s", tabID, tabIDPattern)
	}
	if tabID != "workbuddy-account" {
		t.Fatalf("drawerTabs[0].id = %q, want workbuddy-account", tabID)
	}
	if target, _ := tab["target"].(string); target != "account-detail" {
		t.Fatalf("drawerTabs[0].target = %q, want account-detail", target)
	}
	rawProviders, ok := tab["providers"].([]any)
	if !ok {
		t.Fatalf("drawerTabs[0].providers is not an array: %T", tab["providers"])
	}
	wantTabProviders := []string{"workbuddy-cn", "workbuddy-global"}
	if len(rawProviders) != len(wantTabProviders) {
		t.Fatalf("drawerTabs[0].providers length = %d, want %d", len(rawProviders), len(wantTabProviders))
	}
	for i, want := range wantTabProviders {
		if got, _ := rawProviders[i].(string); got != want {
			t.Fatalf("drawerTabs[0].providers[%d] = %q, want %q", i, got, want)
		}
	}
	assertManifestStringMap(t, "drawerTabs[0].label", tab["label"], 32)

	entry, _ := tab["entry"].(string)
	wantEntry := resourceBase + "account-tab.html"
	if entry != wantEntry {
		t.Fatalf("drawerTabs[0].entry = %q, want %q", entry, wantEntry)
	}
	if !strings.HasPrefix(entry, resourceBase) {
		t.Fatalf("drawerTabs[0].entry = %q must start with %q", entry, resourceBase)
	}
	for _, forbidden := range []string{"?", "#", "..", `\`, "//", "%"} {
		if strings.Contains(entry, forbidden) {
			t.Fatalf("drawerTabs[0].entry = %q contains forbidden sequence %q", entry, forbidden)
		}
	}
	if strings.HasSuffix(entry, "/") {
		t.Fatalf("drawerTabs[0].entry = %q must not have a trailing slash", entry)
	}
	if order, ok := tab["order"].(float64); !ok || order != 10 {
		t.Fatalf("drawerTabs[0].order = %v, want 10", tab["order"])
	}

	// Fallback plugin ID resolves to the registered handler's assets.
	fallbackResp := handle(t, h, http.MethodGet, "/v0/management/cpamp-ext/workbuddy/manifest", nil)
	if fallbackResp.StatusCode != http.StatusOK {
		t.Fatalf("fallback manifest status = %d, want 200; body=%s", fallbackResp.StatusCode, fallbackResp.Body)
	}
	var fallbackManifest extensionManifest
	if err := json.Unmarshal(fallbackResp.Body, &fallbackManifest); err != nil {
		t.Fatalf("Unmarshal fallback manifest: %v", err)
	}
	wantBase := resourcePluginBasePath + h.PluginID()
	for providerID, provider := range fallbackManifest.Providers {
		if want := wantBase + "/logo.svg"; provider.Logo != want || provider.LogoDark != want {
			t.Fatalf("fallback provider %q logo paths = (%q, %q), want %q", providerID, provider.Logo, provider.LogoDark, want)
		}
	}
	if len(fallbackManifest.DrawerTabs) != 1 {
		t.Fatalf("fallback drawerTabs length = %d, want 1", len(fallbackManifest.DrawerTabs))
	}
	if want := wantBase + "/account-tab.html"; fallbackManifest.DrawerTabs[0].Entry != want {
		t.Fatalf("fallback drawerTabs[0].entry = %q, want %q", fallbackManifest.DrawerTabs[0].Entry, want)
	}

	// Unknown plugin IDs and unknown extension paths are 404.
	notFoundCases := []struct {
		name   string
		method string
		path   string
	}{
		{"unknown_plugin_manifest", http.MethodGet, "/v0/management/cpamp-ext/other-plugin/manifest"},
		{"unknown_ext_subpath", http.MethodGet, "/v0/management/cpamp-ext/workbuddy-custom/other"},
	}
	for _, tc := range notFoundCases {
		t.Run(tc.name, func(t *testing.T) {
			r := handle(t, h, tc.method, tc.path, nil)
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404; body=%s", r.StatusCode, r.Body)
			}
		})
	}

	// Non-GET methods on the manifest route are 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		t.Run("method_"+method, func(t *testing.T) {
			r := handle(t, h, method, manifestPath, nil)
			if r.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s manifest status = %d, want 405; body=%s", method, r.StatusCode, r.Body)
			}
		})
	}

	// Manifest endpoint requires no backend: New(nil) still serves it and
	// defaults asset paths to the /workbuddy/ prefix.
	t.Run("nil_backend", func(t *testing.T) {
		nilHandler := New(nil)
		r := handle(t, nilHandler, http.MethodGet, "/v0/management/cpamp-ext/workbuddy/manifest", nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("nil-backend manifest status = %d, want 200; body=%s", r.StatusCode, r.Body)
		}
		var m extensionManifest
		if err := json.Unmarshal(r.Body, &m); err != nil {
			t.Fatalf("Unmarshal nil-backend manifest: %v", err)
		}
		wantDefaultBase := resourcePluginBasePath + DefaultPluginID + "/"
		for providerID, provider := range m.Providers {
			if want := wantDefaultBase + "logo.svg"; provider.Logo != want || provider.LogoDark != want {
				t.Fatalf("nil-backend provider %q logo paths = (%q, %q), want %q", providerID, provider.Logo, provider.LogoDark, want)
			}
		}
		if len(m.DrawerTabs) != 1 || m.DrawerTabs[0].Entry != wantDefaultBase+"account-tab.html" {
			t.Fatalf("nil-backend drawerTabs = %+v, want entry %q", m.DrawerTabs, wantDefaultBase+"account-tab.html")
		}
	})
}

func TestStatusResourcePageTier2NativeKitAndBridge(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, "/v0/resource/plugins/workbuddy-custom/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := string(resp.Body)

	// Native UI shell declaration and embedding contract.
	for _, want := range []string{
		`<html lang="en" data-cpamp-ui="native" data-cpamp-shell="contained"`,
		"background: transparent",
		`data-visual-effects="reduced"`,
		"--glass-backdrop-filter: none",
		"--app-surface-strong",
		"cpamp-page",
		"cpamp-card",
		"cpamp-badge",
		"cpamp-btn",
		"cpamp:plugin-ready",
		"cpamp:plugin-host-context",
		"cpamp:plugin-theme",
		"cpamp:plugin-locale",
		"event.origin !== HOST_ORIGIN",
		"event.source !== window.parent",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("status page missing Tier 2 token %q", want)
		}
	}
	// Direction application is part of the locale/host bridge.
	if !strings.Contains(body, "dir") {
		t.Fatal("status page missing dir direction handling")
	}

	// Locale SSR.
	for _, tc := range []struct {
		name       string
		headers    http.Header
		query      url.Values
		wantPrefix string
	}{
		{name: "accept_language_zh_cn", headers: http.Header{"Accept-Language": []string{"zh-CN,zh;q=0.9"}}, wantPrefix: `<html lang="zh-CN"`},
		{name: "accept_language_zh_tw", headers: http.Header{"Accept-Language": []string{"zh-TW,zh;q=0.9"}}, wantPrefix: `<html lang="zh-TW"`},
		{name: "query_zh_tw", query: url.Values{"lang": {"zh-TW"}}, wantPrefix: `<html lang="zh-TW"`},
		{name: "query_zh_cn", query: url.Values{"lang": {"zh-CN"}}, wantPrefix: `<html lang="zh-CN"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
				Method:  http.MethodGet,
				Path:    "/v0/resource/plugins/workbuddy-custom/status",
				Headers: tc.headers,
				Query:   tc.query,
			})
			if err != nil || r.StatusCode != http.StatusOK {
				t.Fatalf("status request failed: status=%d err=%v", r.StatusCode, err)
			}
			if !strings.Contains(string(r.Body), tc.wantPrefix) {
				t.Fatalf("status page missing %q", tc.wantPrefix)
			}
		})
	}

	// Opaque-origin sandbox compatibility: zero storage/network/external asset
	// references in the rendered output.
	for _, forbidden := range []string{
		"localStorage",
		"sessionStorage",
		"document.cookie",
		"fetch(",
		"XMLHttpRequest",
		"/v0/management/",
		"/v8/management/",
		"<link",
		"<script src",
		"<img src",
		"https://",
		"http://",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("status page contains forbidden token %q", forbidden)
		}
	}
}

// extractEmbeddedSnapshot pulls the raw JS value assigned to
// `var WB_SNAPSHOT = ...;` out of a rendered account-tab page.
func extractEmbeddedSnapshot(t *testing.T, body string) string {
	t.Helper()
	const assignment = "var WB_SNAPSHOT = "
	start := strings.Index(body, assignment)
	if start < 0 {
		t.Fatalf("account tab page missing %q assignment", assignment)
	}
	rest := body[start+len(assignment):]
	end := strings.Index(rest, ";\n")
	if end < 0 {
		t.Fatalf("account tab page WB_SNAPSHOT assignment is not terminated")
	}
	return rest[:end]
}

func TestAccountTabResourcePage(t *testing.T) {
	const (
		xssScriptImg = `</script><!--<img src=x onerror=alert(1)>`
		xssScript    = `<script>alert("xss")</script>`
		tabPath      = "/v0/resource/plugins/workbuddy-custom/account-tab.html"
	)
	h, backend := newTestHandler()
	registerCustom(t, h)

	backend.accounts[0].Label = xssScriptImg
	backend.accounts[1].DisabledReason = xssScript
	backend.history[0].AccountResults[0].Message = xssScriptImg

	resp := handle(t, h, http.MethodGet, tabPath, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("account tab status = %d, want 200; body=%s", resp.StatusCode, resp.Body)
	}
	if ct := resp.Headers.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if cc := resp.Headers.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	body := string(resp.Body)

	// Native CPAMP UI kit, transparent embedded canvas, and reduced effects.
	for _, want := range []string{
		`data-cpamp-ui="native"`,
		`data-cpamp-shell="contained"`,
		"cpamp-page",
		"cpamp-card",
		"cpamp-badge",
		"cpamp-btn",
		"background: transparent",
		`data-visual-effects="reduced"`,
		"--app-surface-strong",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("account tab missing native kit token %q", want)
		}
	}

	// Tier 2 drawer bridge protocol tokens.
	for _, want := range []string{
		"cpamp:plugin-ready",
		"cpamp:plugin-host-context",
		"cpamp:plugin-theme",
		"cpamp:plugin-locale",
		"cpamp:plugin-action",
		"cpamp:plugin-resize",
		"channelToken",
		"selectionKey",
		"refresh-account",
		"open-tab",
		`"quota"`,
		`"models"`,
		"start-reauth",
		"runtimeOnly",
		"120",
		"4000",
		"event.origin !== HOST_ORIGIN",
		"event.source !== window.parent",
		"sched.runtimeOnly",
		"(!targetIdx || !res.auth_index)",
		`!/url\s*\(/i.test(v)`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("account tab missing bridge token %q", want)
		}
	}
	// Never post to a wildcard target.
	if strings.Contains(body, `", "*")`) || strings.Contains(body, `', '*')`) {
		t.Fatal("account tab contains wildcard postMessage target")
	}

	// Raw XSS payloads (including HTML comment open inside script) never appear verbatim.
	for _, raw := range []string{
		`</script><!--<img`,
		`</script>`,
		`<img src=x onerror=alert(1)>`,
		`<script>alert("xss")</script>`,
	} {
		if raw == `</script>` {
			// Ensure only the two structural closing tags of our own inline scripts exist.
			if got := strings.Count(body, raw); got != 2 {
				t.Fatalf("account tab </script> tag count = %d, want 2", got)
			}
			continue
		}
		if strings.Contains(body, raw) {
			t.Fatalf("account tab contains unescaped XSS payload %q", raw)
		}
	}

	// The embedded snapshot must still decode cleanly with the XSS strings
	// intact as plain JSON data.
	snapshotJSON := extractEmbeddedSnapshot(t, body)
	var snap accountTabSnapshot
	if err := json.Unmarshal([]byte(snapshotJSON), &snap); err != nil {
		t.Fatalf("Unmarshal embedded WB_SNAPSHOT: %v", err)
	}
	if snap.PluginID != "workbuddy-custom" {
		t.Fatalf("snapshot.plugin_id = %q, want workbuddy-custom", snap.PluginID)
	}
	if len(snap.Accounts) != 2 {
		t.Fatalf("snapshot accounts length = %d, want 2", len(snap.Accounts))
	}
	if snap.Accounts[0].Label != xssScriptImg {
		t.Fatalf("snapshot accounts[0].label = %q, want XSS string intact", snap.Accounts[0].Label)
	}
	if snap.Accounts[1].DisabledReason != xssScript {
		t.Fatalf("snapshot accounts[1].disabled_reason = %q, want XSS string intact", snap.Accounts[1].DisabledReason)
	}
	if snap.Accounts[0].Provider != "workbuddy-cn" || snap.Accounts[0].Region != "cn" {
		t.Fatalf("snapshot accounts[0] provider/region = %q/%q, want workbuddy-cn/cn", snap.Accounts[0].Provider, snap.Accounts[0].Region)
	}
	if snap.Accounts[1].Provider != "workbuddy-global" || snap.Accounts[1].Region != "global" || !snap.Accounts[1].Disabled {
		t.Fatalf("snapshot accounts[1] = %+v, want disabled workbuddy-global/global", snap.Accounts[1])
	}
	if len(snap.NextRuns) != 1 || snap.NextRuns[TaskCheckin] == "" {
		t.Fatalf("snapshot next_runs = %+v, want one checkin entry", snap.NextRuns)
	}
	if len(snap.History) != 1 {
		t.Fatalf("snapshot history length = %d, want 1", len(snap.History))
	}
	if snap.History[0].Task != TaskCheckin || snap.History[0].Trigger != "manual" {
		t.Fatalf("snapshot history[0] = %+v, want checkin/manual", snap.History[0])
	}
	if len(snap.History[0].Results) != 1 || snap.History[0].Results[0].Message != xssScriptImg {
		t.Fatalf("snapshot history[0].results = %+v, want one result with XSS message intact", snap.History[0].Results)
	}

	// Zero dangerous DOM sinks or storage/network/external-asset tokens.
	for _, forbidden := range []string{
		"innerHTML",
		"localStorage",
		"sessionStorage",
		"document.cookie",
		"fetch(",
		"XMLHttpRequest",
		"/v0/management/",
		"/v8/management/",
		"<link",
		"<script src",
		"<img src",
		"https://",
		"http://",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("account tab contains forbidden token %q", forbidden)
		}
	}

	// Locale SSR via Accept-Language and ?lang=.
	localeCases := []struct {
		name       string
		headers    http.Header
		query      url.Values
		wantPrefix string
	}{
		{name: "accept_language_zh_cn", headers: http.Header{"Accept-Language": []string{"zh-CN,zh;q=0.9"}}, wantPrefix: `<html lang="zh-CN"`},
		{name: "query_zh_tw", query: url.Values{"lang": {"zh-TW"}}, wantPrefix: `<html lang="zh-TW"`},
	}
	for _, tc := range localeCases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
				Method:  http.MethodGet,
				Path:    tabPath,
				Headers: tc.headers,
				Query:   tc.query,
			})
			if err != nil || r.StatusCode != http.StatusOK {
				t.Fatalf("account tab locale request failed: status=%d err=%v", r.StatusCode, err)
			}
			if !strings.Contains(string(r.Body), tc.wantPrefix) {
				t.Fatalf("account tab missing %q", tc.wantPrefix)
			}
		})
	}

	// Non-GET is 405.
	postResp := handle(t, h, http.MethodPost, tabPath, nil)
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST account tab status = %d, want 405", postResp.StatusCode)
	}

	// Unknown plugin ID is 404.
	otherResp := handle(t, h, http.MethodGet, "/v0/resource/plugins/other-plugin/account-tab.html", nil)
	if otherResp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown plugin account tab status = %d, want 404", otherResp.StatusCode)
	}

	// Nil backend is 503 for the default plugin path.
	nilResp := handle(t, New(nil), http.MethodGet, "/v0/resource/plugins/workbuddy/account-tab.html", nil)
	if nilResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("nil-backend account tab status = %d, want 503; body=%s", nilResp.StatusCode, nilResp.Body)
	}
}
