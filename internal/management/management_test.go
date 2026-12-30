package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

	skipCalls    int
	lastSkipAuth string
	lastSkipVal  bool
	skipErr      error
	skipAccount  *AccountView

	triggerAccountCalls int
	triggerAccountAuth  string
	triggerAccountTask  string
	triggerAccountErr   error
	triggerAccountItem  *TaskHistoryItem

	growthRefreshCalls int
	growthRefreshAuth  string
	growthRefreshErr   error
	growthRefreshAcct  *AccountView

	breakerResetCalls int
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

func (f *fakeBackend) SetAccountSkipTasks(_ context.Context, authIndex string, skipTasks bool) (AccountView, error) {
	f.skipCalls++
	f.lastSkipAuth = authIndex
	f.lastSkipVal = skipTasks
	if f.skipErr != nil {
		return AccountView{}, f.skipErr
	}
	var acct AccountView
	if f.skipAccount != nil {
		acct = *f.skipAccount
	} else {
		for i := range f.accounts {
			if f.accounts[i].AuthIndex == authIndex {
				acct = f.accounts[i]
				break
			}
		}
	}
	acct.SkipTasks = skipTasks
	for i := range f.accounts {
		if f.accounts[i].AuthIndex == authIndex {
			f.accounts[i].SkipTasks = skipTasks
			break
		}
	}
	return acct, nil
}

func (f *fakeBackend) TriggerAccountTask(_ context.Context, authIndex string, task string) (TaskHistoryItem, error) {
	f.triggerAccountCalls++
	f.triggerAccountAuth = authIndex
	f.triggerAccountTask = task
	if f.triggerAccountErr != nil {
		return TaskHistoryItem{}, f.triggerAccountErr
	}
	if f.triggerAccountItem != nil {
		item := *f.triggerAccountItem
		item.Task = task
		return item, nil
	}
	return TaskHistoryItem{
		Task:           task,
		Trigger:        "manual_account",
		AccountsTotal:  1,
		Succeeded:      1,
		AccountResults: []AccountTaskResult{{AuthIndex: authIndex, Status: "succeeded"}},
	}, nil
}

func (f *fakeBackend) RefreshAccountGrowth(_ context.Context, authIndex string) (AccountView, error) {
	f.growthRefreshCalls++
	f.growthRefreshAuth = authIndex
	if f.growthRefreshErr != nil {
		return AccountView{}, f.growthRefreshErr
	}
	if f.growthRefreshAcct != nil {
		acct := *f.growthRefreshAcct
		for i := range f.accounts {
			if f.accounts[i].AuthIndex == authIndex {
				f.accounts[i].Growth = acct.Growth
			}
		}
		return acct, nil
	}
	for i := range f.accounts {
		if f.accounts[i].AuthIndex == authIndex {
			return f.accounts[i], nil
		}
	}
	return AccountView{}, ErrAccountNotFound
}

func (f *fakeBackend) ResetCNBreaker(_ context.Context) CNBreakerStatusView {
	f.breakerResetCalls++
	closed := CNBreakerStatusView{Open: false, TriggeredAccounts: 0, RemainingSeconds: 0}
	f.status.CNRevocationBreaker = &closed
	return closed
}

func intPtr(v int) *int { return &v }

func floatPtr(v float64) *float64 { return &v }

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
				LastRefreshAt:    now.Add(-2 * time.Hour).Unix(),
				CreditsRemaining: &remaining,
				CreditsTotal:     &total,
				ActivePackages:   2,
				ExpiringSoon:     50,
				EarliestExpiry:   &now,
				LastTaskAt:       map[string]time.Time{TaskCheckin: now.Add(-time.Hour)},
				LastTaskStatus:   map[string]string{TaskCheckin: "checked_in"},
				Growth: &AccountGrowthView{
					CheckedInToday: true,
					CheckedInDate:  "2026-12-16",
					StreakDays:     intPtr(5),
					MakeupCards:    intPtr(2),
					RewardSummary:  "gift +10",
					TravelStatus:   "claimed",
					TravelReward:   floatPtr(20),
					TravelLocation: "4",
					UpdatedAt:      &now,
				},
			},
			{
				AuthIndex:      "idx-global",
				FileName:       "workbuddy-global-1.json",
				Provider:       "workbuddy-global",
				Region:         "global",
				MaskedUID:      "g***2",
				Label:          "Global Primary",
				Disabled:       true,
				DisabledBy:     "scheduler_auth",
				DisabledReason: "auth rejected",
				Unlimited:      true,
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
		"GET /workbuddy-custom/status":                               false,
		"GET /workbuddy-custom/accounts":                             false,
		"GET /workbuddy-custom/history":                              false,
		"POST /workbuddy-custom/tasks/checkin":                       false,
		"POST /workbuddy-custom/tasks/keepalive":                     false,
		"POST /workbuddy-custom/tasks/activity":                      false,
		"POST /workbuddy-custom/tasks/travel":                        false,
		"POST /workbuddy-custom/tasks/experimental":                  false,
		"GET /workbuddy-custom/account/snapshot":                     false,
		"POST /workbuddy-custom/account/skip-tasks":                  false,
		"POST /workbuddy-custom/account/task":                        false,
		"POST /workbuddy-custom/account/growth/refresh":              false,
		"POST /workbuddy-custom/breaker/reset":                       false,
		"POST /v0/management/plugins/workbuddy-custom/breaker/reset": false,
		"GET /v0/management/cpamp-ext/workbuddy-custom/manifest":     false,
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
	for _, res := range resp.Resources {
		if res.Path == "/status" {
			t.Fatalf("standalone /status resource must not be registered: %+v", res)
		}
		if res.Handler == nil {
			t.Fatalf("resource %q handler is nil", res.Path)
		}
	}
	logoRes := resp.Resources[0]
	if logoRes.Path != "/logo.svg" || logoRes.Menu != "" || logoRes.Description != "" {
		t.Fatalf("unexpected logo resource route: %+v", logoRes)
	}
	accountTabRes := resp.Resources[1]
	if accountTabRes.Path != "/account-tab.html" || accountTabRes.Menu != "" || accountTabRes.Description != "" {
		t.Fatalf("unexpected account-tab resource route: %+v", accountTabRes)
	}
}

func TestLogoResourceRouteAndStatusRemoved(t *testing.T) {
	h, _ := newTestHandler()
	_, _ = h.RegisterManagement(context.Background(), pluginapi.ManagementRegistrationRequest{
		ResourceBasePath: "/v0/resource/plugins/cpamp-workbuddy",
	})

	logoResp, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/resource/plugins/cpamp-workbuddy/logo.svg",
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

	statusResp, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
		Method:  http.MethodGet,
		Path:    "/v0/resource/plugins/cpamp-workbuddy/status",
		Headers: http.Header{"Accept-Language": []string{"zh-CN,zh;q=0.9,en;q=0.8"}},
	})
	if err != nil {
		t.Fatalf("HandleManagement(/status) error = %v", err)
	}
	if statusResp.StatusCode != http.StatusNotFound {
		t.Fatalf("standalone status resource status = %d, want 404", statusResp.StatusCode)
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

	// Registered ID and fallback "cpamp-workbuddy" both resolve.
	resp := handle(t, h, http.MethodGet, "/v0/management/cpamp-workbuddy/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback plugin ID status = %d, want 200", resp.StatusCode)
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

func handleJSON(t *testing.T, h *Handler, method, path string, body []byte) pluginapi.ManagementResponse {
	t.Helper()
	resp, err := h.HandleManagement(context.Background(), pluginapi.ManagementRequest{
		Method: method,
		Path:   path,
		Body:   body,
	})
	if err != nil {
		t.Fatalf("HandleManagement(%s %s) error = %v", method, path, err)
	}
	return resp
}

func TestHandleManagementAccountSnapshot(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	resp := handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/account/snapshot", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot status = %d, want 200; body=%s", resp.StatusCode, resp.Body)
	}
	if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if strings.Contains(string(resp.Body), "access_token") || strings.Contains(string(resp.Body), "refresh_token") {
		t.Fatalf("snapshot leaked raw tokens: %s", resp.Body)
	}
	var snap accountTabSnapshot
	if err := json.Unmarshal(resp.Body, &snap); err != nil {
		t.Fatalf("Unmarshal snapshot: %v", err)
	}
	if snap.PluginID != "workbuddy-custom" || snap.Version != "v1.2.3" {
		t.Fatalf("unexpected snapshot identity: %+v", snap)
	}
	if snap.ExperimentalEnabled {
		t.Fatal("snapshot experimental_enabled = true, want false")
	}
	if len(snap.Accounts) != 2 {
		t.Fatalf("snapshot accounts len = %d, want 2", len(snap.Accounts))
	}
	cn := snap.Accounts[0]
	if cn.AuthIndex != "idx-cn" || cn.LastRefreshAt == 0 || cn.ExpiringSoon != 50 || cn.EarliestExpiry == "" || cn.Unlimited {
		t.Fatalf("unexpected enriched CN account: %+v", cn)
	}
	if len(cn.LastTaskAt) != 1 || cn.LastTaskAt[TaskCheckin] == "" || cn.LastTaskStatus[TaskCheckin] != "checked_in" {
		t.Fatalf("unexpected last task fields: at=%v status=%v", cn.LastTaskAt, cn.LastTaskStatus)
	}
	if cn.Growth == nil {
		t.Fatal("CN account growth is nil, want summary")
	}
	if !cn.Growth.CheckedInToday || cn.Growth.CheckedInDate != "2026-12-16" ||
		cn.Growth.StreakDays == nil || *cn.Growth.StreakDays != 5 ||
		cn.Growth.MakeupCards == nil || *cn.Growth.MakeupCards != 2 ||
		cn.Growth.RewardSummary != "gift +10" || cn.Growth.TravelStatus != "claimed" ||
		cn.Growth.TravelReward == nil || *cn.Growth.TravelReward != 20 ||
		cn.Growth.TravelLocation != "4" || cn.Growth.UpdatedAt == "" {
		t.Fatalf("unexpected CN growth: %+v", cn.Growth)
	}
	if _, err := time.Parse(time.RFC3339, cn.EarliestExpiry); err != nil {
		t.Fatalf("earliest_expiry %q not RFC3339: %v", cn.EarliestExpiry, err)
	}
	if _, err := time.Parse(time.RFC3339, cn.Growth.UpdatedAt); err != nil {
		t.Fatalf("growth.updated_at %q not RFC3339: %v", cn.Growth.UpdatedAt, err)
	}
	gl := snap.Accounts[1]
	if gl.DisabledBy != "scheduler_auth" || !gl.Unlimited {
		t.Fatalf("unexpected global account: %+v", gl)
	}
	if gl.Growth != nil {
		t.Fatalf("global account must not emit growth, got %+v", gl.Growth)
	}
}

func TestBuildAccountTabSnapshotOmitsGrowthForGlobal(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	nan := math.NaN()
	inf := math.Inf(1)
	negative := -3.0
	status := StatusView{ExperimentalEnabled: true}
	accounts := []AccountView{
		{
			AuthIndex:        "cn",
			Region:           "cn",
			Provider:         "workbuddy-cn",
			ExpiringSoon:     nan,
			CreditsRemaining: &inf,
			LastTaskAt:       map[string]time.Time{"": now, TaskCheckin: time.Time{}},
			Growth: &AccountGrowthView{
				CheckedInToday: true,
				TravelReward:   &negative,
				UpdatedAt:      &now,
			},
		},
		{
			AuthIndex: "gl",
			Region:    "global",
			Provider:  "workbuddy-global",
			Growth:    &AccountGrowthView{CheckedInToday: true, StreakDays: intPtr(9)},
		},
	}
	snap := buildAccountTabSnapshot("workbuddy", "v1", now, status, accounts, nil)
	if !snap.ExperimentalEnabled {
		t.Fatal("snapshot experimental_enabled = false, want true")
	}
	if snap.Accounts[0].ExpiringSoon != 0 || snap.Accounts[0].CreditsRemaining != nil {
		t.Fatalf("non-finite values were not sanitized: %+v", snap.Accounts[0])
	}
	if snap.Accounts[0].LastTaskAt != nil {
		t.Fatalf("zero/empty last_task_at entries were not dropped: %+v", snap.Accounts[0].LastTaskAt)
	}
	if snap.Accounts[0].Growth == nil || snap.Accounts[0].Growth.TravelReward == nil || *snap.Accounts[0].Growth.TravelReward != -3 {
		t.Fatalf("unexpected CN growth sanitization: %+v", snap.Accounts[0].Growth)
	}
	if snap.Accounts[0].Growth.UpdatedAt != now.Format(time.RFC3339) {
		t.Fatalf("growth.updated_at = %q, want %q", snap.Accounts[0].Growth.UpdatedAt, now.Format(time.RFC3339))
	}
	if snap.Accounts[1].Growth != nil {
		t.Fatalf("global account growth must be omitted, got %+v", snap.Accounts[1].Growth)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("Marshal snapshot: %v", err)
	}
	var generic struct {
		ExperimentalEnabled bool `json:"experimental_enabled"`
		Accounts            []struct {
			AuthIndex string           `json:"auth_index"`
			Growth    *json.RawMessage `json:"growth"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("Unmarshal snapshot JSON: %v", err)
	}
	if !generic.ExperimentalEnabled {
		t.Fatal("experimental_enabled missing from snapshot JSON")
	}
	if len(generic.Accounts) != 2 || generic.Accounts[0].Growth == nil || generic.Accounts[1].Growth != nil {
		t.Fatalf("growth JSON presence wrong: %s", raw)
	}
}

func TestHandleManagementAccountSkipTasks(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h, backend := newTestHandler()
		registerCustom(t, h)
		resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/skip-tasks",
			[]byte(`{"auth_index":"idx-cn","skip_tasks":true}`))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, resp.Body)
		}
		if backend.skipCalls != 1 || backend.lastSkipAuth != "idx-cn" || !backend.lastSkipVal {
			t.Fatalf("backend call = (%d, %q, %v)", backend.skipCalls, backend.lastSkipAuth, backend.lastSkipVal)
		}
		var out struct {
			OK       bool               `json:"ok"`
			Account  AccountView        `json:"account"`
			Snapshot accountTabSnapshot `json:"snapshot"`
		}
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("Unmarshal response: %v", err)
		}
		if !out.OK || out.Account.AuthIndex != "idx-cn" || !out.Account.SkipTasks {
			t.Fatalf("unexpected response account: %+v", out)
		}
		if out.Snapshot.PluginID != "workbuddy-custom" || len(out.Snapshot.Accounts) != 2 || !out.Snapshot.Accounts[0].SkipTasks {
			t.Fatalf("unexpected response snapshot: %+v", out.Snapshot)
		}
	})

	errorCases := []struct {
		name       string
		body       string
		err        error
		wantStatus int
	}{
		{"invalid_json", `{"auth_index":`, nil, http.StatusBadRequest},
		{"empty_body", ``, nil, http.StatusBadRequest},
		{"array_body", `[]`, nil, http.StatusBadRequest},
		{"trailing_data", `{"auth_index":"idx-cn"} {}`, nil, http.StatusBadRequest},
		{"trailing_brace", `{"auth_index":"idx-cn","skip_tasks":true}}`, nil, http.StatusBadRequest},
		{"trailing_bracket", `{"auth_index":"idx-cn","skip_tasks":true}]`, nil, http.StatusBadRequest},
		{"oversized", `{"auth_index":"idx-cn","pad":"` + strings.Repeat("x", maxAccountActionBodyBytes) + `"}`, nil, http.StatusBadRequest},
		{"empty_auth_index", `{"auth_index":"  ","skip_tasks":true}`, nil, http.StatusBadRequest},
		{"missing_skip_tasks", `{"auth_index":"idx-cn"}`, nil, http.StatusBadRequest},
		{"read_only", `{"auth_index":"idx-cn","skip_tasks":true}`, ErrAccountReadOnly, http.StatusBadRequest},
		{"not_found", `{"auth_index":"idx-cn","skip_tasks":true}`, ErrAccountNotFound, http.StatusNotFound},
		{"scheduler_stopped", `{"auth_index":"idx-cn","skip_tasks":true}`, ErrSchedulerStopped, http.StatusServiceUnavailable},
		{"internal", `{"auth_index":"idx-cn","skip_tasks":true}`, errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			h, backend := newTestHandler()
			registerCustom(t, h)
			backend.skipErr = tc.err
			resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/skip-tasks", []byte(tc.body))
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, tc.wantStatus, resp.Body)
			}
			if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Fatalf("Content-Type = %q", ct)
			}
			if tc.err == nil && backend.skipCalls != 0 {
				t.Fatalf("backend called %d times for invalid input", backend.skipCalls)
			}
		})
	}

	t.Run("wrapped_sentinel_maps_to_404", func(t *testing.T) {
		h, backend := newTestHandler()
		registerCustom(t, h)
		backend.skipErr = fmt.Errorf("wrapped: %w", ErrAccountNotFound)
		resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/skip-tasks",
			[]byte(`{"auth_index":"missing","skip_tasks":false}`))
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404; body=%s", resp.StatusCode, resp.Body)
		}
	})
}

func TestHandleManagementAccountTask(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h, backend := newTestHandler()
		registerCustom(t, h)
		resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/task",
			[]byte(`{"auth_index":"idx-cn","task":"checkin"}`))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, resp.Body)
		}
		if backend.triggerAccountCalls != 1 || backend.triggerAccountAuth != "idx-cn" || backend.triggerAccountTask != "checkin" {
			t.Fatalf("backend call = (%d, %q, %q)", backend.triggerAccountCalls, backend.triggerAccountAuth, backend.triggerAccountTask)
		}
		var out struct {
			OK       bool               `json:"ok"`
			Run      TaskHistoryItem    `json:"run"`
			Snapshot accountTabSnapshot `json:"snapshot"`
		}
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("Unmarshal response: %v", err)
		}
		if !out.OK || out.Run.Task != "checkin" || len(out.Run.AccountResults) != 1 || out.Run.AccountResults[0].AuthIndex != "idx-cn" {
			t.Fatalf("unexpected response run: %+v", out)
		}
		if out.Snapshot.PluginID != "workbuddy-custom" || len(out.Snapshot.Accounts) != 2 {
			t.Fatalf("unexpected response snapshot: %+v", out.Snapshot)
		}
	})

	t.Run("task_names", func(t *testing.T) {
		for _, task := range []string{TaskCheckin, TaskKeepalive, TaskActivity, TaskTravel, TaskExperimental} {
			h, backend := newTestHandler()
			registerCustom(t, h)
			resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/task",
				[]byte(`{"auth_index":"idx-cn","task":"`+task+`"}`))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("task %q status = %d, want 200; body=%s", task, resp.StatusCode, resp.Body)
			}
			if backend.triggerAccountTask != task {
				t.Fatalf("triggered task = %q, want %q", backend.triggerAccountTask, task)
			}
		}
	})

	errorCases := []struct {
		name       string
		body       string
		err        error
		wantStatus int
	}{
		{"invalid_json", `{"auth_index":`, nil, http.StatusBadRequest},
		{"empty_body", ``, nil, http.StatusBadRequest},
		{"oversized", `{"auth_index":"idx-cn","task":"checkin","pad":"` + strings.Repeat("x", maxAccountActionBodyBytes) + `"}`, nil, http.StatusBadRequest},
		{"empty_auth_index", `{"auth_index":"","task":"checkin"}`, nil, http.StatusBadRequest},
		{"empty_task", `{"auth_index":"idx-cn","task":"  "}`, nil, http.StatusBadRequest},
		{"unknown_task_body", `{"auth_index":"idx-cn","task":"bogus"}`, nil, http.StatusBadRequest},
		{"unknown_task_backend", `{"auth_index":"idx-cn","task":"checkin"}`, ErrUnknownTask, http.StatusBadRequest},
		{"forbidden", `{"auth_index":"idx-cn","task":"experimental"}`, ErrTaskForbidden, http.StatusForbidden},
		{"not_found", `{"auth_index":"missing","task":"checkin"}`, ErrAccountNotFound, http.StatusNotFound},
		{"busy", `{"auth_index":"idx-cn","task":"checkin"}`, ErrTaskBusy, http.StatusConflict},
		{"scheduler_stopped", `{"auth_index":"idx-cn","task":"checkin"}`, ErrSchedulerStopped, http.StatusServiceUnavailable},
		{"internal", `{"auth_index":"idx-cn","task":"checkin"}`, errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			h, backend := newTestHandler()
			registerCustom(t, h)
			backend.triggerAccountErr = tc.err
			resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/task", []byte(tc.body))
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, tc.wantStatus, resp.Body)
			}
			if strings.Contains(tc.name, "unknown_task_body") || strings.Contains(tc.name, "empty_task") || strings.Contains(tc.name, "empty_auth_index") {
				if backend.triggerAccountCalls != 0 {
					t.Fatalf("backend called %d times for invalid input", backend.triggerAccountCalls)
				}
			}
		})
	}
}

func TestHandleManagementAccountGrowthRefresh(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h, backend := newTestHandler()
		registerCustom(t, h)
		now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
		probed := backend.accounts[0]
		probed.Growth = &AccountGrowthView{
			CheckedInToday:       true,
			CheckedInDate:        "2026-12-16",
			StreakDays:           intPtr(12),
			MakeupCards:          intPtr(3),
			TravelStatus:         "traveling",
			TravelLocation:       "4",
			GrowthTasksClaimable: intPtr(2),
			GrowthTasksTotal:     intPtr(6),
			UpdatedAt:            &now,
		}
		backend.growthRefreshAcct = &probed

		resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/growth/refresh",
			[]byte(`{"auth_index":"idx-cn"}`))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, resp.Body)
		}
		if backend.growthRefreshCalls != 1 || backend.growthRefreshAuth != "idx-cn" {
			t.Fatalf("backend call = (%d, %q)", backend.growthRefreshCalls, backend.growthRefreshAuth)
		}
		var out struct {
			OK       bool               `json:"ok"`
			Account  AccountView        `json:"account"`
			Snapshot accountTabSnapshot `json:"snapshot"`
		}
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("Unmarshal response: %v", err)
		}
		if !out.OK || out.Account.AuthIndex != "idx-cn" || out.Account.Growth == nil {
			t.Fatalf("unexpected response account: %+v", out)
		}
		if out.Account.Growth.GrowthTasksClaimable == nil || *out.Account.Growth.GrowthTasksClaimable != 2 ||
			out.Account.Growth.GrowthTasksTotal == nil || *out.Account.Growth.GrowthTasksTotal != 6 {
			t.Fatalf("growth task counts missing: %+v", out.Account.Growth)
		}
		if len(out.Snapshot.Accounts) != 2 || out.Snapshot.Accounts[0].Growth == nil {
			t.Fatalf("unexpected response snapshot: %+v", out.Snapshot)
		}
		if out.Snapshot.Accounts[0].Growth.GrowthTasksClaimable == nil || *out.Snapshot.Accounts[0].Growth.GrowthTasksClaimable != 2 ||
			out.Snapshot.Accounts[0].Growth.GrowthTasksTotal == nil || *out.Snapshot.Accounts[0].Growth.GrowthTasksTotal != 6 {
			t.Fatalf("snapshot growth task counts missing: %+v", out.Snapshot.Accounts[0].Growth)
		}
	})

	errorCases := []struct {
		name       string
		body       string
		err        error
		wantStatus int
	}{
		{"invalid_json", `{"auth_index":`, nil, http.StatusBadRequest},
		{"empty_body", ``, nil, http.StatusBadRequest},
		{"array_body", `[]`, nil, http.StatusBadRequest},
		{"trailing_data", `{"auth_index":"idx-cn"} {}`, nil, http.StatusBadRequest},
		{"trailing_brace", `{"auth_index":"idx-cn"}}`, nil, http.StatusBadRequest},
		{"oversized", `{"auth_index":"idx-cn","pad":"` + strings.Repeat("x", maxAccountActionBodyBytes) + `"}`, nil, http.StatusBadRequest},
		{"empty_auth_index", `{"auth_index":"  "}`, nil, http.StatusBadRequest},
		{"missing_auth_index", `{}`, nil, http.StatusBadRequest},
		{"not_found", `{"auth_index":"missing"}`, ErrAccountNotFound, http.StatusNotFound},
		{"scheduler_stopped", `{"auth_index":"idx-cn"}`, ErrSchedulerStopped, http.StatusServiceUnavailable},
		{"internal", `{"auth_index":"idx-cn"}`, errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			h, backend := newTestHandler()
			registerCustom(t, h)
			backend.growthRefreshErr = tc.err
			resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/growth/refresh", []byte(tc.body))
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", resp.StatusCode, tc.wantStatus, resp.Body)
			}
			if ct := resp.Headers.Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Fatalf("Content-Type = %q", ct)
			}
			if tc.err == nil && backend.growthRefreshCalls != 0 {
				t.Fatalf("backend called %d times for invalid input", backend.growthRefreshCalls)
			}
		})
	}

	t.Run("wrapped_sentinel_maps_to_404", func(t *testing.T) {
		h, backend := newTestHandler()
		registerCustom(t, h)
		backend.growthRefreshErr = fmt.Errorf("wrapped: %w", ErrAccountNotFound)
		resp := handleJSON(t, h, http.MethodPost, "/v0/management/workbuddy-custom/account/growth/refresh",
			[]byte(`{"auth_index":"missing"}`))
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404; body=%s", resp.StatusCode, resp.Body)
		}
	})
}

func TestHandleManagementAccountRoutesMethodAndBackend(t *testing.T) {
	h, _ := newTestHandler()
	registerCustom(t, h)

	methodCases := []struct {
		name   string
		method string
		path   string
	}{
		{"post_snapshot", http.MethodPost, "/v0/management/workbuddy-custom/account/snapshot"},
		{"get_skip_tasks", http.MethodGet, "/v0/management/workbuddy-custom/account/skip-tasks"},
		{"get_account_task", http.MethodGet, "/v0/management/workbuddy-custom/account/task"},
		{"get_growth_refresh", http.MethodGet, "/v0/management/workbuddy-custom/account/growth/refresh"},
		{"put_skip_tasks", http.MethodPut, "/v0/management/workbuddy-custom/account/skip-tasks"},
		{"delete_account_task", http.MethodDelete, "/v0/management/workbuddy-custom/account/task"},
	}
	for _, tc := range methodCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := handle(t, h, tc.method, tc.path, nil)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want 405; body=%s", resp.StatusCode, resp.Body)
			}
		})
	}

	// Nil backend yields 503 for all three new routes.
	nilHandler := New(nil)
	for _, tc := range []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodGet, "/v0/management/cpamp-workbuddy/account/snapshot", nil},
		{http.MethodPost, "/v0/management/cpamp-workbuddy/account/skip-tasks", []byte(`{"auth_index":"idx-cn"}`)},
		{http.MethodPost, "/v0/management/cpamp-workbuddy/account/task", []byte(`{"auth_index":"idx-cn","task":"checkin"}`)},
		{http.MethodPost, "/v0/management/cpamp-workbuddy/account/growth/refresh", []byte(`{"auth_index":"idx-cn"}`)},
	} {
		resp := handleJSON(t, nilHandler, tc.method, tc.path, tc.body)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s %s nil-backend status = %d, want 503", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Fallback "cpamp-workbuddy" plugin ID resolves for the snapshot route too.
	resp := handle(t, h, http.MethodGet, "/v0/management/cpamp-workbuddy/account/snapshot", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback plugin snapshot status = %d, want 200", resp.StatusCode)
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
	tabLabel, ok := tab["label"].(map[string]any)
	if !ok {
		t.Fatalf("drawerTabs[0].label is not an object: %T", tab["label"])
	}
	for _, code := range []string{"en", "zh-CN", "zh-TW"} {
		if got, _ := tabLabel[code].(string); got != "WorkBuddy" {
			t.Fatalf("drawerTabs[0].label[%q] = %q, want WorkBuddy", code, got)
		}
	}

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
	fallbackResp := handle(t, h, http.MethodGet, "/v0/management/cpamp-ext/cpamp-workbuddy/manifest", nil)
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
	// defaults asset paths to the /cpamp-workbuddy/ prefix.
	t.Run("nil_backend", func(t *testing.T) {
		nilHandler := New(nil)
		r := handle(t, nilHandler, http.MethodGet, "/v0/management/cpamp-ext/cpamp-workbuddy/manifest", nil)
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

	updatedAt := time.Date(2026, 12, 16, 9, 30, 0, 0, time.UTC)
	backend.accounts[0].BalanceUpdatedAt = &updatedAt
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

	// Native CPAMP rc.1 drawer kit, transparent canvas, flat sections, reduced effects.
	for _, want := range []string{
		`data-cpamp-ui="native"`,
		`data-cpamp-shell="contained"`,
		"cpamp-page",
		"cpamp-drawer-section",
		"cpamp-drawer-kv",
		"cpamp-table",
		"cpamp-btn",
		"cpamp-btn-secondary",
		"cpamp-btn-sm",
		"cpamp-badge",
		"cpamp-badge-info",
		"cpamp-empty-state",
		"background: transparent",
		`data-visual-effects="reduced"`,
		"--app-surface-strong",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("account tab missing native kit token %q", want)
		}
	}
	// No nested cards or duplicate header/logo/footer/actions removed by the redesign.
	for _, forbidden := range []string{
		"cpamp-card",
		"wb-logo",
		"<svg",
		"wb-foot",
		"wb-btn-models",
		"wb-btn-refresh",
		"wb-credits-remaining",
		"wb-credits-total",
		"wb-active-packages",
		"wb-balance-updated",
		"action.models",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("account tab still contains removed UI token %q", forbidden)
		}
	}
	if !strings.Contains(body, "open-tab") || !strings.Contains(body, `tab: "quota"`) {
		t.Fatal("account tab missing View Quota open-tab action")
	}

	// Required account/growth/schedule/history surfaces and localized copy.
	for _, want := range []string{
		`@layer cpamp-fallback, cpamp-base;`,
		`@layer cpamp-fallback {`,
		`id="wb-expiring-banner"`,
		`id="wb-expiring-text"`,
		`id="wb-btn-quota"`,
		`id="wb-btn-reauth"`,
		`id="wb-account-kv"`,
		`id="wb-runtime-notice"`,
		`id="wb-skip-toggle"`,
		`role="switch"`,
		`id="wb-growth-section"`,
		`id="wb-growth-enterprise"`,
		`id="wb-growth-kv"`,
		`id="wb-growth-actions"`,
		`id="wb-btn-growth-refresh"`,
		`id="wb-btn-growth-run"`,
		`id="wb-growth-scope"`,
		`id="wb-growth-global-note"`,
		`id="wb-scheduler-badge"`,
		`id="wb-schedule-body"`,
		`id="wb-history-body"`,
		`id="wb-history-empty"`,
		`id="wb-history-count"`,
		`"/account/snapshot"`,
		`"/account/skip-tasks"`,
		`"/account/task"`,
		`"/account/growth/refresh"`,
		`getBridgeContext`,
		`__CPAMP_PLUGIN_HOST__`,
		`plugin-routes`,
		`action: "notify"`,
		`action: "refresh-account"`,
		`action: "open-tab"`,
		`"task.checkin": "每日签到"`,
		`"task.balanceSync": "余额同步"`,
		`"task.keepalive": "令牌保活"`,
		`"task.activity": "活跃心跳"`,
		`"task.travel": "伙伴漫游"`,
		`"task.experimental": "成长活动任务"`,
		`"time.today": "今天"`,
		`"time.tomorrow": "明天"`,
		`"skip.hint.global": "开启后跳过余额同步与活跃心跳，保留令牌保活与正常推理"`,
		`"skip.hint.cn": "开启后跳过签到、活跃与漫游，保留令牌保活与正常推理"`,
		`"outcome.skipped_global_checkin": "已同步余额"`,
		`"detail.balanceSyncedGlobal": "国际版已完成只读余额同步"`,
		`"growth.scope.global": "国际版范围"`,
		`background: #ffffff;`,
		`html[data-theme="dark"] .wb-switch:not(:checked)`,
		`.cpamp-drawer-section.wb-expiry-banner`,
		`id="wb-exp-toggle"`,
		`target: "config"`,
		`formatRewardSummary`,
		`parseStructuredOutcomeSummary`,
		`.wb-kv-list > .cpamp-drawer-kv:last-child`,
		`border-radius: 10px`,
		`cpamp-table wb-table`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("account tab missing required UI contract token %q", want)
		}
	}

	// Tier 2 drawer bridge protocol and action guards.
	for _, want := range []string{
		"cpamp:plugin-ready",
		"cpamp:plugin-host-context",
		"cpamp:plugin-theme",
		"cpamp:plugin-locale",
		"cpamp:plugin-action",
		"cpamp:plugin-resize",
		"cpamp:plugin-request",
		"cpamp:plugin-request-result",
		"channelToken",
		"selectionKey",
		"refresh-account",
		"start-reauth",
		"runtimeOnly",
		"120",
		"4000",
		"event.origin !== HOST_ORIGIN",
		"event.source !== window.parent",
		`!/url\s*\(/i.test(v)`,
		"normalizeDeclaredRoutePath",
		"host-request",
		"target: \"route\"",
		"unwrapBridgeResponse",
		"pendingBridgeRequests",
		`tone: tone`,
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
		`<img src=x onerror=alert(1)>`,
		`<script>alert("xss")</script>`,
	} {
		if strings.Contains(body, raw) {
			t.Fatalf("account tab contains unescaped XSS payload %q", raw)
		}
	}
	// Only the two structural closing tags of our own inline scripts exist.
	if got := strings.Count(body, `</script>`); got != 2 {
		t.Fatalf("account tab </script> tag count = %d, want 2", got)
	}

	// The embedded snapshot must still decode cleanly with the XSS strings
	// intact as plain JSON data, preserving server timestamps.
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
	if snap.Accounts[0].BalanceUpdatedAt != updatedAt.Format(time.RFC3339) {
		t.Fatalf("snapshot balance_updated_at = %q, want %q", snap.Accounts[0].BalanceUpdatedAt, updatedAt.Format(time.RFC3339))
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
	if _, err := time.Parse(time.RFC3339, snap.NextRuns[TaskCheckin]); err != nil {
		t.Fatalf("snapshot next_runs[checkin] = %q is not preserved RFC3339: %v", snap.NextRuns[TaskCheckin], err)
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
		"/v8/management/",
		"level:",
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
	nilResp := handle(t, New(nil), http.MethodGet, "/v0/resource/plugins/cpamp-workbuddy/account-tab.html", nil)
	if nilResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("nil-backend account tab status = %d, want 503; body=%s", nilResp.StatusCode, nilResp.Body)
	}
}

func TestHandleManagementCNBreakerStatusAndResetRoutes(t *testing.T) {
	h, backend := newTestHandler()
	registerCustom(t, h)

	openedAt := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	resumeAt := openedAt.Add(30 * time.Minute)
	backend.status.CNRevocationBreaker = &CNBreakerStatusView{
		Open:              true,
		TriggeredAccounts: 2,
		OpenedAt:          &openedAt,
		ResumeAt:          &resumeAt,
		RemainingSeconds:  1200,
	}

	// GET /status exposes the full breaker snapshot.
	statusResp := handle(t, h, http.MethodGet, "/v0/management/workbuddy-custom/status", nil)
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("status HTTP = %d, want 200", statusResp.StatusCode)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal(statusResp.Body, &statusPayload); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	br, ok := statusPayload["cn_revocation_breaker"].(map[string]any)
	if !ok {
		t.Fatalf("status missing cn_revocation_breaker: %s", string(statusResp.Body))
	}
	if br["open"] != true || br["triggered_accounts"] != float64(2) || br["remaining_seconds"] != float64(1200) ||
		br["opened_at"] == "" || br["resume_at"] == "" {
		t.Fatalf("unexpected cn_revocation_breaker payload: %+v", br)
	}

	// Both CPA v8 scoped (/v0/management/plugins/<id>/breaker/reset) and
	// standard (/v0/management/<id>/breaker/reset) routes reset the breaker.
	for _, resetPath := range []string{
		"/v0/management/plugins/workbuddy-custom/breaker/reset",
		"/v0/management/plugins/cpamp-workbuddy/breaker/reset",
		"/v0/management/workbuddy-custom/breaker/reset",
	} {
		// Non-POST returns 405.
		getResp := handle(t, h, http.MethodGet, resetPath, nil)
		if getResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s status = %d, want 405", resetPath, getResp.StatusCode)
		}

		// POST resets and returns closed snapshot.
		postResp := handle(t, h, http.MethodPost, resetPath, nil)
		if postResp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d, want 200; body=%s", resetPath, postResp.StatusCode, postResp.Body)
		}
		var out struct {
			OK                  bool                `json:"ok"`
			CNRevocationBreaker CNBreakerStatusView `json:"cn_revocation_breaker"`
		}
		if err := json.Unmarshal(postResp.Body, &out); err != nil {
			t.Fatalf("decode reset response: %v", err)
		}
		if !out.OK || out.CNRevocationBreaker.Open || out.CNRevocationBreaker.TriggeredAccounts != 0 || out.CNRevocationBreaker.RemainingSeconds != 0 {
			t.Fatalf("POST %s unexpected body: %+v", resetPath, out)
		}
	}
	if backend.breakerResetCalls != 3 {
		t.Fatalf("breakerResetCalls = %d, want 3", backend.breakerResetCalls)
	}

	// Unknown plugin ID or unknown scoped sub-path returns 404.
	if resp := handle(t, h, http.MethodPost, "/v0/management/plugins/other-plugin/breaker/reset", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other plugin reset status = %d, want 404", resp.StatusCode)
	}
	if resp := handle(t, h, http.MethodPost, "/v0/management/plugins/workbuddy-custom/unknown", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown scoped route status = %d, want 404", resp.StatusCode)
	}
	// Nil backend returns 503.
	if resp := handle(t, New(nil), http.MethodPost, "/v0/management/plugins/cpamp-workbuddy/breaker/reset", nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("nil backend reset status = %d, want 503", resp.StatusCode)
	}
}
