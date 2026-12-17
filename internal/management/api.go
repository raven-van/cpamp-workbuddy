// Package management implements the CPA v8 ManagementAPI endpoints and the
// CPAMP v2 sandboxed SSR status resource page for the WorkBuddy plugin.
package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	// DefaultPluginID is the fallback plugin identifier used when the host does
	// not supply a ResourceBasePath during registration.
	DefaultPluginID = "workbuddy"

	resourcePluginBasePath = "/v0/resource/plugins/"
	managementBasePath     = "/v0/management/"
	defaultHistoryLimit    = 50
	minHistoryLimit        = 1
	maxHistoryLimit        = 200
)

// Sentinel errors returned by Backend.TriggerTask so the HTTP layer can map
// them onto accurate status codes.
var (
	// ErrTaskForbidden indicates the requested task is gated behind a disabled
	// experimental toggle. It maps to HTTP 403.
	ErrTaskForbidden = errors.New("management: task forbidden")
	// ErrTaskBusy indicates the requested task is already running. It maps to
	// HTTP 409.
	ErrTaskBusy = errors.New("management: task busy")
	// ErrUnknownTask indicates the requested task name is not recognized. It
	// maps to HTTP 400.
	ErrUnknownTask = errors.New("management: unknown task")
	// ErrSchedulerStopped indicates the scheduler is stopped/quiescing and
	// cannot run tasks. It maps to HTTP 503.
	ErrSchedulerStopped = errors.New("management: scheduler stopped")
)

// Task names accepted by TriggerTask and the manual-run management routes.
const (
	TaskCheckin      = "checkin"
	TaskKeepalive    = "keepalive"
	TaskActivity     = "activity"
	TaskTravel       = "travel"
	TaskExperimental = "experimental"
)

// AccountView describes a single discovered WorkBuddy account for management
// and status page rendering. Raw tokens are never represented here.
type AccountView struct {
	AuthIndex               string     `json:"auth_index"`
	FileName                string     `json:"file_name"`
	Provider                string     `json:"provider"`
	Region                  string     `json:"region"`
	MaskedUID               string     `json:"masked_uid"`
	Label                   string     `json:"label"`
	Disabled                bool       `json:"disabled"`
	DisabledReason          string     `json:"disabled_reason,omitempty"`
	SkipTasks               bool       `json:"skip_tasks,omitempty"`
	ExpiresAt               int64      `json:"expires_at,omitempty"`
	ConsecutiveAuthFailures int        `json:"consecutive_auth_failures,omitempty"`
	CreditsRemaining        *float64   `json:"credits_remaining,omitempty"`
	CreditsTotal            *float64   `json:"credits_total,omitempty"`
	ActivePackages          int        `json:"active_packages,omitempty"`
	BalanceUpdatedAt        *time.Time `json:"balance_updated_at,omitempty"`
}

// AccountTaskResult records the outcome of one account within a task run.
type AccountTaskResult struct {
	AuthIndex string `json:"auth_index"`
	Label     string `json:"label"`
	Region    string `json:"region"`
	Status    string `json:"status"`
	Message   string `json:"message,omitempty"`
}

// TaskHistoryItem records the outcome of a single scheduled or manual task run.
type TaskHistoryItem struct {
	Task           string              `json:"task"`
	Trigger        string              `json:"trigger"`
	StartedAt      time.Time           `json:"started_at"`
	FinishedAt     time.Time           `json:"finished_at"`
	AccountsTotal  int                 `json:"accounts_total"`
	Succeeded      int                 `json:"succeeded"`
	Skipped        int                 `json:"skipped"`
	Failed         int                 `json:"failed"`
	DisabledCount  int                 `json:"disabled_count,omitempty"`
	Error          string              `json:"error,omitempty"`
	AccountResults []AccountTaskResult `json:"account_results,omitempty"`
}

// StatusView summarizes plugin, scheduler, and config state for the status
// endpoint and status page header/summary cards.
type StatusView struct {
	PluginID            string                      `json:"plugin_id"`
	Version             string                      `json:"version"`
	SchedulerRunning    bool                        `json:"scheduler_running"`
	SchedulerEnabled    bool                        `json:"scheduler_enabled"`
	ExperimentalEnabled bool                        `json:"experimental_enabled"`
	CNModelPrefix       string                      `json:"cn_model_prefix,omitempty"`
	GlobalModelPrefix   string                      `json:"global_model_prefix,omitempty"`
	RandomDelayMinutes  int                         `json:"random_delay_minutes"`
	AccountDelayMinSec  int                         `json:"account_delay_min_seconds"`
	AccountDelayMaxSec  int                         `json:"account_delay_max_seconds"`
	AccountsCN          int                         `json:"accounts_cn"`
	AccountsGlobal      int                         `json:"accounts_global"`
	NextRuns            map[string]time.Time        `json:"next_runs,omitempty"`
	LastRuns            map[string]*TaskHistoryItem `json:"last_runs,omitempty"`
}

// Backend supplies runtime state to the management surface. It deliberately
// avoids importing scheduler types so the two packages can evolve independently.
type Backend interface {
	Status(ctx context.Context) StatusView
	Accounts(ctx context.Context) []AccountView
	History(limit int) []TaskHistoryItem
	TriggerTask(ctx context.Context, task string) (TaskHistoryItem, error)
}

// Handler implements pluginapi.ManagementAPI, pluginapi.ManagementHandler for
// the JSON management routes, and the SSR resource handler for the status page.
type Handler struct {
	backend  Backend
	pluginID atomic.Value // string
}

// New creates a Handler backed by backend. The default plugin ID is
// DefaultPluginID until RegisterManagement observes the host's ResourceBasePath.
func New(backend Backend) *Handler {
	h := &Handler{backend: backend}
	h.pluginID.Store(DefaultPluginID)
	return h
}

// PluginID returns the currently registered plugin identifier.
func (h *Handler) PluginID() string {
	if h == nil {
		return DefaultPluginID
	}
	v, _ := h.pluginID.Load().(string)
	if v == "" {
		return DefaultPluginID
	}
	return v
}

func extractPluginID(resourceBasePath string) string {
	trimmed := strings.TrimSpace(resourceBasePath)
	if trimmed == "" {
		return DefaultPluginID
	}
	if idx := strings.Index(trimmed, resourcePluginBasePath); idx >= 0 {
		trimmed = trimmed[idx+len(resourcePluginBasePath):]
	} else {
		trimmed = strings.TrimPrefix(trimmed, resourcePluginBasePath)
	}
	trimmed = strings.Trim(trimmed, "/")
	if trimmed == "" {
		return DefaultPluginID
	}
	return trimmed
}

// RegisterManagement implements pluginapi.ManagementAPI. It extracts the
// dynamic plugin ID from the host's ResourceBasePath, stores it atomically,
// and returns the management routes plus the status resource route.
func (h *Handler) RegisterManagement(_ context.Context, req pluginapi.ManagementRegistrationRequest) (pluginapi.ManagementRegistrationResponse, error) {
	pluginID := extractPluginID(req.ResourceBasePath)
	h.pluginID.Store(pluginID)

	prefix := "/" + pluginID
	routes := []pluginapi.ManagementRoute{
		{Method: http.MethodGet, Path: prefix + "/status", Handler: h},
		{Method: http.MethodGet, Path: prefix + "/accounts", Handler: h},
		{Method: http.MethodGet, Path: prefix + "/history", Handler: h},
		{Method: http.MethodPost, Path: prefix + "/tasks/" + TaskCheckin, Handler: h},
		{Method: http.MethodPost, Path: prefix + "/tasks/" + TaskKeepalive, Handler: h},
		{Method: http.MethodPost, Path: prefix + "/tasks/" + TaskActivity, Handler: h},
		{Method: http.MethodPost, Path: prefix + "/tasks/" + TaskTravel, Handler: h},
		{Method: http.MethodPost, Path: prefix + "/tasks/" + TaskExperimental, Handler: h},
		{Method: http.MethodGet, Path: "/v0/management/cpamp-ext/" + pluginID + "/manifest", Handler: h},
	}
	resources := []pluginapi.ResourceRoute{
		{
			Path:        "/status",
			Menu:        "WorkBuddy",
			Description: "WorkBuddy CN and Global accounts, credits, and scheduler status",
			Handler:     h,
		},
		{
			Path:        "/logo.svg",
			Menu:        "",
			Description: "",
			Handler:     h,
		},
		{
			Path:        "/account-tab.html",
			Menu:        "",
			Description: "",
			Handler:     h,
		},
	}
	return pluginapi.ManagementRegistrationResponse{Routes: routes, Resources: resources}, nil
}

// HandleManagement dispatches both authenticated management API requests and
// unauthenticated status resource requests.
func (h *Handler) HandleManagement(ctx context.Context, req pluginapi.ManagementRequest) (pluginapi.ManagementResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	path := normalizeRequestPath(req.Path)

	// Resource routes: /v0/resource/plugins/<pluginID>/{status,logo.svg,account-tab.html} (GET only).
	if resourceID, rest, ok := splitResourcePath(path); ok {
		if method != http.MethodGet {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
		if resourceID == h.PluginID() || resourceID == DefaultPluginID {
			switch rest {
			case "/status":
				if h.backend == nil {
					return jsonError(http.StatusServiceUnavailable, "backend unavailable"), nil
				}
				body, errRender := h.renderStatusPage(ctx, req)
				if errRender != nil {
					return jsonError(http.StatusInternalServerError, "failed to render status page"), nil
				}
				return htmlResponse(http.StatusOK, body), nil
			case "/logo.svg":
				return svgResponse(http.StatusOK, logoSVGBytes), nil
			case "/account-tab.html":
				if h.backend == nil {
					return jsonError(http.StatusServiceUnavailable, "backend unavailable"), nil
				}
				body, errRender := h.renderAccountTabPage(ctx, req)
				if errRender != nil {
					return jsonError(http.StatusInternalServerError, "failed to render account tab"), nil
				}
				return htmlResponse(http.StatusOK, body), nil
			}
		}
		return jsonError(http.StatusNotFound, "not found"), nil
	}

	// CPAMP extension routes: /v0/management/cpamp-ext/<pluginID>/manifest.
	if extPluginID, rest, ok := splitCPAMPExtPath(path); ok {
		if extPluginID != h.PluginID() && extPluginID != DefaultPluginID {
			return jsonError(http.StatusNotFound, "not found"), nil
		}
		if rest != "/manifest" {
			return jsonError(http.StatusNotFound, "not found"), nil
		}
		if method != http.MethodGet {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
		return manifestJSONResponse(h.PluginID()), nil
	}

	// Management API: /v0/management/<pluginID>/...
	pluginID, rest, ok := splitManagementPath(path)
	if !ok || (pluginID != h.PluginID() && pluginID != DefaultPluginID) {
		return jsonError(http.StatusNotFound, "not found"), nil
	}
	if h.backend == nil {
		return jsonError(http.StatusServiceUnavailable, "backend unavailable"), nil
	}

	switch {
	case rest == "/status" || rest == "/accounts" || rest == "/history":
		if method != http.MethodGet {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
	case strings.HasPrefix(rest, "/tasks/"):
		if method != http.MethodPost {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
	default:
		return jsonError(http.StatusNotFound, "not found"), nil
	}
	switch {
	case rest == "/status":
		return jsonResponse(http.StatusOK, h.backend.Status(ctx)), nil
	case rest == "/accounts":
		accounts := h.backend.Accounts(ctx)
		if accounts == nil {
			accounts = []AccountView{}
		}
		return jsonResponse(http.StatusOK, accounts), nil
	case rest == "/history":
		limit := parseHistoryLimit(req.Query)
		history := h.backend.History(limit)
		if history == nil {
			history = []TaskHistoryItem{}
		}
		return jsonResponse(http.StatusOK, history), nil
	default:
		task := strings.TrimPrefix(rest, "/tasks/")
		return h.handleTriggerTask(ctx, task)
	}
}

func (h *Handler) handleTriggerTask(ctx context.Context, task string) (pluginapi.ManagementResponse, error) {
	if !isKnownTask(task) {
		return jsonError(http.StatusBadRequest, "unknown task: "+task), nil
	}
	item, err := h.backend.TriggerTask(ctx, task)
	if err != nil {
		switch {
		case errors.Is(err, ErrTaskForbidden):
			return jsonError(http.StatusForbidden, "task disabled"), nil
		case errors.Is(err, ErrTaskBusy):
			return jsonError(http.StatusConflict, "task already running"), nil
		case errors.Is(err, ErrUnknownTask):
			return jsonError(http.StatusBadRequest, "unknown task: "+task), nil
		case errors.Is(err, ErrSchedulerStopped):
			return jsonError(http.StatusServiceUnavailable, "scheduler stopped"), nil
		default:
			return jsonError(http.StatusInternalServerError, err.Error()), nil
		}
	}
	return jsonResponse(http.StatusOK, item), nil
}

func isKnownTask(task string) bool {
	switch task {
	case TaskCheckin, TaskKeepalive, TaskActivity, TaskTravel, TaskExperimental:
		return true
	default:
		return false
	}
}

func normalizeRequestPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	// Collapse duplicate and trailing slashes.
	for strings.Contains(trimmed, "//") {
		trimmed = strings.ReplaceAll(trimmed, "//", "/")
	}
	if len(trimmed) > 1 {
		trimmed = strings.TrimRight(trimmed, "/")
		if trimmed == "" {
			trimmed = "/"
		}
	}
	return trimmed
}

func splitResourcePath(path string) (pluginID, rest string, ok bool) {
	if !strings.HasPrefix(path, resourcePluginBasePath) {
		return "", "", false
	}
	tail := strings.TrimPrefix(path, resourcePluginBasePath)
	idx := strings.IndexByte(tail, '/')
	if idx <= 0 {
		return "", "", false
	}
	pluginID = tail[:idx]
	rest = tail[idx:]
	if rest == "" {
		rest = "/"
	}
	return pluginID, rest, true
}

func splitManagementPath(path string) (pluginID, rest string, ok bool) {
	if !strings.HasPrefix(path, managementBasePath) {
		return "", "", false
	}
	tail := strings.TrimPrefix(path, managementBasePath)
	idx := strings.IndexByte(tail, '/')
	if idx <= 0 {
		return "", "", false
	}
	pluginID = tail[:idx]
	rest = tail[idx:]
	if rest == "" {
		rest = "/"
	}
	return pluginID, rest, true
}

// splitCPAMPExtPath parses /v0/management/cpamp-ext/<pluginID>/<rest>. It only
// matches paths under the cpamp-ext namespace so other management routes are
// never intercepted, and a bare /v0/management/cpamp-ext without a plugin ID is
// not treated as a manifest route.
func splitCPAMPExtPath(path string) (pluginID, rest string, ok bool) {
	const extBasePath = managementBasePath + "cpamp-ext/"
	if !strings.HasPrefix(path, extBasePath) {
		return "", "", false
	}
	tail := strings.TrimPrefix(path, extBasePath)
	idx := strings.IndexByte(tail, '/')
	if idx <= 0 {
		return "", "", false
	}
	pluginID = tail[:idx]
	rest = tail[idx:]
	if rest == "" {
		rest = "/"
	}
	return pluginID, rest, true
}

func parseHistoryLimit(query url.Values) int {
	if query == nil {
		return defaultHistoryLimit
	}
	raw := strings.TrimSpace(query.Get("limit"))
	if raw == "" {
		return defaultHistoryLimit
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultHistoryLimit
	}
	if n < minHistoryLimit {
		return minHistoryLimit
	}
	if n > maxHistoryLimit {
		return maxHistoryLimit
	}
	return n
}

func jsonResponse(status int, payload any) pluginapi.ManagementResponse {
	body, err := json.Marshal(payload)
	if err != nil {
		return jsonError(http.StatusInternalServerError, "failed to encode response")
	}
	return pluginapi.ManagementResponse{
		StatusCode: status,
		Headers:    http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
		Body:       body,
	}
}

func jsonError(status int, message string) pluginapi.ManagementResponse {
	body, _ := json.Marshal(map[string]string{"error": message})
	return pluginapi.ManagementResponse{
		StatusCode: status,
		Headers:    http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
		Body:       body,
	}
}

func htmlResponse(status int, body []byte) pluginapi.ManagementResponse {
	return pluginapi.ManagementResponse{
		StatusCode: status,
		Headers: http.Header{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: body,
	}
}
