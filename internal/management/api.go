// Package management implements the CPA v8 ManagementAPI endpoints, the
// WorkBuddy logo resource, and the CPAMP v2 account-detail drawer tab.
package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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
	DefaultPluginID = "cpamp-workbuddy"

	resourcePluginBasePath = "/v0/resource/plugins/"
	managementBasePath     = "/v0/management/"
	defaultHistoryLimit    = 50
	minHistoryLimit        = 1
	maxHistoryLimit        = 200
	// maxAccountActionBodyBytes bounds the JSON request bodies accepted by the
	// single-account management mutation routes.
	maxAccountActionBodyBytes = 8 * 1024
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
	// ErrAccountNotFound indicates the requested auth_index is not known to the
	// backend. It maps to HTTP 404.
	ErrAccountNotFound = errors.New("management: account not found")
	// ErrAccountReadOnly indicates the account is a runtime-only session that
	// cannot be mutated. It maps to HTTP 400.
	ErrAccountReadOnly = errors.New("management: account is read-only")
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
// JSON responses. Raw tokens are never represented here.
type AccountView struct {
	AuthIndex               string               `json:"auth_index"`
	FileName                string               `json:"file_name"`
	Provider                string               `json:"provider"`
	Region                  string               `json:"region"`
	MaskedUID               string               `json:"masked_uid"`
	Label                   string               `json:"label"`
	Disabled                bool                 `json:"disabled"`
	DisabledReason          string               `json:"disabled_reason,omitempty"`
	SkipTasks               bool                 `json:"skip_tasks,omitempty"`
	ExpiresAt               int64                `json:"expires_at,omitempty"`
	ConsecutiveAuthFailures int                  `json:"consecutive_auth_failures,omitempty"`
	CreditsRemaining        *float64             `json:"credits_remaining,omitempty"`
	CreditsTotal            *float64             `json:"credits_total,omitempty"`
	ActivePackages          int                  `json:"active_packages,omitempty"`
	BalanceUpdatedAt        *time.Time           `json:"balance_updated_at,omitempty"`
	IsEnterprise            bool                 `json:"is_enterprise,omitempty"`
	CNProfile               string               `json:"cn_profile,omitempty"`
	SessionRevoked          bool                 `json:"session_revoked,omitempty"`
	DisabledBy              string               `json:"disabled_by,omitempty"`
	LastRefreshAt           int64                `json:"last_refresh_at,omitempty"`
	ExpiringSoon            float64              `json:"expiring_soon,omitempty"`
	EarliestExpiry          *time.Time           `json:"earliest_expiry,omitempty"`
	Unlimited               bool                 `json:"unlimited,omitempty"`
	LastTaskAt              map[string]time.Time `json:"last_task_at,omitempty"`
	LastTaskStatus          map[string]string    `json:"last_task_status,omitempty"`
	// Growth is the CN-only cached growth/travel summary; it is strictly nil
	// for Global accounts.
	Growth *AccountGrowthView `json:"growth,omitempty"`
}

// AccountGrowthView is the non-secret CN growth and buddy travel summary for
// a single account. Global accounts never populate it.
type AccountGrowthView struct {
	CheckedInToday       bool       `json:"checked_in_today,omitempty"`
	CheckedInDate        string     `json:"checked_in_date,omitempty"`
	ActiveToday          bool       `json:"active_today,omitempty"`
	ActiveDate           string     `json:"active_date,omitempty"`
	StreakDays           *int       `json:"streak_days,omitempty"`
	MakeupCards          *int       `json:"makeup_cards,omitempty"`
	RewardSummary        string     `json:"reward_summary,omitempty"`
	TravelStatus         string     `json:"travel_status,omitempty"`
	TravelReward         *float64   `json:"travel_reward,omitempty"`
	TravelLocation       string     `json:"travel_location,omitempty"`
	GrowthTasksClaimable *int       `json:"growth_tasks_claimable,omitempty"`
	GrowthTasksTotal     *int       `json:"growth_tasks_total,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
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

// CNBreakerStatusView reports the CN cascading session-revocation circuit
// breaker state for management status and reset endpoints.
type CNBreakerStatusView struct {
	Open              bool       `json:"open"`
	TriggeredAccounts int        `json:"triggered_accounts"`
	OpenedAt          *time.Time `json:"opened_at,omitempty"`
	ResumeAt          *time.Time `json:"resume_at,omitempty"`
	RemainingSeconds  int        `json:"remaining_seconds"`
}

// StatusView summarizes plugin, scheduler, and config state for the status
// endpoint.
type StatusView struct {
	PluginID                string                      `json:"plugin_id"`
	Version                 string                      `json:"version"`
	SchedulerRunning        bool                        `json:"scheduler_running"`
	SchedulerEnabled        bool                        `json:"scheduler_enabled"`
	ExperimentalEnabled     bool                        `json:"experimental_enabled"`
	CNProfile               string                      `json:"cn_profile,omitempty"`
	KeepaliveEnabled        bool                        `json:"keepalive_enabled"`
	ProactiveRefreshEnabled bool                        `json:"proactive_refresh_enabled"`
	CNModelPrefix           string                      `json:"cn_model_prefix,omitempty"`
	GlobalModelPrefix       string                      `json:"global_model_prefix,omitempty"`
	RandomDelayMinutes      int                         `json:"random_delay_minutes"`
	AccountDelayMinSec      int                         `json:"account_delay_min_seconds"`
	AccountDelayMaxSec      int                         `json:"account_delay_max_seconds"`
	AccountsCN              int                         `json:"accounts_cn"`
	AccountsGlobal          int                         `json:"accounts_global"`
	SessionRevokedAccounts  int                         `json:"session_revoked_accounts"`
	CNRevocationBreaker     *CNBreakerStatusView        `json:"cn_revocation_breaker,omitempty"`
	NextRuns                map[string]time.Time        `json:"next_runs,omitempty"`
	LastRuns                map[string]*TaskHistoryItem `json:"last_runs,omitempty"`
}

// Backend supplies runtime state to the management surface. It deliberately
// avoids importing scheduler types so the two packages can evolve independently.
type Backend interface {
	Status(ctx context.Context) StatusView
	Accounts(ctx context.Context) []AccountView
	History(limit int) []TaskHistoryItem
	TriggerTask(ctx context.Context, task string) (TaskHistoryItem, error)
	SetAccountSkipTasks(ctx context.Context, authIndex string, skipTasks bool) (AccountView, error)
	TriggerAccountTask(ctx context.Context, authIndex string, task string) (TaskHistoryItem, error)
	RefreshAccountGrowth(ctx context.Context, authIndex string) (AccountView, error)
	ResetCNBreaker(ctx context.Context) CNBreakerStatusView
}

// Handler implements pluginapi.ManagementAPI, pluginapi.ManagementHandler for
// the JSON management routes, and the embedded resource handlers.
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
// and returns the management routes plus the logo and account-tab resources.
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
		{Method: http.MethodGet, Path: prefix + "/account/snapshot", Handler: h},
		{Method: http.MethodPost, Path: prefix + "/account/skip-tasks", Handler: h},
		{Method: http.MethodPost, Path: prefix + "/account/task", Handler: h},
		{Method: http.MethodPost, Path: prefix + "/account/growth/refresh", Handler: h},
		{Method: http.MethodPost, Path: prefix + "/breaker/reset", Handler: h},
		{Method: http.MethodPost, Path: "/v0/management/plugins/" + pluginID + "/breaker/reset", Handler: h},
		{Method: http.MethodGet, Path: "/v0/management/cpamp-ext/" + pluginID + "/manifest", Handler: h},
	}
	resources := []pluginapi.ResourceRoute{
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
// unauthenticated resource requests.
func (h *Handler) HandleManagement(ctx context.Context, req pluginapi.ManagementRequest) (pluginapi.ManagementResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	path := normalizeRequestPath(req.Path)

	// Resource routes: /v0/resource/plugins/<pluginID>/{logo.svg,account-tab.html} (GET only).
	if resourceID, rest, ok := splitResourcePath(path); ok {
		if method != http.MethodGet {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
		if resourceID == h.PluginID() || resourceID == DefaultPluginID {
			switch rest {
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

	// CPA v8 scoped plugin management routes: /v0/management/plugins/<pluginID>/...
	if scopedPluginID, rest, ok := splitPluginManagementPath(path); ok {
		if scopedPluginID != h.PluginID() && scopedPluginID != DefaultPluginID {
			return jsonError(http.StatusNotFound, "not found"), nil
		}
		if rest != "/breaker/reset" {
			return jsonError(http.StatusNotFound, "not found"), nil
		}
		if method != http.MethodPost {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
		if h.backend == nil {
			return jsonError(http.StatusServiceUnavailable, "backend unavailable"), nil
		}
		return h.handleResetCNBreaker(ctx), nil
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
	case rest == "/status" || rest == "/accounts" || rest == "/history" || rest == "/account/snapshot":
		if method != http.MethodGet {
			return jsonError(http.StatusMethodNotAllowed, "method not allowed"), nil
		}
	case rest == "/account/skip-tasks" || rest == "/account/task" || rest == "/account/growth/refresh" || rest == "/breaker/reset":
		if method != http.MethodPost {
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
	case rest == "/account/snapshot":
		return jsonResponse(http.StatusOK, h.buildAccountTabSnapshot(ctx)), nil
	case rest == "/account/skip-tasks":
		return h.handleSetAccountSkipTasks(ctx, req.Body), nil
	case rest == "/account/task":
		return h.handleTriggerAccountTask(ctx, req.Body), nil
	case rest == "/account/growth/refresh":
		return h.handleRefreshAccountGrowth(ctx, req.Body), nil
	case rest == "/breaker/reset":
		return h.handleResetCNBreaker(ctx), nil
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
			return jsonError(http.StatusInternalServerError, "internal server error"), nil
		}
	}
	return jsonResponse(http.StatusOK, item), nil
}

// buildAccountTabSnapshot assembles the sanitized account-drawer snapshot
// shared by the embedded account-tab page and GET /account/snapshot.
func (h *Handler) buildAccountTabSnapshot(ctx context.Context) accountTabSnapshot {
	status := h.backend.Status(ctx)
	accounts := h.backend.Accounts(ctx)
	history := h.backend.History(accountTabMaxHistory)
	now := time.Now().UTC()

	pluginID := strings.TrimSpace(status.PluginID)
	if pluginID == "" {
		pluginID = h.PluginID()
	}
	ver := strings.TrimSpace(status.Version)
	if ver != "" && !strings.HasPrefix(ver, "v") && !strings.HasPrefix(ver, "V") {
		ver = "v" + ver
	}
	return buildAccountTabSnapshot(pluginID, ver, now, status, accounts, history)
}

// accountSkipTasksRequest requires an explicit skip_tasks value: an omitted
// field must not silently persist skip_tasks=false and turn opt-out off.
type accountSkipTasksRequest struct {
	AuthIndex string `json:"auth_index"`
	SkipTasks *bool  `json:"skip_tasks"`
}

type accountTaskRequest struct {
	AuthIndex string `json:"auth_index"`
	Task      string `json:"task"`
}

type accountGrowthRefreshRequest struct {
	AuthIndex string `json:"auth_index"`
}

type accountSkipTasksResponse struct {
	OK       bool               `json:"ok"`
	Account  AccountView        `json:"account"`
	Snapshot accountTabSnapshot `json:"snapshot"`
}

type accountTaskResponse struct {
	OK       bool               `json:"ok"`
	Run      TaskHistoryItem    `json:"run"`
	Snapshot accountTabSnapshot `json:"snapshot"`
}

type accountGrowthRefreshResponse struct {
	OK       bool               `json:"ok"`
	Account  AccountView        `json:"account"`
	Snapshot accountTabSnapshot `json:"snapshot"`
}

type breakerResetResponse struct {
	OK                  bool                `json:"ok"`
	CNRevocationBreaker CNBreakerStatusView `json:"cn_revocation_breaker"`
}

func (h *Handler) handleResetCNBreaker(ctx context.Context) pluginapi.ManagementResponse {
	snap := h.backend.ResetCNBreaker(ctx)
	return jsonResponse(http.StatusOK, breakerResetResponse{
		OK:                  true,
		CNRevocationBreaker: snap,
	})
}

// decodeAccountActionBody decodes one JSON object of at most
// maxAccountActionBodyBytes from raw into dst.
func decodeAccountActionBody(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty request body")
	}
	if len(raw) > maxAccountActionBodyBytes {
		return errors.New("request body too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Decoder.More() ignores a stray closing brace; decode once more and
	// require a clean EOF so {"a":1}} is rejected as malformed.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func (h *Handler) handleSetAccountSkipTasks(ctx context.Context, body []byte) pluginapi.ManagementResponse {
	var req accountSkipTasksRequest
	if err := decodeAccountActionBody(body, &req); err != nil {
		return jsonError(http.StatusBadRequest, "invalid request body")
	}
	authIndex := strings.TrimSpace(req.AuthIndex)
	if authIndex == "" {
		return jsonError(http.StatusBadRequest, "auth_index is required")
	}
	if req.SkipTasks == nil {
		return jsonError(http.StatusBadRequest, "skip_tasks is required")
	}
	account, err := h.backend.SetAccountSkipTasks(ctx, authIndex, *req.SkipTasks)
	if err != nil {
		return accountActionErrorResponse(err)
	}
	return jsonResponse(http.StatusOK, accountSkipTasksResponse{
		OK:       true,
		Account:  account,
		Snapshot: h.buildAccountTabSnapshot(ctx),
	})
}

func (h *Handler) handleTriggerAccountTask(ctx context.Context, body []byte) pluginapi.ManagementResponse {
	var req accountTaskRequest
	if err := decodeAccountActionBody(body, &req); err != nil {
		return jsonError(http.StatusBadRequest, "invalid request body")
	}
	authIndex := strings.TrimSpace(req.AuthIndex)
	if authIndex == "" {
		return jsonError(http.StatusBadRequest, "auth_index is required")
	}
	task := strings.TrimSpace(req.Task)
	if task == "" {
		return jsonError(http.StatusBadRequest, "task is required")
	}
	if !isKnownTask(task) {
		return jsonError(http.StatusBadRequest, "unknown task: "+task)
	}
	run, err := h.backend.TriggerAccountTask(ctx, authIndex, task)
	if err != nil {
		return accountActionErrorResponse(err)
	}
	return jsonResponse(http.StatusOK, accountTaskResponse{
		OK:       true,
		Run:      run,
		Snapshot: h.buildAccountTabSnapshot(ctx),
	})
}

func (h *Handler) handleRefreshAccountGrowth(ctx context.Context, body []byte) pluginapi.ManagementResponse {
	var req accountGrowthRefreshRequest
	if err := decodeAccountActionBody(body, &req); err != nil {
		return jsonError(http.StatusBadRequest, "invalid request body")
	}
	authIndex := strings.TrimSpace(req.AuthIndex)
	if authIndex == "" {
		return jsonError(http.StatusBadRequest, "auth_index is required")
	}
	account, err := h.backend.RefreshAccountGrowth(ctx, authIndex)
	if err != nil {
		return accountActionErrorResponse(err)
	}
	return jsonResponse(http.StatusOK, accountGrowthRefreshResponse{
		OK:       true,
		Account:  account,
		Snapshot: h.buildAccountTabSnapshot(ctx),
	})
}

// accountActionErrorResponse maps backend errors for the single-account
// management routes onto contract status codes.
func accountActionErrorResponse(err error) pluginapi.ManagementResponse {
	switch {
	case errors.Is(err, ErrAccountReadOnly):
		return jsonError(http.StatusBadRequest, "account is read-only")
	case errors.Is(err, ErrTaskForbidden):
		return jsonError(http.StatusForbidden, "task disabled")
	case errors.Is(err, ErrAccountNotFound):
		return jsonError(http.StatusNotFound, "account not found")
	case errors.Is(err, ErrTaskBusy):
		return jsonError(http.StatusConflict, "task already running")
	case errors.Is(err, ErrUnknownTask):
		return jsonError(http.StatusBadRequest, "unknown task")
	case errors.Is(err, ErrSchedulerStopped):
		return jsonError(http.StatusServiceUnavailable, "scheduler stopped")
	default:
		return jsonError(http.StatusInternalServerError, "internal server error")
	}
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

// splitPluginManagementPath parses /v0/management/plugins/<pluginID>/<rest>.
func splitPluginManagementPath(path string) (pluginID, rest string, ok bool) {
	const pluginsBasePath = managementBasePath + "plugins/"
	if !strings.HasPrefix(path, pluginsBasePath) {
		return "", "", false
	}
	tail := strings.TrimPrefix(path, pluginsBasePath)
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
