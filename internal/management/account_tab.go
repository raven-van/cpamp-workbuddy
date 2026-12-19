package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"math"
	"strings"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	accountTabMaxHistory = 30
)

// accountTabSnapshot is the strictly sanitized, non-secret runtime payload
// embedded into the account detail drawer tab page. Credentials, tokens, and
// raw secrets must never appear here.
type accountTabSnapshot struct {
	PluginID         string                 `json:"plugin_id"`
	Version          string                 `json:"version,omitempty"`
	GeneratedAt      string                 `json:"generated_at"`
	SchedulerEnabled bool                   `json:"scheduler_enabled"`
	SchedulerRunning bool                   `json:"scheduler_running"`
	Accounts         []accountTabAccount    `json:"accounts"`
	NextRuns         map[string]string      `json:"next_runs"`
	History          []accountTabHistoryRun `json:"history"`
}

type accountTabAccount struct {
	AuthIndex               string   `json:"auth_index"`
	FileName                string   `json:"file_name"`
	Provider                string   `json:"provider"`
	Region                  string   `json:"region"`
	MaskedUID               string   `json:"masked_uid"`
	Label                   string   `json:"label"`
	Disabled                bool     `json:"disabled"`
	DisabledReason          string   `json:"disabled_reason,omitempty"`
	SkipTasks               bool     `json:"skip_tasks,omitempty"`
	ExpiresAt               int64    `json:"expires_at,omitempty"`
	ConsecutiveAuthFailures int      `json:"consecutive_auth_failures,omitempty"`
	CreditsRemaining        *float64 `json:"credits_remaining,omitempty"`
	CreditsTotal            *float64 `json:"credits_total,omitempty"`
	ActivePackages          int      `json:"active_packages,omitempty"`
	BalanceUpdatedAt        string   `json:"balance_updated_at,omitempty"`
}

type accountTabHistoryRun struct {
	Task       string                    `json:"task"`
	Trigger    string                    `json:"trigger"`
	StartedAt  string                    `json:"started_at,omitempty"`
	FinishedAt string                    `json:"finished_at,omitempty"`
	Error      string                    `json:"error,omitempty"`
	Results    []accountTabHistoryResult `json:"results,omitempty"`
}

type accountTabHistoryResult struct {
	AuthIndex string `json:"auth_index,omitempty"`
	Label     string `json:"label,omitempty"`
	Region    string `json:"region,omitempty"`
	Status    string `json:"status"`
	Message   string `json:"message,omitempty"`
}

type accountTabPageData struct {
	Lang         string
	ExplicitLang bool
	Title        string
	SnapshotJS   template.JS
}

func (h *Handler) renderAccountTabPage(ctx context.Context, req pluginapi.ManagementRequest) ([]byte, error) {
	if h == nil || h.backend == nil {
		return nil, errors.New("management: backend unavailable")
	}

	status := h.backend.Status(ctx)
	accounts := h.backend.Accounts(ctx)
	history := h.backend.History(accountTabMaxHistory)
	locale, explicit := resolveStatusLocale(req)
	now := time.Now().UTC()

	pluginID := strings.TrimSpace(status.PluginID)
	if pluginID == "" {
		pluginID = h.PluginID()
	}
	ver := strings.TrimSpace(status.Version)
	if ver != "" && !strings.HasPrefix(ver, "v") && !strings.HasPrefix(ver, "V") {
		ver = "v" + ver
	}

	snap := buildAccountTabSnapshot(pluginID, ver, now, status, accounts, history)
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	// encoding/json.Marshal already escapes <, >, &, U+2028, and U+2029.
	// Defensively neutralize any closing tag sequence as a second layer.
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)

	data := accountTabPageData{
		Lang:         locale,
		ExplicitLang: explicit,
		Title:        "WorkBuddy Account",
		SnapshotJS:   template.JS(safeJSON),
	}

	var buf bytes.Buffer
	if err := accountTabTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildAccountTabSnapshot(
	pluginID string,
	version string,
	now time.Time,
	status StatusView,
	accounts []AccountView,
	history []TaskHistoryItem,
) accountTabSnapshot {
	sanitizedAccounts := make([]accountTabAccount, 0, len(accounts))
	for _, a := range accounts {
		reg := normalizeAccountRegion(a.Region, a.Provider)
		provider := strings.TrimSpace(a.Provider)
		if provider == "" {
			if reg == string(region.RegionGlobal) {
				provider = region.ProviderGlobal
			} else {
				provider = region.ProviderCN
			}
		}
		rec := accountTabAccount{
			AuthIndex:               a.AuthIndex,
			FileName:                a.FileName,
			Provider:                provider,
			Region:                  reg,
			MaskedUID:               a.MaskedUID,
			Label:                   a.Label,
			Disabled:                a.Disabled,
			DisabledReason:          a.DisabledReason,
			SkipTasks:               a.SkipTasks,
			ExpiresAt:               a.ExpiresAt,
			ConsecutiveAuthFailures: a.ConsecutiveAuthFailures,
			ActivePackages:          a.ActivePackages,
		}
		if a.CreditsRemaining != nil && !math.IsNaN(*a.CreditsRemaining) && !math.IsInf(*a.CreditsRemaining, 0) {
			v := *a.CreditsRemaining
			rec.CreditsRemaining = &v
		}
		if a.CreditsTotal != nil && !math.IsNaN(*a.CreditsTotal) && !math.IsInf(*a.CreditsTotal, 0) {
			v := *a.CreditsTotal
			rec.CreditsTotal = &v
		}
		if a.BalanceUpdatedAt != nil && !a.BalanceUpdatedAt.IsZero() {
			rec.BalanceUpdatedAt = a.BalanceUpdatedAt.UTC().Format(time.RFC3339)
		}
		sanitizedAccounts = append(sanitizedAccounts, rec)
	}

	nextRuns := make(map[string]string, len(status.NextRuns))
	for task, next := range status.NextRuns {
		if next.IsZero() {
			continue
		}
		name := strings.TrimSpace(task)
		if name == "" {
			continue
		}
		nextRuns[name] = next.UTC().Format(time.RFC3339)
	}

	limit := len(history)
	if limit > accountTabMaxHistory {
		limit = accountTabMaxHistory
	}
	sanitizedHistory := make([]accountTabHistoryRun, 0, limit)
	for _, item := range history[:limit] {
		run := accountTabHistoryRun{
			Task:    item.Task,
			Trigger: item.Trigger,
			Error:   item.Error,
		}
		if !item.StartedAt.IsZero() {
			run.StartedAt = item.StartedAt.UTC().Format(time.RFC3339)
		}
		if !item.FinishedAt.IsZero() {
			run.FinishedAt = item.FinishedAt.UTC().Format(time.RFC3339)
		}
		if len(item.AccountResults) > 0 {
			run.Results = make([]accountTabHistoryResult, 0, len(item.AccountResults))
			for _, r := range item.AccountResults {
				run.Results = append(run.Results, accountTabHistoryResult{
					AuthIndex: r.AuthIndex,
					Label:     r.Label,
					Region:    strings.ToLower(strings.TrimSpace(r.Region)),
					Status:    r.Status,
					Message:   r.Message,
				})
			}
		}
		sanitizedHistory = append(sanitizedHistory, run)
	}

	return accountTabSnapshot{
		PluginID:         pluginID,
		Version:          version,
		GeneratedAt:      now.UTC().Format(time.RFC3339),
		SchedulerEnabled: status.SchedulerEnabled,
		SchedulerRunning: status.SchedulerRunning,
		Accounts:         sanitizedAccounts,
		NextRuns:         nextRuns,
		History:          sanitizedHistory,
	}
}

func normalizeAccountRegion(rawRegion, rawProvider string) string {
	if r, ok := region.Parse(rawRegion); ok {
		return string(r)
	}
	if r, ok := region.FromProvider(rawProvider); ok {
		return string(r)
	}
	return string(region.RegionCN)
}

// accountTabTmpl renders the CPAMP v2 Tier 2 account-detail drawer tab page.
// It is completely self-contained with zero external assets, zero storage or
// network calls, strict origin/source/channelToken postMessage validation,
// native CPAMP design tokens, and en / zh-CN / zh-TW localization.
var accountTabTmpl = template.Must(template.New("workbuddy_account_tab").Parse(`<!doctype html>
<html lang="{{.Lang}}" data-cpamp-ui="native" data-cpamp-shell="contained" data-theme="light"{{if .ExplicitLang}} data-explicit-lang="1"{{end}}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<script>
(function () {
  if (window.self !== window.top) {
    document.documentElement.classList.add("wb-embedded", "wb-await-theme");
  }
})();
</script>
<style>
  :root {
    color-scheme: light;
    --app-surface: transparent;
    --app-surface-strong: rgba(255, 255, 255, 0.98);
    --app-surface-muted: rgba(248, 250, 252, 0.9);
    --app-text-primary: #1e293b;
    --app-text-regular: #475569;
    --app-text-muted: #64748b;
    --text-primary: var(--app-text-primary);
    --text-secondary: var(--app-text-regular);
    --app-border: rgba(15, 23, 42, 0.08);
    --app-border-strong: rgba(15, 23, 42, 0.14);
    --border-color: var(--app-border);
    --app-radius-md: 12px;
    --app-radius-sm: 8px;
    --glass-backdrop-filter: none;
    --accent-color: #2563eb;
    --accent-hover: #1d4ed8;
    --brand-color: #0ec8a9;
    --ok-bg: rgba(16, 185, 129, 0.12);
    --ok-fg: #059669;
    --warn-bg: rgba(245, 158, 11, 0.14);
    --warn-fg: #b45309;
    --err-bg: rgba(239, 68, 68, 0.12);
    --err-fg: #dc2626;
    --info-bg: rgba(59, 130, 246, 0.12);
    --info-fg: #2563eb;
    --muted-bg: rgba(100, 116, 139, 0.12);
    --muted-fg: #64748b;
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  @media (prefers-color-scheme: dark) {
    html:not([data-cpamp-plugin-host]):not([data-theme="light"]):not([data-theme="white"]):not([data-theme-attr="white"]) {
      color-scheme: dark;
      --app-surface-strong: rgba(24, 24, 27, 0.98);
      --app-surface-muted: rgba(30, 30, 34, 0.88);
      --app-text-primary: #f1f5f9;
      --app-text-regular: #cbd5e1;
      --app-text-muted: #94a3b8;
      --text-primary: var(--app-text-primary);
      --text-secondary: var(--app-text-regular);
      --app-border: rgba(255, 255, 255, 0.08);
      --app-border-strong: rgba(255, 255, 255, 0.16);
      --border-color: var(--app-border);
      --accent-color: #3b82f6;
      --accent-hover: #2563eb;
      --ok-bg: rgba(16, 185, 129, 0.18);
      --ok-fg: #34d399;
      --warn-bg: rgba(245, 158, 11, 0.2);
      --warn-fg: #fbbf24;
      --err-bg: rgba(239, 68, 68, 0.2);
      --err-fg: #f87171;
      --info-bg: rgba(59, 130, 246, 0.2);
      --info-fg: #60a5fa;
      --muted-bg: rgba(148, 163, 184, 0.16);
      --muted-fg: #94a3b8;
    }
  }
  html[data-theme="dark"],
  html[data-theme-attr="dark"] {
    color-scheme: dark;
    --app-surface-strong: rgba(24, 24, 27, 0.98);
    --app-surface-muted: rgba(30, 30, 34, 0.88);
    --app-text-primary: #f1f5f9;
    --app-text-regular: #cbd5e1;
    --app-text-muted: #94a3b8;
    --text-primary: var(--app-text-primary);
    --text-secondary: var(--app-text-regular);
    --app-border: rgba(255, 255, 255, 0.08);
    --app-border-strong: rgba(255, 255, 255, 0.16);
    --border-color: var(--app-border);
    --accent-color: #3b82f6;
    --accent-hover: #2563eb;
    --ok-bg: rgba(16, 185, 129, 0.18);
    --ok-fg: #34d399;
    --warn-bg: rgba(245, 158, 11, 0.2);
    --warn-fg: #fbbf24;
    --err-bg: rgba(239, 68, 68, 0.2);
    --err-fg: #f87171;
    --info-bg: rgba(59, 130, 246, 0.2);
    --info-fg: #60a5fa;
    --muted-bg: rgba(148, 163, 184, 0.16);
    --muted-fg: #94a3b8;
  }
  html[data-theme="light"],
  html[data-theme="white"],
  html[data-theme-attr="white"] {
    color-scheme: light;
    --app-surface-strong: rgba(255, 255, 255, 0.98);
    --app-surface-muted: rgba(248, 250, 252, 0.9);
    --app-text-primary: #1e293b;
    --app-text-regular: #475569;
    --app-text-muted: #64748b;
    --text-primary: var(--app-text-primary);
    --text-secondary: var(--app-text-regular);
    --app-border: rgba(15, 23, 42, 0.08);
    --app-border-strong: rgba(15, 23, 42, 0.14);
    --border-color: var(--app-border);
    --accent-color: #2563eb;
    --accent-hover: #1d4ed8;
    --ok-bg: rgba(16, 185, 129, 0.12);
    --ok-fg: #059669;
    --warn-bg: rgba(245, 158, 11, 0.14);
    --warn-fg: #b45309;
    --err-bg: rgba(239, 68, 68, 0.12);
    --err-fg: #dc2626;
    --info-bg: rgba(59, 130, 246, 0.12);
    --info-fg: #2563eb;
    --muted-bg: rgba(100, 116, 139, 0.12);
    --muted-fg: #64748b;
  }
  html[data-visual-effects="reduced"] {
    --glass-backdrop-filter: none;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    min-height: 0;
    background: transparent;
    background-color: transparent;
    background-image: none;
    color: var(--text-primary, var(--app-text-primary));
    font-family: var(--font-sans);
    font-size: 13px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  html[data-cpamp-plugin-host],
  html[data-cpamp-plugin-host] body,
  html.wb-embedded,
  html.wb-embedded body {
    min-height: 0;
    height: auto;
    background: transparent;
    background-color: transparent;
    background-image: none;
  }
  html:not([data-theme="dark"]):not([data-theme-attr="dark"]) {
    color-scheme: light;
  }
  html.wb-await-theme body {
    opacity: 0;
  }
  html.wb-theme-ready body {
    opacity: 1;
    transition: opacity 0.12s ease;
  }
  .cpamp-drawer-section {
    display: block;
    min-width: 0;
    background: transparent;
    border: 0;
    box-shadow: none;
  }
  .cpamp-drawer-kv {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 2px 12px;
    min-width: 0;
  }
  .cpamp-table {
    width: 100%;
    border-collapse: collapse;
    background: transparent;
    font-size: 12px;
  }
  .cpamp-table th,
  .cpamp-table td {
    padding: 6px 8px 6px 0;
    border-bottom: 1px solid var(--border-color, var(--app-border));
    text-align: left;
    vertical-align: top;
    white-space: nowrap;
  }
  .cpamp-table th {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    font-weight: 600;
  }
  .cpamp-table tr:last-child td {
    border-bottom: 0;
  }
  .cpamp-table td .wb-cell-note {
    white-space: normal;
  }
  .cpamp-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 6px 10px;
    border: 1px solid var(--border-color, var(--app-border-strong));
    border-radius: var(--app-radius-sm, 8px);
    background: transparent;
    color: var(--text-primary, var(--app-text-primary));
    font-family: inherit;
    font-size: 12px;
    font-weight: 500;
    line-height: 1.4;
    cursor: pointer;
    transition: background-color 0.14s ease, border-color 0.14s ease, opacity 0.14s ease;
  }
  .cpamp-btn:hover:not(:disabled) {
    border-color: var(--app-border-strong);
    background: var(--app-surface-muted);
  }
  .cpamp-btn:focus-visible {
    outline: 2px solid var(--accent-color);
    outline-offset: 2px;
  }
  .cpamp-btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }
  .cpamp-btn-secondary {
    background: transparent;
    color: var(--text-primary, var(--app-text-primary));
  }
  .cpamp-btn-sm {
    padding: 4px 8px;
    font-size: 11px;
  }
  .cpamp-badge {
    display: inline-flex;
    align-items: center;
    padding: 1px 7px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 500;
    line-height: 1.4;
    white-space: nowrap;
    background: var(--muted-bg);
    color: var(--muted-fg);
  }
  .cpamp-badge-info {
    background: var(--info-bg);
    color: var(--info-fg);
  }
  .cpamp-badge-success {
    background: var(--ok-bg);
    color: var(--ok-fg);
  }
  .cpamp-badge-warning {
    background: var(--warn-bg);
    color: var(--warn-fg);
  }
  .cpamp-badge-danger {
    background: var(--err-bg);
    color: var(--err-fg);
  }
  .cpamp-empty-state {
    padding: 4px 0;
    background: transparent;
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 12px;
    line-height: 1.45;
  }
  .wb-drawer {
    max-width: 720px;
    margin: 0 auto;
    padding: 0;
    display: flex;
    flex-direction: column;
  }
  html[data-cpamp-plugin-host] .wb-drawer,
  html.wb-embedded .wb-drawer {
    max-width: none;
    padding: 0;
  }
  .wb-section {
    padding: 10px 0;
  }
  .wb-section:first-child {
    padding-top: 2px;
  }
  .wb-section + .wb-section {
    border-top: 1px solid var(--border-color, var(--app-border));
  }
  .wb-section-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 4px 8px;
    margin-bottom: 6px;
  }
  .wb-section-title {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary, var(--app-text-primary));
  }
  .wb-section-meta {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
  }
  .wb-kv-list {
    display: flex;
    flex-direction: column;
  }
  .wb-kv-row {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 2px 12px;
    padding: 4px 0;
  }
  .wb-kv-label {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    font-weight: 500;
  }
  .wb-kv-val {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-primary, var(--app-text-primary));
    word-break: break-word;
  }
  .wb-credit-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 6px 12px;
  }
  @media (max-width: 360px) {
    .wb-credit-grid {
      grid-template-columns: 1fr;
      gap: 4px 0;
    }
  }
  .wb-credit-item {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .wb-credit-val {
    font-size: 15px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    line-height: 1.25;
    color: var(--text-primary, var(--app-text-primary));
    word-break: break-word;
  }
  .wb-notice {
    padding: 6px 0 0;
    font-size: 12px;
    line-height: 1.45;
    word-break: break-word;
  }
  .wb-notice-err {
    color: var(--err-fg);
  }
  .wb-notice-warn {
    color: var(--warn-fg);
  }
  .wb-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border-color, var(--app-border));
  }
  .wb-table-wrap {
    overflow-x: auto;
  }
  .wb-cell-note {
    margin-top: 2px;
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    line-height: 1.4;
    white-space: normal;
    word-break: break-word;
  }
  .mono {
    font-family: var(--font-mono);
    font-size: 11px;
    font-variant-numeric: tabular-nums;
  }
  [hidden] {
    display: none !important;
  }
</style>
</head>
<body>
<main class="cpamp-page wb-drawer" id="wb-root">
  <section class="cpamp-drawer-section wb-section">
    <div class="wb-kv-list">
      <div class="cpamp-drawer-kv wb-kv-row">
        <span class="wb-kv-label" data-i18n="field.uid">Masked UID</span>
        <span class="wb-kv-val mono" id="wb-val-uid">—</span>
      </div>
      <div class="cpamp-drawer-kv wb-kv-row">
        <span class="wb-kv-label" data-i18n="field.expiry">Token Expiry</span>
        <span class="wb-kv-val mono" id="wb-val-expiry">—</span>
      </div>
      <div class="cpamp-drawer-kv wb-kv-row" id="wb-fail-row" hidden>
        <span class="wb-kv-label" data-i18n="field.authFailures">Auth Failures</span>
        <span class="wb-kv-val mono" id="wb-val-failures">0</span>
      </div>
    </div>

    <div class="wb-notice wb-notice-err" id="wb-disabled-reason" hidden></div>
    <div class="wb-notice wb-notice-warn" id="wb-runtime-notice" hidden></div>

    <div class="wb-actions" role="group" aria-label="Account actions">
      <button type="button" class="cpamp-btn cpamp-btn-secondary cpamp-btn-sm" id="wb-btn-refresh" disabled data-i18n="action.refresh">Refresh Account</button>
      <button type="button" class="cpamp-btn cpamp-btn-secondary cpamp-btn-sm" id="wb-btn-reauth" disabled data-i18n="action.reauth">Re-authenticate</button>
    </div>
  </section>

  <section class="cpamp-drawer-section wb-section" aria-labelledby="wb-credits-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-credits-heading" data-i18n="section.credits">Credits</h2>
      <span class="wb-section-meta"><span data-i18n="credits.updatedPrefix">Updated</span>: <span class="mono" id="wb-balance-updated">—</span></span>
    </div>
    <div class="wb-credit-grid">
      <div class="cpamp-drawer-kv wb-credit-item">
        <span class="wb-kv-label" data-i18n="metric.remaining">Credits Remaining</span>
        <span class="wb-credit-val" id="wb-credits-remaining">—</span>
      </div>
      <div class="cpamp-drawer-kv wb-credit-item">
        <span class="wb-kv-label" data-i18n="metric.total">Credits Total</span>
        <span class="wb-credit-val" id="wb-credits-total">—</span>
      </div>
      <div class="cpamp-drawer-kv wb-credit-item">
        <span class="wb-kv-label" data-i18n="metric.packages">Active Packages</span>
        <span class="wb-credit-val" id="wb-active-packages">—</span>
      </div>
    </div>
    <div class="cpamp-empty-state" id="wb-credits-note" hidden></div>
  </section>

  <section class="cpamp-drawer-section wb-section" aria-labelledby="wb-schedule-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-schedule-heading" data-i18n="section.maintenance">Maintenance Schedule</h2>
      <span class="cpamp-badge cpamp-badge-info" id="wb-scheduler-badge"></span>
    </div>
    <div class="wb-table-wrap">
      <table class="cpamp-table">
        <thead>
          <tr>
            <th data-i18n="col.name">Name</th>
            <th data-i18n="col.next">Next</th>
            <th data-i18n="col.status">Status</th>
          </tr>
        </thead>
        <tbody id="wb-schedule-body"></tbody>
      </table>
    </div>
  </section>

  <section class="cpamp-drawer-section wb-section" aria-labelledby="wb-history-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-history-heading" data-i18n="section.history">Recent History</h2>
    </div>
    <div class="wb-table-wrap" id="wb-history-wrap" hidden>
      <table class="cpamp-table">
        <thead>
          <tr>
            <th data-i18n="col.task">Task</th>
            <th data-i18n="col.trigger">Trigger</th>
            <th data-i18n="col.outcome">Status</th>
            <th data-i18n="col.time">Time</th>
          </tr>
        </thead>
        <tbody id="wb-history-body"></tbody>
      </table>
    </div>
    <div class="cpamp-empty-state" id="wb-history-empty" hidden data-i18n="empty.history">No recent task outcomes recorded for this account.</div>
  </section>
</main>
<script>
var WB_SNAPSHOT = {{.SnapshotJS}};
(function () {
  var root = document.documentElement;
  var IS_EMBEDDED = !!(window.parent && window.parent !== window);
  var HOST_ORIGIN = (window.location && window.location.origin && window.location.origin !== "null") ? window.location.origin : "";
  var revealed = false;
  var currentLang = "en";
  var hostContext = null;
  var lastPostedHeight = 0;
  var resizeTimer = null;

  var I18N = {
    "en": {
      "doc.title": "WorkBuddy Account",
      "field.uid": "Masked UID",
      "field.expiry": "Token Expiry",
      "field.authFailures": "Auth Failures",
      "field.disabledReason": "Disabled reason",
      "action.refresh": "Refresh Account",
      "action.reauth": "Re-authenticate",
      "runtime.notice": "Runtime-only session; not persisted as a local auth file.",
      "section.credits": "Credits",
      "metric.remaining": "Credits Remaining",
      "metric.total": "Credits Total",
      "metric.packages": "Active Packages",
      "credits.updatedPrefix": "Updated",
      "credits.notCached": "Credit balance has not been cached yet. Refresh the account or wait for the next balance sync.",
      "credits.runtime": "Credit snapshot is unavailable for runtime-only accounts.",
      "scheduler.running": "Scheduler running",
      "scheduler.idle": "Scheduler idle",
      "scheduler.disabled": "Scheduler disabled",
      "section.maintenance": "Maintenance Schedule",
      "col.name": "Name",
      "col.next": "Next",
      "col.status": "Status",
      "sched.scheduled": "Scheduled",
      "sched.idle": "Idle",
      "sched.globalBalanceOnly": "Balance only (Global)",
      "sched.accountDisabled": "Skipped (disabled)",
      "sched.runtimeOnly": "Skipped (runtime only)",
      "sched.optOut": "Skipped (opt-out)",
      "section.history": "Recent History",
      "col.task": "Task",
      "col.trigger": "Trigger",
      "col.outcome": "Status",
      "col.time": "Time",
      "task.checkin": "Daily Check-in",
      "task.balanceSync": "Balance Sync",
      "task.keepalive": "Token Keepalive",
      "task.activity": "Activity Heartbeat",
      "task.travel": "Buddy Travel",
      "task.experimental": "Experimental",
      "task.other": "Other Task",
      "trigger.schedule": "Scheduled",
      "trigger.manual": "Manual",
      "trigger.other": "Other",
      "outcome.succeeded": "Succeeded",
      "outcome.checked_in": "Checked in",
      "outcome.already_checked_in": "Already checked in",
      "outcome.refreshed": "Refreshed",
      "outcome.reported": "Reported",
      "outcome.skipped": "Skipped",
      "outcome.skipped_global": "Skipped (Global)",
      "outcome.skipped_disabled": "Skipped (disabled)",
      "outcome.skipped_tasks_disabled": "Skipped (opt-out)",
      "outcome.skipped_not_due": "Not due",
      "outcome.skipped_rate_limited": "Rate limited",
      "outcome.failed": "Failed",
      "outcome.auth_failed": "Auth failed",
      "outcome.auto_disabled": "Auto-disabled",
      "outcome.recovered_auto_disabled": "Recovered",
      "outcome.adopted": "Adopted",
      "outcome.claimed": "Claimed",
      "outcome.departed": "Departed",
      "outcome.idle": "Idle",
      "outcome.completed": "Completed",
      "outcome.disabled": "Disabled",
      "outcome.cancelled": "Cancelled",
      "outcome.skipped_disabled_probe_failed": "Probe failed",
      "outcome.skipped_disabled_probe_cooldown": "Probe cooldown",
      "outcome.skipped_first_buddy_precondition": "Precondition not met",
      "outcome.skipped_no_active_buddy": "No active buddy",
      "outcome.skipped_traveling": "Traveling",
      "outcome.ok": "OK",
      "outcome.other": "Unknown",
      "empty.history": "No recent task outcomes recorded for this account.",
      "time.today": "Today",
      "time.tomorrow": "Tomorrow"
    },
    "zh-CN": {
      "doc.title": "WorkBuddy 账号",
      "field.uid": "脱敏 UID",
      "field.expiry": "令牌过期时间",
      "field.authFailures": "连续鉴权失败",
      "field.disabledReason": "禁用原因",
      "action.refresh": "刷新账号",
      "action.reauth": "重新授权",
      "runtime.notice": "仅运行时会话，未作为本地凭据文件持久化。",
      "section.credits": "积分",
      "metric.remaining": "剩余积分",
      "metric.total": "总积分",
      "metric.packages": "有效套餐包",
      "credits.updatedPrefix": "更新于",
      "credits.notCached": "暂未缓存积分余额，请刷新账号或等待下次余额同步。",
      "credits.runtime": "仅运行时账号暂不展示本地缓存积分快照。",
      "scheduler.running": "调度器运行中",
      "scheduler.idle": "调度器空闲",
      "scheduler.disabled": "调度器已停用",
      "section.maintenance": "维护排期",
      "col.name": "名称",
      "col.next": "下次",
      "col.status": "状态",
      "sched.scheduled": "已排期",
      "sched.idle": "空闲",
      "sched.globalBalanceOnly": "仅同步余额（国际版）",
      "sched.accountDisabled": "已跳过（账号禁用）",
      "sched.runtimeOnly": "已跳过（仅运行时）",
      "sched.optOut": "已跳过（配置关闭）",
      "section.history": "近期记录",
      "col.task": "任务",
      "col.trigger": "触发方式",
      "col.outcome": "状态",
      "col.time": "时间",
      "task.checkin": "每日签到",
      "task.balanceSync": "余额同步",
      "task.keepalive": "令牌保活",
      "task.activity": "活跃心跳",
      "task.travel": "伙伴漫游",
      "task.experimental": "实验任务",
      "task.other": "其他任务",
      "trigger.schedule": "定时",
      "trigger.manual": "手动",
      "trigger.other": "其他",
      "outcome.succeeded": "成功",
      "outcome.checked_in": "已签到",
      "outcome.already_checked_in": "今日已签到",
      "outcome.refreshed": "已刷新",
      "outcome.reported": "已上报",
      "outcome.skipped": "已跳过",
      "outcome.skipped_global": "国际版跳过",
      "outcome.skipped_disabled": "禁用跳过",
      "outcome.skipped_tasks_disabled": "已关闭任务",
      "outcome.skipped_not_due": "未到期",
      "outcome.skipped_rate_limited": "已限流跳过",
      "outcome.failed": "失败",
      "outcome.auth_failed": "鉴权失败",
      "outcome.auto_disabled": "已自动禁用",
      "outcome.recovered_auto_disabled": "已恢复",
      "outcome.adopted": "已领养",
      "outcome.claimed": "已领取",
      "outcome.departed": "已出发",
      "outcome.idle": "空闲",
      "outcome.completed": "已完成",
      "outcome.disabled": "已禁用",
      "outcome.cancelled": "已取消",
      "outcome.skipped_disabled_probe_failed": "探测失败",
      "outcome.skipped_disabled_probe_cooldown": "探测冷却中",
      "outcome.skipped_first_buddy_precondition": "前置条件未满足",
      "outcome.skipped_no_active_buddy": "无活跃伙伴",
      "outcome.skipped_traveling": "漫游中",
      "outcome.ok": "正常",
      "outcome.other": "未知",
      "empty.history": "暂无当前账号的近期任务执行记录。",
      "time.today": "今天",
      "time.tomorrow": "明天"
    },
    "zh-TW": {
      "doc.title": "WorkBuddy 帳號",
      "field.uid": "遮罩 UID",
      "field.expiry": "權杖到期時間",
      "field.authFailures": "連續驗證失敗",
      "field.disabledReason": "停用原因",
      "action.refresh": "重新整理帳號",
      "action.reauth": "重新授權",
      "runtime.notice": "僅執行階段工作階段，未以本機憑證檔持久化。",
      "section.credits": "積分",
      "metric.remaining": "剩餘積分",
      "metric.total": "總積分",
      "metric.packages": "有效方案包",
      "credits.updatedPrefix": "更新於",
      "credits.notCached": "尚未快取積分餘額，請重新整理帳號或等待下次餘額同步。",
      "credits.runtime": "僅執行階段帳號暫不提供本機快取積分快照。",
      "scheduler.running": "排程器執行中",
      "scheduler.idle": "排程器閒置",
      "scheduler.disabled": "排程器已停用",
      "section.maintenance": "維護排程",
      "col.name": "名稱",
      "col.next": "下次",
      "col.status": "狀態",
      "sched.scheduled": "已排程",
      "sched.idle": "閒置",
      "sched.globalBalanceOnly": "僅同步餘額（國際版）",
      "sched.accountDisabled": "已略過（帳號停用）",
      "sched.runtimeOnly": "已略過（僅執行階段）",
      "sched.optOut": "已略過（設定關閉）",
      "section.history": "近期紀錄",
      "col.task": "任務",
      "col.trigger": "觸發方式",
      "col.outcome": "狀態",
      "col.time": "時間",
      "task.checkin": "每日簽到",
      "task.balanceSync": "餘額同步",
      "task.keepalive": "權杖保活",
      "task.activity": "活躍心跳",
      "task.travel": "夥伴漫遊",
      "task.experimental": "實驗任務",
      "task.other": "其他任務",
      "trigger.schedule": "排程",
      "trigger.manual": "手動",
      "trigger.other": "其他",
      "outcome.succeeded": "成功",
      "outcome.checked_in": "已簽到",
      "outcome.already_checked_in": "今日已簽到",
      "outcome.refreshed": "已重新整理",
      "outcome.reported": "已回報",
      "outcome.skipped": "已略過",
      "outcome.skipped_global": "國際版略過",
      "outcome.skipped_disabled": "停用略過",
      "outcome.skipped_tasks_disabled": "已關閉任務",
      "outcome.skipped_not_due": "尚未到期",
      "outcome.skipped_rate_limited": "限流略過",
      "outcome.failed": "失敗",
      "outcome.auth_failed": "驗證失敗",
      "outcome.auto_disabled": "已自動停用",
      "outcome.recovered_auto_disabled": "已恢復",
      "outcome.adopted": "已領養",
      "outcome.claimed": "已領取",
      "outcome.departed": "已出發",
      "outcome.idle": "閒置",
      "outcome.completed": "已完成",
      "outcome.disabled": "已停用",
      "outcome.cancelled": "已取消",
      "outcome.skipped_disabled_probe_failed": "探測失敗",
      "outcome.skipped_disabled_probe_cooldown": "探測冷卻中",
      "outcome.skipped_first_buddy_precondition": "前置條件未滿足",
      "outcome.skipped_no_active_buddy": "無活躍夥伴",
      "outcome.skipped_traveling": "漫遊中",
      "outcome.ok": "正常",
      "outcome.other": "未知",
      "empty.history": "尚無目前帳號的近期任務執行紀錄。",
      "time.today": "今天",
      "time.tomorrow": "明天"
    }
  };

  function normLocale(raw) {
    if (typeof raw !== "string") return "";
    var s = raw.trim().toLowerCase();
    if (!s) return "";
    if (s.indexOf("zh-tw") === 0 || s.indexOf("zh-hk") === 0 || s.indexOf("zh-mo") === 0 || s.indexOf("zh-hant") === 0) return "zh-TW";
    if (s.indexOf("zh") === 0) return "zh-CN";
    if (s.indexOf("en") === 0) return "en";
    return "";
  }

  function pickLocale(raw) {
    return normLocale(raw) || "en";
  }

  function t(key) {
    var dict = I18N[currentLang] || I18N.en;
    if (Object.prototype.hasOwnProperty.call(dict, key)) return dict[key];
    if (Object.prototype.hasOwnProperty.call(I18N.en, key)) return I18N.en[key];
    return key;
  }

  function revealPage() {
    if (revealed) return;
    revealed = true;
    root.classList.remove("wb-await-theme");
    root.classList.add("wb-theme-ready");
  }

  if (root.classList.contains("wb-await-theme")) {
    setTimeout(revealPage, 120);
  }

  function applyTheme(theme) {
    if (theme !== "dark" && theme !== "light") return;
    root.setAttribute("data-theme", theme);
    root.style.colorScheme = theme;
  }

  function applyThemeAttribute(attr) {
    if (attr === "dark" || attr === "white") {
      root.setAttribute("data-theme-attr", attr);
    }
  }

  function applyThemeMessage(data) {
    applyTheme(data.theme);
    applyThemeAttribute(data.themeAttribute);
    if (data.hostAttribute === "data-cpamp-plugin-host") {
      root.setAttribute("data-cpamp-plugin-host", "true");
    }
  }

  function applyLocaleHint(locale, language) {
    var raw = (typeof locale === "string" && locale.trim()) ? locale
      : ((typeof language === "string" && language.trim()) ? language : "");
    if (!raw) return false;
    var next = pickLocale(raw);
    if (next === currentLang) return false;
    currentLang = next;
    return true;
  }

  function applyDir(dir) {
    if (dir !== "rtl" && dir !== "ltr") return;
    root.setAttribute("dir", dir);
  }

  function applyVisualEffects(effects) {
    if (effects === "reduced" || effects === true) {
      root.setAttribute("data-visual-effects", "reduced");
    } else if (effects === "normal" || effects === false) {
      root.removeAttribute("data-visual-effects");
    }
  }

  function applyVariables(variables) {
    if (!variables || typeof variables !== "object") return;
    var keys = Object.keys(variables);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      var v = variables[k];
      if (/^--[a-zA-Z0-9_-]+$/.test(k) && typeof v === "string" && v.length < 256 && !/url\s*\(/i.test(v)) {
        root.style.setProperty(k, v);
      }
    }
  }

  function applyStaticLocale() {
    root.setAttribute("lang", currentLang);
    document.title = t("doc.title");
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute("data-i18n");
      if (k) {
        nodes[i].textContent = t(k);
      }
    }
  }

  function clearChildren(el) {
    if (!el) return;
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function makeBadge(text, variant) {
    var span = document.createElement("span");
    var cls = "cpamp-badge";
    if (variant === "ok") cls += " cpamp-badge-success";
    else if (variant === "warn") cls += " cpamp-badge-warning";
    else if (variant === "err") cls += " cpamp-badge-danger";
    else if (variant === "info") cls += " cpamp-badge-info";
    span.className = cls;
    span.textContent = text;
    return span;
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function localTimeZone() {
    try {
      if (window.Intl && Intl.DateTimeFormat) {
        var tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
        if (typeof tz === "string") return tz;
      }
    } catch (e) {}
    return "";
  }

  function formatLocalDateTime(date, withSeconds) {
    if (!date || isNaN(date.getTime())) return "—";
    var s = date.getFullYear() + "-" +
      pad2(date.getMonth() + 1) + "-" +
      pad2(date.getDate()) + " " +
      pad2(date.getHours()) + ":" +
      pad2(date.getMinutes());
    if (withSeconds) {
      s += ":" + pad2(date.getSeconds());
    }
    return s;
  }

  function formatLocalTitle(date, raw) {
    if (!date || isNaN(date.getTime())) return "";
    var title = formatLocalDateTime(date, true);
    var tz = localTimeZone();
    if (tz) title += " (" + tz + ")";
    if (typeof raw === "string" && raw) title += " · " + raw;
    return title;
  }

  function parseRFC3339(raw) {
    if (typeof raw !== "string" || !raw) return null;
    var d = new Date(raw);
    return isNaN(d.getTime()) ? null : d;
  }

  function setTimeValue(el, date, raw, withSeconds) {
    if (!el) return;
    if (!date || isNaN(date.getTime())) {
      el.textContent = "—";
      el.removeAttribute("title");
      return;
    }
    el.textContent = formatLocalDateTime(date, withSeconds);
    el.setAttribute("title", formatLocalTitle(date, raw));
  }

  function setUnixTime(el, ts, withSeconds) {
    if (typeof ts !== "number" || !isFinite(ts) || ts <= 0) {
      setTimeValue(el, null, "", withSeconds);
      return;
    }
    setTimeValue(el, new Date(ts * 1000), "", withSeconds);
  }

  function setRFC3339Time(el, raw, withSeconds) {
    setTimeValue(el, parseRFC3339(raw), raw, withSeconds);
  }

  function isSameLocalDay(a, b) {
    return a.getFullYear() === b.getFullYear() &&
      a.getMonth() === b.getMonth() &&
      a.getDate() === b.getDate();
  }

  function addLocalDays(base, days) {
    return new Date(
      base.getFullYear(),
      base.getMonth(),
      base.getDate() + days,
      base.getHours(),
      base.getMinutes(),
      base.getSeconds()
    );
  }

  function setNextRunTime(el, raw) {
    if (!el) return;
    var d = parseRFC3339(raw);
    if (!d) {
      el.textContent = "—";
      el.removeAttribute("title");
      return;
    }
    var now = new Date();
    var clock = pad2(d.getHours()) + ":" + pad2(d.getMinutes());
    var text;
    if (isSameLocalDay(d, now)) {
      text = t("time.today") + " " + clock;
    } else if (isSameLocalDay(d, addLocalDays(now, 1))) {
      text = t("time.tomorrow") + " " + clock;
    } else {
      text = formatLocalDateTime(d, false);
    }
    el.textContent = text;
    el.setAttribute("title", formatLocalTitle(d, raw));
  }

  function formatCredits(v) {
    if (typeof v !== "number" || !isFinite(v)) return "—";
    var rounded = Math.round(v * 100) / 100;
    if (rounded === 0) return "0";
    var s = rounded.toFixed(2);
    s = s.replace(/0+$/, "").replace(/\.$/, "");
    return s;
  }

  function baseName(raw) {
    if (typeof raw !== "string") return "";
    var s = raw.trim();
    if (!s) return "";
    var slash = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\"));
    return slash >= 0 ? s.slice(slash + 1) : s;
  }

  function inferRegion(snapAcct, hostAcct) {
    if (snapAcct && typeof snapAcct.region === "string" && snapAcct.region) {
      var sr = snapAcct.region.trim().toLowerCase();
      if (sr === "global" || sr === "workbuddy-global") return "global";
      if (sr === "cn" || sr === "workbuddy-cn") return "cn";
    }
    var prov = "";
    if (snapAcct && typeof snapAcct.provider === "string" && snapAcct.provider) {
      prov = snapAcct.provider;
    } else if (hostAcct && typeof hostAcct.provider === "string" && hostAcct.provider) {
      prov = hostAcct.provider;
    } else if (hostAcct && typeof hostAcct.quotaProvider === "string" && hostAcct.quotaProvider) {
      prov = hostAcct.quotaProvider;
    }
    prov = prov.trim().toLowerCase();
    if (prov === "workbuddy-global" || prov === "global") return "global";
    if (prov === "workbuddy-cn" || prov === "cn") return "cn";
    return "";
  }

  function matchSnapshotAccount(hostAcct) {
    if (!hostAcct || typeof hostAcct !== "object") return null;
    var list = (WB_SNAPSHOT && Array.isArray(WB_SNAPSHOT.accounts)) ? WB_SNAPSHOT.accounts : [];
    var hostFile = typeof hostAcct.fileName === "string" ? hostAcct.fileName.trim() : "";
    var hostBase = baseName(hostFile);
    var hostIdx = typeof hostAcct.authIndex === "string" ? hostAcct.authIndex.trim() : "";

    if (hostFile) {
      for (var i = 0; i < list.length; i++) {
        var f = typeof list[i].file_name === "string" ? list[i].file_name.trim() : "";
        if (f && f === hostFile) return list[i];
      }
    }
    if (hostIdx) {
      for (var k = 0; k < list.length; k++) {
        var idx = typeof list[k].auth_index === "string" ? list[k].auth_index.trim() : "";
        if (idx && idx === hostIdx) return list[k];
      }
    }
    if (hostBase) {
      for (var j = 0; j < list.length; j++) {
        var fb = baseName(list[j].file_name);
        if (fb && fb === hostBase) return list[j];
      }
    }
    return null;
  }

  function outcomeVariant(status) {
    var s = typeof status === "string" ? status.toLowerCase() : "";
    if (s === "succeeded" || s === "checked_in" || s === "already_checked_in" || s === "refreshed" || s === "reported" || s === "recovered_auto_disabled" || s === "adopted" || s === "claimed" || s === "departed" || s === "idle" || s === "completed" || s === "ok") {
      return "ok";
    }
    if (s === "failed" || s === "auth_failed" || s === "auto_disabled" || s === "disabled" || s === "skipped_disabled_probe_failed") {
      return "err";
    }
    if (s === "cancelled" || s === "skipped_rate_limited" || s === "skipped_disabled_probe_cooldown") {
      return "warn";
    }
    return "muted";
  }

  function outcomeLabel(status) {
    var s = typeof status === "string" ? status.trim().toLowerCase() : "";
    if (!s) return "—";
    var key = "outcome." + s;
    var translated = t(key);
    return translated === key ? t("outcome.other") : translated;
  }

  function normTask(raw) {
    return typeof raw === "string" ? raw.trim().toLowerCase() : "";
  }

  function taskHiddenForGlobal(task) {
    return task === "travel" || task === "experimental";
  }

  function taskLabel(task, isGlobal) {
    var s = normTask(task);
    if (s === "checkin") return isGlobal ? t("task.balanceSync") : t("task.checkin");
    if (s === "keepalive") return t("task.keepalive");
    if (s === "activity") return t("task.activity");
    if (s === "travel") return t("task.travel");
    if (s === "experimental") return t("task.experimental");
    return t("task.other");
  }

  function triggerLabel(trigger) {
    var s = typeof trigger === "string" ? trigger.trim().toLowerCase() : "";
    if (s === "schedule" || s === "scheduled") return t("trigger.schedule");
    if (s === "manual") return t("trigger.manual");
    return t("trigger.other");
  }

  function postResize(force) {
    if (!IS_EMBEDDED || !HOST_ORIGIN) return;
    if (!hostContext || typeof hostContext.channelToken !== "string" || !hostContext.channelToken) return;
    var drawerH = 0;
    try {
      var drawerEl = document.querySelector(".wb-drawer");
      if (drawerEl) {
        var drawerRect = typeof drawerEl.getBoundingClientRect === "function" ? drawerEl.getBoundingClientRect() : null;
        var intrinsic = Math.max(drawerEl.scrollHeight || 0, drawerRect ? drawerRect.height || 0 : 0);
        if (intrinsic > 0) drawerH = Math.ceil(intrinsic);
      }
    } catch (e) {}
    var bodyH = 0;
    try {
      if (document.body) {
        var bodyRect = typeof document.body.getBoundingClientRect === "function" ? document.body.getBoundingClientRect() : null;
        bodyH = Math.max(document.body.scrollHeight || 0, bodyRect ? Math.ceil(bodyRect.height) : 0);
      }
    } catch (e) {}
    var rootH = 0;
    try {
      if (root) {
        var rootRect = typeof root.getBoundingClientRect === "function" ? root.getBoundingClientRect() : null;
        rootH = Math.max(root.scrollHeight || 0, rootRect ? Math.ceil(rootRect.height || 0) : 0);
      }
    } catch (e) {}
    var measured = drawerH > 0 ? drawerH : (bodyH > 0 ? Math.ceil(bodyH) : (rootH > 0 ? Math.ceil(rootH) : 120));
    var height = Math.max(120, Math.min(4000, measured));
    if (!force && height === lastPostedHeight) return;
    lastPostedHeight = height;
    try {
      window.parent.postMessage({
        type: "cpamp:plugin-resize",
        channelToken: hostContext.channelToken,
        height: height
      }, HOST_ORIGIN);
    } catch (e) {}
  }

  var resizeFrame = null;
  var pendingResizeForce = false;
  function scheduleResize(force) {
    pendingResizeForce = pendingResizeForce || !!force;
    if (resizeFrame !== null) return;
    if (resizeTimer !== null) {
      clearTimeout(resizeTimer);
      resizeTimer = null;
    }
    var run = function () {
      var shouldForce = pendingResizeForce;
      pendingResizeForce = false;
      postResize(shouldForce);
    };
    if (typeof window.requestAnimationFrame === "function") {
      resizeFrame = window.requestAnimationFrame(function () {
        resizeFrame = null;
        run();
      });
    } else {
      resizeTimer = setTimeout(function () {
        resizeTimer = null;
        run();
      }, 16);
    }
  }

  var drawerObserved = null;
  if (IS_EMBEDDED && typeof window.ResizeObserver === "function" && root) {
    try {
      drawerObserved = document.querySelector(".wb-drawer");
      if (!drawerObserved) drawerObserved = root;
      var resizeObserver = new window.ResizeObserver(function () {
        scheduleResize(false);
      });
      resizeObserver.observe(drawerObserved);
    } catch (e) {}
  }

  function postDrawerAction(payload) {
    if (!IS_EMBEDDED || !HOST_ORIGIN) return;
    if (!hostContext || typeof hostContext.channelToken !== "string" || !hostContext.channelToken) return;
    if (!hostContext.account || typeof hostContext.account.selectionKey !== "string" || !hostContext.account.selectionKey) return;
    if (!payload || typeof payload !== "object" || typeof payload.action !== "string" || !payload.action) return;
    if (payload.action === "start-reauth" && hostContext.account.runtimeOnly === true) return;

    var msg = {
      type: "cpamp:plugin-action",
      channelToken: hostContext.channelToken,
      selectionKey: hostContext.account.selectionKey,
      action: payload.action
    };
    try {
      window.parent.postMessage(msg, HOST_ORIGIN);
    } catch (e) {}
  }

  function render() {
    applyStaticLocale();

    var hostAcct = (hostContext && hostContext.account && typeof hostContext.account === "object") ? hostContext.account : null;
    var snapAcct = matchSnapshotAccount(hostAcct);
    var isRuntimeOnly = !!(hostAcct && hostAcct.runtimeOnly === true);
    var hasActionChannel = !!(
      IS_EMBEDDED &&
      HOST_ORIGIN &&
      hostContext &&
      typeof hostContext.channelToken === "string" &&
      hostContext.channelToken &&
      hostAcct &&
      typeof hostAcct.selectionKey === "string" &&
      hostAcct.selectionKey
    );

    var uidEl = document.getElementById("wb-val-uid");
    var expiryEl = document.getElementById("wb-val-expiry");
    var failRowEl = document.getElementById("wb-fail-row");
    var failValEl = document.getElementById("wb-val-failures");
    var disabledReasonEl = document.getElementById("wb-disabled-reason");
    var runtimeNoticeEl = document.getElementById("wb-runtime-notice");

    var acctRegion = inferRegion(snapAcct, hostAcct);
    var isGlobal = acctRegion === "global";
    var isDisabled = snapAcct ? !!snapAcct.disabled : !!(hostAcct && hostAcct.disabled);
    var skipTasks = !!(snapAcct && snapAcct.skip_tasks);

    uidEl.textContent = (snapAcct && snapAcct.masked_uid) ? snapAcct.masked_uid : "—";
    setUnixTime(expiryEl, snapAcct ? snapAcct.expires_at : 0, false);

    var failures = (snapAcct && typeof snapAcct.consecutive_auth_failures === "number") ? snapAcct.consecutive_auth_failures : 0;
    if (failures > 0) {
      failRowEl.hidden = false;
      failValEl.textContent = String(failures);
    } else {
      failRowEl.hidden = true;
      failValEl.textContent = "0";
    }

    if (snapAcct && snapAcct.disabled_reason) {
      disabledReasonEl.hidden = false;
      disabledReasonEl.textContent = t("field.disabledReason") + ": " + snapAcct.disabled_reason;
    } else {
      disabledReasonEl.hidden = true;
      disabledReasonEl.textContent = "";
    }

    if (isRuntimeOnly) {
      runtimeNoticeEl.hidden = false;
      runtimeNoticeEl.textContent = t("runtime.notice");
    } else {
      runtimeNoticeEl.hidden = true;
      runtimeNoticeEl.textContent = "";
    }

    var btnRefresh = document.getElementById("wb-btn-refresh");
    var btnReauth = document.getElementById("wb-btn-reauth");
    btnRefresh.disabled = !hasActionChannel;
    if (isRuntimeOnly) {
      btnReauth.hidden = true;
      btnReauth.disabled = true;
    } else {
      btnReauth.hidden = false;
      btnReauth.disabled = !hasActionChannel;
    }

    var remEl = document.getElementById("wb-credits-remaining");
    var totEl = document.getElementById("wb-credits-total");
    var pkgEl = document.getElementById("wb-active-packages");
    var updEl = document.getElementById("wb-balance-updated");
    var creditsNoteEl = document.getElementById("wb-credits-note");

    if (snapAcct && (typeof snapAcct.credits_remaining === "number" || typeof snapAcct.credits_total === "number")) {
      remEl.textContent = formatCredits(snapAcct.credits_remaining);
      totEl.textContent = formatCredits(snapAcct.credits_total);
      pkgEl.textContent = String(typeof snapAcct.active_packages === "number" ? snapAcct.active_packages : 0);
      if (snapAcct.balance_updated_at) {
        setRFC3339Time(updEl, snapAcct.balance_updated_at, false);
      } else {
        updEl.textContent = "—";
        updEl.removeAttribute("title");
      }
      creditsNoteEl.hidden = true;
      creditsNoteEl.textContent = "";
    } else {
      remEl.textContent = "—";
      totEl.textContent = "—";
      pkgEl.textContent = "—";
      updEl.textContent = "—";
      updEl.removeAttribute("title");
      if (isRuntimeOnly) {
        creditsNoteEl.hidden = false;
        creditsNoteEl.textContent = t("credits.runtime");
      } else if (hostAcct) {
        creditsNoteEl.hidden = false;
        creditsNoteEl.textContent = t("credits.notCached");
      } else {
        creditsNoteEl.hidden = true;
        creditsNoteEl.textContent = "";
      }
    }

    var schedBadge = document.getElementById("wb-scheduler-badge");
    if (WB_SNAPSHOT && WB_SNAPSHOT.scheduler_running) {
      schedBadge.className = "cpamp-badge cpamp-badge-success";
      schedBadge.textContent = t("scheduler.running");
    } else if (WB_SNAPSHOT && WB_SNAPSHOT.scheduler_enabled) {
      schedBadge.className = "cpamp-badge cpamp-badge-warning";
      schedBadge.textContent = t("scheduler.idle");
    } else {
      schedBadge.className = "cpamp-badge";
      schedBadge.textContent = t("scheduler.disabled");
    }

    var scheduleBody = document.getElementById("wb-schedule-body");
    clearChildren(scheduleBody);
    var nextRuns = (WB_SNAPSHOT && WB_SNAPSHOT.next_runs && typeof WB_SNAPSHOT.next_runs === "object") ? WB_SNAPSHOT.next_runs : {};
    var canonicalNextRuns = {};
    var taskOrder = ["checkin", "keepalive", "activity", "travel"];
    var nextRunKeys = Object.keys(nextRuns);
    for (var nk = 0; nk < nextRunKeys.length; nk++) {
      var rawKey = nextRunKeys[nk];
      var normalizedKey = normTask(rawKey);
      if (!normalizedKey) continue;
      if (!Object.prototype.hasOwnProperty.call(canonicalNextRuns, normalizedKey)) {
        canonicalNextRuns[normalizedKey] = nextRuns[rawKey];
      }
      if (taskOrder.indexOf(normalizedKey) === -1) {
        taskOrder.push(normalizedKey);
      }
    }

    for (var ti = 0; ti < taskOrder.length; ti++) {
      var taskName = taskOrder[ti];
      if (isGlobal && taskHiddenForGlobal(taskName)) continue;
      var nextIso = canonicalNextRuns[taskName];
      var taskSkipped = isDisabled || isRuntimeOnly || (skipTasks && taskName !== "keepalive");

      var tr = document.createElement("tr");
      var tdName = document.createElement("td");
      tdName.textContent = taskLabel(taskName, isGlobal);

      var tdNext = document.createElement("td");
      tdNext.className = "mono";
      if (taskSkipped) {
        tdNext.textContent = "—";
        tdNext.removeAttribute("title");
      } else {
        setNextRunTime(tdNext, nextIso);
      }

      var tdStatus = document.createElement("td");
      var badgeText;
      var badgeVariant;
      if (isDisabled) {
        badgeText = t("sched.accountDisabled");
        badgeVariant = "muted";
      } else if (isRuntimeOnly) {
        badgeText = t("sched.runtimeOnly");
        badgeVariant = "muted";
      } else if (skipTasks && taskName !== "keepalive") {
        badgeText = t("sched.optOut");
        badgeVariant = "muted";
      } else if (taskName === "checkin" && isGlobal) {
        badgeText = t("sched.globalBalanceOnly");
        badgeVariant = "info";
      } else if (nextIso) {
        badgeText = t("sched.scheduled");
        badgeVariant = "info";
      } else {
        badgeText = t("sched.idle");
        badgeVariant = "muted";
      }
      tdStatus.appendChild(makeBadge(badgeText, badgeVariant));

      tr.appendChild(tdName);
      tr.appendChild(tdNext);
      tr.appendChild(tdStatus);
      scheduleBody.appendChild(tr);
    }

    var historyBody = document.getElementById("wb-history-body");
    var historyWrap = document.getElementById("wb-history-wrap");
    var historyEmpty = document.getElementById("wb-history-empty");
    clearChildren(historyBody);

    var targetIdx = (snapAcct && snapAcct.auth_index) || (hostAcct && hostAcct.authIndex) || "";
    var targetLabel = (snapAcct && snapAcct.label) || (hostAcct && hostAcct.accountLabel) || "";
    var historyRuns = (WB_SNAPSHOT && Array.isArray(WB_SNAPSHOT.history)) ? WB_SNAPSHOT.history : [];
    var matchedCount = 0;

    if (hostAcct || snapAcct) {
      for (var hi = 0; hi < historyRuns.length && matchedCount < 12; hi++) {
        var run = historyRuns[hi];
        if (!run) continue;
        var runTask = normTask(run.task);
        if (isGlobal && taskHiddenForGlobal(runTask)) continue;
        if (!Array.isArray(run.results)) continue;
        for (var ri = 0; ri < run.results.length && matchedCount < 12; ri++) {
          var res = run.results[ri];
          if (!res) continue;
          var idxMatch = !!(targetIdx && res.auth_index && res.auth_index === targetIdx);
          var labelMatch = !!(
            (!targetIdx || !res.auth_index) &&
            targetLabel &&
            res.label &&
            res.label === targetLabel &&
            (!acctRegion || !res.region || res.region.toLowerCase() === acctRegion)
          );
          if (!idxMatch && !labelMatch) continue;

          matchedCount++;
          var hRow = document.createElement("tr");

          var hTask = document.createElement("td");
          hTask.textContent = taskLabel(run.task, isGlobal);

          var hTrigger = document.createElement("td");
          hTrigger.textContent = triggerLabel(run.trigger);

          var hOutcome = document.createElement("td");
          hOutcome.appendChild(makeBadge(outcomeLabel(res.status), outcomeVariant(res.status)));
          var detailMsg = res.message || run.error || "";
          if (detailMsg) {
            var hMsg = document.createElement("div");
            hMsg.className = "wb-cell-note";
            hMsg.textContent = detailMsg;
            hOutcome.appendChild(hMsg);
          }

          var hTime = document.createElement("td");
          hTime.className = "mono";
          setRFC3339Time(hTime, run.finished_at || run.started_at, false);

          hRow.appendChild(hTask);
          hRow.appendChild(hTrigger);
          hRow.appendChild(hOutcome);
          hRow.appendChild(hTime);
          historyBody.appendChild(hRow);
        }
      }
    }
    historyEmpty.hidden = matchedCount > 0;
    historyWrap.hidden = matchedCount === 0;
  }

  document.getElementById("wb-btn-refresh").addEventListener("click", function () {
    postDrawerAction({ action: "refresh-account" });
  });
  document.getElementById("wb-btn-reauth").addEventListener("click", function () {
    if (hostContext && hostContext.account && hostContext.account.runtimeOnly === true) return;
    postDrawerAction({ action: "start-reauth" });
  });

  var initialLang = normLocale(root.getAttribute("lang") || "") || "en";
  if (root.getAttribute("data-explicit-lang") !== "1") {
    var navLangs = (navigator.languages && navigator.languages.length) ? navigator.languages : [navigator.language];
    for (var n = 0; n < navLangs.length; n++) {
      var m = normLocale(navLangs[n]);
      if (m) {
        initialLang = m;
        break;
      }
    }
  }
  currentLang = initialLang;
  render();

  window.addEventListener("resize", function () {
    scheduleResize(false);
  });

  window.addEventListener("message", function (event) {
    if (!IS_EMBEDDED || !HOST_ORIGIN || event.origin !== HOST_ORIGIN || event.source !== window.parent) return;
    var data = event.data;
    if (!data || typeof data !== "object") return;

    if (data.type === "cpamp:plugin-host-context" && data.version === 1) {
      var token = (typeof data.channelToken === "string" && data.channelToken.length > 0) ? data.channelToken : "";
      var acct = (data.account && typeof data.account === "object") ? {
        selectionKey: typeof data.account.selectionKey === "string" ? data.account.selectionKey : "",
        fileName: typeof data.account.fileName === "string" ? data.account.fileName : "",
        authIndex: typeof data.account.authIndex === "string" ? data.account.authIndex : "",
        provider: typeof data.account.provider === "string" ? data.account.provider : "",
        accountLabel: typeof data.account.accountLabel === "string" ? data.account.accountLabel : "",
        status: typeof data.account.status === "string" ? data.account.status : "",
        disabled: data.account.disabled === true,
        runtimeOnly: data.account.runtimeOnly === true,
        quotaProvider: typeof data.account.quotaProvider === "string" ? data.account.quotaProvider : "",
        quotaPluginId: typeof data.account.quotaPluginId === "string" ? data.account.quotaPluginId : ""
      } : null;

      hostContext = {
        channelToken: token,
        account: acct
      };
      lastPostedHeight = 0;

      applyTheme(data.theme);
      applyThemeAttribute(data.themeAttribute);
      if (data.dir === "rtl" || data.dir === "ltr") {
        applyDir(data.dir);
      }
      if (data.visualEffects === "reduced" || data.reducedVisualEffects === true) {
        applyVisualEffects("reduced");
      } else if (data.visualEffects === "normal" || data.reducedVisualEffects === false) {
        applyVisualEffects("normal");
      }
      applyVariables(data.variables);
      root.setAttribute("data-cpamp-plugin-host", "true");
      applyLocaleHint(data.locale, data.language);
      render();
      revealPage();
      scheduleResize(true);
      return;
    }

    if (data.type === "cpamp:plugin-theme" && data.version === 1) {
      applyThemeMessage(data);
      if (data.visualEffects === "reduced" || data.reducedVisualEffects === true) {
        applyVisualEffects("reduced");
      } else if (data.visualEffects === "normal" || data.reducedVisualEffects === false) {
        applyVisualEffects("normal");
      }
      applyVariables(data.variables);
      if (applyLocaleHint(data.locale, data.language)) {
        render();
      }
      revealPage();
      scheduleResize(false);
      return;
    }

    if (data.type === "cpamp:plugin-locale" && data.version === 1) {
      applyDir(data.dir === "rtl" ? "rtl" : "ltr");
      applyLocaleHint(data.locale, data.language);
      render();
      revealPage();
      scheduleResize(false);
      return;
    }
  });

  if (IS_EMBEDDED && HOST_ORIGIN) {
    try {
      window.parent.postMessage({ type: "cpamp:plugin-ready" }, HOST_ORIGIN);
    } catch (e) {}
  }
})();
</script>
</body>
</html>
`))
