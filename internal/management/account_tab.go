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
	Lang               string
	ExplicitLang       bool
	Title              string
	LogoSVG            template.HTML
	PluginID           string
	Version            string
	GeneratedAtDisplay string
	SnapshotJS         template.JS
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
		Lang:               locale,
		ExplicitLang:       explicit,
		Title:              "WorkBuddy Account",
		LogoSVG:            inlineLogoHTML,
		PluginID:           pluginID,
		Version:            ver,
		GeneratedAtDisplay: now.Format("2006-01-02 15:04:05 UTC"),
		SnapshotJS:         template.JS(safeJSON),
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
    --app-bg: #eff2f7;
    --app-bg-ambient-image: radial-gradient(900px circle at 12% -10%, rgba(59, 130, 246, 0.12), transparent 55%),
      radial-gradient(760px circle at 92% 4%, rgba(14, 200, 169, 0.10), transparent 50%);
    --app-surface: rgba(255, 255, 255, 0.92);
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
    --app-shadow: 0 1px 3px rgba(15, 23, 42, 0.04), 0 4px 16px rgba(15, 23, 42, 0.03);
    --app-radius-md: 12px;
    --app-radius-sm: 8px;
    --glass-backdrop-filter: blur(18px) saturate(160%);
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
    :root:not([data-cpamp-plugin-host]) {
      color-scheme: dark;
      --app-bg: #0a0a0a;
      --app-bg-ambient-image: radial-gradient(860px circle at 12% -10%, rgba(59, 130, 246, 0.12), transparent 55%),
        radial-gradient(720px circle at 92% 4%, rgba(14, 200, 169, 0.08), transparent 52%);
      --app-surface: rgba(20, 20, 22, 0.92);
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
      --app-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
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
  html[data-theme="dark"] {
    color-scheme: dark;
    --app-bg: #0a0a0a;
    --app-bg-ambient-image: radial-gradient(860px circle at 12% -10%, rgba(59, 130, 246, 0.12), transparent 55%),
      radial-gradient(720px circle at 92% 4%, rgba(14, 200, 169, 0.08), transparent 52%);
    --app-surface: rgba(20, 20, 22, 0.92);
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
    --app-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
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
  html[data-theme="light"] {
    color-scheme: light;
  }
  html[data-visual-effects="reduced"] {
    --glass-backdrop-filter: none;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    min-height: 100%;
    background-color: var(--app-bg);
    background-image: var(--app-bg-ambient-image);
    background-attachment: fixed;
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
    background-attachment: scroll;
  }
  html[data-cpamp-plugin-host][data-theme="light"],
  html.wb-embedded[data-theme="light"] {
    color-scheme: light;
  }
  html[data-cpamp-plugin-host][data-theme="dark"],
  html.wb-embedded[data-theme="dark"] {
    color-scheme: dark;
  }
  html.wb-await-theme body {
    opacity: 0;
  }
  html.wb-theme-ready body {
    opacity: 1;
    transition: opacity 0.12s ease;
  }
  .wb-drawer {
    max-width: 720px;
    margin: 0 auto;
    padding: 16px 18px 24px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  html[data-cpamp-plugin-host] .wb-drawer,
  html.wb-embedded .wb-drawer {
    max-width: none;
    padding: 0 0 4px;
  }
  .cpamp-card,
  .wb-card {
    background: var(--app-surface);
    backdrop-filter: var(--glass-backdrop-filter);
    -webkit-backdrop-filter: var(--glass-backdrop-filter);
    border: 1px solid var(--border-color, var(--app-border));
    border-radius: var(--app-radius-md);
    box-shadow: var(--app-shadow);
    padding: 14px 16px;
  }
  html[data-visual-effects="reduced"] .cpamp-card,
  html[data-visual-effects="reduced"] .wb-card {
    backdrop-filter: none;
    -webkit-backdrop-filter: none;
    background: var(--app-surface-strong, var(--app-surface));
  }
  .wb-head {
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }
  .wb-logo {
    flex: 0 0 auto;
    border-radius: 9px;
    box-shadow: 0 2px 8px rgba(14, 200, 169, 0.22);
  }
  .wb-head-main {
    flex: 1 1 auto;
    min-width: 0;
  }
  .wb-title-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 8px;
  }
  .wb-account-title {
    margin: 0;
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.01em;
    line-height: 1.3;
    word-break: break-word;
  }
  .wb-badges {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .cpamp-badge,
  .wb-badge {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    line-height: 1.4;
    white-space: nowrap;
  }
  .wb-badge-ok,
  .cpamp-badge-success { background: var(--ok-bg); color: var(--ok-fg); }
  .wb-badge-warn,
  .cpamp-badge-warning { background: var(--warn-bg); color: var(--warn-fg); }
  .wb-badge-err,
  .cpamp-badge-danger { background: var(--err-bg); color: var(--err-fg); }
  .wb-badge-info,
  .cpamp-badge-info { background: var(--info-bg); color: var(--info-fg); }
  .wb-badge-muted { background: var(--muted-bg); color: var(--muted-fg); }

  .wb-meta-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 8px 12px;
    margin-top: 12px;
    padding-top: 10px;
    border-top: 1px solid var(--border-color, var(--app-border));
  }
  .wb-kv-label {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    font-weight: 500;
    margin-bottom: 2px;
  }
  .wb-kv-val {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-primary, var(--app-text-primary));
    word-break: break-word;
  }
  .wb-alert {
    margin-top: 10px;
    padding: 8px 10px;
    border-radius: var(--app-radius-sm);
    font-size: 12px;
    line-height: 1.45;
    word-break: break-word;
  }
  .wb-alert-err {
    background: var(--err-bg);
    color: var(--err-fg);
  }
  .wb-alert-warn {
    background: var(--warn-bg);
    color: var(--warn-fg);
  }
  .wb-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid var(--border-color, var(--app-border));
  }
  .cpamp-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 6px 12px;
    border-radius: var(--app-radius-sm);
    font-family: inherit;
    font-size: 12px;
    font-weight: 500;
    line-height: 1.4;
    cursor: pointer;
    border: 1px solid var(--border-color, var(--app-border-strong));
    background: var(--app-surface-muted);
    color: var(--text-primary, var(--app-text-primary));
    transition: background-color 0.14s ease, border-color 0.14s ease, opacity 0.14s ease;
  }
  .cpamp-btn:hover:not(:disabled) {
    border-color: var(--app-border-strong);
    background: var(--app-surface-strong, var(--app-surface));
  }
  .cpamp-btn:focus-visible {
    outline: 2px solid var(--accent-color);
    outline-offset: 2px;
  }
  .cpamp-btn:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }
  .cpamp-btn-primary {
    background: var(--accent-color);
    border-color: var(--accent-color);
    color: #ffffff;
  }
  .cpamp-btn-primary:hover:not(:disabled) {
    background: var(--accent-hover, var(--accent-color));
    border-color: var(--accent-hover, var(--accent-color));
    color: #ffffff;
  }
  .cpamp-btn-secondary {
    background: var(--app-surface-muted);
    color: var(--text-primary, var(--app-text-primary));
  }
  .wb-section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
  }
  .wb-section-title {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary, var(--app-text-primary));
  }
  .wb-section-sub {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
  }
  .wb-stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(115px, 1fr));
    gap: 8px;
  }
  .wb-stat-box {
    background: var(--app-surface-muted);
    border: 1px solid var(--border-color, var(--app-border));
    border-radius: var(--app-radius-sm);
    padding: 9px 10px;
  }
  .wb-stat-label {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    font-weight: 500;
    margin-bottom: 3px;
  }
  .wb-stat-val {
    font-size: 16px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    line-height: 1.25;
  }
  .wb-stat-val-sm {
    font-size: 12px;
    font-weight: 500;
    line-height: 1.4;
  }
  .wb-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .wb-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 6px 10px;
    padding: 8px 10px;
    border-radius: var(--app-radius-sm);
    background: var(--app-surface-muted);
    border: 1px solid var(--border-color, var(--app-border));
  }
  .wb-row-left {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .wb-row-right {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin-left: auto;
  }
  .wb-row-msg {
    width: 100%;
    color: var(--text-secondary, var(--app-text-regular));
    font-size: 11px;
    line-height: 1.4;
    word-break: break-word;
  }
  .wb-subhead {
    margin: 12px 0 8px;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary, var(--app-text-regular));
  }
  .wb-empty {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 12px;
    padding: 6px 2px;
  }
  .wb-foot {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 6px 12px;
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    padding: 0 2px;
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
  <section class="cpamp-card wb-card" aria-labelledby="wb-account-title">
    <div class="wb-head">
      {{.LogoSVG}}
      <div class="wb-head-main">
        <div class="wb-title-row">
          <h1 class="wb-account-title" id="wb-account-title" data-i18n="title.waiting">WorkBuddy Account</h1>
          <div class="wb-badges" id="wb-header-badges"></div>
        </div>
        <div class="wb-section-sub" id="wb-account-subtitle" data-i18n="subtitle.waiting">Waiting for account context from host.</div>
      </div>
    </div>

    <div class="wb-meta-grid" id="wb-meta-grid">
      <div>
        <div class="wb-kv-label" data-i18n="field.provider">Provider</div>
        <div class="wb-kv-val mono" id="wb-val-provider">—</div>
      </div>
      <div>
        <div class="wb-kv-label" data-i18n="field.uid">Masked UID</div>
        <div class="wb-kv-val mono" id="wb-val-uid">—</div>
      </div>
      <div>
        <div class="wb-kv-label" data-i18n="field.expiry">Token Expiry</div>
        <div class="wb-kv-val mono" id="wb-val-expiry">—</div>
      </div>
      <div id="wb-fail-box" hidden>
        <div class="wb-kv-label" data-i18n="field.authFailures">Auth Failures</div>
        <div class="wb-kv-val mono" id="wb-val-failures">0</div>
      </div>
    </div>

    <div class="wb-alert wb-alert-err" id="wb-disabled-reason" hidden></div>
    <div class="wb-alert wb-alert-warn" id="wb-runtime-notice" hidden></div>

    <div class="wb-actions" role="group" aria-label="Account actions">
      <button type="button" class="cpamp-btn cpamp-btn-primary" id="wb-btn-refresh" disabled data-i18n="action.refresh">Refresh Account</button>
      <button type="button" class="cpamp-btn cpamp-btn-secondary" id="wb-btn-quota" disabled data-i18n="action.quota">Open Quota</button>
      <button type="button" class="cpamp-btn cpamp-btn-secondary" id="wb-btn-models" disabled data-i18n="action.models">Open Models</button>
      <button type="button" class="cpamp-btn cpamp-btn-secondary" id="wb-btn-reauth" disabled data-i18n="action.reauth">Re-authenticate</button>
    </div>
  </section>

  <section class="cpamp-card wb-card" aria-labelledby="wb-credits-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-credits-heading" data-i18n="section.credits">Credits &amp; Quota Snapshot</h2>
      <span class="wb-section-sub mono" id="wb-balance-updated">—</span>
    </div>
    <div class="wb-stats">
      <div class="wb-stat-box">
        <div class="wb-stat-label" data-i18n="metric.remaining">Credits Remaining</div>
        <div class="wb-stat-val" id="wb-credits-remaining">—</div>
      </div>
      <div class="wb-stat-box">
        <div class="wb-stat-label" data-i18n="metric.total">Credits Total</div>
        <div class="wb-stat-val" id="wb-credits-total">—</div>
      </div>
      <div class="wb-stat-box">
        <div class="wb-stat-label" data-i18n="metric.packages">Active Packages</div>
        <div class="wb-stat-val" id="wb-active-packages">—</div>
      </div>
    </div>
    <div class="wb-empty" id="wb-credits-note" hidden></div>
  </section>

  <section class="cpamp-card wb-card" aria-labelledby="wb-schedule-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-schedule-heading" data-i18n="section.maintenance">Maintenance Schedule &amp; Recent Tasks</h2>
      <span class="cpamp-badge wb-badge wb-badge-muted" id="wb-scheduler-badge"></span>
    </div>
    <div class="wb-list" id="wb-schedule-list"></div>
    <div class="wb-subhead" data-i18n="section.recent">Recent Outcomes for This Account</div>
    <div class="wb-list" id="wb-history-list"></div>
    <div class="wb-empty" id="wb-history-empty" hidden data-i18n="empty.history">No recent task outcomes recorded for this account.</div>
  </section>

  <footer class="wb-foot">
    <span><span class="mono">{{.PluginID}}</span>{{if .Version}} · <span class="mono">{{.Version}}</span>{{end}}</span>
    <span><span data-i18n="footer.snapshot">Snapshot</span>: <span class="mono" id="wb-generated-at">{{.GeneratedAtDisplay}}</span></span>
  </footer>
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
      "title.waiting": "WorkBuddy Account",
      "subtitle.waiting": "Waiting for account context from host.",
      "subtitle.runtime": "Runtime-only session; not persisted as a local auth file.",
      "subtitle.unmatched": "Account not yet present in WorkBuddy snapshot; showing host metadata.",
      "field.provider": "Provider",
      "field.uid": "Masked UID",
      "field.expiry": "Token Expiry",
      "field.authFailures": "Auth Failures",
      "field.disabledReason": "Disabled reason",
      "action.refresh": "Refresh Account",
      "action.quota": "Open Quota",
      "action.models": "Open Models",
      "action.reauth": "Re-authenticate",
      "section.credits": "Credits & Quota Snapshot",
      "section.maintenance": "Maintenance Schedule & Recent Tasks",
      "section.recent": "Recent Outcomes for This Account",
      "metric.remaining": "Credits Remaining",
      "metric.total": "Credits Total",
      "metric.packages": "Active Packages",
      "credits.updatedPrefix": "Updated",
      "credits.notCached": "Credit balance has not been cached yet. Refresh the account or wait for the next balance sync.",
      "credits.runtime": "Credit snapshot is unavailable for runtime-only accounts.",
      "region.cn": "CN",
      "region.global": "Global",
      "status.active": "Active",
      "status.disabled": "Disabled",
      "status.expired": "Expired",
      "status.runtimeOnly": "Runtime Only",
      "status.skipTasks": "Tasks Skipped",
      "scheduler.running": "Scheduler running",
      "scheduler.idle": "Scheduler idle",
      "scheduler.disabled": "Scheduler disabled",
      "sched.scheduled": "Scheduled",
      "sched.idle": "Idle",
      "sched.cnOnlySkipped": "CN only (skipped)",
      "sched.globalBalanceOnly": "Balance only (Global)",
      "sched.accountDisabled": "Skipped (disabled)",
      "sched.runtimeOnly": "Skipped (runtime only)",
      "sched.optOut": "Skipped (opt-out)",
      "task.keepalive": "Token Keepalive",
      "task.activity": "Activity Heartbeat",
      "task.travel": "Buddy Travel",
      "task.experimental": "Experimental",
      "trigger.schedule": "schedule",
      "trigger.manual": "manual",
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
      "outcome.disabled": "Disabled",
      "outcome.cancelled": "Cancelled",
      "empty.history": "No recent task outcomes recorded for this account.",
      "footer.snapshot": "Snapshot"
    },
    "zh-CN": {
      "doc.title": "WorkBuddy 账号",
      "title.waiting": "WorkBuddy 账号",
      "subtitle.waiting": "正在等待宿主传入账号上下文。",
      "subtitle.runtime": "仅运行时会话，未作为本地凭据文件持久化。",
      "subtitle.unmatched": "当前快照中暂未匹配到该账号，以下展示宿主元数据。",
      "field.provider": "提供方",
      "field.uid": "脱敏 UID",
      "field.expiry": "令牌过期时间",
      "field.authFailures": "连续鉴权失败",
      "field.disabledReason": "禁用原因",
      "action.refresh": "刷新账号",
      "action.quota": "查看额度",
      "action.models": "查看模型",
      "action.reauth": "重新授权",
      "section.credits": "积分与额度快照",
      "section.maintenance": "维护排期与近期任务",
      "section.recent": "当前账号近期执行记录",
      "metric.remaining": "剩余积分",
      "metric.total": "总积分",
      "metric.packages": "有效套餐包",
      "credits.updatedPrefix": "更新于",
      "credits.notCached": "暂未缓存积分余额，请刷新账号或等待下次余额同步。",
      "credits.runtime": "仅运行时账号暂不展示本地缓存积分快照。",
      "region.cn": "CN 国内版",
      "region.global": "Global 国际版",
      "status.active": "正常",
      "status.disabled": "已禁用",
      "status.expired": "已过期",
      "status.runtimeOnly": "仅运行时",
      "status.skipTasks": "已跳过任务",
      "scheduler.running": "调度器运行中",
      "scheduler.idle": "调度器空闲",
      "scheduler.disabled": "调度器已停用",
      "sched.scheduled": "已排期",
      "sched.idle": "空闲",
      "sched.cnOnlySkipped": "仅国内版（跳过）",
      "sched.globalBalanceOnly": "仅同步余额（国际版）",
      "sched.accountDisabled": "已跳过（账号禁用）",
      "sched.runtimeOnly": "已跳过（仅运行时）",
      "sched.optOut": "已跳过（配置关闭）",
      "task.keepalive": "令牌保活",
      "task.activity": "活跃心跳",
      "task.travel": "伙伴漫游",
      "task.experimental": "实验任务",
      "trigger.schedule": "定时",
      "trigger.manual": "手动",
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
      "outcome.disabled": "已禁用",
      "outcome.cancelled": "已取消",
      "empty.history": "暂无当前账号的近期任务执行记录。",
      "footer.snapshot": "快照时间"
    },
    "zh-TW": {
      "doc.title": "WorkBuddy 帳號",
      "title.waiting": "WorkBuddy 帳號",
      "subtitle.waiting": "正在等待宿主傳入帳號上下文。",
      "subtitle.runtime": "僅執行階段工作階段，未以本機憑證檔持久化。",
      "subtitle.unmatched": "目前快照尚未匹配到此帳號，以下顯示宿主中繼資料。",
      "field.provider": "提供方",
      "field.uid": "遮罩 UID",
      "field.expiry": "權杖到期時間",
      "field.authFailures": "連續驗證失敗",
      "field.disabledReason": "停用原因",
      "action.refresh": "重新整理帳號",
      "action.quota": "檢視額度",
      "action.models": "檢視模型",
      "action.reauth": "重新授權",
      "section.credits": "積分與額度快照",
      "section.maintenance": "維護排程與近期任務",
      "section.recent": "目前帳號近期執行紀錄",
      "metric.remaining": "剩餘積分",
      "metric.total": "總積分",
      "metric.packages": "有效方案包",
      "credits.updatedPrefix": "更新於",
      "credits.notCached": "尚未快取積分餘額，請重新整理帳號或等待下次餘額同步。",
      "credits.runtime": "僅執行階段帳號暫不提供本機快取積分快照。",
      "region.cn": "CN 國內版",
      "region.global": "Global 國際版",
      "status.active": "正常",
      "status.disabled": "已停用",
      "status.expired": "已過期",
      "status.runtimeOnly": "僅執行階段",
      "status.skipTasks": "已略過任務",
      "scheduler.running": "排程器執行中",
      "scheduler.idle": "排程器閒置",
      "scheduler.disabled": "排程器已停用",
      "sched.scheduled": "已排程",
      "sched.idle": "閒置",
      "sched.cnOnlySkipped": "僅國內版（略過）",
      "sched.globalBalanceOnly": "僅同步餘額（國際版）",
      "sched.accountDisabled": "已略過（帳號停用）",
      "sched.runtimeOnly": "已略過（僅執行階段）",
      "sched.optOut": "已略過（設定關閉）",
      "task.keepalive": "權杖保活",
      "task.activity": "活躍心跳",
      "task.travel": "夥伴漫遊",
      "task.experimental": "實驗任務",
      "trigger.schedule": "排程",
      "trigger.manual": "手動",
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
      "outcome.disabled": "已停用",
      "outcome.cancelled": "已取消",
      "empty.history": "尚無目前帳號的近期任務執行紀錄。",
      "footer.snapshot": "快照時間"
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
    var cls = "cpamp-badge wb-badge";
    if (variant === "ok") cls += " cpamp-badge-success wb-badge-ok";
    else if (variant === "warn") cls += " cpamp-badge-warning wb-badge-warn";
    else if (variant === "err") cls += " cpamp-badge-danger wb-badge-err";
    else if (variant === "info") cls += " cpamp-badge-info wb-badge-info";
    else cls += " wb-badge-muted";
    span.className = cls;
    span.textContent = text;
    return span;
  }

  function pad2(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function formatDateUTC(date) {
    if (!date || isNaN(date.getTime())) return "—";
    return date.getUTCFullYear() + "-" +
      pad2(date.getUTCMonth() + 1) + "-" +
      pad2(date.getUTCDate()) + " " +
      pad2(date.getUTCHours()) + ":" +
      pad2(date.getUTCMinutes()) + " UTC";
  }

  function formatRFC3339UTC(raw) {
    if (typeof raw !== "string" || !raw) return "—";
    var d = new Date(raw);
    return formatDateUTC(d);
  }

  function formatUnixUTC(ts) {
    if (typeof ts !== "number" || !isFinite(ts) || ts <= 0) return "—";
    return formatDateUTC(new Date(ts * 1000));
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
    if (s === "succeeded" || s === "checked_in" || s === "already_checked_in" || s === "refreshed" || s === "reported" || s === "ok") {
      return "ok";
    }
    if (s === "failed" || s === "auth_failed" || s === "auto_disabled" || s === "disabled") {
      return "err";
    }
    if (s === "cancelled" || s === "skipped_rate_limited") {
      return "warn";
    }
    return "muted";
  }

  function outcomeLabel(status) {
    var s = typeof status === "string" ? status.trim().toLowerCase() : "";
    if (!s) return "—";
    var key = "outcome." + s;
    var translated = t(key);
    return translated === key ? status : translated;
  }

  function taskLabel(task) {
    var key = "task." + task;
    var translated = t(key);
    return translated === key ? task : translated;
  }

  function triggerLabel(trigger) {
    var key = "trigger." + trigger;
    var translated = t(key);
    return translated === key ? trigger : translated;
  }

  function postResize(force) {
    if (!IS_EMBEDDED || !HOST_ORIGIN) return;
    if (!hostContext || typeof hostContext.channelToken !== "string" || !hostContext.channelToken) return;
    var bodyH = document.body ? Math.max(document.body.scrollHeight, Math.ceil(document.body.getBoundingClientRect().height)) : 0;
    var measured = bodyH > 0 ? Math.ceil(bodyH) : (root ? Math.ceil(root.scrollHeight) : 120);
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

  function scheduleResize(force) {
    if (resizeTimer !== null) {
      clearTimeout(resizeTimer);
      resizeTimer = null;
    }
    if (typeof window.requestAnimationFrame === "function") {
      window.requestAnimationFrame(function () {
        postResize(force);
      });
    } else {
      resizeTimer = setTimeout(function () {
        resizeTimer = null;
        postResize(force);
      }, 16);
    }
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
    if (typeof payload.tab === "string" && payload.tab) {
      msg.tab = payload.tab;
    }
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

    var titleEl = document.getElementById("wb-account-title");
    var subEl = document.getElementById("wb-account-subtitle");
    var badgesEl = document.getElementById("wb-header-badges");
    var providerEl = document.getElementById("wb-val-provider");
    var uidEl = document.getElementById("wb-val-uid");
    var expiryEl = document.getElementById("wb-val-expiry");
    var failBoxEl = document.getElementById("wb-fail-box");
    var failValEl = document.getElementById("wb-val-failures");
    var disabledReasonEl = document.getElementById("wb-disabled-reason");
    var runtimeNoticeEl = document.getElementById("wb-runtime-notice");

    clearChildren(badgesEl);

    var acctRegion = inferRegion(snapAcct, hostAcct);
    var provider = (snapAcct && snapAcct.provider) || (hostAcct && hostAcct.provider) || (acctRegion === "global" ? "workbuddy-global" : (acctRegion === "cn" ? "workbuddy-cn" : "—"));
    var label = (snapAcct && snapAcct.label) ||
      (hostAcct && (hostAcct.accountLabel || baseName(hostAcct.fileName) || hostAcct.authIndex)) ||
      t("title.waiting");
    var isDisabled = snapAcct ? !!snapAcct.disabled : !!(hostAcct && hostAcct.disabled);
    var isExpired = false;
    if (snapAcct && typeof snapAcct.expires_at === "number" && snapAcct.expires_at > 0) {
      isExpired = (snapAcct.expires_at * 1000) < Date.now();
    }

    titleEl.textContent = label;
    if (!hostAcct) {
      subEl.textContent = t("subtitle.waiting");
    } else if (isRuntimeOnly) {
      subEl.textContent = t("subtitle.runtime");
    } else if (!snapAcct) {
      subEl.textContent = t("subtitle.unmatched");
    } else {
      subEl.textContent = snapAcct.file_name || snapAcct.auth_index || provider;
    }

    if (acctRegion === "cn") {
      badgesEl.appendChild(makeBadge(t("region.cn"), "info"));
    } else if (acctRegion === "global") {
      badgesEl.appendChild(makeBadge(t("region.global"), "info"));
    }

    if (hostAcct || snapAcct) {
      if (isRuntimeOnly) {
        badgesEl.appendChild(makeBadge(t("status.runtimeOnly"), "warn"));
      }
      if (isDisabled) {
        badgesEl.appendChild(makeBadge(t("status.disabled"), "muted"));
      } else if (isExpired) {
        badgesEl.appendChild(makeBadge(t("status.expired"), "err"));
      } else if (hostAcct && typeof hostAcct.status === "string" && hostAcct.status.trim() && !snapAcct) {
        var stLower = hostAcct.status.trim().toLowerCase();
        var stVar = (stLower === "active" || stLower === "ok" || stLower === "ready") ? "ok" :
          ((stLower === "error" || stLower === "expired" || stLower === "failed") ? "err" : "muted");
        badgesEl.appendChild(makeBadge(hostAcct.status.trim(), stVar));
      } else {
        badgesEl.appendChild(makeBadge(t("status.active"), "ok"));
      }
      if (snapAcct && snapAcct.skip_tasks) {
        badgesEl.appendChild(makeBadge(t("status.skipTasks"), "warn"));
      }
    }

    providerEl.textContent = provider || "—";
    uidEl.textContent = (snapAcct && snapAcct.masked_uid) ? snapAcct.masked_uid : "—";
    expiryEl.textContent = snapAcct ? formatUnixUTC(snapAcct.expires_at) : "—";

    var failures = (snapAcct && typeof snapAcct.consecutive_auth_failures === "number") ? snapAcct.consecutive_auth_failures : 0;
    if (failures > 0) {
      failBoxEl.hidden = false;
      failValEl.textContent = String(failures);
    } else {
      failBoxEl.hidden = true;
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
      runtimeNoticeEl.textContent = t("subtitle.runtime");
    } else {
      runtimeNoticeEl.hidden = true;
      runtimeNoticeEl.textContent = "";
    }

    // Action buttons state.
    var btnRefresh = document.getElementById("wb-btn-refresh");
    var btnQuota = document.getElementById("wb-btn-quota");
    var btnModels = document.getElementById("wb-btn-models");
    var btnReauth = document.getElementById("wb-btn-reauth");

    btnRefresh.disabled = !hasActionChannel;
    btnQuota.disabled = !hasActionChannel;
    btnModels.disabled = !hasActionChannel;
    if (isRuntimeOnly) {
      btnReauth.hidden = true;
      btnReauth.disabled = true;
    } else {
      btnReauth.hidden = false;
      btnReauth.disabled = !hasActionChannel;
    }

    // Credits & Quota Snapshot.
    var remEl = document.getElementById("wb-credits-remaining");
    var totEl = document.getElementById("wb-credits-total");
    var pkgEl = document.getElementById("wb-active-packages");
    var updEl = document.getElementById("wb-balance-updated");
    var creditsNoteEl = document.getElementById("wb-credits-note");

    if (snapAcct && (typeof snapAcct.credits_remaining === "number" || typeof snapAcct.credits_total === "number")) {
      remEl.textContent = formatCredits(snapAcct.credits_remaining);
      totEl.textContent = formatCredits(snapAcct.credits_total);
      pkgEl.textContent = String(typeof snapAcct.active_packages === "number" ? snapAcct.active_packages : 0);
      updEl.textContent = snapAcct.balance_updated_at ? (t("credits.updatedPrefix") + ": " + formatRFC3339UTC(snapAcct.balance_updated_at)) : "—";
      creditsNoteEl.hidden = true;
      creditsNoteEl.textContent = "";
    } else {
      remEl.textContent = "—";
      totEl.textContent = "—";
      pkgEl.textContent = "—";
      updEl.textContent = "—";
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

    // Scheduler badge.
    var schedBadge = document.getElementById("wb-scheduler-badge");
    if (WB_SNAPSHOT && WB_SNAPSHOT.scheduler_running) {
      schedBadge.className = "cpamp-badge wb-badge cpamp-badge-success wb-badge-ok";
      schedBadge.textContent = t("scheduler.running");
    } else if (WB_SNAPSHOT && WB_SNAPSHOT.scheduler_enabled) {
      schedBadge.className = "cpamp-badge wb-badge cpamp-badge-warning wb-badge-warn";
      schedBadge.textContent = t("scheduler.idle");
    } else {
      schedBadge.className = "cpamp-badge wb-badge wb-badge-muted";
      schedBadge.textContent = t("scheduler.disabled");
    }

    // Upcoming scheduled tasks.
    var schedList = document.getElementById("wb-schedule-list");
    clearChildren(schedList);
    var nextRuns = (WB_SNAPSHOT && WB_SNAPSHOT.next_runs && typeof WB_SNAPSHOT.next_runs === "object") ? WB_SNAPSHOT.next_runs : {};
    var taskOrder = ["checkin", "keepalive", "activity", "travel"];
    var extraKeys = Object.keys(nextRuns);
    for (var ek = 0; ek < extraKeys.length; ek++) {
      if (taskOrder.indexOf(extraKeys[ek]) === -1) {
        taskOrder.push(extraKeys[ek]);
      }
    }
    var isGlobal = acctRegion === "global";
    var skipTasks = !!(snapAcct && snapAcct.skip_tasks);

    for (var ti = 0; ti < taskOrder.length; ti++) {
      var taskName = taskOrder[ti];
      var nextIso = nextRuns[taskName];
      var row = document.createElement("div");
      row.className = "wb-row";

      var left = document.createElement("div");
      left.className = "wb-row-left";
      var nameSpan = document.createElement("span");
      nameSpan.textContent = taskLabel(taskName);
      var codeSpan = document.createElement("span");
      codeSpan.className = "mono wb-section-sub";
      codeSpan.textContent = taskName;
      left.appendChild(nameSpan);
      left.appendChild(codeSpan);

      var right = document.createElement("div");
      right.className = "wb-row-right";
      var timeSpan = document.createElement("span");
      timeSpan.className = "mono wb-section-sub";
      timeSpan.textContent = nextIso ? formatRFC3339UTC(nextIso) : "—";
      right.appendChild(timeSpan);

      if (taskName === "travel" && isGlobal) {
        right.appendChild(makeBadge(t("sched.cnOnlySkipped"), "muted"));
      } else if (isDisabled) {
        right.appendChild(makeBadge(t("sched.accountDisabled"), "muted"));
      } else if (isRuntimeOnly) {
        right.appendChild(makeBadge(t("sched.runtimeOnly"), "muted"));
      } else if (skipTasks && taskName !== "keepalive") {
        right.appendChild(makeBadge(t("sched.optOut"), "muted"));
      } else if (taskName === "checkin" && isGlobal) {
        right.appendChild(makeBadge(t("sched.globalBalanceOnly"), "info"));
      } else if (nextIso) {
        right.appendChild(makeBadge(t("sched.scheduled"), "info"));
      } else {
        right.appendChild(makeBadge(t("sched.idle"), "muted"));
      }

      row.appendChild(left);
      row.appendChild(right);
      schedList.appendChild(row);
    }

    // Recent outcomes filtered for this account.
    var historyList = document.getElementById("wb-history-list");
    var historyEmpty = document.getElementById("wb-history-empty");
    clearChildren(historyList);

    var targetIdx = (snapAcct && snapAcct.auth_index) || (hostAcct && hostAcct.authIndex) || "";
    var targetLabel = (snapAcct && snapAcct.label) || (hostAcct && hostAcct.accountLabel) || "";
    var historyRuns = (WB_SNAPSHOT && Array.isArray(WB_SNAPSHOT.history)) ? WB_SNAPSHOT.history : [];
    var matchedCount = 0;

    if (hostAcct || snapAcct) {
      for (var hi = 0; hi < historyRuns.length && matchedCount < 12; hi++) {
        var run = historyRuns[hi];
        if (!run || !Array.isArray(run.results)) continue;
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
          var hRow = document.createElement("div");
          hRow.className = "wb-row";

          var hLeft = document.createElement("div");
          hLeft.className = "wb-row-left";
          var hTask = document.createElement("span");
          hTask.textContent = taskLabel(run.task || "");
          var hTrigger = document.createElement("span");
          hTrigger.className = "mono wb-section-sub";
          hTrigger.textContent = triggerLabel(run.trigger || "");
          hLeft.appendChild(hTask);
          hLeft.appendChild(hTrigger);

          var hRight = document.createElement("div");
          hRight.className = "wb-row-right";
          var hTime = document.createElement("span");
          hTime.className = "mono wb-section-sub";
          hTime.textContent = formatRFC3339UTC(run.finished_at || run.started_at);
          hRight.appendChild(hTime);
          hRight.appendChild(makeBadge(outcomeLabel(res.status), outcomeVariant(res.status)));

          hRow.appendChild(hLeft);
          hRow.appendChild(hRight);

          var detailMsg = res.message || run.error || "";
          if (detailMsg) {
            var hMsg = document.createElement("div");
            hMsg.className = "wb-row-msg";
            hMsg.textContent = detailMsg;
            hRow.appendChild(hMsg);
          }
          historyList.appendChild(hRow);
        }
      }
    }
    historyEmpty.hidden = matchedCount > 0;
  }

  // Action button listeners.
  document.getElementById("wb-btn-refresh").addEventListener("click", function () {
    postDrawerAction({ action: "refresh-account" });
  });
  document.getElementById("wb-btn-quota").addEventListener("click", function () {
    postDrawerAction({ action: "open-tab", tab: "quota" });
  });
  document.getElementById("wb-btn-models").addEventListener("click", function () {
    postDrawerAction({ action: "open-tab", tab: "models" });
  });
  document.getElementById("wb-btn-reauth").addEventListener("click", function () {
    if (hostContext && hostContext.account && hostContext.account.runtimeOnly === true) return;
    postDrawerAction({ action: "start-reauth" });
  });

  // Initialize locale from SSR lang or browser preferences.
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
      if (data.dir === "rtl" || data.dir === "ltr") {
        applyDir(data.dir);
      }
      if (data.visualEffects === "reduced" || data.reducedVisualEffects === true) {
        applyVisualEffects("reduced");
      } else if (data.visualEffects === "normal" || data.reducedVisualEffects === false) {
        applyVisualEffects("normal");
      }
      applyVariables(data.variables);
      if (typeof data.locale === "string" || typeof data.language === "string") {
        var nextLang = normLocale(data.locale || data.language);
        if (nextLang) currentLang = nextLang;
      }
      root.setAttribute("data-cpamp-plugin-host", "true");
      render();
      revealPage();
      scheduleResize(true);
      return;
    }

    if (data.type === "cpamp:plugin-theme" && data.version === 1) {
      applyTheme(data.theme);
      if (data.themeAttribute === "dark" || data.themeAttribute === "white") {
        root.setAttribute("data-theme-attr", data.themeAttribute);
      }
      if (data.hostAttribute === "data-cpamp-plugin-host") {
        root.setAttribute("data-cpamp-plugin-host", "true");
      }
      if (data.visualEffects === "reduced" || data.reducedVisualEffects === true) {
        applyVisualEffects("reduced");
      } else if (data.visualEffects === "normal" || data.reducedVisualEffects === false) {
        applyVisualEffects("normal");
      }
      applyVariables(data.variables);
      if (typeof data.locale === "string" || typeof data.language === "string") {
        var themeLang = normLocale(data.locale || data.language);
        if (themeLang) {
          currentLang = themeLang;
          render();
        }
      }
      revealPage();
      scheduleResize(false);
      return;
    }

    if (data.type === "cpamp:plugin-locale" && data.version === 1) {
      applyDir(data.dir === "rtl" ? "rtl" : "ltr");
      if (typeof data.locale === "string" || typeof data.language === "string") {
        var updatedLang = normLocale(data.locale || data.language);
        if (updatedLang) {
          currentLang = updatedLang;
        }
      }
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
