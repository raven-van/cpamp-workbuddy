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
	PluginID            string                 `json:"plugin_id"`
	Version             string                 `json:"version,omitempty"`
	GeneratedAt         string                 `json:"generated_at"`
	SchedulerEnabled    bool                   `json:"scheduler_enabled"`
	SchedulerRunning    bool                   `json:"scheduler_running"`
	ExperimentalEnabled bool                   `json:"experimental_enabled"`
	Accounts            []accountTabAccount    `json:"accounts"`
	NextRuns            map[string]string      `json:"next_runs"`
	History             []accountTabHistoryRun `json:"history"`
}

type accountTabAccount struct {
	AuthIndex               string            `json:"auth_index"`
	FileName                string            `json:"file_name"`
	Provider                string            `json:"provider"`
	Region                  string            `json:"region"`
	MaskedUID               string            `json:"masked_uid"`
	Label                   string            `json:"label"`
	Disabled                bool              `json:"disabled"`
	DisabledReason          string            `json:"disabled_reason,omitempty"`
	DisabledBy              string            `json:"disabled_by,omitempty"`
	IsEnterprise            bool              `json:"is_enterprise,omitempty"`
	SkipTasks               bool              `json:"skip_tasks,omitempty"`
	ExpiresAt               int64             `json:"expires_at,omitempty"`
	LastRefreshAt           int64             `json:"last_refresh_at,omitempty"`
	ConsecutiveAuthFailures int               `json:"consecutive_auth_failures,omitempty"`
	CreditsRemaining        *float64          `json:"credits_remaining,omitempty"`
	CreditsTotal            *float64          `json:"credits_total,omitempty"`
	ActivePackages          int               `json:"active_packages,omitempty"`
	BalanceUpdatedAt        string            `json:"balance_updated_at,omitempty"`
	ExpiringSoon            float64           `json:"expiring_soon,omitempty"`
	EarliestExpiry          string            `json:"earliest_expiry,omitempty"`
	Unlimited               bool              `json:"unlimited,omitempty"`
	LastTaskAt              map[string]string `json:"last_task_at,omitempty"`
	LastTaskStatus          map[string]string `json:"last_task_status,omitempty"`
	Growth                  *accountTabGrowth `json:"growth,omitempty"`
}

// accountTabGrowth mirrors AccountGrowthView with RFC3339 timestamps. It is
// emitted only for CN accounts.
type accountTabGrowth struct {
	CheckedInToday bool     `json:"checked_in_today,omitempty"`
	CheckedInDate  string   `json:"checked_in_date,omitempty"`
	StreakDays     *int     `json:"streak_days,omitempty"`
	MakeupCards    *int     `json:"makeup_cards,omitempty"`
	RewardSummary  string   `json:"reward_summary,omitempty"`
	TravelStatus   string   `json:"travel_status,omitempty"`
	TravelReward   *float64 `json:"travel_reward,omitempty"`
	TravelLocation string   `json:"travel_location,omitempty"`
	UpdatedAt      string   `json:"updated_at,omitempty"`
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

	locale, explicit := resolveStatusLocale(req)
	snap := h.buildAccountTabSnapshot(ctx)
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
			DisabledBy:              a.DisabledBy,
			IsEnterprise:            a.IsEnterprise,
			SkipTasks:               a.SkipTasks,
			ExpiresAt:               a.ExpiresAt,
			LastRefreshAt:           a.LastRefreshAt,
			ConsecutiveAuthFailures: a.ConsecutiveAuthFailures,
			ActivePackages:          a.ActivePackages,
			Unlimited:               a.Unlimited,
		}
		if a.CreditsRemaining != nil && !math.IsNaN(*a.CreditsRemaining) && !math.IsInf(*a.CreditsRemaining, 0) {
			v := *a.CreditsRemaining
			rec.CreditsRemaining = &v
		}
		if a.CreditsTotal != nil && !math.IsNaN(*a.CreditsTotal) && !math.IsInf(*a.CreditsTotal, 0) {
			v := *a.CreditsTotal
			rec.CreditsTotal = &v
		}
		if !math.IsNaN(a.ExpiringSoon) && !math.IsInf(a.ExpiringSoon, 0) && a.ExpiringSoon > 0 {
			rec.ExpiringSoon = a.ExpiringSoon
		}
		if a.EarliestExpiry != nil && !a.EarliestExpiry.IsZero() {
			rec.EarliestExpiry = a.EarliestExpiry.UTC().Format(time.RFC3339)
		}
		if a.BalanceUpdatedAt != nil && !a.BalanceUpdatedAt.IsZero() {
			rec.BalanceUpdatedAt = a.BalanceUpdatedAt.UTC().Format(time.RFC3339)
		}
		if len(a.LastTaskAt) > 0 {
			rec.LastTaskAt = make(map[string]string, len(a.LastTaskAt))
			for task, at := range a.LastTaskAt {
				name := strings.TrimSpace(task)
				if name == "" || at.IsZero() {
					continue
				}
				rec.LastTaskAt[name] = at.UTC().Format(time.RFC3339)
			}
			if len(rec.LastTaskAt) == 0 {
				rec.LastTaskAt = nil
			}
		}
		if len(a.LastTaskStatus) > 0 {
			rec.LastTaskStatus = make(map[string]string, len(a.LastTaskStatus))
			for task, st := range a.LastTaskStatus {
				name := strings.TrimSpace(task)
				if name == "" {
					continue
				}
				rec.LastTaskStatus[name] = st
			}
			if len(rec.LastTaskStatus) == 0 {
				rec.LastTaskStatus = nil
			}
		}
		// Growth is strictly CN-only; Global accounts never emit it.
		if reg != string(region.RegionGlobal) && a.Growth != nil {
			rec.Growth = sanitizeAccountTabGrowth(a.Growth)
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
		PluginID:            pluginID,
		Version:             version,
		GeneratedAt:         now.UTC().Format(time.RFC3339),
		SchedulerEnabled:    status.SchedulerEnabled,
		SchedulerRunning:    status.SchedulerRunning,
		ExperimentalEnabled: status.ExperimentalEnabled,
		Accounts:            sanitizedAccounts,
		NextRuns:            nextRuns,
		History:             sanitizedHistory,
	}
}

func sanitizeAccountTabGrowth(g *AccountGrowthView) *accountTabGrowth {
	if g == nil {
		return nil
	}
	out := &accountTabGrowth{
		CheckedInToday: g.CheckedInToday,
		CheckedInDate:  g.CheckedInDate,
		RewardSummary:  g.RewardSummary,
		TravelStatus:   g.TravelStatus,
		TravelLocation: g.TravelLocation,
	}
	if g.StreakDays != nil {
		v := *g.StreakDays
		out.StreakDays = &v
	}
	if g.MakeupCards != nil {
		v := *g.MakeupCards
		out.MakeupCards = &v
	}
	if g.TravelReward != nil && !math.IsNaN(*g.TravelReward) && !math.IsInf(*g.TravelReward, 0) {
		v := *g.TravelReward
		out.TravelReward = &v
	}
	if g.UpdatedAt != nil && !g.UpdatedAt.IsZero() {
		out.UpdatedAt = g.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return out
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
  @layer cpamp-fallback, cpamp-base;
  @layer cpamp-fallback {
    .cpamp-page {
      display: flex;
      flex-direction: column;
      min-width: 0;
      padding: 0;
      background: transparent;
      color: var(--text-primary, var(--app-text-primary));
    }
    .cpamp-page.wb-drawer {
      gap: 12px;
    }
    .cpamp-drawer-section {
      display: block;
      min-width: 0;
      padding: 12px 14px;
      border: 1px solid var(--border-color, var(--app-border));
      border-radius: var(--app-radius-md, 12px);
      background: var(--app-surface-strong, rgba(255, 255, 255, 0.98));
      box-shadow: none;
    }
    .cpamp-drawer-kv {
      display: grid;
      grid-template-columns: 124px minmax(0, 1fr);
      align-items: baseline;
      gap: 4px 12px;
      min-width: 0;
      padding: 6px 0;
      border-bottom: 1px solid var(--border-color, var(--app-border));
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
  }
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
  .wb-drawer {
    max-width: 720px;
    margin: 0 auto;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  html[data-cpamp-plugin-host] .wb-drawer,
  html.wb-embedded .wb-drawer {
    max-width: none;
    padding: 0;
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
  .wb-kv-val-inline {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 6px;
  }
  .wb-kv-hint {
    color: var(--text-secondary, var(--app-text-muted));
    font-size: 11px;
    font-weight: 400;
  }
  .wb-expiry-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 6px 10px;
    border-color: var(--warn-fg, var(--app-border-strong));
    background: var(--warn-bg);
    color: var(--warn-fg);
  }
  .wb-expiry-text {
    font-size: 12px;
    font-weight: 500;
    line-height: 1.45;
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
  .wb-notice-muted {
    color: var(--text-secondary, var(--app-text-muted));
  }
  .wb-inline-note {
    margin-top: 6px;
    font-size: 11px;
    color: var(--text-secondary, var(--app-text-muted));
  }
  .wb-toggle-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 4px 12px;
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border-color, var(--app-border));
  }
  .wb-toggle-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }
  .wb-toggle-label {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-primary, var(--app-text-primary));
  }
  .wb-toggle-hint {
    font-size: 11px;
    color: var(--text-secondary, var(--app-text-muted));
  }
  .wb-switch {
    appearance: none;
    -webkit-appearance: none;
    position: relative;
    flex: none;
    width: 34px;
    height: 20px;
    margin: 0;
    border-radius: 999px;
    border: 1px solid var(--app-border-strong, var(--border-color));
    background: var(--muted-bg);
    cursor: pointer;
    transition: background-color 0.14s ease, border-color 0.14s ease;
  }
  .wb-switch::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    background: var(--text-primary, var(--app-text-primary));
    transition: transform 0.14s ease;
  }
  .wb-switch:checked {
    background: var(--accent-color);
    border-color: var(--accent-color);
  }
  .wb-switch:checked::after {
    transform: translateX(14px);
    background: #ffffff;
  }
  .wb-switch:focus-visible {
    outline: 2px solid var(--accent-color);
    outline-offset: 2px;
  }
  .wb-switch:disabled {
    opacity: 0.48;
    cursor: not-allowed;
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
  .wb-cell-stack {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .wb-dot-line {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }
  .wb-dot {
    display: inline-block;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--muted-fg);
    flex: none;
  }
  .wb-dot-ok { background: var(--ok-fg); }
  .wb-dot-warn { background: var(--warn-fg); }
  .wb-dot-err { background: var(--err-fg); }
  .wb-history-empty {
    padding: 4px 0;
    font-size: 12px;
    color: var(--text-secondary, var(--app-text-muted));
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
  <section class="cpamp-drawer-section wb-expiry-banner" id="wb-expiring-banner" hidden>
    <span class="wb-expiry-text" id="wb-expiring-text"></span>
    <button type="button" class="cpamp-btn cpamp-btn-secondary cpamp-btn-sm" id="wb-btn-quota" disabled data-i18n="action.viewQuota">View Quota</button>
  </section>

  <section class="cpamp-drawer-section" aria-labelledby="wb-account-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-account-heading" data-i18n="section.account">Account &amp; Session</h2>
      <button type="button" class="cpamp-btn cpamp-btn-secondary cpamp-btn-sm" id="wb-btn-reauth" disabled data-i18n="action.reauth">Re-authenticate</button>
    </div>
    <div class="wb-kv-list" id="wb-account-kv"></div>
    <div class="wb-inline-note" id="wb-runtime-notice" hidden></div>
    <div class="wb-toggle-row">
      <div class="wb-toggle-text">
        <span class="wb-toggle-label" data-i18n="skip.label">Skip Auto Maintenance</span>
        <span class="wb-toggle-hint" data-i18n="skip.hint">When on, scheduled check-in, activity and travel are skipped; keepalive and inference still run.</span>
      </div>
      <input type="checkbox" class="wb-switch" id="wb-skip-toggle" role="switch" aria-label="Skip Auto Maintenance" disabled>
    </div>
  </section>

  <section class="cpamp-drawer-section" id="wb-growth-section" aria-labelledby="wb-growth-heading" hidden>
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-growth-heading" data-i18n="section.growth">Growth &amp; Buddy Travel</h2>
    </div>
    <div class="wb-notice wb-notice-muted" id="wb-growth-enterprise" hidden data-i18n="growth.enterprise">Enterprise accounts do not have personal daily check-in or buddy travel.</div>
    <div class="wb-kv-list" id="wb-growth-kv"></div>
  </section>

  <section class="cpamp-drawer-section" aria-labelledby="wb-schedule-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-schedule-heading" data-i18n="section.maintenance">Maintenance Tasks</h2>
      <span class="cpamp-badge cpamp-badge-info" id="wb-scheduler-badge"></span>
    </div>
    <div class="wb-table-wrap">
      <table class="cpamp-table">
        <thead>
          <tr>
            <th data-i18n="col.task">Task</th>
            <th data-i18n="col.lastRun">Last Run</th>
            <th data-i18n="col.nextRun">Next Run</th>
            <th data-i18n="col.status">Status</th>
            <th data-i18n="col.action">Action</th>
          </tr>
        </thead>
        <tbody id="wb-schedule-body"></tbody>
      </table>
    </div>
  </section>

  <section class="cpamp-drawer-section" aria-labelledby="wb-history-heading">
    <div class="wb-section-head">
      <h2 class="wb-section-title" id="wb-history-heading" data-i18n="section.history">Recent Runs</h2>
      <span class="cpamp-badge" id="wb-history-count" hidden></span>
    </div>
    <div class="wb-table-wrap" id="wb-history-wrap" hidden>
      <table class="cpamp-table">
        <thead>
          <tr>
            <th data-i18n="col.task">Task</th>
            <th data-i18n="col.trigger">Trigger</th>
            <th data-i18n="col.outcome">Outcome</th>
            <th data-i18n="col.time">Time</th>
          </tr>
        </thead>
        <tbody id="wb-history-body"></tbody>
      </table>
    </div>
    <div class="wb-history-empty" id="wb-history-empty" hidden data-i18n="empty.history">No recent task outcomes recorded for this account.</div>
  </section>
</main>
<script>
var WB_SNAPSHOT = {{.SnapshotJS}};
if (typeof window !== "undefined") { window.WB_SNAPSHOT = WB_SNAPSHOT; }
(function () {
  var root = document.documentElement;
  var IS_EMBEDDED = !!(window.parent && window.parent !== window);
  var HOST_ORIGIN = (window.location && window.location.origin && window.location.origin !== "null") ? window.location.origin : "";
  var revealed = false;
  var currentLang = "en";
  var hostContext = null;
  var lastPostedHeight = 0;
  var resizeTimer = null;
  var pendingSkipAuth = "";
  var runningTask = null;
  var runningTaskAuth = "";
  var pluginRoutesReady = false;
  var pluginRouteMap = {};
  var hostHasRequestCap = false;
  var pendingBridgeRequests = {};
  var bridgeRequestSeq = 0;
  var BRIDGE_REQUEST_TIMEOUT_MS = 35000;

  var I18N = {
    "en": {
      "doc.title": "WorkBuddy Account",
      "section.account": "Account & Session",
      "section.growth": "Growth & Buddy Travel",
      "section.maintenance": "Maintenance Tasks",
      "section.history": "Recent Runs",
      "field.uid": "Masked UID",
      "field.accountType": "Account Type",
      "field.expiry": "Token Expiry",
      "field.lastRefreshed": "Last Refreshed",
      "field.authFailures": "Auth Failures",
      "field.disabledStatus": "Disabled Status",
      "field.disabledReason": "Disabled reason",
      "accountType.personal": "Personal",
      "accountType.enterprise": "Enterprise",
      "expiry.expired": "Expired",
      "expiry.daysLeft": "{n}d left",
      "expiry.hoursLeft": "{n}h left",
      "expiry.minutesLeft": "{n}m left",
      "disabled.manual": "Manually disabled",
      "disabled.auto": "Auto-disabled (1h recovery probe)",
      "disabled.autoHint": "Auto-disabled (1h recovery probe)",
      "action.reauth": "Re-authenticate",
      "action.viewQuota": "View Quota",
      "action.runNow": "Run Now",
      "action.runCheckin": "Run Check-in",
      "action.syncBalance": "Sync Balance",
      "action.refreshToken": "Refresh Token",
      "action.reportActivity": "Report Activity",
      "action.buddyTravel": "Buddy Travel",
      "action.runExperimental": "Run Experimental",
      "action.running": "Running...",
      "runtime.notice": "Runtime-only session; not persisted as a local auth file.",
      "banner.expiring": "{n} credits expiring within 7d (earliest {date})",
      "banner.expiringNoDate": "{n} credits expiring within 7d",
      "skip.label": "Skip Auto Maintenance",
      "skip.hint": "When on, scheduled check-in, activity and travel are skipped; keepalive and inference still run.",
      "skip.disabledTooltip": "Unavailable for runtime-only, disabled, or bridge-less sessions.",
      "skip.savedOn": "Auto maintenance tasks are now skipped.",
      "skip.savedOff": "Auto maintenance tasks are resumed.",
      "skip.failed": "Failed to update skip setting.",
      "growth.enterprise": "Enterprise accounts do not have personal daily check-in or buddy travel.",
      "growth.checkin": "Daily Check-in",
      "growth.streak": "Streak",
      "growth.travel": "Buddy Travel",
      "growth.rewards": "Activity Rewards",
      "growth.checkedIn": "Checked in today",
      "growth.notCheckedIn": "Not checked in",
      "growth.notSynced": "Not synced",
      "growth.streakDays": "{n} days",
      "growth.streakDaysOne": "1 day",
      "growth.makeupCards": "makeup cards {n}",
      "growth.travel.traveling": "Traveling",
      "growth.travel.claimed": "Claimed +{n} credits",
      "growth.travel.claimedNoAmount": "Claimed",
      "growth.travel.adopted": "Adopted",
      "growth.travel.departed": "Departed",
      "growth.travel.no_active_buddy": "No buddy",
      "growth.travel.idle": "Idle",
      "growth.travel.travelingPlain": "Traveling",
      "growth.travel.unknown": "—",
      "growth.location": "Location {n}",
      "scheduler.running": "Scheduler running",
      "scheduler.idle": "Scheduler idle",
      "scheduler.disabled": "Scheduler disabled",
      "col.task": "Task",
      "col.lastRun": "Last Run",
      "col.nextRun": "Next Run",
      "col.status": "Status",
      "col.action": "Action",
      "col.trigger": "Trigger",
      "col.outcome": "Outcome",
      "col.time": "Time",
      "sched.scheduled": "Scheduled",
      "sched.idle": "Idle",
      "sched.globalBalanceOnly": "Balance only",
      "sched.accountDisabled": "Skipped (disabled)",
      "sched.runtimeOnly": "Skipped (runtime only)",
      "sched.optOut": "Skipped (opt-out)",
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
      "time.tomorrow": "Tomorrow",
      "toast.task.ok": "{task}: {result}",
      "toast.task.warn": "{task}: {result}",
      "toast.task.err": "{task} failed: {message}",
      "toast.task.noResult": "{task} finished.",
      "toast.unknownError": "Request failed.",
      "count.runs": "{n}",
      "growth.unknown": "—",
      "status.succeeded": "Succeeded",
      "status.checked_in": "Checked in",
      "status.already_checked_in": "Already checked in",
      "status.refreshed": "Refreshed",
      "status.reported": "Reported",
      "status.skipped": "Skipped",
      "status.skipped_global": "Skipped (Global)",
      "status.skipped_disabled": "Skipped (disabled)",
      "status.skipped_tasks_disabled": "Skipped (opt-out)",
      "status.skipped_not_due": "Not due",
      "status.skipped_rate_limited": "Rate limited",
      "status.failed": "Failed",
      "status.auth_failed": "Auth failed",
      "status.auto_disabled": "Auto-disabled",
      "status.recovered_auto_disabled": "Recovered",
      "status.adopted": "Adopted",
      "status.claimed": "Claimed",
      "status.departed": "Departed",
      "status.idle": "Idle",
      "status.completed": "Completed",
      "status.skipped_traveling": "Traveling",
      "status.skipped_no_active_buddy": "No active buddy",
      "status.skipped_first_buddy_precondition": "Precondition not met",
      "status.skipped_disabled_probe_failed": "Probe failed",
      "status.skipped_disabled_probe_cooldown": "Probe cooldown",
      "status.ok": "OK"
    },
    "zh-CN": {
      "doc.title": "WorkBuddy 账号",
      "section.account": "账号与会话",
      "section.growth": "成长与伙伴漫游",
      "section.maintenance": "维护任务",
      "section.history": "近期执行记录",
      "field.uid": "脱敏 UID",
      "field.accountType": "账号类型",
      "field.expiry": "令牌过期时间",
      "field.lastRefreshed": "最近续期",
      "field.authFailures": "连续认证失败",
      "field.disabledStatus": "停用状态",
      "field.disabledReason": "禁用原因",
      "accountType.personal": "个人账号",
      "accountType.enterprise": "企业账号",
      "expiry.expired": "已过期",
      "expiry.daysLeft": "剩余 {n} 天",
      "expiry.hoursLeft": "剩余 {n} 小时",
      "expiry.minutesLeft": "剩余 {n} 分钟",
      "disabled.manual": "手动停用",
      "disabled.auto": "自动停用（1h 恢复探针中）",
      "disabled.autoHint": "自动停用（1h 恢复探针中）",
      "action.reauth": "重新授权",
      "action.viewQuota": "查看额度",
      "action.runNow": "立即执行",
      "action.runCheckin": "立即签到",
      "action.syncBalance": "立即同步余额",
      "action.refreshToken": "立即续期",
      "action.reportActivity": "立即上报活跃",
      "action.buddyTravel": "立即漫游",
      "action.runExperimental": "立即执行实验",
      "action.running": "执行中...",
      "runtime.notice": "仅运行时会话，未作为本地凭据文件持久化。",
      "banner.expiring": "7 天内有 {n} 积分即将到期（最早 {date}）",
      "banner.expiringNoDate": "7 天内有 {n} 积分即将到期",
      "skip.label": "跳过自动维护任务",
      "skip.hint": "开启后跳过签到、活跃与漫游，保留令牌保活与正常推理",
      "skip.disabledTooltip": "仅运行时、已停用或未接入宿主桥接时不可操作。",
      "skip.savedOn": "已开启跳过自动维护任务。",
      "skip.savedOff": "已恢复自动维护任务。",
      "skip.failed": "更新跳过设置失败。",
      "growth.enterprise": "企业账号不适用个人每日签到与伙伴漫游。",
      "growth.checkin": "每日签到",
      "growth.streak": "连续登录",
      "growth.travel": "伙伴漫游",
      "growth.rewards": "活动领奖",
      "growth.checkedIn": "今日已签",
      "growth.notCheckedIn": "今日未签",
      "growth.notSynced": "待同步",
      "growth.streakDays": "{n} 天",
      "growth.streakDaysOne": "1 天",
      "growth.makeupCards": "补签卡 {n}",
      "growth.travel.traveling": "漫游中",
      "growth.travel.claimed": "已领奖 +{n} 积分",
      "growth.travel.claimedNoAmount": "已领奖",
      "growth.travel.adopted": "已领养",
      "growth.travel.departed": "已出发",
      "growth.travel.no_active_buddy": "未领养",
      "growth.travel.idle": "空闲",
      "growth.travel.travelingPlain": "漫游中",
      "growth.travel.unknown": "—",
      "growth.location": "位置 {n}",
      "scheduler.running": "调度器运行中",
      "scheduler.idle": "调度器空闲",
      "scheduler.disabled": "调度器已停用",
      "col.task": "任务",
      "col.lastRun": "上次执行",
      "col.nextRun": "下次排期",
      "col.status": "状态",
      "col.action": "操作",
      "col.trigger": "触发方式",
      "col.outcome": "结果",
      "col.time": "时间",
      "sched.scheduled": "已排期",
      "sched.idle": "空闲",
      "sched.globalBalanceOnly": "仅同步余额",
      "sched.accountDisabled": "已跳过（账号禁用）",
      "sched.runtimeOnly": "已跳过（仅运行时）",
      "sched.optOut": "已跳过（配置关闭）",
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
      "time.tomorrow": "明天",
      "toast.task.ok": "{task}：{result}",
      "toast.task.warn": "{task}：{result}",
      "toast.task.err": "{task} 失败：{message}",
      "toast.task.noResult": "{task} 已完成。",
      "toast.unknownError": "请求失败。",
      "count.runs": "{n}",
      "growth.unknown": "—",
      "status.succeeded": "成功",
      "status.checked_in": "已签到",
      "status.already_checked_in": "今日已签到",
      "status.refreshed": "已刷新",
      "status.reported": "已上报",
      "status.skipped": "已跳过",
      "status.skipped_global": "国际版跳过",
      "status.skipped_disabled": "禁用跳过",
      "status.skipped_tasks_disabled": "已关闭任务",
      "status.skipped_not_due": "未到期",
      "status.skipped_rate_limited": "已限流跳过",
      "status.failed": "失败",
      "status.auth_failed": "鉴权失败",
      "status.auto_disabled": "已自动禁用",
      "status.recovered_auto_disabled": "已恢复",
      "status.adopted": "已领养",
      "status.claimed": "已领取",
      "status.departed": "已出发",
      "status.idle": "空闲",
      "status.completed": "已完成",
      "status.skipped_traveling": "漫游中",
      "status.skipped_no_active_buddy": "无活跃伙伴",
      "status.skipped_first_buddy_precondition": "前置条件未满足",
      "status.skipped_disabled_probe_failed": "探测失败",
      "status.skipped_disabled_probe_cooldown": "探测冷却中",
      "status.ok": "正常"
    },
    "zh-TW": {
      "doc.title": "WorkBuddy 帳號",
      "section.account": "帳號與工作階段",
      "section.growth": "成長與夥伴漫遊",
      "section.maintenance": "維護任務",
      "section.history": "近期執行紀錄",
      "field.uid": "遮罩 UID",
      "field.accountType": "帳號類型",
      "field.expiry": "權杖到期時間",
      "field.lastRefreshed": "最近續期",
      "field.authFailures": "連續驗證失敗",
      "field.disabledStatus": "停用狀態",
      "field.disabledReason": "停用原因",
      "accountType.personal": "個人帳號",
      "accountType.enterprise": "企業帳號",
      "expiry.expired": "已過期",
      "expiry.daysLeft": "剩餘 {n} 天",
      "expiry.hoursLeft": "剩餘 {n} 小時",
      "expiry.minutesLeft": "剩餘 {n} 分鐘",
      "disabled.manual": "手動停用",
      "disabled.auto": "自動停用（1h 恢復探測中）",
      "disabled.autoHint": "自動停用（1h 恢復探測中）",
      "action.reauth": "重新授權",
      "action.viewQuota": "查看額度",
      "action.runNow": "立即執行",
      "action.runCheckin": "立即簽到",
      "action.syncBalance": "立即同步餘額",
      "action.refreshToken": "立即續期",
      "action.reportActivity": "立即上報活躍",
      "action.buddyTravel": "立即漫遊",
      "action.runExperimental": "立即執行實驗",
      "action.running": "執行中...",
      "runtime.notice": "僅執行階段工作階段，未以本機憑證檔持久化。",
      "banner.expiring": "7 天內有 {n} 積分即將到期（最早 {date}）",
      "banner.expiringNoDate": "7 天內有 {n} 積分即將到期",
      "skip.label": "略過自動維護任務",
      "skip.hint": "開啟後略過簽到、活躍與漫遊，保留權杖保活與正常推論",
      "skip.disabledTooltip": "僅執行階段、已停用或未連接主機橋接時無法操作。",
      "skip.savedOn": "已開啟略過自動維護任務。",
      "skip.savedOff": "已恢復自動維護任務。",
      "skip.failed": "更新略過設定失敗。",
      "growth.enterprise": "企業帳號不適用個人每日簽到與夥伴漫遊。",
      "growth.checkin": "每日簽到",
      "growth.streak": "連續登入",
      "growth.travel": "夥伴漫遊",
      "growth.rewards": "活動領獎",
      "growth.checkedIn": "今日已簽",
      "growth.notCheckedIn": "今日未簽",
      "growth.notSynced": "待同步",
      "growth.streakDays": "{n} 天",
      "growth.streakDaysOne": "1 天",
      "growth.makeupCards": "補簽卡 {n}",
      "growth.travel.traveling": "漫遊中",
      "growth.travel.claimed": "已領獎 +{n} 積分",
      "growth.travel.claimedNoAmount": "已領獎",
      "growth.travel.adopted": "已領養",
      "growth.travel.departed": "已出發",
      "growth.travel.no_active_buddy": "未領養",
      "growth.travel.idle": "閒置",
      "growth.travel.travelingPlain": "漫遊中",
      "growth.travel.unknown": "—",
      "growth.location": "位置 {n}",
      "scheduler.running": "排程器執行中",
      "scheduler.idle": "排程器閒置",
      "scheduler.disabled": "排程器已停用",
      "col.task": "任務",
      "col.lastRun": "上次執行",
      "col.nextRun": "下次排程",
      "col.status": "狀態",
      "col.action": "操作",
      "col.trigger": "觸發方式",
      "col.outcome": "結果",
      "col.time": "時間",
      "sched.scheduled": "已排程",
      "sched.idle": "閒置",
      "sched.globalBalanceOnly": "僅同步餘額",
      "sched.accountDisabled": "已略過（帳號停用）",
      "sched.runtimeOnly": "已略過（僅執行階段）",
      "sched.optOut": "已略過（設定關閉）",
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
      "time.tomorrow": "明天",
      "toast.task.ok": "{task}：{result}",
      "toast.task.warn": "{task}：{result}",
      "toast.task.err": "{task} 失敗：{message}",
      "toast.task.noResult": "{task} 已完成。",
      "toast.unknownError": "請求失敗。",
      "count.runs": "{n}",
      "growth.unknown": "—",
      "status.succeeded": "成功",
      "status.checked_in": "已簽到",
      "status.already_checked_in": "今日已簽到",
      "status.refreshed": "已重新整理",
      "status.reported": "已回報",
      "status.skipped": "已略過",
      "status.skipped_global": "國際版略過",
      "status.skipped_disabled": "停用略過",
      "status.skipped_tasks_disabled": "已關閉任務",
      "status.skipped_not_due": "尚未到期",
      "status.skipped_rate_limited": "限流略過",
      "status.failed": "失敗",
      "status.auth_failed": "驗證失敗",
      "status.auto_disabled": "已自動停用",
      "status.recovered_auto_disabled": "已恢復",
      "status.adopted": "已領養",
      "status.claimed": "已領取",
      "status.departed": "已出發",
      "status.idle": "閒置",
      "status.completed": "已完成",
      "status.skipped_traveling": "漫遊中",
      "status.skipped_no_active_buddy": "無活躍夥伴",
      "status.skipped_first_buddy_precondition": "前置條件未滿足",
      "status.skipped_disabled_probe_failed": "探測失敗",
      "status.skipped_disabled_probe_cooldown": "探測冷卻中",
      "status.ok": "正常"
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

  function tpl(key, vars) {
    var s = t(key);
    if (!vars) return s;
    var keys = Object.keys(vars);
    for (var i = 0; i < keys.length; i++) {
      s = s.split("{" + keys[i] + "}").join(String(vars[keys[i]]));
    }
    return s;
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

  function makeRow(labelKey) {
    var row = document.createElement("div");
    row.className = "cpamp-drawer-kv";
    var label = document.createElement("span");
    label.className = "wb-kv-label";
    label.textContent = t(labelKey);
    var val = document.createElement("span");
    val.className = "wb-kv-val";
    row.appendChild(label);
    row.appendChild(val);
    return { row: row, val: val };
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

  function formatLocalDate(date) {
    if (!date || isNaN(date.getTime())) return "—";
    return date.getFullYear() + "-" + pad2(date.getMonth() + 1) + "-" + pad2(date.getDate());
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

  function formatNextRun(raw) {
    var d = parseRFC3339(raw);
    if (!d) return { text: "—", title: "" };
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
    return { text: text, title: formatLocalTitle(d, raw) };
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

  function taskStatusLabel(status) {
    var s = typeof status === "string" ? status.trim().toLowerCase() : "";
    if (!s) return "—";
    if (s === "already_checked_in" && currentLang !== "en") return outcomeLabel(s);
    var key = "status." + s;
    var translated = t(key);
    return translated === key ? outcomeLabel(s) : translated;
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

  function taskActionLabel(task, isGlobal) {
    var s = normTask(task);
    if (s === "checkin") return isGlobal ? t("action.syncBalance") : t("action.runCheckin");
    if (s === "keepalive") return t("action.refreshToken");
    if (s === "activity") return t("action.reportActivity");
    if (s === "travel") return t("action.buddyTravel");
    if (s === "experimental") return t("action.runExperimental");
    return t("action.runNow");
  }

  function triggerLabel(trigger) {
    var s = typeof trigger === "string" ? trigger.trim().toLowerCase() : "";
    if (s === "schedule" || s === "scheduled") return t("trigger.schedule");
    if (s === "manual" || s === "manual_account") return t("trigger.manual");
    return t("trigger.other");
  }

  function pluginID() {
    if (WB_SNAPSHOT && typeof WB_SNAPSHOT.plugin_id === "string" && WB_SNAPSHOT.plugin_id) {
      return WB_SNAPSHOT.plugin_id;
    }
    return "workbuddy";
  }

  // CPAMP v2 canonical management route prefix: "/v0/management".
  var MGMT_PREFIX = "/v" + "0/" + "management/";

  function normalizeDeclaredRoutePath(raw) {
    var s = (typeof raw === "string") ? raw.trim() : "";
    if (!s) return "";
    while (s.charAt(0) === "/") s = s.slice(1);
    var bare = MGMT_PREFIX.slice(1);
    if (s.indexOf(bare) === 0) s = s.slice(bare.length);
    if (!s) return "";
    return MGMT_PREFIX + s;
  }

  function declaredRoutePath(rest) {
    return MGMT_PREFIX + pluginID() + rest;
  }

  function safePluginHost() {
    try {
      return (window.parent && window.parent !== window) ? (window.parent.__CPAMP_PLUGIN_HOST__ || null) : null;
    } catch (e) {
      return null;
    }
  }

  function detectPluginBridge() {
    pluginRoutesReady = false;
    pluginRouteMap = {};
    hostHasRequestCap = false;
    if (!IS_EMBEDDED) return false;
    var bridge = safePluginHost();
    var ctx = null;
    // Prefer the bridge context pushed in cpamp:plugin-host-context (the
    // real CPAMP v2 contract delivers it as data.bridge); fall back to a
    // live host bridge call when the parent exposes one.
    if (hostContext && hostContext.bridge && typeof hostContext.bridge === "object") {
      ctx = hostContext.bridge;
    } else if (bridge && typeof bridge.getBridgeContext === "function") {
      try {
        ctx = bridge.getBridgeContext(window);
      } catch (e) {
        ctx = null;
      }
    }
    var caps = (ctx && ctx.capabilities) || (bridge && bridge.capabilities);
    var hasCap = false;
    var hasRequestCap = false;
    if (Array.isArray(caps)) {
      for (var i = 0; i < caps.length; i++) {
        if (caps[i] === "plugin-routes") hasCap = true;
        else if (caps[i] === "host-request") hasRequestCap = true;
      }
    }
    hostHasRequestCap = hasRequestCap;
    var hasDirectRequest = !!(bridge && typeof bridge.request === "function");
    var hasTransport = hasDirectRequest || (hasRequestCap && !!HOST_ORIGIN && !!hostContext && typeof hostContext.channelToken === "string" && hostContext.channelToken.length > 0);
    if (!hasCap || !hasTransport) {
      return false;
    }
    var routes = (ctx && (ctx.managementRoutes || ctx.routes)) || (bridge && (bridge.managementRoutes || bridge.routes));
    // Route descriptors are either plain path strings (method-agnostic) or
    // {method, path} objects (exact method + fullPath matching).
    var map = {};
    if (Array.isArray(routes)) {
      for (var k = 0; k < routes.length; k++) {
        var item = routes[k];
        if (typeof item === "string" && item) {
          var norm = normalizeDeclaredRoutePath(item);
          if (norm) map["* " + norm] = true;
        } else if (item && typeof item === "object" && typeof item.path === "string" && item.path) {
          var method = (typeof item.method === "string" && item.method) ? item.method.trim().toUpperCase() : "";
          var normPath = normalizeDeclaredRoutePath(item.path);
          if (normPath) map[(method || "*") + " " + normPath] = true;
        }
      }
    }
    if (Object.keys(map).length > 0) {
      pluginRouteMap = map;
      pluginRoutesReady = routeDeclared("GET", declaredRoutePath("/account/snapshot")) &&
        routeDeclared("POST", declaredRoutePath("/account/skip-tasks")) &&
        routeDeclared("POST", declaredRoutePath("/account/task"));
    }
    return pluginRoutesReady;
  }

  function routeDeclared(method, fullPath) {
    var keys = Object.keys(pluginRouteMap);
    if (keys.length === 0) return false;
    var m = String(method || "").toUpperCase();
    var target = normalizeDeclaredRoutePath(fullPath);
    return !!(pluginRouteMap["* " + target] || pluginRouteMap[m + " " + target]);
  }

  function resolveAuthIndex(acct, hostAcct) {
    return (acct && acct.auth_index) || (hostAcct && hostAcct.authIndex) || "";
  }

  function isAccountActive(acct, hostAcct, isRuntimeOnly, isDisabled) {
    return !!(IS_EMBEDDED && hostContext && hostContext.channelToken && !isRuntimeOnly && !isDisabled && resolveAuthIndex(acct, hostAcct));
  }

  function unwrapBridgeResponse(resp) {
    if (resp === null || typeof resp !== "object") {
      return resp;
    }
    if (typeof resp.ok !== "boolean") {
      // Already-unwrapped plain payload (mock / legacy bridge).
      return resp;
    }
    var parsedBody;
    if (typeof resp.body === "string") {
      var trimmed = resp.body.trim();
      if (trimmed) {
        try {
          parsedBody = JSON.parse(trimmed);
        } catch (e) {
          parsedBody = undefined;
        }
      }
    }
    if (!resp.ok) {
      var errText = (parsedBody && (parsedBody.error || parsedBody.message)) || resp.errorCode || resp.statusText || ("HTTP " + resp.status);
      if (typeof errText !== "string") errText = String(errText);
      throw new Error(errText);
    }
    return parsedBody !== undefined ? parsedBody : resp;
  }

  function sendHostRequest(reqPayload) {
    return new Promise(function (resolve, reject) {
      if (!IS_EMBEDDED || !HOST_ORIGIN) {
        reject(new Error("plugin host unavailable"));
        return;
      }
      if (!hostContext || typeof hostContext.channelToken !== "string" || !hostContext.channelToken) {
        reject(new Error("plugin channel token unavailable"));
        return;
      }
      bridgeRequestSeq += 1;
      var requestId = "wb-" + bridgeRequestSeq + "-" + Date.now();
      var entry = { resolve: resolve, reject: reject, token: hostContext.channelToken, timer: null };
      entry.timer = setTimeout(function () {
        if (!pendingBridgeRequests[requestId]) return;
        delete pendingBridgeRequests[requestId];
        reject(new Error("plugin request timed out"));
      }, BRIDGE_REQUEST_TIMEOUT_MS);
      pendingBridgeRequests[requestId] = entry;
      try {
        window.parent.postMessage({
          type: "cpamp:plugin-request",
          version: 1,
          requestId: requestId,
          channelToken: hostContext.channelToken,
          request: reqPayload
        }, HOST_ORIGIN);
      } catch (e) {
        delete pendingBridgeRequests[requestId];
        if (entry.timer !== null) clearTimeout(entry.timer);
        reject(e);
      }
    });
  }

  function callPluginRoute(method, path, body) {
    if (!pluginRoutesReady) {
      return Promise.reject(new Error("plugin routes unavailable"));
    }
    var bridge = safePluginHost();
    var hasDirectRequest = !!(bridge && typeof bridge.request === "function");
    if (!hasDirectRequest && !hostHasRequestCap) {
      return Promise.reject(new Error("plugin bridge unavailable"));
    }
    var fullPath = declaredRoutePath(path);
    if (!routeDeclared(method, fullPath)) {
      return Promise.reject(new Error("route not declared: " + fullPath));
    }
    var reqPayload = {
      target: "route",
      method: String(method || "").toUpperCase(),
      path: fullPath
    };
    if (body !== undefined) {
      reqPayload.headers = { "Content-Type": "application/json" };
      reqPayload.body = JSON.stringify(body);
    }
    var raw;
    try {
      if (hasDirectRequest) {
        raw = Promise.resolve(bridge.request(window, reqPayload));
      } else {
        raw = sendHostRequest(reqPayload);
      }
    } catch (err) {
      return Promise.reject(err);
    }
    return raw.then(function (resp) {
      return unwrapBridgeResponse(resp);
    });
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

  function postDrawerAction(payload, opts) {
    if (!IS_EMBEDDED || !HOST_ORIGIN) return;
    if (!hostContext || typeof hostContext.channelToken !== "string" || !hostContext.channelToken) return;
    if (!payload || typeof payload !== "object" || typeof payload.action !== "string" || !payload.action) return;
    var hasSelection = !!(hostContext.account && typeof hostContext.account.selectionKey === "string" && hostContext.account.selectionKey);
    var optionalSelection = !!(opts && opts.optionalSelection);
    if (!hasSelection && !optionalSelection) return;
    if (payload.action === "start-reauth" && hostContext.account && hostContext.account.runtimeOnly === true) return;

    var msg = {
      type: "cpamp:plugin-action",
      channelToken: hostContext.channelToken,
      action: payload.action
    };
    if (hasSelection) msg.selectionKey = hostContext.account.selectionKey;
    var keys = Object.keys(payload);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      if (k === "action") continue;
      msg[k] = payload[k];
    }
    try {
      window.parent.postMessage(msg, HOST_ORIGIN);
    } catch (e) {}
  }

  function notifyToast(tone, message) {
    if (!message) return;
    postDrawerAction({ action: "notify", tone: tone, message: message });
  }

  function setSnapshot(next) {
    if (!next || typeof next !== "object") return;
    WB_SNAPSHOT = next;
    if (typeof window !== "undefined") {
      window.WB_SNAPSHOT = next;
    }
    render();
    scheduleResize(true);
  }

  function accountActionErrorText(err) {
    if (err && typeof err.message === "string" && err.message) {
      return err.message;
    }
    if (err && typeof err.error === "string" && err.error) {
      return err.error;
    }
    return t("toast.unknownError");
  }

  function runResults(run) {
    if (!run || typeof run !== "object") return [];
    if (Array.isArray(run.results)) return run.results;
    if (Array.isArray(run.account_results)) return run.account_results;
    return [];
  }

  function firstResultStatus(run) {
    var results = runResults(run);
    if (results.length > 0 && results[0] && typeof results[0].status === "string") {
      return results[0].status;
    }
    return "";
  }

  function runResultSummary(run) {
    var status = firstResultStatus(run);
    return status ? taskStatusLabel(status) : "";
  }

  function describeError(err) {
    if (err && typeof err === "object") {
      if (typeof err.error === "string" && err.error) return err.error;
      if (typeof err.message === "string" && err.message) return err.message;
    }
    if (typeof err === "string" && err) return err;
    return t("toast.unknownError");
  }

  function buildAccountKV(acct, hostAcct, isRuntimeOnly, isGlobal) {
    var kv = document.getElementById("wb-account-kv");
    clearChildren(kv);
    if (!kv) return;

    var uidRow = makeRow("field.uid");
    uidRow.val.className = "wb-kv-val mono";
    uidRow.val.textContent = (acct && acct.masked_uid) ? acct.masked_uid : "—";
    kv.appendChild(uidRow.row);

    var typeRow = makeRow("field.accountType");
    typeRow.val.textContent = (acct && acct.is_enterprise) ? t("accountType.enterprise") : t("accountType.personal");
    kv.appendChild(typeRow.row);

    var expiryRow = makeRow("field.expiry");
    var expiryWrap = document.createElement("span");
    expiryWrap.className = "wb-kv-val-inline";
    var expiresAt = (acct && typeof acct.expires_at === "number" && isFinite(acct.expires_at) && acct.expires_at > 0) ? acct.expires_at : 0;
    if (expiresAt > 0) {
      var expDate = new Date(expiresAt * 1000);
      var nowMs = Date.now();
      var expSpan = document.createElement("span");
      expSpan.className = "mono";
      setUnixTime(expSpan, expiresAt, false);
      expiryWrap.appendChild(expSpan);
      var diffMs = expDate.getTime() - nowMs;
      if (diffMs <= 0) {
        expiryWrap.appendChild(makeBadge(t("expiry.expired"), "err"));
      } else {
        var hint = document.createElement("span");
        hint.className = "wb-kv-hint";
        if (diffMs >= 86400000) {
          hint.textContent = tpl("expiry.daysLeft", { n: Math.floor(diffMs / 86400000) });
        } else if (diffMs >= 3600000) {
          hint.textContent = tpl("expiry.hoursLeft", { n: Math.floor(diffMs / 3600000) });
        } else {
          hint.textContent = tpl("expiry.minutesLeft", { n: Math.max(1, Math.floor(diffMs / 60000)) });
        }
        expiryWrap.appendChild(hint);
      }
    } else {
      expiryWrap.textContent = "—";
    }
    expiryRow.val.appendChild(expiryWrap);
    kv.appendChild(expiryRow.row);

    var refreshRow = makeRow("field.lastRefreshed");
    var refreshVal = document.createElement("span");
    refreshVal.className = "mono";
    setUnixTime(refreshVal, acct ? acct.last_refresh_at : 0, false);
    refreshRow.val.appendChild(refreshVal);
    kv.appendChild(refreshRow.row);

    var failures = (acct && typeof acct.consecutive_auth_failures === "number") ? acct.consecutive_auth_failures : 0;
    if (failures > 0) {
      var failRow = makeRow("field.authFailures");
      failRow.val.appendChild(makeBadge(String(failures), "warn"));
      kv.appendChild(failRow.row);
    }

    var isDisabled = acct ? !!acct.disabled : !!(hostAcct && hostAcct.disabled);
    if (isDisabled) {
      var disRow = makeRow("field.disabledStatus");
      var autoDisabled = !!(acct && acct.disabled_by === "scheduler_auth");
      var disText = autoDisabled ? t("disabled.auto") : t("disabled.manual");
      var disWrap = document.createElement("span");
      disWrap.className = "wb-kv-val-inline";
      disWrap.appendChild(makeBadge(disText, autoDisabled ? "warn" : "err"));
      var reason = (acct && acct.disabled_reason) ? acct.disabled_reason : "";
      if (reason) {
        var reasonEl = document.createElement("span");
        reasonEl.className = "wb-kv-hint";
        reasonEl.textContent = t("field.disabledReason") + ": " + reason;
        disWrap.appendChild(reasonEl);
      }
      disRow.val.appendChild(disWrap);
      kv.appendChild(disRow.row);
    }

    var runtimeNoticeEl = document.getElementById("wb-runtime-notice");
    if (isRuntimeOnly) {
      runtimeNoticeEl.hidden = false;
      runtimeNoticeEl.textContent = t("runtime.notice");
    } else {
      runtimeNoticeEl.hidden = true;
      runtimeNoticeEl.textContent = "";
    }
  }

  function renderGrowth(acct, isGlobal) {
    var section = document.getElementById("wb-growth-section");
    var enterpriseEl = document.getElementById("wb-growth-enterprise");
    var kv = document.getElementById("wb-growth-kv");
    clearChildren(kv);
    if (isGlobal) {
      section.hidden = true;
      enterpriseEl.hidden = true;
      return;
    }
    section.hidden = false;
    var isEnterprise = !!(acct && acct.is_enterprise);
    enterpriseEl.hidden = !isEnterprise;
    if (isEnterprise) {
      return;
    }
    var g = (acct && acct.growth && typeof acct.growth === "object") ? acct.growth : null;

    var checkinRow = makeRow("growth.checkin");
    var checkinWrap = document.createElement("span");
    checkinWrap.className = "wb-kv-val-inline";
    if (g) {
      if (g.checked_in_today) {
        checkinWrap.appendChild(makeBadge(t("growth.checkedIn"), "ok"));
      } else if (g.checked_in_date) {
        checkinWrap.appendChild(makeBadge(t("growth.notCheckedIn"), "muted"));
      } else {
        checkinWrap.appendChild(makeBadge(t("growth.notSynced"), "muted"));
      }
    } else {
      checkinWrap.appendChild(makeBadge(t("growth.notSynced"), "muted"));
    }
    checkinRow.val.appendChild(checkinWrap);
    kv.appendChild(checkinRow.row);

    var streakRow = makeRow("growth.streak");
    var streakWrap = document.createElement("span");
    streakWrap.className = "wb-kv-val-inline";
    var hasStreak = !!(g && typeof g.streak_days === "number" && isFinite(g.streak_days));
    var hasMakeup = !!(g && typeof g.makeup_cards === "number" && isFinite(g.makeup_cards));
    if (hasStreak || hasMakeup) {
      if (hasStreak) {
        var sd = g.streak_days;
        var streakText = (sd === 1) ? t("growth.streakDaysOne") : tpl("growth.streakDays", { n: sd });
        var streakEl = document.createElement("span");
        streakEl.textContent = streakText;
        streakWrap.appendChild(streakEl);
      }
      if (hasMakeup) {
        var mk = document.createElement("span");
        mk.className = "wb-kv-hint";
        mk.textContent = tpl("growth.makeupCards", { n: g.makeup_cards });
        streakWrap.appendChild(mk);
      }
    } else {
      streakWrap.textContent = "—";
    }
    streakRow.val.appendChild(streakWrap);
    kv.appendChild(streakRow.row);

    var travelRow = makeRow("growth.travel");
    var travelWrap = document.createElement("span");
    travelWrap.className = "wb-kv-val-inline";
    var travelStatus = g && typeof g.travel_status === "string" ? g.travel_status.trim().toLowerCase() : "";
    if (!travelStatus) {
      travelWrap.appendChild(makeBadge("—", "muted"));
    } else {
      var variant = "muted";
      var text = "—";
      if (travelStatus === "traveling") { variant = "info"; text = t("growth.travel.traveling"); }
      else if (travelStatus === "claimed") {
        variant = "ok";
        if (g && typeof g.travel_reward === "number" && isFinite(g.travel_reward) && g.travel_reward > 0) {
          text = tpl("growth.travel.claimed", { n: formatCredits(g.travel_reward) });
        } else {
          text = t("growth.travel.claimedNoAmount");
        }
      }
      else if (travelStatus === "adopted") { variant = "ok"; text = t("growth.travel.adopted"); }
      else if (travelStatus === "departed") { variant = "ok"; text = t("growth.travel.departed"); }
      else if (travelStatus === "no_active_buddy") { variant = "muted"; text = t("growth.travel.no_active_buddy"); }
      else if (travelStatus === "idle") { variant = "muted"; text = t("growth.travel.idle"); }
      else { text = t("growth.travel.unknown"); }
      travelWrap.appendChild(makeBadge(text, variant));
      if (g && typeof g.travel_location === "string" && g.travel_location) {
        var loc = document.createElement("span");
        loc.className = "wb-kv-hint";
        loc.textContent = tpl("growth.location", { n: g.travel_location });
        travelWrap.appendChild(loc);
      }
    }
    travelRow.val.appendChild(travelWrap);
    kv.appendChild(travelRow.row);

    if (g && typeof g.reward_summary === "string" && g.reward_summary) {
      var rewardRow = makeRow("growth.rewards");
      rewardRow.val.textContent = g.reward_summary;
      kv.appendChild(rewardRow.row);
    }
  }

  function lastRunStatusVariant(status) {
    var s = typeof status === "string" ? status.toLowerCase() : "";
    if (!s) return "muted";
    if (outcomeVariant(s) === "ok") return "ok";
    if (outcomeVariant(s) === "err") return "err";
    if (outcomeVariant(s) === "warn") return "warn";
    if (s.indexOf("skipped") === 0) return "muted";
    return "info";
  }

  function renderSchedule(acct, hostAcct, isGlobal, isRuntimeOnly, isDisabled, skipTasks, bridge) {
    var currentAuth = resolveAuthIndex(acct, hostAcct);
    var scheduleBody = document.getElementById("wb-schedule-body");
    clearChildren(scheduleBody);

    var nextRuns = (WB_SNAPSHOT && WB_SNAPSHOT.next_runs && typeof WB_SNAPSHOT.next_runs === "object") ? WB_SNAPSHOT.next_runs : {};
    var canonicalNextRuns = {};
    var taskOrder = ["checkin", "keepalive", "activity"];
    var nextRunKeys = Object.keys(nextRuns);
    for (var nk = 0; nk < nextRunKeys.length; nk++) {
      var rawKey = nextRunKeys[nk];
      var normalizedKey = normTask(rawKey);
      if (!normalizedKey) continue;
      if (!Object.prototype.hasOwnProperty.call(canonicalNextRuns, normalizedKey)) {
        canonicalNextRuns[normalizedKey] = nextRuns[rawKey];
      }
    }
    var experimentalEnabled = !!(WB_SNAPSHOT && WB_SNAPSHOT.experimental_enabled);
    var hasExperimentalNext = Object.prototype.hasOwnProperty.call(canonicalNextRuns, "experimental");
    if (!isGlobal) {
      taskOrder.push("travel");
      if (experimentalEnabled || hasExperimentalNext) {
        taskOrder.push("experimental");
      }
    }
    for (var extra = 0; extra < nextRunKeys.length; extra++) {
      var ek = normTask(nextRunKeys[extra]);
      if (!ek || taskOrder.indexOf(ek) !== -1 || (isGlobal && taskHiddenForGlobal(ek))) continue;
      if (ek === "experimental" && !experimentalEnabled && !hasExperimentalNext) continue;
      taskOrder.push(ek);
    }

    var lastTaskAt = (acct && acct.last_task_at && typeof acct.last_task_at === "object") ? acct.last_task_at : {};
    var lastTaskStatus = (acct && acct.last_task_status && typeof acct.last_task_status === "object") ? acct.last_task_status : {};

    for (var ti = 0; ti < taskOrder.length; ti++) {
      var taskName = taskOrder[ti];
      if (isGlobal && taskHiddenForGlobal(taskName)) continue;
      var nextIso = canonicalNextRuns[taskName];
      var taskSkipped = isDisabled || isRuntimeOnly || (skipTasks && taskName !== "keepalive");

      var tr = document.createElement("tr");
      var tdTask = document.createElement("td");
      tdTask.textContent = taskLabel(taskName, isGlobal);

      var tdLast = document.createElement("td");
      var lastAtRaw = lastTaskAt[taskName];
      var lastAt = parseRFC3339(lastAtRaw);
      if (lastAt) {
        var stack = document.createElement("span");
        stack.className = "wb-cell-stack";
        var timeEl = document.createElement("span");
        timeEl.className = "mono";
        setRFC3339Time(timeEl, lastAtRaw, false);
        stack.appendChild(timeEl);
        var statusText = lastTaskStatus[taskName];
        if (statusText) {
          var dotLine = document.createElement("span");
          dotLine.className = "wb-dot-line";
          var dot = document.createElement("span");
          var dv = lastRunStatusVariant(statusText);
          dot.className = "wb-dot" + (dv === "ok" ? " wb-dot-ok" : dv === "err" ? " wb-dot-err" : dv === "warn" ? " wb-dot-warn" : "");
          var statusLabel = document.createElement("span");
          statusLabel.className = "wb-cell-note";
          statusLabel.textContent = taskStatusLabel(statusText);
          dotLine.appendChild(dot);
          dotLine.appendChild(statusLabel);
          stack.appendChild(dotLine);
        }
        tdLast.appendChild(stack);
      } else {
        tdLast.textContent = "—";
      }

      var tdNext = document.createElement("td");
      tdNext.className = "mono";
      if (taskSkipped || !nextIso) {
        tdNext.textContent = "—";
        tdNext.removeAttribute("title");
      } else {
        var nextInfo = formatNextRun(nextIso);
        tdNext.textContent = nextInfo.text;
        if (nextInfo.title) tdNext.setAttribute("title", nextInfo.title);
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

      var tdAction = document.createElement("td");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cpamp-btn cpamp-btn-secondary cpamp-btn-sm wb-task-run";
      btn.setAttribute("data-task", taskName);
      var isRunningThis = runningTask === taskName && runningTaskAuth === currentAuth;
      var anyRunning = !!runningTask;
      var canRun = pluginRoutesReady && isAccountActive(acct, hostAcct, isRuntimeOnly, isDisabled) && !(skipTasks && taskName !== "keepalive") && !anyRunning;
      btn.disabled = !canRun;
      btn.textContent = isRunningThis ? t("action.running") : taskActionLabel(taskName, isGlobal);
      (function (name) {
        btn.addEventListener("click", function () {
          runAccountTask(name, isGlobal);
        });
      })(taskName);
      tdAction.appendChild(btn);

      tr.appendChild(tdTask);
      tr.appendChild(tdLast);
      tr.appendChild(tdNext);
      tr.appendChild(tdStatus);
      tr.appendChild(tdAction);
      scheduleBody.appendChild(tr);
    }
  }

  function runAccountTask(taskName, isGlobal) {
    if (runningTask) return;
    var hostAcct = (hostContext && hostContext.account && typeof hostContext.account === "object") ? hostContext.account : null;
    var snapAcct = matchSnapshotAccount(hostAcct);
    var authIndex = (snapAcct && snapAcct.auth_index) || (hostAcct && hostAcct.authIndex) || "";
    if (!authIndex) {
      notifyToast("error", t("toast.unknownError"));
      return;
    }
    var startSelectionKey = (hostContext && hostContext.account && hostContext.account.selectionKey) || "";
    runningTask = taskName;
    runningTaskAuth = authIndex;
    try {
      render();
    } catch (e) {
      runningTask = null;
      runningTaskAuth = "";
      notifyToast("error", tpl("toast.task.err", { task: taskLabel(taskName, isGlobal), message: describeError(e) }));
      return;
    }
    function finishTask() {
      runningTask = null;
      runningTaskAuth = "";
    }
    callPluginRoute("POST", "/account/task", { auth_index: authIndex, task: taskName }).then(function (resp) {
      finishTask();
      if (resp && resp.snapshot) {
        setSnapshot(resp.snapshot);
      } else {
        render();
        callPluginRoute("GET", "/account/snapshot").then(function (fresh) {
          if (fresh) setSnapshot(fresh);
        }).catch(function () {});
      }
      var run = resp && resp.run ? resp.run : null;
      var summary = runResultSummary(run);
      var label = taskLabel(taskName, isGlobal);
      var firstStatus = firstResultStatus(run);
      var statusVariant = outcomeVariant(firstStatus);
      var hasFailure = run && typeof run.failed === "number" && run.failed > 0 && !(run.succeeded > 0);
      var hasSkip = run && typeof run.skipped === "number" && run.skipped > 0 && !(run.succeeded > 0);
      if (summary) {
        var level = (hasFailure || statusVariant === "err") ? "error"
          : (hasSkip || statusVariant === "warn") ? "warning" : "success";
        var key = level === "error" ? "toast.task.err" : (level === "warning" ? "toast.task.warn" : "toast.task.ok");
        if (key === "toast.task.err") {
          var failMsg = "";
          var results = runResults(run);
          if (results.length > 0 && results[0] && typeof results[0].message === "string") failMsg = results[0].message;
          var errText = (run && typeof run.error === "string" && run.error) ? run.error : (failMsg || summary);
          notifyToast(level, tpl(key, { task: label, message: errText }));
        } else {
          notifyToast(level, tpl(key, { task: label, result: summary }));
        }
      } else {
        notifyToast("success", tpl("toast.task.noResult", { task: label }));
      }
      var sameAccount = !!(hostContext && hostContext.account && hostContext.account.selectionKey === startSelectionKey);
      if (sameAccount && (taskName === "checkin" || taskName === "keepalive" || taskName === "travel")) {
        postDrawerAction({ action: "refresh-account" });
      }
      scheduleResize(true);
    }).catch(function (err) {
      finishTask();
      render();
      notifyToast("error", tpl("toast.task.err", { task: taskLabel(taskName, isGlobal), message: describeError(err) }));
      scheduleResize(true);
    });
  }

  function renderHistory(acct, hostAcct, isGlobal, acctRegion) {
    var historyBody = document.getElementById("wb-history-body");
    var historyWrap = document.getElementById("wb-history-wrap");
    var historyEmpty = document.getElementById("wb-history-empty");
    var historyCount = document.getElementById("wb-history-count");
    clearChildren(historyBody);

    var targetIdx = (acct && acct.auth_index) || (hostAcct && hostAcct.authIndex) || "";
    var targetLabel = (acct && acct.label) || (hostAcct && hostAcct.accountLabel) || "";
    var historyRuns = (WB_SNAPSHOT && Array.isArray(WB_SNAPSHOT.history)) ? WB_SNAPSHOT.history : [];
    var matchedCount = 0;

    if (hostAcct || acct) {
      for (var hi = 0; hi < historyRuns.length && matchedCount < 8; hi++) {
        var run = historyRuns[hi];
        if (!run) continue;
        var runTask = normTask(run.task);
        if (isGlobal && taskHiddenForGlobal(runTask)) continue;
        if (!Array.isArray(run.results)) continue;
        for (var ri = 0; ri < run.results.length && matchedCount < 8; ri++) {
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
          var detailMsg = res.message || "";
          if (!detailMsg && res.reward_credit) {
            detailMsg = "+" + formatCredits(Number(res.reward_credit)) + " credits";
          }
          if (!detailMsg) detailMsg = run.error || "";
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
    if (matchedCount > 0) {
      historyCount.hidden = false;
      historyCount.textContent = tpl("count.runs", { n: matchedCount });
    } else {
      historyCount.hidden = true;
      historyCount.textContent = "";
    }
  }

  function renderBanner(acct, isGlobal, bridge) {
    var banner = document.getElementById("wb-expiring-banner");
    var textEl = document.getElementById("wb-expiring-text");
    var btn = document.getElementById("wb-btn-quota");
    var unlimited = !!(acct && acct.unlimited);
    var expiringSoon = (acct && typeof acct.expiring_soon === "number" && isFinite(acct.expiring_soon)) ? acct.expiring_soon : 0;
    if (!acct || unlimited || expiringSoon <= 0) {
      banner.hidden = true;
      textEl.textContent = "";
      btn.disabled = true;
      return;
    }
    banner.hidden = false;
    var dateRaw = acct.earliest_expiry;
    var dateObj = parseRFC3339(dateRaw);
    var dateText = dateObj ? formatLocalDate(dateObj) : "";
    if (dateText) {
      textEl.textContent = tpl("banner.expiring", { n: formatCredits(expiringSoon), date: dateText });
    } else {
      textEl.textContent = tpl("banner.expiringNoDate", { n: formatCredits(expiringSoon) });
    }
    var hasActionChannel = !!(
      IS_EMBEDDED &&
      HOST_ORIGIN &&
      hostContext &&
      typeof hostContext.channelToken === "string" &&
      hostContext.channelToken &&
      hostContext.account &&
      typeof hostContext.account.selectionKey === "string" &&
      hostContext.account.selectionKey
    );
    btn.disabled = !hasActionChannel;
  }

  function renderSkipToggle(acct, hostAcct, isRuntimeOnly, isDisabled, bridge) {
    var toggle = document.getElementById("wb-skip-toggle");
    if (!toggle) return;
    var skipTasks = !!(acct && acct.skip_tasks);
    var currentAuth = resolveAuthIndex(acct, hostAcct);
    var pendingThis = !!pendingSkipAuth && pendingSkipAuth === currentAuth;
    var canToggle = pluginRoutesReady && isAccountActive(acct, hostAcct, isRuntimeOnly, isDisabled) && !pendingSkipAuth;
    toggle.disabled = !canToggle;
    // Only suppress the checked sync while THIS account's save is in flight;
    // switching accounts must show the newly selected account's real state.
    if (pendingThis) {
      return;
    }
    toggle.checked = skipTasks;
    if (canToggle) {
      toggle.removeAttribute("title");
    } else {
      toggle.setAttribute("title", t("skip.disabledTooltip"));
    }
  }

  function render() {
    applyStaticLocale();
    var bridge = detectPluginBridge();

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

    var acctRegion = inferRegion(snapAcct, hostAcct);
    var isGlobal = acctRegion === "global";
    var isDisabled = snapAcct ? !!snapAcct.disabled : !!(hostAcct && hostAcct.disabled);
    var skipTasks = !!(snapAcct && snapAcct.skip_tasks);
    root.setAttribute("data-wb-account-region", acctRegion || "unknown");
    root.setAttribute("data-wb-account-disabled", isDisabled ? "1" : "0");

    buildAccountKV(snapAcct, hostAcct, isRuntimeOnly, isGlobal);

    var btnReauth = document.getElementById("wb-btn-reauth");
    if (isRuntimeOnly) {
      btnReauth.hidden = true;
      btnReauth.disabled = true;
    } else {
      btnReauth.hidden = false;
      btnReauth.disabled = !hasActionChannel;
    }

    renderSkipToggle(snapAcct, hostAcct, isRuntimeOnly, isDisabled, bridge);
    renderBanner(snapAcct, isGlobal, bridge);
    renderGrowth(snapAcct, isGlobal);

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

    renderSchedule(snapAcct, hostAcct, isGlobal, isRuntimeOnly, isDisabled, skipTasks, bridge);
    renderHistory(snapAcct, hostAcct, isGlobal, acctRegion);
  }

  document.getElementById("wb-btn-quota").addEventListener("click", function () {
    postDrawerAction({ action: "open-tab", tab: "quota" });
  });

  document.getElementById("wb-btn-reauth").addEventListener("click", function () {
    if (hostContext && hostContext.account && hostContext.account.runtimeOnly === true) return;
    postDrawerAction({ action: "start-reauth" });
  });

  document.getElementById("wb-skip-toggle").addEventListener("change", function (ev) {
    var toggle = ev && ev.target ? ev.target : document.getElementById("wb-skip-toggle");
    if (!toggle || pendingSkipAuth) return;
    detectPluginBridge();
    if (!pluginRoutesReady) {
      render();
      return;
    }
    var hostAcct = (hostContext && hostContext.account && typeof hostContext.account === "object") ? hostContext.account : null;
    var snapAcct = matchSnapshotAccount(hostAcct);
    var authIndex = resolveAuthIndex(snapAcct, hostAcct);
    if (!authIndex) {
      render();
      return;
    }
    var nextVal = !!toggle.checked;
    pendingSkipAuth = authIndex;
    toggle.disabled = true;
    callPluginRoute("POST", "/account/skip-tasks", { auth_index: authIndex, skip_tasks: nextVal }).then(function (resp) {
      pendingSkipAuth = "";
      if (resp && resp.snapshot) {
        setSnapshot(resp.snapshot);
      } else {
        render();
        callPluginRoute("GET", "/account/snapshot").then(function (fresh) {
          if (fresh) setSnapshot(fresh);
        }).catch(function () {});
      }
      notifyToast("success", nextVal ? t("skip.savedOn") : t("skip.savedOff"));
      scheduleResize(true);
    }).catch(function (err) {
      pendingSkipAuth = "";
      render();
      notifyToast("error", t("skip.failed") + " " + describeError(err));
      scheduleResize(true);
    });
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
        account: acct,
        bridge: (data.bridge && typeof data.bridge === "object") ? data.bridge : null
      };
      lastPostedHeight = 0;
      detectPluginBridge();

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

    if (data.type === "cpamp:plugin-request-result" && data.version === 1) {
      if (typeof data.requestId !== "string" || !data.requestId) return;
      if (!hostContext || typeof hostContext.channelToken !== "string" || !hostContext.channelToken) return;
      if (data.channelToken !== hostContext.channelToken) return;
      var pending = pendingBridgeRequests[data.requestId];
      if (!pending || pending.token !== data.channelToken) return;
      delete pendingBridgeRequests[data.requestId];
      if (pending.timer !== null) clearTimeout(pending.timer);
      if (data.ok !== true) {
        var errMsg = (data.error && typeof data.error.message === "string" && data.error.message) ? data.error.message : "plugin request failed";
        pending.reject(new Error(errMsg));
        return;
      }
      try {
        pending.resolve(unwrapBridgeResponse(data.response));
      } catch (err) {
        pending.reject(err);
      }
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
