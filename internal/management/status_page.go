package management

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type statusPageData struct {
	Lang                string
	PluginID            string
	Version             string
	LogoSVG             template.HTML
	Title               string
	GeneratedAt         string
	CNAccounts          int
	GlobalAccounts      int
	SchedulerEnabled    bool
	SchedulerRunning    bool
	ExperimentalEnabled bool
	Accounts            []statusPageAccountRow
	Schedules           []statusPageScheduleRow
	History             []statusPageHistoryRow
	HasAccounts         bool
	HasSchedules        bool
	HasHistory          bool
	ExplicitLang        bool
}

type statusPageAccountRow struct {
	Region           string
	Label            string
	UID              string
	Status           string
	StatusKey        string
	StatusClass      string
	DisabledReason   string
	TokenExpiry      string
	CreditsRemaining string
	CreditsTotal     string
	ActivePackages   string
	BalanceUpdated   string
}

type statusPageScheduleRow struct {
	Task        string
	NextRun     string
	Status      string
	StatusKey   string
	StatusClass string
}

type statusPageHistoryRow struct {
	Task        string
	Trigger     string
	Status      string
	StatusKey   string
	StatusClass string
	StartedAt   string
	Duration    string
	Total       int
	Succeeded   int
	Failed      int
	Skipped     int
	Error       string
}

func resolveStatusLocale(req pluginapi.ManagementRequest) (locale string, explicit bool) {
	if req.Query != nil {
		for _, key := range []string{"lang", "locale"} {
			if raw := strings.TrimSpace(req.Query.Get(key)); raw != "" {
				if norm := normalizeLocale(raw); norm != "" {
					return norm, true
				}
			}
		}
	}
	if req.Headers != nil {
		if al := strings.TrimSpace(req.Headers.Get("Accept-Language")); al != "" {
			for _, part := range strings.Split(al, ",") {
				tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
				if norm := normalizeLocale(tag); norm != "" {
					return norm, false
				}
			}
		}
	}
	return "en", false
}

func normalizeLocale(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(lower, "zh-tw"), strings.HasPrefix(lower, "zh-hk"), strings.HasPrefix(lower, "zh-mo"), strings.HasPrefix(lower, "zh-hant"):
		return "zh-TW"
	case strings.HasPrefix(lower, "zh"):
		return "zh-CN"
	case strings.HasPrefix(lower, "en"):
		return "en"
	default:
		return ""
	}
}

func formatCompactCredits(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	rounded := math.Round(v*100) / 100
	if rounded == 0 {
		return "0"
	}
	s := strconv.FormatFloat(rounded, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	return s
}

func (h *Handler) renderStatusPage(ctx context.Context, req pluginapi.ManagementRequest) ([]byte, error) {
	status := h.backend.Status(ctx)
	accounts := h.backend.Accounts(ctx)
	history := h.backend.History(20)
	locale, explicit := resolveStatusLocale(req)
	now := time.Now().UTC()

	ver := strings.TrimSpace(status.Version)
	if ver != "" && !strings.HasPrefix(ver, "v") && !strings.HasPrefix(ver, "V") {
		ver = "v" + ver
	}
	data := statusPageData{
		Lang:                locale,
		LogoSVG:             inlineLogoHTML,
		PluginID:            status.PluginID,
		Version:             ver,
		Title:               "WorkBuddy Status",
		GeneratedAt:         now.Format("2006-01-02 15:04:05 UTC"),
		CNAccounts:          status.AccountsCN,
		GlobalAccounts:      status.AccountsGlobal,
		SchedulerEnabled:    status.SchedulerEnabled,
		SchedulerRunning:    status.SchedulerRunning,
		ExperimentalEnabled: status.ExperimentalEnabled,
		ExplicitLang:        explicit,
	}

	for _, a := range accounts {
		stText := "Active"
		stKey := "status.active"
		stClass := "cpamp-badge-success badge-ok"
		if a.Disabled {
			stText = "Disabled"
			stKey = "status.disabled"
			stClass = "badge-muted"
		} else if a.ExpiresAt > 0 && time.Unix(a.ExpiresAt, 0).Before(now) {
			stText = "Expired"
			stKey = "status.expired"
			stClass = "cpamp-badge-danger badge-err"
		}
		var expiry time.Time
		if a.ExpiresAt > 0 {
			expiry = time.Unix(a.ExpiresAt, 0).UTC()
		}
		row := statusPageAccountRow{
			Region:           strings.ToUpper(strings.TrimSpace(a.Region)),
			Label:            a.Label,
			UID:              a.MaskedUID,
			Status:           stText,
			StatusKey:        stKey,
			StatusClass:      stClass,
			DisabledReason:   a.DisabledReason,
			TokenExpiry:      formatTimeOrDash(expiry),
			CreditsRemaining: "—",
			CreditsTotal:     "—",
			ActivePackages:   "—",
			BalanceUpdated:   "—",
		}
		if a.CreditsRemaining != nil {
			row.CreditsRemaining = formatCompactCredits(*a.CreditsRemaining)
		}
		if a.CreditsTotal != nil {
			row.CreditsTotal = formatCompactCredits(*a.CreditsTotal)
		}
		if a.ActivePackages > 0 || a.CreditsRemaining != nil {
			row.ActivePackages = fmt.Sprintf("%d", a.ActivePackages)
		}
		if a.BalanceUpdatedAt != nil {
			row.BalanceUpdated = formatTimeOrDash(*a.BalanceUpdatedAt)
		}
		data.Accounts = append(data.Accounts, row)
	}
	data.HasAccounts = len(data.Accounts) > 0

	taskNames := make([]string, 0, len(status.NextRuns))
	for name := range status.NextRuns {
		taskNames = append(taskNames, name)
	}
	sort.Strings(taskNames)
	for _, name := range taskNames {
		next := status.NextRuns[name]
		stText := "Scheduled"
		stKey := "status.scheduled"
		stClass := "cpamp-badge-info badge-info"
		if next.IsZero() {
			stText = "Idle"
			stKey = "status.idle"
			stClass = "badge-muted"
		}
		data.Schedules = append(data.Schedules, statusPageScheduleRow{
			Task:        name,
			NextRun:     formatTimeOrDash(next),
			Status:      stText,
			StatusKey:   stKey,
			StatusClass: stClass,
		})
	}
	data.HasSchedules = len(data.Schedules) > 0

	for _, rec := range history {
		dur := "—"
		if !rec.FinishedAt.IsZero() && !rec.StartedAt.IsZero() {
			d := rec.FinishedAt.Sub(rec.StartedAt)
			if d < 0 {
				d = 0
			}
			dur = d.Round(time.Millisecond).String()
		}
		stText := "Succeeded"
		stKey := "status.ok"
		stClass := "cpamp-badge-success badge-ok"
		switch {
		case rec.Error != "" || (rec.Failed > 0 && rec.Succeeded == 0):
			stText = "Failed"
			stKey = "status.failed"
			stClass = "cpamp-badge-danger badge-err"
		case rec.Failed > 0:
			stText = "Partial"
			stKey = "status.partial"
			stClass = "cpamp-badge-warning badge-warn"
		case rec.Succeeded == 0 && rec.Skipped > 0:
			stText = "Skipped"
			stKey = "status.skipped"
			stClass = "badge-muted"
		}
		data.History = append(data.History, statusPageHistoryRow{
			Task:        rec.Task,
			Trigger:     rec.Trigger,
			Status:      stText,
			StatusKey:   stKey,
			StatusClass: stClass,
			StartedAt:   formatTimeOrDash(rec.StartedAt),
			Duration:    dur,
			Total:       rec.AccountsTotal,
			Succeeded:   rec.Succeeded,
			Failed:      rec.Failed,
			Skipped:     rec.Skipped,
			Error:       rec.Error,
		})
	}
	data.HasHistory = len(data.History) > 0

	var buf bytes.Buffer
	if err := statusPageTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func formatTimeOrDash(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// statusPageTmpl renders a self-contained HTML status page with zero external
// assets, zero browser storage access, anti-flash theme reveal, native CPAMP
// design tokens, and browser/host-synced i18n (zh-CN / zh-TW / en).
var statusPageTmpl = template.Must(template.New("workbuddy_status").Parse(`<!doctype html>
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
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  html[data-cpamp-plugin-host],
  html[data-cpamp-plugin-host] body,
  html.wb-embedded,
  html.wb-embedded body {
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
  .wb-wrap {
    max-width: 1240px;
    margin: 0 auto;
    padding: 20px 24px 36px;
  }
  html[data-cpamp-plugin-host] .wb-wrap,
  html.wb-embedded .wb-wrap {
    padding: 16px 20px 28px;
  }
  html.wb-native-kit .wb-wrap {
    padding: 0;
  }
  .wb-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    margin-bottom: 18px;
  }
  .wb-brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .wb-logo {
    flex: 0 0 auto;
    border-radius: 10px;
    box-shadow: 0 2px 8px rgba(14, 200, 169, 0.22);
  }
  .wb-title {
    margin: 0;
    font-size: 19px;
    font-weight: 600;
    letter-spacing: -0.01em;
    line-height: 1.25;
  }
  .wb-sub {
    color: var(--text-secondary, var(--app-text-regular));
    font-size: 12px;
    margin-top: 2px;
  }
  .wb-header-right {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .wb-lang-switch {
    display: inline-flex;
    align-items: center;
    background: var(--app-surface);
    border: 1px solid var(--border-color, var(--app-border));
    border-radius: 999px;
    padding: 2px;
    gap: 2px;
  }
  .wb-lang-btn,
  .cpamp-btn.wb-lang-btn {
    border: 0;
    background: transparent;
    color: var(--text-secondary, var(--app-text-regular));
    font-family: inherit;
    font-size: 11px;
    font-weight: 500;
    padding: 3px 8px;
    border-radius: 999px;
    cursor: pointer;
    line-height: 1.3;
  }
  .wb-lang-btn:hover,
  .cpamp-btn.wb-lang-btn:hover {
    color: var(--text-primary, var(--app-text-primary));
  }
  .wb-lang-btn.is-active,
  .cpamp-btn.wb-lang-btn.is-active {
    background: var(--info-bg);
    color: var(--info-fg);
    font-weight: 600;
  }
  .wb-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }
  .wb-card,
  .cpamp-card.wb-card,
  .cpamp-card.wb-section {
    background: var(--app-surface);
    border: 1px solid var(--border-color, var(--app-border));
    border-radius: var(--app-radius-md);
    box-shadow: var(--app-shadow);
    padding: 15px 18px;
  }
  .cpamp-card,
  .wb-card {
    -webkit-backdrop-filter: var(--glass-backdrop-filter);
    backdrop-filter: var(--glass-backdrop-filter);
  }
  html[data-visual-effects="reduced"] .cpamp-card,
  html[data-visual-effects="reduced"] .wb-card {
    backdrop-filter: none;
    -webkit-backdrop-filter: none;
    background: var(--app-surface-strong, var(--app-surface));
  }
  .wb-metric-label {
    color: var(--text-secondary, var(--app-text-regular));
    font-size: 12px;
    font-weight: 500;
    margin-bottom: 6px;
  }
  .wb-metric-val {
    font-size: 24px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    line-height: 1.2;
  }
  .wb-metric-val-sm {
    font-size: 15px;
    font-weight: 600;
    line-height: 1.6;
  }
  .wb-section {
    margin-bottom: 16px;
  }
  .wb-section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 12px;
  }
  .wb-section h2 {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
    color: var(--text-primary, var(--app-text-primary));
  }
  .wb-table-wrap {
    overflow-x: auto;
    border-radius: var(--app-radius-sm);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th, td {
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border-color, var(--app-border));
    white-space: nowrap;
  }
  th {
    color: var(--text-secondary, var(--app-text-regular));
    font-weight: 600;
    font-size: 12px;
    background: var(--app-surface-muted);
  }
  tr:last-child td {
    border-bottom: none;
  }
  .mono {
    font-family: var(--font-mono);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .num {
    font-variant-numeric: tabular-nums;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
    line-height: 1.4;
  }
  .badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
  .badge-err { background: var(--err-bg); color: var(--err-fg); }
  .badge-info { background: var(--info-bg); color: var(--info-fg); }
  .badge-muted { background: var(--muted-bg); color: var(--muted-fg); }
  .wb-empty {
    color: var(--text-secondary, var(--app-text-regular));
    font-size: 13px;
    padding: 10px 2px;
  }
  .wb-note {
    margin-top: 8px;
    color: var(--text-secondary, var(--app-text-regular));
    font-size: 12px;
  }
</style>
</head>
<body>
<main class="cpamp-page wb-wrap">
  <div class="wb-header">
    <div class="wb-brand">
      {{.LogoSVG}}
      <div>
        <h1 class="wb-title" data-i18n="title">{{.Title}}</h1>
        <div class="wb-sub">{{if .PluginID}}<span class="mono">{{.PluginID}}</span>{{if .Version}} · <span class="mono">{{.Version}}</span>{{end}} · {{end}}<span data-i18n="snapshot">Snapshot</span>: <span class="mono">{{.GeneratedAt}}</span></div>
      </div>
    </div>
    <div class="wb-header-right">
      {{if .SchedulerRunning}}
        <span class="cpamp-badge cpamp-badge-success badge badge-ok" data-i18n="scheduler.running">Scheduler running</span>
      {{else if .SchedulerEnabled}}
        <span class="cpamp-badge cpamp-badge-warning badge badge-warn" data-i18n="scheduler.idle">Scheduler idle</span>
      {{else}}
        <span class="cpamp-badge badge badge-muted" data-i18n="scheduler.disabled">Scheduler disabled</span>
      {{end}}
      {{if .ExperimentalEnabled}}
        <span class="cpamp-badge cpamp-badge-warning badge badge-warn" data-i18n="experimental.enabled">Experimental enabled</span>
      {{else}}
        <span class="cpamp-badge badge badge-muted" data-i18n="experimental.disabled">Experimental disabled</span>
      {{end}}
      <div class="wb-lang-switch" role="group" aria-label="Language">
        <button type="button" class="cpamp-btn wb-lang-btn" data-lang-set="zh-CN">简</button>
        <button type="button" class="cpamp-btn wb-lang-btn" data-lang-set="zh-TW">繁</button>
        <button type="button" class="cpamp-btn wb-lang-btn" data-lang-set="en">EN</button>
      </div>
    </div>
  </div>

  <div class="wb-grid">
    <div class="cpamp-card wb-card">
      <div class="wb-metric-label" data-i18n="metric.cn">CN Accounts</div>
      <div class="wb-metric-val">{{.CNAccounts}}</div>
    </div>
    <div class="cpamp-card wb-card">
      <div class="wb-metric-label" data-i18n="metric.global">Global Accounts</div>
      <div class="wb-metric-val">{{.GlobalAccounts}}</div>
    </div>
    <div class="cpamp-card wb-card">
      <div class="wb-metric-label" data-i18n="metric.scheduler">Scheduler State</div>
      <div class="wb-metric-val wb-metric-val-sm">
        {{if .SchedulerEnabled}}<span data-i18n="state.enabled">Enabled</span>{{else}}<span data-i18n="state.disabled">Disabled</span>{{end}} / {{if .SchedulerRunning}}<span data-i18n="state.running">Running</span>{{else}}<span data-i18n="state.stopped">Stopped</span>{{end}}
      </div>
    </div>
  </div>

  <div class="cpamp-card wb-card wb-section">
    <div class="wb-section-head">
      <h2 data-i18n="section.accounts">Accounts &amp; Credits</h2>
    </div>
    {{if .HasAccounts}}
    <div class="wb-table-wrap">
      <table>
        <thead>
          <tr>
            <th data-i18n="col.region">Region</th>
            <th data-i18n="col.account">Account</th>
            <th data-i18n="col.uid">UID</th>
            <th data-i18n="col.status">Status</th>
            <th data-i18n="col.expiry">Token Expiry</th>
            <th data-i18n="col.remaining">Credits Remaining</th>
            <th data-i18n="col.total">Credits Total</th>
            <th data-i18n="col.packages">Active Packages</th>
            <th data-i18n="col.updated">Balance Updated</th>
          </tr>
        </thead>
        <tbody>
          {{range .Accounts}}
          <tr>
            <td><span class="cpamp-badge cpamp-badge-info badge badge-info">{{.Region}}</span></td>
            <td>{{.Label}}</td>
            <td class="mono">{{.UID}}</td>
            <td><span class="cpamp-badge badge {{.StatusClass}}" data-i18n="{{.StatusKey}}">{{.Status}}</span>{{if .DisabledReason}} <span class="wb-sub">{{.DisabledReason}}</span>{{end}}</td>
            <td class="mono">{{.TokenExpiry}}</td>
            <td class="mono">{{.CreditsRemaining}}</td>
            <td class="mono">{{.CreditsTotal}}</td>
            <td class="mono">{{.ActivePackages}}</td>
            <td class="mono">{{.BalanceUpdated}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <div class="wb-empty" data-i18n="empty.accounts">No WorkBuddy accounts found. Complete OAuth login for WorkBuddy CN or WorkBuddy Global first.</div>
    {{end}}
  </div>

  <div class="cpamp-card wb-card wb-section">
    <div class="wb-section-head">
      <h2 data-i18n="section.schedule">Upcoming Schedule</h2>
    </div>
    {{if .HasSchedules}}
    <div class="wb-table-wrap">
      <table>
        <thead>
          <tr>
            <th data-i18n="col.task">Task</th>
            <th data-i18n="col.nextRun">Next Run (UTC)</th>
            <th data-i18n="col.status">Status</th>
          </tr>
        </thead>
        <tbody>
          {{range .Schedules}}
          <tr>
            <td class="mono">{{.Task}}</td>
            <td class="mono">{{.NextRun}}</td>
            <td><span class="cpamp-badge badge {{.StatusClass}}" data-i18n="{{.StatusKey}}">{{.Status}}</span></td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <div class="wb-empty" data-i18n="empty.schedule">No scheduled tasks registered.</div>
    {{end}}
  </div>

  <div class="cpamp-card wb-card wb-section">
    <div class="wb-section-head">
      <h2 data-i18n="section.history">Recent Task History</h2>
    </div>
    {{if .HasHistory}}
    <div class="wb-table-wrap">
      <table>
        <thead>
          <tr>
            <th data-i18n="col.task">Task</th>
            <th data-i18n="col.trigger">Trigger</th>
            <th data-i18n="col.status">Status</th>
            <th data-i18n="col.started">Started (UTC)</th>
            <th data-i18n="col.duration">Duration</th>
            <th data-i18n="col.totalCount">Total</th>
            <th data-i18n="col.succeeded">Succeeded</th>
            <th data-i18n="col.failed">Failed</th>
            <th data-i18n="col.skipped">Skipped</th>
          </tr>
        </thead>
        <tbody>
          {{range .History}}
          <tr>
            <td class="mono">{{.Task}}</td>
            <td class="mono">{{.Trigger}}</td>
            <td><span class="cpamp-badge badge {{.StatusClass}}" data-i18n="{{.StatusKey}}">{{.Status}}</span>{{if .Error}} <span class="wb-sub">{{.Error}}</span>{{end}}</td>
            <td class="mono">{{.StartedAt}}</td>
            <td class="mono">{{.Duration}}</td>
            <td class="num">{{.Total}}</td>
            <td class="num">{{.Succeeded}}</td>
            <td class="num">{{.Failed}}</td>
            <td class="num">{{.Skipped}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <div class="wb-empty" data-i18n="empty.history">No task history yet.</div>
    {{end}}
  </div>

  <div class="wb-note" data-i18n="footer.note">Read-only server-rendered view. Trigger manual tasks via the authenticated management API.</div>
</main>
<script>
(function () {
  var root = document.documentElement;
  var revealed = false;
  function revealPage() {
    if (revealed) return;
    revealed = true;
    root.classList.remove("wb-await-theme");
    root.classList.add("wb-theme-ready");
  }
  if (root.classList.contains("wb-await-theme")) {
    setTimeout(revealPage, 120);
  }

  var I18N = {
    "en": {
      "title": "WorkBuddy Status",
      "snapshot": "Snapshot",
      "scheduler.running": "Scheduler running",
      "scheduler.idle": "Scheduler idle",
      "scheduler.disabled": "Scheduler disabled",
      "experimental.enabled": "Experimental enabled",
      "experimental.disabled": "Experimental disabled",
      "metric.cn": "CN Accounts",
      "metric.global": "Global Accounts",
      "metric.scheduler": "Scheduler State",
      "state.enabled": "Enabled",
      "state.disabled": "Disabled",
      "state.running": "Running",
      "state.stopped": "Stopped",
      "section.accounts": "Accounts & Credits",
      "section.schedule": "Upcoming Schedule",
      "section.history": "Recent Task History",
      "col.region": "Region",
      "col.account": "Account",
      "col.uid": "UID",
      "col.status": "Status",
      "col.expiry": "Token Expiry",
      "col.remaining": "Credits Remaining",
      "col.total": "Credits Total",
      "col.packages": "Active Packages",
      "col.updated": "Balance Updated",
      "col.task": "Task",
      "col.trigger": "Trigger",
      "col.nextRun": "Next Run (UTC)",
      "col.started": "Started (UTC)",
      "col.duration": "Duration",
      "col.totalCount": "Total",
      "col.succeeded": "Succeeded",
      "col.failed": "Failed",
      "col.skipped": "Skipped",
      "status.active": "Active",
      "status.disabled": "Disabled",
      "status.expired": "Expired",
      "status.scheduled": "Scheduled",
      "status.idle": "Idle",
      "status.ok": "Succeeded",
      "status.failed": "Failed",
      "status.partial": "Partial",
      "status.skipped": "Skipped",
      "empty.accounts": "No WorkBuddy accounts found. Complete OAuth login for WorkBuddy CN or WorkBuddy Global first.",
      "empty.schedule": "No scheduled tasks registered.",
      "empty.history": "No task history yet.",
      "footer.note": "Read-only server-rendered view. Trigger manual tasks via the authenticated management API."
    },
    "zh-CN": {
      "title": "WorkBuddy 状态",
      "snapshot": "快照时间",
      "scheduler.running": "调度器运行中",
      "scheduler.idle": "调度器空闲",
      "scheduler.disabled": "调度器已停用",
      "experimental.enabled": "实验任务已启用",
      "experimental.disabled": "实验任务已关闭",
      "metric.cn": "CN 账号数",
      "metric.global": "Global 账号数",
      "metric.scheduler": "调度器状态",
      "state.enabled": "已启用",
      "state.disabled": "已停用",
      "state.running": "运行中",
      "state.stopped": "已停止",
      "section.accounts": "账号与积分余额",
      "section.schedule": "计划任务排期",
      "section.history": "近期任务执行记录",
      "col.region": "区域",
      "col.account": "账号",
      "col.uid": "UID",
      "col.status": "状态",
      "col.expiry": "令牌过期时间",
      "col.remaining": "剩余积分",
      "col.total": "总积分",
      "col.packages": "有效套餐包",
      "col.updated": "余额更新时间",
      "col.task": "任务",
      "col.trigger": "触发方式",
      "col.nextRun": "下次执行 (UTC)",
      "col.started": "开始时间 (UTC)",
      "col.duration": "耗时",
      "col.totalCount": "总数",
      "col.succeeded": "成功",
      "col.failed": "失败",
      "col.skipped": "跳过",
      "status.active": "正常",
      "status.disabled": "已禁用",
      "status.expired": "已过期",
      "status.scheduled": "已排期",
      "status.idle": "空闲",
      "status.ok": "成功",
      "status.failed": "失败",
      "status.partial": "部分成功",
      "status.skipped": "已跳过",
      "empty.accounts": "暂无 WorkBuddy 账号，请先前往 OAuth 登录绑定 WorkBuddy CN 或 WorkBuddy Global 账号。",
      "empty.schedule": "暂无已注册的计划任务。",
      "empty.history": "暂无任务执行记录。",
      "footer.note": "只读服务端渲染视图；手动触发任务请通过已鉴权的管理接口执行。"
    },
    "zh-TW": {
      "title": "WorkBuddy 狀態",
      "snapshot": "快照時間",
      "scheduler.running": "排程器執行中",
      "scheduler.idle": "排程器閒置",
      "scheduler.disabled": "排程器已停用",
      "experimental.enabled": "實驗任務已啟用",
      "experimental.disabled": "實驗任務已關閉",
      "metric.cn": "CN 帳號數",
      "metric.global": "Global 帳號數",
      "metric.scheduler": "排程器狀態",
      "state.enabled": "已啟用",
      "state.disabled": "已停用",
      "state.running": "執行中",
      "state.stopped": "已停止",
      "section.accounts": "帳號與積分餘額",
      "section.schedule": "排程任務清單",
      "section.history": "近期任務執行紀錄",
      "col.region": "區域",
      "col.account": "帳號",
      "col.uid": "UID",
      "col.status": "狀態",
      "col.expiry": "權杖到期時間",
      "col.remaining": "剩餘積分",
      "col.total": "總積分",
      "col.packages": "有效方案包",
      "col.updated": "餘額更新時間",
      "col.trigger": "觸發方式",
      "col.task": "任務",
      "col.nextRun": "下次執行 (UTC)",
      "col.started": "開始時間 (UTC)",
      "col.duration": "耗時",
      "col.totalCount": "總數",
      "col.succeeded": "成功",
      "col.failed": "失敗",
      "col.skipped": "略過",
      "status.active": "正常",
      "status.disabled": "已停用",
      "status.expired": "已過期",
      "status.scheduled": "已排程",
      "status.idle": "閒置",
      "status.ok": "成功",
      "status.failed": "失敗",
      "status.partial": "部分成功",
      "status.skipped": "已略過",
      "empty.accounts": "尚無 WorkBuddy 帳號，請先透過 OAuth 登入綁定 WorkBuddy CN 或 WorkBuddy Global 帳號。",
      "empty.schedule": "尚無已註冊的排程任務。",
      "empty.history": "尚無任務執行紀錄。",
      "footer.note": "唯讀伺服器端渲染檢視；手動觸發任務請透過已驗證的管理介面執行。"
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

  function applyLocale(raw) {
    var lang = normLocale(raw) || "en";
    var dict = I18N[lang] || I18N.en;
    root.setAttribute("lang", lang);
    document.title = dict.title || "WorkBuddy Status";
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute("data-i18n");
      if (k && Object.prototype.hasOwnProperty.call(dict, k)) {
        nodes[i].textContent = dict[k];
      }
    }
    var btns = document.querySelectorAll("[data-lang-set]");
    for (var j = 0; j < btns.length; j++) {
      btns[j].classList.toggle("is-active", btns[j].getAttribute("data-lang-set") === lang);
    }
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

  function applyVisualEffects(effects) {
    if (effects === "reduced" || effects === true) {
      root.setAttribute("data-visual-effects", "reduced");
    } else if (effects === "normal" || effects === false) {
      root.removeAttribute("data-visual-effects");
    }
  }
  function syncNativeKitClass() {
    if (document.getElementById("cpamp-plugin-native-ui")) {
      root.classList.add("wb-native-kit");
    }
  }
  syncNativeKitClass();

  var initialLang = root.getAttribute("lang") || "en";
  if (root.getAttribute("data-explicit-lang") !== "1") {
    var navLangs = (navigator.languages && navigator.languages.length) ? navigator.languages : [navigator.language];
    for (var n = 0; n < navLangs.length; n++) {
      var matched = normLocale(navLangs[n]);
      if (matched) {
        initialLang = matched;
        break;
      }
    }
  }
  applyLocale(initialLang);

  var langButtons = document.querySelectorAll("[data-lang-set]");
  for (var b = 0; b < langButtons.length; b++) {
    langButtons[b].addEventListener("click", function (ev) {
      var target = ev.currentTarget && ev.currentTarget.getAttribute("data-lang-set");
      if (target) applyLocale(target);
    });
  }

  var HOST_ORIGIN = (window.location && window.location.origin && window.location.origin !== "null") ? window.location.origin : "";
  var POST_TARGET = HOST_ORIGIN || "*";
  var IS_EMBEDDED = !!(window.parent && window.parent !== window);
  if (IS_EMBEDDED) {
    try {
      window.parent.postMessage({ type: "cpamp:plugin-ready" }, POST_TARGET);
    } catch (e) {}
  }

  window.addEventListener("message", function (event) {
    if (!IS_EMBEDDED) return;
    if (event.source !== window.parent) return;
    if (HOST_ORIGIN && event.origin !== HOST_ORIGIN) return;
    var msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "cpamp:plugin-host-context") {
      if (msg.version !== 1) return;
      applyTheme(msg.theme);
      if (msg.dir === "rtl" || msg.dir === "ltr") {
        applyDir(msg.dir);
      }
      if (msg.visualEffects === "reduced" || msg.reducedVisualEffects === true) {
        applyVisualEffects("reduced");
      } else if (msg.visualEffects === "normal" || msg.reducedVisualEffects === false) {
        applyVisualEffects("normal");
      }
      if (typeof msg.locale === "string" || typeof msg.language === "string") {
        var ctxLang = normLocale(msg.locale || msg.language);
        if (ctxLang) applyLocale(ctxLang);
      }
      applyVariables(msg.variables);
      root.setAttribute("data-cpamp-plugin-host", "true");
      syncNativeKitClass();
      revealPage();
      return;
    }

    if (msg.type === "cpamp:plugin-locale") {
      if (msg.version !== 1) return;
      var dir = msg.dir === "rtl" ? "rtl" : "ltr";
      applyDir(dir);
      if (typeof msg.locale === "string" || typeof msg.language === "string") {
        var locLang = normLocale(msg.locale || msg.language);
        if (locLang) applyLocale(locLang);
      }
      revealPage();
      return;
    }

    if (msg.type !== "cpamp:plugin-theme" || msg.version !== 1) return;
    applyTheme(msg.theme);
    if (msg.themeAttribute === "dark" || msg.themeAttribute === "white") {
      root.setAttribute("data-theme-attr", msg.themeAttribute);
    }
    if (msg.hostAttribute === "data-cpamp-plugin-host") {
      root.setAttribute("data-cpamp-plugin-host", "true");
    }
    if (msg.visualEffects === "reduced" || msg.reducedVisualEffects === true) {
      applyVisualEffects("reduced");
    } else if (msg.visualEffects === "normal" || msg.reducedVisualEffects === false) {
      applyVisualEffects("normal");
    }
    applyVariables(msg.variables);
    if (typeof msg.locale === "string" || typeof msg.language === "string") {
      var themeLang = normLocale(msg.locale || msg.language);
      if (themeLang) applyLocale(themeLang);
    }
    syncNativeKitClass();
    revealPage();
  });
})();
</script>
</body>
</html>
`))
