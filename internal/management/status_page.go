package management

import (
	"bytes"
	"context"
	"html/template"
	"strconv"
	"strings"
	"time"
)

// statusPageData is the view model passed to the SSR status page template.
type statusPageData struct {
	Status   StatusView
	Accounts []AccountView
	History  []TaskHistoryItem
	Now      time.Time
}

var statusPageTemplate = template.Must(template.New("status").Funcs(statusPageTemplateFuncs).Parse(statusPageHTML))

func (h *Handler) renderStatusPage(ctx context.Context) ([]byte, error) {
	var status StatusView
	if h.backend != nil {
		status = h.backend.Status(ctx)
	}
	var accounts []AccountView
	if h.backend != nil {
		accounts = h.backend.Accounts(ctx)
	}
	var history []TaskHistoryItem
	if h.backend != nil {
		history = h.backend.History(defaultHistoryLimit)
	}
	data := statusPageData{
		Status:   status,
		Accounts: accounts,
		History:  history,
		Now:      time.Now().UTC(),
	}
	var buf bytes.Buffer
	if err := statusPageTemplate.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func formatUnixUTC(unix int64) string {
	if unix <= 0 {
		return "—"
	}
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04 UTC")
}

func formatTimeUTC(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatTimePtrUTC(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatFloatPtr(f *float64) string {
	if f == nil {
		return "—"
	}
	return formatFloat(*f)
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

var statusPageTemplateFuncs = template.FuncMap{
	"formatUnixUTC": formatUnixUTC,
	"formatTimeUTC": formatTimeUTC,
	"formatTimePtr": formatTimePtrUTC,
	"formatFloat":   formatFloatPtr,
	"lower":         strings.ToLower,
	"upper":         strings.ToUpper,
}

const statusPageHTML = `<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WorkBuddy Status</title>
<style>
:root {
  --app-bg: #f5f6f8;
  --app-surface: #ffffff;
  --app-surface-muted: #f0f1f4;
  --app-border: #d9dde3;
  --app-text-primary: #1c1f24;
  --app-text-muted: #5b6470;
  --primary-color: #2563eb;
  --success-color: #16a34a;
  --warning-color: #d97706;
  --danger-color: #dc2626;
}
:root[data-theme="dark"] {
  --app-bg: #14171c;
  --app-surface: #1c2027;
  --app-surface-muted: #232830;
  --app-border: #333a44;
  --app-text-primary: #e6e9ee;
  --app-text-muted: #9aa4b2;
  --primary-color: #60a5fa;
  --success-color: #4ade80;
  --warning-color: #fbbf24;
  --danger-color: #f87171;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--app-bg);
  color: var(--app-text-primary);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.5;
}
.wb-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-bottom: 20px;
}
.wb-title { font-size: 20px; font-weight: 700; margin: 0; }
.wb-version { color: var(--app-text-muted); font-size: 13px; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid var(--app-border);
  background: var(--app-surface-muted);
  color: var(--app-text-primary);
}
.badge-ok { color: var(--success-color); border-color: var(--success-color); }
.badge-warn { color: var(--warning-color); border-color: var(--warning-color); }
.badge-danger { color: var(--danger-color); border-color: var(--danger-color); }
.badge-primary { color: var(--primary-color); border-color: var(--primary-color); }
.wb-notice {
  width: 100%;
  padding: 10px 14px;
  border-radius: 8px;
  border: 1px solid var(--app-border);
  background: var(--app-surface);
  color: var(--app-text-muted);
  font-size: 12px;
}
.wb-cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.wb-card {
  background: var(--app-surface);
  border: 1px solid var(--app-border);
  border-radius: 10px;
  padding: 14px 16px;
}
.wb-card-label { color: var(--app-text-muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
.wb-card-value { font-size: 22px; font-weight: 700; margin-top: 4px; }
.wb-card-sub { color: var(--app-text-muted); font-size: 12px; margin-top: 2px; }
.wb-section {
  background: var(--app-surface);
  border: 1px solid var(--app-border);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 20px;
  overflow-x: auto;
}
.wb-section h2 { margin: 0 0 12px; font-size: 15px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--app-border); vertical-align: top; }
th { color: var(--app-text-muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
tr:last-child td { border-bottom: none; }
.region-badge {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  border: 1px solid var(--app-border);
}
.region-cn { color: var(--primary-color); border-color: var(--primary-color); }
.region-global { color: var(--warning-color); border-color: var(--warning-color); }
.status-active { color: var(--success-color); font-weight: 600; }
.status-disabled { color: var(--danger-color); font-weight: 600; }
.muted { color: var(--app-text-muted); }
.empty { color: var(--app-text-muted); font-style: italic; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
</style>
</head>
<body>
<header class="wb-header">
  <h1 class="wb-title">WorkBuddy Status</h1>
  <span class="wb-version">{{.Status.PluginID}}{{if .Status.Version}} · v{{.Status.Version}}{{end}}</span>
  {{if .Status.SchedulerRunning}}
    <span class="badge badge-ok">Scheduler running</span>
  {{else}}
    <span class="badge badge-warn">Scheduler idle</span>
  {{end}}
  {{if .Status.ExperimentalEnabled}}
    <span class="badge badge-primary">Experimental enabled</span>
  {{else}}
    <span class="badge">Experimental disabled</span>
  {{end}}
  <div class="wb-notice">
    Read-only status page. Mutations and manual task runs use the authenticated management API
    or the CPAMP config drawer.
  </div>
</header>

<section class="wb-cards">
  <div class="wb-card">
    <div class="wb-card-label">CN Accounts</div>
    <div class="wb-card-value">{{.Status.AccountsCN}}</div>
  </div>
  <div class="wb-card">
    <div class="wb-card-label">Global Accounts</div>
    <div class="wb-card-value">{{.Status.AccountsGlobal}}</div>
  </div>
  <div class="wb-card">
    <div class="wb-card-label">Scheduler State</div>
    <div class="wb-card-value">{{if .Status.SchedulerEnabled}}Enabled{{else}}Disabled{{end}}</div>
    <div class="wb-card-sub">{{if .Status.SchedulerRunning}}Running{{else}}Stopped{{end}}</div>
  </div>
  <div class="wb-card">
    <div class="wb-card-label">Random Delay</div>
    <div class="wb-card-value">{{.Status.RandomDelayMinutes}} min</div>
    <div class="wb-card-sub">Account stagger {{.Status.AccountDelayMinSec}}–{{.Status.AccountDelayMaxSec}}s</div>
  </div>
</section>

<section class="wb-section">
  <h2>Accounts</h2>
  {{if .Accounts}}
  <table>
    <thead>
      <tr>
        <th>Region</th>
        <th>Label</th>
        <th>Masked UID</th>
        <th>Status</th>
        <th class="num">Credits Remaining</th>
        <th class="num">Credits Total</th>
        <th class="num">Packages</th>
        <th>Token Expiry (UTC)</th>
        <th>Balance Updated (UTC)</th>
      </tr>
    </thead>
    <tbody>
      {{range .Accounts}}
      <tr>
        <td><span class="region-badge {{if eq (lower .Region) "global"}}region-global{{else}}region-cn{{end}}">{{if .Region}}{{upper .Region}}{{else}}—{{end}}</span></td>
        <td>{{if .Label}}{{.Label}}{{else}}<span class="muted">—</span>{{end}}</td>
        <td>{{if .MaskedUID}}{{.MaskedUID}}{{else}}<span class="muted">—</span>{{end}}</td>
        <td>
          {{if .Disabled}}
            <span class="status-disabled">Disabled</span>{{if .DisabledReason}} <span class="muted">({{.DisabledReason}})</span>{{end}}
          {{else}}
            <span class="status-active">Active</span>{{if .SkipTasks}} <span class="muted">(tasks skipped)</span>{{end}}
          {{end}}
        </td>
        <td class="num">{{formatFloat .CreditsRemaining}}</td>
        <td class="num">{{formatFloat .CreditsTotal}}</td>
        <td class="num">{{if .ActivePackages}}{{.ActivePackages}}{{else}}<span class="muted">—</span>{{end}}</td>
        <td>{{formatUnixUTC .ExpiresAt}}</td>
        <td>{{formatTimePtr .BalanceUpdatedAt}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="empty">No WorkBuddy accounts discovered.</p>
  {{end}}
</section>

<section class="wb-section">
  <h2>Upcoming Schedule</h2>
  {{if .Status.NextRuns}}
  <table>
    <thead>
      <tr><th>Task</th><th>Next Fire Time (UTC)</th></tr>
    </thead>
    <tbody>
      {{range $task, $when := .Status.NextRuns}}
      <tr>
        <td>{{$task}}</td>
        <td>{{formatTimeUTC $when}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="empty">No scheduled runs.</p>
  {{end}}
</section>

<section class="wb-section">
  <h2>Recent Task History</h2>
  {{if .History}}
  <table>
    <thead>
      <tr>
        <th>Task</th>
        <th>Trigger</th>
        <th>Finished (UTC)</th>
        <th class="num">Succeeded</th>
        <th class="num">Skipped</th>
        <th class="num">Failed</th>
        <th>Error</th>
      </tr>
    </thead>
    <tbody>
      {{range .History}}
      <tr>
        <td>{{.Task}}</td>
        <td>{{.Trigger}}</td>
        <td>{{formatTimeUTC .FinishedAt}}</td>
        <td class="num">{{.Succeeded}}</td>
        <td class="num">{{.Skipped}}</td>
        <td class="num">{{.Failed}}</td>
        <td>{{if .Error}}{{.Error}}{{else}}<span class="muted">—</span>{{end}}</td>
      </tr>
      {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="empty">No task history yet.</p>
  {{end}}
</section>

<script>
(function () {
  function applyTheme(msg) {
    if (!msg || msg.type !== "cpamp:plugin-theme" || msg.version !== 1) return;
    var root = document.documentElement;
    if (msg.theme === "dark" || msg.theme === "light") {
      root.setAttribute("data-theme", msg.theme);
      root.style.colorScheme = msg.theme;
    }
    if (msg.themeAttribute === "dark" || msg.themeAttribute === "white") {
      root.setAttribute("data-cpamp-theme", msg.themeAttribute);
    }
    if (msg.hostAttribute === "data-cpamp-plugin-host") {
      root.setAttribute(msg.hostAttribute, "1");
    }
    if (msg.variables && typeof msg.variables === "object") {
      var keys = Object.keys(msg.variables);
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        var v = msg.variables[k];
        if (/^--[a-zA-Z0-9_-]+$/.test(k) && typeof v === "string") {
          root.style.setProperty(k, v);
        }
      }
    }
  }
  window.addEventListener("message", function (event) {
    if (!event || event.source !== window.parent) { return; }
    applyTheme(event && event.data);
  });
})();
</script>
</body>
</html>
`
