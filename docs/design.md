# cpamp-workbuddy Design Document

Native CPA v8 + CPAMP v2 plugin (`github.com/raven-van/cpamp-workbuddy`) integrating WorkBuddy CN and WorkBuddy Global into CLIProxyAPI v8 as a single C-ABI shared library (`.so`).

---

## 1. Architecture & Package Layout

```
cmd/workbuddy-plugin/          C-ABI shared library exports & dlopen integration tests
internal/
  config/                      YAML config schema, defaults, validation, Metadata.ConfigFields
  region/                      CN vs Global endpoints, headers, UA rules, device fingerprints
  hostclient/                  Typed CPA host callback wrapper (host.http.*, host.stream.*, host.auth.*, host.log)
  authstore/                   Canonical credential JSON (native + legacy workbuddy2api compat), refresh single-flight
  oauth/                       Dual-region AuthProvider (workbuddy-cn, workbuddy-global)
  models/                      Static & dynamic model catalogs, effort/context tables, strict region fence
  executor/                    ProviderExecutor (payload normalization, DeepSeek thinking, SSE/non-stream, error mapping)
  quota/                       QuotaProvider (credits, active packages, CPAMP v2 generic quota payload)
  scheduler/                   Lifecycle-managed background scheduler (checkin, keepalive, activity, travel, experimental)
  management/                  Authenticated ManagementAPI routes + embedded account drawer tab
  plugin/                      Central CPA v8 RPC router, lifecycle orchestration, panic boundary
```

Core invariants:
- **Zero cross-region bleed**: `workbuddy-cn` and `workbuddy-global` are registered as distinct AuthProviders, distinct ModelProvider registrations, and distinct Executor auth providers. Every inference call enforces a strict region fence.
- **Host-managed transport**: All upstream network calls use CPA's `host.http.do` / `host.http.do_stream` (falling back to a configured test transport only in unit tests), ensuring CPA proxy URLs and cancellation propagate automatically.
- **Deterministic lifecycle**: `plugin.register` starts runtime & scheduler; `plugin.reconfigure` hot-reloads config and resets scheduler cleanly; `plugin.quiesce` drains background tasks and active streams; C-ABI `shutdown` guarantees zero leaked goroutines.

---

## 2. CPA v8 C-ABI & RPC Contract

- **Exported C symbol**: `cliproxy_plugin_init(const cliproxy_host_api* host, cliproxy_plugin_api* plugin) int`
- **ABI / Schema**: `ABIVersion = 1`, `SchemaVersion = 13` (`pluginabi.SchemaVersion`)
- **Declared capabilities** (`plugin.register` / `plugin.reconfigure`):
  - `auth_provider: true`
  - `model_provider: true`
  - `executor: true`
  - `executor_model_scope: "oauth"`
  - `executor_auth_providers: ["workbuddy-cn", "workbuddy-global"]`
  - `executor_input_formats: ["openai"]`
  - `executor_output_formats: ["openai"]`
  - `quota_provider: true`
  - `management_api: true`
- **Identifiers**:
  - `auth.identifier`:
    - `identifier`: `"workbuddy-cn"`
    - `identifiers`: `["workbuddy-cn", "workbuddy-global"]`
    - `credential_providers`: `["workbuddy-cn", "workbuddy-global"]`
    - `entries`: `[{identifier: "workbuddy-cn", name: "WorkBuddy CN"}, {identifier: "workbuddy-global", name: "WorkBuddy Global"}]`
  - `executor.identifier`: `{"identifier": "workbuddy-cn"}` (CPA automatically registers executors for all `auth.identifier` providers under `executor_model_scope: "oauth"`).
  - `quota.identifier`: `{"identifier": "workbuddy"}`; `quota.describe` returns `supported_providers: ["workbuddy-cn", "workbuddy-global"]`, `display_name: "WorkBuddy Credits"`, `supports_reset: false`.
- **Async streaming bridge** (`executor.execute_stream`):
  - CPA's `streamBridgeStream` buffers 16 chunks and does not drain until `executor.execute_stream` returns.
  - Therefore, `executor.execute_stream` validates the request and region fence, opens the upstream HTTP stream via `host.http.do_stream` (retrying `/console/chat/completions` on channel-check `11128`), and returns any pre-stream HTTP failure immediately as a structured `pluginabi.Error`.
  - On HTTP 200, it spawns a WaitGroup-tracked goroutine to pump `host.http.stream_read` → normalized SSE frames via `host.stream.emit` → terminal `host.stream.close` (with `error_detail` on mid-stream truncation), and immediately returns `{"headers":{"Content-Type":["text/event-stream"]}}` with empty `chunks` so CPA consumes the live stream without deadlock.

---

## 3. Dual-Region Provider & Model Isolation

| Property | `workbuddy-cn` (CN) | `workbuddy-global` (Global) |
|---|---|---|
| Chat / Auth Base | `https://copilot.tencent.com` | `https://www.workbuddy.ai` (configurable override) |
| Billing / Report Base | `https://www.codebuddy.cn` | `https://www.workbuddy.ai` (configurable override) |
| Origin / Referer | `https://www.codebuddy.cn` | `https://www.workbuddy.ai` |
| Accept-Language | `zh-CN` | `en-US` |
| Desktop UA (`ua_style=desktop`) | `WorkBuddy/<ver>` | `WorkBuddy AI/<ver>` |
| CLI UA (`ua_style=cli` & `/v3/config`) | `WorkBuddy/<ver> WorkBuddy/<ver> CLI/<cliVer>` | `WorkBuddy/<ver> WorkBuddy AI/<ver> CLI/<cliVer>` |
| Enterprise / Domain Chat Headers | `X-Enterprise-Id` (or `X-No-Enterprise-Id: 1`), `X-Domain` (or `X-No-Department-Info: 1`) | Always `X-No-Enterprise-Id: 1`, `X-Domain: www.workbuddy.ai` |
| Billing Resource Path | `/v2/billing/meter/get-user-resource` | `/billing/meter/get-user-resource` (fallback `/v2/...`) |
| Dynamic Models | `/v3/config` + `/console/enterprises/personal/models` (CLI allowlist) | `/v3/config` + `/v2/enterprises/personal/models` (fallback `/console/...`) |
| Auth File Name | `workbuddy-cn-<uid>.json` | `workbuddy-global-<uid>.json` |

### Model Naming & Compatibility with CPA Native Controls
- `StaticModels` publishes two separate `ProviderModels` entries (`Registrations`) for `workbuddy-cn` and `workbuddy-global`.
- `ModelsForAuth` dynamically fetches and caches models per region (1h success / 5m negative cache), falling back strictly to that region's curated static catalog.
- Optional plugin-level config fields (`cn_model_prefix`, `global_model_prefix`, `cn_model_mapping`, `global_model_mapping`) transform exposed model IDs per region without touching CPA's native `oauth-model-alias`, `oauth-excluded-models`, or per-account `prefix`, which CPA applies cleanly on top.
- **Strict Region Fence** in `ProviderExecutor`:
  1. Verifies `req.AuthProvider` and credential region agree (`workbuddy-cn` ↔ `cn`, `workbuddy-global` ↔ `global`).
  2. Resolves requested model strictly inside the auth's region mapping & prefix rules.
  3. Rejects models carrying the opposing region's prefix (`cn:`/`global:` or configured opposing `*_model_prefix`) or belonging exclusively to the opposing region's catalog/mapping with structured `pluginabi.Error{Code: "model_not_found", HTTPStatus: 404}`.

---

## 4. OAuth Lifecycle, Storage & Refresh Single-Flight

- **Login start (`auth.login.start`)**:
  - `POST {chatBase}/v2/plugin/auth/state?platform=CLI` with `{}` and `User-Agent: CLI/2.63.2 CodeBuddy/2.63.2`.
  - Ensures returned `State` satisfies CPA's `ValidateOAuthState` (`[A-Za-z0-9._-]`, no `..`, len ≤ 128). If upstream state contains unsafe characters, wraps it in a URL-safe state key and stores `upstream_state` + `provider` + `expires_at` both in memory (15-min TTL) and in `AuthLoginStartResponse.Metadata`.
- **Login poll (`auth.login.poll`)**:
  - Supports both upstream polling (`GET {chatBase}/v2/plugin/auth/token?state=...`) and optional manual callback redirect metadata if supplied.
  - Business `code != 0` on 2xx/4xx maps to `AuthLoginStatusPending` (unless expired or TTL exceeded → `AuthLoginStatusError`).
  - On token receipt, fetches `GET {chatBase}/v2/plugin/login/account?state=...` with Bearer token, validates domain/realm does not cross regions, runs best-effort post-login hooks (CN: daily check-in; Global: region registration check/submit + idempotent `/billing/ide/trial` where `14051` = already claimed), and emits canonical `pluginapi.AuthData`.
- **Parse (`auth.parse`)**:
  - Handles canonical plugin credentials (`type: "workbuddy-cn"` / `"workbuddy-global"`) and legacy `workbuddy2api` flat/nested JSON (`{"auth":{...},"account":{...}}`), inferring region from explicit `type`/`realm` or `workbuddy.ai` domain. Returns `Handled: false` for all non-WorkBuddy JSON files.
- **Refresh (`auth.refresh`)**:
  - Protected by per-`(region, uid)` single-flight group to avoid one-shot refresh token rotation races (`12153 invalid_grant`).
  - Calls `POST {chatBase}/v2/plugin/auth/token/refresh` with `X-Refresh-Token`, `X-Auth-Refresh-Source: plugin`, old `Authorization: Bearer`, and `X-Enterprise-Id` (CN).
  - Updates `expires_at` when `0 < expiresIn < 10 years`; preserves previous expiry otherwise.
  - Classifies 429 (`transient_rate_limit` + `RetryAfterSeconds`), `12153`/`Offline user session not found` (`session_dead`, 401), and plain 401 (`auth_rejected`, 401).

---

## 5. Inference Pipeline & Error Mapping

- **Request preparation (`internal/executor/payload.go`)**:
  - Always sends `stream: true` upstream with `stream_options: {"include_usage": true}` when absent.
  - Translates `max_completion_tokens` → `max_tokens`, `developer` role → `system`, string `image_url` → object, repairs broken tool-call/tool-result pairing.
  - DeepSeek models (`deepseek*`): ensures `thinking: {"type": "enabled"}` unless explicitly disabled (`thinking.type == "disabled"` strips `reasoning_effort`/`reasoningEffort`), clamps `reasoning_effort` to the model's region-specific supported tiers (`off < minimal < low < medium < high < xhigh < max`), honoring Global `deepseek-v4.1-flash` `["high", "max"]` (default `"high"`) vs CN `["low", "high", "max"]` (default `"high"`), and backfills `reasoning_content` on assistant turns when required.
  - Global realm: prepends default `{role:"system", content:"You are a helpful assistant."}` when first message is not `system`.
  - Optional fingerprint sanitization (`sanitize_prompts`, default `true`) strips client-identity headers/markers that trigger upstream channel checks.
- **Fallback & SSE handling (`internal/executor/sse.go`, `executor.go`)**:
  - Primary `POST {chatBase}/v2/chat/completions`; retries `POST {chatBase}/console/chat/completions` on channel-check rejection (`11128`/`11-128`).
  - Streaming normalizes OpenAI `chat.completion.chunk` frames, enforces `reasoning_as_content` fallback (emitting reasoning as `delta.content` before `finish_reason` → `usage` → `[DONE]` when a turn produces only reasoning and no content/tool_calls), guarantees single `[DONE]`, and emits structured `stream_truncated` on premature EOF.
  - Non-streaming aggregates SSE into standard OpenAI `chat.completion` JSON with `usage` (including upstream `credit` telemetry via `UsageMeasurements`).
- **Structured `pluginabi.Error` mapping (`internal/executor/errors.go`)**:
  - `11102` / `service info not found` → `HTTPStatus: 404`, `Code: "model_not_found"`
  - `11158` / `not allowed for user type` → `HTTPStatus: 404`, `Code: "model_not_found"`, `Retryable: true` (model-scoped: CPA cools only the `(credential, model)` pair and rotates to another credential; must precede the generic `400` request-scoped branch)
  - `402` (preserves 402; HTTP 200 envelope maps to 429), `14018`, or credit-exhausted / `credits exhausted` keywords → `Code: "credential_quota"`, `CredentialScoped: true`, `Retryable: true`; envelope parsing covers nested `error.data.code`/`msg` (PHX) as well as `error.code`, `data.code`, and top-level `code`/`error_code`/`errorCode`
  - `429` + `6004` / `6020` / `queue.waiting` / rate keywords (incl. `频率限制`) → `HTTPStatus: 429`, `Code: "transient_rate_limit"`, `Retryable: true`. `6004` is strictly model-scoped (`CredentialScoped: false`); `RetryAfterSeconds` is `max(Retry-After header, body reset timestamp)` so a shorter generic header never truncates the explicit `将在 YYYY-MM-DD HH:MM:SS UTC+8 重置` reset time (capped at 24h)
  - `12153` / `Offline user session not found` / `401` → `HTTPStatus: 401`, `Code: "authentication_error"`, `CredentialScoped: true`
  - `11140` + ban/unusual-activity or `request illegal` → `HTTPStatus: 403`, `Code: "permission_error"`, `CredentialScoped: true`
  - `11128`/`11-128` channel check (after fallback fails) → `HTTPStatus: 502`, `Code: "channel_check_failed"`
  - `11115` prompt too long / `11135` invalid image / `11148` tool mismatch / `11151` empty message / `11133` invalid params / `11101` / content policy → `HTTPStatus: 400`, `Code: "request_scoped"`
  - Pre-HTTP transport failures → `HTTPStatus: 502`, `Code: "transient_transport"`, `Retryable: true`
  - Truncated accepted stream → `HTTPStatus: 502`, `Code: "stream_truncated"`
  - `executor.count_tokens` → `HTTPStatus: 501`, `Code: "not_implemented"`
- **Pre-first-byte transport retry (`internal/executor/executor.go`)**:
  - `Execute` and `ExecuteStreamWithID` wrap `host.http.do` / `host.http.do_stream` in a bounded retry (3 attempts, 6s total budget, exponential backoff + jitter) strictly for transport errors before any HTTP response is returned.
  - The already-prepared request bytes are reused across attempts. An HTTP response (even 5xx) is never retried, and after the first stream chunk is emitted post-response failures stay `stream_truncated`.
- **Quota exhaustion observer**:
  - When `ClassifyHTTPError` yields `credential_quota`, the executor notifies `SetQuotaErrorObserver(authIndex)` (wired in `internal/plugin/rpc.go` to `Scheduler.MarkQuotaExhausted`).

---

## 6. QuotaProvider (CPAMP v2 Compatible)

- `quota.fetch` queries `POST {billingBase}{resourcePath}` (personal `get-user-resource` with `ProductCode: "p_tcaca"`, `Status: [0, 3]`, 101-year window; enterprise fallback `/v2/billing/meter/get-enterprise-user-usage` when `enterprise_id` is set and personal yields empty).
- Filters packages to credit units (`CapacityUnit`/`OriginUnit` empty or `"credits"`), preferring `CycleCapacity*` when `CycleCapacitySize > 0`, clamping `remain` into `[0, size]`, parsing `CycleEndTime` as UTC+8 wall clock (`2006-01-02 15:04:05`) converted to RFC3339 ISO-8601 `resetTime` for CPAMP v2's `resolveAbsoluteQuotaReset`.
- Populates `QuotaFetchResponse`:
  - `Subscription`: `{Plan: "WorkBuddy CN"|"WorkBuddy Global", TierName: activePackageSummary, TierID: region}`
  - `Summary`: `credits_remaining`, `credits_used`, `credits_total`, `active_packages`
  - `Groups`: `"Credits Overview"` (overall bucket) + `"Active Packages"` (one bucket per active credit package with clamped `remainingFraction` in `[0, 1]`, RFC3339 `resetTime`, and description `remain / size credits`).

---

## 7. Built-in Background Task Scheduler

- **Host state integration**: Enumerates `workbuddy-cn` and `workbuddy-global` accounts via `host.auth.list`, loads payloads via `host.auth.get` and runtime metadata via `host.auth.get_runtime`, persists refreshed tokens or auto-disabled flags via `host.auth.save`, performs HTTP via `host.http.do`, and logs via `host.log`.
- **Task matrix**:
  - **Quota exhaustion recovery** (gated on observed credit recovery): when an inference call hit `credential_quota` (`14018`), `Scheduler.MarkQuotaExhausted` marks the credential (the executor passes `ExecutorRequest.AuthID` = CPA `auth.ID`/file ID, which the scheduler translates to the runtime `auth_index` via the enumeration mapping; HTTP 200 in-stream 14018 envelopes notify the same observer); a fresh balance snapshot that observes `remaining <= 0` (and not unlimited) on an enabled account also marks it. Recovery is NOT triggered blindly before each task. Only when an enabled, previously marked credential observes a fresh balance snapshot with `remaining > 0` or `unlimited` (from `QuotaProvider.FetchBalance` observer, check-in, or warm balance fetch) does the scheduler issue one `host.routing.reset_cooldown` callback (at most 3 attempts per CST day; 5m retry backoff only after a failed reset attempt; no-op on older CPA hosts without the callback, with a one-time warning emitted through the scheduler logger). A successful reset clears the marker so subsequent routine balance refreshes never call `reset_cooldown` again. Disabled accounts are never acted on.
  - **Daily check-in** (default hours `[9, 21]`):
    - CN: proactive refresh if expiring within 10m → `POST /v2/billing/meter/daily-checkin`; retry backoff `[5s, 15s, 60s]` applies only to HTTP 5xx and transient `10001`, HTTP 429 is not retried. Already-checked-in (`10001`/`14001` + already markers) is idempotent. The read-only balance refresh runs after the check-in attempt even when it fails with a business error so cached balances and quota recovery stay current.
    - Global: skips check-in explicitly (recorded as `skipped_global_unsupported`) and performs 1 read-only balance query (`get-user-resource`).
  - **Token keepalive** (default hours `[22]`): both CN & Global; refreshes when expiring within 72h, unknown expiry with ≥24h since update, or ≥14 days since last refresh. On `429` skips cleanly; on `12153` / `401` increments `consecutive_auth_failures` and persists `disabled: true` + `disabled_by: "scheduler_auth"` once threshold (`auth_failure_disable_threshold`, default 3) is reached (when `auto_disable_on_auth_rejected: true`), unless that would leave the `(provider, region)` pool with zero enabled accounts (pool-empty guard: the incremented failure counter is still persisted, the credential stays enabled, and a `scheduler auto-disable skipped: would empty provider pool` warning is logged; guarded by a dedicated mutex so concurrent tasks cannot empty the pool). Successful refresh clears only scheduler auto-disables (`IsAutoDisabled()`); manual user disables (`disabled: true` with empty/`"user"` `disabled_by`) are never cleared. Scheduler auto-disabled credentials are probed by keepalive at most once per hour (`skipped_disabled_probe_cooldown` within the cooldown; `recovered_auto_disabled` counted as a success when the refresh recovers and clears the auto-disable; `skipped_disabled_probe_failed` on probe failure without mutating failure state).
  - **Active reporting** (default hours `[10]`): both CN & Global send `activity_report_count` (default 5) full-shape `chat_request_send` events to `{billingBase}/v2/report` (shared `conversationId`, unique `requestId` per event, 1.5s spacing, `userId` required); success requires explicit envelope `code == 0`. CN-only post-report chain after a fully successful report: `GET /activity/growth/streak` (warns on `days == 0`) → forced buddy adoption for buddy-less accounts → daily per-account reward chain (CST-day idempotent): `/billing/meter/claim-gift`, `/billing/meter/claim-compensation`, `GET /activity/growth/reward-state` (falls back to streak state), yesterday makeup via `GET /activity/growth/heatmap` + `POST /activity/growth/makeup-cards/use`, `POST /activity/growth/redeem` for the highest eligible unclaimed `7d`/`14d`/`28d` tier, `GET /activity/growth/lottery/chances` + `POST /activity/growth/lottery/draw`. Global makes zero CN-only calls.
  - **Buddy travel patrol** (default hours `[9, 21]`): **CN-only** (strictly gated out for Global; 0 buddy requests for Global). Checks `/activity/growth/buddy/travel/status`, claims completed trips (records `reward_credit`), departs idle buddy at `location_id: 4`, treats `traveling` as `skipped_traveling` and depart `403 no active buddy` as `skipped_no_active_buddy`. Adoption posts `buddy/agreement {"agree":true}` before `buddy/first`; `400 first_buddy task not completed yet` is `skipped_first_buddy_precondition` with same-day debounce; at most one `buddy/first` per execution.
  - **Experimental seasonal/promotional tasks** (default hours `[12]`, **disabled by default** via `experimental_activity_tasks_enabled: false`): isolated runner for CN-only seasonal/growth endpoints (`/portal/activity/school/tasks`, `GET /v2/activity/growth/tasks`) that never executes unless explicitly enabled. Claims use `POST /activity/growth/tasks/{code}/claim` (no `/v2`) with a `400` fallback to the web domain with web headers; only explicit `code == 0` counts as claimed.
- **OAuth post-login hooks**:
  - Global: `checkGlobalRegistered` treats `code == 0` and `code == 200` as already registered and never submits a region when the check errors; `/billing/area/get-country-code` parses nested JSON-string payloads with `IOS2`/`EnName`/`Code` fields (and legacy `countryCode`/`countryFullName`/`countryName`); `/billing/ide/trial` code `14051` is logged as already claimed.
  - CN check-in `10001`/`14001` with already-checked-in markers is logged as idempotent at info level.
- **Model catalog resilience**: `ModelsForAuth` serves the last-known-good dynamic catalog on refresh errors (429/5xx/network) with a 5-minute failure cooldown before retrying, falling back to static models only when no successful dynamic discovery was ever cached; auth errors still do not poison the cache.
- **Quota package classification**: `CapacityUnit`/`OriginUnit` accepts both `credit` and `credits` (case-insensitive); `point`/`points` and other non-credit units are excluded.
- **Deterministic Daily Random Delay & Per-Account Stagger**:
  - `random_delay_minutes` (0–60, default 0): `sha256(seed + "\x00" + YYYY-MM-DD + "\x00" + hour + "\x00" + taskKind)` mod `(min(minutes*60, 3599) + 1)` seconds. Same deployment + date + hour + task always computes the same slot across restarts without crossing hour boundaries; manual runs bypass random delay.
  - `account_delay_min_seconds` / `account_delay_max_seconds` (0–600, `min <= max`): applied only on scheduled runs between accounts that actually require an upstream request (first account waits 0; skipped accounts don't wait); cancellable via lifecycle context.

---

## 8. CPAMP v2 Config UI, ManagementAPI & Account Detail Drawer Tab

- **`Metadata.ConfigFields`**: Uses strictly CPAMP-supported types (`boolean`, `integer`, `string`, `enum`, `array`, `object`) with explicit defaults and concise descriptions for region endpoints, model prefix/mapping, inference options, scheduler toggles/hours/delays, and experimental task gate.
- **Authenticated ManagementAPI routes** (`/v0/management/<pluginID>/*`):
  - `GET /v0/management/<pluginID>/status` — plugin status, region config summary, scheduler next runs, last run per task
  - `GET /v0/management/<pluginID>/accounts` — discovered CN & Global accounts with cached credits, expiry, disabled status
  - `GET /v0/management/<pluginID>/history` — bounded ring buffer of task execution records
  - `POST /v0/management/<pluginID>/tasks/checkin` — trigger manual check-in / Global balance refresh
  - `POST /v0/management/<pluginID>/tasks/keepalive` — trigger manual keepalive refresh
  - `POST /v0/management/<pluginID>/tasks/activity` — trigger manual activity reporting
  - `POST /v0/management/<pluginID>/tasks/travel` — trigger manual CN travel patrol
  - `POST /v0/management/<pluginID>/tasks/experimental` — trigger manual experimental tasks (returns 403 unless `experimental_activity_tasks_enabled` is true)
  - `GET /v0/management/<pluginID>/account/snapshot` — sanitized account-drawer snapshot JSON (same schema as the embedded `WB_SNAPSHOT`)
  - `POST /v0/management/<pluginID>/account/skip-tasks` — body `{"auth_index":"…","skip_tasks":bool}`; persist the per-account Skip Auto Maintenance flag and return `{"ok":true,"account":…,"snapshot":…}`
  - `POST /v0/management/<pluginID>/account/task` — body `{"auth_index":"…","task":"checkin|keepalive|activity|travel|experimental"}`; run one task for one account (`Trigger: "manual_account"`) and return `{"ok":true,"run":…,"snapshot":…}`
  - `POST /v0/management/<pluginID>/account/growth/refresh` — body `{"auth_index":"…"}`; strictly read-only CN growth probe (only HTTP `GET` on streak, buddy travel status, and `/v2/activity/growth/tasks`) that updates the cached growth summary and returns `{"ok":true,"account":…,"snapshot":…}`. Global and CN enterprise accounts make zero upstream calls.
  - Enriched non-secret account fields on `/accounts` and the drawer snapshot: `is_enterprise`, `disabled_by`, `last_refresh_at`, `expiring_soon`, `earliest_expiry`, `unlimited`, `last_task_at`, `last_task_status`, and CN-only `growth` (daily check-in date/today, streak days, makeup cards, reward summary, buddy travel status/reward/location, growth task claimable/total counts). `GET /account/snapshot` and `/account-tab.html` share one builder; Global accounts never emit `growth`.
- **Account Detail Drawer Tab** (`/v0/resource/plugins/<pluginID>/account-tab.html`):
  - Registered as a `ResourceRoute` (no standalone status page) and declared in the Tier 2 manifest `drawerTabs` for `account-detail` on both `workbuddy-cn` and `workbuddy-global`.
  - Native CPAMP drawer cards (`@layer cpamp-fallback, cpamp-base` fallback kit): conditional 7-day expiring-credits banner (with a View Quota `open-tab` shortcut), account/session card (masked UID, personal/enterprise, expiry + relative hint, last refresh, auth failures, disabled provenance, re-authenticate), Skip Auto Maintenance switch (region-specific hint), an always-visible **Activity & Growth** section (CN personal: read-only live probe via `刷新状态` + `执行活动`, streak/makeup cards, buddy travel, growth task claimable/total, experimental switch pill; CN enterprise: not-applicable note; Global: `国际版范围` badge with balance-sync and activity-heartbeat summary), maintenance task table with per-task Run Now buttons (CN always lists the `experimental` growth-events row, marked `未启用` with a disabled button when the plugin toggle is off), and up to 8 recent runs for the account. Global `checkin` + `skipped_global` outcomes render as a green `已同步余额` success with localized detail.
  - Controls call the fixed declared plugin routes (`/<pluginID>/account/snapshot`, `/<pluginID>/account/skip-tasks`, `/<pluginID>/account/task`, `/<pluginID>/account/growth/refresh`) through `window.parent.__CPAMP_PLUGIN_HOST__.request` only after verifying the `plugin-routes` capability and declared routes via `getBridgeContext(window)`; mutations refresh the drawer snapshot in place and emit channel-token-gated `cpamp:plugin-action` notifications.
  - Strictly compatible with opaque origin (`Origin: null`): zero `localStorage`/`sessionStorage`/`document.cookie`, zero `fetch()`/XHR, zero external CDN links, `textContent`-only rendering of snapshot data.
  - Consumes `cpamp:plugin-host-context` / `cpamp:plugin-theme` / `cpamp:plugin-locale` (`version === 1`) for light/dark `theme`, `themeAttribute`, `hostAttribute`, CSS `variables`, direction, locale (`zh-CN`/`zh-TW`/`en`), and channel-token-gated resize/action messages.
