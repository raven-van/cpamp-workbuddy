# cpamp-workbuddy

English | [简体中文](README_CN.md) | [Changelog](CHANGELOG.md)

Native **CLIProxyAPI v8** (`ABIVersion=1`, `SchemaVersion=15`) + **CPAMP v2** C-ABI plugin integrating **WorkBuddy CN** (`workbuddy-cn`) and **WorkBuddy Global** (`workbuddy-global`) into a single shared library (`.so` / `.dylib` / `.dll`), built for CLIProxyAPI `v8.1.29+` while degrading gracefully on older CPA builds and Tier 1 CPAMP hosts.

## Capabilities

- **Dual-Region OAuth & Provider Isolation**
  - Registers two independent OAuth providers in one binary: `workbuddy-cn` and `workbuddy-global` (both compatible with CPAMP v2's OAuth bridge).
  - Full `StartLogin`, `PollLogin`, `ParseAuth` (native + legacy `workbuddy2api` flat/nested JSON), and per-account single-flight `RefreshAuth`.
  - Separate static and dynamic model catalogs (`ModelProvider.StaticModels` via `Registrations` and `ModelsForAuth`) keyed strictly on `workbuddy-cn` vs `workbuddy-global`.
  - Strict region fence in `ProviderExecutor`: resolves upstream model IDs strictly inside the credential's region and rejects cross-region model mismatches with structured `pluginabi` HTTP `404` (`model_not_found`).
  - Fully compatible with CPA native `oauth-model-alias`, `oauth-excluded-models`, and per-account `prefix`, plus optional plugin-level `cn_model_prefix`, `global_model_prefix`, `cn_model_mapping`, and `global_model_mapping`.
- **Streaming & Non-Streaming `ProviderExecutor`**
  - OpenAI-compatible input/output (`executor_input_formats: ["openai"]`, `executor_output_formats: ["openai"]`), leveraging CPA v8's built-in format translators (Claude, Responses, Gemini, etc.).
  - Region-accurate endpoints, headers, User-Agent profiles, DeepSeek thinking/effort clamping (preserving Global `deepseek-v4.1-flash` `max` effort), `reasoning_as_content` fallback, `/v2` → `/console` channel-check fallback (`11128`), and async `host.stream.emit`/`host.stream.close` bridging.
  - Bounded pre-first-byte transport retry (3 attempts / 6s budget, reusing prepared request bytes; never retries an HTTP response or post-chunk stream failures).
  - Structured `pluginabi.Error` envelopes carrying `http_status`, `retry_after_seconds`, `credential_scoped`, and CPA routing codes (`credential_quota`, `transient_rate_limit`, `model_not_found`, `request_scoped`, `stream_truncated`, `transient_transport`, `not_implemented`), including PHX nested `error.data` envelopes (`14018`), model-scoped `6004` reset timestamps, and free-tier `11158` → `404 model_not_found`.
  - Credential-wide quota exhaustion (`14018`) is reported to the scheduler (the executor's `req.AuthID` is translated to the runtime `auth_index`), which issues a bounded `host.routing.reset_cooldown` callback only after a fresh balance snapshot observes credit recovery (`remaining > 0` or `unlimited`) on an enabled account (`no-op` on older CPA hosts, with a one-time warning).
- **Native `QuotaProvider`**
  - Serves `GET`/`POST /v8/management/plugins/<id>/quota` for both `workbuddy-cn` and `workbuddy-global` credentials, returning CPAMP v2-compatible `Subscription`, `Summary`, `Groups`, and `Buckets` (remaining credits, active packages, RFC3339 reset timestamps).
  - Known quota strings (plan/package labels, `积分` units, expiry and summary labels) use a Simplified Chinese fallback for both regions because the pinned `QuotaFetchRequest` ABI carries no locale field and the plugin has no locale config; unknown package names are preserved verbatim.
- **Built-in Lifecycle-Managed Background Scheduler**
  - Runs inside CPA using `host.auth.*` and `host.http.do` callbacks; hot-reloads on `plugin.reconfigure` and drains cleanly on `plugin.quiesce` / `shutdown`.
  - Daily check-in for CN (5xx/`10001`-only retry backoff, already-checked-in idempotency, balance refresh even after business failure) + read-only balance refresh for Global.
  - Proactive near-expiry token keepalive (72h / 24h unknown / 14d rotation) with optional auto-disable on repeated 401/12153 rejections; scheduler auto-disables carry `disabled_by: "scheduler_auth"`, never empty a provider/region pool (pool-empty guard), and successful refreshes never clear manual user disables. Auto-disabled credentials are probed by keepalive at most once per hour and recover on a successful refresh.
  - Routine daily activity reporting (CN & Global, full `chat_request_send` event shape, 1.5s spacing) with a CN-only post-report streak/reward chain (streak, gift/compensation, reward-state, makeup, redeem, lottery, forced buddy adoption; daily idempotent) and CN-only buddy travel patrol (strictly gated out for Global; agreement-before-adopt, precondition/no-buddy skips, `location_id: 4`).
  - Deterministic daily random delay window (`random_delay_minutes`) and per-account stagger (`account_delay_min_seconds` / `account_delay_max_seconds`).
  - Seasonal/promotional activity tasks isolated behind `experimental_activity_tasks_enabled: false`.
- **CPAMP v2 Visual Config, Tier 2 Open-Access Extension & Embedded Views**
  - Native `Metadata.ConfigFields` schema with Chinese field descriptions rendered in CPAMP v2's plugin config drawer.
  - **Tier 2 Extension Manifest v1** at `GET /v0/management/cpamp-ext/<pluginID>/manifest`: opts into the native UI kit, declares localized provider branding (`WorkBuddy CN` / `WorkBuddy Global`), unified OAuth metadata (browser flow, `supportsCallback: false`), logo assets, and the `account-detail` drawer tab named `WorkBuddy`. Older CPAMP hosts that do not fetch the manifest continue working unchanged.
  - Authenticated `/v0/management/<pluginID>/*` JSON endpoints for status, accounts, task history, and manual triggers.
  - **Account detail drawer tab** at `/v0/resource/plugins/<pluginID>/account-tab.html`: CPAMP-native drawer cards with a conditional 7-day expiring-credits warning banner, account/session summary (masked UID, personal/enterprise type, expiry + relative hint, last refresh, auth failures, disabled state, re-authenticate), interactive **Skip Auto Maintenance** switch, per-task **Run Now** buttons, **Re-authenticate** and **View Quota** shortcuts, an always-visible **Activity & Growth** section (CN personal: read-only live probe via **Refresh Status** plus **Run Activity**, streak/makeup cards, buddy travel, growth task claimable/total, and an in-drawer global toggle for `experimental_activity_tasks_enabled` via CPAMP's `target: "config"` bridge; CN enterprise: not-applicable note; Global: balance-sync and activity-heartbeat summary), maintenance task schedule table (CN always lists the `experimental` growth-events row), and up to 8 recent runs for the account. Controls use CPAMP's host bridge (`window.parent.__CPAMP_PLUGIN_HOST__` / `cpamp:plugin-request`) for declared routes and plugin config patches, refresh in place, emit gated `cpamp:plugin-action` notifications, and keep zero cookies/`localStorage`/management fetches with live light/dark + `zh-CN`/`zh-TW`/`en` host sync.

## Requirements

- Go `1.26.11+` with `CGO_ENABLED=1` and a C toolchain (`gcc` / `clang`)
- CLIProxyAPI `v8.1.29+` (`ABIVersion=1`, `SchemaVersion=15`); older CPA builds (`< v8.1.29`) remain supported at runtime with reduced plugin ABI surface
- Optional: CPAMP v2 for visual plugin configuration, Tier 2 extension manifest, OAuth login cards, credit quota display, and account drawer tab

## Building

```bash
# Build dist/<GOOS>/<GOARCH>/cpamp-workbuddy.so and verify exported cliproxy_plugin_init symbol
make all

# Override plugin ID or version
make build PLUGIN_ID=cpamp-workbuddy VERSION=0.1.0

# Run full race-enabled unit and C-ABI integration test suite
make test
```

## Installing into CLIProxyAPI v8 / CPAMP v2

### Option 1: GitHub Release (CPAMP Plugin Store or Prebuilt Archive)

Each GitHub Release publishes CPA `pluginstore`-compatible archives named `cpamp-workbuddy_<version>_<goos>_<goarch>.zip` alongside `checksums.txt`:
- `linux/amd64` and `linux/arm64` (built on Debian 12 Bookworm, `GLIBC <= 2.36` for broad Docker/NAS compatibility)
- `darwin/arm64` and `darwin/amd64`
- `windows/amd64`

You can install directly via CPAMP v2's Plugin Store (`github-release`) or download the matching `.zip`, verify it against `checksums.txt`, extract the library (`cpamp-workbuddy.so` / `.dylib` / `.dll`), and place it in:

```text
<cpa-dir>/plugins/<goos>/<goarch>/cpamp-workbuddy.<ext>
```

### Option 2: Build from Source

Copy the compiled shared library into CPA's platform plugin directory and restart/reload `cli-proxy-api`:

```bash
make all
mkdir -p <cpa-dir>/plugins/$(go env GOOS)/$(go env GOARCH)
cp dist/$(go env GOOS)/$(go env GOARCH)/cpamp-workbuddy.so \
   <cpa-dir>/plugins/$(go env GOOS)/$(go env GOARCH)/
```

Enable plugins globally and configure `cpamp-workbuddy` in CPA's `config.yaml`:

```yaml
plugins:
  enabled: true
  dir: plugins
  configs:
    cpamp-workbuddy:
      enabled: true
      priority: 0
      # Optional plugin-level dual-region prefixes (additive to CPA native prefix/alias)
      cn_model_prefix: ""
      global_model_prefix: ""
      cn_model_mapping: {}
      global_model_mapping: {}
      # Inference & CN outbound identity profile (legacy | desktop | cli-linux)
      cn_profile: legacy
      ua_style: desktop
      reasoning_as_content: true
      sanitize_prompts: true
      post_login_checkin: true
      # Background scheduler (CPA host owns automatic token refresh by default)
      scheduler_enabled: true
      checkin_enabled: true
      checkin_hours: [9, 21]
      keepalive_enabled: false
      keepalive_hours: [22]
      proactive_refresh_enabled: false
      activity_enabled: true
      activity_hours: [10]
      activity_report_count: 5
      travel_enabled: true
      travel_hours: [9, 21]
      random_delay_minutes: 0
      account_delay_min_seconds: 0
      account_delay_max_seconds: 0
      auto_disable_on_auth_rejected: false
      auth_failure_disable_threshold: 3
      experimental_activity_tasks_enabled: false
```

## Dual-Region Model Isolation Examples

### Option A: CPA Native `oauth-model-alias` & `oauth-excluded-models`

Because `workbuddy-cn` and `workbuddy-global` are independent CPA providers, CPA's native per-channel configuration works directly:

```yaml
oauth-model-alias:
  workbuddy-cn:
    - name: deepseek-v4.1-flash
      alias: wb-cn-deepseek
  workbuddy-global:
    - name: gpt-6-astra
      alias: wb-global-astra
    - name: deepseek-v4.1-flash
      alias: wb-global-deepseek

oauth-excluded-models:
  workbuddy-cn:
    - hy3-preview
  workbuddy-global:
    - fast-model
```

### Option B: Plugin-Level Region Prefixes & Mappings (Editable in CPAMP v2)

```yaml
plugins:
  configs:
    cpamp-workbuddy:
      enabled: true
      cn_model_prefix: "wb-cn/"
      global_model_prefix: "wb-global/"
      cn_model_mapping:
        fast-cn: "deepseek-v4-flash"
      global_model_mapping:
        frontier-global: "gpt-6-astra"
```

Cross-region requests (for example sending `wb-global/gpt-6-astra` or `gpt-6-astra` to a `workbuddy-cn` credential, or `wb-cn/deepseek-v4-pro` to a `workbuddy-global` credential) are rejected by the executor's region fence with HTTP `404` (`model_not_found`).

## OAuth Login in CPAMP v2

Once enabled, CPAMP v2 automatically displays two custom OAuth login cards:
- **WorkBuddy CN** (`GET /v0/management/workbuddy-cn-auth-url`)
- **WorkBuddy Global** (`GET /v0/management/workbuddy-global-auth-url`)

Both use CPAMP v2's standard status polling (`GET /v0/management/get-auth-status?state=...`) and persist separate region-tagged credential files (`workbuddy-cn-<uid>.json` and `workbuddy-global-<uid>.json`).

## ManagementAPI & Embedded Resources

Authenticated ManagementAPI endpoints (replace `<pluginID>` with the `.so` basename ID, default `cpamp-workbuddy`):

| Method | Path | Description |
|---|---|---|
| `GET` | `/v0/management/<pluginID>/status` | Plugin config summary, scheduler next/last runs, account counts |
| `GET` | `/v0/management/<pluginID>/accounts` | Discovered CN & Global accounts, masked UIDs, cached balances |
| `GET` | `/v0/management/<pluginID>/history?limit=50` | Recent task execution history (1–200) |
| `POST` | `/v0/management/<pluginID>/tasks/checkin` | Run CN daily check-in + Global read-only balance refresh |
| `POST` | `/v0/management/<pluginID>/tasks/keepalive` | Run near-expiry token keepalive check |
| `POST` | `/v0/management/<pluginID>/tasks/activity` | Run activity reporting (+ CN streak rewards) |
| `POST` | `/v0/management/<pluginID>/tasks/travel` | Run CN buddy travel patrol (skips Global) |
| `POST` | `/v0/management/<pluginID>/tasks/experimental` | Run gated seasonal tasks (`403` unless `experimental_activity_tasks_enabled: true`) |
| `GET` | `/v0/management/<pluginID>/account/snapshot` | Sanitized account-drawer snapshot JSON (same schema as embedded `WB_SNAPSHOT`; enriched account fields, CN-only growth/travel summary, no secrets) |
| `POST` | `/v0/management/<pluginID>/account/skip-tasks` | Body `{"auth_index":"…","skip_tasks":bool}` — persist per-account Skip Auto Maintenance; returns `{"ok":true,"account":…,"snapshot":…}` (`400` invalid body/empty `auth_index`/missing `skip_tasks`/read-only runtime-only account, `404` not found, `503` scheduler stopped) |
| `POST` | `/v0/management/<pluginID>/account/task` | Body `{"auth_index":"…","task":"checkin\|keepalive\|activity\|travel\|experimental"}` — run one task for one account; returns `{"ok":true,"run":…,"snapshot":…}` (`400` unknown/empty, `403` gated, `404` not found, `409` busy, `503` scheduler stopped) |
| `POST` | `/v0/management/<pluginID>/account/growth/refresh` | Body `{"auth_index":"…"}` — strictly read-only CN growth probe (`GET` streak, buddy travel status, growth tasks); returns `{"ok":true,"account":…,"snapshot":…}` (`400` invalid body/empty `auth_index`, `404` not found, `503` scheduler stopped); Global and CN enterprise accounts make zero upstream calls |
| `GET` | `/v0/management/cpamp-ext/<pluginID>/manifest` | Tier 2 Extension Manifest v1: native UI kit opt-in, localized branding, unified OAuth metadata, account drawer tab declaration |

CPAMP v2 embedded plugin resources (zero external assets, zero cookies/`localStorage`/management fetches):
- `/v0/resource/plugins/<pluginID>/logo.svg` — embedded WorkBuddy SVG logo referenced by the manifest.
- `/v0/resource/plugins/<pluginID>/account-tab.html` — Tier 2 account detail drawer tab named `WorkBuddy`, with account/session card (re-authenticate, skip auto maintenance switch), conditional 7-day expiring-credits banner with View Quota shortcut, always-visible Activity & Growth section (CN live read-only probe, CN enterprise note, Global balance-sync/heartbeat summary), maintenance task table with per-task Run Now buttons (CN includes the gated `experimental` row), recent runs, and gated `cpamp:plugin-action` notifications; live in-place refresh via `/account/snapshot` and `/account/growth/refresh` with `cpamp:plugin-host-context` / `cpamp:plugin-theme` / `cpamp:plugin-locale` sync.

## Known Limitations

- **Credential-list quota localization**: CPA's `QuotaFetchRequest` ABI does not pass a UI locale and CPAMP `v2.0.0-rc.1` renders generic plugin quota labels verbatim; known plan/package names and units therefore default to concise Simplified Chinese in the credential list, while the `WorkBuddy` account drawer tab dynamically syncs `zh-CN` / `zh-TW` / `en`.
- **CN growth event tasks (`experimental`)**: Disabled by default (`experimental_activity_tasks_enabled: false`) and toggleable directly from the CN `WorkBuddy` account drawer (global plugin setting). Only scans and claims already-completed rewards; it does not simulate upstream prerequisite events.

## Architecture

See [`docs/design.md`](docs/design.md) for the complete architecture, wire contracts, error classification table, and scheduler invariants.

## License

MIT — see [`LICENSE`](LICENSE) (includes upstream MIT attribution for `workbuddy2api`).
