# cpamp-workbuddy

Native **CLIProxyAPI v8** (`ABIVersion=1`, `SchemaVersion=13`) + **CPAMP v2** C-ABI plugin integrating **WorkBuddy CN** (`workbuddy-cn`) and **WorkBuddy Global** (`workbuddy-global`) into a single shared library (`.so`).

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
  - Structured `pluginabi.Error` envelopes carrying `http_status`, `retry_after_seconds`, `credential_scoped`, and CPA routing codes (`credential_quota`, `transient_rate_limit`, `model_not_found`, `request_scoped`, `stream_truncated`, `transient_transport`, `not_implemented`).
- **Native `QuotaProvider`**
  - Serves `GET`/`POST /v8/management/plugins/<id>/quota` for both `workbuddy-cn` and `workbuddy-global` credentials, returning CPAMP v2-compatible `Subscription`, `Summary`, `Groups`, and `Buckets` (remaining credits, active packages, RFC3339 reset timestamps).
- **Built-in Lifecycle-Managed Background Scheduler**
  - Runs inside CPA using `host.auth.*` and `host.http.do` callbacks; hot-reloads on `plugin.reconfigure` and drains cleanly on `plugin.quiesce` / `shutdown`.
  - Daily check-in for CN (with throttle retry and already-checked-in idempotency) + read-only balance refresh for Global.
  - Proactive near-expiry token keepalive (72h / 24h unknown / 14d rotation) with optional auto-disable on repeated 401/12153 rejections.
  - Routine daily activity reporting (CN & Global) and CN-only buddy travel patrol (strictly gated out for Global).
  - Deterministic daily random delay window (`random_delay_minutes`) and per-account stagger (`account_delay_min_seconds` / `account_delay_max_seconds`).
  - Seasonal/promotional activity tasks isolated behind `experimental_activity_tasks_enabled: false`.
- **CPAMP v2 Visual Config, ManagementAPI & Sandboxed Status Page**
  - Native `Metadata.ConfigFields` schema rendered in CPAMP v2's plugin config drawer.
  - Authenticated `/v0/management/<pluginID>/*` JSON endpoints for status, accounts, task history, and manual triggers.
  - Read-only SSR HTML status page at `/v0/resource/plugins/<pluginID>/status` built for CPAMP v2's opaque-origin iframe (`sandbox="allow-scripts allow-forms"`, zero cookies/`localStorage`/management fetches) with `cpamp:plugin-theme` v1 light/dark theme sync.

## Requirements

- Go `1.26.11+` with `CGO_ENABLED=1` and a C toolchain (`gcc` / `clang`)
- CLIProxyAPI `v8.1.28+` (`ABIVersion=1`, `SchemaVersion=13`)
- Optional: CPAMP v2 for visual plugin configuration, OAuth login cards, credit quota display, and embedded status page

## Building

```bash
# Build dist/<GOOS>/<GOARCH>/workbuddy-v0.1.0.so and verify exported cliproxy_plugin_init symbol
make all

# Override plugin ID or version
make build PLUGIN_ID=workbuddy VERSION=0.1.0

# Run full race-enabled unit and C-ABI integration test suite
make test
```

## Installing into CLIProxyAPI v8

Copy the compiled shared library into CPA's platform plugin directory:

```bash
mkdir -p <cpa-dir>/plugins/$(go env GOOS)/$(go env GOARCH)
cp dist/$(go env GOOS)/$(go env GOARCH)/workbuddy-v0.1.0.so \
   <cpa-dir>/plugins/$(go env GOOS)/$(go env GOARCH)/
```

Enable plugins globally and configure `workbuddy` in CPA's `config.yaml`:

```yaml
plugins:
  enabled: true
  dir: plugins
  configs:
    workbuddy:
      enabled: true
      priority: 0
      # Optional plugin-level dual-region prefixes (additive to CPA native prefix/alias)
      cn_model_prefix: ""
      global_model_prefix: ""
      cn_model_mapping: {}
      global_model_mapping: {}
      # Inference behavior
      ua_style: desktop
      reasoning_as_content: true
      sanitize_prompts: true
      post_login_checkin: true
      # Background scheduler
      scheduler_enabled: true
      checkin_enabled: true
      checkin_hours: [9, 21]
      keepalive_enabled: true
      keepalive_hours: [22]
      activity_enabled: true
      activity_hours: [10]
      activity_report_count: 5
      travel_enabled: true
      travel_hours: [9, 21]
      random_delay_minutes: 0
      account_delay_min_seconds: 0
      account_delay_max_seconds: 0
      auto_disable_on_auth_rejected: true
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
    workbuddy:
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

## ManagementAPI & Status Page

Authenticated ManagementAPI endpoints (replace `<pluginID>` with the `.so` basename ID, default `workbuddy`):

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

Read-only embedded status page:
- `/v0/resource/plugins/<pluginID>/status` (mounted in CPAMP v2 under the **WorkBuddy** plugin menu item).

## Architecture

See [`docs/design.md`](docs/design.md) for the complete architecture, wire contracts, error classification table, and scheduler invariants.

## License

MIT — see [`LICENSE`](LICENSE) (includes upstream MIT attribution for `workbuddy2api`).
