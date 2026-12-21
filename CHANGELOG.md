# Changelog

All notable changes to `cpamp-workbuddy` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-21

### Added
- **Dual-Region CPA v8 Plugin (`workbuddy-cn` & `workbuddy-global`)**: Single C-ABI shared library (`ABIVersion=1`, `SchemaVersion=15`, `CLIProxyAPI v8.1.29+`) with independent OAuth login cards, isolated static/dynamic model catalogs, and strict executor region fencing.
- **OpenAI-Compatible Streaming & Non-Streaming Executor**: Pre-first-byte transport retries, `/v2` to `/console` channel fallback (`11128`), DeepSeek thinking/effort preservation, structured `pluginabi.Error` classification (`14018` credential quota + balance-recovery `host.routing.reset_cooldown`, `6004` model-scoped rate limit with `UTC±N` / ISO-8601 reset parsing and truncated/wrapped JSON fallback, `11158` free-tier model restriction → `404`).
- **Native QuotaProvider**: Concise plan names, localized quota summaries/packages, 7-day expiring credits tracking, and earliest expiry detection.
- **Lifecycle-Managed Background Scheduler**: CN daily check-in (including HTTP 400/409 idempotent already-checked-in handling), Global read-only balance sync, proactive token keepalive with pool-empty guard and hourly auto-disabled recovery probe, CN/Global activity reporting, CN streak/reward chain and buddy travel patrol, and opt-in CN growth-event reward claiming.
- **CPAMP v2 Tier 2 Native Account Drawer (`WorkBuddy` Tab)**:
  - Native CPAMP CSS cascade layer alignment (`@layer cpamp-fallback, cpamp-base`), light/dark theme sync, `zh-CN`/`zh-TW`/`en` localization, and browser local timezone formatting.
  - Conditional 7-day expiring-credits banner with **View Quota** shortcut, account/session lifecycle summary with **Re-authenticate** and per-account **Skip Auto Maintenance** toggle, always-visible **Activity & Growth** section (CN read-only live probe + in-drawer global toggle for `experimental_activity_tasks_enabled` via CPAMP's config bridge), per-task **Run Now** controls, and localized **Recent Runs**.
- **Chinese Plugin Config Descriptions**: Localized all 33 `Metadata.ConfigFields` descriptions for CPAMP v2's plugin configuration drawer.
- **Cross-Platform Build & Release Pipeline**: GitHub Actions CI and multi-platform Release workflows (`linux/amd64`, `linux/arm64` on Debian 12 Bookworm `GLIBC <= 2.36`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`) producing CPA `pluginstore`-compatible `.zip` archives and `checksums.txt`.
