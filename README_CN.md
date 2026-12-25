# cpamp-workbuddy

[English](README.md) | 简体中文 | [更新日志](CHANGELOG.md)

面向 **CLIProxyAPI v8**（`ABIVersion=1`、`SchemaVersion=15`）与 **CPAMP v2** 的原生 C-ABI 插件，将 **WorkBuddy 国内版（`workbuddy-cn`）** 与 **WorkBuddy 国际版（`workbuddy-global`）** 集成到单个动态库（`.so` / `.dylib` / `.dll`）中，兼容 `CLIProxyAPI v8.1.29+`（旧版 CPA 与 Tier 1 CPAMP 自动降级兼容）。

## 核心能力

- **双区 OAuth 与严格模型隔离**
  - 单插件同时注册 `workbuddy-cn` 与 `workbuddy-global` 两个独立 OAuth 提供方，支持 CPAMP v2 一键扫码/网页登录与自动轮询；
  - 独立维护国内版与国际版静态/动态模型目录，执行层强制校验区域围栏（跨区请求返回结构化 `404 model_not_found`）；
  - 完整兼容 CPA 原生 `oauth-model-alias`、`oauth-excluded-models`、账号级 `prefix`，以及插件级 `cn_model_prefix` / `global_model_prefix` / `*_model_mapping`。
- **流式 / 非流式推理与生产级错误分类**
  - OpenAI 兼容输入输出，自动复用 CPA v8 协议转换（支持 Claude、Responses、Gemini 等客户端）；
  - 内置请求前有限重试、`/v2` → `/console` 通道回退（`11128`）、DeepSeek 思考档位保护；
  - 精准识别并映射 `14018`（凭证级额度耗尽 + 余额恢复后自动 `reset_cooldown`）、`6004`（模型级限流 + 解析 `UTC±N` 精确恢复时间，兼容截断 JSON / HTTP 500 包裹）、`11158`（免费套餐模型限制 → `404 model_not_found`）。
- **原生额度上报与后台维护调度器**
  - 原生实现 `QuotaProvider`，上报总积分、套餐名、分包余量与到期时间；
  - 内置生命周期托管调度器（随配置热更新、优雅停机排空）：
    - **国内版（CN）**：每日签到（兼容 HTTP 400/409 已签到幂等）、可选令牌保活（`keepalive_enabled` / `proactive_refresh_enabled` 默认关闭，由 CPA 宿主统一负责自动刷新以避免一次性 RT 竞态）、活跃心跳 + 连登/补签卡/领奖/抽奖/首次领养伙伴、伙伴漫游巡检，以及默认关闭的成长活动领奖；支持 `cn_profile`（`legacy` / `desktop` / `cli-linux`）按登录签发绑定出站身份套件；
    - **国际版（Global）**：只读余额同步、可选令牌保活、活跃心跳（严格不发任何国内版专属签到/漫游请求，不受 `cn_profile` 影响）；
    - 自动停用带有防清空池保护与 1 小时低频恢复探针，且绝不覆盖用户手动禁用状态。
- **CPAMP v2 原生抽屉与中文配置**
  - 提供 Tier 2 扩展清单（Manifest v1）、官方 SVG Logo 与「WorkBuddy」凭证详情抽屉 Tab；
  - 抽屉与 CPAMP 浅/深色主题及 `zh-CN` / `zh-TW` / `en` 实时同步，支持浏览器本地时区展示、7 天到期积分预警条、单账号「跳过自动维护任务」开关、单账号立即执行任务、国内版只读实时刷新成长状态，以及抽屉内一键开关全局成长活动领奖；
  - 插件管理页面全部配置项均提供中文说明。

## 安装方式

### 方式一：通过 GitHub Release 安装（支持 CPAMP 插件商店）

每个 GitHub Release 均附带符合 CPA `pluginstore` 规范的预编译包与 `checksums.txt`：
- `cpamp-workbuddy_<version>_linux_amd64.zip`（Debian 12 Bookworm 构建，`GLIBC <= 2.36`）
- `cpamp-workbuddy_<version>_linux_arm64.zip`（Debian 12 Bookworm 构建，`GLIBC <= 2.36`）
- `cpamp-workbuddy_<version>_darwin_arm64.zip` / `cpamp-workbuddy_<version>_darwin_amd64.zip`
- `cpamp-workbuddy_<version>_windows_amd64.zip`

可直接通过 CPAMP v2 插件商店的 `github-release` 来源一键安装/更新，或手动下载对应平台压缩包并核对 `checksums.txt`，将根目录的动态库文件放到 CPA 插件目录后重载/重启 `cli-proxy-api`：

```text
<cpa-dir>/plugins/<goos>/<goarch>/cpamp-workbuddy.<ext>
```

### 方式二：源码编译

需要 Go `1.26.11+`、`CGO_ENABLED=1` 及 C 编译工具链（Linux Docker/NAS 环境建议使用 `golang:1.26.11-bookworm` 容器编译）：

```bash
make all
mkdir -p <cpa-dir>/plugins/$(go env GOOS)/$(go env GOARCH)
cp dist/$(go env GOOS)/$(go env GOARCH)/cpamp-workbuddy.so \
   <cpa-dir>/plugins/$(go env GOOS)/$(go env GOARCH)/
```

在 CPA `config.yaml` 中启用插件（或在 CPAMP v2「插件管理」页面可视化启用与配置）：

```yaml
plugins:
  enabled: true
  dir: plugins
  configs:
    cpamp-workbuddy:
      enabled: true
      # 国内版新登录出站身份档位（legacy | desktop | cli-linux），不影响国际版
      cn_profile: legacy
      # 令牌保活、任务前预刷新与自动停用写盘默认关闭，默认模式下由 CPA 宿主独占物理 auth JSON 写权
      keepalive_enabled: false
      proactive_refresh_enabled: false
      auto_disable_on_auth_rejected: false
```

## 已知边界

1. **凭证列表额度文案语言**：受当前 `QuotaFetchRequest` ABI 未携带界面语言及 CPAMP `v2.0.0-rc.1` 通用额度直出机制限制，凭证列表中的套餐与额度文案默认展示简体中文；「WorkBuddy」抽屉 Tab 支持 `zh-CN` / `zh-TW` / `en` 动态切换。
2. **成长活动任务（`experimental_activity_tasks_enabled`）**：默认关闭，可在国内版「WorkBuddy」抽屉中直接开启（全局插件配置，对所有国内版账号生效）；当前采用保守策略，仅自动扫描并领取已完成活动奖励，不模拟前置交互事件。
3. **子目录凭据文件与 opt-in `host.auth.save`**：默认模式下（`keepalive_enabled=false`、`proactive_refresh_enabled=false`、`auto_disable_on_auth_rejected=false`）插件对 CPA 物理 auth JSON 严格零写入（`host.auth.save` 调用次数为 0）。仅在显式开启上述 opt-in 写盘开关或手工切换 `skip_tasks` 时才会调用 CPA `host.auth.save`；由于 CPA `host.auth.save` 仅接受 `AuthDir` 根目录文件名，插件在检测到凭据位于子目录时会拒绝盲写以防止覆盖根目录同名文件。
## 许可证

MIT — 详见 [`LICENSE`](LICENSE)（包含上游 `workbuddy2api` 的 MIT 致谢声明）。
