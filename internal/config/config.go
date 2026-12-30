package config

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// Config holds plugin runtime configuration parsed from CPA's plugins.configs.<id> YAML subtree.
type Config struct {
	Enabled  bool `yaml:"enabled" json:"enabled"`
	Priority int  `yaml:"priority" json:"priority"`

	// Upstream region & client header settings
	CNProfile            string `yaml:"cn_profile" json:"cn_profile"`
	GlobalChatBase       string `yaml:"global_chat_base" json:"global_chat_base"`
	GlobalBillingBase    string `yaml:"global_billing_base" json:"global_billing_base"`
	GlobalDefaultRegion  string `yaml:"global_default_region" json:"global_default_region"`
	UAStyle              string `yaml:"ua_style" json:"ua_style"`
	ClientVersion        string `yaml:"client_version" json:"client_version"`
	CLIVersion           string `yaml:"cli_version" json:"cli_version"`
	UserAgent            string `yaml:"user_agent" json:"user_agent"`
	DisableDeviceHeaders bool   `yaml:"disable_device_headers" json:"disable_device_headers"`
	DeviceToken          string `yaml:"device_token" json:"device_token"`
	// Optional plugin-level dual-region model isolation & mapping overrides
	// (fully additive to CPA native oauth-model-alias, oauth-excluded-models, and per-account prefix)
	CNModelPrefix      string            `yaml:"cn_model_prefix" json:"cn_model_prefix"`
	GlobalModelPrefix  string            `yaml:"global_model_prefix" json:"global_model_prefix"`
	CNModelMapping     map[string]string `yaml:"cn_model_mapping" json:"cn_model_mapping"`
	GlobalModelMapping map[string]string `yaml:"global_model_mapping" json:"global_model_mapping"`

	// Inference & OAuth options
	ReasoningAsContent bool `yaml:"reasoning_as_content" json:"reasoning_as_content"`
	SanitizePrompts    bool `yaml:"sanitize_prompts" json:"sanitize_prompts"`
	PostLoginCheckin   bool `yaml:"post_login_checkin" json:"post_login_checkin"`

	// CN soft rate limiting and cascading revocation circuit breaker settings
	CNMaxRPM                         int  `yaml:"cn_max_rpm" json:"cn_max_rpm"`
	CNRateLimitMaxWaitSeconds        int  `yaml:"cn_rate_limit_max_wait_seconds" json:"cn_rate_limit_max_wait_seconds"`
	CNRevocationBreakerEnabled       bool `yaml:"cn_revocation_breaker_enabled" json:"cn_revocation_breaker_enabled"`
	CNRevocationBreakerThreshold     int  `yaml:"cn_revocation_breaker_threshold" json:"cn_revocation_breaker_threshold"`
	CNRevocationBreakerWindowSeconds int  `yaml:"cn_revocation_breaker_window_seconds" json:"cn_revocation_breaker_window_seconds"`
	CNRevocationBreakerPauseMinutes  int  `yaml:"cn_revocation_breaker_pause_minutes" json:"cn_revocation_breaker_pause_minutes"`

	// CN desktop 5.13.x wire profile, session lifecycle, payload extensions, and conditional gzip
	CNWireProfileEnabled      bool   `yaml:"cn_wire_profile_enabled" json:"cn_wire_profile_enabled"`
	CNSessionLifecycleEnabled bool   `yaml:"cn_session_lifecycle_enabled" json:"cn_session_lifecycle_enabled"`
	CNDeviceName              string `yaml:"cn_device_name" json:"cn_device_name"`
	CNDesktopClientVersion    string `yaml:"cn_desktop_client_version" json:"cn_desktop_client_version"`
	CNDesktopCLIVersion       string `yaml:"cn_desktop_cli_version" json:"cn_desktop_cli_version"`
	CNDesktopBodyExtensions   bool   `yaml:"cn_desktop_body_extensions" json:"cn_desktop_body_extensions"`
	RequestGzipThresholdBytes int    `yaml:"request_gzip_threshold_bytes" json:"request_gzip_threshold_bytes"`

	// Built-in background scheduler settings
	SchedulerEnabled                 bool   `yaml:"scheduler_enabled" json:"scheduler_enabled"`
	CheckinEnabled                   bool   `yaml:"checkin_enabled" json:"checkin_enabled"`
	CheckinHours                     []int  `yaml:"checkin_hours" json:"checkin_hours"`
	KeepaliveEnabled                 bool   `yaml:"keepalive_enabled" json:"keepalive_enabled"`
	KeepaliveHours                   []int  `yaml:"keepalive_hours" json:"keepalive_hours"`
	ProactiveRefreshEnabled          bool   `yaml:"proactive_refresh_enabled" json:"proactive_refresh_enabled"`
	ActivityEnabled                  bool   `yaml:"activity_enabled" json:"activity_enabled"`
	ActivityHours                    []int  `yaml:"activity_hours" json:"activity_hours"`
	ActivityReportCount              int    `yaml:"activity_report_count" json:"activity_report_count"`
	TravelEnabled                    bool   `yaml:"travel_enabled" json:"travel_enabled"`
	TravelHours                      []int  `yaml:"travel_hours" json:"travel_hours"`
	RandomDelayMinutes               int    `yaml:"random_delay_minutes" json:"random_delay_minutes"`
	RandomDelaySeed                  string `yaml:"random_delay_seed" json:"random_delay_seed"`
	AccountDelayMinSeconds           int    `yaml:"account_delay_min_seconds" json:"account_delay_min_seconds"`
	AccountDelayMaxSeconds           int    `yaml:"account_delay_max_seconds" json:"account_delay_max_seconds"`
	AutoDisableOnSessionRevoked      bool   `yaml:"auto_disable_on_session_revoked" json:"auto_disable_on_session_revoked"`
	AutoDisableOnAuthRejected        bool   `yaml:"auto_disable_on_auth_rejected" json:"auto_disable_on_auth_rejected"`
	AuthFailureDisableThreshold      int    `yaml:"auth_failure_disable_threshold" json:"auth_failure_disable_threshold"`
	ExperimentalActivityTasksEnabled bool   `yaml:"experimental_activity_tasks_enabled" json:"experimental_activity_tasks_enabled"`
	ExperimentalHours                []int  `yaml:"experimental_hours" json:"experimental_hours"`
}

// Default returns the baseline WorkBuddy plugin configuration.
func Default() Config {
	return Config{
		Enabled:                          false,
		Priority:                         0,
		CNProfile:                        region.CNProfileLegacy,
		UAStyle:                          region.UAStyleDesktop,
		ClientVersion:                    region.DefaultClientVersion,
		CLIVersion:                       region.DefaultCLIVersion,
		ReasoningAsContent:               true,
		SanitizePrompts:                  true,
		PostLoginCheckin:                 true,
		CNMaxRPM:                         6,
		CNRateLimitMaxWaitSeconds:        15,
		CNRevocationBreakerEnabled:       true,
		CNRevocationBreakerThreshold:     2,
		CNRevocationBreakerWindowSeconds: 60,
		CNRevocationBreakerPauseMinutes:  30,
		CNWireProfileEnabled:             false,
		CNSessionLifecycleEnabled:        true,
		CNDeviceName:                     region.DefaultCNDeviceName,
		CNDesktopClientVersion:           region.DesktopClientVersion,
		CNDesktopCLIVersion:              region.DesktopCLIVersion,
		CNDesktopBodyExtensions:          true,
		RequestGzipThresholdBytes:        65536,
		SchedulerEnabled:                 true,
		CheckinEnabled:                   true,
		CheckinHours:                     []int{9, 21},
		KeepaliveEnabled:                 false,
		KeepaliveHours:                   []int{22},
		ProactiveRefreshEnabled:          false,
		ActivityEnabled:                  true,
		ActivityHours:                    []int{10},
		ActivityReportCount:              5,
		TravelEnabled:                    true,
		TravelHours:                      []int{9, 21},
		RandomDelayMinutes:               20,
		AccountDelayMinSeconds:           5,
		AccountDelayMaxSeconds:           15,
		AutoDisableOnSessionRevoked:      true,
		AutoDisableOnAuthRejected:        false,
		AuthFailureDisableThreshold:      3,
		ExperimentalActivityTasksEnabled: false,
		ExperimentalHours:                []int{12},
	}
}

// Parse decodes rawYAML onto Default() and validates all bounds and URLs.
func Parse(rawYAML []byte) (Config, error) {
	cfg := Default()
	if len(bytes.TrimSpace(rawYAML)) > 0 {
		if err := yaml.Unmarshal(rawYAML, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse workbuddy config yaml: %w", err)
		}
		var explicit map[string]any
		if yaml.Unmarshal(rawYAML, &explicit) == nil {
			_, hasMin := explicit["account_delay_min_seconds"]
			_, hasMax := explicit["account_delay_max_seconds"]
			if hasMax && !hasMin && cfg.AccountDelayMaxSeconds >= 0 && cfg.AccountDelayMinSeconds > cfg.AccountDelayMaxSeconds {
				cfg.AccountDelayMinSeconds = cfg.AccountDelayMaxSeconds
			} else if hasMin && !hasMax && cfg.AccountDelayMinSeconds >= 0 && cfg.AccountDelayMinSeconds <= 600 && cfg.AccountDelayMinSeconds > cfg.AccountDelayMaxSeconds {
				cfg.AccountDelayMaxSeconds = cfg.AccountDelayMinSeconds
			}
		}
	}
	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c *Config) normalize() {
	c.CNProfile = strings.ToLower(strings.TrimSpace(c.CNProfile))
	if c.CNProfile == "" {
		c.CNProfile = region.CNProfileLegacy
	}
	c.GlobalChatBase = strings.TrimRight(strings.TrimSpace(c.GlobalChatBase), "/")
	c.GlobalBillingBase = strings.TrimRight(strings.TrimSpace(c.GlobalBillingBase), "/")
	c.GlobalDefaultRegion = strings.ToUpper(strings.TrimSpace(c.GlobalDefaultRegion))
	c.UAStyle = strings.ToLower(strings.TrimSpace(c.UAStyle))
	if c.UAStyle == "" {
		c.UAStyle = region.UAStyleDesktop
	}
	c.ClientVersion = strings.TrimSpace(c.ClientVersion)
	if c.ClientVersion == "" {
		c.ClientVersion = region.DefaultClientVersion
	}
	c.CLIVersion = strings.TrimSpace(c.CLIVersion)
	if c.CLIVersion == "" {
		c.CLIVersion = region.DefaultCLIVersion
	}
	c.CNDeviceName = strings.TrimSpace(c.CNDeviceName)
	if c.CNDeviceName == "" {
		c.CNDeviceName = region.DefaultCNDeviceName
	}
	c.CNDesktopClientVersion = strings.TrimSpace(c.CNDesktopClientVersion)
	if c.CNDesktopClientVersion == "" {
		c.CNDesktopClientVersion = region.DesktopClientVersion
	}
	c.CNDesktopCLIVersion = strings.TrimSpace(c.CNDesktopCLIVersion)
	if c.CNDesktopCLIVersion == "" {
		c.CNDesktopCLIVersion = region.DesktopCLIVersion
	}
	c.UserAgent = strings.TrimSpace(c.UserAgent)
	c.DeviceToken = strings.TrimSpace(c.DeviceToken)
	c.CNModelPrefix = strings.TrimSpace(c.CNModelPrefix)
	c.GlobalModelPrefix = strings.TrimSpace(c.GlobalModelPrefix)
	c.CNModelMapping = normalizeStringMap(c.CNModelMapping)
	c.GlobalModelMapping = normalizeStringMap(c.GlobalModelMapping)
	c.RandomDelaySeed = strings.TrimSpace(c.RandomDelaySeed)
	c.CheckinHours = dedupInts(c.CheckinHours)
	c.KeepaliveHours = dedupInts(c.KeepaliveHours)
	c.ActivityHours = dedupInts(c.ActivityHours)
	c.TravelHours = dedupInts(c.TravelHours)
	c.ExperimentalHours = dedupInts(c.ExperimentalHours)
}

// Validate checks bounds and formatting invariants.
func (c Config) Validate() error {
	if _, ok := region.ParseCNProfile(c.CNProfile); !ok {
		return fmt.Errorf("invalid cn_profile %q: must be legacy, desktop, or cli-linux", c.CNProfile)
	}
	if c.GlobalChatBase != "" {
		if err := validateHTTPURL("global_chat_base", c.GlobalChatBase); err != nil {
			return err
		}
	}
	if c.GlobalBillingBase != "" {
		if err := validateHTTPURL("global_billing_base", c.GlobalBillingBase); err != nil {
			return err
		}
	}
	switch c.UAStyle {
	case region.UAStyleDesktop, region.UAStyleCLI:
	default:
		return fmt.Errorf("invalid ua_style %q: must be desktop or cli", c.UAStyle)
	}
	if strings.ContainsAny(c.CNModelPrefix, " \t\r\n") {
		return fmt.Errorf("cn_model_prefix must not contain whitespace")
	}
	if strings.ContainsAny(c.GlobalModelPrefix, " \t\r\n") {
		return fmt.Errorf("global_model_prefix must not contain whitespace")
	}
	if c.CNModelPrefix != "" && c.GlobalModelPrefix != "" && strings.EqualFold(c.CNModelPrefix, c.GlobalModelPrefix) {
		return fmt.Errorf("cn_model_prefix and global_model_prefix must differ when both are set")
	}
	if c.RandomDelayMinutes < 0 || c.RandomDelayMinutes > 60 {
		return fmt.Errorf("random_delay_minutes=%d out of range [0, 60]", c.RandomDelayMinutes)
	}
	if c.AccountDelayMinSeconds < 0 || c.AccountDelayMinSeconds > 600 {
		return fmt.Errorf("account_delay_min_seconds=%d out of range [0, 600]", c.AccountDelayMinSeconds)
	}
	if c.AccountDelayMaxSeconds < 0 || c.AccountDelayMaxSeconds > 600 {
		return fmt.Errorf("account_delay_max_seconds=%d out of range [0, 600]", c.AccountDelayMaxSeconds)
	}
	if c.AccountDelayMinSeconds > c.AccountDelayMaxSeconds {
		return fmt.Errorf("account_delay_min_seconds (%d) must be <= account_delay_max_seconds (%d)", c.AccountDelayMinSeconds, c.AccountDelayMaxSeconds)
	}
	if c.ActivityReportCount < 1 || c.ActivityReportCount > 20 {
		return fmt.Errorf("activity_report_count=%d out of range [1, 20]", c.ActivityReportCount)
	}
	if c.AuthFailureDisableThreshold < 1 || c.AuthFailureDisableThreshold > 20 {
		return fmt.Errorf("auth_failure_disable_threshold=%d out of range [1, 20]", c.AuthFailureDisableThreshold)
	}
	if c.CNMaxRPM < 0 || c.CNMaxRPM > 60 {
		return fmt.Errorf("cn_max_rpm=%d out of range [0, 60]", c.CNMaxRPM)
	}
	if c.CNRateLimitMaxWaitSeconds < 0 || c.CNRateLimitMaxWaitSeconds > 60 {
		return fmt.Errorf("cn_rate_limit_max_wait_seconds=%d out of range [0, 60]", c.CNRateLimitMaxWaitSeconds)
	}
	if c.CNRevocationBreakerThreshold < 2 || c.CNRevocationBreakerThreshold > 20 {
		return fmt.Errorf("cn_revocation_breaker_threshold=%d out of range [2, 20]", c.CNRevocationBreakerThreshold)
	}
	if c.CNRevocationBreakerWindowSeconds < 10 || c.CNRevocationBreakerWindowSeconds > 3600 {
		return fmt.Errorf("cn_revocation_breaker_window_seconds=%d out of range [10, 3600]", c.CNRevocationBreakerWindowSeconds)
	}
	if c.CNRevocationBreakerPauseMinutes < 1 || c.CNRevocationBreakerPauseMinutes > 1440 {
		return fmt.Errorf("cn_revocation_breaker_pause_minutes=%d out of range [1, 1440]", c.CNRevocationBreakerPauseMinutes)
	}
	if c.RequestGzipThresholdBytes < 0 || c.RequestGzipThresholdBytes > 10485760 {
		return fmt.Errorf("request_gzip_threshold_bytes=%d out of range [0, 10485760]", c.RequestGzipThresholdBytes)
	}
	for name, hours := range map[string][]int{
		"checkin_hours":      c.CheckinHours,
		"keepalive_hours":    c.KeepaliveHours,
		"activity_hours":     c.ActivityHours,
		"travel_hours":       c.TravelHours,
		"experimental_hours": c.ExperimentalHours,
	} {
		for _, h := range hours {
			if h < 0 || h > 23 {
				return fmt.Errorf("%s contains invalid hour %d (must be 0..23)", name, h)
			}
		}
	}
	return nil
}

// HeaderOptions converts Config into region.HeaderOptions.
func (c Config) HeaderOptions() region.HeaderOptions {
	return region.HeaderOptions{
		UAStyle:              c.UAStyle,
		UserAgentOverride:    c.UserAgent,
		ClientVersion:        c.ClientVersion,
		CLIVersion:           c.CLIVersion,
		DesktopClientVersion: c.CNDesktopClientVersion,
		DesktopCLIVersion:    c.CNDesktopCLIVersion,
		DisableDeviceHeaders: c.DisableDeviceHeaders,
		DeviceToken:          c.DeviceToken,
	}
}

// Endpoints resolves endpoints for region r using configured global overrides.
func (c Config) Endpoints(r region.Region) region.Endpoints {
	return region.ResolveEndpoints(r, c.GlobalChatBase, c.GlobalBillingBase)
}

// EndpointsForProfile resolves endpoints for region r under the specified CN profile.
// Global always ignores cnProfile and uses configured global overrides.
func (c Config) EndpointsForProfile(r region.Region, cnProfile string) region.Endpoints {
	return region.ResolveEndpointsForProfile(r, cnProfile, c.GlobalChatBase, c.GlobalBillingBase)
}

// ConfigFields returns CPAMP v2 compatible Metadata.ConfigFields definitions.
func ConfigFields() []pluginapi.ConfigField {
	def := Default()
	return []pluginapi.ConfigField{
		{
			Name:        "cn_profile",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     def.CNProfile,
			EnumValues:  []string{region.CNProfileLegacy, region.CNProfileDesktop, region.CNProfileCLILinux},
			Description: "国内版（workbuddy-cn）新登录签发的出站身份套件：legacy（默认兼容存量）、desktop（WorkBuddy 5.13.x 桌面端，走 www.workbuddy.cn）或 cli-linux（CodeBuddy CLI 2.191.3 Linux）。不影响国际版（workbuddy-global）。 / Outbound identity profile for newly logged-in CN accounts (legacy | desktop | cli-linux); Global is unaffected.",
		},
		{
			Name:        "cn_wire_profile_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.CNWireProfileEnabled,
			Description: "默认关闭。开启后仅为国内版 desktop 套件附加 HTTP/1.1 线序与原始大小写 WireProfile（会禁用连接复用）。不影响国际版与 legacy。",
		},
		{
			Name:        "cn_session_lifecycle_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.CNSessionLifecycleEnabled,
			Description: "默认开启。为国内版 desktop 套件启用 5.13.x 在线会话上报（sessions/report）与周期心跳（sessions/heartbeat）。不影响国际版与 legacy。",
		},
		{
			Name:        "cn_device_name",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.CNDeviceName,
			Description: "国内版 desktop 套件登录与会话上报使用的设备名称（默认 MacBook-Pro）。",
		},
		{
			Name:        "cn_desktop_client_version",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.CNDesktopClientVersion,
			Description: "国内版 desktop 套件客户端版本号覆盖（默认 5.13.4）。",
		},
		{
			Name:        "cn_desktop_cli_version",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.CNDesktopCLIVersion,
			Description: "国内版 desktop 套件 CLI 版本号覆盖（默认 2.185.0）。",
		},
		{
			Name:        "cn_desktop_body_extensions",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.CNDesktopBodyExtensions,
			Description: "默认开启。仅为国内版 desktop 套件非破坏性补齐 cache_retention、reasoning_summary 与 extra_vars.harnessMetadata。不影响国际版与 legacy。",
		},
		{
			Name:        "request_gzip_threshold_bytes",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.RequestGzipThresholdBytes,
			Description: "国内版 desktop 套件对话请求体 Gzip 压缩阈值字节数（0-10485760，默认 65536；0 表示关闭）。不影响国际版。",
		},
		{
			Name:        "cn_model_prefix",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "为国内版（workbuddy-cn）对外暴露的模型 ID 添加可选前缀（如 cn:），兼容 CPA 原生模型别名与账号级前缀。",
		},
		{
			Name:        "global_model_prefix",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "为国际版（workbuddy-global）对外暴露的模型 ID 添加可选前缀（如 global:）；与 cn_model_prefix 同时设置时不可相同。",
		},
		{
			Name:        "cn_model_mapping",
			Type:        pluginapi.ConfigFieldTypeObject,
			Default:     map[string]string{},
			Description: "可选 JSON 对象，将外部请求的模型名映射到上游国内版（workbuddy-cn）模型 ID。",
		},
		{
			Name:        "global_model_mapping",
			Type:        pluginapi.ConfigFieldTypeObject,
			Default:     map[string]string{},
			Description: "可选 JSON 对象，将外部请求的模型名映射到上游国际版（workbuddy-global）模型 ID。",
		},
		{
			Name:        "global_chat_base",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "可选覆盖国际版对话与鉴权接口根地址（默认：https://www.workbuddy.ai）。",
		},
		{
			Name:        "global_billing_base",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "可选覆盖国际版计费与上报接口根地址（默认：https://www.workbuddy.ai）。",
		},
		{
			Name:        "global_default_region",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "可选两位国家/地区代码（ISO2，如 US、SG），用于国际版首次登录后自动完成区域注册。",
		},
		{
			Name:        "ua_style",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     def.UAStyle,
			EnumValues:  []string{region.UAStyleDesktop, region.UAStyleCLI},
			Description: "出站请求的 User-Agent 风格（desktop 桌面端或 cli 命令行）；/v3/config 固定使用三段式 CLI UA。",
		},
		{
			Name:        "client_version",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.ClientVersion,
			Description: "出站 User-Agent 与 IDE 请求头中使用的客户端版本号。",
		},
		{
			Name:        "cli_version",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.CLIVersion,
			Description: "三段式 CLI User-Agent 请求头中使用的 CLI 版本号。",
		},
		{
			Name:        "user_agent",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "可选完整自定义 User-Agent，覆盖对话与 API 请求默认 UA。",
		},
		{
			Name:        "disable_device_headers",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.DisableDeviceHeaders,
			Description: "关闭自动派生的 X-Machine-ID 与 X-Session-ID 设备指纹请求头。",
		},
		{
			Name:        "reasoning_as_content",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ReasoningAsContent,
			Description: "当单轮回复未产出正文或工具调用时，回退将 reasoning_content 作为正文内容输出。",
		},
		{
			Name:        "sanitize_prompts",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.SanitizePrompts,
			Description: "清理出站对话提示词中已知的第三方 CLI 指纹标记。",
		},
		{
			Name:        "post_login_checkin",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.PostLoginCheckin,
			Description: "OAuth 登录成功后立即尝试每日签到及国际版试用额度领取（失败不影响登录）。",
		},
		{
			Name:        "cn_max_rpm",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.CNMaxRPM,
			Description: "国内版（workbuddy-cn）单账号每分钟最大软限流请求数（0-60，默认 6；0 表示关闭）。不影响国际版。",
		},
		{
			Name:        "cn_rate_limit_max_wait_seconds",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.CNRateLimitMaxWaitSeconds,
			Description: "国内版单账号软限流触发时允许平滑排队等待的最大秒数（0-60，默认 15；0 表示不等待直接返回 429）。",
		},
		{
			Name:        "cn_revocation_breaker_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.CNRevocationBreakerEnabled,
			Description: "默认开启。启用国内版级联会话吊销（12153）池级熔断器，不影响国际版。",
		},
		{
			Name:        "cn_revocation_breaker_threshold",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.CNRevocationBreakerThreshold,
			Description: "时间窗口内触发国内版池级熔断所需的不同 CN 账号确认吊销数阈值（2-20，默认 2；单账号池不会误熔断）。",
		},
		{
			Name:        "cn_revocation_breaker_window_seconds",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.CNRevocationBreakerWindowSeconds,
			Description: "国内版级联吊销熔断统计时间窗口秒数（10-3600，默认 60）。",
		},
		{
			Name:        "cn_revocation_breaker_pause_minutes",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.CNRevocationBreakerPauseMinutes,
			Description: "国内版级联吊销熔断开启后暂停派发 CN 请求与后台任务的分钟数（1-1440，默认 30）。",
		},
		{
			Name:        "scheduler_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.SchedulerEnabled,
			Description: "启用 WorkBuddy 定时调度器（签到、令牌保活、活跃上报与国内版伙伴漫游）。",
		},
		{
			Name:        "checkin_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.CheckinEnabled,
			Description: "启用双区（国内版与国际版）每日签到及余额同步任务。",
		},
		{
			Name:        "checkin_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.CheckinHours,
			Description: "执行每日签到与余额同步的本地小时列表（0-23）。",
		},
		{
			Name:        "keepalive_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.KeepaliveEnabled,
			Description: "默认关闭（由 CPA 宿主独占自动刷新）。开启后启用插件侧定时令牌续期保活。 / Disabled by default so CPA host owns automatic token refresh; enable to opt in to plugin-side scheduled keepalive.",
		},
		{
			Name:        "keepalive_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.KeepaliveHours,
			Description: "执行令牌保活续期检查的本地小时列表（0-23）。",
		},
		{
			Name:        "proactive_refresh_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ProactiveRefreshEnabled,
			Description: "默认关闭。仅开启后，定时维护任务（签到/活跃/漫游/实验）在执行前才主动预刷新临期令牌，避免与 CPA 宿主争抢一次性 RT。 / Disabled by default; enable only if maintenance tasks should proactively refresh near-expiry tokens before running.",
		},
		{
			Name:        "activity_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ActivityEnabled,
			Description: "启用每日活跃心跳上报（国内版与国际版）及国内版连登奖励领取。",
		},
		{
			Name:        "activity_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.ActivityHours,
			Description: "执行每日活跃上报的本地小时列表（0-23）。",
		},
		{
			Name:        "activity_report_count",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.ActivityReportCount,
			Description: "每次活跃任务为单个账号上报 chat_request_send 遥测事件的次数（1-20）。",
		},
		{
			Name:        "travel_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.TravelEnabled,
			Description: "启用国内版伙伴漫游巡检（国际版账号自动跳过）。",
		},
		{
			Name:        "travel_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.TravelHours,
			Description: "执行国内版伙伴漫游巡检的本地小时列表（0-23）。",
		},
		{
			Name:        "random_delay_minutes",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.RandomDelayMinutes,
			Description: "按日期、小时与任务确定的每日随机延迟窗口（0-60 分钟）。",
		},
		{
			Name:        "random_delay_seed",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "可选私有部署种子，用于生成确定性的每日随机延迟偏移。",
		},
		{
			Name:        "account_delay_min_seconds",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.AccountDelayMinSeconds,
			Description: "定时任务在相邻账号请求之间的最小随机间隔秒数（0-600）。",
		},
		{
			Name:        "account_delay_max_seconds",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.AccountDelayMaxSeconds,
			Description: "定时任务在相邻账号请求之间的最大随机间隔秒数（0-600，且不小于最小值）。",
		},
		{
			Name:        "auto_disable_on_session_revoked",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.AutoDisableOnSessionRevoked,
			Description: "默认开启。当上游明确确认会话已吊销（如 12153 / Session has been revoked / invalid_grant）时，持久化吊销元数据并通过 host.auth.save 自动写入 disabled=true（标记为 scheduler_auth，重登录后自动恢复启用）。",
		},
		{
			Name:        "auto_disable_on_auth_rejected",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.AutoDisableOnAuthRejected,
			Description: "默认关闭（遵循选项 A，非确认吊销的普通 401 不写物理 auth JSON）。显式开启后，账号连续触发普通 401 鉴权拒绝达到阈值时才会通过 host.auth.save 持久化写入 disabled=true 停用根目录凭据。",
		},
		{
			Name:        "auth_failure_disable_threshold",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.AuthFailureDisableThreshold,
			Description: "触发自动停用账号前的连续鉴权失败次数阈值（1-20）。",
		},
		{
			Name:        "experimental_activity_tasks_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ExperimentalActivityTasksEnabled,
			Description: "默认关闭。开启后自动扫描并领取国内版（CN）已完成的成长中心/限时活动奖励（仅领奖，不刷前置任务）。",
		},
		{
			Name:        "experimental_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.ExperimentalHours,
			Description: "启用成长活动领奖后，执行定时扫描领奖的本地小时列表（0-23）。",
		},
	}
}

func validateHTTPURL(field, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid %s %q: must be an http(s) URL", field, raw)
	}
	return nil
}

func normalizeStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		ck := strings.TrimSpace(k)
		cv := strings.TrimSpace(v)
		if ck == "" || cv == "" {
			continue
		}
		out[ck] = cv
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dedupInts(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}
