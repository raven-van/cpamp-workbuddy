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

	// Built-in background scheduler settings
	SchedulerEnabled                 bool   `yaml:"scheduler_enabled" json:"scheduler_enabled"`
	CheckinEnabled                   bool   `yaml:"checkin_enabled" json:"checkin_enabled"`
	CheckinHours                     []int  `yaml:"checkin_hours" json:"checkin_hours"`
	KeepaliveEnabled                 bool   `yaml:"keepalive_enabled" json:"keepalive_enabled"`
	KeepaliveHours                   []int  `yaml:"keepalive_hours" json:"keepalive_hours"`
	ActivityEnabled                  bool   `yaml:"activity_enabled" json:"activity_enabled"`
	ActivityHours                    []int  `yaml:"activity_hours" json:"activity_hours"`
	ActivityReportCount              int    `yaml:"activity_report_count" json:"activity_report_count"`
	TravelEnabled                    bool   `yaml:"travel_enabled" json:"travel_enabled"`
	TravelHours                      []int  `yaml:"travel_hours" json:"travel_hours"`
	RandomDelayMinutes               int    `yaml:"random_delay_minutes" json:"random_delay_minutes"`
	RandomDelaySeed                  string `yaml:"random_delay_seed" json:"random_delay_seed"`
	AccountDelayMinSeconds           int    `yaml:"account_delay_min_seconds" json:"account_delay_min_seconds"`
	AccountDelayMaxSeconds           int    `yaml:"account_delay_max_seconds" json:"account_delay_max_seconds"`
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
		UAStyle:                          region.UAStyleDesktop,
		ClientVersion:                    region.DefaultClientVersion,
		CLIVersion:                       region.DefaultCLIVersion,
		ReasoningAsContent:               true,
		SanitizePrompts:                  true,
		PostLoginCheckin:                 true,
		SchedulerEnabled:                 true,
		CheckinEnabled:                   true,
		CheckinHours:                     []int{9, 21},
		KeepaliveEnabled:                 true,
		KeepaliveHours:                   []int{22},
		ActivityEnabled:                  true,
		ActivityHours:                    []int{10},
		ActivityReportCount:              5,
		TravelEnabled:                    true,
		TravelHours:                      []int{9, 21},
		RandomDelayMinutes:               0,
		AccountDelayMinSeconds:           0,
		AccountDelayMaxSeconds:           0,
		AutoDisableOnAuthRejected:        true,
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
	}
	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c *Config) normalize() {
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
		DisableDeviceHeaders: c.DisableDeviceHeaders,
		DeviceToken:          c.DeviceToken,
	}
}

// Endpoints resolves endpoints for region r using configured global overrides.
func (c Config) Endpoints(r region.Region) region.Endpoints {
	return region.ResolveEndpoints(r, c.GlobalChatBase, c.GlobalBillingBase)
}

// ConfigFields returns CPAMP v2 compatible Metadata.ConfigFields definitions.
func ConfigFields() []pluginapi.ConfigField {
	def := Default()
	return []pluginapi.ConfigField{
		{
			Name:        "cn_model_prefix",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional prefix prepended to workbuddy-cn exposed model IDs (e.g. \"cn:\"). Compatible with CPA native oauth-model-alias and per-account prefix.",
		},
		{
			Name:        "global_model_prefix",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional prefix prepended to workbuddy-global exposed model IDs (e.g. \"global:\"). Must differ from cn_model_prefix when both are set.",
		},
		{
			Name:        "cn_model_mapping",
			Type:        pluginapi.ConfigFieldTypeObject,
			Default:     map[string]string{},
			Description: "Optional JSON object mapping external model names to upstream workbuddy-cn model IDs.",
		},
		{
			Name:        "global_model_mapping",
			Type:        pluginapi.ConfigFieldTypeObject,
			Default:     map[string]string{},
			Description: "Optional JSON object mapping external model names to upstream workbuddy-global model IDs.",
		},
		{
			Name:        "global_chat_base",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional override for WorkBuddy Global chat/auth base URL (default: https://www.workbuddy.ai).",
		},
		{
			Name:        "global_billing_base",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional override for WorkBuddy Global billing/report base URL (default: https://www.workbuddy.ai).",
		},
		{
			Name:        "global_default_region",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional ISO2 country code (e.g. US, SG) submitted during WorkBuddy Global post-login registration when unregistered.",
		},
		{
			Name:        "ua_style",
			Type:        pluginapi.ConfigFieldTypeEnum,
			Default:     def.UAStyle,
			EnumValues:  []string{region.UAStyleDesktop, region.UAStyleCLI},
			Description: "Outbound User-Agent style (desktop or cli). /v3/config always uses 3-part CLI UA.",
		},
		{
			Name:        "client_version",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.ClientVersion,
			Description: "Client version token used in outbound User-Agent and IDE headers.",
		},
		{
			Name:        "cli_version",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     def.CLIVersion,
			Description: "CLI version token used in 3-segment CLI User-Agent headers.",
		},
		{
			Name:        "user_agent",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional full User-Agent override for chat/API requests.",
		},
		{
			Name:        "disable_device_headers",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.DisableDeviceHeaders,
			Description: "Disable derived X-Machine-ID and X-Session-ID device fingerprint headers.",
		},
		{
			Name:        "reasoning_as_content",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ReasoningAsContent,
			Description: "Fallback to emitting reasoning_content as content when a turn finishes without content or tool calls.",
		},
		{
			Name:        "sanitize_prompts",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.SanitizePrompts,
			Description: "Strip known third-party CLI fingerprint markers from outbound chat prompts.",
		},
		{
			Name:        "post_login_checkin",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.PostLoginCheckin,
			Description: "Attempt best-effort CN daily check-in or Global trial claim immediately after OAuth login.",
		},
		{
			Name:        "scheduler_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.SchedulerEnabled,
			Description: "Enable built-in background task scheduler (check-in, token keepalive, activity report, CN buddy travel).",
		},
		{
			Name:        "checkin_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.CheckinEnabled,
			Description: "Enable daily check-in for CN accounts and read-only balance refresh for Global accounts.",
		},
		{
			Name:        "checkin_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.CheckinHours,
			Description: "Local hours (0-23) to run daily check-in / Global balance refresh.",
		},
		{
			Name:        "keepalive_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.KeepaliveEnabled,
			Description: "Enable proactive near-expiry token refresh keepalive for CN and Global accounts.",
		},
		{
			Name:        "keepalive_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.KeepaliveHours,
			Description: "Local hours (0-23) to run token keepalive refresh checks.",
		},
		{
			Name:        "activity_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ActivityEnabled,
			Description: "Enable routine daily activity reporting (CN and Global) and CN streak reward claims.",
		},
		{
			Name:        "activity_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.ActivityHours,
			Description: "Local hours (0-23) to run daily activity reporting.",
		},
		{
			Name:        "activity_report_count",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.ActivityReportCount,
			Description: "Number of chat_request_send telemetry events reported per account during activity runs (1-20).",
		},
		{
			Name:        "travel_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.TravelEnabled,
			Description: "Enable CN buddy travel patrol (automatically skipped for Global accounts).",
		},
		{
			Name:        "travel_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.TravelHours,
			Description: "Local hours (0-23) to run CN buddy travel patrol.",
		},
		{
			Name:        "random_delay_minutes",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.RandomDelayMinutes,
			Description: "Deterministic daily random delay window in minutes (0-60) per date/hour/task.",
		},
		{
			Name:        "random_delay_seed",
			Type:        pluginapi.ConfigFieldTypeString,
			Default:     "",
			Description: "Optional private deployment seed for deterministic daily random delay calculation.",
		},
		{
			Name:        "account_delay_min_seconds",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.AccountDelayMinSeconds,
			Description: "Minimum random stagger in seconds between scheduled account requests (0-600).",
		},
		{
			Name:        "account_delay_max_seconds",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.AccountDelayMaxSeconds,
			Description: "Maximum random stagger in seconds between scheduled account requests (0-600, >= min).",
		},
		{
			Name:        "auto_disable_on_auth_rejected",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.AutoDisableOnAuthRejected,
			Description: "Automatically persist disabled=true when an account repeatedly hits 401/12153 auth rejection.",
		},
		{
			Name:        "auth_failure_disable_threshold",
			Type:        pluginapi.ConfigFieldTypeInteger,
			Default:     def.AuthFailureDisableThreshold,
			Description: "Consecutive auth failures before auto-disabling an account (1-20).",
		},
		{
			Name:        "experimental_activity_tasks_enabled",
			Type:        pluginapi.ConfigFieldTypeBoolean,
			Default:     def.ExperimentalActivityTasksEnabled,
			Description: "Disabled by default. Opt in to CN seasonal/promotional activity task claims.",
		},
		{
			Name:        "experimental_hours",
			Type:        pluginapi.ConfigFieldTypeArray,
			Default:     def.ExperimentalHours,
			Description: "Local hours (0-23) to run experimental seasonal tasks when explicitly enabled.",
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
