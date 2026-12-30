package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestDefaultValues(t *testing.T) {
	def := Default()
	if def.Enabled {
		t.Error("Enabled must default false")
	}
	if def.UAStyle != region.UAStyleDesktop {
		t.Errorf("UAStyle = %q", def.UAStyle)
	}
	if def.ClientVersion != region.DefaultClientVersion || def.CLIVersion != region.DefaultCLIVersion {
		t.Errorf("versions mismatch: %q %q", def.ClientVersion, def.CLIVersion)
	}
	if def.ExperimentalActivityTasksEnabled {
		t.Error("experimental_activity_tasks_enabled must default false")
	}
	if def.RandomDelayMinutes != 20 {
		t.Errorf("random_delay_minutes = %d, want 20", def.RandomDelayMinutes)
	}
	if def.AccountDelayMinSeconds != 5 || def.AccountDelayMaxSeconds != 15 {
		t.Errorf("account_delay = [%d, %d], want [5, 15]", def.AccountDelayMinSeconds, def.AccountDelayMaxSeconds)
	}
	if def.CNMaxRPM != 6 || def.CNRateLimitMaxWaitSeconds != 15 {
		t.Errorf("CN rate limit defaults = [rpm=%d, max_wait=%d], want [6, 15]", def.CNMaxRPM, def.CNRateLimitMaxWaitSeconds)
	}
	if !def.CNRevocationBreakerEnabled || def.CNRevocationBreakerThreshold != 2 ||
		def.CNRevocationBreakerWindowSeconds != 60 || def.CNRevocationBreakerPauseMinutes != 30 {
		t.Errorf("CN breaker defaults mismatch: enabled=%v threshold=%d window=%d pause=%d",
			def.CNRevocationBreakerEnabled, def.CNRevocationBreakerThreshold,
			def.CNRevocationBreakerWindowSeconds, def.CNRevocationBreakerPauseMinutes)
	}
	if !reflect.DeepEqual(def.CheckinHours, []int{9, 21}) {
		t.Errorf("checkin_hours = %v", def.CheckinHours)
	}
	if !reflect.DeepEqual(def.KeepaliveHours, []int{22}) {
		t.Errorf("keepalive_hours = %v", def.KeepaliveHours)
	}
	if !reflect.DeepEqual(def.ActivityHours, []int{10}) {
		t.Errorf("activity_hours = %v", def.ActivityHours)
	}
	if !reflect.DeepEqual(def.TravelHours, []int{9, 21}) {
		t.Errorf("travel_hours = %v", def.TravelHours)
	}
	if !def.ReasoningAsContent || !def.SanitizePrompts || !def.PostLoginCheckin {
		t.Error("inference defaults must be true")
	}
	if !def.SchedulerEnabled || !def.CheckinEnabled || !def.ActivityEnabled || !def.TravelEnabled {
		t.Error("scheduler task defaults must be true")
	}
	if def.KeepaliveEnabled {
		t.Error("KeepaliveEnabled default must be false (CPA host owns automatic refresh)")
	}
	if def.ProactiveRefreshEnabled {
		t.Error("ProactiveRefreshEnabled default must be false")
	}
	if def.CNProfile != region.CNProfileLegacy {
		t.Errorf("CNProfile default = %q, want %q", def.CNProfile, region.CNProfileLegacy)
	}
	if def.ActivityReportCount != 5 || def.AuthFailureDisableThreshold != 3 || def.AutoDisableOnAuthRejected || !def.AutoDisableOnSessionRevoked {
		t.Error("activity/auth failure defaults mismatch (AutoDisableOnAuthRejected=false, AutoDisableOnSessionRevoked=true)")
	}
}

func TestAutoDisableOnSessionRevokedOverrideAndSchema(t *testing.T) {
	cfg, err := Parse([]byte("auto_disable_on_session_revoked: false\n"))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if cfg.AutoDisableOnSessionRevoked {
		t.Fatal("AutoDisableOnSessionRevoked should be false when explicitly overridden")
	}
	if cfg.AutoDisableOnAuthRejected {
		t.Fatal("AutoDisableOnAuthRejected should stay false by default")
	}

	fields := ConfigFields()
	var foundRevoked, foundCheckin bool
	for _, f := range fields {
		switch f.Name {
		case "auto_disable_on_session_revoked":
			foundRevoked = true
			if f.Default != true {
				t.Fatalf("auto_disable_on_session_revoked schema default = %v, want true", f.Default)
			}
		case "checkin_enabled":
			foundCheckin = true
			if !strings.Contains(f.Description, "国际版") || !strings.Contains(f.Description, "每日签到") {
				t.Fatalf("checkin_enabled description should reflect dual-region daily check-in: %q", f.Description)
			}
		}
	}
	if !foundRevoked {
		t.Fatal("ConfigFields missing auto_disable_on_session_revoked")
	}
	if !foundCheckin {
		t.Fatal("ConfigFields missing checkin_enabled")
	}
}

func TestParseNilUsesDefaults(t *testing.T) {
	for _, raw := range [][]byte{nil, {}, []byte("   \n")} {
		cfg, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", raw, err)
		}
		if !reflect.DeepEqual(cfg, Default()) {
			t.Errorf("Parse(%q) = %+v, want Default()", raw, cfg)
		}
	}
}

func TestParseNormalizes(t *testing.T) {
	cfg, err := Parse([]byte(`
enabled: true
ua_style: "  CLI "
global_chat_base: " https://chat.example.com/// "
global_billing_base: "https://bill.example.com/"
global_default_region: " sg "
cn_model_prefix: " cn: "
global_model_prefix: " global: "
cn_model_mapping:
  " model-a ": " upstream-a "
  "": "skip"
global_model_mapping: {}
checkin_hours: [9, 21, 9]
keepalive_hours: [22, 22]
`))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if cfg.UAStyle != "cli" {
		t.Errorf("UAStyle = %q", cfg.UAStyle)
	}
	if cfg.GlobalChatBase != "https://chat.example.com" || cfg.GlobalBillingBase != "https://bill.example.com" {
		t.Errorf("base URL normalization failed: %q %q", cfg.GlobalChatBase, cfg.GlobalBillingBase)
	}
	if cfg.GlobalDefaultRegion != "SG" {
		t.Errorf("GlobalDefaultRegion = %q", cfg.GlobalDefaultRegion)
	}
	if cfg.CNModelPrefix != "cn:" || cfg.GlobalModelPrefix != "global:" {
		t.Errorf("prefixes not trimmed: %q %q", cfg.CNModelPrefix, cfg.GlobalModelPrefix)
	}
	if !reflect.DeepEqual(cfg.CNModelMapping, map[string]string{"model-a": "upstream-a"}) {
		t.Errorf("CNModelMapping = %v", cfg.CNModelMapping)
	}
	if cfg.GlobalModelMapping != nil {
		t.Errorf("empty mapping should normalize to nil: %v", cfg.GlobalModelMapping)
	}
	if !reflect.DeepEqual(cfg.CheckinHours, []int{9, 21}) || !reflect.DeepEqual(cfg.KeepaliveHours, []int{22}) {
		t.Errorf("hour dedup failed: %v %v", cfg.CheckinHours, cfg.KeepaliveHours)
	}
	if ep := cfg.Endpoints(region.RegionGlobal); ep.ChatBase != "https://chat.example.com" || ep.BillingBase != "https://bill.example.com" {
		t.Errorf("Config.Endpoints override mismatch: %+v", ep)
	}
	if ep := cfg.Endpoints(region.RegionCN); ep.ChatBase != region.DefaultChatBaseCN {
		t.Errorf("Config.Endpoints CN must ignore global override: %+v", ep)
	}
}

func TestParseInvalidYAML(t *testing.T) {
	if _, err := Parse([]byte("enabled: [not-a-bool")); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"invalid chat url", "global_chat_base: ftp://example.com", "global_chat_base"},
		{"invalid billing url", "global_billing_base: not-a-url", "global_billing_base"},
		{"invalid ua style", "ua_style: mobile", "invalid ua_style"},
		{"equal prefixes", "cn_model_prefix: wb\nglobal_model_prefix: WB", "must differ"},
		{"whitespace in cn prefix", "cn_model_prefix: \"cn :\"", "cn_model_prefix"},
		{"whitespace in global prefix", "global_model_prefix: \"global :\"", "global_model_prefix"},
		{"random delay negative", "random_delay_minutes: -1", "random_delay_minutes"},
		{"random delay too large", "random_delay_minutes: 61", "random_delay_minutes"},
		{"account min negative", "account_delay_min_seconds: -1", "account_delay_min_seconds"},
		{"account max too large", "account_delay_max_seconds: 601", "account_delay_max_seconds"},
		{"account min exceeds max", "account_delay_min_seconds: 30\naccount_delay_max_seconds: 20", "account_delay_min_seconds"},
		{"checkin hour high", "checkin_hours: [9, 24]", "checkin_hours"},
		{"keepalive hour low", "keepalive_hours: [-1]", "keepalive_hours"},
		{"activity hour high", "activity_hours: [25]", "activity_hours"},
		{"travel hour low", "travel_hours: [0, -2]", "travel_hours"},
		{"experimental hour high", "experimental_hours: [30]", "experimental_hours"},
		{"activity report zero", "activity_report_count: 0", "activity_report_count"},
		{"activity report high", "activity_report_count: 21", "activity_report_count"},
		{"auth threshold zero", "auth_failure_disable_threshold: 0", "auth_failure_disable_threshold"},
		{"auth threshold high", "auth_failure_disable_threshold: 21", "auth_failure_disable_threshold"},
		{"cn_max_rpm negative", "cn_max_rpm: -1", "cn_max_rpm"},
		{"cn_max_rpm high", "cn_max_rpm: 61", "cn_max_rpm"},
		{"cn_rate_limit_max_wait_seconds negative", "cn_rate_limit_max_wait_seconds: -1", "cn_rate_limit_max_wait_seconds"},
		{"cn_rate_limit_max_wait_seconds high", "cn_rate_limit_max_wait_seconds: 61", "cn_rate_limit_max_wait_seconds"},
		{"cn_revocation_breaker_threshold too low", "cn_revocation_breaker_threshold: 1", "cn_revocation_breaker_threshold"},
		{"cn_revocation_breaker_threshold high", "cn_revocation_breaker_threshold: 21", "cn_revocation_breaker_threshold"},
		{"cn_revocation_breaker_window_seconds too low", "cn_revocation_breaker_window_seconds: 9", "cn_revocation_breaker_window_seconds"},
		{"cn_revocation_breaker_window_seconds high", "cn_revocation_breaker_window_seconds: 3601", "cn_revocation_breaker_window_seconds"},
		{"cn_revocation_breaker_pause_minutes zero", "cn_revocation_breaker_pause_minutes: 0", "cn_revocation_breaker_pause_minutes"},
		{"cn_revocation_breaker_pause_minutes high", "cn_revocation_breaker_pause_minutes: 1441", "cn_revocation_breaker_pause_minutes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected validation error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestValidateAcceptsBoundaryValues(t *testing.T) {
	cfg := Default()
	cfg.CNModelPrefix = "cn:"
	cfg.GlobalModelPrefix = "global:"
	cfg.RandomDelayMinutes = 60
	cfg.AccountDelayMinSeconds = 0
	cfg.AccountDelayMaxSeconds = 600
	cfg.ActivityReportCount = 20
	cfg.AuthFailureDisableThreshold = 20
	cfg.CNMaxRPM = 0
	cfg.CNRateLimitMaxWaitSeconds = 0
	cfg.CNRevocationBreakerThreshold = 2
	cfg.CNRevocationBreakerWindowSeconds = 10
	cfg.CNRevocationBreakerPauseMinutes = 1
	cfg.CheckinHours = []int{0, 23}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("lower boundary config must validate: %v", err)
	}
	cfg.CNMaxRPM = 60
	cfg.CNRateLimitMaxWaitSeconds = 60
	cfg.CNRevocationBreakerThreshold = 20
	cfg.CNRevocationBreakerWindowSeconds = 3600
	cfg.CNRevocationBreakerPauseMinutes = 1440
	cfg.KeepaliveHours = []int{0}
	cfg.ActivityHours = []int{23}
	cfg.TravelHours = []int{12}
	cfg.ExperimentalHours = []int{0, 23}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("boundary config must validate: %v", err)
	}

	// Both prefixes empty is allowed even though equal.
	cfg.CNModelPrefix = ""
	cfg.GlobalModelPrefix = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("empty equal prefixes must validate: %v", err)
	}
}

func TestParseSingleAccountDelayOverrideKeepsValidRange(t *testing.T) {
	// Setting only account_delay_max_seconds: 0 cleanly disables pacing.
	cfg, err := Parse([]byte("account_delay_max_seconds: 0\n"))
	if err != nil {
		t.Fatalf("Parse(max=0) error: %v", err)
	}
	if cfg.AccountDelayMinSeconds != 0 || cfg.AccountDelayMaxSeconds != 0 {
		t.Fatalf("max=0 => [%d, %d], want [0, 0]", cfg.AccountDelayMinSeconds, cfg.AccountDelayMaxSeconds)
	}
	// Setting only account_delay_max_seconds: 2 clamps default min=3 down to 2.
	cfg, err = Parse([]byte("account_delay_max_seconds: 2\n"))
	if err != nil {
		t.Fatalf("Parse(max=2) error: %v", err)
	}
	if cfg.AccountDelayMinSeconds != 2 || cfg.AccountDelayMaxSeconds != 2 {
		t.Fatalf("max=2 => [%d, %d], want [2, 2]", cfg.AccountDelayMinSeconds, cfg.AccountDelayMaxSeconds)
	}
	// Setting only account_delay_min_seconds: 30 raises default max=10 up to 30.
	cfg, err = Parse([]byte("account_delay_min_seconds: 30\n"))
	if err != nil {
		t.Fatalf("Parse(min=30) error: %v", err)
	}
	if cfg.AccountDelayMinSeconds != 30 || cfg.AccountDelayMaxSeconds != 30 {
		t.Fatalf("min=30 => [%d, %d], want [30, 30]", cfg.AccountDelayMinSeconds, cfg.AccountDelayMaxSeconds)
	}
}

func TestConfigFields(t *testing.T) {
	fields := ConfigFields()
	supported := map[pluginapi.ConfigFieldType]bool{
		pluginapi.ConfigFieldTypeString:  true,
		pluginapi.ConfigFieldTypeNumber:  true,
		pluginapi.ConfigFieldTypeInteger: true,
		pluginapi.ConfigFieldTypeBoolean: true,
		pluginapi.ConfigFieldTypeEnum:    true,
		pluginapi.ConfigFieldTypeArray:   true,
		pluginapi.ConfigFieldTypeObject:  true,
	}
	seen := make(map[string]pluginapi.ConfigField, len(fields))
	for _, f := range fields {
		if strings.TrimSpace(f.Name) == "" {
			t.Errorf("field with empty name: %+v", f)
		}
		if strings.TrimSpace(f.Description) == "" {
			t.Errorf("field %q has empty description", f.Name)
		}
		if strings.ContainsAny(f.Description, "&\"'<>") {
			t.Errorf("field %q description contains HTML-escaped characters that CPAMP displays literally: %q", f.Name, f.Description)
		}
		if !supported[f.Type] {
			t.Errorf("field %q has unsupported type %q", f.Name, f.Type)
		}
		if _, dup := seen[f.Name]; dup {
			t.Errorf("duplicate field name %q", f.Name)
		}
		seen[f.Name] = f
	}

	expect := []struct {
		name string
		typ  pluginapi.ConfigFieldType
		def  any
	}{
		{"cn_model_prefix", pluginapi.ConfigFieldTypeString, ""},
		{"global_model_prefix", pluginapi.ConfigFieldTypeString, ""},
		{"cn_model_mapping", pluginapi.ConfigFieldTypeObject, map[string]string{}},
		{"global_model_mapping", pluginapi.ConfigFieldTypeObject, map[string]string{}},
		{"experimental_activity_tasks_enabled", pluginapi.ConfigFieldTypeBoolean, false},
		{"ua_style", pluginapi.ConfigFieldTypeEnum, region.UAStyleDesktop},
		{"cn_max_rpm", pluginapi.ConfigFieldTypeInteger, 6},
		{"cn_rate_limit_max_wait_seconds", pluginapi.ConfigFieldTypeInteger, 15},
		{"cn_revocation_breaker_enabled", pluginapi.ConfigFieldTypeBoolean, true},
		{"cn_revocation_breaker_threshold", pluginapi.ConfigFieldTypeInteger, 2},
		{"cn_revocation_breaker_window_seconds", pluginapi.ConfigFieldTypeInteger, 60},
		{"cn_revocation_breaker_pause_minutes", pluginapi.ConfigFieldTypeInteger, 30},
	}
	for _, e := range expect {
		f, ok := seen[e.name]
		if !ok {
			t.Errorf("missing config field %q", e.name)
			continue
		}
		if f.Type != e.typ {
			t.Errorf("field %q type = %q, want %q", e.name, f.Type, e.typ)
		}
		if !reflect.DeepEqual(f.Default, e.def) {
			t.Errorf("field %q default = %#v, want %#v", e.name, f.Default, e.def)
		}
	}
	if ua := seen["ua_style"]; !reflect.DeepEqual(ua.EnumValues, []string{region.UAStyleDesktop, region.UAStyleCLI}) {
		t.Errorf("ua_style enum values = %v", ua.EnumValues)
	}
}

// TestConfigFieldsSecretMaskingHygiene guards against future non-secret config
// fields accidentally triggering CPAMP's secret-masking heuristic in the plugin
// config drawer, which matches on ConfigField.Name. All WorkBuddy plugin
// settings are non-secret; credentials live only in region-tagged auth files
// managed by CPA.
func TestConfigFieldsSecretMaskingHygiene(t *testing.T) {
	secretTokens := []string{
		"secret",
		"token",
		"password",
		"api_key",
		"access_key",
		"private_key",
		"cookie",
		"jwt",
		"bearer",
		"credential",
		"dsn",
	}
	for _, f := range ConfigFields() {
		lowerName := strings.ToLower(f.Name)
		for _, token := range secretTokens {
			if strings.Contains(lowerName, token) {
				t.Errorf("field %q name contains secret-masking token %q; CPAMP would mask this non-secret field", f.Name, token)
			}
		}
	}
}

func TestParseNormalizesClientVersion(t *testing.T) {
	cfg, err := Parse([]byte(`{"client_version":"  2.5.0-beta  "}`))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if cfg.ClientVersion != "2.5.0-beta" {
		t.Fatalf("ClientVersion = %q, want 2.5.0-beta", cfg.ClientVersion)
	}
	cfgBlank, err := Parse([]byte(`{"client_version":"   "}`))
	if err != nil {
		t.Fatalf("Parse blank error: %v", err)
	}
	if cfgBlank.ClientVersion != region.DefaultClientVersion {
		t.Fatalf("blank ClientVersion = %q, want %q", cfgBlank.ClientVersion, region.DefaultClientVersion)
	}
}
