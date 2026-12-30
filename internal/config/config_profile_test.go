package config

import (
	"testing"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestCNProfileAndOptionAConfigFields(t *testing.T) {
	// Valid cn_profile values parse cleanly.
	for _, p := range []string{"", "legacy", "desktop", "cli-linux", "DESKTOP"} {
		cfg, err := Parse([]byte("cn_profile: " + p + "\n"))
		if err != nil {
			t.Fatalf("Parse(cn_profile=%q) unexpected error: %v", p, err)
		}
		if p == "" && cfg.CNProfile != region.CNProfileLegacy {
			t.Fatalf("empty cn_profile normalized to %q, want legacy", cfg.CNProfile)
		}
	}

	// Invalid cn_profile fails validation.
	if _, err := Parse([]byte("cn_profile: unknown-profile\n")); err == nil {
		t.Fatal("expected error for invalid cn_profile")
	}

	// ConfigFields exposes cn_profile & proactive_refresh_enabled & keepalive_enabled=false,
	// and MUST NOT expose free-form cn_chat_base / cn_billing_base URLs.
	fields := ConfigFields()
	found := make(map[string]bool, len(fields))
	for _, f := range fields {
		found[f.Name] = true
		if f.Name == "cn_chat_base" || f.Name == "cn_billing_base" {
			t.Fatalf("forbidden free-form CN URL field exposed: %q", f.Name)
		}
		if f.Name == "keepalive_enabled" && f.Default != false {
			t.Fatalf("keepalive_enabled default = %v, want false", f.Default)
		}
		if f.Name == "proactive_refresh_enabled" && f.Default != false {
			t.Fatalf("proactive_refresh_enabled default = %v, want false", f.Default)
		}
		if f.Name == "cn_profile" && f.Default != region.CNProfileLegacy {
			t.Fatalf("cn_profile default = %v, want legacy", f.Default)
		}
	}
	for _, req := range []string{"cn_profile", "proactive_refresh_enabled", "keepalive_enabled"} {
		if !found[req] {
			t.Fatalf("ConfigFields missing required field %q", req)
		}
	}
}
