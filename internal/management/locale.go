package management

import (
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// resolveStatusLocale selects one of the supported UI locales from an explicit
// ?lang=/?locale= query parameter, then Accept-Language, falling back to en.
// It is shared by the embedded account-detail drawer tab.
func resolveStatusLocale(req pluginapi.ManagementRequest) (locale string, explicit bool) {
	if req.Query != nil {
		for _, key := range []string{"lang", "locale"} {
			if raw := strings.TrimSpace(req.Query.Get(key)); raw != "" {
				if norm := normalizeLocale(raw); norm != "" {
					return norm, true
				}
			}
		}
	}
	if req.Headers != nil {
		if al := strings.TrimSpace(req.Headers.Get("Accept-Language")); al != "" {
			for _, part := range strings.Split(al, ",") {
				tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
				if norm := normalizeLocale(tag); norm != "" {
					return norm, false
				}
			}
		}
	}
	return "en", false
}

func normalizeLocale(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(lower, "zh-tw"), strings.HasPrefix(lower, "zh-hk"), strings.HasPrefix(lower, "zh-mo"), strings.HasPrefix(lower, "zh-hant"):
		return "zh-TW"
	case strings.HasPrefix(lower, "zh"):
		return "zh-CN"
	case strings.HasPrefix(lower, "en"):
		return "en"
	default:
		return ""
	}
}
