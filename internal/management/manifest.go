package management

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// ManifestSchemaVersion and ManifestMaxBytes are the CPAMP Tier 2 Extension
// Manifest schema constants.
const (
	ManifestSchemaVersion = 1
	ManifestMaxBytes      = 65536
)

// extensionManifest is the CPAMP v2 Tier 2 Extension Manifest v1 document.
type extensionManifest struct {
	SchemaVersion int                         `json:"schemaVersion"`
	UI            manifestUI                  `json:"ui"`
	Locales       map[string]manifestLocale   `json:"locales"`
	Providers     map[string]manifestProvider `json:"providers"`
	DrawerTabs    []manifestDrawerTab         `json:"drawerTabs"`
}

type manifestUI struct {
	NativeKit bool   `json:"nativeKit"`
	Shell     string `json:"shell"`
}

type manifestLocale struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type manifestProvider struct {
	Name     string                    `json:"name"`
	Locales  map[string]manifestLocale `json:"locales"`
	Logo     string                    `json:"logo"`
	LogoDark string                    `json:"logoDark"`
	OAuth    manifestOAuth             `json:"oauth"`
}

// manifestOAuth describes a provider's OAuth login flow. SupportsCallback is a
// plain bool without omitempty: CPAMP treats an omitted value as true, so it
// must always be serialized explicitly.
type manifestOAuth struct {
	Flow             string            `json:"flow"`
	Region           string            `json:"region"`
	SupportsCallback bool              `json:"supportsCallback"`
	Description      map[string]string `json:"description"`
}

type manifestDrawerTab struct {
	ID        string            `json:"id"`
	Target    string            `json:"target"`
	Providers []string          `json:"providers"`
	Label     map[string]string `json:"label"`
	Entry     string            `json:"entry"`
	Order     int               `json:"order"`
}

func sanitizeManifestPluginID(pluginID string) string {
	id := strings.TrimSpace(pluginID)
	if id == "" || strings.Contains(id, "..") || strings.ContainsAny(id, "/\\?#% \t\r\n") {
		return DefaultPluginID
	}
	return id
}

// buildManifest constructs the CPAMP Tier 2 Extension Manifest for pluginID.
// Asset paths are bound to the plugin identifier returned by the host.
func buildManifest(pluginID string) extensionManifest {
	pluginID = sanitizeManifestPluginID(pluginID)
	resourceBase := resourcePluginBasePath + pluginID
	return extensionManifest{
		SchemaVersion: ManifestSchemaVersion,
		UI:            manifestUI{NativeKit: true, Shell: "contained"},
		Locales: map[string]manifestLocale{
			"en": {
				Name:        "WorkBuddy",
				Description: "WorkBuddy CN and Global OAuth, models, credits quota, and scheduler extension",
			},
			"zh-CN": {
				Name:        "WorkBuddy",
				Description: "WorkBuddy 国内版与国际版 OAuth 登录、模型路由、积分额度与定时任务扩展",
			},
			"zh-TW": {
				Name:        "WorkBuddy",
				Description: "WorkBuddy 國內版與國際版 OAuth 登入、模型路由、積分額度與排程任務擴充",
			},
		},
		Providers: map[string]manifestProvider{
			region.ProviderCN: {
				Name: "WorkBuddy CN",
				Locales: map[string]manifestLocale{
					"en": {
						Name:        "WorkBuddy CN",
						Description: "Tencent WorkBuddy China region account with OAuth, models, and credits quota",
					},
					"zh-CN": {
						Name:        "WorkBuddy 国内版",
						Description: "腾讯云 WorkBuddy 国内版账号，支持 OAuth 登录、模型推理与积分额度",
					},
					"zh-TW": {
						Name:        "WorkBuddy 國內版",
						Description: "騰訊雲 WorkBuddy 國內版帳號，支援 OAuth 登入、模型推理與積分額度",
					},
				},
				Logo:     resourceBase + "/logo.svg",
				LogoDark: resourceBase + "/logo.svg",
				OAuth: manifestOAuth{
					Flow:             "browser",
					Region:           "CN",
					SupportsCallback: false,
					Description: map[string]string{
						"en":    "Sign in to WorkBuddy CN in your browser. Authorization completes automatically after sign-in.",
						"zh-CN": "在浏览器中登录 WorkBuddy 国内版账号，完成授权后将自动同步凭据。",
						"zh-TW": "在瀏覽器中登入 WorkBuddy 國內版帳號，完成授權後將自動同步憑證。",
					},
				},
			},
			region.ProviderGlobal: {
				Name: "WorkBuddy Global",
				Locales: map[string]manifestLocale{
					"en": {
						Name:        "WorkBuddy Global",
						Description: "WorkBuddy Global region account with OAuth, models, and credits quota",
					},
					"zh-CN": {
						Name:        "WorkBuddy 国际版",
						Description: "WorkBuddy 国际版账号，支持 OAuth 登录、模型推理与积分额度",
					},
					"zh-TW": {
						Name:        "WorkBuddy 國際版",
						Description: "WorkBuddy 國際版帳號，支援 OAuth 登入、模型推理與積分額度",
					},
				},
				Logo:     resourceBase + "/logo.svg",
				LogoDark: resourceBase + "/logo.svg",
				OAuth: manifestOAuth{
					Flow:             "browser",
					Region:           "Global",
					SupportsCallback: false,
					Description: map[string]string{
						"en":    "Sign in to WorkBuddy Global in your browser. Authorization completes automatically after sign-in.",
						"zh-CN": "在浏览器中登录 WorkBuddy 国际版账号，完成授权后将自动同步凭据。",
						"zh-TW": "在瀏覽器中登入 WorkBuddy 國際版帳號，完成授權後將自動同步憑證。",
					},
				},
			},
		},
		DrawerTabs: []manifestDrawerTab{
			{
				ID:        "workbuddy-account",
				Target:    "account-detail",
				Providers: []string{region.ProviderCN, region.ProviderGlobal},
				Label: map[string]string{
					"en":    "WorkBuddy",
					"zh-CN": "WorkBuddy 状态",
					"zh-TW": "WorkBuddy 狀態",
				},
				Entry: resourceBase + "/account-tab.html",
				Order: 10,
			},
		},
	}
}

// manifestJSONResponse encodes the CPAMP extension manifest as an uncompressed
// JSON response that bypasses caching.
func manifestJSONResponse(pluginID string) pluginapi.ManagementResponse {
	manifest := buildManifest(pluginID)
	body, err := json.Marshal(manifest)
	if err != nil {
		return jsonError(http.StatusInternalServerError, "failed to encode response")
	}
	if len(body) > ManifestMaxBytes {
		return jsonError(http.StatusInternalServerError, "manifest exceeds maximum allowed size")
	}
	return pluginapi.ManagementResponse{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  []string{"application/json; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: body,
	}
}
