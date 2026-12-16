package management

import (
	_ "embed"
	"html/template"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// LogoResourcePath is the default same-origin plugin resource path for the
// embedded WorkBuddy SVG icon, compatible with CPAMP v2 resolvePluginAssetURL.
const LogoResourcePath = "/v0/resource/plugins/" + DefaultPluginID + "/logo.svg"

//go:embed logo.svg
var logoSVGBytes []byte

// inlineLogoHTML holds an HTML5 inline SVG copy without the http:// XML
// namespace declaration so the sandboxed SSR status page never contains raw
// http:// literals or external asset references.
var inlineLogoHTML = template.HTML(strings.ReplaceAll(
	strings.ReplaceAll(string(logoSVGBytes), ` xmlns="http://www.w3.org/2000/svg"`, ""),
	`width="40" height="40"`,
	`class="wb-logo" width="32" height="32" aria-hidden="true"`,
))

func svgResponse(status int, body []byte) pluginapi.ManagementResponse {
	return pluginapi.ManagementResponse{
		StatusCode: status,
		Headers: http.Header{
			"Content-Type":  []string{"image/svg+xml; charset=utf-8"},
			"Cache-Control": []string{"public, max-age=86400"},
		},
		Body: body,
	}
}
