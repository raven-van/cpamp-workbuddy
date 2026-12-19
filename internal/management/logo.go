package management

import (
	_ "embed"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// LogoResourcePath is the default same-origin plugin resource path for the
// embedded WorkBuddy SVG icon, compatible with CPAMP v2 resolvePluginAssetURL.
const LogoResourcePath = "/v0/resource/plugins/" + DefaultPluginID + "/logo.svg"

//go:embed logo.svg
var logoSVGBytes []byte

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
