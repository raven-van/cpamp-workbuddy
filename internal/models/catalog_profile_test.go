package models

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestCatalogCNDesktopIsolationAndStaticFallback(t *testing.T) {
	var seenURLs []string
	var seenUAs []string
	client := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			seenURLs = append(seenURLs, req.URL)
			seenUAs = append(seenUAs, req.Headers.Get("User-Agent"))
			if strings.Contains(req.URL, "copilot.tencent.com") || strings.Contains(req.URL, "codebuddy.cn") {
				t.Errorf("desktop catalog must NEVER hit legacy domain: %s", req.URL)
			}
			// Simulate 404 on www.workbuddy.cn catalog endpoints -> safe static fallback.
			return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound, Body: []byte("not found")}, nil
		},
	}

	cfg := config.Default()
	cat := New(client, nil, func() config.Config { return cfg })

	resp, err := cat.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  []byte(`{"type":"workbuddy-cn","realm":"cn","uid":"u-desk","access_token":"at-desk","cn_profile":"desktop"}`),
	})
	if err != nil {
		t.Fatalf("ModelsForAuth(desktop) error: %v", err)
	}
	if len(resp.Models) == 0 {
		t.Fatal("expected static catalog fallback models on 404")
	}
	if len(seenURLs) == 0 {
		t.Fatal("expected desktop catalog discovery attempts")
	}
	for i, u := range seenURLs {
		if !strings.HasPrefix(u, "https://www.workbuddy.cn/") {
			t.Fatalf("desktop catalog URL[%d] = %q, want https://www.workbuddy.cn/...", i, u)
		}
		if seenUAs[i] != region.DesktopUA {
			t.Fatalf("desktop catalog UA[%d] = %q, want %q", i, seenUAs[i], region.DesktopUA)
		}
	}
}
