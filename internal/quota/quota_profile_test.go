package quota

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestQuotaCNDesktopRoutingAndReadOnly(t *testing.T) {
	var seen []pluginapi.HTTPRequest
	client := &fakeHTTPClient{
		handlers: []func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){
			func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				seen = append(seen, req)
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"msg":"ok","data":{"Response":{"Data":{"Accounts":[{"PackageName":"Base","CapacityUnit":"credits","OriginUnit":"credits","CycleEndTime":"2027-06-01 00:00:00","CycleCapacitySize":100,"CycleCapacityRemain":80,"CycleCapacityUsed":20}]}}}}`),
				}, nil
			},
		},
	}
	cfg := config.Default()
	// Even when global config is legacy, a desktop-bound credential stays on www.workbuddy.cn.
	cfg.CNProfile = region.CNProfileLegacy
	p := New(client, nil, func() config.Config { return cfg })

	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		AccessToken:  "desk-at-1",
		RefreshToken: "desk-rt-1",
		UID:          "uid-desk-q",
		CNProfile:    region.CNProfileDesktop,
	}
	summary, err := p.FetchBalance(context.Background(), cred)
	if err != nil {
		t.Fatalf("FetchBalance(desktop) error: %v", err)
	}
	if summary.Remaining != 80 {
		t.Fatalf("Remaining = %v, want 80", summary.Remaining)
	}
	if len(seen) != 1 {
		t.Fatalf("expected 1 read-only balance request, got %d", len(seen))
	}
	if !strings.HasPrefix(seen[0].URL, "https://www.workbuddy.cn/") {
		t.Fatalf("desktop quota URL = %q, want https://www.workbuddy.cn/...", seen[0].URL)
	}
	if seen[0].Headers.Get("User-Agent") != region.DesktopUA {
		t.Fatalf("desktop quota UA = %q, want %q", seen[0].Headers.Get("User-Agent"), region.DesktopUA)
	}
	if seen[0].Headers.Get("Origin") != "" || seen[0].Headers.Get("Referer") != "" || seen[0].Headers.Get("X-Machine-ID") != "" {
		t.Fatalf("desktop quota must not send forbidden legacy headers: %v", seen[0].Headers)
	}
}
