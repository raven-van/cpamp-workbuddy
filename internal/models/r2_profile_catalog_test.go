package models

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// P2-1: Catalog strictly isolates resolution and effort metadata by (region, cnProfile).
func TestCatalogResolvesStrictlyByRegionAndCNProfile(t *testing.T) {
	httpClient := &fakeHTTPClient{
		handler: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.Contains(req.URL, "www.workbuddy.cn") {
				if strings.HasSuffix(req.URL, "/v3/config") {
					return pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body: []byte(`{"models":[` +
							`{"id":"desktop-only-model","name":"Desktop Only","supported_reasoning_efforts":["high"],"default_reasoning_effort":"high"},` +
							`{"id":"shared-dynamic-model","name":"Shared Desktop","supported_reasoning_efforts":["max"],"default_reasoning_effort":"max"}` +
							`]}`),
					}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"data":{"models":[]}}`)}, nil
			}
			if strings.HasSuffix(req.URL, "/v3/config") {
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body: []byte(`{"models":[` +
						`{"id":"legacy-only-model","name":"Legacy Only","supported_reasoning_efforts":["low"],"default_reasoning_effort":"low"},` +
						`{"id":"shared-dynamic-model","name":"Shared Legacy","supported_reasoning_efforts":["low"],"default_reasoning_effort":"low"}` +
						`]}`),
				}, nil
			}
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"data":{"models":[]}}`)}, nil
		},
	}

	cat := New(httpClient, &fakeLogger{}, config.Default)

	legacyCred := authstore.Credential{
		Type: region.ProviderCN, Realm: "cn", UID: "u-leg", AccessToken: "at-leg", CNProfile: region.CNProfileLegacy,
	}
	desktopCred := authstore.Credential{
		Type: region.ProviderCN, Realm: "cn", UID: "u-desk", AccessToken: "at-desk", CNProfile: region.CNProfileDesktop,
	}
	legacyRaw, _ := authstore.Marshal(legacyCred)
	desktopRaw, _ := authstore.Marshal(desktopCred)

	if _, err := cat.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  legacyRaw,
	}); err != nil {
		t.Fatalf("ModelsForAuth(legacy): %v", err)
	}
	if _, err := cat.ModelsForAuth(context.Background(), pluginapi.AuthModelRequest{
		AuthProvider: region.ProviderCN,
		StorageJSON:  desktopRaw,
	}); err != nil {
		t.Fatalf("ModelsForAuth(desktop): %v", err)
	}

	// Repeat across many iterations to guarantee zero map-order nondeterminism.
	for range 50 {
		if _, err := cat.ResolveForRegionAndProfile(region.RegionCN, region.CNProfileLegacy, "legacy-only-model"); err != nil {
			t.Fatalf("legacy should resolve legacy-only-model: %v", err)
		}
		if _, err := cat.ResolveForRegionAndProfile(region.RegionCN, region.CNProfileDesktop, "legacy-only-model"); err == nil {
			t.Fatal("desktop must NOT resolve legacy-only-model")
		}
		if _, err := cat.ResolveForRegionAndProfile(region.RegionCN, region.CNProfileDesktop, "desktop-only-model"); err != nil {
			t.Fatalf("desktop should resolve desktop-only-model: %v", err)
		}
		if _, err := cat.ResolveForRegionAndProfile(region.RegionCN, region.CNProfileLegacy, "desktop-only-model"); err == nil {
			t.Fatal("legacy must NOT resolve desktop-only-model")
		}
		legShared, err := cat.ResolveForRegionAndProfile(region.RegionCN, region.CNProfileLegacy, "shared-dynamic-model")
		if err != nil || legShared.DefaultEffort != "low" {
			t.Fatalf("legacy shared effort drifted: %+v err=%v", legShared, err)
		}
		deskShared, err := cat.ResolveForRegionAndProfile(region.RegionCN, region.CNProfileDesktop, "shared-dynamic-model")
		if err != nil || deskShared.DefaultEffort != "max" {
			t.Fatalf("desktop shared effort drifted: %+v err=%v", deskShared, err)
		}
	}
}
