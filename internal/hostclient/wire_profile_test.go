package hostclient

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestHTTPDoAndStreamWireProfileSerializationAndOmitEmpty(t *testing.T) {
	var captured []map[string]any
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		var m map[string]any
		if err := json.Unmarshal(payload, &m); err != nil {
			t.Fatalf("unmarshal rpc payload: %v", err)
		}
		captured = append(captured, m)
		if method == "host.http.do_stream" {
			return envelope(t, map[string]any{"status_code": 200, "chunks": []map[string]any{}}), nil
		}
		return envelope(t, map[string]any{"status_code": 200, "body": []byte(`{}`)}), nil
	})
	c := New(inv)

	// 1. nil WireProfile omits wire_profile key completely (preserves CPA Keep-Alive).
	if _, err := c.HTTPDo(context.Background(), pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     "https://www.workbuddy.cn/v2/chat/completions",
		Headers: http.Header{"Accept": {"application/json"}},
		Body:    []byte(`{}`),
	}); err != nil {
		t.Fatalf("HTTPDo nil WireProfile error: %v", err)
	}
	if _, exists := captured[0]["wire_profile"]; exists {
		t.Fatalf("nil WireProfile must omit wire_profile key, got %+v", captured[0]["wire_profile"])
	}

	// 2. Empty WireProfile struct also omits wire_profile key completely.
	if _, err := c.HTTPDo(context.Background(), pluginapi.HTTPRequest{
		Method:      http.MethodPost,
		URL:         "https://www.workbuddy.cn/v2/chat/completions",
		WireProfile: &pluginapi.HTTPWireProfile{},
	}); err != nil {
		t.Fatalf("HTTPDo empty WireProfile error: %v", err)
	}
	if _, exists := captured[1]["wire_profile"]; exists {
		t.Fatalf("empty WireProfile must omit wire_profile key, got %+v", captured[1]["wire_profile"])
	}

	// 3. Populated DesktopWireProfile serializes exact flags & header_profile casing on both HTTPDo and HTTPDoStream.
	wp := region.DesktopWireProfile()
	if _, err := c.HTTPDo(context.Background(), pluginapi.HTTPRequest{
		Method:      http.MethodPost,
		URL:         "https://www.workbuddy.cn/v2/chat/completions",
		WireProfile: wp,
	}); err != nil {
		t.Fatalf("HTTPDo with WireProfile error: %v", err)
	}
	stream, err := c.HTTPDoStream(context.Background(), pluginapi.HTTPRequest{
		Method:      http.MethodPost,
		URL:         "https://www.workbuddy.cn/v2/chat/completions",
		WireProfile: wp,
	})
	if err != nil {
		t.Fatalf("HTTPDoStream with WireProfile error: %v", err)
	}
	_ = stream.Close()

	for idx, label := range []string{"HTTPDo", "HTTPDoStream"} {
		rawWP, ok := captured[2+idx]["wire_profile"].(map[string]any)
		if !ok {
			t.Fatalf("%s missing wire_profile in serialized RPC payload", label)
		}
		if rawWP["http1_only"] != true {
			t.Errorf("%s wire_profile.http1_only = %v, want true", label, rawWP["http1_only"])
		}
		if _, hasDisableComp := rawWP["disable_auto_compression"]; hasDisableComp {
			t.Errorf("%s disable_auto_compression should be omitted when false, got %v", label, rawWP["disable_auto_compression"])
		}
		hp, ok := rawWP["header_profile"].([]any)
		if !ok || len(hp) != len(region.DesktopHeaderOrder) {
			t.Fatalf("%s wire_profile.header_profile mismatch: %v", label, rawWP["header_profile"])
		}
		foundStainless := false
		foundB3 := false
		for _, item := range hp {
			if item == "x-stainless-os" {
				foundStainless = true
			}
			if item == "X-B3-TraceId" {
				foundB3 = true
			}
		}
		if !foundStainless || !foundB3 {
			t.Errorf("%s header_profile lost exact casing: stainless=%v b3=%v", label, foundStainless, foundB3)
		}
	}
}

func TestConfigWireProfileAndPack2BOptInDefaults(t *testing.T) {
	def := config.Default()
	if def.CNWireProfileEnabled {
		t.Fatal("cn_wire_profile_enabled must default to false")
	}
	if !def.CNSessionLifecycleEnabled {
		t.Fatal("cn_session_lifecycle_enabled must default to true")
	}
	if def.CNDeviceName != "MacBook-Pro" {
		t.Fatalf("cn_device_name = %q, want MacBook-Pro", def.CNDeviceName)
	}
	if def.CNDesktopClientVersion != "5.13.4" || def.CNDesktopCLIVersion != "2.185.0" {
		t.Fatalf("desktop version defaults mismatch: %q / %q", def.CNDesktopClientVersion, def.CNDesktopCLIVersion)
	}
	if !def.CNDesktopBodyExtensions {
		t.Fatal("cn_desktop_body_extensions must default to true")
	}
	if def.RequestGzipThresholdBytes != 65536 {
		t.Fatalf("request_gzip_threshold_bytes = %d, want 65536", def.RequestGzipThresholdBytes)
	}

	parsed, err := config.Parse([]byte("cn_wire_profile_enabled: true\nrequest_gzip_threshold_bytes: 0\n"))
	if err != nil {
		t.Fatalf("Parse valid Pack 2B config failed: %v", err)
	}
	if !parsed.CNWireProfileEnabled || parsed.RequestGzipThresholdBytes != 0 {
		t.Fatalf("parsed values mismatch: wire=%v gzip=%d", parsed.CNWireProfileEnabled, parsed.RequestGzipThresholdBytes)
	}
	if _, err := config.Parse([]byte("request_gzip_threshold_bytes: -1\n")); err == nil {
		t.Fatal("expected validation error for negative request_gzip_threshold_bytes")
	}
	if _, err := config.Parse([]byte("request_gzip_threshold_bytes: 10485761\n")); err == nil {
		t.Fatal("expected validation error for >10MiB request_gzip_threshold_bytes")
	}
}
