package executor

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/oauth"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type stubSessionProbe struct {
	calls atomic.Int32
	fn    func(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error)
}

func (s *stubSessionProbe) ProbeSessionStatus(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error) {
	s.calls.Add(1)
	if s.fn != nil {
		return s.fn(ctx, cred)
	}
	return SessionProbeResult{Active: true, HTTPStatus: http.StatusOK}, nil
}

func gunzipBytes(t *testing.T, compressed []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer func() { _ = gr.Close() }()
	plain, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip ReadAll failed: %v", err)
	}
	return plain
}

func TestCNDesktopBodyExtensionsNonDestructiveAndFenced(t *testing.T) {
	cfg := config.Default()
	cfg.CNDesktopClientVersion = "5.13.4"
	cfg.CNDesktopCLIVersion = "2.185.0"
	cfg.CNDesktopBodyExtensions = true

	resolved := ModelResolution{Region: region.RegionCN, ExternalID: "deepseek-v4.1-flash", UpstreamID: "deepseek-v4.1-flash"}
	raw := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hello"}]}`)

	// 1. CN desktop injects missing extension fields.
	outDesk, _, err := PrepareRequestForProfile(raw, region.RegionCN, region.CNProfileDesktop, resolved, cfg)
	if err != nil {
		t.Fatalf("PrepareRequestForProfile(desktop) error: %v", err)
	}
	var bodyDesk map[string]any
	if err := json.Unmarshal(outDesk, &bodyDesk); err != nil {
		t.Fatalf("unmarshal desktop body: %v", err)
	}
	if bodyDesk["cache_retention"] == nil || bodyDesk["reasoning_summary"] == nil {
		t.Fatalf("desktop body missing cache_retention/reasoning_summary: %+v", bodyDesk)
	}
	// Upstream Go server unmarshals Request.extra_vars as map[string]string;
	// verify strict map[string]string compatibility end-to-end.
	var strictDesk struct {
		ExtraVars map[string]string `json:"extra_vars"`
	}
	if err := json.Unmarshal(outDesk, &strictDesk); err != nil {
		t.Fatalf("desktop body extra_vars must unmarshal into map[string]string: %v", err)
	}
	hmRaw, ok := strictDesk.ExtraVars["harnessMetadata"]
	if !ok || hmRaw == "" {
		t.Fatalf("desktop body missing string extra_vars.harnessMetadata: %+v", strictDesk.ExtraVars)
	}
	var hm map[string]any
	if err := json.Unmarshal([]byte(hmRaw), &hm); err != nil {
		t.Fatalf("extra_vars.harnessMetadata must be valid JSON string: %v (raw=%q)", err, hmRaw)
	}
	if hm["schemaVersion"] != float64(1) || hm["harnessVersion"] != "2.185.0" {
		t.Fatalf("unexpected harnessMetadata payload: %+v", hm)
	}
	agentObj, _ := hm["agent"].(map[string]any)
	if agentObj["depth"] != float64(0) {
		t.Fatalf("unexpected harnessMetadata.agent: %+v", hm["agent"])
	}

	// 2. Client-provided values are NEVER overwritten; sibling extra_vars preserved.
	customRaw := []byte(`{
		"model":"deepseek-v4.1-flash",
		"messages":[{"role":"user","content":"hello"}],
		"cache_retention":"long",
		"reasoning_summary":"concise",
		"extra_vars":{"customKey":"keep-me","harnessMetadata":"{\"schemaVersion\":1,\"custom\":true}"}
	}`)
	outCustom, _, err := PrepareRequestForProfile(customRaw, region.RegionCN, region.CNProfileDesktop, resolved, cfg)
	if err != nil {
		t.Fatalf("PrepareRequestForProfile(custom) error: %v", err)
	}
	var bodyCustom map[string]any
	_ = json.Unmarshal(outCustom, &bodyCustom)
	if bodyCustom["cache_retention"] != "long" || bodyCustom["reasoning_summary"] != "concise" {
		t.Fatalf("client-provided fields were overwritten: %+v", bodyCustom)
	}
	var strictCustom struct {
		ExtraVars map[string]string `json:"extra_vars"`
	}
	if err := json.Unmarshal(outCustom, &strictCustom); err != nil {
		t.Fatalf("custom extra_vars must unmarshal into map[string]string: %v", err)
	}
	if strictCustom.ExtraVars["customKey"] != "keep-me" {
		t.Fatalf("extra_vars.customKey was dropped: %+v", strictCustom.ExtraVars)
	}
	if strictCustom.ExtraVars["harnessMetadata"] != `{"schemaVersion":1,"custom":true}` {
		t.Fatalf("client-provided extra_vars.harnessMetadata was overwritten: %q", strictCustom.ExtraVars["harnessMetadata"])
	}

	// 3. Disabled toggle skips injection.
	cfgOff := cfg
	cfgOff.CNDesktopBodyExtensions = false
	outOff, _, err := PrepareRequestForProfile(raw, region.RegionCN, region.CNProfileDesktop, resolved, cfgOff)
	if err != nil {
		t.Fatalf("PrepareRequestForProfile(disabled) error: %v", err)
	}
	var bodyOff map[string]any
	_ = json.Unmarshal(outOff, &bodyOff)
	for _, k := range []string{"cache_retention", "reasoning_summary", "extra_vars"} {
		if _, exists := bodyOff[k]; exists {
			t.Errorf("disabled cn_desktop_body_extensions unexpectedly injected %q", k)
		}
	}

	// 4. Global and CN legacy are completely untouched.
	outLeg, _, err := PrepareRequestForProfile(raw, region.RegionCN, region.CNProfileLegacy, resolved, cfg)
	if err != nil {
		t.Fatalf("PrepareRequestForProfile(legacy) error: %v", err)
	}
	var bodyLeg map[string]any
	_ = json.Unmarshal(outLeg, &bodyLeg)
	for _, k := range []string{"cache_retention", "reasoning_summary", "extra_vars"} {
		if _, exists := bodyLeg[k]; exists {
			t.Errorf("CN legacy unexpectedly got %q", k)
		}
	}

	resolvedGL := ModelResolution{Region: region.RegionGlobal, ExternalID: "deepseek-v4.1-flash", UpstreamID: "deepseek-v4.1-flash"}
	outGL, _, err := PrepareRequestForProfile(raw, region.RegionGlobal, region.CNProfileDesktop, resolvedGL, cfg)
	if err != nil {
		t.Fatalf("PrepareRequestForProfile(global) error: %v", err)
	}
	var bodyGL map[string]any
	_ = json.Unmarshal(outGL, &bodyGL)
	for _, k := range []string{"cache_retention", "reasoning_summary", "extra_vars"} {
		if _, exists := bodyGL[k]; exists {
			t.Errorf("Global unexpectedly got %q", k)
		}
	}
}

func TestConditionalGzipAndWireProfileGating(t *testing.T) {
	cfg := config.Default()
	cfg.CNMaxRPM = 0
	cfg.RequestGzipThresholdBytes = 1024
	cfg.CNWireProfileEnabled = false

	var seenReqs []pluginapi.HTTPRequest
	httpMock := &fakeHTTP{
		do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			seenReqs = append(seenReqs, req)
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte("data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"),
			}, nil
		},
	}

	res := &fakeResolver{}
	exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })

	bigContent := strings.Repeat("workbuddy-context-block-", 120) // > 2.8 KiB
	bigPayload := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"` + bigContent + `"}]}`)
	smallPayload := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`)

	deskCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-gz-desk",
		AccessToken:  "at-gz",
		RefreshToken: "rt-gz",
		CNProfile:    region.CNProfileDesktop,
		DeviceID:     "dev-gz-1",
	}
	deskRaw, _ := authstore.Marshal(deskCred)

	// 1. CN desktop >= threshold -> gzip compressed + Content-Encoding: gzip; WireProfile nil when disabled.
	if _, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		AuthID:       "desk-1",
		Model:        "deepseek-v4.1-flash",
		Payload:      bigPayload,
		StorageJSON:  deskRaw,
	}); err != nil {
		t.Fatalf("CN desktop big payload Execute error: %v", err)
	}
	req1 := seenReqs[len(seenReqs)-1]
	if req1.Headers.Get("Content-Encoding") != "gzip" {
		t.Fatalf("CN desktop >= threshold Content-Encoding = %q, want gzip", req1.Headers.Get("Content-Encoding"))
	}
	if req1.WireProfile != nil {
		t.Fatalf("WireProfile must be nil when cn_wire_profile_enabled=false, got %+v", req1.WireProfile)
	}
	plain := gunzipBytes(t, req1.Body)
	var decoded map[string]any
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("gunzipped payload is not valid JSON: %v", err)
	}
	if !strings.Contains(string(plain), bigContent) {
		t.Fatal("gunzipped payload lost original content")
	}

	// 2. CN desktop < threshold -> uncompressed; WireProfile attached when cn_wire_profile_enabled=true.
	cfg.CNWireProfileEnabled = true
	if _, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		AuthID:       "desk-1",
		Model:        "deepseek-v4.1-flash",
		Payload:      smallPayload,
		StorageJSON:  deskRaw,
	}); err != nil {
		t.Fatalf("CN desktop small payload Execute error: %v", err)
	}
	req2 := seenReqs[len(seenReqs)-1]
	if req2.Headers.Get("Content-Encoding") != "" {
		t.Fatalf("small payload must not set Content-Encoding, got %q", req2.Headers.Get("Content-Encoding"))
	}
	if req2.WireProfile == nil || !req2.WireProfile.HTTP1Only || req2.WireProfile.DisableAutoCompression || len(req2.WireProfile.HeaderProfile) == 0 {
		t.Fatalf("CN desktop WireProfile mismatch when enabled: %+v", req2.WireProfile)
	}

	// 3. Global >= threshold with cn_wire_profile_enabled=true -> NEVER gzipped, NEVER WireProfile.
	glCred := authstore.Credential{
		Type:         region.ProviderGlobal,
		Realm:        string(region.RegionGlobal),
		UID:          "uid-gz-global",
		AccessToken:  "at-gl",
		RefreshToken: "rt-gl",
	}
	glRaw, _ := authstore.Marshal(glCred)
	if _, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderGlobal,
		AuthID:       "gl-1",
		Model:        "deepseek-v4.1-flash",
		Payload:      bigPayload,
		StorageJSON:  glRaw,
	}); err != nil {
		t.Fatalf("Global big payload Execute error: %v", err)
	}
	req3 := seenReqs[len(seenReqs)-1]
	if req3.Headers.Get("Content-Encoding") != "" {
		t.Fatalf("Global must NEVER gzip payload, got Content-Encoding=%q", req3.Headers.Get("Content-Encoding"))
	}
	if req3.WireProfile != nil {
		t.Fatalf("Global must NEVER attach WireProfile, got %+v", req3.WireProfile)
	}
	if !json.Valid(req3.Body) {
		t.Fatal("Global body should remain plain valid JSON")
	}

	// 4. CN legacy >= threshold -> NEVER gzipped, NEVER WireProfile.
	legCred := deskCred
	legCred.CNProfile = region.CNProfileLegacy
	legRaw, _ := authstore.Marshal(legCred)
	if _, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
		AuthProvider: region.ProviderCN,
		AuthID:       "leg-1",
		Model:        "deepseek-v4.1-flash",
		Payload:      bigPayload,
		StorageJSON:  legRaw,
	}); err != nil {
		t.Fatalf("CN legacy big payload Execute error: %v", err)
	}
	req4 := seenReqs[len(seenReqs)-1]
	if req4.Headers.Get("Content-Encoding") != "" || req4.WireProfile != nil {
		t.Fatalf("CN legacy must stay untouched: encoding=%q wire=%+v", req4.Headers.Get("Content-Encoding"), req4.WireProfile)
	}
}

func TestLargePayloadRSTStopsAtOneAttemptAndProbesSessionStatus(t *testing.T) {
	// Shrink retry backoff for deterministic fast test execution.
	origBase, origJitter := transportRetryBaseBackoff, transportRetryJitter
	transportRetryBaseBackoff = time.Millisecond
	transportRetryJitter = 0
	t.Cleanup(func() {
		transportRetryBaseBackoff = origBase
		transportRetryJitter = origJitter
	})

	// Build a >2 MiB raw payload so prepared >= 2097152 even when gzip compresses it.
	hugeContent := strings.Repeat("A", 2*1024*1024+1024)
	hugePayload := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"` + hugeContent + `"}]}`)

	deskCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rst-1",
		AccessToken:  "at-rst-1",
		RefreshToken: "rt-rst-1",
		CNProfile:    region.CNProfileDesktop,
		DeviceID:     "dev-rst-1",
	}
	deskRaw, _ := authstore.Marshal(deskCred)

	res := &fakeResolver{}

	t.Run("execute_probe_200_returns_413_request_scoped_at_1_attempt", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		var attempts atomic.Int32
		httpMock := &fakeHTTP{
			do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				attempts.Add(1)
				return pluginapi.HTTPResponse{}, errors.New("write tcp: connection reset by peer")
			},
		}
		probe := &stubSessionProbe{
			fn: func(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error) {
				return SessionProbeResult{Active: true, HTTPStatus: http.StatusOK}, nil
			},
		}
		var authObserved atomic.Int32
		exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })
		exec.SetSessionStatusProbe(probe)
		exec.SetAuthErrorObserver(func(context.Context, string, authstore.Credential, authstore.Auth401Classification, int, time.Time) {
			authObserved.Add(1)
		})

		_, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			AuthID:       "auth-rst-200",
			Model:        "deepseek-v4.1-flash",
			Payload:      hugePayload,
			StorageJSON:  deskRaw,
		})
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) {
			t.Fatalf("expected *pluginabi.Error, got %T (%v)", err, err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("large payload RST attempts = %d, want 1 (must not replay 3x)", attempts.Load())
		}
		if probe.calls.Load() != 1 {
			t.Fatalf("ProbeSessionStatus calls = %d, want 1", probe.calls.Load())
		}
		if abiErr.HTTPStatus != http.StatusRequestEntityTooLarge || abiErr.Code != pluginabi.ErrorCodeRequestScoped || abiErr.CredentialScoped {
			t.Fatalf("unexpected 413 error: %+v", abiErr)
		}
		if authObserved.Load() != 0 {
			t.Fatalf("healthy probe must not trigger auth error observer, got %d", authObserved.Load())
		}
	})

	t.Run("stream_probe_401_12153_returns_terminal_unauthorized_persists_and_notifies_breaker", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		cfg.CNRevocationBreakerEnabled = true
		cfg.CNRevocationBreakerThreshold = 2

		var attempts atomic.Int32
		httpMock := &fakeHTTP{
			doStream: func(ctx context.Context, req pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
				attempts.Add(1)
				return nil, syscall.ECONNRESET
			},
		}
		probe := &stubSessionProbe{
			fn: func(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error) {
				return SessionProbeResult{
					Revoked:      true,
					HTTPStatus:   http.StatusUnauthorized,
					UpstreamCode: "12153",
					Classification: authstore.Auth401Classification{
						Kind:         authstore.Auth401SessionRevoked,
						UpstreamCode: "12153",
					},
				}, errors.New("workbuddy session dead")
			},
		}

		var observedAuthID string
		var observedCls authstore.Auth401Classification
		var observedStatus int
		exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })
		exec.SetSessionStatusProbe(probe)
		// Pre-record 1 other CN account revocation so this 2nd account opens the breaker.
		exec.Breaker().RecordRevocation(region.RegionCN, "uid-other-cn")
		exec.SetAuthErrorObserver(func(_ context.Context, authID string, _ authstore.Credential, cls authstore.Auth401Classification, status int, _ time.Time) {
			observedAuthID = authID
			observedCls = cls
			observedStatus = status
		})

		_, err := exec.ExecuteStreamWithID(context.Background(), pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			AuthID:       "auth-rst-12153",
			Model:        "deepseek-v4.1-flash",
			Payload:      hugePayload,
			StorageJSON:  deskRaw,
		}, "")
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) {
			t.Fatalf("expected *pluginabi.Error, got %T (%v)", err, err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("large payload stream RST attempts = %d, want 1", attempts.Load())
		}
		if probe.calls.Load() != 1 {
			t.Fatalf("ProbeSessionStatus calls = %d, want 1", probe.calls.Load())
		}
		if abiErr.Code != ErrorCodeTerminalUnauthorized || abiErr.HTTPStatus != http.StatusUnauthorized || !abiErr.CredentialScoped {
			t.Fatalf("unexpected revoked error: %+v", abiErr)
		}
		if observedAuthID != "auth-rst-12153" || observedCls.Kind != authstore.Auth401SessionRevoked || observedStatus != http.StatusUnauthorized {
			t.Fatalf("revocation observer mismatch: authID=%q cls=%+v status=%d", observedAuthID, observedCls, observedStatus)
		}
		if !exec.Breaker().IsOpen(region.RegionCN) {
			t.Fatal("expected Pack 2A CN breaker to open after 2nd distinct UID revocation via RST probe")
		}
	})

	t.Run("small_payload_rst_still_retries_3x_without_probe", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		var attempts atomic.Int32
		httpMock := &fakeHTTP{
			do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				attempts.Add(1)
				return pluginapi.HTTPResponse{}, errors.New("connection reset by peer")
			},
		}
		probe := &stubSessionProbe{}
		exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })
		exec.SetSessionStatusProbe(probe)

		smallPayload := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"small"}]}`)
		_, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			AuthID:       "auth-small-rst",
			Model:        "deepseek-v4.1-flash",
			Payload:      smallPayload,
			StorageJSON:  deskRaw,
		})
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) || abiErr.Code != pluginabi.ErrorCodeTransientTransport {
			t.Fatalf("small payload RST should return transient transport error, got %+v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("small payload RST attempts = %d, want 3", attempts.Load())
		}
		if probe.calls.Load() != 0 {
			t.Fatalf("small payload RST must not call session probe, got %d", probe.calls.Load())
		}
	})

	t.Run("plain_eof_probe_active_returns_413_at_1_attempt", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"io_EOF", io.EOF},
			{"plain_EOF_string", errors.New("EOF")},
			{"wrapped_url_EOF", errors.New(`Post "https://copilot.tencent.com/v2/chat/completions": EOF`)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var attempts atomic.Int32
				httpMock := &fakeHTTP{
					do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
						attempts.Add(1)
						return pluginapi.HTTPResponse{}, tc.err
					},
				}
				probe := &stubSessionProbe{
					fn: func(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error) {
						return SessionProbeResult{Active: true, HTTPStatus: http.StatusOK}, nil
					},
				}
				exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })
				exec.SetSessionStatusProbe(probe)

				_, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
					AuthProvider: region.ProviderCN,
					AuthID:       "auth-eof-active",
					Model:        "deepseek-v4.1-flash",
					Payload:      hugePayload,
					StorageJSON:  deskRaw,
				})
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) {
					t.Fatalf("expected *pluginabi.Error, got %T (%v)", err, err)
				}
				if attempts.Load() != 1 {
					t.Fatalf("attempts = %d, want 1", attempts.Load())
				}
				if abiErr.HTTPStatus != http.StatusRequestEntityTooLarge || abiErr.Code != pluginabi.ErrorCodeRequestScoped || abiErr.CredentialScoped {
					t.Fatalf("unexpected error for active probe: %+v", abiErr)
				}
			})
		}
	})

	t.Run("probe_token_rejected_returns_401_authentication_error", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		var attempts atomic.Int32
		httpMock := &fakeHTTP{
			do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				attempts.Add(1)
				return pluginapi.HTTPResponse{}, io.EOF
			},
		}
		probe := &stubSessionProbe{
			fn: func(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error) {
				return SessionProbeResult{
					TokenRejected: true,
					HTTPStatus:    http.StatusUnauthorized,
					Classification: authstore.Auth401Classification{
						Kind: authstore.Auth401TokenRejected,
					},
				}, errors.New("upstream status 401")
			},
		}
		exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })
		exec.SetSessionStatusProbe(probe)

		_, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			AuthID:       "auth-eof-401",
			Model:        "deepseek-v4.1-flash",
			Payload:      hugePayload,
			StorageJSON:  deskRaw,
		})
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) {
			t.Fatalf("expected *pluginabi.Error, got %T (%v)", err, err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
		if abiErr.HTTPStatus != http.StatusUnauthorized || abiErr.Code != "authentication_error" || !abiErr.CredentialScoped {
			t.Fatalf("unexpected TokenRejected error: %+v", abiErr)
		}
	})

	t.Run("probe_unknown_404_500_timeout_or_nil_returns_502_non_retryable", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		cases := []struct {
			name  string
			probe SessionStatusProbe
		}{
			{
				name: "probe_404",
				probe: &stubSessionProbe{fn: func(context.Context, authstore.Credential) (SessionProbeResult, error) {
					return SessionProbeResult{HTTPStatus: http.StatusNotFound}, errors.New("upstream status 404")
				}},
			},
			{
				name: "probe_500",
				probe: &stubSessionProbe{fn: func(context.Context, authstore.Credential) (SessionProbeResult, error) {
					return SessionProbeResult{HTTPStatus: http.StatusInternalServerError}, errors.New("upstream status 500")
				}},
			},
			{
				name: "probe_timeout",
				probe: &stubSessionProbe{fn: func(context.Context, authstore.Credential) (SessionProbeResult, error) {
					return SessionProbeResult{}, context.DeadlineExceeded
				}},
			},
			{
				name:  "nil_prober",
				probe: nil,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var attempts atomic.Int32
				httpMock := &fakeHTTP{
					do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
						attempts.Add(1)
						return pluginapi.HTTPResponse{}, io.EOF
					},
				}
				exec := New(httpMock, &fakeBridge{}, res, nil, func() config.Config { return cfg })
				exec.SetSessionStatusProbe(tc.probe)

				_, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
					AuthProvider: region.ProviderCN,
					AuthID:       "auth-eof-unknown",
					Model:        "deepseek-v4.1-flash",
					Payload:      hugePayload,
					StorageJSON:  deskRaw,
				})
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) {
					t.Fatalf("expected *pluginabi.Error, got %T (%v)", err, err)
				}
				if attempts.Load() != 1 {
					t.Fatalf("attempts = %d, want 1 (must not retry large payload)", attempts.Load())
				}
				if abiErr.HTTPStatus != http.StatusBadGateway ||
					abiErr.Code != pluginabi.ErrorCodeRequestScoped ||
					abiErr.Retryable ||
					abiErr.CredentialScoped ||
					abiErr.Message != "upstream connection reset on large request (session status unknown)" {
					t.Fatalf("unexpected unknown-probe error: %+v", abiErr)
				}

				// Verify the exact CPA ABI wire envelope JSON carries request_scoped + 502 + credential_scoped=false.
				wireBytes, marshalErr := json.Marshal(pluginabi.Envelope{OK: false, Error: abiErr})
				if marshalErr != nil {
					t.Fatalf("marshal pluginabi.Envelope failed: %v", marshalErr)
				}
				var wire struct {
					OK    bool           `json:"ok"`
					Error map[string]any `json:"error"`
				}
				if unmarshalErr := json.Unmarshal(wireBytes, &wire); unmarshalErr != nil {
					t.Fatalf("unmarshal pluginabi.Envelope failed: %v", unmarshalErr)
				}
				if wire.OK {
					t.Fatalf("wire envelope ok=true, want false: %s", string(wireBytes))
				}
				if wire.Error["code"] != pluginabi.ErrorCodeRequestScoped {
					t.Fatalf("wire error.code = %v, want %q (%s)", wire.Error["code"], pluginabi.ErrorCodeRequestScoped, string(wireBytes))
				}
				if wire.Error["http_status"] != float64(http.StatusBadGateway) {
					t.Fatalf("wire error.http_status = %v, want %d (%s)", wire.Error["http_status"], http.StatusBadGateway, string(wireBytes))
				}
				if cs, hasCS := wire.Error["credential_scoped"]; hasCS && cs != false {
					t.Fatalf("wire error.credential_scoped = %v, want false (%s)", cs, string(wireBytes))
				}
			})
		}
	})

	t.Run("probe_html_200_via_oauth_provider_returns_502_request_scoped_not_413", func(t *testing.T) {
		cfg := config.Default()
		cfg.CNMaxRPM = 0
		cfg.CNProfile = region.CNProfileDesktop

		var attempts atomic.Int32
		execHTTP := &fakeHTTP{
			do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				attempts.Add(1)
				return pluginapi.HTTPResponse{}, io.EOF
			},
		}
		probeHTTP := &fakeHTTP{
			do: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Headers:    http.Header{"Content-Type": {"text/html; charset=utf-8"}},
					Body:       []byte("<!DOCTYPE html><html><body>Gateway Login Page</body></html>"),
				}, nil
			},
		}
		oauthProv := oauth.New(probeHTTP, nil, func() config.Config { return cfg })
		exec := New(execHTTP, &fakeBridge{}, res, nil, func() config.Config { return cfg })
		exec.SetSessionStatusProbe(oauthSessionProbeBridge{oauth: oauthProv})

		_, err := exec.Execute(context.Background(), pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			AuthID:       "auth-eof-html200",
			Model:        "deepseek-v4.1-flash",
			Payload:      hugePayload,
			StorageJSON:  deskRaw,
		})
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) {
			t.Fatalf("expected *pluginabi.Error, got %T (%v)", err, err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
		if abiErr.HTTPStatus != http.StatusBadGateway || abiErr.Code != pluginabi.ErrorCodeRequestScoped || abiErr.CredentialScoped {
			t.Fatalf("HTML 200 probe must return 502 request_scoped (never 413), got %+v", abiErr)
		}
	})
}

type oauthSessionProbeBridge struct {
	oauth *oauth.Provider
}

func (a oauthSessionProbeBridge) ProbeSessionStatus(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error) {
	res, err := a.oauth.ProbeSessionStatus(ctx, cred)
	return SessionProbeResult{
		Active:         res.Active,
		Revoked:        res.Revoked,
		TokenRejected:  res.TokenRejected,
		HTTPStatus:     res.HTTPStatus,
		UpstreamCode:   res.UpstreamCode,
		Classification: res.Classification,
	}, err
}
