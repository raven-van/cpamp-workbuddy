package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

type sessionStubHTTP struct {
	doFn func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

func (s *sessionStubHTTP) HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	return s.doFn(ctx, req)
}

func (s *sessionStubHTTP) HTTPDoStream(context.Context, pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	return nil, errors.New("unexpected stream")
}

type sessionStubAuthHost struct {
	entries []pluginapi.HostAuthFileEntry
	files   map[string]json.RawMessage
	saves   int
}

func (s *sessionStubAuthHost) AuthList(_ context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	return s.entries, nil
}
func (s *sessionStubAuthHost) AuthGet(_ context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	raw, ok := s.files[authIndex]
	if !ok {
		return pluginapi.HostAuthGetResponse{}, errors.New("not found")
	}
	return pluginapi.HostAuthGetResponse{AuthIndex: authIndex, Name: authIndex, JSON: raw}, nil
}
func (s *sessionStubAuthHost) AuthGetRuntime(_ context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error) {
	return pluginapi.HostAuthFileEntry{AuthIndex: authIndex, Name: authIndex}, nil
}
func (s *sessionStubAuthHost) AuthSave(_ context.Context, _ string, _ json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	s.saves++
	return pluginapi.HostAuthSaveResponse{}, nil
}

func TestDeviceIDPersistenceAndDeterministicDerivation(t *testing.T) {
	d1 := authstore.DeterministicDeviceID("uid-cn-100")
	d2 := authstore.DeterministicDeviceID("uid-cn-100")
	d3 := authstore.DeterministicDeviceID("uid-cn-200")
	if d1 == "" || d1 != d2 {
		t.Fatalf("DeterministicDeviceID not deterministic: %q vs %q", d1, d2)
	}
	if d1 == d3 {
		t.Fatalf("different UIDs must produce different device IDs: %q", d1)
	}

	cred := authstore.Credential{
		Type:            region.ProviderCN,
		Realm:           string(region.RegionCN),
		UID:             "uid-cn-100",
		AccessToken:     "at-1",
		RefreshToken:    "rt-1",
		CNProfile:       region.CNProfileDesktop,
		DeviceID:        d1,
		ChannelDeviceID: authstore.DeterministicChannelDeviceID(d1),
		DeviceName:      "MacBook-Pro",
	}
	raw, err := authstore.Marshal(cred)
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	parsed, handled, err := authstore.Parse(raw, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse error=%v handled=%v", err, handled)
	}
	if parsed.DeviceID != cred.DeviceID || parsed.ChannelDeviceID != cred.ChannelDeviceID || parsed.DeviceName != cred.DeviceName {
		t.Fatalf("round-trip device fields lost: %+v", parsed)
	}
	acctCtx := parsed.AccountContext()
	if acctCtx.DeviceID != cred.DeviceID || acctCtx.ChannelDeviceID != cred.ChannelDeviceID || acctCtx.DeviceName != cred.DeviceName {
		t.Fatalf("AccountContext missing device fields: %+v", acctCtx)
	}
	authData, err := parsed.ToAuthData("", time.Now())
	if err != nil {
		t.Fatalf("ToAuthData error: %v", err)
	}
	if authData.Metadata["device_id"] != cred.DeviceID ||
		authData.Metadata["channel_device_id"] != cred.ChannelDeviceID ||
		authData.Metadata["device_name"] != cred.DeviceName {
		t.Fatalf("ToAuthData metadata missing device fields: %+v", authData.Metadata)
	}

	// EnsureDeviceID only mutates CN desktop credentials.
	gl := authstore.Credential{Type: region.ProviderGlobal, Realm: "global", UID: "uid-gl", AccessToken: "a"}
	if gl.EnsureDeviceID("MacBook-Pro") || gl.DeviceID != "" {
		t.Fatalf("EnsureDeviceID must not touch Global credentials: %+v", gl)
	}
}

func TestCNDesktopLoginStateHeadersAccountFallbackReloginPreserveAndBestEffortReport(t *testing.T) {
	cfg := config.Default()
	cfg.CNProfile = region.CNProfileDesktop
	cfg.CNDeviceName = "Test-MacBook"
	cfg.PostLoginCheckin = false
	cfg.CNSessionLifecycleEnabled = true

	var mu sync.Mutex
	var calls []pluginapi.HTTPRequest
	var account404 bool
	var reportStatus = http.StatusOK

	httpMock := &sessionStubHTTP{
		doFn: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			mu.Lock()
			calls = append(calls, req)
			use404 := account404
			repCode := reportStatus
			mu.Unlock()

			switch {
			case strings.Contains(req.URL, "/v2/plugin/auth/state"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"state":"st-desk-1","authUrl":"https://www.workbuddy.cn/login?state=st-desk-1"}}`),
				}, nil
			case strings.Contains(req.URL, "/v2/plugin/auth/token"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"accessToken":"at-desk-new","refreshToken":"rt-desk-new","expiresIn":3600,"domain":"www.workbuddy.cn","uid":"uid-desk-1"}}`),
				}, nil
			case strings.HasSuffix(req.URL, "/v2/plugin/account"):
				if use404 {
					return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound, Body: []byte(`{"code":404}`)}, nil
				}
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"uid":"uid-desk-1","nickname":"DeskUser","domain":"www.workbuddy.cn"}}`),
				}, nil
			case strings.Contains(req.URL, "/v2/plugin/login/account"):
				return pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"code":0,"data":{"uid":"uid-desk-1","nickname":"FallbackUser","domain":"www.workbuddy.cn"}}`),
				}, nil
			case strings.HasSuffix(req.URL, "/v2/plugin/auth/sessions/report"):
				if repCode != http.StatusOK {
					return pluginapi.HTTPResponse{StatusCode: repCode, Body: []byte(`{"code":404}`)}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{}}`)}, nil
			default:
				return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
			}
		},
	}

	p := New(httpMock, nil, func() config.Config { return cfg })

	// 1. Fresh login: StartLogin sends 5.13.x device headers; PollLogin hits /v2/plugin/account + sessions/report.
	startResp, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin error: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 call after StartLogin, got %d", len(calls))
	}
	stReq := calls[0]
	generatedDevID := stReq.Headers.Get("X-Device-Id")
	if generatedDevID == "" ||
		stReq.Headers.Get("X-Channel-Device-Id") == "" ||
		stReq.Headers.Get("X-Device-Name") != "Test-MacBook" ||
		stReq.Headers.Get("X-Client-Platform") != "macos" ||
		stReq.Headers.Get("X-Client-Version") != region.DesktopClientVersion ||
		stReq.Headers.Get("X-Client-Product") != "WorkBuddy" {
		t.Fatalf("StartLogin missing 5.13.x device headers: %+v", stReq.Headers)
	}

	pollResp, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    startResp.State,
	})
	if err != nil || pollResp.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("PollLogin failed: status=%q err=%v", pollResp.Status, err)
	}
	parsed, _, _ := authstore.Parse(pollResp.Auth.StorageJSON, region.ProviderCN)
	if parsed.DeviceID != generatedDevID || parsed.DeviceName != "Test-MacBook" || parsed.Nickname != "DeskUser" {
		t.Fatalf("PollLogin credential mismatch: %+v", parsed)
	}
	// Verify /v2/plugin/account was called with X-Device-Id and /v2/plugin/auth/sessions/report was invoked.
	var sawV2Account, sawLoginAccount, sawReport bool
	for _, c := range calls {
		if strings.HasSuffix(c.URL, "/v2/plugin/account") {
			sawV2Account = true
			if c.Headers.Get("X-Device-Id") != generatedDevID || c.Headers.Get("X-Domain") != "www.workbuddy.cn" {
				t.Fatalf("/v2/plugin/account headers mismatch: %+v", c.Headers)
			}
		}
		if strings.Contains(c.URL, "/v2/plugin/login/account") {
			sawLoginAccount = true
		}
		if strings.HasSuffix(c.URL, "/v2/plugin/auth/sessions/report") {
			sawReport = true
		}
	}
	if !sawV2Account || sawLoginAccount || !sawReport {
		t.Fatalf("unexpected fresh login calls: v2Account=%v loginAccount=%v report=%v", sawV2Account, sawLoginAccount, sawReport)
	}

	// 2. Re-login with existing credential preserves existing device_id, falls back on /v2/plugin/account 404,
	//    and succeeds even when sessions/report returns 404.
	existingCred := parsed
	existingCred.DeviceID = "existing-stable-device-id"
	existingCred.ChannelDeviceID = "existing-channel-device-id"
	existingCred.DeviceName = "Existing-Mac"
	existingRaw, _ := authstore.Marshal(existingCred)
	p.SetAuthHost(&sessionStubAuthHost{
		entries: []pluginapi.HostAuthFileEntry{{
			ID:        existingCred.FileName(),
			AuthIndex: existingCred.FileName(),
			Name:      existingCred.FileName(),
			Provider:  region.ProviderCN,
		}},
		files: map[string]json.RawMessage{
			existingCred.FileName(): existingRaw,
		},
	})

	mu.Lock()
	calls = nil
	account404 = true
	reportStatus = http.StatusNotFound
	mu.Unlock()

	startResp2, err := p.StartLogin(context.Background(), pluginapi.AuthLoginStartRequest{Provider: region.ProviderCN})
	if err != nil {
		t.Fatalf("StartLogin #2 error: %v", err)
	}
	pollResp2, err := p.PollLogin(context.Background(), pluginapi.AuthLoginPollRequest{
		Provider: region.ProviderCN,
		State:    startResp2.State,
	})
	if err != nil || pollResp2.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("PollLogin #2 must succeed even when /v2/plugin/account and sessions/report 404: status=%q err=%v", pollResp2.Status, err)
	}
	parsed2, _, _ := authstore.Parse(pollResp2.Auth.StorageJSON, region.ProviderCN)
	if parsed2.DeviceID != "existing-stable-device-id" || parsed2.ChannelDeviceID != "existing-channel-device-id" || parsed2.DeviceName != "Existing-Mac" {
		t.Fatalf("re-login failed to preserve existing device identity: %+v", parsed2)
	}
	if parsed2.Nickname != "FallbackUser" {
		t.Fatalf("expected fallback nickname FallbackUser, got %q", parsed2.Nickname)
	}
}

func TestSessionEndpointsAndReadOnlyProbe(t *testing.T) {
	cfg := config.Default()
	cfg.CNProfile = region.CNProfileDesktop

	var mu sync.Mutex
	var seen []pluginapi.HTTPRequest
	var nextResp pluginapi.HTTPResponse

	httpMock := &sessionStubHTTP{
		doFn: func(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			mu.Lock()
			seen = append(seen, req)
			resp := nextResp
			mu.Unlock()
			return resp, nil
		},
	}

	authHost := &sessionStubAuthHost{}
	p := New(httpMock, nil, func() config.Config { return cfg })
	p.SetAuthHost(authHost)

	deskCred := authstore.Credential{
		Type:            region.ProviderCN,
		Realm:           string(region.RegionCN),
		UID:             "uid-sess-1",
		AccessToken:     "at-sess-1",
		RefreshToken:    "rt-sess-1",
		CNProfile:       region.CNProfileDesktop,
		DeviceID:        "dev-sess-1",
		ChannelDeviceID: "ch-dev-sess-1",
		DeviceName:      "MacBook-Pro",
	}

	// ReportSession 200 OK
	nextResp = pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"code":0,"data":{}}`)}
	res, err := p.ReportSession(context.Background(), deskCred)
	if err != nil || !res.Active || res.Revoked {
		t.Fatalf("ReportSession 200 mismatch: res=%+v err=%v", res, err)
	}
	if !strings.HasSuffix(seen[len(seen)-1].URL, region.AuthSessionReportPath) || seen[len(seen)-1].Method != http.MethodPost {
		t.Fatalf("ReportSession request mismatch: %+v", seen[len(seen)-1])
	}

	// HeartbeatSession 401/12153 -> ErrSessionDead + Revoked=true
	nextResp = pluginapi.HTTPResponse{StatusCode: http.StatusUnauthorized, Body: []byte(`{"code":12153,"msg":"session revoked"}`)}
	res, err = p.HeartbeatSession(context.Background(), deskCred)
	if !errors.Is(err, ErrSessionDead) || !res.Revoked || res.Classification.Kind != authstore.Auth401SessionRevoked {
		t.Fatalf("HeartbeatSession 12153 mismatch: res=%+v err=%v", res, err)
	}
	if !strings.HasSuffix(seen[len(seen)-1].URL, region.AuthSessionHeartbeatPath) {
		t.Fatalf("HeartbeatSession path mismatch: %s", seen[len(seen)-1].URL)
	}

	// ProbeSessionStatus is strictly read-only: zero token refresh, zero disk writes, zero p.gen mutation.
	nextResp = pluginapi.HTTPResponse{StatusCode: http.StatusUnauthorized, Body: []byte(`{"code":12153,"msg":"session revoked"}`)}
	res, err = p.ProbeSessionStatus(context.Background(), deskCred)
	if !errors.Is(err, ErrSessionDead) || !res.Revoked {
		t.Fatalf("ProbeSessionStatus 12153 mismatch: res=%+v err=%v", res, err)
	}
	if seen[len(seen)-1].Method != http.MethodGet || !strings.HasSuffix(seen[len(seen)-1].URL, region.AuthSessionStatusPath) {
		t.Fatalf("ProbeSessionStatus request mismatch: %+v", seen[len(seen)-1])
	}
	if authHost.saves != 0 {
		t.Fatalf("ProbeSessionStatus must perform 0 disk writes, got %d", authHost.saves)
	}
	if p.IsSessionRevoked(deskCred) {
		t.Fatal("ProbeSessionStatus must be strictly read-only and never mutate in-process p.gen")
	}

	// Global and CN legacy are strict no-ops (0 HTTP calls).
	countBefore := len(seen)
	glCred := authstore.Credential{Type: region.ProviderGlobal, Realm: "global", UID: "uid-gl", AccessToken: "at", RefreshToken: "rt"}
	legCred := authstore.Credential{Type: region.ProviderCN, Realm: "cn", UID: "uid-leg", AccessToken: "at", RefreshToken: "rt", CNProfile: region.CNProfileLegacy}
	for _, c := range []authstore.Credential{glCred, legCred} {
		if _, err := p.ReportSession(context.Background(), c); err != nil {
			t.Fatalf("non-desktop ReportSession error: %v", err)
		}
		if _, err := p.HeartbeatSession(context.Background(), c); err != nil {
			t.Fatalf("non-desktop HeartbeatSession error: %v", err)
		}
		if _, err := p.ProbeSessionStatus(context.Background(), c); err != nil {
			t.Fatalf("non-desktop ProbeSessionStatus error: %v", err)
		}
	}
	if len(seen) != countBefore {
		t.Fatalf("Global / CN legacy made %d unexpected session HTTP calls", len(seen)-countBefore)
	}
}
