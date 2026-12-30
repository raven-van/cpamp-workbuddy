package executor

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestExecutorRevocationShortCircuitZeroHTTP(t *testing.T) {
	var httpDoCalls, streamCalls atomic.Int32
	httpClient := &fakeHTTP{
		do: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			httpDoCalls.Add(1)
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK}, nil
		},
		doStream: func(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
			streamCalls.Add(1)
			return nil, errors.New("must not reach upstream")
		},
	}

	resolver := &fakeResolver{}
	exec := New(httpClient, nil, resolver, &captureLogger{}, config.Default)

	// Case 1: Persisted revoked_rt_fp on credential itself.
	revokedCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rev-persisted",
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
	}
	revokedCred.MarkSessionRevoked(time.Unix(1700000000, 0).UTC())
	rawRevoked, _ := authstore.Marshal(revokedCred)

	req := pluginapi.ExecutorRequest{
		AuthID:       revokedCred.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawRevoked,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}

	for _, callName := range []string{"Execute", "ExecuteStreamWithID"} {
		var err error
		if callName == "Execute" {
			_, err = exec.Execute(context.Background(), req)
		} else {
			_, err = exec.ExecuteStreamWithID(context.Background(), req, "")
		}
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) || abiErr.Code != ErrorCodeTerminalUnauthorized || abiErr.HTTPStatus != http.StatusUnauthorized || !abiErr.CredentialScoped {
			t.Fatalf("%s persisted-revoked err = %+v, want 401 terminal_unauthorized CredentialScoped=true", callName, err)
		}
	}

	// Case 2: Non-revoked credential JSON, but SetRevocationChecker returns true.
	memCred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rev-mem",
		AccessToken:  "at-2",
		RefreshToken: "rt-2",
	}
	rawMem, _ := authstore.Marshal(memCred)
	exec.SetRevocationChecker(func(c authstore.Credential) bool {
		return c.UID == "uid-rev-mem"
	})

	reqMem := req
	reqMem.AuthID = memCred.FileName()
	reqMem.StorageJSON = rawMem

	for _, callName := range []string{"Execute", "ExecuteStreamWithID"} {
		var err error
		if callName == "Execute" {
			_, err = exec.Execute(context.Background(), reqMem)
		} else {
			_, err = exec.ExecuteStreamWithID(context.Background(), reqMem, "")
		}
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) || abiErr.Code != ErrorCodeTerminalUnauthorized || abiErr.HTTPStatus != http.StatusUnauthorized || !abiErr.CredentialScoped {
			t.Fatalf("%s checker-revoked err = %+v, want 401 terminal_unauthorized CredentialScoped=true", callName, err)
		}
	}

	if httpDoCalls.Load() != 0 || streamCalls.Load() != 0 {
		t.Fatalf("short-circuit must make 0 upstream calls: httpDo=%d stream=%d", httpDoCalls.Load(), streamCalls.Load())
	}
}

func TestExecutorAuthErrorObserverClassification(t *testing.T) {
	cred := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-obs-exec",
		AccessToken:  "at-obs",
		RefreshToken: "rt-obs",
	}
	rawCred, _ := authstore.Marshal(cred)
	req := pluginapi.ExecutorRequest{
		AuthID:       cred.FileName(),
		AuthProvider: region.ProviderCN,
		Model:        "deepseek-v4.1-flash",
		StorageJSON:  rawCred,
		Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}

	cases := []struct {
		name         string
		headers      http.Header
		body         string
		wantCode     string
		wantObserved bool
		wantObsKind  authstore.Auth401Kind
	}{
		{
			name:         "session_revoked_12153",
			headers:      http.Header{"Content-Type": []string{"application/json"}},
			body:         `{"code":12153,"msg":"Offline user session not found"}`,
			wantCode:     ErrorCodeTerminalUnauthorized,
			wantObserved: true,
			wantObsKind:  authstore.Auth401SessionRevoked,
		},
		{
			name:         "token_rejected_plain_401",
			headers:      http.Header{"Content-Type": []string{"application/json"}},
			body:         `{"code":401,"msg":"token expired"}`,
			wantCode:     "authentication_error",
			wantObserved: true,
			wantObsKind:  authstore.Auth401TokenRejected,
		},
		{
			name:         "gateway_html_401_zero_penalty",
			headers:      http.Header{"Content-Type": []string{"text/html"}},
			body:         `<html><title>401</title><center>openresty</center></html>`,
			wantCode:     pluginabi.ErrorCodeRequestScoped,
			wantObserved: false,
		},
	}

	for _, tc := range cases {
		for _, isStream := range []bool{false, true} {
			mode := "Execute"
			if isStream {
				mode = "ExecuteStreamWithID"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				httpClient := &fakeHTTP{
					do: func(_ context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
						return pluginapi.HTTPResponse{
							StatusCode: http.StatusUnauthorized,
							Headers:    tc.headers,
							Body:       []byte(tc.body),
						}, nil
					},
					doStream: func(_ context.Context, _ pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
						return hostclient.NewInlineHTTPStream(http.StatusUnauthorized, tc.headers, []byte(tc.body)), nil
					},
				}
				resolver := &fakeResolver{}
				exec := New(httpClient, nil, resolver, &captureLogger{}, config.Default)

				var obsCalls int
				var gotAuthID string
				var gotKind authstore.Auth401Kind
				var gotStatus int
				exec.SetAuthErrorObserver(func(_ context.Context, authID string, _ authstore.Credential, cls authstore.Auth401Classification, httpStatus int, _ time.Time) {
					obsCalls++
					gotAuthID = authID
					gotKind = cls.Kind
					gotStatus = httpStatus
				})

				var err error
				if isStream {
					_, err = exec.ExecuteStreamWithID(context.Background(), req, "")
				} else {
					_, err = exec.Execute(context.Background(), req)
				}
				var abiErr *pluginabi.Error
				if !errors.As(err, &abiErr) || abiErr.Code != tc.wantCode {
					t.Fatalf("err = %+v, want code %q", err, tc.wantCode)
				}
				if tc.wantObserved {
					if obsCalls != 1 || gotAuthID != cred.FileName() || gotKind != tc.wantObsKind || gotStatus != http.StatusUnauthorized {
						t.Fatalf("observer got calls=%d authID=%q kind=%q status=%d", obsCalls, gotAuthID, gotKind, gotStatus)
					}
				} else if obsCalls != 0 {
					t.Fatalf("Auth401GatewayHTML must not trigger observer, got %d calls", obsCalls)
				}
			})
		}
	}
}
