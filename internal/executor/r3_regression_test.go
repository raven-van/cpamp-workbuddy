package executor

import (
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// R3 P1-4: HTTP 401 strict JSON integer business code parsing.
// Fractional floats, decorated strings, and non-JSON/truncated payloads must
// NEVER trigger the 11128/14018/6004 whitelist or SessionRevoked.
func TestR3HTTP401StrictJSONCodeParsing(t *testing.T) {
	const secret = "SYNTHETIC_SECRET_401_9984"

	cases := []struct {
		name           string
		status         int
		body           string
		wantCode       string
		wantHTTPStatus int
		wantChannel    bool
		wantMsgSubstr  string
	}{
		{
			name:           "401_float_14018_5_not_quota",
			status:         http.StatusUnauthorized,
			body:           `{"code":14018.5,"msg":"quota ` + secret + `"}`,
			wantCode:       "authentication_error",
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "access token rejected",
		},
		{
			name:           "401_string_float_14018_5_not_quota",
			status:         http.StatusUnauthorized,
			body:           `{"code":"14018.5","msg":"quota ` + secret + `"}`,
			wantCode:       "authentication_error",
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "access token rejected",
		},
		{
			name:           "401_decorated_string_12153_not_revoked",
			status:         http.StatusUnauthorized,
			body:           `{"code":"err-12153-abc","msg":"bad ` + secret + `"}`,
			wantCode:       "authentication_error",
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "access token rejected",
		},
		{
			name:           "401_nested_decorated_14018_not_quota",
			status:         http.StatusUnauthorized,
			body:           `{"error":{"data":{"code":"err-14018-xyz","msg":"` + secret + `"}}}`,
			wantCode:       "authentication_error",
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "access token rejected",
		},
		{
			name:           "401_non_json_with_code_12153_not_revoked",
			status:         http.StatusUnauthorized,
			body:           `upstream 401: {"code":12153} ` + secret,
			wantCode:       "authentication_error",
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "access token rejected",
		},
		{
			name:           "401_truncated_json_12153_not_revoked",
			status:         http.StatusUnauthorized,
			body:           `{"code":12153,"msg":"` + secret,
			wantCode:       "authentication_error",
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "access token rejected",
		},
		{
			name:           "401_exact_int_14018_keeps_quota",
			status:         http.StatusUnauthorized,
			body:           `{"error":{"data":{"code":14018,"msg":"` + secret + `"}}}`,
			wantCode:       pluginabi.ErrorCodeCredentialQuota,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "401_exact_int_11128_keeps_channel",
			status:         http.StatusUnauthorized,
			body:           `{"code":11128,"msg":"` + secret + `"}`,
			wantCode:       "channel_check_failed",
			wantHTTPStatus: http.StatusBadGateway,
			wantChannel:    true,
		},
		{
			name:           "401_exact_int_6004_keeps_ratelimit",
			status:         http.StatusUnauthorized,
			body:           `{"code":6004,"msg":"` + secret + `"}`,
			wantCode:       pluginabi.ErrorCodeTransientRateLimit,
			wantHTTPStatus: http.StatusTooManyRequests,
		},
		{
			name:           "401_exact_int_12153_is_revoked",
			status:         http.StatusUnauthorized,
			body:           `{"code":12153,"msg":"` + secret + `"}`,
			wantCode:       ErrorCodeTerminalUnauthorized,
			wantHTTPStatus: http.StatusUnauthorized,
			wantMsgSubstr:  "session revoked",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			abiErr, isChan := ClassifyHTTPError(tc.status, nil, []byte(tc.body))
			if abiErr == nil {
				t.Fatal("expected non-nil abiErr")
			}
			if abiErr.Code != tc.wantCode || abiErr.HTTPStatus != tc.wantHTTPStatus || isChan != tc.wantChannel {
				t.Fatalf("got (code=%q status=%d isChan=%v msg=%q), want (code=%q status=%d isChan=%v)",
					abiErr.Code, abiErr.HTTPStatus, isChan, abiErr.Message,
					tc.wantCode, tc.wantHTTPStatus, tc.wantChannel)
			}
			if tc.wantMsgSubstr != "" && !strings.Contains(strings.ToLower(abiErr.Message), tc.wantMsgSubstr) {
				t.Fatalf("message = %q, want substring %q", abiErr.Message, tc.wantMsgSubstr)
			}
			if strings.Contains(abiErr.Message, secret) {
				t.Fatalf("message leaked secret: %q", abiErr.Message)
			}
		})
	}
}
