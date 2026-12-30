package authstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// Auth401Kind classifies upstream authentication failures into three deterministic states.
type Auth401Kind string

const (
	Auth401None           Auth401Kind = ""
	Auth401SessionRevoked Auth401Kind = "session_revoked"
	Auth401GatewayHTML    Auth401Kind = "gateway_html"
	Auth401TokenRejected  Auth401Kind = "token_rejected"
)

// ChallengeKind is a strictly enumerated summary of the WWW-Authenticate header.
// Raw header values are never emitted to logs or error messages.
type ChallengeKind string

const (
	ChallengeNone           ChallengeKind = "none"
	ChallengeSessionRevoked ChallengeKind = "session_revoked"
	ChallengeInvalidToken   ChallengeKind = "invalid_token"
	ChallengeOther          ChallengeKind = "other"
)

// Auth401Classification holds the structured outcome of ClassifyAuth401.
type Auth401Classification struct {
	Kind         Auth401Kind
	Challenge    ChallengeKind
	UpstreamCode string
}

// headerValuesFold returns all values for headerName using case-insensitive key
// matching so JSON-unmarshaled pluginapi.HTTPResponse headers (which may carry
// non-canonical casing such as "WWW-Authenticate" or "www-authenticate") are
// always matched reliably.
func headerValuesFold(headers http.Header, headerName string) []string {
	if headers == nil {
		return nil
	}
	var out []string
	for k, vals := range headers {
		if strings.EqualFold(k, headerName) {
			out = append(out, vals...)
		}
	}
	return out
}

// ClassifyChallenge maps WWW-Authenticate header values onto a fixed enum.
func ClassifyChallenge(headers http.Header) ChallengeKind {
	vals := headerValuesFold(headers, "WWW-Authenticate")
	if len(vals) == 0 {
		return ChallengeNone
	}
	joined := strings.ToLower(strings.TrimSpace(strings.Join(vals, ", ")))
	if joined == "" {
		return ChallengeNone
	}
	if strings.Contains(joined, "session has been revoked") {
		return ChallengeSessionRevoked
	}
	if strings.Contains(joined, "invalid_token") {
		return ChallengeInvalidToken
	}
	return ChallengeOther
}

// ClassifyAuth401 classifies an upstream response into Auth401SessionRevoked,
// Auth401GatewayHTML, Auth401TokenRejected, or Auth401None.
//
// Precedence:
//  1. Auth401SessionRevoked: business code 12153, explicit revocation markers
//     ("invalid_grant", "refresh token revoked", "offline user session not found"),
//     or WWW-Authenticate containing "session has been revoked" — even when the
//     response body is HTML.
//  2. Auth401GatewayHTML: HTTP 401 with text/html content-type or HTML/OpenResty/APISIX
//     body and without SessionRevoked evidence.
//  3. Auth401TokenRejected: any other HTTP 401.
func ClassifyAuth401(status int, headers http.Header, body []byte, upstreamCode string) Auth401Classification {
	challenge := ClassifyChallenge(headers)
	code, _ := parseStrictIntCode(upstreamCode)
	jsonCode, isJSON := strictJSONCode(body)
	if code == "" {
		code = jsonCode
	}

	if status >= http.StatusInternalServerError {
		return Auth401Classification{
			Kind:         Auth401None,
			Challenge:    challenge,
			UpstreamCode: code,
		}
	}

	if status >= 200 && status < 300 {
		// HTTP 2xx must be a valid JSON business envelope with a non-zero
		// structured error code to trigger revocation classification. Malformed
		// or non-JSON 2xx payloads are never classified as SessionRevoked.
		if !isJSON || code == "" || code == "0" {
			return Auth401Classification{
				Kind:         Auth401None,
				Challenge:    challenge,
				UpstreamCode: "",
			}
		}
	}

	if code == "0" {
		code = ""
	}

	// Only allow SessionRevoked on HTTP 401/403 (challenge or structured JSON /
	// explicit revocation marker) or on a structured JSON business error envelope
	// carrying a non-zero exact integer code. Non-JSON 400/2xx bodies or loose
	// digit substrings never trigger SessionRevoked.
	allowRevocation := status == http.StatusUnauthorized ||
		status == http.StatusForbidden ||
		(isJSON && code != "")
	lowerBody := strings.ToLower(string(body))
	isRevoked := allowRevocation && (code == "12153" ||
		challenge == ChallengeSessionRevoked ||
		strings.Contains(lowerBody, "invalid_grant") ||
		strings.Contains(lowerBody, "refresh token revoked") ||
		strings.Contains(lowerBody, "offline user session not found"))

	if isRevoked {
		return Auth401Classification{
			Kind:         Auth401SessionRevoked,
			Challenge:    challenge,
			UpstreamCode: code,
		}
	}
	if status != http.StatusUnauthorized {
		return Auth401Classification{
			Kind:         Auth401None,
			Challenge:    challenge,
			UpstreamCode: code,
		}
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.Join(headerValuesFold(headers, "Content-Type"), ", ")))
	if strings.Contains(contentType, "text/html") ||
		strings.Contains(lowerBody, "<html") ||
		strings.Contains(lowerBody, "openresty") ||
		strings.Contains(lowerBody, "apisix") {
		return Auth401Classification{
			Kind:         Auth401GatewayHTML,
			Challenge:    challenge,
			UpstreamCode: code,
		}
	}

	return Auth401Classification{
		Kind:         Auth401TokenRejected,
		Challenge:    challenge,
		UpstreamCode: code,
	}
}

// Auth401DiagnosticFields returns the strictly whitelisted, secret-free diagnostic
// fields for 401 and refresh-failure logs. Raw response bodies, raw WWW-Authenticate
// strings, and free-form upstream messages are never included.
func Auth401DiagnosticFields(
	httpStatus int,
	cls Auth401Classification,
	bodyLen int,
	rawURL string,
	reg region.Region,
	cnProfile string,
	uid string,
	refreshToken string,
	accessToken string,
) map[string]any {
	targetHost := ""
	endpointPath := ""
	if parsed, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && parsed != nil {
		targetHost = parsed.Host
		endpointPath = parsed.Path
	}
	challenge := cls.Challenge
	if challenge == "" {
		challenge = ChallengeNone
	}
	if reg != region.RegionCN {
		cnProfile = ""
	}
	return map[string]any{
		"http_status":     httpStatus,
		"upstream_code":   cls.UpstreamCode,
		"auth_error_kind": string(cls.Kind),
		"challenge_kind":  string(challenge),
		"body_len":        bodyLen,
		"target_host":     targetHost,
		"endpoint_path":   endpointPath,
		"region":          string(reg),
		"cn_profile":      cnProfile,
		"uid_masked":      MaskUID(uid),
		"rt_fp12":         TokenFingerprint12(refreshToken),
		"at_fp12":         TokenFingerprint12(accessToken),
	}
}

// SafeAuthDisabledReason formats a secret-free DisabledReason summary without
// ever concatenating raw upstream bodies or free-form error text.
func SafeAuthDisabledReason(failures int, kind, upstreamCode string, httpStatus int) string {
	k := strings.TrimSpace(kind)
	if k == "" {
		k = "auth_rejected"
	}
	code, _ := parseStrictIntCode(upstreamCode)
	if code == "" {
		code = "none"
	}
	return fmt.Sprintf("auto-disabled after %d consecutive auth failures (kind=%s code=%s http_status=%d)", failures, k, code, httpStatus)
}

// ParseStrictJSONCode decodes body as a single valid JSON object (no trailing
// tokens) and extracts an exact integer business code from code/error_code/errorCode
// (checking error.data, error, data, and top-level in order). Non-zero integer
// codes take precedence over 0 so envelopes like {"code":12153,"data":{"code":0}}
// always return (12153, true); (0, true) is returned only when no non-zero code
// exists and an exact 0 was observed. Fractional floats (12153.5), decorated
// strings ("err-12153"), and truncated or non-JSON payloads are rejected.
func ParseStrictJSONCode(body []byte) (int, bool) {
	code, hasCode, _ := parseStrictJSONObjectCode(body)
	return code, hasCode
}

func strictJSONCode(body []byte) (string, bool) {
	code, hasCode, isJSON := parseStrictJSONObjectCode(body)
	if !isJSON {
		return "", false
	}
	if !hasCode {
		return "", true
	}
	return strconv.Itoa(code), true
}

var strictJSONCodeKeys = []string{"code", "error_code", "errorCode"}

func parseStrictJSONObjectCode(body []byte) (int, bool, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return 0, false, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return 0, false, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return 0, false, false
	}

	sawZero := false
	scanMap := func(m map[string]any) (int, bool) {
		for _, key := range strictJSONCodeKeys {
			n, ok := strictAnyInt(m[key])
			if !ok {
				continue
			}
			if n != 0 {
				return n, true
			}
			sawZero = true
		}
		return 0, false
	}

	if errObj, ok := obj["error"].(map[string]any); ok {
		if dataObj, ok := errObj["data"].(map[string]any); ok {
			if n, found := scanMap(dataObj); found {
				return n, true, true
			}
		}
		if n, found := scanMap(errObj); found {
			return n, true, true
		}
	}
	if dataObj, ok := obj["data"].(map[string]any); ok {
		if n, found := scanMap(dataObj); found {
			return n, true, true
		}
	}
	if n, found := scanMap(obj); found {
		return n, true, true
	}
	if sawZero {
		return 0, true, true
	}
	return 0, false, true
}

func strictAnyInt(v any) (int, bool) {
	switch c := v.(type) {
	case nil:
		return 0, false
	case json.Number:
		return parseStrictInt(c.String())
	case string:
		return parseStrictInt(c)
	case int64:
		return int(c), true
	case int:
		return c, true
	default:
		return 0, false
	}
}

func parseStrictInt(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return 0, false
		}
		start = 1
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseStrictIntCode(raw string) (string, bool) {
	n, ok := parseStrictInt(raw)
	if !ok {
		return "", false
	}
	return strconv.Itoa(n), true
}
