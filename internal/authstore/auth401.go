package authstore

import (
	"encoding/json"
	"fmt"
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
	code := normalizeDigits(upstreamCode)
	decodedJSON := false
	if code == "" && len(body) > 0 {
		code, decodedJSON = extractJSONCode(body)
	} else if len(body) > 0 {
		trimmed := strings.TrimSpace(string(body))
		decodedJSON = strings.HasPrefix(trimmed, "{") && json.Valid([]byte(trimmed))
	}

	if status >= 200 && status < 300 && code == "0" {
		return Auth401Classification{
			Kind:         Auth401None,
			Challenge:    challenge,
			UpstreamCode: "",
		}
	}

	if code == "0" {
		code = ""
	}

	lowerBody := strings.ToLower(string(body))
	isRevoked := code == "12153" ||
		challenge == ChallengeSessionRevoked ||
		strings.Contains(lowerBody, "invalid_grant") ||
		strings.Contains(lowerBody, "refresh token revoked") ||
		strings.Contains(lowerBody, "offline user session not found") ||
		(!decodedJSON && containsStandaloneToken(lowerBody, "12153"))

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
	code := normalizeDigits(upstreamCode)
	if code == "" {
		code = "none"
	}
	return fmt.Sprintf("auto-disabled after %d consecutive auth failures (kind=%s code=%s http_status=%d)", failures, k, code, httpStatus)
}

func extractJSONCode(body []byte) (string, bool) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed[0] != '{' {
		return "", false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return "", false
	}
	for _, key := range []string{"code", "error_code", "errorCode"} {
		if c := anyCodeDigits(obj[key]); c != "" {
			return c, true
		}
	}
	if errObj, ok := obj["error"].(map[string]any); ok {
		if dataObj, ok := errObj["data"].(map[string]any); ok {
			for _, key := range []string{"code", "error_code", "errorCode"} {
				if c := anyCodeDigits(dataObj[key]); c != "" {
					return c, true
				}
			}
		}
		for _, key := range []string{"code", "error_code", "errorCode"} {
			if c := anyCodeDigits(errObj[key]); c != "" {
				return c, true
			}
		}
	}
	if dataObj, ok := obj["data"].(map[string]any); ok {
		for _, key := range []string{"code", "error_code", "errorCode"} {
			if c := anyCodeDigits(dataObj[key]); c != "" {
				return c, true
			}
		}
	}
	return "", true
}

func anyCodeDigits(v any) string {
	switch c := v.(type) {
	case nil:
		return ""
	case string:
		return normalizeDigits(c)
	case float64:
		return strconv.FormatInt(int64(c), 10)
	case int64:
		return strconv.FormatInt(c, 10)
	case int:
		return strconv.Itoa(c)
	case json.Number:
		return normalizeDigits(c.String())
	default:
		return ""
	}
}

func normalizeDigits(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func containsStandaloneToken(text, token string) bool {
	if token == "" || text == "" {
		return false
	}
	isAlnum := func(b byte) bool {
		return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
	}
	for offset := 0; offset < len(text); {
		idx := strings.Index(text[offset:], token)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(token)
		beforeOK := start == 0 || !isAlnum(text[start-1])
		afterOK := end >= len(text) || !isAlnum(text[end])
		if beforeOK && afterOK {
			return true
		}
		offset = start + 1
	}
	return false
}
