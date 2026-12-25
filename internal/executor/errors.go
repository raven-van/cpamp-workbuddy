package executor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
)

// shanghai is Asia/Shanghai (UTC+8) without requiring tzdata on the host.
var shanghai = time.FixedZone("Asia/Shanghai", 8*3600)

var (
	// resetTZPattern captures the optional explicit timezone that may follow a
	// reset timestamp: UTC/GMT with an optional offset (the standalone 1-2 digit
	// hour form or the 4-digit HHMM form, never 3 digits, so a trailing word
	// cannot be swallowed), a standalone Z (the trailing ASCII-letter capture
	// lets the parser reject Z followed by a word, since RE2 has no lookahead),
	// or a bare numeric offset. The whole group is case-insensitive so the
	// ZH regex accepts lowercase utc/gmt/z just like reResetAt. The numeric
	// offset needs no leading whitespace: ISO-8601 timestamps such as
	// 2026-12-19T00:01:19+09:00 carry the offset directly after the seconds.
	resetTZPattern = `(?:\s*(?:(?i:UTC|GMT)(?:[+-](?:\d{2}:?\d{2}|\d{1,2}))?|(?i:Z)([A-Za-z]?))|\s*([+-]\d{2}:?\d{2}))?`
	reResetAt      = regexp.MustCompile(`(?i)reset at\s+(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})` + resetTZPattern)
	reResetZHDate  = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})` + resetTZPattern)
	reResetSecZh   = regexp.MustCompile(`(\d+)\s*(?:秒|s|seconds?)\s*后?\s*(?:重置|恢复)`)
	reJSONCode     = regexp.MustCompile(`"(?:code|error_code|errorCode)"\s*:\s*"?(\d+)"?`)
	reTZOffset     = regexp.MustCompile(`^([+-])(\d{1,2})(?::?(\d{2}))?$`)
)

// nowFn is injectable for deterministic retry/reset-time tests.
var nowFn = time.Now

// maxRetryAfterSeconds bounds upstream retry hints (24h).
const maxRetryAfterSeconds = 24 * 60 * 60

// errorEnvelope is the optional `{code, msg, data}` upstream envelope shape.
type errorEnvelope struct {
	Code any    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data"`
}

type parsedBody struct {
	obj         map[string]any
	codeText    string // normalized upstream business code as string
	messageText string // msg / message / error.message
	isJSON      bool
}

func parseErrorBody(raw []byte) parsedBody {
	trimmed := strings.TrimSpace(string(raw))
	out := parsedBody{messageText: trimmed}
	if trimmed == "" {
		return out
	}
	if trimmed[0] == '{' {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			out.isJSON = true
			out.obj = obj
			out.codeText = businessCode(fieldCode(obj))
			out.messageText = collectMessages(obj)
			return out
		}
		// A truncated leading-brace payload falls through to the embedded-brace
		// and regex code extraction below so the business code is still found;
		// isJSON stays false so the 403 WAF detection keeps treating it as non-JSON.
	}
	// Non-JSON-prefixed payloads (e.g. "upstream 429: {...}" or a truncated JSON
	// envelope) still carry a business code/message. isJSON stays false. Skip
	// when the braces span the whole trimmed payload: that is the leading-brace
	// case that just failed to unmarshal.
	if first, last := strings.IndexByte(trimmed, '{'), strings.LastIndexByte(trimmed, '}'); first >= 0 && last > first && !(first == 0 && last == len(trimmed)-1) {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed[first:last+1]), &obj); err == nil {
			out.codeText = businessCode(fieldCode(obj))
			if m := collectMessages(obj); m != "" {
				out.messageText = m
			}
		}
	}
	if out.codeText == "" && strings.Contains(trimmed, "{") {
		for _, m := range reJSONCode.FindAllStringSubmatch(trimmed, -1) {
			if c := businessCode(m[1]); c != "" {
				out.codeText = c
				break
			}
		}
	}
	return out
}

// codeKeys are the envelope field names that may carry a business code.
var codeKeys = []string{"code", "error_code", "errorCode"}

// fieldCode extracts the business code from the known nested envelope shapes:
// error.data.code, error.code, data.code, then top-level code/error_code/errorCode.
func fieldCode(obj map[string]any) string {
	if errObj, ok := obj["error"].(map[string]any); ok {
		if sub, ok := errObj["data"].(map[string]any); ok {
			for _, k := range codeKeys {
				if v, ok := sub[k]; ok && v != nil {
					if c := codeToString(v); c != "" {
						return c
					}
				}
			}
		}
		for _, k := range codeKeys {
			if v, ok := errObj[k]; ok && v != nil {
				if c := codeToString(v); c != "" {
					return c
				}
			}
		}
	}
	if sub, ok := obj["data"].(map[string]any); ok {
		for _, k := range codeKeys {
			if v, ok := sub[k]; ok && v != nil {
				if c := codeToString(v); c != "" {
					return c
				}
			}
		}
	}
	for _, k := range codeKeys {
		if v, ok := obj[k]; ok && v != nil {
			if c := codeToString(v); c != "" {
				return c
			}
		}
	}
	return ""
}

func codeToString(v any) string {
	switch c := v.(type) {
	case string:
		return strings.TrimSpace(c)
	case float64:
		return strconv.FormatInt(int64(c), 10)
	case json.Number:
		return c.String()
	default:
		return fmt.Sprintf("%v", c)
	}
}

// normalizeCode strips punctuation and common thousand separators so
// "11,128" / "11-128" / "11128" all compare equal.
func normalizeCode(raw string) string {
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

func businessCode(raw string) string {
	c := normalizeCode(raw)
	switch c {
	case "0":
		return ""
	case "11128", "111128":
		return "11128"
	}
	return c
}

// parseStrictJSONCode decodes raw as a single valid JSON object (no trailing
// tokens) and extracts a non-zero exact integer business code from
// error.data.code, error.code, data.code, or top-level code/error_code/errorCode.
// Fractional floats (e.g. 14018.5), decorated strings (e.g. "err-12153-x"), and
// non-JSON or truncated payloads are rejected.
func parseStrictJSONCode(raw []byte) (int, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return 0, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return 0, false
	}
	checkMap := func(m map[string]any) (int, bool) {
		for _, k := range codeKeys {
			v, exists := m[k]
			if !exists || v == nil {
				continue
			}
			if n, ok := strictIntFromJSONValue(v); ok && n != 0 {
				return n, true
			}
		}
		return 0, false
	}
	if errObj, ok := obj["error"].(map[string]any); ok {
		if sub, ok := errObj["data"].(map[string]any); ok {
			if n, ok := checkMap(sub); ok {
				return n, true
			}
		}
		if n, ok := checkMap(errObj); ok {
			return n, true
		}
	}
	if sub, ok := obj["data"].(map[string]any); ok {
		if n, ok := checkMap(sub); ok {
			return n, true
		}
	}
	return checkMap(obj)
}

func strictIntFromJSONValue(v any) (int, bool) {
	switch c := v.(type) {
	case json.Number:
		return parseStrictInt(c.String())
	case string:
		return parseStrictInt(c)
	case int:
		return c, true
	case int64:
		return int(c), true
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

func collectMessages(obj map[string]any) string {
	var parts []string
	add := func(v any) {
		if s, ok := v.(string); ok {
			s = strings.TrimSpace(s)
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	add(obj["msg"])
	add(obj["message"])
	add(obj["detail"])
	add(obj["error_description"])
	switch e := obj["error"].(type) {
	case string:
		add(e)
	case map[string]any:
		add(e["message"])
		add(e["msg"])
		add(e["type"])
		add(e["code"])
		if sub, ok := e["data"].(map[string]any); ok {
			add(sub["msg"])
			add(sub["message"])
		}
		if ce := codeToString(e["code"]); ce != "" && len(parts) == 0 {
			parts = append(parts, ce)
		}
	}
	if sub, ok := obj["data"].(map[string]any); ok {
		add(sub["msg"])
		add(sub["message"])
	}
	if len(parts) == 0 {
		// Fallback to the whole raw text via caller; return joined code if present.
		if c := fieldCode(obj); c != "" {
			return c
		}
		return ""
	}
	return strings.Join(parts, ": ")
}

func containsAny(haystack string, needles ...string) bool {
	low := strings.ToLower(haystack)
	for _, n := range needles {
		if n != "" && strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func isChannelCheck(_ int, body parsedBody) bool {
	if body.codeText == "11128" {
		return true
	}
	return containsAny(body.messageText, "channel verification", "渠道校验", "official client")
}

// ClassifyHTTPError converts an upstream HTTP status, headers, and raw body into
// a structured *pluginabi.Error plus whether the failure was a channel-check
// rejection (eligible for the /console fallback).
func ClassifyHTTPError(status int, headers http.Header, rawBody []byte) (*pluginabi.Error, bool) {
	abiErr, isChannel := classifyHTTPError(status, headers, rawBody)
	if abiErr != nil && abiErr.Code == pluginabi.ErrorCodeCredentialQuota {
		abiErr.Retryable = true
	}
	return abiErr, isChannel
}

func classifyHTTPError(status int, headers http.Header, rawBody []byte) (*pluginabi.Error, bool) {
	body := parseErrorBody(rawBody)
	strictCode, hasStrictCode := parseStrictJSONCode(rawBody)
	strictCodeStr := ""
	if hasStrictCode {
		strictCodeStr = strconv.Itoa(strictCode)
	}
	status = normalizeStatus(status, body, strictCode, hasStrictCode)
	msg := strings.TrimSpace(body.messageText)
	if msg == "" {
		msg = fmt.Sprintf("upstream returned HTTP %d", status)
	}
	code := body.codeText
	lowerMsg := strings.ToLower(msg)
	lowerRaw := strings.ToLower(string(rawBody))

	// HTTP 401 strict whitelist boundary:
	// Only exact structured JSON integer business codes 11128 / 14018 / 6004 keep
	// their specific classification/retry/fallback semantics, and EVERY 401 ABI
	// error emits a fixed secret-free message (never raw body or free-form msg).
	// Loose businessCode (digit-stripping, float truncation, regex extraction) is
	// NEVER passed into the 401 whitelist or ClassifyAuth401.
	if status == http.StatusUnauthorized {
		if hasStrictCode {
			switch strictCode {
			case 11128:
				return &pluginabi.Error{
					Code:       "channel_check_failed",
					Message:    "workbuddy channel verification failed (code 11128)",
					HTTPStatus: http.StatusBadGateway,
					Retryable:  true,
				}, true
			case 14018:
				return &pluginabi.Error{
					Code:              pluginabi.ErrorCodeCredentialQuota,
					Message:           "workbuddy credential quota exhausted (code 14018)",
					HTTPStatus:        http.StatusTooManyRequests,
					CredentialScoped:  true,
					Retryable:         true,
					RetryAfterSeconds: parseRetryAfter(headers, msg, rawBody),
				}, false
			case 6004:
				return &pluginabi.Error{
					Code:              pluginabi.ErrorCodeTransientRateLimit,
					Message:           "workbuddy upstream rate limited (code 6004)",
					HTTPStatus:        http.StatusTooManyRequests,
					CredentialScoped:  false,
					Retryable:         true,
					RetryAfterSeconds: parseRetryAfter(headers, msg, rawBody),
				}, false
			}
		}
		cls := authstore.ClassifyAuth401(status, headers, rawBody, strictCodeStr)
		switch cls.Kind {
		case authstore.Auth401SessionRevoked:
			return &pluginabi.Error{
				Code:             "authentication_error",
				Message:          "workbuddy session revoked; re-login required",
				HTTPStatus:       http.StatusUnauthorized,
				CredentialScoped: true,
			}, false
		case authstore.Auth401GatewayHTML:
			return &pluginabi.Error{
				Code:             pluginabi.ErrorCodeRequestScoped,
				Message:          "workbuddy upstream edge gateway rejected request",
				HTTPStatus:       http.StatusUnauthorized,
				CredentialScoped: false,
			}, false
		default: // authstore.Auth401TokenRejected
			return &pluginabi.Error{
				Code:             "authentication_error",
				Message:          "workbuddy access token rejected",
				HTTPStatus:       http.StatusUnauthorized,
				CredentialScoped: true,
			}, false
		}
	}
	// 11102 / service info not found on 400/404 -> model not found (404).
	if (code == "11102" || containsAny(lowerMsg, "service info not found") || containsAny(lowerRaw, "service info not found")) &&
		(status == 400 || status == 404) {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeModelNotFound,
			Message:    msg,
			HTTPStatus: http.StatusNotFound,
		}, false
	}

	// 11128 / 11-128 channel verification -> flagged channel check.
	if isChannelCheck(status, body) {
		return &pluginabi.Error{
			Code:       "channel_check_failed",
			Message:    msg,
			HTTPStatus: http.StatusBadGateway,
			Retryable:  true,
		}, true
	}

	// 11140 ban / risk / request illegal -> permission error (credential-scoped).
	if (code == "11140" && (containsAny(lowerMsg, "unusual activity", "异常行为", "account banned", "已被限制") ||
		containsAny(lowerRaw, "unusual activity", "异常行为", "account banned", "已被限制"))) ||
		containsAny(lowerMsg, "request illegal") || containsAny(lowerRaw, "request illegal") {
		return &pluginabi.Error{
			Code:             "permission_error",
			Message:          msg,
			HTTPStatus:       http.StatusForbidden,
			CredentialScoped: true,
		}, false
	}

	// 11158 / free-tier restriction -> model not found (404). Must precede the
	// generic status==400 request_scoped branch so CPA cools only (credential, model).
	if code == "11158" || containsAny(lowerMsg, "not allowed for user type") || containsAny(lowerRaw, "not allowed for user type") {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeModelNotFound,
			Message:    msg,
			HTTPStatus: http.StatusNotFound,
			Retryable:  true,
		}, false
	}

	// 402 / 14018 / credit keywords -> credential quota (429, credential-scoped).
	// Preserve upstream 402 when explicitly returned; HTTP 200 envelopes map to 429.
	quotaStatus := http.StatusTooManyRequests
	if status == http.StatusPaymentRequired {
		quotaStatus = http.StatusPaymentRequired
	}
	if status == http.StatusPaymentRequired || code == "14018" || isCreditKeyword(lowerMsg) || isCreditKeyword(lowerRaw) {
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeCredentialQuota,
			Message:           msg,
			HTTPStatus:        quotaStatus,
			CredentialScoped:  true,
			Retryable:         true,
			RetryAfterSeconds: parseRetryAfter(headers, msg, rawBody),
		}, false
	}

	// 6004 / 频率限制 / frequency limit -> model-scoped transient rate limit (CredentialScoped=false).
	// Must precede the 400 request_scoped branch: a rate-limit message on HTTP 400
	// is not a request-scoped rejection.
	if code == "6004" || containsAny(lowerMsg, "频率限制", "frequency limit") || containsAny(lowerRaw, "频率限制", "frequency limit") {
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           msg,
			HTTPStatus:        http.StatusTooManyRequests,
			CredentialScoped:  false,
			Retryable:         true,
			RetryAfterSeconds: parseRetryAfter(headers, msg, rawBody),
		}, false
	}

	// Non-JSON 403 (WAF / IP block).
	if status == http.StatusForbidden && !body.isJSON {
		return &pluginabi.Error{
			Code:       "waf_ip_blocked",
			Message:    msg,
			HTTPStatus: http.StatusForbidden,
			Retryable:  true,
		}, false
	}

	// Non-401 (and < 500) 12153 / explicit session-revoked auth classification.
	// Fixed secret-free ABI messages: never copy raw upstream bodies or WWW-Authenticate headers.
	if status < http.StatusInternalServerError {
		if cls := authstore.ClassifyAuth401(status, headers, rawBody, strictCodeStr); cls.Kind != authstore.Auth401None {
			switch cls.Kind {
			case authstore.Auth401SessionRevoked:
				return &pluginabi.Error{
					Code:             "authentication_error",
					Message:          "workbuddy session revoked; re-login required",
					HTTPStatus:       http.StatusUnauthorized,
					CredentialScoped: true,
				}, false
			case authstore.Auth401GatewayHTML:
				return &pluginabi.Error{
					Code:             pluginabi.ErrorCodeRequestScoped,
					Message:          "workbuddy upstream edge gateway rejected request",
					HTTPStatus:       http.StatusUnauthorized,
					CredentialScoped: false,
				}, false
			default: // authstore.Auth401TokenRejected
				return &pluginabi.Error{
					Code:             "authentication_error",
					Message:          "workbuddy access token rejected",
					HTTPStatus:       http.StatusUnauthorized,
					CredentialScoped: true,
				}, false
			}
		}
	}

	// Request-scoped 400 conditions.
	if isRequestScopedCode(code) || isRequestScopedKeyword(lowerMsg) || isRequestScopedKeyword(lowerRaw) || status == http.StatusBadRequest {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    msg,
			HTTPStatus: http.StatusBadRequest,
		}, false
	}

	// Rate-limit (429 + 6020/queue.waiting, or 429 / rate keywords) -> transient.
	if status == http.StatusTooManyRequests ||
		code == "6020" ||
		containsAny(lowerMsg, "rate limit", "too many", "限流", "频率限制", "frequency limit") ||
		containsAny(lowerRaw, "rate limit", "too many", "限流", "频率限制", "frequency limit") {
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           msg,
			HTTPStatus:        http.StatusTooManyRequests,
			Retryable:         true,
			RetryAfterSeconds: parseRetryAfter(headers, msg, rawBody),
		}, false
	}

	// Non-JSON 403 (WAF) also caught above; a JSON 403 that is not ban/illegal here.
	if status == http.StatusForbidden {
		return &pluginabi.Error{
			Code:       "permission_error",
			Message:    msg,
			HTTPStatus: http.StatusForbidden,
			Retryable:  false,
		}, false
	}

	if status == http.StatusNotFound {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeModelNotFound,
			Message:    msg,
			HTTPStatus: http.StatusNotFound,
		}, false
	}

	if status >= http.StatusInternalServerError {
		return &pluginabi.Error{
			Code:       "upstream_server_error",
			Message:    msg,
			HTTPStatus: status,
			Retryable:  true,
		}, false
	}

	// Fallback to status-derived classification. Never emit a 2xx HTTPStatus on
	// an error envelope.
	if status <= 0 || (status >= 200 && status < 300) {
		status = http.StatusBadGateway
	}
	return &pluginabi.Error{
		Code:       "upstream_error",
		Message:    msg,
		HTTPStatus: status,
		Retryable:  status >= 500,
	}, false
}

func normalizeStatus(status int, body parsedBody, strictCode int, hasStrictCode bool) int {
	if status > 0 && !(status >= 200 && status < 300) {
		return status
	}
	// Some upstreams deliver business errors on HTTP 200; infer a status from code.
	// 12153 (session revoked) requires a strict exact-integer JSON business code.
	if hasStrictCode && strictCode == 12153 {
		return http.StatusUnauthorized
	}
	switch body.codeText {
	case "11102":
		return http.StatusNotFound
	case "11158":
		return http.StatusNotFound
	case "14018", "6020", "6004":
		return http.StatusTooManyRequests
	case "11140":
		return http.StatusForbidden
	case "11115", "11135", "11148", "11151", "11133", "11101":
		return http.StatusBadRequest
	}
	return 0
}

func isCreditKeyword(lower string) bool {
	for _, kw := range []string{
		"insufficient credit", "quota exceeded", "积分不足", "额度不足", "余额不足", "积分耗尽",
		"credits exhausted", "credit exhausted",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isRequestScopedCode(code string) bool {
	switch code {
	case "11115", "11135", "11148", "11151", "11133", "11101":
		return true
	}
	return false
}

func isRequestScopedKeyword(lower string) bool {
	for _, kw := range []string{
		"prompt is too long", "invalid image", "unsupported content type",
		"tool calls and tool results do not match", "empty content",
		"unmarshal chat params failed", "blocked by security policy",
		"unapproved channel", "illegal api invocation",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// parseRetryAfter extracts a retry hint in seconds from headers or body text.
// Explicit future reset timestamps in the body are never truncated by a shorter
// generic Retry-After header: the longer of header/body guidance wins, capped at
// maxRetryAfterSeconds.
func parseRetryAfter(headers http.Header, msg string, rawBody []byte) int {
	now := nowFn()
	headerSecs := parseRetryAfterHeader(headers, now)
	text := msg + "\n" + string(rawBody)
	bodySecs := parseResetFromText(text, now)
	secs := headerSecs
	if bodySecs > secs {
		secs = bodySecs
	}
	if secs > maxRetryAfterSeconds {
		secs = maxRetryAfterSeconds
	}
	return secs
}

func parseRetryAfterHeader(headers http.Header, now time.Time) int {
	if headers == nil {
		return 0
	}
	if v := strings.TrimSpace(headers.Get("Retry-After-Ms")); v != "" {
		if ms, err := strconv.ParseFloat(v, 64); err == nil && ms > 0 {
			secs := int((ms + 999) / 1000)
			if secs < 1 {
				secs = 1
			}
			return secs
		}
	}
	if v := strings.TrimSpace(headers.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return secs
		}
		if t, err := http.ParseTime(v); err == nil {
			if secs := ceilSecondsUntil(t, now); secs > 0 {
				return secs
			}
		}
	}
	if v := strings.TrimSpace(headers.Get("X-Ratelimit-Reset")); v != "" {
		if reset, err := strconv.ParseFloat(v, 64); err == nil && reset > 0 {
			if reset > 1e12 { // epoch milliseconds
				if secs := int((reset - float64(now.UnixMilli())) / 1000); secs > 0 {
					return secs
				}
			} else if reset > 1e9 { // epoch seconds
				if secs := int(reset) - int(now.Unix()); secs > 0 {
					return secs
				}
			} else if secs := int(reset); secs > 0 { // relative seconds
				return secs
			}
		}
	}
	return 0
}

// ceilSecondsUntil returns the number of whole seconds until t, rounded up,
// with a minimum of 1 when t is in the future. Returns 0 when t is not future.
func ceilSecondsUntil(t, now time.Time) int {
	d := t.Sub(now)
	if d <= 0 {
		return 0
	}
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return secs
}

func parseResetFromText(text string, now time.Time) int {
	if m := reResetAt.FindStringSubmatch(text); len(m) >= 2 {
		tz, ok := matchTZ(m)
		if ok {
			if t, ok := parseTimestampWithTZ(m[1], tz); ok {
				if secs := ceilSecondsUntil(t, now); secs > 0 {
					return secs
				}
			}
		}
	}
	if m := reResetZHDate.FindStringSubmatch(text); len(m) >= 2 {
		tz, ok := matchTZ(m)
		if ok {
			if t, ok := parseTimestampWithTZ(m[1], tz); ok {
				if secs := ceilSecondsUntil(t, now); secs > 0 {
					return secs
				}
			}
		}
	}
	if m := reResetSecZh.FindStringSubmatch(text); len(m) == 2 {
		if secs, err := strconv.Atoi(m[1]); err == nil && secs > 0 {
			return secs
		}
	}
	return 0
}

// matchTZ returns the timezone token captured by a reset regex match. Capture 1
// is the timestamp; after it, index 2 is the optional ASCII letter following a
// "Z" and index 3 is a bare numeric offset. A non-empty index 2 means a "Z" ran
// into a word (e.g. "Zulu") rather than being a zone designator, so ok=false.
// When neither suffix is present the full match reports whether a UTC/GMT token
// was consumed, which parseTimezoneLocation resolves on its own.
func matchTZ(m []string) (string, bool) {
	if len(m) < 4 {
		return "", true
	}
	if m[2] != "" {
		return "", false
	}
	if m[3] != "" {
		return strings.TrimSpace(m[3]), true
	}
	if len(m[0]) > len(m[1]) {
		// A UTC/GMT token (with or without offset) was matched; pass the tail.
		idx := strings.LastIndex(m[0], m[1])
		if idx >= 0 {
			return strings.TrimSpace(m[0][idx+len(m[1]):]), true
		}
	}
	return "", true
}

// parseTimestampWithTZ parses a reset timestamp in the given timezone token.
// An empty token defaults to UTC+8 (Asia/Shanghai) to preserve CN behavior.
func parseTimestampWithTZ(rawDate, rawTZ string) (time.Time, bool) {
	loc, ok := parseTimezoneLocation(rawTZ)
	if !ok {
		return time.Time{}, false
	}
	rawDate = strings.ReplaceAll(strings.TrimSpace(rawDate), "T", " ")
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, rawDate, loc); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseTimezoneLocation resolves a timezone token to a *time.Location.
// Empty defaults to UTC+8; Z/UTC/GMT map to UTC; offsets are bounded to ±14:00.
func parseTimezoneLocation(rawTZ string) (*time.Location, bool) {
	tz := strings.ToUpper(strings.TrimSpace(rawTZ))
	if tz == "" {
		return shanghai, true
	}
	if tz == "Z" || tz == "UTC" || tz == "GMT" {
		return time.UTC, true
	}
	if strings.HasPrefix(tz, "UTC") {
		tz = tz[len("UTC"):]
	} else if strings.HasPrefix(tz, "GMT") {
		tz = tz[len("GMT"):]
	}
	m := reTZOffset.FindStringSubmatch(tz)
	if m == nil {
		return nil, false
	}
	hours, err := strconv.Atoi(m[2])
	if err != nil {
		return nil, false
	}
	mins := 0
	if m[3] != "" {
		mins, err = strconv.Atoi(m[3])
		if err != nil {
			return nil, false
		}
	}
	if hours > 14 || mins >= 60 || (hours == 14 && mins != 0) {
		return nil, false
	}
	offset := (hours*60 + mins) * 60
	if m[1] == "-" {
		offset = -offset
	}
	return time.FixedZone(tz, offset), true
}

// TransportError builds a pre-HTTP transport failure error.
func TransportError(err error) *pluginabi.Error {
	msg := "upstream transport error"
	if err != nil {
		msg = err.Error()
	}
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeTransientTransport,
		Message:    msg,
		HTTPStatus: http.StatusBadGateway,
		Retryable:  true,
	}
}

// StreamTruncatedError builds a truncated accepted-stream error.
func StreamTruncatedError(msg string) *pluginabi.Error {
	if strings.TrimSpace(msg) == "" {
		msg = "upstream stream ended before completion"
	}
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeStreamTruncated,
		Message:    msg,
		HTTPStatus: http.StatusBadGateway,
	}
}
