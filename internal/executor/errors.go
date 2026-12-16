package executor

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// shanghai is Asia/Shanghai (UTC+8) without requiring tzdata on the host.
var shanghai = time.FixedZone("Asia/Shanghai", 8*3600)

var (
	reResetAt     = regexp.MustCompile(`reset at\s+(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})`)
	reResetZHDate = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})`)
	reResetSecZh  = regexp.MustCompile(`(\d+)\s*(?:秒|s|seconds?)\s*后?\s*(?:重置|恢复)`)
)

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
	if trimmed == "" || trimmed[0] != '{' {
		return out
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return out
	}
	out.isJSON = true
	out.obj = obj
	out.codeText = businessCode(fieldCode(obj))
	out.messageText = collectMessages(obj)
	return out
}

func fieldCode(obj map[string]any) string {
	for _, k := range []string{"code", "error_code", "errorCode"} {
		if v, ok := obj[k]; ok && v != nil {
			return codeToString(v)
		}
	}
	if sub, ok := obj["data"].(map[string]any); ok {
		for _, k := range []string{"code", "error_code", "errorCode"} {
			if v, ok := sub[k]; ok && v != nil {
				return codeToString(v)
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
	body := parseErrorBody(rawBody)
	status = normalizeStatus(status, body)
	msg := strings.TrimSpace(body.messageText)
	if msg == "" {
		msg = fmt.Sprintf("upstream returned HTTP %d", status)
	}
	code := body.codeText
	lowerMsg := strings.ToLower(msg)
	lowerRaw := strings.ToLower(string(rawBody))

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

	// 12153 / Offline user session -> authentication error (credential-scoped).
	if code == "12153" || containsAny(lowerMsg, "offline user session not found") || containsAny(lowerRaw, "offline user session not found") {
		return &pluginabi.Error{
			Code:             "authentication_error",
			Message:          msg,
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}, false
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

	// 402 / 14018 / credit keywords -> credential quota (429, credential-scoped).
	if status == http.StatusPaymentRequired || code == "14018" || isCreditKeyword(lowerMsg) || isCreditKeyword(lowerRaw) {
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeCredentialQuota,
			Message:           msg,
			HTTPStatus:        http.StatusTooManyRequests,
			CredentialScoped:  true,
			RetryAfterSeconds: parseRetryAfter(headers, msg, rawBody),
		}, false
	}

	// 401 -> authentication error (credential-scoped).
	if status == http.StatusUnauthorized {
		return &pluginabi.Error{
			Code:             "authentication_error",
			Message:          msg,
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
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

	// Request-scoped 400 conditions.
	if isRequestScopedCode(code) || isRequestScopedKeyword(lowerMsg) || isRequestScopedKeyword(lowerRaw) || status == http.StatusBadRequest {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    msg,
			HTTPStatus: http.StatusBadRequest,
		}, false
	}

	// Rate-limit (429 + 6020/queue.waiting, 6004, or 429 / rate keywords) -> transient.
	if status == http.StatusTooManyRequests ||
		code == "6004" || code == "6020" ||
		containsAny(lowerMsg, "rate limit", "too many", "限流") || containsAny(lowerRaw, "rate limit", "too many", "限流") {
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

func normalizeStatus(status int, body parsedBody) int {
	if status > 0 && !(status >= 200 && status < 300) {
		return status
	}
	// Some upstreams deliver business errors on HTTP 200; infer a status from code.
	switch body.codeText {
	case "11102":
		return http.StatusNotFound
	case "14018", "6020", "6004":
		return http.StatusTooManyRequests
	case "12153":
		return http.StatusUnauthorized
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
func parseRetryAfter(headers http.Header, msg string, rawBody []byte) int {
	now := time.Now()
	if headers != nil {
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
				if d := int(t.Sub(now).Seconds()); d > 0 {
					return d
				}
			}
		}
		if v := strings.TrimSpace(headers.Get("X-Ratelimit-Reset")); v != "" {
			if reset, err := strconv.ParseFloat(v, 64); err == nil && reset > 0 {
				var secs int
				if reset > 1e12 { // epoch milliseconds
					secs = int((reset - float64(now.UnixMilli())) / 1000)
				} else if reset > 1e9 { // epoch seconds
					secs = int(reset) - int(now.Unix())
				} else { // relative seconds
					secs = int(reset)
				}
				if secs > 0 {
					return secs
				}
			}
		}
	}
	text := msg + "\n" + string(rawBody)
	if secs := parseResetFromText(text, now); secs > 0 {
		return secs
	}
	return 0
}

func parseResetFromText(text string, now time.Time) int {
	if m := reResetAt.FindStringSubmatch(text); len(m) == 2 {
		if t, ok := parseSh(m[1]); ok {
			if d := int(t.Sub(now).Seconds() + 0.5); d > 0 {
				return d
			}
		}
	}
	if m := reResetZHDate.FindStringSubmatch(text); len(m) == 2 {
		if t, ok := parseSh(m[1]); ok {
			if d := int(t.Sub(now).Seconds() + 0.5); d > 0 {
				return d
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

func parseSh(raw string) (time.Time, bool) {
	raw = strings.ReplaceAll(strings.TrimSpace(raw), "T", " ")
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, raw, shanghai); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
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
