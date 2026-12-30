package executor

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

var effortRank = map[string]int{
	"off":     0,
	"minimal": 1,
	"low":     2,
	"medium":  3,
	"high":    4,
	"xhigh":   5,
	"max":     6,
}

// conversationMessageSeed holds normalized first system and first user text
// extracted from normalized messages for deterministic X-Conversation-ID derivation.
type conversationMessageSeed struct {
	FirstSystem string
	FirstUser   string
}

func (s conversationMessageSeed) HasText() bool {
	return s.FirstSystem != "" || s.FirstUser != ""
}

// PrepareRequest normalizes an OpenAI chat-completions request body for the
// WorkBuddy upstream and returns the prepared bytes plus any conversation ID
// extracted from request metadata/headers.
func PrepareRequest(rawPayload []byte, reg region.Region, resolved ModelResolution, cfg config.Config) ([]byte, string, error) {
	out, convID, _, err := prepareRequestWithSeed(rawPayload, reg, "", resolved, cfg)
	return out, convID, err
}

// PrepareRequestForProfile normalizes an OpenAI chat-completions request body
// for the specified region and CN outbound profile.
func PrepareRequestForProfile(rawPayload []byte, reg region.Region, cnProfile string, resolved ModelResolution, cfg config.Config) ([]byte, string, error) {
	out, convID, _, err := prepareRequestWithSeed(rawPayload, reg, cnProfile, resolved, cfg)
	return out, convID, err
}

func prepareRequestWithSeed(rawPayload []byte, reg region.Region, cnProfile string, resolved ModelResolution, cfg config.Config) ([]byte, string, conversationMessageSeed, error) {
	trimmed := strings.TrimSpace(string(rawPayload))
	if trimmed == "" {
		return nil, "", conversationMessageSeed{}, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "request body is empty",
			HTTPStatus: http.StatusBadRequest,
		}
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(trimmed), &body); err != nil || body == nil {
		return nil, "", conversationMessageSeed{}, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid JSON request body",
			HTTPStatus: http.StatusBadRequest,
		}
	}

	conversationID := extractConversationID(body)
	var msgSeed conversationMessageSeed

	// Model + streaming enforcement.
	upstreamModel := strings.TrimSpace(resolved.UpstreamID)
	if upstreamModel == "" {
		upstreamModel = strings.TrimSpace(resolved.ExternalID)
	}
	if upstreamModel != "" {
		body["model"] = upstreamModel
	}
	body["stream"] = true
	if _, ok := body["stream_options"]; !ok {
		body["stream_options"] = map[string]any{"include_usage": true}
	}

	// max_completion_tokens -> max_tokens.
	if _, ok := body["max_completion_tokens"]; ok {
		if _, hasMax := body["max_tokens"]; !hasMax {
			body["max_tokens"] = body["max_completion_tokens"]
		}
		delete(body, "max_completion_tokens")
	}

	// Messages normalization.
	if rawMsgs, ok := body["messages"]; ok {
		if msgs, ok := rawMsgs.([]any); ok {
			msgs = normalizeMessages(msgs, cfg.SanitizePrompts)
			// Extract seed from normalized user-provided messages before
			// ensureGlobalSystem injects any synthetic default system prompt.
			msgSeed = extractConversationMessageSeed(msgs)
			if reg == region.RegionGlobal {
				msgs = ensureGlobalSystem(msgs)
			}
			body["messages"] = msgs
		}
	}

	// Tool schema normalization.
	normalizeToolChoice(body)
	normalizeTools(body)

	// DeepSeek & reasoning effort handling.
	applyReasoning(body, upstreamModel, resolved)

	// CN desktop 5.13.x non-destructive body extensions (Global and CN legacy untouched).
	if reg == region.RegionCN && region.NormalizeCNProfile(cnProfile) == region.CNProfileDesktop && cfg.CNDesktopBodyExtensions {
		applyCNDesktopBodyExtensions(body, cfg)
	}

	out, err := json.Marshal(body)
	if err != nil {
		return nil, "", conversationMessageSeed{}, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "failed to encode prepared request: " + err.Error(),
			HTTPStatus: http.StatusBadRequest,
		}
	}
	return out, conversationID, msgSeed, nil
}

func extractConversationMessageSeed(msgs []any) conversationMessageSeed {
	var seed conversationMessageSeed
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "system":
			if seed.FirstSystem == "" {
				if text := extractNormalizedMessageText(m["content"]); text != "" {
					seed.FirstSystem = text
				}
			}
		case "user":
			if seed.FirstUser == "" {
				if text := extractNormalizedMessageText(m["content"]); text != "" {
					seed.FirstUser = text
				}
			}
		}
		if seed.FirstSystem != "" && seed.FirstUser != "" {
			break
		}
	}
	return seed
}

func extractNormalizedMessageText(content any) string {
	switch c := content.(type) {
	case string:
		return normalizeConversationWhitespace(c)
	case []any:
		parts := make([]string, 0, len(c))
		for _, item := range c {
			switch p := item.(type) {
			case string:
				if t := normalizeConversationWhitespace(p); t != "" {
					parts = append(parts, t)
				}
			case map[string]any:
				typ, _ := p["type"].(string)
				typ = strings.ToLower(strings.TrimSpace(typ))
				if typ == "" || typ == "text" {
					if rawText, ok := p["text"].(string); ok {
						if t := normalizeConversationWhitespace(rawText); t != "" {
							parts = append(parts, t)
						}
					}
				}
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func normalizeConversationWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func extractConversationID(body map[string]any) string {
	if meta, ok := body["metadata"].(map[string]any); ok {
		for _, k := range []string{"conversation_id", "conversationId", "session_id", "sessionId"} {
			if s, ok := meta[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	for _, k := range []string{"conversation_id", "conversationId"} {
		if s, ok := body[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// ExtractConversationIDFromHeaders pulls an optional conversation ID from
// inbound request headers.
func ExtractConversationIDFromHeaders(h http.Header) string {
	if h == nil {
		return ""
	}
	for _, k := range []string{"X-Conversation-ID", "X-Conversation-Id", "Conversation-Id", "X-Session-ID"} {
		if v := headerLookupCI(h, k); v != "" {
			return v
		}
	}
	return ""
}

func headerLookupCI(h http.Header, name string) string {
	if v := strings.TrimSpace(h.Get(name)); v != "" {
		return v
	}
	for k, vals := range h {
		if strings.EqualFold(k, name) {
			for _, val := range vals {
				if trimmed := strings.TrimSpace(val); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func normalizeMessages(msgs []any, sanitize bool) []any {
	for i := range msgs {
		m, ok := msgs[i].(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		if role == "developer" {
			m["role"] = "system"
			role = "system"
		}
		normalizeContent(m)
		if role == "system" && sanitize {
			sanitizeSystemContent(m)
		}
	}
	msgs = repairToolCalls(msgs)
	return msgs
}

func normalizeContent(m map[string]any) {
	content, ok := m["content"].([]any)
	if !ok {
		return
	}
	for i := range content {
		part, ok := content[i].(map[string]any)
		if !ok {
			continue
		}
		if img, ok := part["image_url"]; ok {
			if s, ok := img.(string); ok {
				part["image_url"] = map[string]any{"url": s}
			}
		}
	}
}

func sanitizeSystemContent(m map[string]any) {
	switch c := m["content"].(type) {
	case string:
		m["content"] = stripFingerprintLines(c)
	case []any:
		for i, part := range c {
			switch pm := part.(type) {
			case map[string]any:
				if t, ok := pm["text"].(string); ok {
					pm["text"] = stripFingerprintLines(t)
				}
			case string:
				c[i] = stripFingerprintLines(pm)
			}
		}
	}
}

func stripFingerprintLines(text string) string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if isFingerprintLine(line) {
			continue
		}
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func isFingerprintLine(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "x-anthropic-billing-header") ||
		strings.Contains(low, "cc_entrypoint=") ||
		strings.Contains(low, "you are claude code")
}

func ensureGlobalSystem(msgs []any) []any {
	if len(msgs) == 0 {
		return msgs
	}
	first, ok := msgs[0].(map[string]any)
	if ok {
		if role, _ := first["role"].(string); role == "system" {
			return msgs
		}
	}
	sys := map[string]any{"role": "system", "content": "You are a helpful assistant."}
	return append([]any{sys}, msgs...)
}

// repairToolCalls pairs assistant tool_calls with following tool responses.
// Orphan tool responses are dropped; unmatched tool_calls receive synthetic
// empty tool results so upstream 11148 never triggers.
func repairToolCalls(msgs []any) []any {
	out := make([]any, 0, len(msgs))
	for i := 0; i < len(msgs); i++ {
		m, ok := msgs[i].(map[string]any)
		if !ok {
			out = append(out, msgs[i])
			continue
		}
		role, _ := m["role"].(string)
		if role == "tool" {
			// Orphan tool message (no preceding assistant tool_calls handled) — drop.
			continue
		}
		if role != "assistant" {
			out = append(out, m)
			continue
		}
		toolCalls, _ := m["tool_calls"].([]any)
		if len(toolCalls) == 0 {
			out = append(out, m)
			continue
		}
		// Collect the IDs requested by this assistant turn.
		requested := make([]string, 0, len(toolCalls))
		for _, tc := range toolCalls {
			tcm, ok := tc.(map[string]any)
			if !ok {
				continue
			}
			id, _ := tcm["id"].(string)
			requested = append(requested, id)
		}
		// Consume following tool responses, keeping only those matching requested IDs.
		answered := make(map[string]bool, len(requested))
		j := i + 1
		var toolResponses []any
		for j < len(msgs) {
			tm, ok := msgs[j].(map[string]any)
			if !ok {
				break
			}
			r, _ := tm["role"].(string)
			if r != "tool" {
				break
			}
			id, _ := tm["tool_call_id"].(string)
			if id == "" || matchesID(requested, id) {
				if id == "" && len(requested) > 0 {
					// Assign to first unanswered requested ID.
					for _, rid := range requested {
						if !answered[rid] {
							tm["tool_call_id"] = rid
							id = rid
							break
						}
					}
				}
				if id != "" {
					answered[id] = true
				}
				toolResponses = append(toolResponses, tm)
			}
			j++
		}
		out = append(out, m)
		out = append(out, toolResponses...)
		for _, rid := range requested {
			if rid == "" || answered[rid] {
				continue
			}
			out = append(out, map[string]any{
				"role":         "tool",
				"tool_call_id": rid,
				"content":      "",
			})
		}
		i = j - 1
	}
	return out
}

func matchesID(ids []string, target string) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}

func normalizeToolChoice(body map[string]any) {
	tc, ok := body["tool_choice"].(map[string]any)
	if !ok {
		return
	}
	// WorkBuddy's backend unmarshals Request.tool_choice as a Go string
	// ("auto" | "none" | "required"). Never forward an object value upstream.
	typ := ""
	if rawType, ok := tc["type"].(string); ok {
		typ = strings.ToLower(strings.TrimSpace(rawType))
	}
	switch typ {
	case "auto", "none", "required":
		body["tool_choice"] = typ
		return
	case "any":
		body["tool_choice"] = "required"
		return
	}
	fnName := ""
	if fn, ok := tc["function"].(map[string]any); ok {
		if n, ok := fn["name"].(string); ok {
			fnName = strings.TrimSpace(n)
		}
	}
	if fnName == "" {
		if n, ok := tc["name"].(string); ok {
			fnName = strings.TrimSpace(n)
		}
	}
	if fnName != "" && (typ == "" || typ == "function") {
		if matched := filterToolsByName(body["tools"], fnName); len(matched) > 0 {
			body["tools"] = matched
			body["tool_choice"] = "required"
			return
		}
	}
	body["tool_choice"] = "auto"
}

func filterToolsByName(rawTools any, targetName string) []any {
	tools, ok := rawTools.([]any)
	if !ok || len(tools) == 0 {
		return nil
	}
	var matched []any
	for _, t := range tools {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		name := ""
		if fn, ok := tm["function"].(map[string]any); ok {
			if n, ok := fn["name"].(string); ok {
				name = strings.TrimSpace(n)
			}
		}
		if name == "" {
			if n, ok := tm["name"].(string); ok {
				name = strings.TrimSpace(n)
			}
		}
		if name == targetName {
			matched = append(matched, t)
		}
	}
	return matched
}

func normalizeTools(body map[string]any) {
	tools, ok := body["tools"].([]any)
	if !ok {
		return
	}
	for _, t := range tools {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		fn, ok := tm["function"].(map[string]any)
		if !ok {
			continue
		}
		params, ok := fn["parameters"].(map[string]any)
		if !ok {
			continue
		}
		inferEnumTypes(params)
	}
}

func inferEnumTypes(node map[string]any) {
	if props, ok := node["properties"].(map[string]any); ok {
		for _, pv := range props {
			pm, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			if _, hasEnum := pm["enum"]; hasEnum {
				if _, hasType := pm["type"]; !hasType {
					pm["type"] = "string"
				}
			}
			inferEnumTypes(pm)
		}
	}
	if items, ok := node["items"].(map[string]any); ok {
		inferEnumTypes(items)
	}
}

func applyReasoning(body map[string]any, upstreamModel string, resolved ModelResolution) {
	isDeepSeek := strings.HasPrefix(strings.ToLower(upstreamModel), "deepseek")

	// Extract client-requested effort.
	requested := ""
	if v, ok := body["reasoning_effort"].(string); ok {
		requested = strings.TrimSpace(v)
	}
	if requested == "" {
		if r, ok := body["reasoning"].(map[string]any); ok {
			if e, ok := r["effort"].(string); ok {
				requested = strings.TrimSpace(e)
			}
		}
	}

	// thinking.type == "disabled" strips effort.
	if thinking, ok := body["thinking"].(map[string]any); ok {
		if t, _ := thinking["type"].(string); strings.EqualFold(strings.TrimSpace(t), "disabled") {
			delete(body, "reasoning_effort")
			delete(body, "reasoningEffort")
			delete(body, "reasoning")
			return
		}
	}

	if !isDeepSeek && !resolved.SupportsReasoning && len(resolved.SupportedEfforts) == 0 {
		// Non-reasoning model: leave any explicit effort untouched.
		return
	}

	thinkingEnabled := true
	if thinking, ok := body["thinking"].(map[string]any); ok {
		if t, _ := thinking["type"].(string); strings.EqualFold(strings.TrimSpace(t), "enabled") {
			thinkingEnabled = true
		} else if strings.EqualFold(strings.TrimSpace(t), "disabled") {
			thinkingEnabled = false
		}
	}

	if isDeepSeek && thinkingEnabled {
		if _, ok := body["thinking"]; !ok {
			body["thinking"] = map[string]any{"type": "enabled"}
		}
	}

	if requested == "" {
		if resolved.DefaultEffort != "" {
			requested = resolved.DefaultEffort
		} else if isDeepSeek {
			requested = "high"
		}
	}

	if requested != "" && len(resolved.SupportedEfforts) > 0 {
		requested = clampEffort(requested, resolved.SupportedEfforts)
	}

	if requested != "" {
		body["reasoning_effort"] = requested
		delete(body, "reasoning")
	}

	if isDeepSeek && thinkingEnabled {
		backfillReasoningContent(body)
	}
}

func clampEffort(requested string, supported []string) string {
	reqLow := strings.ToLower(strings.TrimSpace(requested))
	// Exact match kept.
	for _, s := range supported {
		if strings.EqualFold(strings.TrimSpace(s), reqLow) {
			return strings.TrimSpace(s)
		}
	}
	reqRank, ok := effortRank[reqLow]
	if !ok {
		// Unknown effort tier: return lowest supported.
		return lowestEffort(supported)
	}
	best := ""
	bestRank := -1
	lowest := ""
	lowestRank := 1 << 30
	for _, s := range supported {
		r, ok := effortRank[strings.ToLower(strings.TrimSpace(s))]
		if !ok {
			continue
		}
		if r < lowestRank {
			lowestRank = r
			lowest = strings.TrimSpace(s)
		}
		if r <= reqRank && r > bestRank {
			bestRank = r
			best = strings.TrimSpace(s)
		}
	}
	if best != "" {
		return best
	}
	if lowest != "" {
		return lowest
	}
	return requested
}

func lowestEffort(supported []string) string {
	lowest := ""
	lowestRank := 1 << 30
	for _, s := range supported {
		r, ok := effortRank[strings.ToLower(strings.TrimSpace(s))]
		if !ok {
			continue
		}
		if r < lowestRank {
			lowestRank = r
			lowest = strings.TrimSpace(s)
		}
	}
	if lowest != "" {
		return lowest
	}
	if len(supported) > 0 {
		return strings.TrimSpace(supported[0])
	}
	return ""
}

func backfillReasoningContent(body map[string]any) {
	msgs, ok := body["messages"].([]any)
	if !ok {
		return
	}
	for _, raw := range msgs {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := m["role"].(string); role != "assistant" {
			continue
		}
		if _, ok := m["reasoning_content"]; !ok {
			m["reasoning_content"] = ""
		}
	}
}

// applyCNDesktopBodyExtensions non-destructively injects official 5.13.x CN
// desktop body fields without overwriting any keys supplied by the client.
func applyCNDesktopBodyExtensions(body map[string]any, cfg config.Config) {
	if body == nil {
		return
	}
	if _, exists := body["cache_retention"]; !exists {
		body["cache_retention"] = "short"
	}
	if _, exists := body["reasoning_summary"]; !exists {
		body["reasoning_summary"] = "auto"
	}
	opts := cfg.HeaderOptions()
	// Upstream WorkBuddy Go backend unmarshals Request.extra_vars as
	// map[string]string; official 5.13.x clients JSON-stringify harnessMetadata.
	type harnessAgent struct {
		Depth int `json:"depth"`
	}
	type harnessMetadataPayload struct {
		SchemaVersion  int          `json:"schemaVersion"`
		HarnessVersion string       `json:"harnessVersion"`
		Agent          harnessAgent `json:"agent"`
	}
	harnessBytes, err := json.Marshal(harnessMetadataPayload{
		SchemaVersion:  1,
		HarnessVersion: region.ResolvedDesktopCLIVersion(opts),
		Agent:          harnessAgent{Depth: 0},
	})
	if err != nil {
		return
	}
	harnessMeta := string(harnessBytes)
	rawExtra, exists := body["extra_vars"]
	if !exists || rawExtra == nil {
		body["extra_vars"] = map[string]string{
			"harnessMetadata": harnessMeta,
		}
		return
	}
	if extraMap, ok := rawExtra.(map[string]any); ok {
		if _, hasHarness := extraMap["harnessMetadata"]; !hasHarness {
			extraMap["harnessMetadata"] = harnessMeta
		}
	}
}

// FormatBadRequest is a small helper for constructing 400 request-scoped errors.
func FormatBadRequest(format string, args ...any) *pluginabi.Error {
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeRequestScoped,
		Message:    fmt.Sprintf(format, args...),
		HTTPStatus: http.StatusBadRequest,
	}
}
