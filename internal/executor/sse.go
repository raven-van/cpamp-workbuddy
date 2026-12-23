package executor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// sseFrame is one parsed upstream SSE frame.
type sseFrame struct {
	data    []byte
	isDone  bool
	payload map[string]any
}

// sseParser accumulates raw stream chunks and emits SSE `data:` frames split
// on newlines.
type sseParser struct {
	buf       bytes.Buffer
	dataLines []string
}

// Feed appends raw bytes and returns all complete SSE frames produced.
func (p *sseParser) Feed(chunk []byte) []sseFrame {
	if len(chunk) > 0 {
		p.buf.Write(chunk)
	}
	var frames []sseFrame
	for {
		line, ok := p.readLine()
		if !ok {
			break
		}
		frames = p.processLine(line, frames)
	}
	return frames
}

// processLine applies one SSE line (without trailing newline) to the parser
// and returns any completed frames.
func (p *sseParser) processLine(line string, frames []sseFrame) []sseFrame {
	line = strings.TrimRight(line, "\r")
	if line == "" {
		if len(p.dataLines) > 0 {
			frames = append(frames, p.emitData())
		}
		return frames
	}
	if strings.HasPrefix(line, ":") {
		return frames
	}
	if !strings.HasPrefix(line, "data:") {
		// Ignore event:, id:, retry:, etc.
		return frames
	}
	payload := strings.TrimPrefix(line, "data:")
	if strings.HasPrefix(payload, " ") {
		payload = payload[1:]
	}
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return frames
	}
	if len(p.dataLines) == 0 && trimmed == "[DONE]" {
		return append(frames, sseFrame{isDone: true})
	}
	p.dataLines = append(p.dataLines, payload)
	// Preserve low-latency single-line SSE even without a trailing blank line.
	if len(p.dataLines) == 1 && json.Valid([]byte(trimmed)) {
		frames = append(frames, p.emitData())
	}
	return frames
}

func (p *sseParser) emitData() sseFrame {
	joined := strings.Join(p.dataLines, "\n")
	p.dataLines = p.dataLines[:0]
	trimmed := strings.TrimSpace(joined)
	f := sseFrame{data: []byte(trimmed)}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
		f.payload = obj
	}
	return f
}

// Flush returns any remaining buffered line as a frame (used at EOF).
func (p *sseParser) Flush() []sseFrame {
	var frames []sseFrame
	if p.buf.Len() > 0 {
		line := strings.TrimSpace(p.buf.String())
		p.buf.Reset()
		frames = p.processLine(line, frames)
	}
	if len(p.dataLines) > 0 {
		frames = append(frames, p.emitData())
	}
	return frames
}

func (p *sseParser) readLine() (string, bool) {
	raw := p.buf.Bytes()
	idx := bytes.IndexByte(raw, '\n')
	if idx < 0 {
		return "", false
	}
	line := string(raw[:idx])
	p.buf.Next(idx + 1)
	return line, true
}

// creditMeasurement builds a usage measurement for upstream "usage.credit".
func creditMeasurement(credit float64) pluginapi.UsageMeasurement {
	val := credit
	return pluginapi.UsageMeasurement{
		Name:  "credits",
		Value: &val,
		Unit:  "credits",
	}
}

func mergeMeasurement(items []pluginapi.UsageMeasurement, m pluginapi.UsageMeasurement) []pluginapi.UsageMeasurement {
	for i := range items {
		if items[i].Name == m.Name {
			items[i] = m
			return items
		}
	}
	return append(items, m)
}

func wrapSSEData(raw []byte) []byte {
	var b bytes.Buffer
	b.Grow(len(raw) + 8)
	b.WriteString("data: ")
	b.Write(raw)
	b.WriteString("\n\n")
	return b.Bytes()
}

func buildDoneFrame() []byte {
	return []byte("data: [DONE]\n\n")
}

// reasoningFallbackFrame builds a synthetic chunk carrying accumulated reasoning
// as delta.content when reasoning_as_content is enabled and no real content or
// tool calls were produced.
func reasoningFallbackFrame(st *streamState, externalModel string) []byte {
	reasoning := st.reasoningAccum.String()
	if reasoning == "" {
		return nil
	}
	model := externalModel
	if model == "" {
		model = st.model
	}
	chunk := map[string]any{
		"id":      "chatcmpl-reasoning-" + time.Now().UTC().Format("20060102150405"),
		"object":  "chat.completion.chunk",
		"created": time.Now().Unix(),
		"model":   model,
		"choices": []any{
			map[string]any{
				"index": 0,
				"delta": map[string]any{
					"content": reasoning,
				},
				"finish_reason": nil,
			},
		},
	}
	raw, err := json.Marshal(chunk)
	if err != nil {
		return nil
	}
	return wrapSSEData(raw)
}

type streamState struct {
	sawContent     bool
	sawToolCalls   bool
	sawFinish      bool
	sawDone        bool
	sawAny         bool
	finishReason   string
	reasoningAccum strings.Builder
	usageSeen      bool
	measurements   []pluginapi.UsageMeasurement
	model          string
}

func (s *streamState) observe(payload map[string]any) {
	s.sawAny = true
	if m, ok := payload["model"].(string); ok && m != "" {
		s.model = m
	}
	choices, _ := payload["choices"].([]any)
	for _, c := range choices {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if delta, ok := cm["delta"].(map[string]any); ok {
			if content, ok := delta["content"].(string); ok && content != "" {
				s.sawContent = true
			}
			if rc, ok := delta["reasoning_content"].(string); ok && rc != "" {
				s.reasoningAccum.WriteString(rc)
			}
			if tc, ok := delta["tool_calls"].([]any); ok && len(tc) > 0 {
				s.sawToolCalls = true
			}
		}
		if fr, ok := cm["finish_reason"].(string); ok && fr != "" {
			s.finishReason = fr
		}
	}
	if u, ok := payload["usage"].(map[string]any); ok && len(u) > 0 {
		s.usageSeen = true
		if cr, ok := u["credit"].(float64); ok {
			s.measurements = mergeMeasurement(s.measurements, creditMeasurement(cr))
		}
	}
}

type streamToolKey struct {
	choice int
	index  int
}

type streamToolState struct {
	id       string
	nameSent bool
}

// newToolCallID generates a stable non-empty tool_call id for streams where
// upstream omits or blanks the initial id (strict clients abort on empty call_id).
func newToolCallID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "call_wb_" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("call_wb_%016x", time.Now().UnixNano())
}

// normalizeStreamToolCalls enforces OpenAI tool_call delta identity invariants:
//   - First chunk per (choice, index): fill missing/blank id with call_wb_<hex>
//     and missing/blank type with "function"; omit blank function.name so a later
//     chunk can still populate it.
//   - Subsequent chunks: delete id (preventing empty-string follow-up ids from
//     wiping the client's cached call_id), delete blank type, and keep function.name
//     only once (allowing late arrival when the first chunk had no name).
func normalizeStreamToolCalls(obj map[string]any, state map[streamToolKey]*streamToolState) {
	choices, _ := obj["choices"].([]any)
	for _, ci := range choices {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		choiceIdx := 0
		if v, ok := c["index"].(float64); ok {
			choiceIdx = int(v)
		}
		delta, _ := c["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		tcs, _ := delta["tool_calls"].([]any)
		for _, tci := range tcs {
			tc, _ := tci.(map[string]any)
			if tc == nil {
				continue
			}
			idx := 0
			if v, ok := tc["index"].(float64); ok {
				idx = int(v)
			}
			key := streamToolKey{choice: choiceIdx, index: idx}
			st := state[key]
			fn, _ := tc["function"].(map[string]any)
			if st == nil {
				id, _ := tc["id"].(string)
				id = strings.TrimSpace(id)
				if id == "" {
					id = newToolCallID()
				}
				tc["id"] = id
				typ, _ := tc["type"].(string)
				typ = strings.TrimSpace(typ)
				if typ == "" {
					typ = "function"
				}
				tc["type"] = typ
				st = &streamToolState{id: id}
				state[key] = st
				if fn != nil {
					if name, ok := fn["name"].(string); ok {
						if strings.TrimSpace(name) != "" {
							st.nameSent = true
						} else {
							delete(fn, "name")
						}
					}
				}
				continue
			}
			delete(tc, "id")
			if typ, ok := tc["type"].(string); ok && strings.TrimSpace(typ) == "" {
				delete(tc, "type")
			}
			if fn != nil {
				name, _ := fn["name"].(string)
				if st.nameSent || strings.TrimSpace(name) == "" {
					delete(fn, "name")
				} else {
					st.nameSent = true
				}
			}
		}
	}
}

// StreamNormalizer converts raw upstream chunks into normalized SSE frames for
// a single chat completion stream.
type StreamNormalizer struct {
	parser             *sseParser
	state              streamState
	toolCallState      map[streamToolKey]*streamToolState
	externalModel      string
	reasoningAsContent bool
	sawFrame           bool
	sentReasoning      bool
	pendingRaw         []byte // original done/finish frames handled in order
	err                *pluginabi.Error
	completed          bool
}

// NewStreamNormalizer creates a normalizer for one stream.
func NewStreamNormalizer(externalModel string, reasoningAsContent bool) *StreamNormalizer {
	return &StreamNormalizer{
		parser:             &sseParser{},
		toolCallState:      map[streamToolKey]*streamToolState{},
		externalModel:      externalModel,
		reasoningAsContent: reasoningAsContent,
	}
}

// Push feeds a raw chunk and returns normalized frames to emit. If an upstream
// error frame is detected, it returns the structured error. On finish, it emits
// any reasoning fallback frame before forwarding the finish/usage/[DONE] frames.
func (n *StreamNormalizer) Push(chunk []byte) ([][]byte, *pluginabi.Error) {
	return n.handleFrames(n.parser.Feed(chunk))
}

func (n *StreamNormalizer) handleFrames(frames []sseFrame) ([][]byte, *pluginabi.Error) {
	var out [][]byte
	for _, f := range frames {
		n.sawFrame = true
		if f.isDone {
			// Emit reasoning fallback before [DONE] if finish wasn't seen yet.
			if fb := n.maybeReasoningFallback(); fb != nil {
				out = append(out, fb)
			}
			n.state.sawDone = true
			n.completed = true
			out = append(out, buildDoneFrame())
			continue
		}
		if f.payload == nil {
			continue
		}
		// Detect upstream error frames.
		if errObj, hasErr := f.payload["error"]; hasErr && errObj != nil {
			raw, _ := json.Marshal(f.payload)
			e, _ := ClassifyHTTPError(0, nil, raw)
			n.err = e
			return out, e
		}
		if code, ok := f.payload["code"]; ok && code != nil {
			codeText := businessCode(codeToString(code))
			if codeText != "" && codeText != "0" {
				raw, _ := json.Marshal(f.payload)
				e, _ := ClassifyHTTPError(0, nil, raw)
				n.err = e
				return out, e
			}
		}
		if n.externalModel != "" {
			if m, ok := f.payload["model"].(string); ok && m != "" {
				f.payload["model"] = n.externalModel
			}
		}
		normalizeStreamToolCalls(f.payload, n.toolCallState)
		n.state.observe(f.payload)
		hasFinish := false
		if choices, ok := f.payload["choices"].([]any); ok {
			for _, c := range choices {
				if cm, ok := c.(map[string]any); ok {
					if fr, ok := cm["finish_reason"].(string); ok && fr != "" {
						hasFinish = true
					}
				}
			}
		}
		if hasFinish {
			n.state.sawFinish = true
			// Emit reasoning fallback BEFORE the finish chunk.
			if fb := n.maybeReasoningFallback(); fb != nil {
				out = append(out, fb)
			}
		}
		raw, err := json.Marshal(f.payload)
		if err != nil {
			continue
		}
		out = append(out, wrapSSEData(raw))
	}
	return out, nil
}

func (n *StreamNormalizer) maybeReasoningFallback() []byte {
	if !n.reasoningAsContent || n.sentReasoning {
		return nil
	}
	if n.state.sawContent || n.state.sawToolCalls {
		return nil
	}
	if n.state.reasoningAccum.Len() == 0 {
		return nil
	}
	n.sentReasoning = true
	return reasoningFallbackFrame(&n.state, n.externalModel)
}

// Finish flushes the parser and reports truncation when the stream ended
// without a finish_reason or [DONE].
func (n *StreamNormalizer) Finish() ([][]byte, *pluginabi.Error) {
	out, err := n.handleFrames(n.parser.Flush())
	if err != nil {
		return out, err
	}
	if n.completed || n.state.sawDone {
		return out, nil
	}
	if n.state.sawFinish {
		// A finish chunk without [DONE]: complete cleanly by emitting a
		// reasoning fallback (if needed) and a single [DONE].
		if fb := n.maybeReasoningFallback(); fb != nil {
			out = append(out, fb)
		}
		n.completed = true
		out = append(out, buildDoneFrame())
		return out, nil
	}
	if !n.sawFrame && !n.state.sawAny && !n.state.usageSeen {
		// Completely empty stream.
		return out, StreamTruncatedError("upstream stream ended without any frames")
	}
	return out, StreamTruncatedError("upstream stream ended without finish_reason or [DONE]")
}

// Measurements returns any usage measurements observed so far.
func (n *StreamNormalizer) Measurements() []pluginapi.UsageMeasurement {
	return pluginapi.CloneUsageMeasurements(n.state.measurements)
}

// AggregateSSE converts a raw upstream SSE stream into a single standard OpenAI
// chat.completion JSON object, returning any credit usage measurement.
func AggregateSSE(rawStream []byte, externalModel string, reasoningAsContent bool) ([]byte, []pluginapi.UsageMeasurement, error) {
	parser := &sseParser{}
	frames := parser.Feed(rawStream)
	frames = append(frames, parser.Flush()...)

	var (
		content          strings.Builder
		reasoningContent strings.Builder
		toolCalls        []map[string]any
		toolCallIndex    = map[int]map[string]any{}
		toolCallIDIndex  = map[string]int{}
		nextToolCallIdx  int
		finishReason     string
		usage            map[string]any
		model            = externalModel
		id               string
		created          int64
		sawAny           bool
		sawDone          bool
		measurements     []pluginapi.UsageMeasurement
	)

	for _, f := range frames {
		if f.isDone {
			sawDone = true
			continue
		}
		if f.payload == nil {
			continue
		}
		if errObj, hasErr := f.payload["error"]; hasErr && errObj != nil {
			raw, _ := json.Marshal(f.payload)
			e, _ := ClassifyHTTPError(0, nil, raw)
			return nil, nil, e
		}
		if code, ok := f.payload["code"]; ok && code != nil {
			codeText := businessCode(codeToString(code))
			if codeText != "" && codeText != "0" {
				raw, _ := json.Marshal(f.payload)
				e, _ := ClassifyHTTPError(0, nil, raw)
				return nil, nil, e
			}
		}
		sawAny = true
		if v, ok := f.payload["id"].(string); ok && v != "" {
			id = v
		}
		if v, ok := f.payload["created"].(float64); ok && v > 0 {
			created = int64(v)
		}
		if v, ok := f.payload["model"].(string); ok && v != "" {
			if externalModel == "" {
				model = v
			}
		}
		if u, ok := f.payload["usage"].(map[string]any); ok && len(u) > 0 {
			usage = u
			if cr, ok := u["credit"].(float64); ok {
				measurements = mergeMeasurement(measurements, creditMeasurement(cr))
			}
		}
		choices, _ := f.payload["choices"].([]any)
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if delta, ok := cm["delta"].(map[string]any); ok {
				if s, ok := delta["content"].(string); ok {
					content.WriteString(s)
				}
				if s, ok := delta["reasoning_content"].(string); ok {
					reasoningContent.WriteString(s)
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
					for _, rawTC := range tcs {
						tcm, ok := rawTC.(map[string]any)
						if !ok {
							continue
						}
						cid := ""
						if v, ok := tcm["id"].(string); ok {
							cid = strings.TrimSpace(v)
						}
						idx := -1
						if fi, ok := tcm["index"].(float64); ok {
							idx = int(fi)
						} else if cid != "" {
							if seenIdx, seen := toolCallIDIndex[cid]; seen {
								idx = seenIdx
							}
						}
						if idx < 0 {
							for {
								if _, exists := toolCallIndex[nextToolCallIdx]; !exists {
									break
								}
								nextToolCallIdx++
							}
							idx = nextToolCallIdx
							nextToolCallIdx++
						}
						acc, ok := toolCallIndex[idx]
						if !ok {
							acc = map[string]any{
								"id":       "",
								"type":     "",
								"function": map[string]any{"name": "", "arguments": ""},
							}
							toolCallIndex[idx] = acc
						}
						if cid != "" {
							toolCallIDIndex[cid] = idx
							if cur, _ := acc["id"].(string); strings.TrimSpace(cur) == "" {
								acc["id"] = cid
							}
						}
						if cur, _ := acc["id"].(string); strings.TrimSpace(cur) != "" {
							toolCallIDIndex[strings.TrimSpace(cur)] = idx
						}
						if v, ok := tcm["type"].(string); ok && strings.TrimSpace(v) != "" {
							if cur, _ := acc["type"].(string); strings.TrimSpace(cur) == "" {
								acc["type"] = strings.TrimSpace(v)
							}
						}
						if fn, ok := tcm["function"].(map[string]any); ok {
							afn := acc["function"].(map[string]any)
							if v, ok := fn["name"].(string); ok && strings.TrimSpace(v) != "" {
								if cur, _ := afn["name"].(string); strings.TrimSpace(cur) == "" {
									afn["name"] = v
								}
							}
							if v, ok := fn["arguments"].(string); ok && v != "" {
								afn["arguments"] = afn["arguments"].(string) + v
							}
						}
					}
				}
			}
			if fr, ok := cm["finish_reason"].(string); ok && fr != "" {
				finishReason = fr
			}
		}
	}

	if !sawAny && !sawDone {
		return nil, nil, StreamTruncatedError("upstream stream contained no data")
	}
	if finishReason == "" && !sawDone {
		return nil, nil, StreamTruncatedError("upstream stream ended without finish_reason")
	}

	// Assemble tool_calls in index order and ensure non-empty id/type.
	if len(toolCallIndex) > 0 {
		indices := make([]int, 0, len(toolCallIndex))
		for idx := range toolCallIndex {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		for _, idx := range indices {
			tc := toolCallIndex[idx]
			if v, _ := tc["id"].(string); strings.TrimSpace(v) == "" {
				tc["id"] = newToolCallID()
			}
			if v, _ := tc["type"].(string); strings.TrimSpace(v) == "" {
				tc["type"] = "function"
			}
			toolCalls = append(toolCalls, tc)
		}
	}

	contentStr := content.String()
	reasoningStr := reasoningContent.String()
	if reasoningAsContent && contentStr == "" && len(toolCalls) == 0 && reasoningStr != "" {
		contentStr = reasoningStr
	}
	if finishReason == "" {
		finishReason = "stop"
		if len(toolCalls) > 0 {
			finishReason = "tool_calls"
		}
	}
	if id == "" {
		id = "chatcmpl-workbuddy"
	}
	if created == 0 {
		created = time.Now().Unix()
	}
	message := map[string]any{
		"role":    "assistant",
		"content": contentStr,
	}
	if reasoningStr != "" {
		message["reasoning_content"] = reasoningStr
	}
	if len(toolCalls) > 0 {
		message["tool_calls"] = toolCalls
	}
	resp := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": created,
		"model":   model,
		"choices": []any{
			map[string]any{
				"index":         0,
				"message":       message,
				"finish_reason": finishReason,
			},
		},
	}
	if usage != nil {
		resp["usage"] = usage
	}
	out, err := json.Marshal(resp)
	if err != nil {
		return nil, nil, err
	}
	return out, measurements, nil
}
