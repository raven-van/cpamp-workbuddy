package hostclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func envelope(t *testing.T, result any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"ok": true, "result": result})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

func errorEnvelope(t *testing.T, code, message string, status int) []byte {
	t.Helper()
	e := pluginabi.NewError(code, message, status)
	raw, err := json.Marshal(map[string]any{"ok": false, "error": e})
	if err != nil {
		t.Fatalf("marshal error envelope: %v", err)
	}
	return raw
}

func TestCallbackIDContext(t *testing.T) {
	if CallbackIDFromContext(nil) != "" || CallbackIDFromContext(context.Background()) != "" {
		t.Fatal("empty context must yield empty callback id")
	}
	ctx := WithCallbackID(context.Background(), "  cb-1  ")
	if got := CallbackIDFromContext(ctx); got != "cb-1" {
		t.Fatalf("CallbackIDFromContext = %q, want cb-1", got)
	}
	// Empty callback id must not override existing value.
	ctx2 := WithCallbackID(ctx, "   ")
	if got := CallbackIDFromContext(ctx2); got != "cb-1" {
		t.Fatalf("empty callback id must be ignored, got %q", got)
	}
	if got := CallbackIDFromContext(WithCallbackID(nil, "cb-nil")); got != "cb-nil" {
		t.Fatalf("nil ctx with callback id = %q", got)
	}
}

func TestHTTPDoForwardsCallbackIDAndDecodes(t *testing.T) {
	var gotMethod string
	var gotPayload map[string]any
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		gotMethod = method
		if err := json.Unmarshal(payload, &gotPayload); err != nil {
			t.Fatalf("unmarshal payload: %v", err)
		}
		return envelope(t, map[string]any{
			"status_code": 200,
			"headers":     map[string][]string{"Content-Type": {"application/json"}},
			"body":        []byte(`{"ok":true}`),
		}), nil
	})
	c := New(inv)
	ctx := WithCallbackID(context.Background(), "cb-123")
	resp, err := c.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  "POST",
		URL:     "https://example.com/v1/chat",
		Headers: http.Header{"X-Test": {"abc"}},
		Body:    []byte(`{"hello":1}`),
	})
	if err != nil {
		t.Fatalf("HTTPDo error: %v", err)
	}
	if gotMethod != pluginabi.MethodHostHTTPDo {
		t.Errorf("method = %q, want %q", gotMethod, pluginabi.MethodHostHTTPDo)
	}
	if gotPayload["host_callback_id"] != "cb-123" {
		t.Errorf("host_callback_id = %v, want cb-123", gotPayload["host_callback_id"])
	}
	if gotPayload["url"] != "https://example.com/v1/chat" {
		t.Errorf("payload url mismatch: %v", gotPayload)
	}
	if resp.StatusCode != 200 || string(resp.Body) != `{"ok":true}` {
		t.Errorf("decoded response mismatch: %+v", resp)
	}
	if resp.Headers.Get("Content-Type") != "application/json" {
		t.Errorf("response headers mismatch: %v", resp.Headers)
	}
}

func TestHTTPDoDecodesCPAPascalCase(t *testing.T) {
	// Real CPA v8 marshals pluginapi.HTTPResponse directly, emitting PascalCase.
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		return envelope(t, pluginapi.HTTPResponse{
			StatusCode: 201,
			Headers:    http.Header{"Content-Type": {"application/json"}, "X-Trace": {"abc"}},
			Body:       []byte(`{"pascal":true}`),
		}), nil
	})
	c := New(inv)
	resp, err := c.HTTPDo(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com/pascal"})
	if err != nil {
		t.Fatalf("HTTPDo error: %v", err)
	}
	if resp.StatusCode != 201 {
		t.Errorf("StatusCode = %d, want 201", resp.StatusCode)
	}
	if resp.Headers.Get("Content-Type") != "application/json" || resp.Headers.Get("X-Trace") != "abc" {
		t.Errorf("Headers = %v", resp.Headers)
	}
	if string(resp.Body) != `{"pascal":true}` {
		t.Errorf("Body = %q", resp.Body)
	}
}

func TestHTTPDoSurfacesPluginError(t *testing.T) {
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		return errorEnvelope(t, "upstream_error", "boom", 502), nil
	})
	c := New(inv)
	_, err := c.HTTPDo(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com"})
	if err == nil {
		t.Fatal("expected plugin error")
	}
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("error type = %T, want *pluginabi.Error", err)
	}
	if abiErr.Code != "upstream_error" || abiErr.Message != "boom" || abiErr.HTTPStatus != 502 {
		t.Errorf("unexpected plugin error: %+v", abiErr)
	}
}

func TestHTTPDoErrors(t *testing.T) {
	// Nil client / uninitialized invoker.
	var nilClient *Client
	if _, err := nilClient.HTTPDo(context.Background(), pluginapi.HTTPRequest{}); err == nil {
		t.Error("nil client should error")
	}
	if _, err := New(nil).HTTPDo(context.Background(), pluginapi.HTTPRequest{}); err == nil {
		t.Error("nil invoker should error")
	}

	// Canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	c := New(InvokerFunc(func(string, []byte) ([]byte, error) {
		called = true
		return nil, nil
	}))
	if _, err := c.HTTPDo(ctx, pluginapi.HTTPRequest{}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled ctx error = %v", err)
	}
	if called {
		t.Error("invoker must not be called on canceled context")
	}

	// Empty response and malformed envelope.
	cEmpty := New(InvokerFunc(func(string, []byte) ([]byte, error) { return nil, nil }))
	if _, err := cEmpty.HTTPDo(context.Background(), pluginapi.HTTPRequest{}); err == nil {
		t.Error("empty host response should error")
	}
	cBad := New(InvokerFunc(func(string, []byte) ([]byte, error) { return []byte("{not-json"), nil }))
	if _, err := cBad.HTTPDo(context.Background(), pluginapi.HTTPRequest{}); err == nil {
		t.Error("malformed envelope should error")
	}
}

func TestSetInvokerSwapsBridge(t *testing.T) {
	c := New(InvokerFunc(func(string, []byte) ([]byte, error) {
		return envelope(t, pluginapi.HTTPResponse{StatusCode: 200}), nil
	}))
	c.SetInvoker(InvokerFunc(func(string, []byte) ([]byte, error) {
		return envelope(t, pluginapi.HTTPResponse{StatusCode: 201}), nil
	}))
	resp, err := c.HTTPDo(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com"})
	if err != nil {
		t.Fatalf("HTTPDo after SetInvoker error: %v", err)
	}
	if resp.StatusCode != 201 {
		t.Errorf("StatusCode = %d, want 201", resp.StatusCode)
	}
}

func TestHTTPDoStreamReadsChunksAndCloses(t *testing.T) {
	var calls []string
	readCount := 0
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		calls = append(calls, method)
		switch method {
		case pluginabi.MethodHostHTTPDoStream:
			var req map[string]any
			_ = json.Unmarshal(payload, &req)
			if req["host_callback_id"] != "cb-stream" {
				t.Errorf("do_stream host_callback_id = %v", req["host_callback_id"])
			}
			return envelope(t, map[string]any{
				"status_code": 200,
				"headers":     map[string][]string{"X-Stream": {"yes"}},
				"stream_id":   "stream-1",
			}), nil
		case pluginabi.MethodHostHTTPStreamRead:
			readCount++
			switch readCount {
			case 1:
				return envelope(t, map[string]any{"payload": []byte("hello ")}), nil
			case 2:
				return envelope(t, map[string]any{"payload": []byte("world")}), nil
			default:
				return envelope(t, map[string]any{"done": true}), nil
			}
		case pluginabi.MethodHostHTTPStreamClose:
			var req map[string]any
			_ = json.Unmarshal(payload, &req)
			if req["stream_id"] != "stream-1" {
				t.Errorf("stream_close stream_id = %v", req["stream_id"])
			}
			return envelope(t, map[string]any{}), nil
		default:
			t.Fatalf("unexpected method %q", method)
			return nil, nil
		}
	})
	c := New(inv)
	ctx := WithCallbackID(context.Background(), "cb-stream")
	stream, err := c.HTTPDoStream(ctx, pluginapi.HTTPRequest{Method: "POST", URL: "https://example.com/stream"})
	if err != nil {
		t.Fatalf("HTTPDoStream error: %v", err)
	}
	if stream.StatusCode != 200 || stream.Headers.Get("X-Stream") != "yes" {
		t.Errorf("stream metadata mismatch: %+v", stream)
	}

	chunk1, err := stream.Read(context.Background())
	if err != nil || string(chunk1) != "hello " {
		t.Fatalf("Read 1 = (%q, %v)", chunk1, err)
	}
	chunk2, err := stream.Read(context.Background())
	if err != nil || string(chunk2) != "world" {
		t.Fatalf("Read 2 = (%q, %v)", chunk2, err)
	}
	if _, err := stream.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("Read 3 error = %v, want io.EOF", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	// Second close is idempotent and must not call host again.
	if err := stream.Close(); err != nil {
		t.Fatalf("second Close error: %v", err)
	}
	closeCalls := 0
	for _, m := range calls {
		if m == pluginabi.MethodHostHTTPStreamClose {
			closeCalls++
		}
	}
	if closeCalls != 1 {
		t.Errorf("stream_close called %d times, want 1", closeCalls)
	}
}

func TestHTTPDoStreamReadAll(t *testing.T) {
	var calls []string
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		calls = append(calls, method)
		switch method {
		case pluginabi.MethodHostHTTPDoStream:
			return envelope(t, map[string]any{
				"status_code": 201,
				"stream_id":   "s-all",
			}), nil
		case pluginabi.MethodHostHTTPStreamRead:
			if len(calls) == 2 {
				return envelope(t, map[string]any{"payload": []byte("part")}), nil
			}
			if len(calls) == 3 {
				return envelope(t, map[string]any{"payload": []byte("part"), "done": true}), nil
			}
			return envelope(t, map[string]any{"done": true}), nil
		case pluginabi.MethodHostHTTPStreamClose:
			return envelope(t, map[string]any{}), nil
		default:
			t.Fatalf("unexpected method %q", method)
			return nil, nil
		}
	})
	c := New(inv)
	stream, err := c.HTTPDoStream(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com/stream"})
	if err != nil {
		t.Fatalf("HTTPDoStream error: %v", err)
	}
	body, err := stream.ReadAll(context.Background())
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if string(body) != "partpart" {
		t.Errorf("ReadAll body = %q, want partpart", body)
	}
	foundClose := false
	for _, m := range calls {
		if m == pluginabi.MethodHostHTTPStreamClose {
			foundClose = true
		}
	}
	if !foundClose {
		t.Error("ReadAll must close the stream")
	}
}

func TestHTTPDoStreamInlineChunks(t *testing.T) {
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		if method != pluginabi.MethodHostHTTPDoStream {
			t.Fatalf("unexpected method %q", method)
		}
		return envelope(t, map[string]any{
			"status_code": 200,
			"headers":     map[string][]string{"Content-Type": {"text/plain"}},
			"chunks": []map[string]any{
				{"payload": []byte("alpha")},
				{"payload": []byte("beta")},
			},
		}), nil
	})
	c := New(inv)
	stream, err := c.HTTPDoStream(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com/inline"})
	if err != nil {
		t.Fatalf("HTTPDoStream error: %v", err)
	}
	body, err := stream.ReadAll(context.Background())
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if string(body) != "alphabeta" {
		t.Errorf("inline ReadAll = %q, want alphabeta", body)
	}
}

func TestHTTPDoStreamInlineErrorChunk(t *testing.T) {
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		if method != pluginabi.MethodHostHTTPDoStream {
			t.Fatalf("unexpected method %q", method)
		}
		return envelope(t, map[string]any{
			"status_code": 200,
			"chunks": []map[string]any{
				{"payload": []byte("partial")},
				{"payload": []byte("more"), "error": "upstream broke"},
			},
		}), nil
	})
	c := New(inv)
	stream, err := c.HTTPDoStream(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com/inline-err"})
	if err != nil {
		t.Fatalf("HTTPDoStream error: %v", err)
	}
	chunk1, err := stream.Read(context.Background())
	if err != nil || string(chunk1) != "partial" {
		t.Fatalf("Read 1 = (%q, %v)", chunk1, err)
	}
	chunk2, err := stream.Read(context.Background())
	if err == nil || err.Error() != "upstream broke" {
		t.Fatalf("Read 2 error = %v, want upstream broke", err)
	}
	if string(chunk2) != "more" {
		t.Errorf("Read 2 payload = %q, want more", chunk2)
	}
	if _, err := stream.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Errorf("Read 3 error = %v, want io.EOF", err)
	}
}

func TestHTTPDoStreamDoneEOFStopsRPCs(t *testing.T) {
	readCalls := 0
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		switch method {
		case pluginabi.MethodHostHTTPDoStream:
			return envelope(t, map[string]any{
				"status_code": 200,
				"stream_id":   "s-done",
			}), nil
		case pluginabi.MethodHostHTTPStreamRead:
			readCalls++
			return envelope(t, map[string]any{"done": true}), nil
		default:
			t.Fatalf("unexpected method %q", method)
			return nil, nil
		}
	})
	c := New(inv)
	stream, err := c.HTTPDoStream(context.Background(), pluginapi.HTTPRequest{Method: "GET", URL: "https://example.com/done"})
	if err != nil {
		t.Fatalf("HTTPDoStream error: %v", err)
	}
	if _, err := stream.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("Read 1 error = %v, want io.EOF", err)
	}
	if _, err := stream.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("Read 2 error = %v, want io.EOF", err)
	}
	if readCalls != 1 {
		t.Errorf("stream_read calls = %d, want 1", readCalls)
	}
}

func TestNewInlineHTTPStream(t *testing.T) {
	src := http.Header{"X-Test": {"v"}}
	s := NewInlineHTTPStream(206, src, []byte("one"), []byte("two"))
	// Mutating caller header after construction must not affect the stream.
	src.Set("X-Test", "changed")
	if s.StatusCode != 206 || s.Headers.Get("X-Test") != "v" {
		t.Errorf("inline stream metadata mismatch: %d %v", s.StatusCode, s.Headers)
	}
	body, err := s.ReadAll(context.Background())
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if string(body) != "onetwo" {
		t.Errorf("body = %q", body)
	}
	if _, err := s.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Errorf("read after close error = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close on inline stream error: %v", err)
	}
	var nilStream *HTTPStream
	if _, err := nilStream.Read(context.Background()); !errors.Is(err, io.EOF) {
		t.Errorf("nil stream Read error = %v", err)
	}
	if b, err := nilStream.ReadAll(context.Background()); b != nil || err != nil {
		t.Errorf("nil stream ReadAll = (%v, %v)", b, err)
	}
	if err := nilStream.Close(); err != nil {
		t.Errorf("nil stream Close error = %v", err)
	}
}

func TestStreamEmitAndClose(t *testing.T) {
	value := 12.5
	measurements := []pluginapi.UsageMeasurement{
		{Name: "workbuddy:credits", Value: &value, Unit: "credits"},
	}
	var emitReq, closeReq map[string]any
	var methods []string
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		methods = append(methods, method)
		var err error
		switch method {
		case pluginabi.MethodHostStreamEmit:
			err = json.Unmarshal(payload, &emitReq)
		case pluginabi.MethodHostStreamClose:
			err = json.Unmarshal(payload, &closeReq)
		default:
			t.Fatalf("unexpected method %q", method)
		}
		if err != nil {
			t.Fatalf("unmarshal %s payload: %v", method, err)
		}
		return envelope(t, map[string]any{}), nil
	})
	c := New(inv)
	if err := c.StreamEmit("st-1", []byte("chunk"), measurements...); err != nil {
		t.Fatalf("StreamEmit error: %v", err)
	}
	if emitReq["stream_id"] != "st-1" || emitReq["usage_measurements"] == nil {
		t.Errorf("StreamEmit payload mismatch: %v", emitReq)
	}

	errDetail := &pluginabi.Error{Code: "upstream_error", Message: "stream failed", Retryable: true, HTTPStatus: 503}
	if err := c.StreamClose("st-1", errDetail, measurements...); err != nil {
		t.Fatalf("StreamClose error: %v", err)
	}
	if closeReq["stream_id"] != "st-1" || closeReq["error"] != "stream failed" {
		t.Errorf("StreamClose payload mismatch: %v", closeReq)
	}
	detail, ok := closeReq["error_detail"].(map[string]any)
	if !ok || detail["code"] != "upstream_error" || detail["http_status"] != float64(503) {
		t.Errorf("StreamClose error_detail mismatch: %v", closeReq["error_detail"])
	}
	if closeReq["usage_measurements"] == nil {
		t.Error("StreamClose usage_measurements missing")
	}
	if len(methods) != 2 {
		t.Errorf("methods = %v", methods)
	}

	// Empty stream id rejected without invoking host.
	if err := c.StreamEmit("  ", nil); err == nil {
		t.Error("StreamEmit with empty stream id should error")
	}
	if err := c.StreamClose("", nil); err == nil {
		t.Error("StreamClose with empty stream id should error")
	}
}

func TestLog(t *testing.T) {
	var logReq map[string]any
	var gotMethod string
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		gotMethod = method
		if err := json.Unmarshal(payload, &logReq); err != nil {
			t.Fatalf("unmarshal log payload: %v", err)
		}
		return envelope(t, map[string]any{}), nil
	})
	c := New(inv)
	ctx := WithCallbackID(context.Background(), "cb-log")
	c.Log(ctx, "  WARN ", "something happened", map[string]any{"k": "v"})
	if gotMethod != pluginabi.MethodHostLog {
		t.Errorf("method = %q", gotMethod)
	}
	if logReq["host_callback_id"] != "cb-log" || logReq["level"] != "warn" || logReq["message"] != "something happened" {
		t.Errorf("log payload mismatch: %v", logReq)
	}

	// Errors from host are ignored; nil client is a no-op.
	cErr := New(InvokerFunc(func(string, []byte) ([]byte, error) { return nil, errors.New("host down") }))
	cErr.Log(context.Background(), "info", "ignored", nil)
	var nilClient *Client
	nilClient.Log(context.Background(), "info", "no-op", nil)
}

func TestResetCooldown(t *testing.T) {
	var gotMethod string
	var gotAuthIndex string
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		gotMethod = method
		var req pluginapi.HostRoutingResetCooldownRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatalf("unmarshal reset_cooldown request: %v", err)
		}
		gotAuthIndex = req.AuthIndex
		return envelope(t, pluginapi.HostRoutingResetCooldownResponse{AuthIndex: req.AuthIndex, Models: []string{"m1"}}), nil
	})
	c := New(inv)
	resp, err := c.ResetCooldown(context.Background(), "  idx-9 ")
	if err != nil {
		t.Fatalf("ResetCooldown error: %v", err)
	}
	if gotMethod != pluginabi.MethodHostRoutingResetCooldown || gotAuthIndex != "idx-9" {
		t.Fatalf("method=%q auth_index=%q", gotMethod, gotAuthIndex)
	}
	if resp == nil || resp.AuthIndex != "idx-9" || len(resp.Models) != 1 {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestResetCooldownOlderHostUnsupportedIsNoop(t *testing.T) {
	calls := 0
	logged := 0
	logger := loggerFunc(func(_ context.Context, level, _ string, _ map[string]any) {
		if level == "warn" {
			logged++
		}
	})
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		calls++
		return nil, errors.New("unsupported host callback host.routing.reset_cooldown")
	})
	c := NewWithLogger(inv, logger)
	for range 2 {
		resp, err := c.ResetCooldown(context.Background(), "idx-old")
		if err != nil || resp != nil {
			t.Fatalf("ResetCooldown on older host = (%+v, %v), want (nil, nil)", resp, err)
		}
	}
	if calls != 1 {
		t.Fatalf("host callback calls = %d, want 1 (latched after first unsupported)", calls)
	}
	if logged != 1 {
		t.Fatalf("warn logs = %d, want 1", logged)
	}
}

func TestResetCooldownUnsupportedAccessor(t *testing.T) {
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		return nil, errors.New("unknown method host.routing.reset_cooldown")
	})
	c := New(inv)
	if c.ResetCooldownUnsupported() {
		t.Fatal("ResetCooldownUnsupported must be false before any call")
	}
	if _, err := c.ResetCooldown(context.Background(), "idx-old"); err != nil {
		t.Fatalf("ResetCooldown on older host: %v", err)
	}
	if !c.ResetCooldownUnsupported() {
		t.Fatal("ResetCooldownUnsupported must latch true after an unsupported response")
	}
}

func TestResetCooldownPropagatesOtherErrors(t *testing.T) {
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		return errorEnvelope(t, "auth_not_found", "auth not found for auth_index idx-x", 404), nil
	})
	c := New(inv)
	if _, err := c.ResetCooldown(context.Background(), "idx-x"); err == nil {
		t.Fatal("expected error for non-unsupported host failure")
	}
}

type loggerFunc func(ctx context.Context, level, message string, fields map[string]any)

func (f loggerFunc) Log(ctx context.Context, level, message string, fields map[string]any) {
	f(ctx, level, message, fields)
}

func TestAuthCallbacks(t *testing.T) {
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		var req map[string]any
		_ = json.Unmarshal(payload, &req)
		switch method {
		case pluginabi.MethodHostAuthList:
			return envelope(t, map[string]any{
				"files": []pluginapi.HostAuthFileEntry{{AuthIndex: "idx-1", Name: "a.json", Type: "workbuddy-cn"}},
			}), nil
		case pluginabi.MethodHostAuthGet:
			if req["auth_index"] != "idx-1" {
				t.Errorf("auth.get auth_index = %v", req["auth_index"])
			}
			return envelope(t, pluginapi.HostAuthGetResponse{
				AuthIndex: "idx-1",
				Name:      "a.json",
				JSON:      json.RawMessage(`{"type":"workbuddy-cn"}`),
			}), nil
		case pluginabi.MethodHostAuthGetRuntime:
			if req["auth_index"] != "idx-1" {
				t.Errorf("auth.get_runtime auth_index = %v", req["auth_index"])
			}
			return envelope(t, map[string]any{
				"auth": pluginapi.HostAuthFileEntry{AuthIndex: "idx-1", Name: "a.json", Status: "ready"},
			}), nil
		case pluginabi.MethodHostAuthSave:
			if req["name"] != "a.json" {
				t.Errorf("auth.save name = %v", req["name"])
			}
			return envelope(t, pluginapi.HostAuthSaveResponse{Name: "a.json", Path: "/tmp/a.json"}), nil
		case pluginabi.MethodHostAuthModels:
			if req["auth_index"] != "idx-1" {
				t.Errorf("auth.models auth_index = %v", req["auth_index"])
			}
			return envelope(t, pluginapi.HostAuthModelsResponse{
				Credentials: []pluginapi.HostAuthModels{{ID: "idx-1", AuthIndex: "idx-1", Provider: "workbuddy-cn", Models: []string{"m1"}}},
			}), nil
		default:
			t.Fatalf("unexpected method %q", method)
			return nil, nil
		}
	})
	c := New(inv)

	files, err := c.AuthList(context.Background())
	if err != nil || len(files) != 1 || files[0].AuthIndex != "idx-1" {
		t.Fatalf("AuthList = (%v, %v)", files, err)
	}

	got, err := c.AuthGet(context.Background(), "  idx-1 ")
	if err != nil || got.AuthIndex != "idx-1" || !strings.Contains(string(got.JSON), "workbuddy-cn") {
		t.Fatalf("AuthGet = (%+v, %v)", got, err)
	}

	rt, err := c.AuthGetRuntime(context.Background(), "idx-1")
	if err != nil || rt.Status != "ready" {
		t.Fatalf("AuthGetRuntime = (%+v, %v)", rt, err)
	}

	saved, err := c.AuthSave(context.Background(), " a.json ", json.RawMessage(`{"type":"workbuddy-cn"}`))
	if err != nil || saved.Path != "/tmp/a.json" {
		t.Fatalf("AuthSave = (%+v, %v)", saved, err)
	}

	models, err := c.AuthModels(context.Background(), "idx-1")
	if err != nil || len(models.Credentials) != 1 || len(models.Credentials[0].Models) != 1 {
		t.Fatalf("AuthModels = (%+v, %v)", models, err)
	}

	// Canceled context short-circuits each auth callback.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.AuthList(canceled); !errors.Is(err, context.Canceled) {
		t.Errorf("AuthList canceled error = %v", err)
	}
	if _, err := c.AuthGet(canceled, "idx-1"); !errors.Is(err, context.Canceled) {
		t.Errorf("AuthGet canceled error = %v", err)
	}
	if _, err := c.AuthGetRuntime(canceled, "idx-1"); !errors.Is(err, context.Canceled) {
		t.Errorf("AuthGetRuntime canceled error = %v", err)
	}
	if _, err := c.AuthSave(canceled, "a.json", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("AuthSave canceled error = %v", err)
	}
	if _, err := c.AuthModels(canceled, "idx-1"); !errors.Is(err, context.Canceled) {
		t.Errorf("AuthModels canceled error = %v", err)
	}
}
