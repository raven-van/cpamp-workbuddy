package hostclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestHTTPDoCancellationSendsOperationOpenAndCancel(t *testing.T) {
	started := make(chan string, 1)
	canceled := make(chan string, 1)
	release := make(chan struct{})

	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		switch method {
		case pluginabi.MethodHostHTTPOperationOpen:
			return envelope(t, map[string]any{"operation_id": "op-42"}), nil
		case pluginabi.MethodHostHTTPDo:
			var req map[string]any
			_ = json.Unmarshal(payload, &req)
			opID, _ := req["operation_id"].(string)
			started <- opID
			<-release
			return errorEnvelope(t, "canceled", "context canceled", http.StatusRequestTimeout), nil
		case pluginabi.MethodHostHTTPCancel:
			var req map[string]any
			_ = json.Unmarshal(payload, &req)
			opID, _ := req["operation_id"].(string)
			canceled <- opID
			close(release)
			return envelope(t, map[string]any{}), nil
		default:
			return errorEnvelope(t, "unknown_method", "unsupported host callback "+method, http.StatusNotImplemented), nil
		}
	})

	c := New(inv)
	ctx, cancel := context.WithTimeout(WithCallbackID(context.Background(), "cb-cancel-1"), 80*time.Millisecond)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, err := c.HTTPDo(ctx, pluginapi.HTTPRequest{Method: http.MethodGet, URL: "https://example.com/slow"})
		errCh <- err
	}()

	select {
	case opID := <-started:
		if opID != "op-42" {
			t.Fatalf("host.http.do operation_id = %q, want op-42", opID)
		}
	case <-time.After(time.Second):
		t.Fatal("host.http.do did not start")
	}

	select {
	case opID := <-canceled:
		if opID != "op-42" {
			t.Fatalf("host.http.cancel operation_id = %q, want op-42", opID)
		}
	case <-time.After(time.Second):
		t.Fatal("host.http.cancel was not sent on timeout")
	}

	select {
	case err := <-errCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("HTTPDo err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("HTTPDo did not return after cancel")
	}
}

func TestHTTPDoAndContextWaitFallbackOnUnsupportedHost(t *testing.T) {
	var openCalls, doCalls, waitCalls atomic.Int32
	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		switch method {
		case pluginabi.MethodHostHTTPOperationOpen:
			openCalls.Add(1)
			return errorEnvelope(t, "unsupported_method", "unsupported host callback host.http.operation_open", http.StatusNotImplemented), nil
		case pluginabi.MethodHostContextWait:
			waitCalls.Add(1)
			return errorEnvelope(t, "unsupported_method", "unsupported host callback host.context.wait", http.StatusNotImplemented), nil
		case pluginabi.MethodHostHTTPDo:
			doCalls.Add(1)
			return envelope(t, pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte("ok")}), nil
		default:
			return errorEnvelope(t, "unknown_method", "unsupported host callback "+method, http.StatusNotImplemented), nil
		}
	})

	c := New(inv)
	ctx, cancel := context.WithCancel(WithCallbackID(context.Background(), "cb-old-host"))
	defer cancel()

	// 1st call probes operation_open, latches unsupported, and succeeds directly.
	resp, err := c.HTTPDo(ctx, pluginapi.HTTPRequest{Method: http.MethodGet, URL: "https://example.com"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("1st HTTPDo failed on older host: resp=%+v err=%v", resp, err)
	}
	// 2nd call skips operation_open due to latched capability.
	resp2, err := c.HTTPDo(ctx, pluginapi.HTTPRequest{Method: http.MethodGet, URL: "https://example.com"})
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("2nd HTTPDo failed on older host: resp=%+v err=%v", resp2, err)
	}
	if !c.HTTPCancelUnsupported() || openCalls.Load() != 1 || doCalls.Load() != 2 {
		t.Fatalf("unexpected operation_open fallback state: unsupported=%v open=%d do=%d", c.HTTPCancelUnsupported(), openCalls.Load(), doCalls.Load())
	}

	// ContextWait latches unsupported cleanly without error.
	_, supported, err := c.ContextWait(ctx, "cb-old-host", 0)
	if err != nil || supported || !c.ContextWaitUnsupported() {
		t.Fatalf("1st ContextWait mismatch: supported=%v unsupported=%v err=%v", supported, c.ContextWaitUnsupported(), err)
	}
	_, supported2, err2 := c.ContextWait(ctx, "cb-old-host", 0)
	if err2 != nil || supported2 || waitCalls.Load() != 1 {
		t.Fatalf("2nd ContextWait should skip host call: supported=%v calls=%d err=%v", supported2, waitCalls.Load(), err2)
	}
}

func TestHTTPDoStreamCancellationSendsCancel(t *testing.T) {
	var mu sync.Mutex
	var canceledOp string
	release := make(chan struct{})
	started := make(chan struct{})

	inv := InvokerFunc(func(method string, payload []byte) ([]byte, error) {
		switch method {
		case pluginabi.MethodHostHTTPOperationOpen:
			return envelope(t, map[string]any{"operation_id": "op-stream-9"}), nil
		case pluginabi.MethodHostHTTPDoStream:
			close(started)
			<-release
			return errorEnvelope(t, "canceled", "context canceled", http.StatusRequestTimeout), nil
		case pluginabi.MethodHostHTTPCancel:
			var req map[string]any
			_ = json.Unmarshal(payload, &req)
			mu.Lock()
			canceledOp, _ = req["operation_id"].(string)
			mu.Unlock()
			close(release)
			return envelope(t, map[string]any{}), nil
		default:
			return errorEnvelope(t, "unknown_method", "unsupported", http.StatusNotImplemented), nil
		}
	})

	c := New(inv)
	ctx, cancel := context.WithCancel(WithCallbackID(context.Background(), "cb-stream-cancel"))
	errCh := make(chan error, 1)
	go func() {
		_, err := c.HTTPDoStream(ctx, pluginapi.HTTPRequest{Method: http.MethodPost, URL: "https://example.com/stream"})
		errCh <- err
	}()

	<-started
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("HTTPDoStream err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("HTTPDoStream did not return on cancel")
	}

	mu.Lock()
	got := canceledOp
	mu.Unlock()
	if got != "op-stream-9" {
		t.Fatalf("canceled operation_id = %q, want op-stream-9", got)
	}
}
