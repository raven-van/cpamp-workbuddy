package hostclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Invoker represents the low-level CPA C-ABI host callback bridge.
type Invoker interface {
	CallHost(method string, payload []byte) ([]byte, error)
}

// InvokerFunc adapts a plain function to Invoker.
type InvokerFunc func(method string, payload []byte) ([]byte, error)

func (f InvokerFunc) CallHost(method string, payload []byte) ([]byte, error) {
	return f(method, payload)
}

// HTTPClient defines the narrow HTTP interface consumed by plugin subsystems.
type HTTPClient interface {
	HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
	HTTPDoStream(ctx context.Context, req pluginapi.HTTPRequest) (*HTTPStream, error)
}

// StreamBridge emits chunks and closes CPA executor streams.
type StreamBridge interface {
	StreamEmit(streamID string, payload []byte, measurements ...pluginapi.UsageMeasurement) error
	StreamClose(streamID string, errDetail *pluginabi.Error, measurements ...pluginapi.UsageMeasurement) error
}

// AuthHost defines the narrow CPA host auth callback interface.
type AuthHost interface {
	AuthList(ctx context.Context) ([]pluginapi.HostAuthFileEntry, error)
	AuthGet(ctx context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error)
	AuthGetRuntime(ctx context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error)
	AuthSave(ctx context.Context, name string, rawJSON json.RawMessage) (pluginapi.HostAuthSaveResponse, error)
}

// Logger writes structured logs to the CPA host.
type Logger interface {
	Log(ctx context.Context, level, message string, fields map[string]any)
}

type callbackIDKey struct{}

// WithCallbackID binds a CPA per-call host_callback_id onto ctx.
func WithCallbackID(ctx context.Context, callbackID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	callbackID = strings.TrimSpace(callbackID)
	if callbackID == "" {
		return ctx
	}
	return context.WithValue(ctx, callbackIDKey{}, callbackID)
}

// CallbackIDFromContext extracts any bound CPA host_callback_id from ctx.
func CallbackIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(callbackIDKey{}).(string)
	return strings.TrimSpace(v)
}

// Client provides typed access to CPA v8 host.* callbacks.
type Client struct {
	mu      sync.RWMutex
	invoker Invoker
	logger  Logger
	// resetCooldownUnsupported latches once the host reports that
	// host.routing.reset_cooldown is not implemented (older CPA hosts).
	resetCooldownUnsupported bool
	// httpCancelUnsupported latches once the host reports that
	// host.http.operation_open is not implemented (older CPA hosts).
	httpCancelUnsupported bool
	// contextWaitUnsupported latches once the host reports that
	// host.context.wait is not implemented (older CPA hosts).
	contextWaitUnsupported bool
}

// New creates a Client backed by invoker.
func New(invoker Invoker) *Client {
	return &Client{invoker: invoker}
}

// NewWithLogger creates a Client backed by invoker that also emits one-time
// compatibility warnings through logger.
func NewWithLogger(invoker Invoker, logger Logger) *Client {
	return &Client{invoker: invoker, logger: logger}
}

// SetInvoker atomically replaces the host callback invoker.
func (c *Client) SetInvoker(invoker Invoker) {
	c.mu.Lock()
	c.invoker = invoker
	c.resetCooldownUnsupported = false
	c.httpCancelUnsupported = false
	c.contextWaitUnsupported = false
	c.mu.Unlock()
}

func (c *Client) currentInvoker() (Invoker, error) {
	if c == nil {
		return nil, errors.New("host client is nil")
	}
	c.mu.RLock()
	inv := c.invoker
	c.mu.RUnlock()
	if inv == nil {
		return nil, errors.New("host callback bridge is not initialized")
	}
	return inv, nil
}

func (c *Client) call(method string, req any) (json.RawMessage, error) {
	inv, err := c.currentInvoker()
	if err != nil {
		return nil, err
	}
	var rawReq []byte
	if req != nil {
		rawReq, err = json.Marshal(req)
		if err != nil {
			return nil, fmt.Errorf("marshal %s request: %w", method, err)
		}
	}
	rawResp, err := inv.CallHost(method, rawReq)
	if err != nil {
		return nil, err
	}
	if len(rawResp) == 0 {
		return nil, fmt.Errorf("host callback %s returned empty response", method)
	}
	var env pluginabi.Envelope
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return nil, fmt.Errorf("decode %s envelope: %w", method, err)
	}
	if !env.OK {
		if env.Error != nil {
			return nil, env.Error
		}
		return nil, fmt.Errorf("host callback %s failed", method)
	}
	return env.Result, nil
}

type rpcHostHTTPRequest struct {
	HostCallbackID string                     `json:"host_callback_id,omitempty"`
	OperationID    string                     `json:"operation_id,omitempty"`
	Method         string                     `json:"method,omitempty"`
	URL            string                     `json:"url,omitempty"`
	Headers        map[string][]string        `json:"headers,omitempty"`
	Body           []byte                     `json:"body,omitempty"`
	WireProfile    *pluginapi.HTTPWireProfile `json:"wire_profile,omitempty"`
}

type rpcHostHTTPOperationOpenRequest struct {
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcHostHTTPOperationOpenResponse struct {
	OperationID string `json:"operation_id"`
}

type rpcHostHTTPCancelRequest struct {
	HostCallbackID string `json:"host_callback_id,omitempty"`
	OperationID    string `json:"operation_id"`
}

type rpcHostHTTPResponse struct {
	StatusCode      int                 `json:"StatusCode"`
	StatusCodeSnake int                 `json:"status_code"`
	Headers         map[string][]string `json:"Headers,omitempty"`
	HeadersSnake    map[string][]string `json:"headers,omitempty"`
	Body            []byte              `json:"Body,omitempty"`
	BodySnake       []byte              `json:"body,omitempty"`
}

type rpcHostHTTPStreamChunk struct {
	Payload       []byte `json:"payload,omitempty"`
	PayloadPascal []byte `json:"Payload,omitempty"`
	Error         string `json:"error,omitempty"`
	Err           string `json:"err,omitempty"`
}

type rpcHostHTTPStreamResponse struct {
	StatusCode int                      `json:"status_code"`
	Headers    map[string][]string      `json:"headers,omitempty"`
	StreamID   string                   `json:"stream_id,omitempty"`
	Chunks     []rpcHostHTTPStreamChunk `json:"chunks,omitempty"`
}

type rpcHostHTTPStreamReadRequest struct {
	StreamID string `json:"stream_id"`
}

type rpcHostHTTPStreamReadResponse struct {
	Payload []byte `json:"payload,omitempty"`
	Error   string `json:"error,omitempty"`
	Done    bool   `json:"done,omitempty"`
}

type rpcHostHTTPStreamCloseRequest struct {
	StreamID string `json:"stream_id"`
}

type rpcStreamEmitRequest struct {
	StreamID          string                       `json:"stream_id"`
	Payload           []byte                       `json:"payload,omitempty"`
	Error             string                       `json:"error,omitempty"`
	ErrorDetail       *pluginabi.Error             `json:"error_detail,omitempty"`
	UsageMeasurements []pluginapi.UsageMeasurement `json:"usage_measurements,omitempty"`
}

type rpcStreamCloseRequest struct {
	StreamID          string                       `json:"stream_id"`
	Error             string                       `json:"error,omitempty"`
	ErrorDetail       *pluginabi.Error             `json:"error_detail,omitempty"`
	UsageMeasurements []pluginapi.UsageMeasurement `json:"usage_measurements,omitempty"`
}

type rpcHostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level,omitempty"`
	Message        string         `json:"message,omitempty"`
	Fields         map[string]any `json:"fields,omitempty"`
}

type rpcHostAuthListResponse struct {
	Files []pluginapi.HostAuthFileEntry `json:"files"`
}

// openHTTPOperation best-effort requests a host HTTP operation ID so in-flight
// host.http.do / host.http.do_stream calls can be canceled when ctx completes.
// Unsupported hosts latch httpCancelUnsupported and fall back cleanly.
func (c *Client) openHTTPOperation(ctx context.Context, callbackID string) string {
	if c == nil || ctx == nil || ctx.Done() == nil {
		return ""
	}
	c.mu.RLock()
	unsupported := c.httpCancelUnsupported
	c.mu.RUnlock()
	if unsupported {
		return ""
	}
	raw, err := c.call(pluginabi.MethodHostHTTPOperationOpen, rpcHostHTTPOperationOpenRequest{
		HostCallbackID: callbackID,
	})
	if err != nil {
		if isUnsupportedHostMethodError(err) {
			c.mu.Lock()
			c.httpCancelUnsupported = true
			c.mu.Unlock()
		}
		return ""
	}
	var resp rpcHostHTTPOperationOpenResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ""
	}
	return strings.TrimSpace(resp.OperationID)
}

func (c *Client) watchHTTPOperationCancel(ctx context.Context, callbackID, opID string) func() {
	if c == nil || ctx == nil || ctx.Done() == nil || opID == "" {
		return func() {}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			_, _ = c.call(pluginabi.MethodHostHTTPCancel, rpcHostHTTPCancelRequest{
				HostCallbackID: callbackID,
				OperationID:    opID,
			})
		case <-done:
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

// HTTPDo executes a unary HTTP request through CPA's host.http.do callback.
func (c *Client) HTTPDo(ctx context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return pluginapi.HTTPResponse{}, err
		}
	}
	callbackID := CallbackIDFromContext(ctx)
	opID := c.openHTTPOperation(ctx, callbackID)
	stopWatch := c.watchHTTPOperationCancel(ctx, callbackID, opID)
	raw, err := c.call(pluginabi.MethodHostHTTPDo, rpcHostHTTPRequest{
		HostCallbackID: callbackID,
		OperationID:    opID,
		Method:         req.Method,
		URL:            req.URL,
		Headers:        cloneHeaders(req.Headers),
		Body:           req.Body,
		WireProfile:    CloneWireProfile(req.WireProfile),
	})
	stopWatch()
	if ctx != nil && ctx.Err() != nil {
		return pluginapi.HTTPResponse{}, ctx.Err()
	}
	if err != nil {
		return pluginapi.HTTPResponse{}, err
	}
	var decoded rpcHostHTTPResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return pluginapi.HTTPResponse{}, fmt.Errorf("decode host.http.do response: %w", err)
	}
	statusCode := decoded.StatusCode
	if statusCode == 0 {
		statusCode = decoded.StatusCodeSnake
	}
	headers := decoded.Headers
	if headers == nil {
		headers = decoded.HeadersSnake
	}
	body := decoded.Body
	if body == nil {
		body = decoded.BodySnake
	}
	return pluginapi.HTTPResponse{
		StatusCode: statusCode,
		Headers:    http.Header(cloneHeaders(headers)),
		Body:       body,
	}, nil
}

// HTTPStream reads streaming HTTP response bytes from CPA's host.http.do_stream bridge.
type HTTPStream struct {
	StatusCode int
	Headers    http.Header

	client      *Client
	streamID    string
	inline      []pluginapi.HTTPStreamChunk
	inlineIndex int
	closed      bool
	mu          sync.Mutex
}

// HTTPDoStream opens a streaming HTTP request through CPA's host.http.do_stream callback.
func (c *Client) HTTPDoStream(ctx context.Context, req pluginapi.HTTPRequest) (*HTTPStream, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	callbackID := CallbackIDFromContext(ctx)
	opID := c.openHTTPOperation(ctx, callbackID)
	stopWatch := c.watchHTTPOperationCancel(ctx, callbackID, opID)
	raw, err := c.call(pluginabi.MethodHostHTTPDoStream, rpcHostHTTPRequest{
		HostCallbackID: callbackID,
		OperationID:    opID,
		Method:         req.Method,
		URL:            req.URL,
		Headers:        cloneHeaders(req.Headers),
		Body:           req.Body,
		WireProfile:    CloneWireProfile(req.WireProfile),
	})
	stopWatch()
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	var resp rpcHostHTTPStreamResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("decode host.http.do_stream response: %w", err)
	}
	if ctx != nil && ctx.Err() != nil {
		if sid := strings.TrimSpace(resp.StreamID); sid != "" {
			_, _ = c.call(pluginabi.MethodHostHTTPStreamClose, rpcHostHTTPStreamCloseRequest{StreamID: sid})
		}
		return nil, ctx.Err()
	}
	var inline []pluginapi.HTTPStreamChunk
	if len(resp.Chunks) > 0 {
		inline = make([]pluginapi.HTTPStreamChunk, 0, len(resp.Chunks))
		for _, ch := range resp.Chunks {
			payload := ch.Payload
			if payload == nil {
				payload = ch.PayloadPascal
			}
			msg := ch.Error
			if msg == "" {
				msg = ch.Err
			}
			var chunkErr error
			if msg != "" {
				chunkErr = errors.New(msg)
			}
			inline = append(inline, pluginapi.HTTPStreamChunk{Payload: payload, Err: chunkErr})
		}
	}
	return &HTTPStream{
		StatusCode: resp.StatusCode,
		Headers:    http.Header(cloneHeaders(resp.Headers)),
		client:     c,
		streamID:   strings.TrimSpace(resp.StreamID),
		inline:     inline,
	}, nil
}

// NewInlineHTTPStream constructs an in-memory HTTPStream for unit tests.
func NewInlineHTTPStream(statusCode int, headers http.Header, chunks ...[]byte) *HTTPStream {
	inline := make([]pluginapi.HTTPStreamChunk, 0, len(chunks))
	for _, ch := range chunks {
		inline = append(inline, pluginapi.HTTPStreamChunk{Payload: append([]byte(nil), ch...)})
	}
	return &HTTPStream{
		StatusCode: statusCode,
		Headers:    headers.Clone(),
		inline:     inline,
	}
}

// Read pulls the next raw chunk from the upstream HTTP stream. Returns (nil, io.EOF) on normal end.
func (s *HTTPStream) Read(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, io.EOF
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, io.EOF
	}
	if s.streamID == "" {
		if s.inlineIndex >= len(s.inline) {
			s.closed = true
			s.mu.Unlock()
			return nil, io.EOF
		}
		chunk := s.inline[s.inlineIndex]
		s.inlineIndex++
		s.mu.Unlock()
		if chunk.Err != nil {
			return chunk.Payload, chunk.Err
		}
		return chunk.Payload, nil
	}
	streamID := s.streamID
	client := s.client
	s.mu.Unlock()

	raw, err := client.call(pluginabi.MethodHostHTTPStreamRead, rpcHostHTTPStreamReadRequest{StreamID: streamID})
	if err != nil {
		return nil, err
	}
	var resp rpcHostHTTPStreamReadResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode host.http.stream_read response: %w", err)
	}
	if resp.Error != "" {
		return resp.Payload, errors.New(resp.Error)
	}
	if resp.Done && len(resp.Payload) == 0 {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		return nil, io.EOF
	}
	if resp.Done {
		// Return final payload first, then EOF on subsequent read.
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		return resp.Payload, nil
	}
	return resp.Payload, nil
}

// ReadAll drains the remaining body bytes from the HTTPStream and closes it.
func (s *HTTPStream) ReadAll(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, nil
	}
	defer func() { _ = s.Close() }()
	var out []byte
	for {
		chunk, err := s.Read(ctx)
		if len(chunk) > 0 {
			out = append(out, chunk...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
	}
}

// Close releases the underlying host HTTP stream if open.
func (s *HTTPStream) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed && s.streamID == "" {
		s.mu.Unlock()
		return nil
	}
	streamID := s.streamID
	client := s.client
	s.closed = true
	s.streamID = ""
	s.mu.Unlock()

	if streamID == "" || client == nil {
		return nil
	}
	_, err := client.call(pluginabi.MethodHostHTTPStreamClose, rpcHostHTTPStreamCloseRequest{StreamID: streamID})
	return err
}

// StreamEmit sends one chunk to CPA's active executor stream bridge.
func (c *Client) StreamEmit(streamID string, payload []byte, measurements ...pluginapi.UsageMeasurement) error {
	if strings.TrimSpace(streamID) == "" {
		return errors.New("stream_id is required")
	}
	_, err := c.call(pluginabi.MethodHostStreamEmit, rpcStreamEmitRequest{
		StreamID:          streamID,
		Payload:           payload,
		UsageMeasurements: measurements,
	})
	return err
}

// StreamClose finishes CPA's active executor stream bridge with optional structured error and usage measurements.
func (c *Client) StreamClose(streamID string, errDetail *pluginabi.Error, measurements ...pluginapi.UsageMeasurement) error {
	if strings.TrimSpace(streamID) == "" {
		return errors.New("stream_id is required")
	}
	req := rpcStreamCloseRequest{
		StreamID:          streamID,
		ErrorDetail:       errDetail,
		UsageMeasurements: measurements,
	}
	if errDetail != nil {
		req.Error = errDetail.Message
	}
	_, err := c.call(pluginabi.MethodHostStreamClose, req)
	return err
}

// Log emits a structured log message to CPA's host logger. Errors are intentionally ignored.
func (c *Client) Log(ctx context.Context, level, message string, fields map[string]any) {
	if c == nil {
		return
	}
	_, _ = c.call(pluginabi.MethodHostLog, rpcHostLogRequest{
		HostCallbackID: CallbackIDFromContext(ctx),
		Level:          strings.ToLower(strings.TrimSpace(level)),
		Message:        message,
		Fields:         fields,
	})
}

// AuthList enumerates all credentials visible to CPA.
func (c *Client) AuthList(ctx context.Context) ([]pluginapi.HostAuthFileEntry, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	raw, err := c.call(pluginabi.MethodHostAuthList, map[string]any{})
	if err != nil {
		return nil, err
	}
	var resp rpcHostAuthListResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode host.auth.list response: %w", err)
	}
	return resp.Files, nil
}

// AuthGet loads raw physical JSON for a credential by auth_index.
func (c *Client) AuthGet(ctx context.Context, authIndex string) (pluginapi.HostAuthGetResponse, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return pluginapi.HostAuthGetResponse{}, err
		}
	}
	raw, err := c.call(pluginabi.MethodHostAuthGet, pluginapi.HostAuthGetRequest{
		AuthIndex: strings.TrimSpace(authIndex),
	})
	if err != nil {
		return pluginapi.HostAuthGetResponse{}, err
	}
	var resp pluginapi.HostAuthGetResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return pluginapi.HostAuthGetResponse{}, fmt.Errorf("decode host.auth.get response: %w", err)
	}
	return resp, nil
}

// AuthGetRuntime loads runtime credential metadata by auth_index.
func (c *Client) AuthGetRuntime(ctx context.Context, authIndex string) (pluginapi.HostAuthFileEntry, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return pluginapi.HostAuthFileEntry{}, err
		}
	}
	raw, err := c.call(pluginabi.MethodHostAuthGetRuntime, pluginapi.HostAuthGetRequest{
		AuthIndex: strings.TrimSpace(authIndex),
	})
	if err != nil {
		return pluginapi.HostAuthFileEntry{}, err
	}
	var resp pluginapi.HostAuthGetRuntimeResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return pluginapi.HostAuthFileEntry{}, fmt.Errorf("decode host.auth.get_runtime response: %w", err)
	}
	return resp.Auth, nil
}

// AuthSave atomically persists credential JSON to CPA's auth directory.
func (c *Client) AuthSave(ctx context.Context, name string, rawJSON json.RawMessage) (pluginapi.HostAuthSaveResponse, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return pluginapi.HostAuthSaveResponse{}, err
		}
	}
	raw, err := c.call(pluginabi.MethodHostAuthSave, pluginapi.HostAuthSaveRequest{
		Name: strings.TrimSpace(name),
		JSON: rawJSON,
	})
	if err != nil {
		return pluginapi.HostAuthSaveResponse{}, err
	}
	var resp pluginapi.HostAuthSaveResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return pluginapi.HostAuthSaveResponse{}, fmt.Errorf("decode host.auth.save response: %w", err)
	}
	return resp, nil
}

// ResetCooldown asks the CPA host (v8.1.29+) to clear quota and cooldown
// routing state for one credential. Older hosts that do not implement the
// host.routing.reset_cooldown callback are handled as a non-fatal no-op: the
// unsupported state is latched and (nil, nil) is returned so callers never
// fail on older CPA builds.
func (c *Client) ResetCooldown(ctx context.Context, authIndex string) (*pluginapi.HostRoutingResetCooldownResponse, error) {
	if c == nil {
		return nil, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	c.mu.RLock()
	unsupported := c.resetCooldownUnsupported
	logger := c.logger
	c.mu.RUnlock()
	if unsupported {
		return nil, nil
	}
	authIndex = strings.TrimSpace(authIndex)
	if authIndex == "" {
		return nil, nil
	}
	raw, err := c.call(pluginabi.MethodHostRoutingResetCooldown, pluginapi.HostRoutingResetCooldownRequest{
		AuthIndex: authIndex,
	})
	if err != nil {
		if isUnsupportedHostMethodError(err) {
			c.mu.Lock()
			c.resetCooldownUnsupported = true
			c.mu.Unlock()
			if logger != nil {
				logger.Log(ctx, "warn", "host.routing.reset_cooldown unsupported by this CPA host; continuing without cooldown reset", map[string]any{
					"auth_index": authIndex,
					"error":      err.Error(),
				})
			}
			return nil, nil
		}
		return nil, err
	}
	var resp pluginapi.HostRoutingResetCooldownResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode host.routing.reset_cooldown response: %w", err)
	}
	return &resp, nil
}

// ResetCooldownUnsupported reports whether a previous ResetCooldown call
// latched the "host does not implement host.routing.reset_cooldown" state.
// Callers can use this to emit a one-time diagnostic through their own logger
// (the Client's logger is optional and usually unset in production).
func (c *Client) ResetCooldownUnsupported() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.resetCooldownUnsupported
}

// HTTPCancelUnsupported reports whether a previous host.http.operation_open
// call latched that the host does not support HTTP operation cancellation.
func (c *Client) HTTPCancelUnsupported() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.httpCancelUnsupported
}

// ContextWaitUnsupported reports whether a previous host.context.wait call
// latched that the host does not implement callback context waiting.
func (c *Client) ContextWaitUnsupported() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.contextWaitUnsupported
}

// ContextWait calls CPA v8.1.41's host.context.wait callback to wait until the
// host request context bound to callbackID is done or timeout elapses.
// When an older host reports that host.context.wait is unsupported, the client
// latches contextWaitUnsupported and returns (zero, false, nil).
func (c *Client) ContextWait(ctx context.Context, callbackID string, timeout time.Duration) (pluginapi.HostContextWaitResponse, bool, error) {
	if c == nil {
		return pluginapi.HostContextWaitResponse{}, false, nil
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return pluginapi.HostContextWaitResponse{}, true, err
		}
	}
	callbackID = strings.TrimSpace(callbackID)
	if callbackID == "" {
		return pluginapi.HostContextWaitResponse{}, false, nil
	}
	c.mu.RLock()
	unsupported := c.contextWaitUnsupported
	c.mu.RUnlock()
	if unsupported {
		return pluginapi.HostContextWaitResponse{}, false, nil
	}
	var timeoutMS int64
	if timeout > 0 {
		timeoutMS = timeout.Milliseconds()
		if timeoutMS == 0 {
			timeoutMS = 1
		}
	}
	raw, err := c.call(pluginabi.MethodHostContextWait, pluginapi.HostContextWaitRequest{
		HostCallbackID: callbackID,
		TimeoutMS:      timeoutMS,
	})
	if err != nil {
		if isUnsupportedHostMethodError(err) {
			c.mu.Lock()
			c.contextWaitUnsupported = true
			c.mu.Unlock()
			return pluginapi.HostContextWaitResponse{}, false, nil
		}
		return pluginapi.HostContextWaitResponse{}, true, err
	}
	var resp pluginapi.HostContextWaitResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return pluginapi.HostContextWaitResponse{}, true, fmt.Errorf("decode host.context.wait response: %w", err)
	}
	return resp, true, nil
}

// SetLogger attaches a logger used for one-time compatibility warnings.
func (c *Client) SetLogger(logger Logger) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.logger = logger
	c.mu.Unlock()
}

// isUnsupportedHostMethodError reports whether a host callback error means the
// host build does not know the method (older CPA host) rather than a runtime
// failure while executing it.
func isUnsupportedHostMethodError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errors.ErrUnsupported) {
		return true
	}
	var abiErr *pluginabi.Error
	if errors.As(err, &abiErr) && abiErr != nil {
		switch strings.ToLower(strings.TrimSpace(abiErr.Code)) {
		case "unknown_method", "method_not_found", "unsupported_method":
			return true
		}
	}
	msg := strings.ToLower(strings.TrimSpace(err.Error()))
	for _, marker := range []string{
		"unknown method",
		"method not found",
		"unsupported method",
		"method unsupported",
		"method is not supported",
		"method not supported",
		"unknown callback",
		"unsupported host callback",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// AuthModels returns runtime model assignments across credentials.
func (c *Client) AuthModels(ctx context.Context, authIndex string) (pluginapi.HostAuthModelsResponse, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return pluginapi.HostAuthModelsResponse{}, err
		}
	}
	raw, err := c.call(pluginabi.MethodHostAuthModels, pluginapi.HostAuthModelsRequest{
		AuthIndex: strings.TrimSpace(authIndex),
	})
	if err != nil {
		return pluginapi.HostAuthModelsResponse{}, err
	}
	var resp pluginapi.HostAuthModelsResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return pluginapi.HostAuthModelsResponse{}, fmt.Errorf("decode host.auth.models response: %w", err)
	}
	return resp, nil
}

// CloneWireProfile returns a deep copy of src, or nil when src is nil or empty
// (all flags false and no non-empty header names) so omitempty drops wire_profile
// and keeps CPA's default Keep-Alive transport untouched.
func CloneWireProfile(src *pluginapi.HTTPWireProfile) *pluginapi.HTTPWireProfile {
	if src == nil {
		return nil
	}
	var headers []string
	if len(src.HeaderProfile) > 0 {
		headers = make([]string, 0, len(src.HeaderProfile))
		for _, h := range src.HeaderProfile {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				headers = append(headers, trimmed)
			}
		}
	}
	if !src.HTTP1Only && !src.DisableAutoCompression && len(headers) == 0 {
		return nil
	}
	return &pluginapi.HTTPWireProfile{
		HTTP1Only:              src.HTTP1Only,
		DisableAutoCompression: src.DisableAutoCompression,
		HeaderProfile:          headers,
	}
}

func cloneHeaders(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for k, vals := range src {
		dst[k] = append([]string(nil), vals...)
	}
	return dst
}
