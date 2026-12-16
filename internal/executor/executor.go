package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// ModelResolution is the narrow, region-fenced model descriptor the executor
// needs without importing the model catalog package.
type ModelResolution struct {
	Region            region.Region
	ExternalID        string
	UpstreamID        string
	SupportedEfforts  []string
	DefaultEffort     string
	OnlyReasoning     bool
	SupportsReasoning bool
}

// ModelResolver resolves a requested model ID strictly inside a region.
type ModelResolver interface {
	ResolveForRegion(reg region.Region, requestedModel string) (ModelResolution, error)
}

// StreamStartResult is the synchronous result returned by ExecuteStream when
// the upstream accepted the stream (or immediately on pre-stream failure).
type StreamStartResult struct {
	Headers           http.Header
	Chunks            []pluginapi.ExecutorStreamChunk
	UsageMeasurements []pluginapi.UsageMeasurement
}

// Executor implements pluginapi.ProviderExecutor for both WorkBuddy regions.
type Executor struct {
	httpClient   hostclient.HTTPClient
	streamBridge hostclient.StreamBridge
	resolver     ModelResolver
	logger       hostclient.Logger
	cfgFn        func() config.Config

	mu              sync.Mutex
	closing         bool
	activeStreams   int
	idleCh          chan struct{}
	activeUpstreams map[*hostclient.HTTPStream]struct{}
	lifecycleCtx    context.Context
	lifecycleEnd    context.CancelFunc
	shutdownOnce    sync.Once
}

// New constructs a ProviderExecutor backed by the given host clients.
func New(httpClient hostclient.HTTPClient, streamBridge hostclient.StreamBridge, resolver ModelResolver, logger hostclient.Logger, cfgFn func() config.Config) *Executor {
	if cfgFn == nil {
		cfgFn = config.Default
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Executor{
		httpClient:      httpClient,
		streamBridge:    streamBridge,
		resolver:        resolver,
		logger:          logger,
		cfgFn:           cfgFn,
		activeUpstreams: make(map[*hostclient.HTTPStream]struct{}),
		lifecycleCtx:    ctx,
		lifecycleEnd:    cancel,
	}
}

// Identifier returns the canonical executor identifier.
func (e *Executor) Identifier() string {
	return region.ProviderCN
}

func (e *Executor) cfg() config.Config {
	if e == nil || e.cfgFn == nil {
		return config.Default()
	}
	return e.cfgFn()
}

// regionFence validates that req.AuthProvider maps to a valid region, matches
// the credential's own region, and resolves the requested model inside it.
func (e *Executor) regionFence(req pluginapi.ExecutorRequest) (region.Region, authstore.Credential, ModelResolution, *pluginabi.Error) {
	provRegion, ok := region.FromProvider(req.AuthProvider)
	if !ok || !provRegion.Valid() {
		return "", authstore.Credential{}, ModelResolution{}, modelNotFoundErr("unknown auth provider")
	}
	cred, handled, err := authstore.Parse(req.StorageJSON, req.AuthProvider)
	if err != nil {
		return "", authstore.Credential{}, ModelResolution{}, &pluginabi.Error{
			Code:             "authentication_error",
			Message:          "invalid credential storage: " + err.Error(),
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}
	if !handled {
		return "", authstore.Credential{}, ModelResolution{}, &pluginabi.Error{
			Code:             "authentication_error",
			Message:          "missing WorkBuddy credential",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}
	credRegion := cred.RegionEnum()
	if credRegion != provRegion {
		return "", authstore.Credential{}, ModelResolution{}, modelNotFoundErr("credential region does not match auth provider")
	}
	if e.resolver == nil {
		return "", authstore.Credential{}, ModelResolution{}, modelNotFoundErr("model resolver unavailable")
	}
	resolved, err := e.resolver.ResolveForRegion(provRegion, req.Model)
	if err != nil {
		return "", authstore.Credential{}, ModelResolution{}, modelNotFoundErr(err.Error())
	}
	if resolved.Region != "" && resolved.Region != provRegion {
		return "", authstore.Credential{}, ModelResolution{}, modelNotFoundErr("model belongs to a different region")
	}
	if resolved.ExternalID == "" {
		resolved.ExternalID = req.Model
	}
	return provRegion, cred, resolved, nil
}

func modelNotFoundErr(msg string) *pluginabi.Error {
	if strings.TrimSpace(msg) == "" {
		msg = "model not found"
	}
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeModelNotFound,
		Message:    msg,
		HTTPStatus: http.StatusNotFound,
	}
}

func (e *Executor) buildRequest(reg region.Region, cred authstore.Credential, prepared []byte, conversationID string, path string) pluginapi.HTTPRequest {
	cfg := e.cfg()
	ep := cfg.Endpoints(reg)
	opts := cfg.HeaderOptions()
	acct := cred.AccountContext()
	headers := region.ChatHeaders(reg, ep, opts, acct, conversationID)
	url := strings.TrimRight(ep.ChatBase, "/") + path
	return pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     url,
		Headers: headers,
		Body:    prepared,
	}
}

func conversationIDFor(req pluginapi.ExecutorRequest, bodyConv string) string {
	if strings.TrimSpace(bodyConv) != "" {
		return bodyConv
	}
	return ExtractConversationIDFromHeaders(req.Headers)
}

// Execute performs a non-streaming completion by always streaming upstream and
// aggregating SSE frames into a standard OpenAI chat.completion JSON payload.
func (e *Executor) Execute(ctx context.Context, req pluginapi.ExecutorRequest) (pluginapi.ExecutorResponse, error) {
	if e.httpClient == nil {
		return pluginapi.ExecutorResponse{}, TransportError(errors.New("host http client is not configured"))
	}
	reg, cred, resolved, ferr := e.regionFence(req)
	if ferr != nil {
		return pluginapi.ExecutorResponse{}, ferr
	}
	cfg := e.cfg()
	prepared, bodyConv, perr := PrepareRequest(req.Payload, reg, resolved, cfg)
	if perr != nil {
		return pluginapi.ExecutorResponse{}, perr
	}
	conversationID := conversationIDFor(req, bodyConv)

	paths := region.ChatPaths(reg)
	var (
		status  int
		headers http.Header
		body    []byte
	)
	for i, path := range paths {
		hreq := e.buildRequest(reg, cred, prepared, conversationID, path)
		resp, err := e.httpClient.HTTPDo(ctx, hreq)
		if err != nil {
			return pluginapi.ExecutorResponse{}, TransportError(err)
		}
		status, headers, body = resp.StatusCode, resp.Headers, resp.Body
		if status >= 200 && status < 300 {
			break
		}
		eErr, isChannelCheck := ClassifyHTTPError(status, headers, body)
		if isChannelCheck && i < len(paths)-1 {
			continue
		}
		return pluginapi.ExecutorResponse{}, eErr
	}

	if status < 200 || status >= 300 {
		eErr, _ := ClassifyHTTPError(status, headers, body)
		return pluginapi.ExecutorResponse{}, eErr
	}

	externalModel := resolved.ExternalID
	if externalModel == "" {
		externalModel = req.Model
	}
	payload, measurements, err := AggregateSSE(body, externalModel, cfg.ReasoningAsContent)
	if err != nil {
		if abiErr, ok := err.(*pluginabi.Error); ok {
			return pluginapi.ExecutorResponse{}, abiErr
		}
		return pluginapi.ExecutorResponse{}, StreamTruncatedError(err.Error())
	}
	return pluginapi.ExecutorResponse{
		Payload:           payload,
		Headers:           http.Header{"Content-Type": []string{"application/json"}},
		UsageMeasurements: measurements,
	}, nil
}

// ExecuteStream is the pluginapi.ProviderExecutor streaming entrypoint. It opens
// an upstream stream and drains it synchronously, returning chunks through the
// ExecutorStreamResponse channel. The RPC router uses ExecuteStreamWithID for
// the async stream-bridge path.
func (e *Executor) ExecuteStream(ctx context.Context, req pluginapi.ExecutorRequest) (pluginapi.ExecutorStreamResponse, error) {
	res, err := e.ExecuteStreamWithID(ctx, req, "")
	if err != nil {
		return pluginapi.ExecutorStreamResponse{}, err
	}
	ch := make(chan pluginapi.ExecutorStreamChunk, len(res.Chunks))
	for _, c := range res.Chunks {
		ch <- c
	}
	close(ch)
	return pluginapi.ExecutorStreamResponse{
		Headers:           res.Headers,
		Chunks:            ch,
		UsageMeasurements: res.UsageMeasurements,
	}, nil
}

// ExecuteStreamWithID opens an upstream stream. When streamID is non-empty it
// spawns a lifecycle-tracked goroutine to pump frames to the CPA stream bridge
// and returns immediately. When streamID is empty it drains synchronously.
func (e *Executor) ExecuteStreamWithID(ctx context.Context, req pluginapi.ExecutorRequest, streamID string) (StreamStartResult, error) {
	if e.httpClient == nil {
		return StreamStartResult{}, TransportError(errors.New("host http client is not configured"))
	}
	reg, cred, resolved, ferr := e.regionFence(req)
	if ferr != nil {
		return StreamStartResult{}, ferr
	}
	cfg := e.cfg()
	prepared, bodyConv, perr := PrepareRequest(req.Payload, reg, resolved, cfg)
	if perr != nil {
		return StreamStartResult{}, perr
	}
	conversationID := conversationIDFor(req, bodyConv)

	paths := region.ChatPaths(reg)
	var upstream *hostclient.HTTPStream
	for i, path := range paths {
		hreq := e.buildRequest(reg, cred, prepared, conversationID, path)
		stream, err := e.httpClient.HTTPDoStream(ctx, hreq)
		if err != nil {
			return StreamStartResult{}, TransportError(err)
		}
		if stream.StatusCode >= 200 && stream.StatusCode < 300 {
			upstream = stream
			break
		}
		errBody, _ := stream.ReadAll(ctx)
		_ = stream.Close()
		eErr, isChannelCheck := ClassifyHTTPError(stream.StatusCode, stream.Headers, errBody)
		if isChannelCheck && i < len(paths)-1 {
			continue
		}
		return StreamStartResult{}, eErr
	}
	if upstream == nil {
		return StreamStartResult{}, TransportError(errors.New("no upstream stream obtained"))
	}

	externalModel := resolved.ExternalID
	if externalModel == "" {
		externalModel = req.Model
	}
	normalizer := NewStreamNormalizer(externalModel, cfg.ReasoningAsContent)

	if streamID == "" {
		chunks, usage, derr := e.drainStream(ctx, upstream, normalizer)
		if derr != nil {
			return StreamStartResult{}, derr
		}
		return StreamStartResult{
			Headers:           http.Header{"Content-Type": []string{"text/event-stream"}},
			Chunks:            chunks,
			UsageMeasurements: usage,
		}, nil
	}

	// Async pump: use lifecycle context (not the RPC ctx that cancels on return).
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		_ = upstream.Close()
		return StreamStartResult{}, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeConnectionLifecycle,
			Message:    "executor is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		}
	}
	lctx := e.lifecycleCtx
	e.activeStreams++
	if e.idleCh == nil {
		e.idleCh = make(chan struct{})
	}
	if e.activeUpstreams == nil {
		e.activeUpstreams = make(map[*hostclient.HTTPStream]struct{})
	}
	e.activeUpstreams[upstream] = struct{}{}
	e.mu.Unlock()
	go func() {
		defer func() {
			e.mu.Lock()
			delete(e.activeUpstreams, upstream)
			e.activeStreams--
			if e.activeStreams == 0 && e.idleCh != nil {
				close(e.idleCh)
				e.idleCh = nil
			}
			e.mu.Unlock()
		}()
		e.pumpStream(lctx, upstream, normalizer, streamID)
	}()
	return StreamStartResult{
		Headers: http.Header{"Content-Type": []string{"text/event-stream"}},
	}, nil
}

func (e *Executor) drainStream(ctx context.Context, upstream *hostclient.HTTPStream, normalizer *StreamNormalizer) ([]pluginapi.ExecutorStreamChunk, []pluginapi.UsageMeasurement, *pluginabi.Error) {
	defer func() { _ = upstream.Close() }()
	var chunks []pluginapi.ExecutorStreamChunk
	for {
		raw, err := upstream.Read(ctx)
		if len(raw) > 0 {
			frames, nerr := normalizer.Push(raw)
			for _, f := range frames {
				chunks = append(chunks, pluginapi.ExecutorStreamChunk{Payload: f})
			}
			if nerr != nil {
				return chunks, normalizer.Measurements(), nerr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return chunks, normalizer.Measurements(), StreamTruncatedError(err.Error())
		}
	}
	frames, ferr := normalizer.Finish()
	for _, f := range frames {
		chunks = append(chunks, pluginapi.ExecutorStreamChunk{Payload: f})
	}
	if ferr != nil {
		return chunks, normalizer.Measurements(), ferr
	}
	return chunks, normalizer.Measurements(), nil
}

func (e *Executor) pumpStream(ctx context.Context, upstream *hostclient.HTTPStream, normalizer *StreamNormalizer, streamID string) {
	defer func() { _ = upstream.Close() }()

	emitFrames := func(frames [][]byte) *pluginabi.Error {
		for _, f := range frames {
			if e.streamBridge != nil {
				if err := e.streamBridge.StreamEmit(streamID, f); err != nil {
					return &pluginabi.Error{
						Code:       pluginabi.ErrorCodeConnectionLifecycle,
						Message:    err.Error(),
						HTTPStatus: http.StatusInternalServerError,
					}
				}
			}
		}
		return nil
	}

	var finalErr *pluginabi.Error
	for {
		raw, err := upstream.Read(ctx)
		if len(raw) > 0 {
			frames, nerr := normalizer.Push(raw)
			if emitErr := emitFrames(frames); emitErr != nil {
				finalErr = emitErr
				break
			}
			if nerr != nil {
				finalErr = nerr
				break
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if ctx.Err() != nil {
				finalErr = &pluginabi.Error{
					Code:       pluginabi.ErrorCodeConnectionLifecycle,
					Message:    "stream canceled",
					HTTPStatus: http.StatusRequestTimeout,
				}
				break
			}
			finalErr = StreamTruncatedError(err.Error())
			break
		}
	}

	if finalErr == nil {
		frames, ferr := normalizer.Finish()
		if emitErr := emitFrames(frames); emitErr != nil {
			finalErr = emitErr
		} else if ferr != nil {
			finalErr = ferr
		}
	}
	if e.streamBridge != nil {
		_ = e.streamBridge.StreamClose(streamID, finalErr, normalizer.Measurements()...)
	}
}

// CountTokens is unsupported for WorkBuddy.
func (e *Executor) CountTokens(_ context.Context, _ pluginapi.ExecutorRequest) (pluginapi.ExecutorResponse, error) {
	return pluginapi.ExecutorResponse{}, &pluginabi.Error{
		Code:       pluginabi.ErrorCodeNotImplemented,
		Message:    "count_tokens is not implemented for WorkBuddy",
		HTTPStatus: http.StatusNotImplemented,
	}
}

// HttpRequest bridges an executor-owned HTTP request through the host HTTP client.
func (e *Executor) HttpRequest(ctx context.Context, req pluginapi.ExecutorHTTPRequest) (pluginapi.ExecutorHTTPResponse, error) {
	if e.httpClient == nil {
		return pluginapi.ExecutorHTTPResponse{}, TransportError(errors.New("host http client is not configured"))
	}
	provRegion, ok := region.FromProvider(req.AuthProvider)
	if !ok || !provRegion.Valid() {
		return pluginapi.ExecutorHTTPResponse{}, modelNotFoundErr("unknown auth provider")
	}
	cred, handled, err := authstore.Parse(req.StorageJSON, req.AuthProvider)
	if err != nil || !handled {
		return pluginapi.ExecutorHTTPResponse{}, &pluginabi.Error{
			Code:             "authentication_error",
			Message:          "missing or invalid WorkBuddy credential",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}
	if cred.RegionEnum() != provRegion {
		return pluginapi.ExecutorHTTPResponse{}, modelNotFoundErr("credential region does not match auth provider")
	}
	ep := e.cfg().Endpoints(provRegion)
	if !urlAllowedForEndpoints(req.URL, ep.ChatBase, ep.BillingBase) {
		return pluginapi.ExecutorHTTPResponse{}, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "request URL is outside the credential region's allowed endpoints",
			HTTPStatus: http.StatusForbidden,
		}
	}

	headers := req.Headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	attachAuthHeaders(headers, cred)

	httpReq := pluginapi.HTTPRequest{
		Method:  req.Method,
		URL:     req.URL,
		Headers: headers,
		Body:    req.Body,
	}
	resp, err := e.httpClient.HTTPDo(ctx, httpReq)
	if err != nil {
		return pluginapi.ExecutorHTTPResponse{}, TransportError(err)
	}
	return pluginapi.ExecutorHTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    resp.Headers,
		Body:       resp.Body,
	}, nil
}

func attachAuthHeaders(h http.Header, cred authstore.Credential) {
	if strings.TrimSpace(h.Get("Authorization")) == "" && strings.TrimSpace(cred.AccessToken) != "" {
		h.Set("Authorization", "Bearer "+cred.AccessToken)
	}
	if strings.TrimSpace(h.Get("X-User-Id")) == "" && strings.TrimSpace(cred.UID) != "" {
		h.Set("X-User-Id", cred.UID)
	}
	reg := cred.RegionEnum()
	if reg == region.RegionGlobal {
		if strings.TrimSpace(h.Get("X-Domain")) == "" {
			h.Set("X-Domain", "www.workbuddy.ai")
		}
		if strings.TrimSpace(h.Get("X-No-Enterprise-Id")) == "" && strings.TrimSpace(h.Get("X-Enterprise-Id")) == "" {
			h.Set("X-No-Enterprise-Id", "1")
		}
	} else if strings.TrimSpace(cred.EnterpriseID) != "" && strings.TrimSpace(h.Get("X-Enterprise-Id")) == "" {
		h.Set("X-Enterprise-Id", cred.EnterpriseID)
	}
}

func urlAllowedForEndpoints(rawURL string, bases ...string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if strings.TrimSpace(u.Host) == "" {
		return false
	}
	targetHost, targetPort := normalizedURLHost(u)
	if targetHost == "" {
		return false
	}
	for _, base := range bases {
		base = strings.TrimSpace(base)
		if base == "" {
			continue
		}
		bu, err := url.Parse(base)
		if err != nil {
			continue
		}
		if strings.ToLower(bu.Scheme) != scheme {
			continue
		}
		baseHost, basePort := normalizedURLHost(bu)
		if baseHost != "" && baseHost == targetHost && basePort == targetPort {
			return true
		}
	}
	return false
}

func normalizedURLHost(u *url.URL) (string, string) {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return host, port
}

// Drain waits for active async stream goroutines to finish, bounded by ctx.
func (e *Executor) Drain(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	ch := e.idleCh
	e.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown cancels lifecycle-tracked stream goroutines and waits for them.
func (e *Executor) Shutdown(ctx context.Context) error {
	e.mu.Lock()
	e.closing = true
	upstreams := make([]*hostclient.HTTPStream, 0, len(e.activeUpstreams))
	for u := range e.activeUpstreams {
		upstreams = append(upstreams, u)
	}
	e.shutdownOnce.Do(func() {
		if e.lifecycleEnd != nil {
			e.lifecycleEnd()
		}
	})
	e.mu.Unlock()
	for _, u := range upstreams {
		_ = u.Close()
	}
	return e.Drain(ctx)
}
