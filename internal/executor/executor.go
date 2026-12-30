package executor

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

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

// profileModelResolver optionally narrows model resolution to a specific CN profile.
type profileModelResolver interface {
	ResolveForRegionAndProfile(reg region.Region, cnProfile, requestedModel string) (ModelResolution, error)
}

// SessionProbeResult summarizes the read-only GET /v2/plugin/auth/sessions/status
// probe outcome used to disambiguate large-payload TCP resets from revocations.
type SessionProbeResult struct {
	Active         bool
	Revoked        bool
	TokenRejected  bool
	HTTPStatus     int
	UpstreamCode   string
	Classification authstore.Auth401Classification
}

// SessionStatusProbe performs a read-only CN desktop session status check.
type SessionStatusProbe interface {
	ProbeSessionStatus(ctx context.Context, cred authstore.Credential) (SessionProbeResult, error)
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

	observerMu      sync.RWMutex
	quotaErrFunc    func(authIndex string)
	authErrFunc     func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time)
	revocationCheck func(cred authstore.Credential) bool
	sessionProbe    SessionStatusProbe

	guardMu     sync.RWMutex
	rateLimiter *CNRateLimiter
	breaker     *CNRevocationBreaker
}

// SetQuotaErrorObserver registers a callback invoked whenever an upstream call
// classifies a credential-wide quota exhaustion (ErrorCodeCredentialQuota).
func (e *Executor) SetQuotaErrorObserver(fn func(authIndex string)) {
	if e == nil {
		return
	}
	e.observerMu.Lock()
	e.quotaErrFunc = fn
	e.observerMu.Unlock()
}

// SetAuthErrorObserver registers a callback invoked whenever an upstream HTTP 401
// classifies as Auth401SessionRevoked or Auth401TokenRejected. Bare gateway HTML
// 401s (Auth401GatewayHTML) never trigger this observer.
func (e *Executor) SetAuthErrorObserver(fn func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time)) {
	if e == nil {
		return
	}
	e.observerMu.Lock()
	e.authErrFunc = fn
	e.observerMu.Unlock()
}

// SetRevocationChecker registers a fast read-only check used before any upstream
// HTTP call to short-circuit credentials whose session is already confirmed revoked.
func (e *Executor) SetRevocationChecker(fn func(cred authstore.Credential) bool) {
	if e == nil {
		return
	}
	e.observerMu.Lock()
	e.revocationCheck = fn
	e.observerMu.Unlock()
}

// SetSessionStatusProbe registers a read-only CN desktop session status probe
// used when a large payload triggers an upstream TCP RST/EOF.
func (e *Executor) SetSessionStatusProbe(p SessionStatusProbe) {
	if e == nil {
		return
	}
	e.observerMu.Lock()
	e.sessionProbe = p
	e.observerMu.Unlock()
}

func (e *Executor) getSessionStatusProbe() SessionStatusProbe {
	if e == nil {
		return nil
	}
	e.observerMu.RLock()
	p := e.sessionProbe
	e.observerMu.RUnlock()
	return p
}

func (e *Executor) isSessionRevoked(cred authstore.Credential) bool {
	if cred.IsRevokedForCurrentRT() {
		return true
	}
	if e == nil {
		return false
	}
	e.observerMu.RLock()
	fn := e.revocationCheck
	e.observerMu.RUnlock()
	return fn != nil && fn(cred)
}

func (e *Executor) observeQuotaError(authIndex string) {
	if e == nil {
		return
	}
	e.observerMu.RLock()
	fn := e.quotaErrFunc
	e.observerMu.RUnlock()
	if fn != nil {
		fn(authIndex)
	}
}

func (e *Executor) observeAuth401Classified(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, status int) {
	if e == nil {
		return
	}
	if cls.Kind != authstore.Auth401SessionRevoked && cls.Kind != authstore.Auth401TokenRejected {
		return
	}
	observedAt := nowFn()
	if cls.Kind == authstore.Auth401SessionRevoked {
		if b := e.Breaker(); b != nil {
			b.RecordRevocation(cred.RegionEnum(), cred.UID)
		}
	}
	e.observerMu.RLock()
	fn := e.authErrFunc
	e.observerMu.RUnlock()
	if fn != nil {
		fn(ctx, authID, cred, cls, status, observedAt)
	}
}

func (e *Executor) observeAuth401(ctx context.Context, authID string, cred authstore.Credential, status int, headers http.Header, body []byte, eErr *pluginabi.Error) {
	if e == nil || eErr == nil || eErr.HTTPStatus != http.StatusUnauthorized {
		return
	}
	cls := authstore.ClassifyAuth401(status, headers, body, "")
	e.observeAuth401Classified(ctx, authID, cred, cls, status)
}

func (e *Executor) observeStreamTerminalAuth(ctx context.Context, authID string, cred authstore.Credential, abiErr *pluginabi.Error) {
	if e == nil || abiErr == nil || abiErr.Code != ErrorCodeTerminalUnauthorized {
		return
	}
	cls := authstore.Auth401Classification{
		Kind:         authstore.Auth401SessionRevoked,
		Challenge:    authstore.ChallengeNone,
		UpstreamCode: "12153",
	}
	e.observeAuth401Classified(ctx, authID, cred, cls, http.StatusUnauthorized)
}

// Pre-first-byte transport retry policy (package vars so tests can shrink them).
var (
	transportRetryMaxAttempts = 3
	transportRetryBudget      = 6 * time.Second
	transportRetryBaseBackoff = 150 * time.Millisecond
	transportRetryJitter      = 50 * time.Millisecond
)

const (
	largePayloadWireThreshold = 1572864 // 1.5 MiB compressed/wire payload
	largePayloadRawThreshold  = 2097152 // 2 MiB uncompressed prepared payload
	largePayloadProbeTimeout  = 5 * time.Second
)

func isLargePayload(preparedLen, wireLen int) bool {
	return wireLen >= largePayloadWireThreshold || preparedLen >= largePayloadRawThreshold
}

// retryTransport runs fn with a bounded retry strictly on transport errors
// before any HTTP response is received. Once fn returns a response (nil error)
// it is never retried. When stopRetry returns true for an error (for example
// large-payload TCP RST), retries stop immediately after the first attempt.
func retryTransport[T any](ctx context.Context, stopRetry func(error) bool, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := nowFn().Add(transportRetryBudget)
	maxAttempts := transportRetryMaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastErr error
	for attempt := range maxAttempts {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		resp, err := fn(ctx)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if stopRetry != nil && stopRetry(err) {
			break
		}
		if attempt == maxAttempts-1 || ctx.Err() != nil {
			break
		}
		remaining := deadline.Sub(nowFn())
		if remaining <= 0 {
			break
		}
		backoff := transportRetryBaseBackoff << uint(attempt)
		if transportRetryJitter > 0 {
			backoff += time.Duration(nowFn().UnixNano() % int64(transportRetryJitter))
		}
		if backoff > remaining {
			backoff = remaining
		}
		if backoff < 0 {
			backoff = 0
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return zero, ctx.Err()
		case <-timer.C:
		}
	}
	return zero, lastErr
}

// doHTTPWithRetry executes HTTPDo with pre-first-byte transport retries, stopping
// immediately after attempt 1 when a large payload hits a TCP RST / EOF.
func (e *Executor) doHTTPWithRetry(ctx context.Context, hreq pluginapi.HTTPRequest, preparedLen int) (pluginapi.HTTPResponse, error) {
	large := isLargePayload(preparedLen, len(hreq.Body))
	stop := func(err error) bool {
		return large && isLargePayloadResetError(err)
	}
	return retryTransport(ctx, stop, func(c context.Context) (pluginapi.HTTPResponse, error) {
		return e.httpClient.HTTPDo(c, hreq)
	})
}

// doStreamWithRetry executes HTTPDoStream with pre-first-byte transport retries,
// stopping immediately after attempt 1 when a large payload hits a TCP RST / EOF.
func (e *Executor) doStreamWithRetry(ctx context.Context, hreq pluginapi.HTTPRequest, preparedLen int) (*hostclient.HTTPStream, error) {
	large := isLargePayload(preparedLen, len(hreq.Body))
	stop := func(err error) bool {
		return large && isLargePayloadResetError(err)
	}
	return retryTransport(ctx, stop, func(c context.Context) (*hostclient.HTTPStream, error) {
		return e.httpClient.HTTPDoStream(c, hreq)
	})
}

func (e *Executor) handleTransportError(
	ctx context.Context,
	authID string,
	reg region.Region,
	cred authstore.Credential,
	preparedLen int,
	wireLen int,
	err error,
) *pluginabi.Error {
	if ctx != nil && ctx.Err() != nil {
		return TransportError(ctx.Err())
	}
	if !isLargePayload(preparedLen, wireLen) || !isLargePayloadResetError(err) {
		return TransportError(err)
	}
	if reg == region.RegionCN && cred.EffectiveCNProfile() == region.CNProfileDesktop {
		if probe := e.getSessionStatusProbe(); probe != nil {
			baseCtx := ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			probeCtx, cancel := context.WithTimeout(baseCtx, largePayloadProbeTimeout)
			defer cancel()
			res, probeErr := probe.ProbeSessionStatus(probeCtx, cred)
			// 1. Confirmed session revocation (e.g. 12153).
			if res.Revoked || res.Classification.Kind == authstore.Auth401SessionRevoked {
				cls := res.Classification
				cls.Kind = authstore.Auth401SessionRevoked
				if cls.UpstreamCode == "" {
					cls.UpstreamCode = res.UpstreamCode
				}
				if cls.UpstreamCode == "" {
					cls.UpstreamCode = "12153"
				}
				status := res.HTTPStatus
				if status == 0 {
					status = http.StatusUnauthorized
				}
				e.observeAuth401Classified(baseCtx, authID, cred, cls, status)
				return &pluginabi.Error{
					Code:             ErrorCodeTerminalUnauthorized,
					Message:          "workbuddy session revoked; re-login required",
					HTTPStatus:       http.StatusUnauthorized,
					CredentialScoped: true,
				}
			}
			// 2. Confirmed active session -> definite 413 payload limit reset.
			if probeErr == nil && res.Active {
				return LargePayloadResetError()
			}
			// 3. Non-confirmed 401 (e.g. expired AT) -> credential-scoped 401 so host can refresh.
			if res.TokenRejected || res.Classification.Kind == authstore.Auth401TokenRejected {
				return &pluginabi.Error{
					Code:             "authentication_error",
					Message:          "workbuddy access token rejected",
					HTTPStatus:       http.StatusUnauthorized,
					CredentialScoped: true,
				}
			}
		}
	}
	// 4. Unknown / probe error (404, 5xx, timeout, non-desktop, or nil prober):
	// return request_scoped with HTTP 502 so CPA does not failover/replay the
	// large payload onto another credential and we do not falsely claim a definite 413.
	return &pluginabi.Error{
		Code:             pluginabi.ErrorCodeRequestScoped,
		Message:          "upstream connection reset on large request (session status unknown)",
		HTTPStatus:       http.StatusBadGateway,
		Retryable:        false,
		CredentialScoped: false,
	}
}

// observeQuotaClassified notifies the quota observer when an upstream
// classification marks credential-wide quota/exhaustion.
func (e *Executor) observeQuotaClassified(authIndex string, eErr *pluginabi.Error) {
	if eErr == nil {
		return
	}
	if eErr.Code == pluginabi.ErrorCodeCredentialQuota {
		e.observeQuotaError(authIndex)
	}
}

// New constructs a ProviderExecutor backed by the given host clients.
func New(httpClient hostclient.HTTPClient, streamBridge hostclient.StreamBridge, resolver ModelResolver, logger hostclient.Logger, cfgFn func() config.Config) *Executor {
	if cfgFn == nil {
		cfgFn = config.Default
	}
	initialCfg := cfgFn()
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
		rateLimiter:     NewCNRateLimiter(initialCfg.CNMaxRPM, initialCfg.CNRateLimitMaxWaitSeconds),
		breaker:         NewCNRevocationBreaker(CNBreakerConfigFromConfig(initialCfg)),
	}
}

// Reconfigure applies updated runtime config to the CN rate limiter and circuit breaker.
func (e *Executor) Reconfigure(cfg config.Config) {
	if e == nil {
		return
	}
	if rl := e.RateLimiter(); rl != nil {
		rl.Reconfigure(cfg.CNMaxRPM, cfg.CNRateLimitMaxWaitSeconds)
	}
	if b := e.Breaker(); b != nil {
		b.Reconfigure(CNBreakerConfigFromConfig(cfg))
	}
}

// RateLimiter returns the executor's CN per-account soft rate limiter.
func (e *Executor) RateLimiter() *CNRateLimiter {
	if e == nil {
		return nil
	}
	e.guardMu.RLock()
	rl := e.rateLimiter
	e.guardMu.RUnlock()
	return rl
}

// SetRateLimiter replaces the executor's CN rate limiter (primarily for tests).
func (e *Executor) SetRateLimiter(rl *CNRateLimiter) {
	if e == nil {
		return
	}
	e.guardMu.Lock()
	e.rateLimiter = rl
	e.guardMu.Unlock()
}

// Breaker returns the executor's CN cascading revocation circuit breaker.
func (e *Executor) Breaker() *CNRevocationBreaker {
	if e == nil {
		return nil
	}
	e.guardMu.RLock()
	b := e.breaker
	e.guardMu.RUnlock()
	return b
}

// SetBreaker replaces the executor's CN revocation circuit breaker.
func (e *Executor) SetBreaker(b *CNRevocationBreaker) {
	if e == nil {
		return
	}
	e.guardMu.Lock()
	e.breaker = b
	e.guardMu.Unlock()
}

func (e *Executor) checkCNBreaker(reg region.Region, cfg config.Config) *pluginabi.Error {
	if e == nil || reg != region.RegionCN {
		return nil
	}
	b := e.Breaker()
	if b == nil {
		return nil
	}
	b.Reconfigure(CNBreakerConfigFromConfig(cfg))
	return b.Check(reg)
}

func (e *Executor) waitCNRateLimit(ctx context.Context, reg region.Region, cred authstore.Credential, authID string, cfg config.Config) error {
	if e == nil || reg != region.RegionCN {
		return nil
	}
	rl := e.RateLimiter()
	if rl == nil {
		return nil
	}
	rl.Reconfigure(cfg.CNMaxRPM, cfg.CNRateLimitMaxWaitSeconds)
	uid := strings.TrimSpace(cred.UID)
	if uid == "" {
		uid = strings.TrimSpace(authID)
	}
	return rl.Wait(ctx, reg, uid)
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
	if cred.IsRevokedForCurrentRT() || e.isSessionRevoked(cred) {
		return "", authstore.Credential{}, ModelResolution{}, &pluginabi.Error{
			Code:             ErrorCodeTerminalUnauthorized,
			Message:          "workbuddy session revoked; re-login required",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}
	if e.resolver == nil {
		return "", authstore.Credential{}, ModelResolution{}, modelNotFoundErr("model resolver unavailable")
	}
	var resolved ModelResolution
	if pr, ok := e.resolver.(profileModelResolver); ok {
		resolved, err = pr.ResolveForRegionAndProfile(provRegion, cred.EffectiveCNProfile(), req.Model)
	} else {
		resolved, err = e.resolver.ResolveForRegion(provRegion, req.Model)
	}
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

func gzipCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (e *Executor) buildRequest(reg region.Region, cred authstore.Credential, prepared []byte, conversationID string, path string) pluginapi.HTTPRequest {
	cfg := e.cfg()
	cnProfile := cred.EffectiveCNProfile()
	isCNDesktop := reg == region.RegionCN && cnProfile == region.CNProfileDesktop
	if isCNDesktop {
		cred.EnsureDeviceID(cfg.CNDeviceName)
	}
	ep := cfg.EndpointsForProfile(reg, cnProfile)
	opts := cfg.HeaderOptions()
	acct := cred.AccountContext()
	headers := region.ChatHeaders(reg, ep, opts, acct, conversationID)
	targetURL := strings.TrimRight(ep.ChatBase, "/") + path

	wireBody := prepared
	if isCNDesktop && cfg.RequestGzipThresholdBytes > 0 && len(prepared) >= cfg.RequestGzipThresholdBytes {
		if compressed, err := gzipCompress(prepared); err == nil {
			wireBody = compressed
			headers.Set("Content-Encoding", "gzip")
		}
	}

	var wireProfile *pluginapi.HTTPWireProfile
	if isCNDesktop && cfg.CNWireProfileEnabled {
		wireProfile = region.DesktopWireProfile()
	}

	return pluginapi.HTTPRequest{
		Method:      http.MethodPost,
		URL:         targetURL,
		Headers:     headers,
		Body:        wireBody,
		WireProfile: wireProfile,
	}
}

func (e *Executor) logAuth401(ctx context.Context, status int, headers http.Header, body []byte, reqURL string, reg region.Region, cred authstore.Credential, eErr *pluginabi.Error) {
	if e == nil || e.logger == nil || eErr == nil || eErr.HTTPStatus != http.StatusUnauthorized {
		return
	}
	cls := authstore.ClassifyAuth401(status, headers, body, "")
	if cls.Kind == authstore.Auth401None {
		return
	}
	e.logger.Log(ctx, "warn", "workbuddy executor upstream auth rejected", authstore.Auth401DiagnosticFields(
		status,
		cls,
		len(body),
		reqURL,
		reg,
		cred.EffectiveCNProfile(),
		cred.UID,
		cred.RefreshToken,
		cred.AccessToken,
	))
}

const (
	convCanonicalSessionNamespace = "wb2a:conv:canonical_session:v1"
	convMessageSeedNamespace      = "wb2a:conv:messages:v1"
)

func extractCanonicalSessionID(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	raw, ok := meta["canonical_session_id"]
	if !ok || raw == nil {
		return ""
	}
	if s, ok := raw.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func conversationIDFor(req pluginapi.ExecutorRequest, bodyConv string, msgSeed conversationMessageSeed, _ region.Region, cred authstore.Credential) string {
	// 1. Explicit body.metadata.{conversation_id,conversationId,session_id,sessionId}
	//    or body.{conversation_id,conversationId}.
	if id := strings.TrimSpace(bodyConv); id != "" {
		return id
	}
	// 2. Inbound request header X-Conversation-ID / X-Conversation-Id / Conversation-Id / X-Session-ID.
	if id := ExtractConversationIDFromHeaders(req.Headers); id != "" {
		return id
	}
	acctID := strings.TrimSpace(cred.UID)
	if acctID == "" {
		acctID = strings.TrimSpace(req.AuthID)
	}
	// 3. CPA host req.Metadata["canonical_session_id"] mapped via deterministic UUIDv5.
	if canonical := extractCanonicalSessionID(req.Metadata); canonical != "" {
		return region.DeterministicUUIDv5(convCanonicalSessionNamespace, acctID, canonical)
	}
	// 4. Deterministic SHA-256 UUIDv5 derived from account identity + first system text + first user text.
	if msgSeed.HasText() {
		return region.DeterministicUUIDv5(convMessageSeedNamespace, acctID, msgSeed.FirstSystem, msgSeed.FirstUser)
	}
	// 5. Random UUIDv4 fallback ONLY when messages contain no extractable text.
	return region.NewUUIDv4()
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
	if berr := e.checkCNBreaker(reg, cfg); berr != nil {
		return pluginapi.ExecutorResponse{}, berr
	}
	prepared, bodyConv, msgSeed, perr := prepareRequestWithSeed(req.Payload, reg, cred.EffectiveCNProfile(), resolved, cfg)
	if perr != nil {
		return pluginapi.ExecutorResponse{}, perr
	}
	conversationID := conversationIDFor(req, bodyConv, msgSeed, reg, cred)
	if rlErr := e.waitCNRateLimit(ctx, reg, cred, req.AuthID, cfg); rlErr != nil {
		return pluginapi.ExecutorResponse{}, rlErr
	}
	// Re-check breaker and revocation after rate-limit wait so a request queued
	// in the limiter aborts without sending upstream HTTP if the breaker opened
	// or the credential was revoked while waiting.
	if berr := e.checkCNBreaker(reg, e.cfg()); berr != nil {
		return pluginapi.ExecutorResponse{}, berr
	}
	if cred.IsRevokedForCurrentRT() || e.isSessionRevoked(cred) {
		return pluginapi.ExecutorResponse{}, &pluginabi.Error{
			Code:             ErrorCodeTerminalUnauthorized,
			Message:          "workbuddy session revoked; re-login required",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}

	paths := region.ChatPathsForProfile(reg, cred.EffectiveCNProfile())
	var (
		status  int
		headers http.Header
		body    []byte
		lastURL string
	)
	for i, path := range paths {
		hreq := e.buildRequest(reg, cred, prepared, conversationID, path)
		lastURL = hreq.URL
		resp, err := e.doHTTPWithRetry(ctx, hreq, len(prepared))
		if err != nil {
			return pluginapi.ExecutorResponse{}, e.handleTransportError(ctx, req.AuthID, reg, cred, len(prepared), len(hreq.Body), err)
		}
		status, headers, body = resp.StatusCode, resp.Headers, resp.Body
		if status >= 200 && status < 300 {
			break
		}
		eErr, isChannelCheck := ClassifyHTTPError(status, headers, body)
		if isChannelCheck && i < len(paths)-1 {
			continue
		}
		e.logAuth401(ctx, status, headers, body, hreq.URL, reg, cred, eErr)
		e.observeAuth401(ctx, req.AuthID, cred, status, headers, body, eErr)
		e.observeQuotaClassified(req.AuthID, eErr)
		return pluginapi.ExecutorResponse{}, eErr
	}

	if status < 200 || status >= 300 {
		eErr, _ := ClassifyHTTPError(status, headers, body)
		e.logAuth401(ctx, status, headers, body, lastURL, reg, cred, eErr)
		e.observeAuth401(ctx, req.AuthID, cred, status, headers, body, eErr)
		e.observeQuotaClassified(req.AuthID, eErr)
		return pluginapi.ExecutorResponse{}, eErr
	}

	externalModel := resolved.ExternalID
	if externalModel == "" {
		externalModel = req.Model
	}
	payload, measurements, err := AggregateSSE(body, externalModel, cfg.ReasoningAsContent)
	if err != nil {
		if abiErr, ok := err.(*pluginabi.Error); ok {
			e.observeStreamTerminalAuth(ctx, req.AuthID, cred, abiErr)
			// In-stream 14018 / quota error envelopes on HTTP 200 must also notify
			// the quota observer so reset_cooldown recovery is triggered.
			e.observeQuotaClassified(req.AuthID, abiErr)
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
	if berr := e.checkCNBreaker(reg, cfg); berr != nil {
		return StreamStartResult{}, berr
	}
	prepared, bodyConv, msgSeed, perr := prepareRequestWithSeed(req.Payload, reg, cred.EffectiveCNProfile(), resolved, cfg)
	if perr != nil {
		return StreamStartResult{}, perr
	}
	conversationID := conversationIDFor(req, bodyConv, msgSeed, reg, cred)
	if rlErr := e.waitCNRateLimit(ctx, reg, cred, req.AuthID, cfg); rlErr != nil {
		return StreamStartResult{}, rlErr
	}
	// Re-check breaker and revocation after rate-limit wait so a request queued
	// in the limiter aborts without sending upstream HTTP if the breaker opened
	// or the credential was revoked while waiting.
	if berr := e.checkCNBreaker(reg, e.cfg()); berr != nil {
		return StreamStartResult{}, berr
	}
	if cred.IsRevokedForCurrentRT() || e.isSessionRevoked(cred) {
		return StreamStartResult{}, &pluginabi.Error{
			Code:             ErrorCodeTerminalUnauthorized,
			Message:          "workbuddy session revoked; re-login required",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}

	paths := region.ChatPathsForProfile(reg, cred.EffectiveCNProfile())
	var upstream *hostclient.HTTPStream
	for i, path := range paths {
		hreq := e.buildRequest(reg, cred, prepared, conversationID, path)
		stream, err := e.doStreamWithRetry(ctx, hreq, len(prepared))
		if err != nil {
			return StreamStartResult{}, e.handleTransportError(ctx, req.AuthID, reg, cred, len(prepared), len(hreq.Body), err)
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
		e.logAuth401(ctx, stream.StatusCode, stream.Headers, errBody, hreq.URL, reg, cred, eErr)
		e.observeAuth401(ctx, req.AuthID, cred, stream.StatusCode, stream.Headers, errBody, eErr)
		e.observeQuotaClassified(req.AuthID, eErr)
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
			e.observeStreamTerminalAuth(ctx, req.AuthID, cred, derr)
			e.observeQuotaClassified(req.AuthID, derr)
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
		e.pumpStream(lctx, upstream, normalizer, streamID, req.AuthID, cred)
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

func (e *Executor) pumpStream(ctx context.Context, upstream *hostclient.HTTPStream, normalizer *StreamNormalizer, streamID, authID string, cred authstore.Credential) {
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
	e.observeStreamTerminalAuth(ctx, authID, cred, finalErr)
	// In-stream quota exhaustion (HTTP 200 SSE carrying a 14018 error frame)
	// must notify the quota observer so reset_cooldown recovery is triggered.
	e.observeQuotaClassified(authID, finalErr)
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
	ep := e.cfg().EndpointsForProfile(provRegion, cred.EffectiveCNProfile())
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
