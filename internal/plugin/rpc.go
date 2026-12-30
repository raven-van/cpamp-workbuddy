// Package plugin implements the CPA v8 native plugin RPC router and runtime
// lifecycle orchestrator for the WorkBuddy dual-region plugin.
package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/executor"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/management"
	"github.com/raven-van/cpamp-workbuddy/internal/models"
	"github.com/raven-van/cpamp-workbuddy/internal/oauth"
	"github.com/raven-van/cpamp-workbuddy/internal/quota"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
	"github.com/raven-van/cpamp-workbuddy/internal/scheduler"
)

// Version is the plugin semantic version (overridable via -ldflags -X).
var Version = "0.1.0"

const (
	pluginName   = "cpamp-workbuddy"
	pluginAuthor = "raven-van"
	pluginRepo   = "https://github.com/raven-van/cpamp-workbuddy"

	quiesceTimeout  = 15 * time.Second
	shutdownTimeout = 15 * time.Second
)

// Wire structs matching CLIProxyAPI v8 internal/pluginhost/rpc_schema.go.

type rpcLifecycleRequest struct {
	ConfigYAML         []byte `json:"config_yaml"`
	SchemaVersion      uint32 `json:"schema_version"`
	MultiAuthProviders bool   `json:"multi_auth_providers,omitempty"`
}

type rpcRegistration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  rpcCapabilities    `json:"capabilities"`
}

type rpcCapabilities struct {
	ModelProvider         bool                         `json:"model_provider"`
	AuthProvider          bool                         `json:"auth_provider"`
	Executor              bool                         `json:"executor"`
	ExecutorModelScope    pluginapi.ExecutorModelScope `json:"executor_model_scope"`
	ExecutorAuthProviders []string                     `json:"executor_auth_providers,omitempty"`
	ExecutorInputFormats  []string                     `json:"executor_input_formats,omitempty"`
	ExecutorOutputFormats []string                     `json:"executor_output_formats,omitempty"`
	ManagementAPI         bool                         `json:"management_api"`
	QuotaProvider         bool                         `json:"quota_provider"`
}

type rpcAuthProviderEntry struct {
	Identifier string `json:"identifier"`
	Name       string `json:"name,omitempty"`
	Logo       string `json:"logo,omitempty"`
}

type rpcIdentifierResponse struct {
	Identifier          string                 `json:"identifier"`
	Identifiers         []string               `json:"identifiers,omitempty"`
	CredentialProviders []string               `json:"credential_providers,omitempty"`
	Entries             []rpcAuthProviderEntry `json:"entries,omitempty"`
}

type rpcExecutorStreamResponse struct {
	Headers           http.Header                     `json:"headers,omitempty"`
	Chunks            []pluginapi.ExecutorStreamChunk `json:"chunks,omitempty"`
	Attribution       *pluginapi.UsageAttribution     `json:"attribution,omitempty"`
	UsageMeasurements []pluginapi.UsageMeasurement    `json:"usage_measurements,omitempty"`
}

type rpcAuthLoginStartRequest struct {
	pluginapi.AuthLoginStartRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcAuthLoginPollRequest struct {
	pluginapi.AuthLoginPollRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcAuthRefreshRequest struct {
	pluginapi.AuthRefreshRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcAuthModelRequest struct {
	pluginapi.AuthModelRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcExecutorRequest struct {
	pluginapi.ExecutorRequest
	StreamID       string `json:"stream_id,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcExecutorHTTPRequest struct {
	pluginapi.ExecutorHTTPRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcManagementRequest struct {
	pluginapi.ManagementRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcManagementRegistrationResponse struct {
	Routes    []pluginapi.ManagementRoute `json:"routes,omitempty"`
	Resources []pluginapi.ResourceRoute   `json:"resources,omitempty"`
}

type rpcQuotaFetchRequest struct {
	pluginapi.QuotaFetchRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcQuotaResetRequest struct {
	pluginapi.QuotaResetRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcEmptyResponse struct{}

// Runtime owns all WorkBuddy plugin subsystems and handles CPA v8 RPC methods.
type Runtime struct {
	cfgMu sync.RWMutex
	cfg   config.Config

	host              *hostclient.Client
	reloginTracker    *authstore.ReloginTracker
	oauth             *oauth.Provider
	models            *models.Catalog
	executor          *executor.Executor
	quota             *quota.Provider
	scheduler         *scheduler.Scheduler
	management        *management.Handler
	hostSchemaVersion atomic.Uint32

	shutdownOnce sync.Once
}

// New constructs a fully wired Runtime connected to hostClient.
func New(hostClient *hostclient.Client) *Runtime {
	if hostClient == nil {
		hostClient = hostclient.New(nil)
	}
	rt := &Runtime{
		cfg:            config.Default(),
		host:           hostClient,
		reloginTracker: authstore.NewReloginTracker(),
	}
	cfgFn := rt.Config

	rt.oauth = oauth.New(hostClient, hostClient, cfgFn)
	rt.oauth.SetAuthHost(hostClient)
	rt.oauth.SetReloginTracker(rt.reloginTracker)
	rt.models = models.New(hostClient, hostClient, cfgFn)
	rt.executor = executor.New(hostClient, hostClient, modelResolverAdapter{catalog: rt.models}, hostClient, cfgFn)
	rt.quota = quota.New(hostClient, hostClient, cfgFn)
	rt.scheduler = scheduler.New(
		hostClient,
		hostClient,
		schedulerRefresherAdapter{oauth: rt.oauth},
		balanceFetcherAdapter{quota: rt.quota},
		hostClient,
		rt.cfg,
	)
	rt.scheduler.SetRefreshErrorClassifier(scheduler.RefreshErrorClassifierFunc(classifyOAuthRefreshError))
	rt.scheduler.SetCNRevocationBreaker(rt.executor.Breaker())
	rt.scheduler.SetReloginTracker(rt.reloginTracker)
	rt.scheduler.SetSessionLifecycleClient(sessionLifecycleAdapter{oauth: rt.oauth})
	rt.executor.SetSessionStatusProbe(sessionStatusProbeAdapter{oauth: rt.oauth})
	rt.oauth.SetRevocationObserver(func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time) {
		if cls.Kind == authstore.Auth401SessionRevoked && rt.executor != nil {
			if b := rt.executor.Breaker(); b != nil {
				b.RecordRevocation(cred.RegionEnum(), cred.UID)
			}
		}
		if rt.scheduler == nil {
			return
		}
		rt.scheduler.RecordExternalAuthFailureAsync(ctx, authID, cred, cls, httpStatus, observedAt)
	})
	rt.executor.SetRevocationChecker(func(cred authstore.Credential) bool {
		if rt.oauth != nil && rt.oauth.IsSessionRevoked(cred) {
			return true
		}
		if rt.scheduler != nil && rt.scheduler.IsSessionRevoked(cred) {
			return true
		}
		return false
	})
	rt.executor.SetAuthErrorObserver(func(ctx context.Context, authID string, cred authstore.Credential, cls authstore.Auth401Classification, httpStatus int, observedAt time.Time) {
		if cls.Kind == authstore.Auth401SessionRevoked && rt.oauth != nil {
			rt.oauth.MarkSessionRevoked(cred)
		}
		if rt.scheduler != nil {
			rt.scheduler.RecordExternalAuthFailureAsync(ctx, authID, cred, cls, httpStatus, observedAt)
		}
	})
	rt.executor.SetQuotaErrorObserver(func(authIndex string) {
		rt.scheduler.MarkQuotaExhausted(authIndex)
	})
	rt.quota.SetBalanceObserver(func(cred authstore.Credential, summary quota.BalanceSummary) {
		if rt.scheduler == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.scheduler.RecordBalanceAndRecover(ctx, cred, "", scheduler.BalanceSnapshot{
			Remaining:      summary.Remaining,
			Used:           summary.Used,
			Total:          summary.Total,
			ActivePackages: summary.ActivePackages,
			ExpiringSoon:   summary.ExpiringSoon,
			EarliestExpiry: earliestActiveExpiry(summary),
			Unlimited:      summary.Unlimited,
			FetchedAt:      summary.FetchedAt,
		})
	})
	rt.management = management.New(&managementBackendAdapter{rt: rt})

	return rt
}

// Config returns a snapshot of the active runtime configuration.
func (r *Runtime) Config() config.Config {
	r.cfgMu.RLock()
	cfg := r.cfg
	r.cfgMu.RUnlock()
	return cfg
}

// Scheduler returns the underlying background scheduler (primarily for tests).
func (r *Runtime) Scheduler() *scheduler.Scheduler {
	return r.scheduler
}

func (r *Runtime) observeHostAuthDir(dir string) {
	if r == nil || r.scheduler == nil {
		return
	}
	if trimmed := strings.TrimSpace(dir); trimmed != "" {
		r.scheduler.SetHostAuthDir(trimmed)
	}
}

// contextWithHostCancel derives a cancelable RPC context bound to callbackID
// and spawns a single watcher calling CPA v8.1.41's host.context.wait so client
// disconnects propagate immediately into blocking operations such as
// CNRateLimiter.Wait. Older hosts without host.context.wait exit cleanly.
func (r *Runtime) contextWithHostCancel(parent context.Context, callbackID string) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	callbackID = strings.TrimSpace(callbackID)
	base := hostclient.WithCallbackID(parent, callbackID)
	ctx, cancel := context.WithCancel(base)
	if callbackID == "" || r == nil || r.host == nil || r.host.ContextWaitUnsupported() {
		return ctx, cancel
	}
	go func() {
		for {
			if ctx.Err() != nil {
				return
			}
			resp, supported, err := r.host.ContextWait(ctx, callbackID, 0)
			if !supported || err != nil {
				return
			}
			if resp.Done {
				cancel()
				return
			}
			if !resp.TimedOut {
				return
			}
		}
	}()
	return ctx, cancel
}

// HandleCall dispatches a single CPA v8 RPC method and always returns a JSON pluginabi.Envelope.
// The second return value is non-nil only when an application error occurred (still encoded in the envelope).
func (r *Runtime) HandleCall(method string, rawRequest []byte) (respBytes []byte, callErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err := pluginabi.NewError("plugin_panic", fmt.Sprintf("plugin panic in %s: %v", method, recovered), http.StatusInternalServerError)
			respBytes = encodeErrorEnvelope(err)
			callErr = err
		}
	}()

	method = strings.TrimSpace(method)
	if method == "" {
		err := pluginabi.NewError("invalid_method", "method is required", http.StatusBadRequest)
		return encodeErrorEnvelope(err), err
	}

	result, err := r.dispatch(context.Background(), method, rawRequest)
	if err != nil {
		abiErr := toABIError(err)
		return encodeErrorEnvelope(abiErr), abiErr
	}

	rawResult, err := json.Marshal(result)
	if err != nil {
		abiErr := pluginabi.NewError("encode_error", fmt.Sprintf("marshal %s result: %v", method, err), http.StatusInternalServerError)
		return encodeErrorEnvelope(abiErr), abiErr
	}
	envBytes, err := json.Marshal(pluginabi.Envelope{
		OK:     true,
		Result: json.RawMessage(rawResult),
	})
	if err != nil {
		abiErr := pluginabi.NewError("encode_error", fmt.Sprintf("marshal %s envelope: %v", method, err), http.StatusInternalServerError)
		return encodeErrorEnvelope(abiErr), abiErr
	}
	return envBytes, nil
}

// Shutdown stops the background scheduler and drains active streams cleanly.
// Safe to call multiple times (idempotent).
func (r *Runtime) Shutdown() {
	if r == nil {
		return
	}
	r.shutdownOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if r.scheduler != nil {
			_ = r.scheduler.Shutdown(ctx)
		}
		if r.executor != nil {
			_ = r.executor.Shutdown(ctx)
		}
	})
}

func (r *Runtime) dispatch(ctx context.Context, method string, raw []byte) (any, error) {
	switch method {
	case pluginabi.MethodPluginRegister:
		return r.handleRegister(raw)
	case pluginabi.MethodPluginReconfigure:
		return r.handleReconfigure(raw)
	case pluginabi.MethodPluginQuiesce:
		return r.handleQuiesce()
	case pluginabi.MethodPluginShutdown:
		r.Shutdown()
		return rpcEmptyResponse{}, nil

	case pluginabi.MethodAuthIdentifier:
		return r.handleAuthIdentifier(), nil
	case pluginabi.MethodAuthParse:
		var req pluginapi.AuthParseRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.oauth.ParseAuth(ctx, req)
	case pluginabi.MethodAuthLoginStart:
		var req rpcAuthLoginStartRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.oauth.StartLogin(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.AuthLoginStartRequest)
	case pluginabi.MethodAuthLoginPoll:
		var req rpcAuthLoginPollRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.oauth.PollLogin(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.AuthLoginPollRequest)
	case pluginabi.MethodAuthRefresh:
		var req rpcAuthRefreshRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.oauth.RefreshAuth(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.AuthRefreshRequest)
	case pluginabi.MethodModelStatic:
		var req pluginapi.StaticModelRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.models.StaticModels(ctx, req)
	case pluginabi.MethodModelForAuth:
		var req rpcAuthModelRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.models.ModelsForAuth(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.AuthModelRequest)

	case pluginabi.MethodExecutorIdentifier:
		return rpcIdentifierResponse{Identifier: r.executor.Identifier()}, nil
	case pluginabi.MethodExecutorExecute:
		var req rpcExecutorRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		callCtx, cancel := r.contextWithHostCancel(ctx, req.HostCallbackID)
		defer cancel()
		return r.executor.Execute(callCtx, req.ExecutorRequest)
	case pluginabi.MethodExecutorExecuteStream:
		var req rpcExecutorRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		callCtx, cancel := r.contextWithHostCancel(ctx, req.HostCallbackID)
		defer cancel()
		res, err := r.executor.ExecuteStreamWithID(callCtx, req.ExecutorRequest, req.StreamID)
		if err != nil {
			return nil, err
		}
		// Ensure ExecutorStreamChunk.Err is never serialized over JSON; errors travel via host.stream.close.
		chunks := make([]pluginapi.ExecutorStreamChunk, 0, len(res.Chunks))
		for _, ch := range res.Chunks {
			chunks = append(chunks, pluginapi.ExecutorStreamChunk{
				Payload:           ch.Payload,
				UsageMeasurements: ch.UsageMeasurements,
			})
		}
		return rpcExecutorStreamResponse{
			Headers:           res.Headers,
			Chunks:            chunks,
			UsageMeasurements: res.UsageMeasurements,
		}, nil
	case pluginabi.MethodExecutorCountTokens:
		var req rpcExecutorRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		return r.executor.CountTokens(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.ExecutorRequest)
	case pluginabi.MethodExecutorHTTPRequest:
		var req rpcExecutorHTTPRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		return r.executor.HttpRequest(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.ExecutorHTTPRequest)

	case pluginabi.MethodQuotaIdentifier:
		return rpcIdentifierResponse{Identifier: r.quota.Identifier()}, nil
	case pluginabi.MethodQuotaDescribe:
		var req pluginapi.QuotaDescribeRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		return r.quota.DescribeQuota(ctx, req)
	case pluginabi.MethodQuotaFetch:
		var req rpcQuotaFetchRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.quota.FetchQuota(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.QuotaFetchRequest)
	case pluginabi.MethodQuotaReset:
		var req rpcQuotaResetRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		r.observeHostAuthDir(req.Host.AuthDir)
		return r.quota.ResetQuota(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.QuotaResetRequest)

	case pluginabi.MethodManagementRegister:
		var req pluginapi.ManagementRegistrationRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		resp, err := r.management.RegisterManagement(ctx, req)
		if err != nil {
			return nil, err
		}
		// Strip Handler interface fields before JSON marshaling so CPA's host unmarshals cleanly.
		routes := make([]pluginapi.ManagementRoute, len(resp.Routes))
		for i, rt := range resp.Routes {
			rt.Handler = nil
			routes[i] = rt
		}
		resources := make([]pluginapi.ResourceRoute, len(resp.Resources))
		for i, res := range resp.Resources {
			res.Handler = nil
			resources[i] = res
		}
		return rpcManagementRegistrationResponse{
			Routes:    routes,
			Resources: resources,
		}, nil
	case pluginabi.MethodManagementHandle:
		var req rpcManagementRequest
		if err := decodeRequest(raw, &req); err != nil {
			return nil, err
		}
		return r.management.HandleManagement(hostclient.WithCallbackID(ctx, req.HostCallbackID), req.ManagementRequest)

	default:
		return nil, pluginabi.NewError("unknown_method", "unknown method: "+method, http.StatusNotImplemented)
	}
}

func (r *Runtime) handleRegister(raw []byte) (rpcRegistration, error) {
	var req rpcLifecycleRequest
	if err := decodeRequest(raw, &req); err != nil {
		return rpcRegistration{}, err
	}
	cfg, err := config.Parse(req.ConfigYAML)
	if err != nil {
		return rpcRegistration{}, pluginabi.NewError("invalid_config", err.Error(), http.StatusBadRequest)
	}
	r.cfgMu.Lock()
	r.cfg = cfg
	r.cfgMu.Unlock()

	r.hostSchemaVersion.Store(req.SchemaVersion)
	if r.executor != nil {
		r.executor.Reconfigure(cfg)
	}
	if r.scheduler != nil {
		r.scheduler.Reconfigure(cfg)
		r.scheduler.Start()
	}
	return buildRegistration(req.SchemaVersion, r.logoResourcePath()), nil
}

func (r *Runtime) handleReconfigure(raw []byte) (rpcRegistration, error) {
	var req rpcLifecycleRequest
	if err := decodeRequest(raw, &req); err != nil {
		return rpcRegistration{}, err
	}
	cfg, err := config.Parse(req.ConfigYAML)
	if err != nil {
		return rpcRegistration{}, pluginabi.NewError("invalid_config", err.Error(), http.StatusBadRequest)
	}
	r.cfgMu.Lock()
	r.cfg = cfg
	r.cfgMu.Unlock()

	schemaVersion := req.SchemaVersion
	if schemaVersion > 0 {
		r.hostSchemaVersion.Store(schemaVersion)
	} else {
		schemaVersion = r.hostSchemaVersion.Load()
	}
	if r.models != nil {
		r.models.Invalidate()
	}
	if r.executor != nil {
		r.executor.Reconfigure(cfg)
	}
	if r.scheduler != nil {
		r.scheduler.Reconfigure(cfg)
	}
	return buildRegistration(schemaVersion, r.logoResourcePath()), nil
}

func (r *Runtime) handleQuiesce() (rpcEmptyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), quiesceTimeout)
	defer cancel()
	if r.scheduler != nil {
		if err := r.scheduler.Quiesce(ctx); err != nil {
			return rpcEmptyResponse{}, pluginabi.NewError("quiesce_failed", err.Error(), http.StatusInternalServerError)
		}
	}
	if r.executor != nil {
		if err := r.executor.Drain(ctx); err != nil {
			return rpcEmptyResponse{}, pluginabi.NewError("quiesce_failed", err.Error(), http.StatusInternalServerError)
		}
	}
	return rpcEmptyResponse{}, nil
}

func (r *Runtime) logoResourcePath() string {
	if r != nil && r.management != nil {
		if id := strings.TrimSpace(r.management.PluginID()); id != "" {
			return "/v0/resource/plugins/" + id + "/logo.svg"
		}
	}
	return management.LogoResourcePath
}

func (r *Runtime) handleAuthIdentifier() rpcIdentifierResponse {
	apiEntries := r.oauth.AuthEntries()
	logoPath := r.logoResourcePath()
	entries := make([]rpcAuthProviderEntry, 0, len(apiEntries))
	for _, e := range apiEntries {
		logo := e.Logo
		if logo == "" || logo == management.LogoResourcePath {
			logo = logoPath
		}
		entries = append(entries, rpcAuthProviderEntry{
			Identifier: e.Identifier,
			Name:       e.Name,
			Logo:       logo,
		})
	}
	return rpcIdentifierResponse{
		Identifier:          r.oauth.Identifier(),
		Identifiers:         r.oauth.Identifiers(),
		CredentialProviders: r.oauth.CredentialProviders(),
		Entries:             entries,
	}
}

func negotiateSchemaVersion(hostSchemaVersion uint32) uint32 {
	if hostSchemaVersion > 0 && hostSchemaVersion < pluginabi.SchemaVersion {
		return hostSchemaVersion
	}
	return pluginabi.SchemaVersion
}

func buildRegistration(hostSchemaVersion uint32, logoPath string) rpcRegistration {
	if strings.TrimSpace(logoPath) == "" {
		logoPath = management.LogoResourcePath
	}
	return rpcRegistration{
		SchemaVersion: negotiateSchemaVersion(hostSchemaVersion),
		Metadata: pluginapi.Metadata{
			Name:             pluginName,
			Version:          Version,
			Author:           pluginAuthor,
			GitHubRepository: pluginRepo,
			Logo:             logoPath,
			ConfigFields:     config.ConfigFields(),
		},
		Capabilities: rpcCapabilities{
			ModelProvider:         true,
			AuthProvider:          true,
			Executor:              true,
			ExecutorModelScope:    pluginapi.ExecutorModelScopeOAuth,
			ExecutorAuthProviders: []string{region.ProviderCN, region.ProviderGlobal},
			ExecutorInputFormats:  []string{"openai"},
			ExecutorOutputFormats: []string{"openai"},
			ManagementAPI:         true,
			QuotaProvider:         true,
		},
	}
}

func decodeRequest(raw []byte, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return pluginabi.NewError(pluginabi.ErrorCodeRequestScoped, fmt.Sprintf("decode request: %v", err), http.StatusBadRequest)
	}
	return nil
}

func toABIError(err error) *pluginabi.Error {
	if err == nil {
		return nil
	}
	var abiErr *pluginabi.Error
	if errors.As(err, &abiErr) && abiErr != nil {
		cp := *abiErr
		if strings.TrimSpace(cp.Code) == "" {
			cp.Code = "plugin_error"
		}
		if strings.TrimSpace(cp.Message) == "" {
			cp.Message = err.Error()
		}
		return &cp
	}
	status := http.StatusInternalServerError
	type statusCoder interface{ StatusCode() int }
	var sc statusCoder
	if errors.As(err, &sc) && sc != nil && sc.StatusCode() > 0 {
		status = sc.StatusCode()
	}
	return pluginabi.NewError("plugin_error", err.Error(), status)
}

func encodeErrorEnvelope(err *pluginabi.Error) []byte {
	raw, marshalErr := json.Marshal(pluginabi.Envelope{
		OK:    false,
		Error: err,
	})
	if marshalErr != nil {
		return []byte(`{"ok":false,"error":{"code":"encode_error","message":"failed to encode plugin error","http_status":500}}`)
	}
	return raw
}

// --- Narrow package adapters ---

type modelResolverAdapter struct {
	catalog *models.Catalog
}

func (a modelResolverAdapter) ResolveForRegion(reg region.Region, requestedModel string) (executor.ModelResolution, error) {
	return a.ResolveForRegionAndProfile(reg, "", requestedModel)
}

func (a modelResolverAdapter) ResolveForRegionAndProfile(reg region.Region, cnProfile, requestedModel string) (executor.ModelResolution, error) {
	resolved, err := a.catalog.ResolveForRegionAndProfile(reg, cnProfile, requestedModel)
	if err != nil {
		return executor.ModelResolution{}, err
	}
	return executor.ModelResolution{
		Region:            resolved.Region,
		ExternalID:        resolved.ExternalID,
		UpstreamID:        resolved.UpstreamID,
		SupportedEfforts:  resolved.SupportedEfforts,
		DefaultEffort:     resolved.DefaultEffort,
		OnlyReasoning:     resolved.OnlyReasoning,
		SupportsReasoning: resolved.SupportsReasoning,
	}, nil
}

type schedulerRefresherAdapter struct {
	oauth *oauth.Provider
}

func (a schedulerRefresherAdapter) RefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
	return a.oauth.RefreshCredential(oauth.WithSuppressRevocationObserver(ctx), cred)
}

func (a schedulerRefresherAdapter) ForceRefreshCredential(ctx context.Context, cred authstore.Credential) (authstore.Credential, error) {
	return a.oauth.ForceRefreshCredential(oauth.WithSuppressRevocationObserver(ctx), cred)
}

func (a schedulerRefresherAdapter) IsSessionRevoked(cred authstore.Credential) bool {
	return a.oauth.IsSessionRevoked(cred)
}

type sessionLifecycleAdapter struct {
	oauth *oauth.Provider
}

func (a sessionLifecycleAdapter) ReportSession(ctx context.Context, cred authstore.Credential) (scheduler.SessionLifecycleOutcome, error) {
	res, err := a.oauth.ReportSession(ctx, cred)
	return scheduler.SessionLifecycleOutcome{
		Active:         res.Active,
		Revoked:        res.Revoked,
		HTTPStatus:     res.HTTPStatus,
		UpstreamCode:   res.UpstreamCode,
		Classification: res.Classification,
	}, err
}

func (a sessionLifecycleAdapter) HeartbeatSession(ctx context.Context, cred authstore.Credential) (scheduler.SessionLifecycleOutcome, error) {
	res, err := a.oauth.HeartbeatSession(ctx, cred)
	return scheduler.SessionLifecycleOutcome{
		Active:         res.Active,
		Revoked:        res.Revoked,
		HTTPStatus:     res.HTTPStatus,
		UpstreamCode:   res.UpstreamCode,
		Classification: res.Classification,
	}, err
}

type sessionStatusProbeAdapter struct {
	oauth *oauth.Provider
}

func (a sessionStatusProbeAdapter) ProbeSessionStatus(ctx context.Context, cred authstore.Credential) (executor.SessionProbeResult, error) {
	res, err := a.oauth.ProbeSessionStatus(ctx, cred)
	return executor.SessionProbeResult{
		Active:         res.Active,
		Revoked:        res.Revoked,
		TokenRejected:  res.TokenRejected,
		HTTPStatus:     res.HTTPStatus,
		UpstreamCode:   res.UpstreamCode,
		Classification: res.Classification,
	}, err
}

type balanceFetcherAdapter struct {
	quota *quota.Provider
}

func (a balanceFetcherAdapter) FetchBalance(ctx context.Context, cred authstore.Credential) (scheduler.BalanceSnapshot, error) {
	// The scheduler records the snapshot itself with full account context
	// (key, auth_index, disabled), so suppress the quota observer here to avoid
	// a second observation with a detached context and empty file name.
	summary, err := a.quota.FetchBalance(quota.WithObserverSuppressed(ctx), cred)
	if err != nil {
		return scheduler.BalanceSnapshot{}, err
	}
	return scheduler.BalanceSnapshot{
		Remaining:      summary.Remaining,
		Used:           summary.Used,
		Total:          summary.Total,
		ActivePackages: summary.ActivePackages,
		ExpiringSoon:   summary.ExpiringSoon,
		EarliestExpiry: earliestActiveExpiry(summary),
		Unlimited:      summary.Unlimited,
		FetchedAt:      summary.FetchedAt,
	}, nil
}

// earliestActiveExpiry returns the earliest non-zero CycleEndTime among active
// packages (remaining credit or unlimited). Packages that already expired at
// FetchedAt are excluded, mirroring quota.isExpiringSoon. Zero time when none apply.
func earliestActiveExpiry(summary quota.BalanceSummary) time.Time {
	var earliest time.Time
	for _, pkg := range summary.Packages {
		if !(pkg.Remaining > 0 || pkg.Unlimited) {
			continue
		}
		if pkg.CycleEndTime.IsZero() {
			continue
		}
		if !summary.FetchedAt.IsZero() && pkg.CycleEndTime.Before(summary.FetchedAt) {
			continue
		}
		if earliest.IsZero() || pkg.CycleEndTime.Before(earliest) {
			earliest = pkg.CycleEndTime
		}
	}
	return earliest
}

func classifyOAuthRefreshError(err error) scheduler.RefreshErrorKind {
	if err == nil {
		return scheduler.RefreshErrorNone
	}
	var rl *oauth.RateLimitError
	if errors.As(err, &rl) {
		return scheduler.RefreshErrorRateLimit
	}
	if errors.Is(err, oauth.ErrRefreshUncertain) || errors.Is(err, oauth.ErrAuthRejected) {
		return scheduler.RefreshErrorOther
	}
	if errors.Is(err, oauth.ErrSessionDead) {
		return scheduler.RefreshErrorSessionDead
	}
	return scheduler.ClassifyRefreshError(err)
}

type managementBackendAdapter struct {
	rt *Runtime
}

func (b *managementBackendAdapter) Status(ctx context.Context) management.StatusView {
	cfg := b.rt.Config()
	accounts := b.rt.scheduler.Accounts(ctx)
	snap := b.rt.scheduler.Status()

	cnCount := snap.AccountCounts.CN
	globalCount := snap.AccountCounts.Global
	revokedCount := snap.SessionRevokedAccounts
	if len(accounts) > 0 {
		cnCount, globalCount, revokedCount = 0, 0, 0
		for _, a := range accounts {
			if a.Region == region.RegionGlobal {
				globalCount++
			} else {
				cnCount++
			}
			if a.SessionRevoked {
				revokedCount++
			}
		}
	}

	nextRuns := make(map[string]time.Time, len(snap.NextRuns))
	for k, t := range snap.NextRuns {
		nextRuns[string(k)] = t
	}
	lastRuns := make(map[string]*management.TaskHistoryItem, len(snap.LastRuns))
	for k, rec := range snap.LastRuns {
		item := convertRunRecord(rec)
		lastRuns[string(k)] = &item
	}

	var breakerView *management.CNBreakerStatusView
	if b.rt.executor != nil {
		if br := b.rt.executor.Breaker(); br != nil {
			bs := br.Snapshot()
			breakerView = &management.CNBreakerStatusView{
				Open:              bs.Open,
				TriggeredAccounts: bs.TriggeredAccounts,
				OpenedAt:          bs.OpenedAt,
				ResumeAt:          bs.ResumeAt,
				RemainingSeconds:  bs.RemainingSeconds,
			}
		}
	}

	return management.StatusView{
		PluginID:                b.rt.management.PluginID(),
		Version:                 Version,
		SchedulerRunning:        snap.Running,
		SchedulerEnabled:        cfg.SchedulerEnabled,
		ExperimentalEnabled:     cfg.ExperimentalActivityTasksEnabled,
		CNProfile:               cfg.CNProfile,
		KeepaliveEnabled:        cfg.KeepaliveEnabled,
		ProactiveRefreshEnabled: cfg.ProactiveRefreshEnabled,
		CNModelPrefix:           cfg.CNModelPrefix,
		GlobalModelPrefix:       cfg.GlobalModelPrefix,
		RandomDelayMinutes:      cfg.RandomDelayMinutes,
		AccountDelayMinSec:      cfg.AccountDelayMinSeconds,
		AccountDelayMaxSec:      cfg.AccountDelayMaxSeconds,
		AccountsCN:              cnCount,
		AccountsGlobal:          globalCount,
		SessionRevokedAccounts:  revokedCount,
		CNRevocationBreaker:     breakerView,
		NextRuns:                nextRuns,
		LastRuns:                lastRuns,
	}
}

func (b *managementBackendAdapter) ResetCNBreaker(_ context.Context) management.CNBreakerStatusView {
	if b.rt.executor == nil {
		return management.CNBreakerStatusView{}
	}
	br := b.rt.executor.Breaker()
	if br == nil {
		return management.CNBreakerStatusView{}
	}
	bs := br.Reset()
	return management.CNBreakerStatusView{
		Open:              bs.Open,
		TriggeredAccounts: bs.TriggeredAccounts,
		OpenedAt:          bs.OpenedAt,
		ResumeAt:          bs.ResumeAt,
		RemainingSeconds:  bs.RemainingSeconds,
	}
}

func (b *managementBackendAdapter) Accounts(ctx context.Context) []management.AccountView {
	b.rt.scheduler.WarmMissingBalances(ctx)
	snaps := b.rt.scheduler.Accounts(ctx)
	out := make([]management.AccountView, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, toManagementAccountView(s))
	}
	return out
}

func (b *managementBackendAdapter) SetAccountSkipTasks(ctx context.Context, authIndex string, skipTasks bool) (management.AccountView, error) {
	snap, err := b.rt.scheduler.SetAccountSkipTasks(ctx, authIndex, skipTasks)
	if err != nil {
		switch {
		case errors.Is(err, scheduler.ErrAccountNotFound):
			return management.AccountView{}, fmt.Errorf("%w: %v", management.ErrAccountNotFound, err)
		case errors.Is(err, scheduler.ErrAccountReadOnly):
			return management.AccountView{}, fmt.Errorf("%w: %v", management.ErrAccountReadOnly, err)
		case errors.Is(err, scheduler.ErrSchedulerStopped):
			return management.AccountView{}, fmt.Errorf("%w: %v", management.ErrSchedulerStopped, err)
		default:
			return management.AccountView{}, err
		}
	}
	return toManagementAccountView(snap), nil
}

func (b *managementBackendAdapter) TriggerAccountTask(ctx context.Context, authIndex string, task string) (management.TaskHistoryItem, error) {
	rec, err := b.rt.scheduler.TriggerAccountTask(ctx, authIndex, scheduler.TaskKind(strings.TrimSpace(task)))
	if err != nil {
		switch {
		case errors.Is(err, scheduler.ErrExperimentalDisabled):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrTaskForbidden, err)
		case errors.Is(err, scheduler.ErrTaskBusy):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrTaskBusy, err)
		case errors.Is(err, scheduler.ErrSchedulerStopped):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrSchedulerStopped, err)
		case errors.Is(err, scheduler.ErrUnknownTask):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrUnknownTask, err)
		case errors.Is(err, scheduler.ErrAccountNotFound):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrAccountNotFound, err)
		default:
			return management.TaskHistoryItem{}, err
		}
	}
	return convertRunRecord(rec), nil
}

var cstZone = time.FixedZone("CST", 8*60*60)

func toManagementAccountView(s scheduler.AccountSnapshot) management.AccountView {
	view := management.AccountView{
		AuthIndex:               s.AuthIndex,
		FileName:                s.FileName,
		Provider:                s.Provider,
		Region:                  string(s.Region),
		MaskedUID:               s.MaskedUID,
		Label:                   s.Label,
		Disabled:                s.Disabled,
		DisabledReason:          s.DisabledReason,
		DisabledBy:              s.DisabledBy,
		IsEnterprise:            s.IsEnterprise,
		CNProfile:               s.CNProfile,
		SessionRevoked:          s.SessionRevoked,
		SkipTasks:               s.SkipTasks,
		ExpiresAt:               s.ExpiresAt,
		LastRefreshAt:           s.LastRefreshAt,
		ConsecutiveAuthFailures: s.ConsecutiveAuthFailures,
	}
	if s.Balance != nil {
		rem := s.Balance.Remaining
		tot := s.Balance.Total
		view.CreditsRemaining = &rem
		view.CreditsTotal = &tot
		view.ActivePackages = s.Balance.ActivePackages
		view.ExpiringSoon = s.Balance.ExpiringSoon
		view.Unlimited = s.Balance.Unlimited
		if !s.Balance.FetchedAt.IsZero() {
			ts := s.Balance.FetchedAt
			view.BalanceUpdatedAt = &ts
		}
		if !s.Balance.EarliestExpiry.IsZero() {
			ts := s.Balance.EarliestExpiry
			view.EarliestExpiry = &ts
		}
	}
	if len(s.LastTaskAt) > 0 {
		view.LastTaskAt = make(map[string]time.Time, len(s.LastTaskAt))
		for k, v := range s.LastTaskAt {
			view.LastTaskAt[string(k)] = v
		}
	}
	if len(s.LastTaskStatus) > 0 {
		view.LastTaskStatus = make(map[string]string, len(s.LastTaskStatus))
		for k, v := range s.LastTaskStatus {
			view.LastTaskStatus[string(k)] = v
		}
	}
	if s.Region != region.RegionGlobal && s.Growth != nil {
		today := time.Now().In(cstZone).Format("2006-01-02")
		g := &management.AccountGrowthView{
			CheckedInDate:        s.Growth.CheckedInDate,
			CheckedInToday:       s.Growth.CheckedInDate == today,
			ActiveDate:           s.Growth.ActiveDate,
			ActiveToday:          s.Growth.ActiveDate != "" && s.Growth.ActiveDate == today,
			StreakDays:           s.Growth.StreakDays,
			MakeupCards:          s.Growth.MakeupCards,
			RewardSummary:        s.Growth.RewardSummary,
			TravelStatus:         s.Growth.TravelStatus,
			TravelReward:         s.Growth.TravelReward,
			TravelLocation:       s.Growth.TravelLocation,
			GrowthTasksClaimable: s.Growth.GrowthTasksClaimable,
			GrowthTasksTotal:     s.Growth.GrowthTasksTotal,
		}
		if !s.Growth.UpdatedAt.IsZero() {
			g.UpdatedAt = &s.Growth.UpdatedAt
		}
		view.Growth = g
	}
	return view
}

func (b *managementBackendAdapter) RefreshAccountGrowth(ctx context.Context, authIndex string) (management.AccountView, error) {
	snap, err := b.rt.scheduler.RefreshAccountGrowth(ctx, authIndex)
	if err != nil {
		switch {
		case errors.Is(err, scheduler.ErrAccountNotFound):
			return management.AccountView{}, fmt.Errorf("%w: %v", management.ErrAccountNotFound, err)
		case errors.Is(err, scheduler.ErrSchedulerStopped):
			return management.AccountView{}, fmt.Errorf("%w: %v", management.ErrSchedulerStopped, err)
		default:
			return management.AccountView{}, err
		}
	}
	return toManagementAccountView(snap), nil
}

func (b *managementBackendAdapter) History(limit int) []management.TaskHistoryItem {
	records := b.rt.scheduler.History(limit)
	out := make([]management.TaskHistoryItem, 0, len(records))
	for _, rec := range records {
		out = append(out, convertRunRecord(rec))
	}
	return out
}

func (b *managementBackendAdapter) TriggerTask(ctx context.Context, task string) (management.TaskHistoryItem, error) {
	rec, err := b.rt.scheduler.TriggerNow(ctx, scheduler.TaskKind(strings.TrimSpace(task)))
	if err != nil {
		switch {
		case errors.Is(err, scheduler.ErrExperimentalDisabled):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrTaskForbidden, err)
		case errors.Is(err, scheduler.ErrTaskBusy):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrTaskBusy, err)
		case errors.Is(err, scheduler.ErrSchedulerStopped):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrSchedulerStopped, err)
		case errors.Is(err, scheduler.ErrUnknownTask):
			return management.TaskHistoryItem{}, fmt.Errorf("%w: %v", management.ErrUnknownTask, err)
		default:
			return management.TaskHistoryItem{}, err
		}
	}
	return convertRunRecord(rec), nil
}

// deriveResultSummary builds a short, non-secret summary from a result's
// structured Details when the scheduler did not set an explicit Message.
func deriveResultSummary(r scheduler.AccountTaskResult) string {
	d := r.Details
	if len(d) == 0 {
		return ""
	}
	intVal := func(key string) (int64, bool) {
		switch v := d[key].(type) {
		case int:
			return int64(v), true
		case int64:
			return v, true
		case float64:
			return int64(v), true
		}
		return 0, false
	}
	var parts []string
	if v, ok := intVal("reward_credit"); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("reward +%d", v))
	}
	if v, ok := intVal("streak_days"); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("streak %dd", v))
	}
	sent, sentOK := intVal("reports_sent")
	req, reqOK := intVal("reports_requested")
	if sentOK && reqOK {
		parts = append(parts, fmt.Sprintf("reports %d/%d", sent, req))
	}
	if v, ok := intVal("gift_credit"); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("gift +%d", v))
	}
	if v, ok := intVal("compensation_credit"); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("comp +%d", v))
	}
	if v, ok := d["redeem_tier"].(string); ok && v != "" {
		parts = append(parts, "redeem "+v)
	}
	if drawn, _ := d["lottery_drawn"].(bool); drawn {
		parts = append(parts, "lottery")
	}
	if v, ok := intVal("location_id"); ok && v > 0 {
		parts = append(parts, fmt.Sprintf("location %d", v))
	}
	if gc, ok := intVal("growth_claimed"); ok {
		parts = append(parts, fmt.Sprintf("growth %d", gc))
	}
	if sc, ok := intVal("school_claimed"); ok {
		parts = append(parts, fmt.Sprintf("school %d", sc))
	}
	if reason, ok := d["reason"].(string); ok && reason != "" {
		parts = append(parts, reason)
	}
	if status, ok := d["adopt_status"].(string); ok && status != "" {
		parts = append(parts, status)
	}
	if len(parts) == 0 {
		return ""
	}
	msg := strings.Join(parts, " ")
	if len(msg) > 120 {
		msg = msg[:120]
	}
	return msg
}

func convertRunRecord(rec scheduler.RunRecord) management.TaskHistoryItem {
	results := make([]management.AccountTaskResult, 0, len(rec.Results))
	disabledCount := 0
	for _, r := range rec.Results {
		// A failure must surface its actual error; structured details only
		// summarize runs that did not report an error.
		msg := r.Message
		if msg == "" && r.Error != "" {
			msg = r.Error
		}
		if msg == "" {
			msg = deriveResultSummary(r)
		}
		if r.Status == "disabled" || r.Status == "auto_disabled" {
			disabledCount++
		} else if r.Details != nil {
			if disabled, _ := r.Details["disabled"].(bool); disabled {
				disabledCount++
			}
		}
		results = append(results, management.AccountTaskResult{
			AuthIndex: r.AuthIndex,
			Label:     r.Label,
			Region:    string(r.Region),
			Status:    r.Status,
			Message:   msg,
		})
	}
	return management.TaskHistoryItem{
		Task:           string(rec.Task),
		Trigger:        rec.Trigger,
		StartedAt:      rec.StartedAt,
		FinishedAt:     rec.FinishedAt,
		AccountsTotal:  rec.TotalAccounts,
		Succeeded:      rec.Succeeded,
		Skipped:        rec.Skipped,
		Failed:         rec.Failed,
		DisabledCount:  disabledCount,
		Error:          rec.Error,
		AccountResults: results,
	}
}
