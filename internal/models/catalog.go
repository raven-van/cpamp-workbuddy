// Package models implements the dual-region WorkBuddy model catalog, static
// curated fallbacks, dynamic /v3/config + enterprise discovery, and the strict
// cross-region model fence.
package models

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	cacheSuccessTTL = time.Hour
	cacheFailureTTL = 5 * time.Minute

	defaultContextLength = int64(262144)
	defaultOutputTokens  = int64(65536)
)

// ResolvedModel is the canonical result of applying the strict region fence to
// a client-requested model ID for one WorkBuddy region.
type ResolvedModel struct {
	Region            region.Region
	ExternalID        string
	UpstreamID        string
	SupportedEfforts  []string
	DefaultEffort     string
	OnlyReasoning     bool
	SupportsReasoning bool
}

// Capabilities describe context/output limits and modalities for a model ID.
type modelLimits struct {
	contextLength int64
	maxOutput     int64
}

type effortSpec struct {
	efforts       []string
	defaultEffort string
}

type remoteModel struct {
	ID                string
	ContextLength     int64
	MaxOutputTokens   int64
	SupportsReasoning bool
	SupportedEfforts  []string
	DefaultEffort     string
	InputImage        bool
}

type cachedCatalog struct {
	models    []remoteModel
	fetchedAt time.Time
	ok        bool
	// failedAt records the last failed refresh while stale-good models were
	// retained, enforcing the failure cooldown before retrying discovery.
	failedAt time.Time
}

type catalogCall struct {
	done   chan struct{}
	models []remoteModel
	ok     bool
}

type discoverResult struct {
	models  []remoteModel
	ok      bool
	authErr bool
}

type catalogCacheKey struct {
	reg       region.Region
	cnProfile string
}

func makeCatalogKey(reg region.Region, cnProfile string) catalogCacheKey {
	if reg != region.RegionCN {
		return catalogCacheKey{reg: reg}
	}
	return catalogCacheKey{reg: reg, cnProfile: region.NormalizeCNProfile(cnProfile)}
}

// Catalog discovers and serves WorkBuddy models strictly partitioned by region and CN profile.
type Catalog struct {
	httpClient hostclient.HTTPClient
	logger     hostclient.Logger
	cfgFn      func() config.Config

	mu       sync.Mutex
	clock    func() time.Time
	cache    map[catalogCacheKey]cachedCatalog
	inflight map[catalogCacheKey]*catalogCall
}

// New constructs a Catalog. cfgFn may be nil (treated as config.Default()).
func New(httpClient hostclient.HTTPClient, logger hostclient.Logger, cfgFn func() config.Config) *Catalog {
	if cfgFn == nil {
		cfgFn = config.Default
	}
	return &Catalog{
		httpClient: httpClient,
		logger:     logger,
		cfgFn:      cfgFn,
		clock:      time.Now,
		cache:      make(map[catalogCacheKey]cachedCatalog),
		inflight:   make(map[catalogCacheKey]*catalogCall),
	}
}

// Invalidate clears the per-region cached dynamic model catalogs so the next
// ModelsForAuth call performs fresh upstream discovery.
func (c *Catalog) Invalidate() {
	c.mu.Lock()
	clear(c.cache)
	c.mu.Unlock()
}

// SetClock overrides the time source used for cache TTL checks (tests only).
func (c *Catalog) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.clock = fn
	c.mu.Unlock()
}

func (c *Catalog) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clock == nil {
		return time.Now()
	}
	return c.clock()
}

func (c *Catalog) currentConfig() config.Config {
	if c.cfgFn == nil {
		return config.Default()
	}
	return c.cfgFn()
}

// StaticModels returns the curated CN and Global model registrations. Each
// region is published as its own ProviderModels entry so the host registers
// two isolated provider model sets.
func (c *Catalog) StaticModels(ctx context.Context, req pluginapi.StaticModelRequest) (pluginapi.ModelResponse, error) {
	_ = ctx
	cfg := c.currentConfig()
	cn := buildStaticModelInfos(region.RegionCN, cfg)
	global := buildStaticModelInfos(region.RegionGlobal, cfg)
	return pluginapi.ModelResponse{
		Registrations: []pluginapi.ProviderModels{
			{Provider: region.ProviderCN, Models: cn},
			{Provider: region.ProviderGlobal, Models: global},
		},
	}, nil
}

// ModelsForAuth fetches (with per-region caching and strict single-region
// static fallback) and returns exposed models for the auth's region.
func (c *Catalog) ModelsForAuth(ctx context.Context, req pluginapi.AuthModelRequest) (pluginapi.ModelResponse, error) {
	reg, err := resolveAuthRegion(req)
	if err != nil {
		return pluginapi.ModelResponse{}, err
	}
	cfg := c.currentConfig()

	models, ok := c.fetchRegion(ctx, reg, cfg, req.StorageJSON)
	var entries []remoteModel
	if ok && len(models) > 0 {
		entries = models
	} else {
		entries = staticRemoteModels(reg)
	}

	infos := buildModelInfos(reg, cfg, entries)
	return pluginapi.ModelResponse{
		Provider: reg.ProviderID(),
		Models:   infos,
	}, nil
}

// resolveAuthRegion maps req.AuthProvider to a region and cross-checks the
// persisted credential region when StorageJSON is parseable.
func resolveAuthRegion(req pluginapi.AuthModelRequest) (region.Region, error) {
	reg, ok := region.FromProvider(req.AuthProvider)
	if !ok {
		return "", &pluginabi.Error{
			Code:       pluginabi.ErrorCodeModelNotFound,
			Message:    fmt.Sprintf("unsupported WorkBuddy auth provider %q", req.AuthProvider),
			HTTPStatus: http.StatusNotFound,
		}
	}
	if raw := strings.TrimSpace(string(req.StorageJSON)); raw != "" {
		var obj struct {
			Type     string `json:"type"`
			Realm    string `json:"realm"`
			Region   string `json:"region"`
			Provider string `json:"provider"`
			Domain   string `json:"domain"`
		}
		if err := json.Unmarshal([]byte(raw), &obj); err == nil {
			if credReg, ok := credentialRegion(obj.Type, obj.Realm, obj.Region, obj.Provider, obj.Domain); ok && credReg != reg {
				return "", &pluginabi.Error{
					Code:       pluginabi.ErrorCodeModelNotFound,
					Message:    fmt.Sprintf("credential region %q does not match auth provider %q", credReg, reg.ProviderID()),
					HTTPStatus: http.StatusNotFound,
				}
			}
		}
	}
	return reg, nil
}

func credentialRegion(typeVal, realm, regionVal, provider, domain string) (region.Region, bool) {
	for _, raw := range []string{typeVal, realm, regionVal, provider} {
		if r, ok := region.Parse(raw); ok {
			return r, true
		}
	}
	if strings.TrimSpace(domain) != "" {
		return region.InferFromDomain(domain), true
	}
	return "", false
}

// fetchRegion returns the cached dynamic catalog for reg, refreshing from
// upstream when the success (1h) or failure (5m) TTL has elapsed. A previously
// successful dynamic catalog is served stale on refresh failure instead of
// being overwritten; static fallback happens only when no successful dynamic
// discovery has ever been cached.
func (c *Catalog) fetchRegion(ctx context.Context, reg region.Region, cfg config.Config, storageJSON []byte) ([]remoteModel, bool) {
	acct := accountContextFromStorage(reg, storageJSON)
	key := makeCatalogKey(reg, acct.CNProfile)
	now := c.now()
	c.mu.Lock()
	cached, exists := c.cache[key]
	if exists {
		ttl := cacheFailureTTL
		if cached.ok {
			ttl = cacheSuccessTTL
		}
		if now.Sub(cached.fetchedAt) < ttl {
			c.mu.Unlock()
			return cached.models, cached.ok
		}
		if cached.ok && !cached.failedAt.IsZero() && now.Sub(cached.failedAt) < cacheFailureTTL {
			c.mu.Unlock()
			return cached.models, true
		}
	}
	if c.inflight == nil {
		c.inflight = make(map[catalogCacheKey]*catalogCall)
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-call.done
		return call.models, call.ok
	}
	call := &catalogCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	res := c.discover(ctx, reg, cfg, acct)
	fetchedAt := c.now()

	c.mu.Lock()
	var staleModels []remoteModel
	staleOK := false
	var prevFetchedAt time.Time
	if prev, ok := c.cache[key]; ok && prev.ok {
		staleModels = prev.models
		prevFetchedAt = prev.fetchedAt
		staleOK = true
	}
	switch {
	case res.authErr:
		// Auth errors must not poison a cached good catalog or failure cache.
		if staleOK {
			res.models, res.ok = staleModels, true
		}
	case res.ok:
		c.cache[key] = cachedCatalog{models: res.models, fetchedAt: fetchedAt, ok: true}
	case staleOK:
		// Keep last-known-good dynamic catalog; failedAt starts the 5m
		// cooldown without resetting the success TTL for other regions/calls.
		c.cache[key] = cachedCatalog{models: staleModels, fetchedAt: prevFetchedAt, ok: true, failedAt: fetchedAt}
		res.models, res.ok = staleModels, true
	default:
		c.cache[key] = cachedCatalog{models: res.models, fetchedAt: fetchedAt, ok: false}
	}
	delete(c.inflight, key)
	call.models = res.models
	call.ok = res.ok
	close(call.done)
	c.mu.Unlock()
	return res.models, res.ok
}

func (c *Catalog) discover(ctx context.Context, reg region.Region, cfg config.Config, acct region.AccountContext) discoverResult {
	if c.httpClient == nil {
		return discoverResult{}
	}
	ep := cfg.EndpointsForProfile(reg, acct.CNProfile)
	opts := cfg.HeaderOptions()
	if reg != region.RegionCN || region.NormalizeCNProfile(acct.CNProfile) == region.CNProfileLegacy {
		if strings.TrimSpace(acct.DeviceToken) == "" {
			acct.DeviceToken = opts.DeviceToken
		}
	}

	v3Models, _, v3AuthErr := c.fetchV3Config(ctx, reg, ep, opts, acct)
	entModels, entAuthErr := c.fetchEnterpriseModels(ctx, reg, ep, opts, acct)

	merged := mergeRemoteModels(v3Models, entModels)
	if len(merged) == 0 {
		return discoverResult{authErr: v3AuthErr || entAuthErr}
	}
	for i := range merged {
		applyEffortTable(reg, &merged[i])
	}
	return discoverResult{models: merged, ok: true}
}

func accountContextFromStorage(reg region.Region, storageJSON []byte) region.AccountContext {
	raw := strings.TrimSpace(string(storageJSON))
	if raw == "" {
		if reg == region.RegionCN {
			return region.AccountContext{CNProfile: region.CNProfileLegacy}
		}
		return region.AccountContext{}
	}
	var obj struct {
		AccessToken  string `json:"access_token"`
		UID          string `json:"uid"`
		EnterpriseID string `json:"enterprise_id"`
		Domain       string `json:"domain"`
		DeviceToken  string `json:"device_token"`
		CNProfile    string `json:"cn_profile"`
		CNProfileAlt string `json:"cnProfile"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		if reg == region.RegionCN {
			return region.AccountContext{CNProfile: region.CNProfileLegacy}
		}
		return region.AccountContext{}
	}
	cnProfile := ""
	if reg == region.RegionCN {
		rawProfile := strings.TrimSpace(obj.CNProfile)
		if rawProfile == "" {
			rawProfile = strings.TrimSpace(obj.CNProfileAlt)
		}
		cnProfile = region.NormalizeCNProfile(rawProfile)
	}
	return region.AccountContext{
		UID:          strings.TrimSpace(obj.UID),
		EnterpriseID: strings.TrimSpace(obj.EnterpriseID),
		Domain:       strings.TrimSpace(obj.Domain),
		AccessToken:  strings.TrimSpace(obj.AccessToken),
		DeviceToken:  strings.TrimSpace(obj.DeviceToken),
		CNProfile:    cnProfile,
	}
}

func (c *Catalog) fetchV3Config(ctx context.Context, reg region.Region, ep region.Endpoints, opts region.HeaderOptions, acct region.AccountContext) ([]remoteModel, bool, bool) {
	url := ep.ChatBase + region.V3ConfigPath
	headers := region.V3ConfigHeaders(reg, ep, opts, acct)
	resp, err := c.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodGet,
		URL:     url,
		Headers: headers,
	})
	if err != nil {
		c.logf(ctx, "warn", "workbuddy v3 config fetch failed", map[string]any{
			"region": reg, "url": url, "error": err.Error(),
		})
		return nil, false, false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.logf(ctx, "warn", "workbuddy v3 config non-2xx", map[string]any{
			"region": reg, "url": url, "status": resp.StatusCode,
		})
		authErr := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
		return nil, false, authErr
	}
	parsed, parseErr := parseV3Config(resp.Body)
	if parseErr != nil {
		c.logf(ctx, "warn", "workbuddy v3 config decode failed", map[string]any{
			"region":   reg,
			"url":      url,
			"status":   resp.StatusCode,
			"body_len": len(resp.Body),
			"error":    parseErr.Error(),
		})
		return nil, false, false
	}
	if len(parsed) == 0 {
		c.logf(ctx, "warn", "workbuddy v3 config parsed zero models", map[string]any{
			"region":   reg,
			"url":      url,
			"status":   resp.StatusCode,
			"body_len": len(resp.Body),
			"error":    "empty model list",
		})
		return nil, false, false
	}
	return parsed, true, false
}

func (c *Catalog) fetchEnterpriseModels(ctx context.Context, reg region.Region, ep region.Endpoints, opts region.HeaderOptions, acct region.AccountContext) ([]remoteModel, bool) {
	authErr := false
	for _, path := range region.EnterpriseModelPaths(reg) {
		url := ep.ChatBase + path
		headers := region.CatalogHeaders(reg, ep, opts, acct)
		resp, err := c.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
			Method:  http.MethodGet,
			URL:     url,
			Headers: headers,
		})
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			authErr = true
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		parsed, parseErr := parseEnterpriseModels(reg, resp.Body)
		if parseErr != nil {
			c.logf(ctx, "warn", "workbuddy enterprise models decode failed", map[string]any{
				"region":   reg,
				"url":      url,
				"status":   resp.StatusCode,
				"body_len": len(resp.Body),
				"error":    parseErr.Error(),
			})
			continue
		}
		if len(parsed) == 0 {
			c.logf(ctx, "warn", "workbuddy enterprise models parsed zero models", map[string]any{
				"region":   reg,
				"url":      url,
				"status":   resp.StatusCode,
				"body_len": len(resp.Body),
				"error":    "empty model list",
			})
			continue
		}
		return parsed, false
	}
	return nil, authErr
}

func (c *Catalog) logf(ctx context.Context, level, message string, fields map[string]any) {
	if c.logger != nil {
		c.logger.Log(ctx, level, message, fields)
	}
}

// ---------------------------------------------------------------------------
// Upstream payload parsing
// ---------------------------------------------------------------------------

// flexReasoning decodes upstream `reasoning` fields that may be either a JSON
// boolean or a JSON object describing reasoning capabilities and efforts.
// Unknown object fields and unexpected JSON types are ignored gracefully so
// /v3/config decoding never fails on upstream schema additions.
type flexReasoning struct {
	Supported          bool
	DefaultEffort      string
	SupportedEfforts   []string
	CanDisableThinking *bool
}

func (r *flexReasoning) UnmarshalJSON(data []byte) error {
	*r = flexReasoning{}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if trimmed == "true" || trimmed == "false" {
		var b bool
		if err := json.Unmarshal(data, &b); err == nil {
			r.Supported = b
		}
		return nil
	}
	if trimmed[0] != '{' {
		// Gracefully ignore non-bool, non-object shapes.
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	var explicitSupported *bool
	var explicitEnabled *bool
	var defaultEffort, defaultEffortSnake, defaultPlain, effortPlain string
	var efforts []string

	decodeBool := func(b json.RawMessage) (bool, bool) {
		var v bool
		if err := json.Unmarshal(b, &v); err == nil {
			return v, true
		}
		return false, false
	}
	decodeString := func(b json.RawMessage) string {
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	decodeStringSlice := func(b json.RawMessage) []string {
		var list []string
		if err := json.Unmarshal(b, &list); err == nil {
			return list
		}
		return nil
	}

	for k, v := range raw {
		switch k {
		case "supported":
			if b, ok := decodeBool(v); ok {
				explicitSupported = &b
			}
		case "enabled":
			if b, ok := decodeBool(v); ok {
				explicitEnabled = &b
			}
		case "defaultEffort":
			defaultEffort = decodeString(v)
		case "default_effort":
			defaultEffortSnake = decodeString(v)
		case "default":
			defaultPlain = decodeString(v)
		case "effort":
			effortPlain = decodeString(v)
		case "supportedEfforts", "supported_efforts", "efforts", "levels":
			if list := decodeStringSlice(v); len(list) > 0 {
				efforts = append(efforts, list...)
			}
		case "canDisableThinking", "can_disable_thinking":
			if b, ok := decodeBool(v); ok {
				r.CanDisableThinking = &b
			}
		}
	}

	r.DefaultEffort = firstNonEmpty(defaultEffort, defaultEffortSnake, defaultPlain, effortPlain)
	r.SupportedEfforts = normalizeEfforts(efforts)

	switch {
	case explicitSupported != nil:
		r.Supported = *explicitSupported
	case explicitEnabled != nil:
		r.Supported = *explicitEnabled
	case len(r.SupportedEfforts) > 0 || r.DefaultEffort != "" || r.CanDisableThinking != nil:
		r.Supported = true
	}
	return nil
}

// flexContextWindow decodes upstream `contextWindow` fields that may be either
// a JSON number or an object `{defaultLength, supportedLengths}` where the
// maximum positive value in supportedLengths wins over defaultLength.
type flexContextWindow struct {
	Value int64
}

func (w *flexContextWindow) UnmarshalJSON(data []byte) error {
	*w = flexContextWindow{}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if trimmed[0] == '{' {
		var obj struct {
			DefaultLength         int64   `json:"defaultLength"`
			DefaultLengthSnake    int64   `json:"default_length"`
			SupportedLengths      []int64 `json:"supportedLengths"`
			SupportedLengthsSnake []int64 `json:"supported_lengths"`
		}
		if err := json.Unmarshal(data, &obj); err != nil {
			return nil
		}
		var maxLen int64
		for _, n := range obj.SupportedLengths {
			if n > maxLen {
				maxLen = n
			}
		}
		for _, n := range obj.SupportedLengthsSnake {
			if n > maxLen {
				maxLen = n
			}
		}
		if maxLen > 0 {
			w.Value = maxLen
			return nil
		}
		w.Value = firstPositiveInt64(obj.DefaultLength, obj.DefaultLengthSnake)
		return nil
	}
	var n int64
	if err := json.Unmarshal(data, &n); err == nil && n > 0 {
		w.Value = n
		return nil
	}
	var f float64
	if err := json.Unmarshal(data, &f); err == nil && f > 0 {
		w.Value = int64(f)
	}
	return nil
}

type rawUpstreamModel struct {
	ID                     string            `json:"id"`
	ModelID                string            `json:"modelId"`
	Name                   string            `json:"name"`
	Model                  string            `json:"model"`
	Disabled               bool              `json:"disabled"`
	ContextLength          int64             `json:"context_length"`
	ContextWindow          flexContextWindow `json:"contextWindow"`
	ContextWindowSnake     flexContextWindow `json:"context_window"`
	MaxInputTokens         int64             `json:"maxInputTokens"`
	MaxInputTokensSnake    int64             `json:"max_input_tokens"`
	MaxOutputTokens        int64             `json:"max_output_tokens"`
	MaxOutputTokensCamel   int64             `json:"maxOutputTokens"`
	MaxTokens              int64             `json:"max_tokens"`
	MaxCompletion          int64             `json:"max_completion_tokens"`
	SupportedEfforts       []string          `json:"supported_reasoning_efforts"`
	SupportedEffortsCamel  []string          `json:"supportedReasoningEfforts"`
	Efforts                []string          `json:"reasoning_efforts"`
	EffortLevels           []string          `json:"reasoning_effort_levels"`
	DefaultEffort          string            `json:"default_reasoning_effort"`
	DefaultEffortCamel     string            `json:"defaultReasoningEffort"`
	SupportsReasoning      bool              `json:"supports_reasoning"`
	SupportsReasoningCamel bool              `json:"supportsReasoning"`
	Reasoning              flexReasoning     `json:"reasoning"`
	SupportsImages         bool              `json:"supportsImages"`
	SupportsImagesSnake    bool              `json:"supports_images"`
	Tags                   []string          `json:"tags"`
	Categories             []string          `json:"categories"`
	Modalities             []string          `json:"input_modalities"`
	InputModalities        []string          `json:"supported_input_modalities"`
	InputModalitiesCamel   []string          `json:"inputModalities"`
}

type rawV3Config struct {
	Models                []rawUpstreamModel `json:"models"`
	ProductFeaturesConfig json.RawMessage    `json:"productFeaturesConfig"`
	Data                  struct {
		Models                []rawUpstreamModel `json:"models"`
		ProductFeaturesConfig json.RawMessage    `json:"productFeaturesConfig"`
	} `json:"data"`
}

func extractProductFeaturesModelIDs(raw json.RawMessage) []string {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil
	}
	var ids []string
	if bannerRaw, ok := root["ModelTrialBanner"]; ok && len(bannerRaw) > 0 {
		var bannerCfg struct {
			Banners []struct {
				ModelID string `json:"modelId"`
			} `json:"banners"`
		}
		if err := json.Unmarshal(bannerRaw, &bannerCfg); err == nil {
			for _, b := range bannerCfg.Banners {
				if id := strings.TrimSpace(b.ModelID); id != "" {
					ids = append(ids, id)
				}
			}
		}
	}
	if capRaw, ok := root["ModelRateLimitCap"]; ok && len(capRaw) > 0 {
		var capCfg struct {
			Lines []struct {
				PaidID string `json:"paidId"`
			} `json:"lines"`
		}
		if err := json.Unmarshal(capRaw, &capCfg); err == nil {
			for _, line := range capCfg.Lines {
				if id := strings.TrimSpace(line.PaidID); id != "" {
					ids = append(ids, id)
				}
			}
		}
	}
	return ids
}

func parseV3Config(body []byte) ([]remoteModel, error) {
	var cfg rawV3Config
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, err
	}
	raw := cfg.Models
	if len(raw) == 0 {
		raw = cfg.Data.Models
	}
	disabledIDs := make(map[string]struct{})
	primary := make([]remoteModel, 0, len(raw))
	for _, item := range raw {
		if item.Disabled {
			if id := strings.ToLower(strings.TrimSpace(firstNonEmpty(item.ID, item.ModelID, item.Model, item.Name))); id != "" {
				disabledIDs[id] = struct{}{}
			}
			continue
		}
		m, ok := toRemoteModel(item)
		if !ok {
			continue
		}
		primary = append(primary, m)
	}
	pfcRaw := cfg.Data.ProductFeaturesConfig
	if len(strings.TrimSpace(string(pfcRaw))) == 0 {
		pfcRaw = cfg.ProductFeaturesConfig
	}
	extraIDs := extractProductFeaturesModelIDs(pfcRaw)
	if len(extraIDs) == 0 {
		return primary, nil
	}
	extras := make([]remoteModel, 0, len(extraIDs))
	for _, id := range extraIDs {
		if _, disabled := disabledIDs[strings.ToLower(strings.TrimSpace(id))]; disabled {
			continue
		}
		m := remoteModel{
			ID:         id,
			InputImage: knownInputImage(id),
		}
		extras = append(extras, m)
	}
	return mergeRemoteModels(primary, extras), nil
}

type rawEnterpriseModels struct {
	Data struct {
		Models []rawUpstreamModel `json:"models"`
		Agents []struct {
			Name   string             `json:"name"`
			Models []rawUpstreamModel `json:"models"`
		} `json:"agents"`
	} `json:"data"`
	Models []rawUpstreamModel `json:"models"`
}

func parseEnterpriseModels(reg region.Region, body []byte) ([]remoteModel, error) {
	var payload rawEnterpriseModels
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	out := make([]remoteModel, 0)
	if reg == region.RegionCN {
		// CN: prefer the CLI agent's allow-listed models when present.
		for _, agent := range payload.Data.Agents {
			if !strings.EqualFold(strings.TrimSpace(agent.Name), "cli") {
				continue
			}
			for _, item := range agent.Models {
				if isNonChatModel(item) {
					continue
				}
				if m, ok := toRemoteModel(item); ok {
					out = append(out, m)
				}
			}
			break
		}
		if len(out) > 0 {
			return out, nil
		}
		return nil, nil
	}
	// Global: take non-disabled data.models.
	for _, item := range payload.Data.Models {
		if item.Disabled {
			continue
		}
		if m, ok := toRemoteModel(item); ok {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		for _, item := range payload.Models {
			if item.Disabled {
				continue
			}
			if m, ok := toRemoteModel(item); ok {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

func isNonChatModel(item rawUpstreamModel) bool {
	id := strings.ToLower(strings.TrimSpace(firstNonEmpty(item.ID, item.ModelID, item.Model, item.Name)))
	for _, prefix := range []string{"nes-", "completion-", "codewise-"} {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	maxOut := firstPositiveInt64(item.MaxOutputTokens, item.MaxOutputTokensCamel)
	if maxOut > 0 && maxOut <= 256 {
		return true
	}
	for _, tag := range item.Tags {
		if strings.EqualFold(strings.TrimSpace(tag), "text-to-image") {
			return true
		}
	}
	return false
}

func toRemoteModel(item rawUpstreamModel) (remoteModel, bool) {
	id := strings.TrimSpace(firstNonEmpty(item.ID, item.ModelID, item.Model, item.Name))
	if id == "" || item.Disabled {
		return remoteModel{}, false
	}
	efforts := make([]string, 0, len(item.SupportedEfforts)+len(item.SupportedEffortsCamel)+len(item.Efforts)+len(item.EffortLevels)+len(item.Reasoning.SupportedEfforts))
	efforts = append(efforts, item.SupportedEfforts...)
	efforts = append(efforts, item.SupportedEffortsCamel...)
	efforts = append(efforts, item.Efforts...)
	efforts = append(efforts, item.EffortLevels...)
	efforts = append(efforts, item.Reasoning.SupportedEfforts...)

	m := remoteModel{
		ID: id,
		ContextLength: firstPositiveInt64(
			item.ContextLength,
			item.ContextWindow.Value,
			item.ContextWindowSnake.Value,
			item.MaxInputTokens,
			item.MaxInputTokensSnake,
		),
		MaxOutputTokens: firstPositiveInt64(
			item.MaxOutputTokens,
			item.MaxOutputTokensCamel,
			item.MaxTokens,
			item.MaxCompletion,
		),
		SupportsReasoning: item.SupportsReasoning || item.SupportsReasoningCamel || item.Reasoning.Supported,
		SupportedEfforts:  normalizeEfforts(efforts),
		DefaultEffort:     strings.TrimSpace(firstNonEmpty(item.DefaultEffort, item.DefaultEffortCamel, item.Reasoning.DefaultEffort)),
		InputImage:        item.SupportsImages || item.SupportsImagesSnake,
	}
	if !m.InputImage {
		modalities := make([]string, 0, len(item.Modalities)+len(item.InputModalities)+len(item.InputModalitiesCamel))
		modalities = append(modalities, item.Modalities...)
		modalities = append(modalities, item.InputModalities...)
		modalities = append(modalities, item.InputModalitiesCamel...)
		for _, mod := range modalities {
			if strings.EqualFold(strings.TrimSpace(mod), "image") {
				m.InputImage = true
				break
			}
		}
	}
	if len(m.SupportedEfforts) > 0 {
		m.SupportsReasoning = true
	}
	return m, true
}

func mergeRemoteModels(primary, secondary []remoteModel) []remoteModel {
	out := make([]remoteModel, 0, len(primary)+len(secondary))
	seen := make(map[string]int, len(primary)+len(secondary))
	appendOne := func(m remoteModel) {
		key := strings.ToLower(m.ID)
		if idx, ok := seen[key]; ok {
			out[idx] = mergeOne(out[idx], m)
			return
		}
		seen[key] = len(out)
		out = append(out, m)
	}
	for _, m := range primary {
		appendOne(m)
	}
	for _, m := range secondary {
		appendOne(m)
	}
	return out
}

func mergeOne(primary, secondary remoteModel) remoteModel {
	if primary.ContextLength == 0 {
		primary.ContextLength = secondary.ContextLength
	}
	if primary.MaxOutputTokens == 0 {
		primary.MaxOutputTokens = secondary.MaxOutputTokens
	}
	if len(primary.SupportedEfforts) == 0 && len(secondary.SupportedEfforts) > 0 {
		primary.SupportedEfforts = append([]string(nil), secondary.SupportedEfforts...)
	}
	if primary.DefaultEffort == "" {
		primary.DefaultEffort = secondary.DefaultEffort
	}
	primary.SupportsReasoning = primary.SupportsReasoning || secondary.SupportsReasoning
	primary.InputImage = primary.InputImage || secondary.InputImage
	return primary
}

// ---------------------------------------------------------------------------
// Resource construction
// ---------------------------------------------------------------------------

func buildStaticModelInfos(reg region.Region, cfg config.Config) []pluginapi.ModelInfo {
	return buildModelInfos(reg, cfg, staticRemoteModels(reg))
}

// buildModelInfos turns catalog entries into exposed ModelInfo records,
// applying the region's prefix and model mapping configuration.
func buildModelInfos(reg region.Region, cfg config.Config, entries []remoteModel) []pluginapi.ModelInfo {
	prefix, mapping := regionPrefixAndMapping(reg, cfg)
	byID := make(map[string]remoteModel, len(entries))
	for _, m := range entries {
		byID[strings.ToLower(m.ID)] = m
	}
	seen := make(map[string]struct{}, len(entries)+len(mapping))
	out := make([]pluginapi.ModelInfo, 0, len(entries)+len(mapping))

	add := func(exposedID string, src remoteModel, isAlias bool) {
		key := strings.ToLower(exposedID)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		info := modelInfoFromRemote(reg, exposedID, src, isAlias)
		out = append(out, info)
	}

	// Exposed catalog models (with optional prefix).
	for _, m := range entries {
		exposed := applyPrefix(prefix, m.ID)
		add(exposed, m, false)
	}

	// Mapping aliases inherit capabilities from the upstream target.
	for _, alias := range sortedKeys(mapping) {
		target := strings.TrimSpace(mapping[alias])
		if target == "" {
			continue
		}
		src, ok := byID[strings.ToLower(target)]
		if !ok {
			// Alias may point at a model outside the fetched list; synthesize
			// a minimal entry using known tables.
			src = remoteModel{ID: target}
			applyEffortTable(reg, &src)
			fillKnownLimits(&src)
		}
		exposed := alias
		if prefix != "" && !hasPrefixFold(exposed, prefix) {
			exposed = prefix + exposed
		}
		add(exposed, src, true)
	}
	return out
}

func regionPrefixAndMapping(reg region.Region, cfg config.Config) (string, map[string]string) {
	if reg == region.RegionGlobal {
		return strings.TrimSpace(cfg.GlobalModelPrefix), cfg.GlobalModelMapping
	}
	return strings.TrimSpace(cfg.CNModelPrefix), cfg.CNModelMapping
}

func modelInfoFromRemote(reg region.Region, exposedID string, src remoteModel, alias bool) pluginapi.ModelInfo {
	ctxLen := src.ContextLength
	if ctxLen <= 0 {
		ctxLen = knownContextLength(src.ID)
	}
	maxOut := src.MaxOutputTokens
	if maxOut <= 0 {
		maxOut = knownOutputTokens(src.ID)
	}
	modalities := []string{"text"}
	if src.InputImage {
		modalities = []string{"text", "image"}
	}
	info := pluginapi.ModelInfo{
		ID:                        exposedID,
		Object:                    "model",
		OwnedBy:                   reg.ProviderID(),
		Type:                      "openai",
		DisplayName:               exposedID,
		Name:                      exposedID,
		ContextLength:             ctxLen,
		InputTokenLimit:           ctxLen,
		MaxCompletionTokens:       maxOut,
		OutputTokenLimit:          maxOut,
		SupportedInputModalities:  modalities,
		SupportedOutputModalities: []string{"text"},
		UserDefined:               alias,
	}
	if len(src.SupportedEfforts) > 0 {
		info.Thinking = &pluginapi.ThinkingSupport{
			Levels: advertisedThinkingLevels(src.SupportedEfforts),
		}
	}
	return info
}

// advertisedThinkingLevels returns the effort tiers registered with CPA's
// thinking validator. Because PrepareRequest clamps any standard client tier
// onto the model's real upstream SupportedEfforts, advertising all standard
// tiers prevents CPA from rejecting client requests (e.g. "low" on Global
// deepseek-v4.1-flash) before the plugin can clamp them.
func advertisedThinkingLevels(supported []string) []string {
	standard := []string{"minimal", "low", "medium", "high", "xhigh", "max"}
	seen := make(map[string]struct{}, len(standard)+len(supported))
	out := make([]string, 0, len(standard)+len(supported))
	for _, lvl := range standard {
		seen[lvl] = struct{}{}
		out = append(out, lvl)
	}
	for _, lvl := range supported {
		n := strings.ToLower(strings.TrimSpace(lvl))
		if n == "" {
			continue
		}
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	return sortEffortTiers(out)
}

func fillKnownLimits(m *remoteModel) {
	if m.ContextLength <= 0 {
		m.ContextLength = knownContextLength(m.ID)
	}
	if m.MaxOutputTokens <= 0 {
		m.MaxOutputTokens = knownOutputTokens(m.ID)
	}
}

// ---------------------------------------------------------------------------
// Static curated catalog data
// ---------------------------------------------------------------------------

func staticRemoteModels(reg region.Region) []remoteModel {
	var ids []string
	if reg == region.RegionGlobal {
		ids = []string{
			"deepseek-v4.1-flash", "deepseek-v4.1-flash-sg",
			"gpt-6-astra", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna",
			"gpt-5.5", "gpt-5.4", "gpt-5.3-codex", "gemini-3.5-flash",
			"glm-5.3", "glm-5.2",
			"kimi-k3", "kimi-k2.6", "kimi-k2.8-preview",
			"hy4-preview-f", "hy3",
			"default-model", "fast-model", "balanced-model", "primary-model", "deep-model",
		}
	} else {
		ids = []string{
			"deepseek-v4.1-flash", "deepseek-v4-flash", "deepseek-v4-pro",
			"glm-5.3", "glm-5.3-flash", "glm-5.2", "glm-5.1", "glm-5v-turbo",
			"kimi-k3", "kimi-k2.7", "kimi-k2.6", "kimi-k2.5",
			"minimax-m3",
			"hy4-preview", "hy4-preview-x", "hy3", "hy3-preview",
		}
	}
	out := make([]remoteModel, 0, len(ids))
	for _, id := range ids {
		m := remoteModel{
			ID:              id,
			ContextLength:   knownContextLength(id),
			MaxOutputTokens: knownOutputTokens(id),
			InputImage:      knownInputImage(id),
		}
		if lvl, ok := staticEffortSpecs[reg]; ok {
			if spec, ok := lvl[id]; ok {
				m.SupportedEfforts = append([]string(nil), spec.efforts...)
				m.DefaultEffort = spec.defaultEffort
				m.SupportsReasoning = len(spec.efforts) > 0
			}
		}
		out = append(out, m)
	}
	return out
}

// knownLimits maps model ID to context/output token limits from upstream research.
func knownInputImage(id string) bool {
	lower := strings.ToLower(strings.TrimSpace(id))
	return strings.HasPrefix(lower, "gpt-") || lower == "gemini-3.5-flash" || lower == "deepseek-v4.1-flash-sg"
}

var knownLimits = map[string]modelLimits{
	"deepseek-v4.1-flash":    {1048576, 393216},
	"deepseek-v4.1-flash-sg": {1000000, 128000},
	"deepseek-v4-flash":      {1048576, 393216},
	"deepseek-v4-pro":        {1048576, 393216},
	"glm-5.3":                {1048576, 131072},
	"glm-5.3-flash":          {1048576, 131072},
	"glm-5.2":                {1048576, 131072},
	"glm-5.1":                {204800, 131072},
	"glm-5v-turbo":           {204800, 131072},
	"kimi-k3":                {1048576, 131072},
	"kimi-k2.8-preview":      {1048576, 131072},
	"kimi-k2.7":              {262144, 65536},
	"kimi-k2.6":              {262144, 262144},
	"kimi-k2.5":              {167936, 262144},
	"minimax-m3":             {524288, 524288},
	"hy4-preview":            {1048576, 65536},
	"hy4-preview-x":          {1048576, 65536},
	"hy4-preview-f":          {1048576, 65536},
	"hy3":                    {196608, 65536},
	"hy3-preview":            {262144, 65536},
	"gpt-6-astra":            {1050000, 131072},
	"gpt-5.6-sol":            {1050000, 131072},
	"gpt-5.6-terra":          {1050000, 131072},
	"gpt-5.6-luna":           {1050000, 131072},
	"gpt-5.5":                {1050000, 131072},
	"gpt-5.4":                {1050000, 131072},
	"gpt-5.3-codex":          {409600, 131072},
	"gemini-3.5-flash":       {1048576, 65536},
	"default-model":          {262144, 65536},
	"fast-model":             {262144, 65536},
	"balanced-model":         {262144, 65536},
	"primary-model":          {262144, 65536},
	"deep-model":             {262144, 65536},
}

func knownContextLength(id string) int64 {
	if l, ok := knownLimits[strings.ToLower(strings.TrimSpace(id))]; ok {
		return l.contextLength
	}
	return defaultContextLength
}

func knownOutputTokens(id string) int64 {
	if l, ok := knownLimits[strings.ToLower(strings.TrimSpace(id))]; ok {
		return l.maxOutput
	}
	return defaultOutputTokens
}

// staticEffortSpecs holds the per-region curated reasoning effort levels.
var staticEffortSpecs = map[region.Region]map[string]effortSpec{
	region.RegionCN: {
		"deepseek-v4-flash":   {[]string{"low", "high", "max"}, "high"},
		"deepseek-v4.1-flash": {[]string{"low", "high", "max"}, "high"},
		"deepseek-v4-pro":     {[]string{"low", "high", "xhigh"}, "high"},
		"hy4-preview":         {[]string{"high"}, "high"},
		"hy4-preview-x":       {[]string{"high"}, "high"},
		"hy3":                 {[]string{"low", "high"}, "high"},
		"hy3-x":               {[]string{"low", "high"}, "high"},
		"glm-5.3":             {[]string{"low", "high", "max"}, "high"},
		"glm-5.3-flash":       {[]string{"low", "high", "max"}, "high"},
		"glm-5.2":             {[]string{"high", "xhigh"}, "high"},
		"glm-5.1":             {[]string{"medium"}, "medium"},
		"glm-5v-turbo":        {[]string{"medium"}, "medium"},
		"kimi-k3":             {[]string{"medium"}, "medium"},
		"kimi-k2.7":           {[]string{"medium"}, "medium"},
		"kimi-k2.6":           {[]string{"medium"}, "medium"},
		"minimax-m3":          {[]string{"medium"}, "medium"},
	},
	region.RegionGlobal: {
		"deepseek-v4.1-flash":    {[]string{"high", "max"}, "high"},
		"deepseek-v4.1-flash-sg": {[]string{"high", "max"}, "high"},
		"gpt-6-astra":            {[]string{"low", "medium", "high", "xhigh", "max"}, "high"},
		"gpt-5.6-sol":            {[]string{"low", "medium", "high", "xhigh", "max"}, "high"},
		"gpt-5.6-terra":          {[]string{"low", "medium", "high", "xhigh", "max"}, "high"},
		"gpt-5.6-luna":           {[]string{"low", "medium", "high", "xhigh", "max"}, "high"},
		"gpt-5.5":                {[]string{"low", "medium", "high", "xhigh"}, "high"},
		"gpt-5.4":                {[]string{"low", "medium", "high", "xhigh"}, "high"},
		"gpt-5.3-codex":          {[]string{"medium"}, "medium"},
		"gemini-3.5-flash":       {[]string{"medium"}, "medium"},
		"hy4-preview-f":          {[]string{"high"}, "high"},
		"hy3":                    {[]string{"low", "high"}, "high"},
		"glm-5.3":                {[]string{"low", "high", "max"}, "high"},
		"glm-5.2":                {[]string{"high", "xhigh"}, "high"},
		"kimi-k3":                {[]string{"medium"}, "medium"},
		"kimi-k2.6":              {[]string{"medium"}, "medium"},
		"fast-model":             {[]string{"medium"}, "medium"},
		"balanced-model":         {[]string{"medium"}, "medium"},
		"primary-model":          {[]string{"high"}, "high"},
	},
}

// applyEffortTable fills or corrects reasoning effort metadata from the
// region's curated table, then applies the Global extendGlobalEfforts rule.
func applyEffortTable(reg region.Region, m *remoteModel) {
	table := staticEffortSpecs[reg]
	if spec, ok := table[strings.ToLower(m.ID)]; ok {
		if len(m.SupportedEfforts) == 0 {
			m.SupportedEfforts = append([]string(nil), spec.efforts...)
		}
		if m.DefaultEffort == "" {
			m.DefaultEffort = spec.defaultEffort
		}
		m.SupportsReasoning = m.SupportsReasoning || len(spec.efforts) > 0
	}
	if reg == region.RegionGlobal {
		m.SupportedEfforts = extendGlobalEfforts(m.ID, m.SupportedEfforts)
		if len(m.SupportedEfforts) > 0 && m.DefaultEffort == "" {
			m.DefaultEffort = m.SupportedEfforts[0]
		}
	}
}

// extendGlobalEfforts ensures Global models whose remote metadata lags expose
// the full expected effort tier. For deepseek-v4.1-flash specifically, "max"
// is appended preserving order and deduping.
func extendGlobalEfforts(modelID string, efforts []string) []string {
	normalized := normalizeEfforts(efforts)
	id := strings.TrimSpace(modelID)
	if strings.EqualFold(id, "deepseek-v4.1-flash") || strings.EqualFold(id, "deepseek-v4.1-flash-sg") {
		if !containsFold(normalized, "max") {
			normalized = append(normalized, "max")
		}
	}
	// Canonical tier ordering keeps remote metadata with out-of-order tiers
	// deterministic while preserving unknown tiers at the end.
	if len(normalized) > 1 {
		normalized = sortEffortTiers(normalized)
	}
	return normalized
}

var effortTierOrder = map[string]int{
	"off": 0, "minimal": 1, "low": 2, "medium": 3, "high": 4, "xhigh": 5, "max": 6,
}

func sortEffortTiers(efforts []string) []string {
	out := append([]string(nil), efforts...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && effortRank(out[j]) < effortRank(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func effortRank(e string) int {
	if r, ok := effortTierOrder[e]; ok {
		return r
	}
	return len(effortTierOrder)
}

// ---------------------------------------------------------------------------
// EffortSpec
// ---------------------------------------------------------------------------

// EffortSpec returns the supported reasoning effort tiers and default effort
// for upstreamID within reg (default profile). It checks the region's static
// table first, then the profile's cached dynamic catalog.
func (c *Catalog) EffortSpec(reg region.Region, upstreamID string) (efforts []string, defaultEffort string) {
	return c.EffortSpecForProfile(reg, "", upstreamID)
}

// EffortSpecForProfile returns the supported reasoning effort tiers and default
// effort for upstreamID strictly partitioned by (reg, cnProfile).
func (c *Catalog) EffortSpecForProfile(reg region.Region, cnProfile, upstreamID string) (efforts []string, defaultEffort string) {
	id := strings.ToLower(strings.TrimSpace(upstreamID))
	if id == "" {
		return nil, ""
	}
	if table, ok := staticEffortSpecs[reg]; ok {
		if spec, ok := table[id]; ok {
			return append([]string(nil), spec.efforts...), spec.defaultEffort
		}
	}
	for _, m := range c.cachedModelsForProfile(reg, cnProfile) {
		if strings.EqualFold(m.ID, id) && len(m.SupportedEfforts) > 0 {
			return append([]string(nil), m.SupportedEfforts...), m.DefaultEffort
		}
	}
	return nil, ""
}

func (c *Catalog) cachedModelsForProfile(reg region.Region, cnProfile string) []remoteModel {
	key := makeCatalogKey(reg, cnProfile)
	c.mu.Lock()
	defer c.mu.Unlock()
	cached, ok := c.cache[key]
	if !ok || len(cached.models) == 0 {
		return nil
	}
	out := make([]remoteModel, len(cached.models))
	copy(out, cached.models)
	return out
}

func (c *Catalog) cachedModelsAnyProfile(reg region.Region) []remoteModel {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []remoteModel
	for k, cached := range c.cache {
		if k.reg == reg && len(cached.models) > 0 {
			out = append(out, cached.models...)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Strict region fence
// ---------------------------------------------------------------------------

// ResolveForRegion applies the strict cross-region fence and returns the
// upstream model ID and reasoning metadata for requestedModel within reg.
func (c *Catalog) ResolveForRegion(reg region.Region, requestedModel string) (ResolvedModel, error) {
	return c.ResolveForRegionAndProfile(reg, "", requestedModel)
}

// ResolveForRegionAndProfile applies the strict cross-region fence partitioned
// by (reg, cnProfile) so CN legacy/desktop/cli-linux catalogs never overwrite
// or bleed across profiles.
func (c *Catalog) ResolveForRegionAndProfile(reg region.Region, cnProfile, requestedModel string) (ResolvedModel, error) {
	requested := strings.TrimSpace(requestedModel)
	if requested == "" {
		return ResolvedModel{}, modelNotFound("model name is required")
	}
	if !reg.Valid() {
		return ResolvedModel{}, modelNotFound(fmt.Sprintf("unsupported region %q", reg))
	}
	cfg := c.currentConfig()

	// Reject cross-region prefixes immediately.
	if hasOppositePrefix(reg, requested, cfg) {
		return ResolvedModel{}, modelNotFound(fmt.Sprintf("model %q belongs to the opposite region and is not available on %s", requested, reg.ProviderID()))
	}

	prefix, mapping := regionPrefixAndMapping(reg, cfg)
	ownTag := string(reg) + ":"

	// Lookup mapping for the raw requested model and for a prefix-stripped form.
	if target, ok := lookupMapping(mapping, requested); ok {
		return c.resolveUpstream(reg, cnProfile, requested, target, cfg)
	}
	stripped := stripRegionPrefix(requested, prefix, ownTag)
	if stripped != requested {
		if target, ok := lookupMapping(mapping, stripped); ok {
			return c.resolveUpstream(reg, cnProfile, requested, target, cfg)
		}
	}

	// Resolve directly within (reg, cnProfile)'s dynamic catalog or static catalog.
	if upstream, ok := c.resolveInRegion(reg, cnProfile, stripped, cfg); ok {
		return c.buildResolved(reg, cnProfile, requested, upstream), nil
	}
	// Also try the raw requested model in case it had no prefix to strip.
	if stripped != requested {
		if upstream, ok := c.resolveInRegion(reg, cnProfile, requested, cfg); ok {
			return c.buildResolved(reg, cnProfile, requested, upstream), nil
		}
	}

	// Check whether the requested model belongs exclusively to the opposite
	// region's mapping or catalog -> explicit cross-region rejection.
	opp := reg.Opposite()
	if c.belongsToOpposite(opp, requested, cfg) || c.belongsToOpposite(opp, stripped, cfg) {
		return ResolvedModel{}, modelNotFound(fmt.Sprintf("model %q belongs to %s and is not available on %s", requested, opp.ProviderID(), reg.ProviderID()))
	}

	return ResolvedModel{}, modelNotFound(fmt.Sprintf("model %q is not available on %s", requested, reg.ProviderID()))
}

func (c *Catalog) resolveUpstream(reg region.Region, cnProfile, requested, target string, cfg config.Config) (ResolvedModel, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return ResolvedModel{}, modelNotFound(fmt.Sprintf("model %q has an empty mapping target", requested))
	}
	prefix, _ := regionPrefixAndMapping(reg, cfg)
	bareTarget := stripRegionPrefix(target, prefix, string(reg)+":")
	if hasOppositePrefix(reg, target, cfg) || c.isOppositeExclusiveStatic(reg, cnProfile, bareTarget) {
		return ResolvedModel{}, modelNotFound(fmt.Sprintf("model %q maps to %q which belongs to the opposite region and is not available on %s", requested, target, reg.ProviderID()))
	}
	// A mapping target is trusted as an explicit user-configured upstream ID,
	// but if it is an upstream model present in (reg, cnProfile)'s catalog we still
	// attach its metadata.
	source := target
	if p := stripRegionPrefix(target, prefix, string(reg)+":"); p != target && c.hasInRegion(reg, cnProfile, p, cfg) {
		source = p
	}
	return c.buildResolved(reg, cnProfile, requested, source), nil
}

func (c *Catalog) buildResolved(reg region.Region, cnProfile, requested, upstream string) ResolvedModel {
	efforts, defaultEffort := c.EffortSpecForProfile(reg, cnProfile, upstream)
	resolved := ResolvedModel{
		Region:           reg,
		ExternalID:       requested,
		UpstreamID:       upstream,
		SupportedEfforts: efforts,
		DefaultEffort:    defaultEffort,
	}
	if len(efforts) > 0 {
		resolved.SupportsReasoning = true
		resolved.OnlyReasoning = true
	}
	return resolved
}

// hasInRegion reports whether id (exact or case-insensitive) exists in (reg, cnProfile)'s
// cached dynamic catalog or static catalog.
func (c *Catalog) hasInRegion(reg region.Region, cnProfile, id string, cfg config.Config) bool {
	_, ok := c.resolveInRegion(reg, cnProfile, id, cfg)
	return ok
}

func (c *Catalog) resolveInRegion(reg region.Region, cnProfile, id string, cfg config.Config) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", false
	}
	// dynamic cache strictly for (reg, cnProfile)
	for _, m := range c.cachedModelsForProfile(reg, cnProfile) {
		if strings.EqualFold(m.ID, id) {
			return m.ID, true
		}
	}
	// static catalog
	for _, m := range staticRemoteModels(reg) {
		if strings.EqualFold(m.ID, id) {
			return m.ID, true
		}
	}
	// configured mapping aliases/targets belong to reg, except raw targets
	// that are exclusively available in the opposite region.
	prefix, mapping := regionPrefixAndMapping(reg, cfg)
	if _, ok := lookupMapping(mapping, id); ok {
		return id, true
	}
	bare := stripRegionPrefix(id, prefix, string(reg)+":")
	if c.isOppositeExclusiveStatic(reg, cnProfile, bare) {
		return "", false
	}
	for _, target := range mapping {
		if strings.EqualFold(strings.TrimSpace(target), id) {
			return id, true
		}
	}
	return "", false
}

func (c *Catalog) belongsToOpposite(opp region.Region, model string, cfg config.Config) bool {
	model = strings.TrimSpace(model)
	if model == "" {
		return false
	}
	// Opposing mapping alias or target.
	oppPrefix, oppMapping := regionPrefixAndMapping(opp, cfg)
	if _, ok := lookupMapping(oppMapping, model); ok {
		return true
	}
	stripped := stripRegionPrefix(model, oppPrefix, string(opp)+":")
	if stripped != model {
		if _, ok := lookupMapping(oppMapping, stripped); ok {
			return true
		}
	}
	// Opposing catalog (static or any cached dynamic profile of opp).
	for _, candidate := range []string{stripped, model} {
		if candidate == "" {
			continue
		}
		if isStaticModel(opp, candidate) {
			return true
		}
		for _, m := range c.cachedModelsAnyProfile(opp) {
			if strings.EqualFold(m.ID, candidate) {
				return true
			}
		}
	}
	return false
}

func hasOppositePrefix(reg region.Region, requested string, cfg config.Config) bool {
	lower := strings.ToLower(strings.TrimSpace(requested))
	if lower == "" {
		return false
	}
	opp := reg.Opposite()
	ownPrefix := ""
	oppPrefix := ""
	if reg == region.RegionCN {
		ownPrefix = strings.ToLower(strings.TrimSpace(cfg.CNModelPrefix))
		oppPrefix = strings.ToLower(strings.TrimSpace(cfg.GlobalModelPrefix))
	} else {
		ownPrefix = strings.ToLower(strings.TrimSpace(cfg.GlobalModelPrefix))
		oppPrefix = strings.ToLower(strings.TrimSpace(cfg.CNModelPrefix))
	}
	ownTag := string(reg) + ":"
	oppTag := string(opp) + ":"

	// Longest matching prefix from each region decides ownership.
	ownMatch := 0
	if strings.HasPrefix(lower, ownTag) {
		ownMatch = len(ownTag)
	}
	if ownPrefix != "" && strings.HasPrefix(lower, ownPrefix) && len(ownPrefix) > ownMatch {
		ownMatch = len(ownPrefix)
	}
	oppMatch := 0
	if strings.HasPrefix(lower, oppTag) {
		oppMatch = len(oppTag)
	}
	if oppPrefix != "" && strings.HasPrefix(lower, oppPrefix) && len(oppPrefix) > oppMatch {
		oppMatch = len(oppPrefix)
	}
	if oppMatch == 0 {
		return false
	}
	if oppMatch >= len(oppTag) && !(ownMatch > oppMatch) {
		// Literal opposite tag always rejects unless the configured own
		// prefix explicitly starts with it and is strictly longer.
		return true
	}
	return !(ownMatch > oppMatch)
}

func isStaticModel(reg region.Region, id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	for _, m := range staticRemoteModels(reg) {
		if strings.EqualFold(m.ID, id) {
			return true
		}
	}
	return false
}

func (c *Catalog) isOppositeExclusiveStatic(reg region.Region, cnProfile, id string) bool {
	id = strings.TrimSpace(id)
	if id == "" || !isStaticModel(reg.Opposite(), id) || isStaticModel(reg, id) {
		return false
	}
	for _, m := range c.cachedModelsForProfile(reg, cnProfile) {
		if strings.EqualFold(m.ID, id) {
			return false
		}
	}
	return true
}

func lookupMapping(mapping map[string]string, key string) (string, bool) {
	if len(mapping) == 0 {
		return "", false
	}
	if target, ok := mapping[key]; ok && strings.TrimSpace(target) != "" {
		return strings.TrimSpace(target), true
	}
	lowerKey := strings.ToLower(key)
	for k, v := range mapping {
		if strings.ToLower(k) == lowerKey && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// stripRegionPrefix removes an optional configured prefix or "<reg>:" tag.
func stripRegionPrefix(model, prefix, ownTag string) string {
	if prefix != "" && hasPrefixFold(model, prefix) {
		return model[len(prefix):]
	}
	if ownTag != "" && hasPrefixFold(model, ownTag) {
		return model[len(ownTag):]
	}
	return model
}

func applyPrefix(prefix, id string) string {
	if prefix == "" {
		return id
	}
	if hasPrefixFold(id, prefix) {
		return id
	}
	return prefix + id
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func modelNotFound(message string) *pluginabi.Error {
	return &pluginabi.Error{
		Code:       pluginabi.ErrorCodeModelNotFound,
		Message:    message,
		HTTPStatus: http.StatusNotFound,
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func normalizeEfforts(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, e := range in {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if _, ok := seen[e]; ok {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func containsFold(list []string, target string) bool {
	for _, v := range list {
		if strings.EqualFold(v, target) {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func firstPositiveInt64(vals ...int64) int64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// insertion sort keeps this allocation-light and deterministic
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
