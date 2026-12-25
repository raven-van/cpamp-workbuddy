// Package quota implements CPA v8's pluginapi.QuotaProvider for WorkBuddy
// CN and Global credits, producing CPAMP v2 /v8/management/plugins/<id>/quota
// compatible payloads.
package quota

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	// quotaIdentifier is the provider key reported by Identifier.
	quotaIdentifier = "workbuddy"
	// quotaDisplayName is the user-facing quota provider label.
	quotaDisplayName = "WorkBuddy Credits"

	// userResourceProductCode is the WorkBuddy credit resource product.
	userResourceProductCode = "p_tcaca"
	// userResourcePageSize bounds the single resource listing request.
	userResourcePageSize = 100

	// packageEndLayout is the UTC+8 wall-clock timestamp format used by the
	// billing endpoints for package expiry / cycle boundary fields.
	packageEndLayout = "2006-01-02 15:04:05"
	// packageEndHorizonYears is the far-future package end filter window.
	packageEndHorizonYears = 101

	// expiringSoonWindow is how far ahead a package expiry counts as
	// "expiring soon".
	expiringSoonWindow = 7 * 24 * time.Hour

	// authRejectedCode is the upstream business code for an invalidated token.
	authRejectedCode = 12153
)

// cstZone is the fixed UTC+8 wall-clock zone used by upstream billing fields.
var cstZone = time.FixedZone("CST", 8*3600)

// PackageInfo describes one active credit package.
type PackageInfo struct {
	Name              string
	Remaining         float64
	Used              float64
	Total             float64
	CycleEndTime      time.Time
	RemainingFraction float64
	Unlimited         bool `json:"unlimited,omitempty"`
}

// BalanceSummary is the aggregated credit balance of a single credential.
type BalanceSummary struct {
	Region         region.Region
	Remaining      float64
	Used           float64
	Total          float64
	ActivePackages int
	ExpiringSoon   float64
	Plan           string
	Packages       []PackageInfo
	FetchedAt      time.Time
	Unlimited      bool `json:"unlimited,omitempty"`
}

// Provider implements pluginapi.QuotaProvider for WorkBuddy.
type Provider struct {
	httpClient hostclient.HTTPClient
	logger     hostclient.Logger
	cfgFn      func() config.Config

	mu              sync.RWMutex
	clock           func() time.Time
	balanceObserver func(authstore.Credential, BalanceSummary)
}

var _ pluginapi.QuotaProvider = (*Provider)(nil)

// New constructs a WorkBuddy quota Provider.
func New(httpClient hostclient.HTTPClient, logger hostclient.Logger, cfgFn func() config.Config) *Provider {
	return &Provider{
		httpClient: httpClient,
		logger:     logger,
		cfgFn:      cfgFn,
	}
}

// SetClock overrides the provider clock (used by tests and deterministic callers).
func (p *Provider) SetClock(fn func() time.Time) {
	p.mu.Lock()
	p.clock = fn
	p.mu.Unlock()
}

// SetBalanceObserver registers an optional callback invoked whenever
// FetchBalance succeeds, allowing status views to stay synced with on-demand
// QuotaProvider queries.
func (p *Provider) SetBalanceObserver(fn func(authstore.Credential, BalanceSummary)) {
	p.mu.Lock()
	p.balanceObserver = fn
	p.mu.Unlock()
}

type suppressObserverKey struct{}

// WithObserverSuppressed returns a context that prevents FetchBalance from
// invoking the registered balance observer. Scheduler-initiated balance
// fetches use it because the scheduler already records the snapshot with full
// account context (key, auth_index, disabled state) and would otherwise
// observe the same balance twice.
func WithObserverSuppressed(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, suppressObserverKey{}, true)
}

func observerSuppressed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(suppressObserverKey{}).(bool)
	return v
}

func (p *Provider) now() time.Time {
	p.mu.RLock()
	fn := p.clock
	p.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (p *Provider) config() config.Config {
	if p != nil && p.cfgFn != nil {
		return p.cfgFn()
	}
	return config.Default()
}

func (p *Provider) log(ctx context.Context, level, message string, fields map[string]any) {
	if p != nil && p.logger != nil {
		p.logger.Log(ctx, level, message, fields)
	}
}

// Identifier returns the quota provider key handled by this plugin.
func (p *Provider) Identifier() string {
	return quotaIdentifier
}

// DescribeQuota reports supported providers and capabilities.
func (p *Provider) DescribeQuota(_ context.Context, _ pluginapi.QuotaDescribeRequest) (pluginapi.QuotaDescribeResponse, error) {
	return pluginapi.QuotaDescribeResponse{
		SupportedProviders: []string{region.ProviderCN, region.ProviderGlobal},
		DisplayName:        quotaDisplayName,
		SupportsReset:      false,
	}, nil
}

// ResetQuota reports that WorkBuddy credit quotas cannot be reset manually.
func (p *Provider) ResetQuota(_ context.Context, _ pluginapi.QuotaResetRequest) (pluginapi.QuotaResetResponse, error) {
	return pluginapi.QuotaResetResponse{
		Success: false,
		Message: "WorkBuddy credit quota cannot be reset manually",
	}, nil
}

// FetchQuota loads and normalizes credit quota for the requested credential.
func (p *Provider) FetchQuota(ctx context.Context, req pluginapi.QuotaFetchRequest) (pluginapi.QuotaFetchResponse, error) {
	cred, err := credentialFromRequest(req)
	if err != nil {
		return pluginapi.QuotaFetchResponse{}, err
	}
	summary, err := p.FetchBalance(ctx, cred)
	if err != nil {
		return pluginapi.QuotaFetchResponse{}, err
	}
	return buildFetchResponse(summary), nil
}

// credentialFromRequest decodes the credential carried by a quota request.
func credentialFromRequest(req pluginapi.QuotaFetchRequest) (authstore.Credential, error) {
	if len(bytes.TrimSpace(req.StorageJSON)) > 0 {
		cred, handled, err := authstore.Parse(req.StorageJSON, req.Provider)
		if err != nil {
			return authstore.Credential{}, &pluginabi.Error{
				Code:       "request_scoped",
				Message:    fmt.Sprintf("decode credential: %v", err),
				HTTPStatus: http.StatusBadRequest,
			}
		}
		if !handled {
			return authstore.Credential{}, &pluginabi.Error{
				Code:       "request_scoped",
				Message:    "credential is not a WorkBuddy credential",
				HTTPStatus: http.StatusBadRequest,
			}
		}
		return cred, nil
	}
	return authstore.Credential{}, &pluginabi.Error{
		Code:       "request_scoped",
		Message:    "missing WorkBuddy credential payload",
		HTTPStatus: http.StatusBadRequest,
	}
}

// FetchBalance queries upstream credit resources for cred and aggregates them.
func (p *Provider) FetchBalance(ctx context.Context, cred authstore.Credential) (BalanceSummary, error) {
	if p == nil {
		return BalanceSummary{}, errors.New("quota provider is nil")
	}
	if p.httpClient == nil {
		return BalanceSummary{}, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeTransientTransport,
			Message:    "host http client is not initialized",
			HTTPStatus: http.StatusBadGateway,
		}
	}
	now := p.now()
	reg := cred.RegionEnum()
	cfg := p.config()
	ep := cfg.EndpointsForProfile(reg, cred.EffectiveCNProfile())
	headers := region.BillingHeaders(reg, ep, cfg.HeaderOptions(), cred.AccountContext())

	respData, err := p.fetchUserResource(ctx, reg, ep, headers, now)
	if err != nil {
		return BalanceSummary{}, err
	}

	summary := aggregatePersonalPackages(reg, respData, now)

	if len(summary.Packages) == 0 && strings.TrimSpace(cred.EnterpriseID) != "" {
		ent, err := p.fetchEnterpriseUsage(ctx, ep, headers)
		if err != nil {
			return BalanceSummary{}, err
		}
		summary = aggregateEnterpriseUsage(reg, ent, now)
	}

	summary.FetchedAt = now
	if !observerSuppressed(ctx) {
		p.mu.RLock()
		observer := p.balanceObserver
		p.mu.RUnlock()
		if observer != nil {
			observer(cred, summary)
		}
	}
	return summary, nil
}

// fetchUserResource posts the personal resource query, trying the region's
// ordered paths and falling back on HTTP 404.
func (p *Provider) fetchUserResource(ctx context.Context, reg region.Region, ep region.Endpoints, headers http.Header, now time.Time) (userResourceData, error) {
	body, err := json.Marshal(map[string]any{
		"PageNumber":               1,
		"PageSize":                 userResourcePageSize,
		"ProductCode":              userResourceProductCode,
		"Status":                   []int{0, 3},
		"PackageEndTimeRangeBegin": now.In(cstZone).Format(packageEndLayout),
		"PackageEndTimeRangeEnd":   now.Add(packageEndHorizonYears * 365 * 24 * time.Hour).In(cstZone).Format(packageEndLayout),
	})
	if err != nil {
		return userResourceData{}, fmt.Errorf("marshal user resource request: %w", err)
	}

	paths := region.UserResourcePaths(reg)
	for i, path := range paths {
		raw, err := p.postJSON(ctx, ep.BillingBase+path, headers, body)
		if err != nil {
			var httpErr *httpStatusError
			if errors.As(err, &httpErr) && httpErr.statusCode == http.StatusNotFound {
				// Fall through to the next path on 404; the final path (or an
				// exhausted fallback list) returns a structured error.
				if i < len(paths)-1 {
					continue
				}
				return userResourceData{}, classifyHTTPStatus(http.StatusNotFound, httpErr.body)
			}
			return userResourceData{}, err
		}
		data, err := decodeUserResource(raw)
		if err != nil {
			return userResourceData{}, err
		}
		return data, nil
	}
	return userResourceData{}, errors.New("no user resource endpoint configured")
}

// fetchEnterpriseUsage posts the enterprise usage query.
func (p *Provider) fetchEnterpriseUsage(ctx context.Context, ep region.Endpoints, headers http.Header) (enterpriseUsageData, error) {
	raw, err := p.postJSON(ctx, ep.BillingBase+region.EnterpriseUsagePath, headers, []byte("{}"))
	if err != nil {
		return enterpriseUsageData{}, err
	}
	return decodeEnterpriseUsage(raw)
}

// postJSON executes a POST request through the host HTTP client and returns the
// raw response body, converting non-2xx statuses into structured errors.
func (p *Provider) postJSON(ctx context.Context, url string, headers http.Header, body []byte) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	resp, err := p.httpClient.HTTPDo(ctx, pluginapi.HTTPRequest{
		Method:  http.MethodPost,
		URL:     url,
		Headers: headers.Clone(),
		Body:    body,
	})
	if err != nil {
		return nil, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeTransientTransport,
			Message:    fmt.Sprintf("billing request failed: %v", err),
			Retryable:  true,
			HTTPStatus: http.StatusBadGateway,
		}
	}
	if err := classifyHTTPStatus(resp.StatusCode, resp.Body); err != nil {
		if resp.StatusCode == http.StatusNotFound {
			return nil, &httpStatusError{statusCode: resp.StatusCode, body: resp.Body}
		}
		return nil, err
	}
	return resp.Body, nil
}

// httpStatusError carries a raw non-2xx upstream status for fallback decisions.
type httpStatusError struct {
	statusCode int
	body       []byte
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("upstream returned HTTP %d", e.statusCode)
}

// classifyHTTPStatus converts a non-2xx upstream response into a structured error.
func classifyHTTPStatus(statusCode int, body []byte) error {
	if statusCode >= 200 && statusCode < 300 {
		return nil
	}
	switch statusCode {
	case http.StatusUnauthorized:
		return &pluginabi.Error{
			Code:             "authentication_error",
			Message:          "WorkBuddy credential rejected (HTTP 401)",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	case http.StatusTooManyRequests:
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeTransientRateLimit,
			Message:    "WorkBuddy billing rate limited (HTTP 429)",
			Retryable:  true,
			HTTPStatus: http.StatusTooManyRequests,
		}
	default:
		msg := strings.TrimSpace(string(body))
		if len(msg) > 256 {
			msg = msg[:256]
		}
		if msg == "" {
			msg = fmt.Sprintf("upstream returned HTTP %d", statusCode)
		}
		return &pluginabi.Error{
			Code:       fmt.Sprintf("upstream_http_%d", statusCode),
			Message:    msg,
			Retryable:  statusCode >= 500,
			HTTPStatus: statusCode,
		}
	}
}

// upstreamEnvelope is the shared billing JSON envelope.
type upstreamEnvelope struct {
	Code flexInt         `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// decodeEnvelope unmarshals the billing envelope and enforces business code 0.
func decodeEnvelope(raw []byte) (json.RawMessage, error) {
	var env upstreamEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, &pluginabi.Error{
			Code:       "upstream_parse_error",
			Message:    fmt.Sprintf("decode billing response: %v", err),
			HTTPStatus: http.StatusBadGateway,
		}
	}
	if env.Code.Int64() == authRejectedCode {
		return nil, &pluginabi.Error{
			Code:             "authentication_error",
			Message:          "WorkBuddy session revoked (code 12153)",
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		}
	}
	if env.Code.Int64() != 0 {
		return nil, &pluginabi.Error{
			Code:       fmt.Sprintf("upstream_business_%d", env.Code.Int64()),
			Message:    nonEmpty(env.Msg, fmt.Sprintf("upstream business error %d", env.Code.Int64())),
			HTTPStatus: http.StatusBadGateway,
		}
	}
	return env.Data, nil
}

// userResourceData mirrors data.Response.Data of get-user-resource.
type userResourceData struct {
	TotalDosage float64
	Accounts    []userResourceAccount
}

// userResourceAccount mirrors one entry of data.Response.Data.Accounts.
type userResourceAccount struct {
	PackageName         string
	CycleEndTime        string
	CapacitySize        float64
	CapacityRemain      float64
	CapacityUsed        float64
	CycleCapacitySize   float64
	CycleCapacityRemain float64
	CycleCapacityUsed   float64
	CapacityUnit        string
	OriginUnit          string
}

type rawUserResourceData struct {
	Response struct {
		Data struct {
			TotalDosage flexFloat `json:"TotalDosage"`
			Accounts    []struct {
				PackageName         string    `json:"PackageName"`
				CycleEndTime        string    `json:"CycleEndTime"`
				CapacitySize        flexFloat `json:"CapacitySize"`
				CapacityRemain      flexFloat `json:"CapacityRemain"`
				CapacityUsed        flexFloat `json:"CapacityUsed"`
				CycleCapacitySize   flexFloat `json:"CycleCapacitySize"`
				CycleCapacityRemain flexFloat `json:"CycleCapacityRemain"`
				CycleCapacityUsed   flexFloat `json:"CycleCapacityUsed"`
				CapacityUnit        string    `json:"CapacityUnit"`
				OriginUnit          string    `json:"OriginUnit"`
			} `json:"Accounts"`
		} `json:"Data"`
	} `json:"Response"`
}

func decodeUserResource(raw []byte) (userResourceData, error) {
	dataRaw, err := decodeEnvelope(raw)
	if err != nil {
		return userResourceData{}, err
	}
	if len(bytes.TrimSpace(dataRaw)) == 0 || string(bytes.TrimSpace(dataRaw)) == "null" {
		return userResourceData{}, nil
	}
	var parsed rawUserResourceData
	if err := json.Unmarshal(dataRaw, &parsed); err != nil {
		return userResourceData{}, &pluginabi.Error{
			Code:       "upstream_parse_error",
			Message:    fmt.Sprintf("decode user resource data: %v", err),
			HTTPStatus: http.StatusBadGateway,
		}
	}
	out := userResourceData{TotalDosage: parsed.Response.Data.TotalDosage.Float64()}
	for _, acct := range parsed.Response.Data.Accounts {
		out.Accounts = append(out.Accounts, userResourceAccount{
			PackageName:         acct.PackageName,
			CycleEndTime:        acct.CycleEndTime,
			CapacitySize:        acct.CapacitySize.Float64(),
			CapacityRemain:      acct.CapacityRemain.Float64(),
			CapacityUsed:        acct.CapacityUsed.Float64(),
			CycleCapacitySize:   acct.CycleCapacitySize.Float64(),
			CycleCapacityRemain: acct.CycleCapacityRemain.Float64(),
			CycleCapacityUsed:   acct.CycleCapacityUsed.Float64(),
			CapacityUnit:        acct.CapacityUnit,
			OriginUnit:          acct.OriginUnit,
		})
	}
	return out, nil
}

// enterpriseUsageData mirrors data of get-enterprise-user-usage.
type enterpriseUsageData struct {
	LimitNum     float64
	Credit       float64
	CycleEndTime string
}

type rawEnterpriseUsageData struct {
	LimitNum     flexFloat `json:"limitNum"`
	Credit       flexFloat `json:"credit"`
	CycleEndTime string    `json:"cycleEndTime"`
}

func decodeEnterpriseUsage(raw []byte) (enterpriseUsageData, error) {
	dataRaw, err := decodeEnvelope(raw)
	if err != nil {
		return enterpriseUsageData{}, err
	}
	var parsed rawEnterpriseUsageData
	if len(bytes.TrimSpace(dataRaw)) > 0 && string(bytes.TrimSpace(dataRaw)) != "null" {
		if err := json.Unmarshal(dataRaw, &parsed); err != nil {
			return enterpriseUsageData{}, &pluginabi.Error{
				Code:       "upstream_parse_error",
				Message:    fmt.Sprintf("decode enterprise usage data: %v", err),
				HTTPStatus: http.StatusBadGateway,
			}
		}
	}
	return enterpriseUsageData{
		LimitNum:     parsed.LimitNum.Float64(),
		Credit:       parsed.Credit.Float64(),
		CycleEndTime: parsed.CycleEndTime,
	}, nil
}

// aggregatePersonalPackages filters, clamps, and sums credit packages.
func aggregatePersonalPackages(reg region.Region, data userResourceData, now time.Time) BalanceSummary {
	summary := BalanceSummary{Region: reg}
	activeCount := 0
	for _, acct := range data.Accounts {
		if !isCreditPackage(acct.CapacityUnit, acct.OriginUnit) {
			continue
		}
		pkg := buildPackage(acct, now)
		summary.Packages = append(summary.Packages, pkg)
		summary.Remaining += pkg.Remaining
		summary.Used += pkg.Used
		summary.Total += pkg.Total
		if pkg.Remaining > 0 || pkg.Unlimited {
			activeCount++
			if isExpiringSoon(pkg.CycleEndTime, now) {
				summary.ExpiringSoon += pkg.Remaining
			}
		}
	}
	summary.ActivePackages = activeCount
	if len(summary.Packages) > 0 {
		if dosage := data.TotalDosage; dosage > summary.Total {
			summary.Total = dosage
			if derived := summary.Total - summary.Remaining; derived > summary.Used {
				summary.Used = derived
			}
		}
	}
	summary.Plan = planForPackages(reg, summary.Packages)
	return summary
}

// aggregateEnterpriseUsage builds a summary from the enterprise usage endpoint.
func aggregateEnterpriseUsage(reg region.Region, data enterpriseUsageData, now time.Time) BalanceSummary {
	summary := BalanceSummary{Region: reg}
	cycleEnd := parseCycleEndTime(data.CycleEndTime)
	if data.LimitNum < 0 {
		// -1 (or any negative) marks an unlimited plan allocation.
		used := math.Max(0, data.Credit)
		summary.Plan = "企业无限版"
		summary.Used = used
		summary.Unlimited = true
		summary.Packages = []PackageInfo{{
			Name:              "企业无限版",
			Remaining:         0,
			Used:              used,
			Total:             0,
			CycleEndTime:      cycleEnd,
			RemainingFraction: 1,
			Unlimited:         true,
		}}
		summary.ActivePackages = 1
		return summary
	}
	total := math.Max(0, data.LimitNum)
	used := math.Max(0, data.Credit)
	if used > total {
		used = total
	}
	remain := math.Max(0, total-used)
	pkg := PackageInfo{
		Name:              "企业版",
		Remaining:         remain,
		Used:              used,
		Total:             total,
		CycleEndTime:      cycleEnd,
		RemainingFraction: fraction(remain, total),
	}
	summary.Packages = []PackageInfo{pkg}
	summary.ActivePackages = 1
	summary.Remaining = remain
	summary.Used = used
	summary.Total = total
	summary.Plan = "企业版"
	if isExpiringSoon(cycleEnd, now) {
		summary.ExpiringSoon = remain
	}
	return summary
}

// isCreditPackage reports whether a package is denominated in credits.
// Empty unit fields are treated as credits for backwards compatibility.
func isCreditPackage(capacityUnit, originUnit string) bool {
	capUnit := strings.TrimSpace(capacityUnit)
	origUnit := strings.TrimSpace(originUnit)
	if capUnit == "" && origUnit == "" {
		return true
	}
	if capUnit != "" && !isCreditUnit(capUnit) {
		return false
	}
	if origUnit != "" && !isCreditUnit(origUnit) {
		return false
	}
	return true
}

func isCreditUnit(unit string) bool {
	return strings.EqualFold(unit, "credits") || strings.EqualFold(unit, "credit")
}

// buildPackage computes a normalized PackageInfo from one upstream account.
func buildPackage(acct userResourceAccount, now time.Time) PackageInfo {
	var size, remain, used float64
	if acct.CycleCapacitySize > 0 {
		size = acct.CycleCapacitySize
		remain = acct.CycleCapacityRemain
		used = acct.CycleCapacityUsed
	} else {
		size = acct.CapacitySize
		remain = acct.CapacityRemain
		used = acct.CapacityUsed
	}
	if size < 0 {
		size = 0
	}
	remain = clamp(remain, 0, size)
	used = math.Max(size-remain, used)
	if used < 0 {
		used = 0
	}
	_ = now
	return PackageInfo{
		Name:              strings.TrimSpace(acct.PackageName),
		Remaining:         remain,
		Used:              used,
		Total:             size,
		CycleEndTime:      parseCycleEndTime(acct.CycleEndTime),
		RemainingFraction: fraction(remain, size),
	}
}

// parseCycleEndTime parses a UTC+8 wall-clock timestamp into an absolute time.
func parseCycleEndTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.ParseInLocation(packageEndLayout, raw, cstZone); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

func isExpiringSoon(cycleEnd, now time.Time) bool {
	if cycleEnd.IsZero() || cycleEnd.Before(now) {
		return false
	}
	deadline := now.Add(expiringSoonWindow)
	return !cycleEnd.After(deadline)
}

func planForPackages(_ region.Region, pkgs []PackageInfo) string {
	if len(pkgs) == 0 {
		return "无可用积分"
	}
	const (
		planRankPromo = iota
		planRankBlank
		planRankUnknown
		planRankFree
		planRankTrial
		planRankPaid
	)
	bestRank := -1
	bestLabel := ""
	distinct := make(map[string]struct{})
	for _, pkg := range pkgs {
		if pkg.Remaining <= 0 && !pkg.Unlimited {
			continue
		}
		name := rawPackageName(pkg.Name)
		distinct[name] = struct{}{}

		label := "套餐"
		rank := planRankBlank
		if name != "" {
			label = localizePlanName(name)
			rank = planRankUnknown
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "enterprise plan", "企业版", "enterprise unlimited", "企业无限版":
				rank = planRankPaid
			case "个人体验版":
				rank = planRankTrial
			case "free plan subscription", "个人免费版":
				rank = planRankFree
			default:
				if isPromoPackageName(name) {
					rank = planRankPromo
				}
			}
		}
		if rank > bestRank || (rank == bestRank && (bestLabel == "" || label < bestLabel)) {
			bestRank = rank
			bestLabel = label
		}
	}
	if len(distinct) == 0 {
		return "积分已耗尽"
	}
	if bestRank == planRankPromo {
		return "个人版"
	}
	if bestRank > planRankPromo || len(distinct) == 1 {
		return bestLabel
	}
	return "个人版"
}

// rawPackageName trims redundant vendor prefixes while preserving the raw
// upstream package identity used for grouping.
func rawPackageName(raw string) string {
	name := strings.TrimSpace(raw)
	for _, prefix := range []string{"Buddy AI ", "Buddy AI", "WorkBuddy ", "CodeBuddy "} {
		if strings.HasPrefix(name, prefix) {
			if rest := strings.TrimSpace(strings.TrimPrefix(name, prefix)); rest != "" {
				return rest
			}
		}
	}
	return name
}

// localizePackageDisplay maps known upstream package names to concise Chinese
// bucket labels. Unknown names are preserved unchanged.
func localizePackageDisplay(raw string) string {
	name := strings.TrimSpace(raw)
	switch strings.ToLower(name) {
	case "free plan subscription":
		return "免费额度"
	case "bonus pack":
		return "奖励积分"
	case "check-in bonus credits":
		return "签到积分"
	case "个人免费版":
		return "免费版"
	case "个人体验版":
		return "体验版"
	case "enterprise plan", "企业版":
		return "企业版"
	case "enterprise unlimited", "企业无限版":
		return "企业无限版"
	default:
		return name
	}
}

// localizePlanName maps known raw package names to concise Chinese plan names.
func localizePlanName(raw string) string {
	name := rawPackageName(raw)
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "free plan subscription", "个人免费版":
		return "免费版"
	case "个人体验版":
		return "体验版"
	case "enterprise plan", "企业版":
		return "企业版"
	case "enterprise unlimited", "企业无限版":
		return "企业无限版"
	default:
		return localizePackageDisplay(name)
	}
}

func isPromoPackageName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{"裂变", "拉新", "权益包", "邀请", "签到", "活动", "奖励", "运营", "赠送", "bonus", "promo", "gift", "referral", "checkin", "reward", "campaign"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func clamp(v, lo, hi float64) float64 {
	if math.IsNaN(v) {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func fraction(remain, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return clamp(remain/total, 0, 1)
}

func nonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

const maxMergedPackageBuckets = 6

type mergedPackageGroup struct {
	RawName           string
	DisplayName       string
	Remaining         float64
	Used              float64
	Total             float64
	ActiveCount       int
	EarliestActiveEnd time.Time
	Promo             bool
}

// mergeActivePackages groups packages by raw upstream package name, localizes
// only the display label, and excludes fully depleted groups (Remaining <= 0)
// so CPAMP does not flood the UI or flag healthy accounts as rate-limited.
func mergeActivePackages(pkgs []PackageInfo) []mergedPackageGroup {
	byName := make(map[string]*mergedPackageGroup)
	for _, pkg := range pkgs {
		rawName := rawPackageName(pkg.Name)
		key := rawName
		displayName := localizePackageDisplay(rawName)
		if rawName == "" {
			key = "\x00package"
			displayName = "套餐"
		}
		g, ok := byName[key]
		if !ok {
			g = &mergedPackageGroup{
				RawName:     key,
				DisplayName: displayName,
				Promo:       isPromoPackageName(rawName),
			}
			byName[key] = g
		}
		g.Remaining += pkg.Remaining
		g.Used += pkg.Used
		g.Total += pkg.Total
		if pkg.Remaining > 0 || pkg.Unlimited {
			g.ActiveCount++
			if !pkg.CycleEndTime.IsZero() && (g.EarliestActiveEnd.IsZero() || pkg.CycleEndTime.Before(g.EarliestActiveEnd)) {
				g.EarliestActiveEnd = pkg.CycleEndTime
			}
		}
	}

	out := make([]mergedPackageGroup, 0, len(byName))
	for _, g := range byName {
		if g.Remaining <= 0 || g.ActiveCount == 0 {
			continue
		}
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Promo != out[j].Promo {
			return !out[i].Promo
		}
		if out[i].Remaining != out[j].Remaining {
			return out[i].Remaining > out[j].Remaining
		}
		if out[i].DisplayName != out[j].DisplayName {
			return out[i].DisplayName < out[j].DisplayName
		}
		return out[i].RawName < out[j].RawName
	})
	if len(out) > maxMergedPackageBuckets {
		out = out[:maxMergedPackageBuckets]
	}
	return out
}

func formatCreditsNumber(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	rounded := math.Round(v*100) / 100
	if rounded == 0 {
		return "0"
	}
	s := strconv.FormatFloat(rounded, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	return s
}

func formatCreditsPair(remaining, total float64) string {
	return fmt.Sprintf("%s / %s 积分", formatCreditsNumber(remaining), formatCreditsNumber(total))
}

// buildFetchResponse maps a BalanceSummary onto CPAMP v2's generic quota payload.
// It emits one concise overview bucket plus merged active package buckets
// (excluding depleted 0% packages) and non-redundant summary metrics.
func buildFetchResponse(summary BalanceSummary) pluginapi.QuotaFetchResponse {
	reg := summary.Region
	resp := pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{
			Plan:     reg.DisplayName(),
			TierName: summary.Plan,
			TierID:   string(reg),
		},
	}

	if summary.ExpiringSoon > 0 {
		resp.Summary = append(resp.Summary, pluginapi.QuotaMetric{
			Key:    "expiring_7d",
			Label:  "即将过期(7天)",
			Value:  math.Round(summary.ExpiringSoon*100) / 100,
			Unit:   "积分",
			Format: "number",
		})
	}
	if summary.ActivePackages > 0 && !summary.Unlimited {
		resp.Summary = append(resp.Summary, pluginapi.QuotaMetric{
			Key:    "active_packages",
			Label:  "有效套餐包",
			Value:  float64(summary.ActivePackages),
			Format: "number",
		})
	}
	if len(resp.Summary) == 0 {
		if summary.Unlimited {
			resp.Summary = append(resp.Summary, pluginapi.QuotaMetric{
				Key:    "credits_used",
				Label:  "已用积分",
				Value:  math.Round(summary.Used*100) / 100,
				Unit:   "积分",
				Format: "number",
			})
		} else {
			resp.Summary = append(resp.Summary, pluginapi.QuotaMetric{
				Key:    "credits_remaining",
				Label:  "剩余积分",
				Value:  math.Round(summary.Remaining*100) / 100,
				Unit:   "积分",
				Format: "number",
			})
		}
	}

	overview := pluginapi.QuotaBucket{
		Window:            "总积分",
		RemainingFraction: fraction(summary.Remaining, summary.Total),
		ResetTime:         earliestActiveResetRFC3339(summary.Packages),
		Description:       formatCreditsPair(summary.Remaining, summary.Total),
	}
	if summary.Unlimited {
		overview.RemainingFraction = 1
		overview.Description = fmt.Sprintf("无限（已用 %s 积分）", formatCreditsNumber(summary.Used))
	}

	buckets := []pluginapi.QuotaBucket{overview}
	if !summary.Unlimited {
		merged := mergeActivePackages(summary.Packages)
		if len(merged) >= 2 {
			for _, g := range merged {
				windowLabel := g.DisplayName
				if g.ActiveCount > 1 {
					windowLabel = fmt.Sprintf("%s (%d)", g.DisplayName, g.ActiveCount)
				}
				reset := ""
				if !g.EarliestActiveEnd.IsZero() {
					reset = g.EarliestActiveEnd.UTC().Format(time.RFC3339)
				}
				buckets = append(buckets, pluginapi.QuotaBucket{
					Window:            windowLabel,
					RemainingFraction: fraction(g.Remaining, g.Total),
					ResetTime:         reset,
					Description:       formatCreditsPair(g.Remaining, g.Total),
				})
			}
		}
	}

	resp.Groups = append(resp.Groups, pluginapi.QuotaGroup{
		DisplayName: "",
		Buckets:     buckets,
	})
	return resp
}

// earliestActiveResetRFC3339 returns the earliest non-zero package expiry as
// RFC3339 UTC among packages that still have remaining credits (or unlimited).
func earliestActiveResetRFC3339(pkgs []PackageInfo) string {
	var earliest time.Time
	for _, pkg := range pkgs {
		if pkg.CycleEndTime.IsZero() {
			continue
		}
		if pkg.Remaining <= 0 && !pkg.Unlimited {
			continue
		}
		if earliest.IsZero() || pkg.CycleEndTime.Before(earliest) {
			earliest = pkg.CycleEndTime
		}
	}
	if earliest.IsZero() {
		return ""
	}
	return earliest.UTC().Format(time.RFC3339)
}

// flexFloat accepts JSON numbers and numeric strings.
type flexFloat struct {
	value float64
	set   bool
}

func (f *flexFloat) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil
		}
		f.value = v
		f.set = true
		return nil
	}
	var v float64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil
	}
	f.value = v
	f.set = true
	return nil
}

func (f flexFloat) Float64() float64 {
	if !f.set || math.IsNaN(f.value) || math.IsInf(f.value, 0) {
		return 0
	}
	return f.value
}

// flexInt accepts JSON numbers and numeric strings.
type flexInt struct {
	value int64
	set   bool
}

func (f *flexInt) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			f.value = v
			f.set = true
			return nil
		}
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			f.value = int64(v)
			f.set = true
		}
		return nil
	}
	var v int64
	if err := json.Unmarshal(trimmed, &v); err == nil {
		f.value = v
		f.set = true
		return nil
	}
	var fv float64
	if err := json.Unmarshal(trimmed, &fv); err == nil {
		f.value = int64(fv)
		f.set = true
	}
	return nil
}

func (f flexInt) Int64() int64 {
	if !f.set {
		return 0
	}
	return f.value
}
