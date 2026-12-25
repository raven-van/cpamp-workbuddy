package quota

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// recordingCall captures one outgoing host HTTP request.
type recordingCall struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
}

// fakeHTTPClient is a deterministic in-memory hostclient.HTTPClient.
type fakeHTTPClient struct {
	mu       sync.Mutex
	calls    []recordingCall
	handlers []func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

func (f *fakeHTTPClient) HTTPDo(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordingCall{
		Method:  req.Method,
		URL:     req.URL,
		Headers: req.Headers.Clone(),
		Body:    append([]byte(nil), req.Body...),
	})
	f.mu.Unlock()
	var last pluginapi.HTTPResponse
	for _, h := range f.handlers {
		resp, err := h(req)
		if err != nil {
			return pluginapi.HTTPResponse{}, err
		}
		if resp.StatusCode != 0 {
			return resp, nil
		}
		last = resp
	}
	if last.StatusCode == 0 {
		last.StatusCode = http.StatusNotFound
	}
	return last, nil
}

func (f *fakeHTTPClient) HTTPDoStream(context.Context, pluginapi.HTTPRequest) (*hostclient.HTTPStream, error) {
	return nil, errors.New("streaming not used by quota provider")
}

func (f *fakeHTTPClient) snapshot() []recordingCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordingCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func okJSON(body string) func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	return func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Headers:    http.Header{"Content-Type": []string{"application/json"}},
			Body:       []byte(body),
		}, nil
	}
}

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func newTestProvider(client *fakeHTTPClient, now time.Time) *Provider {
	p := New(client, nil, func() config.Config { return config.Default() })
	p.SetClock(fixedClock(now))
	return p
}

func cnCredential() authstore.Credential {
	return authstore.Credential{
		Type:        region.ProviderCN,
		Realm:       "cn",
		Region:      "cn",
		AccessToken: "cn-token",
		UID:         "uid-cn-1",
	}
}

func globalCredential() authstore.Credential {
	return authstore.Credential{
		Type:        region.ProviderGlobal,
		Realm:       "global",
		Region:      "global",
		AccessToken: "global-token",
		UID:         "uid-global-1",
	}
}

func TestIdentifierDescribeReset(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, time.Now())
	if got := p.Identifier(); got != "workbuddy" {
		t.Fatalf("Identifier() = %q, want %q", got, "workbuddy")
	}

	desc, err := p.DescribeQuota(context.Background(), pluginapi.QuotaDescribeRequest{})
	if err != nil {
		t.Fatalf("DescribeQuota: %v", err)
	}
	if desc.DisplayName != "WorkBuddy Credits" {
		t.Errorf("DisplayName = %q", desc.DisplayName)
	}
	if desc.SupportsReset {
		t.Errorf("SupportsReset = true, want false")
	}
	if len(desc.SupportedProviders) != 2 ||
		desc.SupportedProviders[0] != region.ProviderCN ||
		desc.SupportedProviders[1] != region.ProviderGlobal {
		t.Errorf("SupportedProviders = %v", desc.SupportedProviders)
	}

	reset, err := p.ResetQuota(context.Background(), pluginapi.QuotaResetRequest{})
	if err != nil {
		t.Fatalf("ResetQuota: %v", err)
	}
	if reset.Success {
		t.Errorf("ResetQuota Success = true")
	}
	if reset.Message != "WorkBuddy credit quota cannot be reset manually" {
		t.Errorf("ResetQuota Message = %q", reset.Message)
	}
}

func TestCNPersonalCreditPackages(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	// Packages:
	// - "Base": credits, CycleCapacitySize=1000/Remain=1200 (clamped to 1000), CycleUsed=0
	// - "Points": non-credit unit, must be filtered out
	// - "Bonus": credits, CapacitySize=300/Remain=100/Used=200 (fallback fields, CycleSize=0)
	// - "Soon": credits, CycleCapacitySize=50/Remain=50, expires in 2 days (UTC+8 wall clock)
	// - "Far": credits, CycleCapacitySize=200/Remain=150, expires in 30 days
	body := `{
		"code": 0,
		"msg": "ok",
		"data": {
			"Response": {
				"Data": {
					"TotalDosage": 1600,
					"Accounts": [
						{
							"PackageName": "Base",
							"CapacityUnit": "credits",
							"OriginUnit": "credits",
							"CycleEndTime": "2026-12-20 00:00:00",
							"CapacitySize": 500,
							"CapacityRemain": 500,
							"CapacityUsed": 0,
							"CycleCapacitySize": 1000,
							"CycleCapacityRemain": 1200,
							"CycleCapacityUsed": 0
						},
						{
							"PackageName": "Points",
							"CapacityUnit": "points",
							"OriginUnit": "points",
							"CycleCapacitySize": 99999,
							"CycleCapacityRemain": 99999
						},
						{
							"PackageName": "Bonus",
							"CapacitySize": 300,
							"CapacityRemain": 100,
							"CapacityUsed": 200,
							"CycleEndTime": "2027-06-01 00:00:00"
						},
						{
							"PackageName": "Soon",
							"CapacityUnit": "CREDITS",
							"CycleCapacitySize": 50,
							"CycleCapacityRemain": 50,
							"CycleEndTime": "2026-12-18 20:00:00"
						},
						{
							"PackageName": "Far",
							"CapacityUnit": "credits",
							"CycleCapacitySize": 200,
							"CycleCapacityRemain": 150,
							"CycleEndTime": "2027-01-15 20:00:00"
						}
					]
				}
			}
		}
	}`

	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){okJSON(body)}}
	p := newTestProvider(client, now)

	summary, err := p.FetchBalance(context.Background(), cnCredential())
	if err != nil {
		t.Fatalf("FetchBalance: %v", err)
	}

	calls := client.snapshot()
	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.Method != http.MethodPost {
		t.Errorf("method = %s, want POST", call.Method)
	}
	if !strings.HasSuffix(call.URL, "/v2/billing/meter/get-user-resource") {
		t.Errorf("url = %s, want CN /v2 path", call.URL)
	}
	if !strings.HasPrefix(call.URL, region.DefaultBillingBaseCN) {
		t.Errorf("url = %s, want CN billing base", call.URL)
	}
	if got := call.Headers.Get("Authorization"); got != "Bearer cn-token" {
		t.Errorf("Authorization = %q", got)
	}
	if got := call.Headers.Get("X-User-Id"); got != "uid-cn-1" {
		t.Errorf("X-User-Id = %q", got)
	}

	var reqBody map[string]any
	if err := json.Unmarshal(call.Body, &reqBody); err != nil {
		t.Fatalf("unmarshal request body: %v", err)
	}
	if reqBody["PageNumber"] != float64(1) || reqBody["PageSize"] != float64(100) {
		t.Errorf("paging = %v / %v", reqBody["PageNumber"], reqBody["PageSize"])
	}
	if reqBody["ProductCode"] != "p_tcaca" {
		t.Errorf("ProductCode = %v", reqBody["ProductCode"])
	}
	status, ok := reqBody["Status"].([]any)
	if !ok || len(status) != 2 || status[0] != float64(0) || status[1] != float64(3) {
		t.Errorf("Status = %v", reqBody["Status"])
	}
	if got, want := reqBody["PackageEndTimeRangeBegin"], "2026-12-16 20:00:00"; got != want {
		t.Errorf("RangeBegin = %v, want %v (UTC+8 wall clock)", got, want)
	}
	endStr, _ := reqBody["PackageEndTimeRangeEnd"].(string)
	if !strings.HasPrefix(endStr, "2127-") {
		t.Errorf("RangeEnd = %q, want +101y horizon", endStr)
	}

	// Points package excluded => 4 active packages.
	if summary.ActivePackages != 4 {
		t.Errorf("ActivePackages = %d, want 4", summary.ActivePackages)
	}
	if len(summary.Packages) != 4 {
		t.Fatalf("Packages = %d, want 4", len(summary.Packages))
	}
	if summary.Region != region.RegionCN {
		t.Errorf("Region = %q", summary.Region)
	}
	if summary.FetchedAt != now {
		t.Errorf("FetchedAt = %v, want %v", summary.FetchedAt, now)
	}

	// Remaining: 1000 + 100 + 50 + 150 = 1300.
	if summary.Remaining != 1300 {
		t.Errorf("Remaining = %v, want 1300", summary.Remaining)
	}
	// Used: sum = 0 + 200 + 0 + 50 = 250, then TotalDosage floor makes
	// derived = 1600 - 1300 = 300 > 250 => 300.
	if summary.Used != 300 {
		t.Errorf("Used = %v, want 300", summary.Used)
	}
	// Total: sum sizes = 1000 + 300 + 50 + 200 = 1550; TotalDosage=1600 > 1550 => 1600.
	if summary.Total != 1600 {
		t.Errorf("Total = %v, want 1600 (TotalDosage floor)", summary.Total)
	}
	// ExpiringSoon: "Soon" expires within 7 days => 50. "Base" ends 2026-12-20 00:00 UTC+8 = 2026-12-19 16:00Z, 3d16h => 1000.
	// "Base" also expires within 7 days of now (2026-12-16 12:00Z + 7d = 2026-12-23 12:00Z).
	if summary.ExpiringSoon != 1050 {
		t.Errorf("ExpiringSoon = %v, want 1050", summary.ExpiringSoon)
	}

	// Base: clamp remain 1200 -> 1000, fraction 1.0.
	var base PackageInfo
	for _, pkg := range summary.Packages {
		if pkg.Name == "Base" {
			base = pkg
		}
	}
	if base.Remaining != 1000 || base.Total != 1000 || base.RemainingFraction != 1 {
		t.Errorf("Base package = %+v", base)
	}
	// Base CycleEndTime "2026-12-20 00:00:00" UTC+8 => 2026-12-19T16:00:00Z.
	wantBaseEnd := time.Date(2026, 12, 19, 16, 0, 0, 0, time.UTC)
	if !base.CycleEndTime.Equal(wantBaseEnd) {
		t.Errorf("Base CycleEndTime = %v, want %v", base.CycleEndTime, wantBaseEnd)
	}

	// CPAMP mapping checks.
	resp, err := p.FetchQuota(context.Background(), pluginapi.QuotaFetchRequest{
		Provider:    region.ProviderCN,
		StorageJSON: []byte(`{"type":"workbuddy-cn","realm":"cn","access_token":"cn-token","uid":"uid-cn-1"}`),
	})
	if err != nil {
		t.Fatalf("FetchQuota: %v", err)
	}
	if resp.Subscription == nil {
		t.Fatalf("Subscription is nil")
	}
	if resp.Subscription.Plan != "WorkBuddy CN" || resp.Subscription.TierID != "cn" || resp.Subscription.TierName != "Base" {
		t.Errorf("Subscription = %+v", resp.Subscription)
	}
	if len(resp.Summary) != 3 {
		t.Fatalf("Summary len = %d, want 3 (%+v)", len(resp.Summary), resp.Summary)
	}
	if resp.Summary[0].Key != "credits_remaining" || resp.Summary[0].Value != 1300 ||
		resp.Summary[0].Label != "剩余积分" || resp.Summary[0].Unit != "积分" {
		t.Errorf("credits_remaining = %+v", resp.Summary[0])
	}
	if resp.Summary[1].Key != "expiring_7d" || resp.Summary[1].Value != 1050 ||
		resp.Summary[1].Label != "即将过期(7天)" || resp.Summary[1].Unit != "积分" {
		t.Errorf("expiring_7d = %+v", resp.Summary[1])
	}
	if resp.Summary[2].Key != "active_packages" || resp.Summary[2].Value != 4 || resp.Summary[2].Label != "有效套餐包" {
		t.Errorf("active_packages = %+v", resp.Summary[2])
	}
	if len(resp.Groups) != 1 {
		t.Fatalf("Groups len = %d, want 1", len(resp.Groups))
	}
	if resp.Groups[0].DisplayName != "" {
		t.Errorf("Group 0 DisplayName = %q, want empty", resp.Groups[0].DisplayName)
	}
	// 1 Total Credits bucket + 4 distinct active package types = 5 buckets.
	if len(resp.Groups[0].Buckets) != 5 {
		t.Fatalf("Group 0 buckets = %d, want 5 (%+v)", len(resp.Groups[0].Buckets), resp.Groups[0].Buckets)
	}
	overview := resp.Groups[0].Buckets[0]
	if overview.Window != "总积分" {
		t.Errorf("overview window = %q", overview.Window)
	}
	if overview.RemainingFraction != 1300.0/1600.0 {
		t.Errorf("overview fraction = %v, want %v", overview.RemainingFraction, 1300.0/1600.0)
	}
	// Earliest non-zero reset: Soon is 2026-12-18 20:00 UTC+8 => 2026-12-18T12:00:00Z.
	wantEarliest := "2026-12-18T12:00:00Z"
	if overview.ResetTime != wantEarliest {
		t.Errorf("overview ResetTime = %q, want %q", overview.ResetTime, wantEarliest)
	}
	if overview.Description != "1300 / 1600 积分" {
		t.Errorf("overview Description = %q", overview.Description)
	}
	if _, err := time.Parse(time.RFC3339, overview.ResetTime); err != nil {
		t.Errorf("overview ResetTime not RFC3339: %v", err)
	}
	for _, b := range resp.Groups[0].Buckets[1:] {
		if b.RemainingFraction <= 0 || b.RemainingFraction > 1 {
			t.Errorf("bucket %q fraction %v out of (0,1]", b.Window, b.RemainingFraction)
		}
		if b.ResetTime != "" {
			if _, err := time.Parse(time.RFC3339, b.ResetTime); err != nil {
				t.Errorf("bucket %q ResetTime %q not RFC3339: %v", b.Window, b.ResetTime, err)
			}
		}
	}
}

func TestFetchBalanceObserverSuppressedContext(t *testing.T) {
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	body := `{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[
		{"PackageName":"Buddy AI个人体验版","CapacityUnit":"credits","CycleCapacitySize":500,"CycleCapacityRemain":500,"CycleEndTime":"2026-12-31 23:59:59"}
	]}}}}`
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){okJSON(body)}}
	p := newTestProvider(client, now)

	var count int
	p.SetBalanceObserver(func(_ authstore.Credential, _ BalanceSummary) { count++ })

	if _, err := p.FetchBalance(context.Background(), cnCredential()); err != nil {
		t.Fatalf("FetchBalance: %v", err)
	}
	if count != 1 {
		t.Fatalf("observer count after plain FetchBalance = %d, want 1", count)
	}
	if _, err := p.FetchBalance(WithObserverSuppressed(context.Background()), cnCredential()); err != nil {
		t.Fatalf("FetchBalance suppressed: %v", err)
	}
	if count != 1 {
		t.Fatalf("observer count after suppressed FetchBalance = %d, want 1 (unchanged)", count)
	}
}

func TestQuotaOptionAMergesDuplicatesAndExcludesDepleted(t *testing.T) {
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	body := `{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[
		{"PackageName":"Buddy AI个人国内运营裂变包","CapacityUnit":"credits","CycleCapacitySize":100,"CycleCapacityRemain":0,"CycleEndTime":"2026-12-16 23:00:00"},
		{"PackageName":"Buddy AI个人体验版","CapacityUnit":"credits","CycleCapacitySize":500,"CycleCapacityRemain":500,"CycleEndTime":"2026-12-31 23:59:59"},
		{"PackageName":"Buddy AI个人国内运营裂变包","CapacityUnit":"credits","CycleCapacitySize":100,"CycleCapacityRemain":100,"CycleEndTime":"2026-12-20 00:02:00"},
		{"PackageName":"Buddy AI个人国内运营裂变包","CapacityUnit":"credits","CycleCapacitySize":10,"CycleCapacityRemain":10,"CycleEndTime":"2026-12-27 04:02:00"},
		{"PackageName":"已耗尽独立包","CapacityUnit":"credits","CycleCapacitySize":50,"CycleCapacityRemain":0,"CycleEndTime":"2026-12-16 23:30:00"}
	]}}}}`

	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){okJSON(body)}}
	p := newTestProvider(client, now)

	var observed BalanceSummary
	var observedCount int
	p.SetBalanceObserver(func(_ authstore.Credential, s BalanceSummary) {
		observed = s
		observedCount++
	})

	resp, err := p.FetchQuota(context.Background(), pluginapi.QuotaFetchRequest{
		Provider:    region.ProviderCN,
		StorageJSON: []byte(`{"type":"workbuddy-cn","realm":"cn","access_token":"cn-token","uid":"uid-cn-1"}`),
	})
	if err != nil {
		t.Fatalf("FetchQuota: %v", err)
	}
	if observedCount != 1 || observed.ActivePackages != 3 || observed.Remaining != 610 {
		t.Fatalf("observer mismatch: count=%d active=%d remain=%v", observedCount, observed.ActivePackages, observed.Remaining)
	}
	if resp.Subscription == nil || resp.Subscription.TierName != "体验版" {
		t.Fatalf("TierName = %+v, want 体验版", resp.Subscription)
	}
	if len(resp.Groups) != 1 {
		t.Fatalf("Groups len = %d, want 1", len(resp.Groups))
	}
	// Expect 总积分 + 体验版 + 个人国内运营裂变包 (2). Depleted 已耗尽独立包 must be excluded.
	buckets := resp.Groups[0].Buckets
	if len(buckets) != 3 {
		t.Fatalf("Buckets len = %d, want 3 (%+v)", len(buckets), buckets)
	}
	if buckets[0].Window != "总积分" || buckets[0].Description != "610 / 760 积分" {
		t.Errorf("bucket[0] = %+v", buckets[0])
	}
	// Earliest active reset must skip depleted 2026-12-16 23:00 UTC+8 and pick 2026-12-20 00:02 UTC+8 (2026-12-19T16:02:00Z).
	if buckets[0].ResetTime != "2026-12-19T16:02:00Z" {
		t.Errorf("overview ResetTime = %q, want 2026-12-19T16:02:00Z", buckets[0].ResetTime)
	}
	if buckets[1].Window != "体验版" || buckets[1].Description != "500 / 500 积分" || buckets[1].RemainingFraction != 1 {
		t.Errorf("bucket[1] = %+v", buckets[1])
	}
	if buckets[2].Window != "个人国内运营裂变包 (2)" || buckets[2].Description != "110 / 210 积分" {
		t.Errorf("bucket[2] = %+v", buckets[2])
	}
	for _, b := range buckets {
		if b.RemainingFraction <= 0 {
			t.Errorf("unexpected zero-remaining bucket %+v that would flag healthy account as rate-limited", b)
		}
	}
}

func TestGlobalPrimaryAnd404Fallback(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	body := `{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[
		{"PackageName":"Global Pack","CapacityUnit":"credits","CycleCapacitySize":400,"CycleCapacityRemain":100,"CycleEndTime":"2027-01-01 08:00:00"}
	]}}}}`

	t.Run("primary path succeeds", func(t *testing.T) {
		client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){okJSON(body)}}
		p := newTestProvider(client, now)
		summary, err := p.FetchBalance(context.Background(), globalCredential())
		if err != nil {
			t.Fatalf("FetchBalance: %v", err)
		}
		calls := client.snapshot()
		if len(calls) != 1 {
			t.Fatalf("calls = %d, want 1", len(calls))
		}
		if !strings.HasPrefix(calls[0].URL, region.DefaultBillingBaseGlobal) {
			t.Errorf("url = %s, want global billing base", calls[0].URL)
		}
		if !strings.HasSuffix(calls[0].URL, "/billing/meter/get-user-resource") || strings.Contains(calls[0].URL, "/v2/billing") {
			t.Errorf("url = %s, want /billing/meter/get-user-resource", calls[0].URL)
		}
		if summary.Remaining != 100 || summary.Total != 400 || summary.ActivePackages != 1 {
			t.Errorf("summary = %+v", summary)
		}
	})

	t.Run("404 falls back to v2 path", func(t *testing.T) {
		notFound := func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.HasSuffix(req.URL, "/v2/billing/meter/get-user-resource") {
				return okJSON(body)(req)
			}
			return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound, Body: []byte(`{"code":404,"msg":"not found"}`)}, nil
		}
		client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){notFound}}
		p := newTestProvider(client, now)
		summary, err := p.FetchBalance(context.Background(), globalCredential())
		if err != nil {
			t.Fatalf("FetchBalance: %v", err)
		}
		calls := client.snapshot()
		if len(calls) != 2 {
			t.Fatalf("calls = %d, want 2 (primary + fallback)", len(calls))
		}
		if !strings.HasSuffix(calls[0].URL, "/billing/meter/get-user-resource") {
			t.Errorf("first url = %s", calls[0].URL)
		}
		if !strings.HasSuffix(calls[1].URL, "/v2/billing/meter/get-user-resource") {
			t.Errorf("second url = %s", calls[1].URL)
		}
		if summary.Remaining != 100 || summary.ActivePackages != 1 {
			t.Errorf("summary = %+v", summary)
		}
	})
}

func TestEnterpriseFallbackFinite(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	emptyPersonal := `{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[]}}}}`
	enterprise := `{"code":0,"data":{"limitNum":1000,"credit":325.35,"cycleEndTime":"2027-01-10 00:00:00"}}`

	handler := func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, region.EnterpriseUsagePath) {
			if strings.TrimSpace(string(req.Body)) != "{}" {
				t.Errorf("enterprise request body = %q, want {}", string(req.Body))
			}
			return okJSON(enterprise)(req)
		}
		return okJSON(emptyPersonal)(req)
	}
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){handler}}
	p := newTestProvider(client, now)

	cred := cnCredential()
	cred.EnterpriseID = "ent-123"
	summary, err := p.FetchBalance(context.Background(), cred)
	if err != nil {
		t.Fatalf("FetchBalance: %v", err)
	}
	calls := client.snapshot()
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2 (personal + enterprise)", len(calls))
	}
	if !strings.HasSuffix(calls[1].URL, "/v2/billing/meter/get-enterprise-user-usage") {
		t.Errorf("enterprise url = %s", calls[1].URL)
	}
	if got := calls[1].Headers.Get("X-Enterprise-Id"); got != "ent-123" {
		t.Errorf("X-Enterprise-Id = %q", got)
	}
	if summary.Remaining != 674.65 {
		t.Errorf("Remaining = %v, want 674.65", summary.Remaining)
	}
	if summary.Total != 1000 {
		t.Errorf("Total = %v, want 1000", summary.Total)
	}
	if summary.Used != 325.35 {
		t.Errorf("Used = %v, want 325.35", summary.Used)
	}
	if summary.ActivePackages != 1 {
		t.Errorf("ActivePackages = %d, want 1", summary.ActivePackages)
	}
	if len(summary.Packages) != 1 {
		t.Fatalf("Packages = %d, want 1", len(summary.Packages))
	}
	wantEnd := time.Date(2027, 1, 9, 16, 0, 0, 0, time.UTC)
	if !summary.Packages[0].CycleEndTime.Equal(wantEnd) {
		t.Errorf("CycleEndTime = %v, want %v", summary.Packages[0].CycleEndTime, wantEnd)
	}
	if summary.Plan != "企业版" || summary.Packages[0].Name != "企业版" {
		t.Errorf("Plan/Package = %q / %q, want 企业版", summary.Plan, summary.Packages[0].Name)
	}
	resp := buildFetchResponse(summary)
	if resp.Subscription == nil || resp.Subscription.TierName != "企业版" {
		t.Errorf("Subscription = %+v, want TierName 企业版", resp.Subscription)
	}
}

func TestEnterpriseFallbackUnlimited(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	emptyPersonal := `{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[]}}}}`
	enterprise := `{"code":0,"data":{"limitNum":-1,"credit":42.5,"cycleEndTime":"2027-01-10 00:00:00"}}`

	handler := func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.HasSuffix(req.URL, region.EnterpriseUsagePath) {
			return okJSON(enterprise)(req)
		}
		return okJSON(emptyPersonal)(req)
	}
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){handler}}
	p := newTestProvider(client, now)

	cred := cnCredential()
	cred.EnterpriseID = "ent-unlimited"
	summary, err := p.FetchBalance(context.Background(), cred)
	if err != nil {
		t.Fatalf("FetchBalance: %v", err)
	}
	if summary.Plan != "企业无限版" {
		t.Errorf("Plan = %q, want 企业无限版", summary.Plan)
	}
	if summary.ActivePackages != 1 {
		t.Errorf("ActivePackages = %d, want 1", summary.ActivePackages)
	}
	if !summary.Unlimited {
		t.Errorf("summary.Unlimited = false, want true")
	}
	if summary.Used != 42.5 {
		t.Errorf("summary.Used = %v, want 42.5", summary.Used)
	}
	if len(summary.Packages) != 1 || summary.Packages[0].RemainingFraction != 1 || !summary.Packages[0].Unlimited || summary.Packages[0].Used != 42.5 {
		t.Errorf("Packages = %+v", summary.Packages)
	}
	resp := buildFetchResponse(summary)
	if resp.Subscription == nil || resp.Subscription.TierName != "企业无限版" {
		t.Errorf("Subscription = %+v", resp.Subscription)
	}
	if len(resp.Summary) != 1 || resp.Summary[0].Key != "credits_used" || resp.Summary[0].Value != 42.5 ||
		resp.Summary[0].Label != "已用积分" || resp.Summary[0].Unit != "积分" {
		t.Errorf("Summary = %+v", resp.Summary)
	}
	if len(resp.Groups) != 1 || len(resp.Groups[0].Buckets) != 1 {
		t.Fatalf("Groups = %+v", resp.Groups)
	}
	overview := resp.Groups[0].Buckets[0]
	if overview.RemainingFraction != 1 {
		t.Errorf("overview RemainingFraction = %v, want 1", overview.RemainingFraction)
	}
	if overview.Description != "无限（已用 42.5 积分）" {
		t.Errorf("overview Description = %q", overview.Description)
	}
	if overview.Window != "总积分" {
		t.Errorf("overview Window = %q, want 总积分", overview.Window)
	}
}

func TestFinalPath404ReturnsStructuredError(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		cred authstore.Credential
	}{
		{"cn single path", cnCredential()},
		{"global both paths", globalCredential()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){
				func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound, Body: []byte(`{"msg":"missing"}`)}, nil
				},
			}}
			p := newTestProvider(client, now)
			_, err := p.FetchBalance(context.Background(), tc.cred)
			var abiErr *pluginabi.Error
			if !errors.As(err, &abiErr) {
				t.Fatalf("err = %T %v, want *pluginabi.Error", err, err)
			}
			if abiErr.HTTPStatus != http.StatusNotFound {
				t.Errorf("HTTPStatus = %d, want 404", abiErr.HTTPStatus)
			}
			if abiErr.Code != "upstream_http_404" {
				t.Errorf("Code = %q, want upstream_http_404", abiErr.Code)
			}
			if abiErr.Message != `{"msg":"missing"}` {
				t.Errorf("Message = %q", abiErr.Message)
			}
		})
	}
}

func TestMissingStorageJSONReturns400(t *testing.T) {
	p := newTestProvider(&fakeHTTPClient{}, time.Now())
	for _, req := range []pluginapi.QuotaFetchRequest{
		{},
		{Provider: region.ProviderCN},
		{Provider: region.ProviderGlobal, StorageJSON: []byte("   ")},
	} {
		_, err := p.FetchQuota(context.Background(), req)
		var abiErr *pluginabi.Error
		if !errors.As(err, &abiErr) {
			t.Fatalf("req %+v: err = %T %v, want *pluginabi.Error", req, err, err)
		}
		if abiErr.HTTPStatus != http.StatusBadRequest {
			t.Errorf("req %+v: HTTPStatus = %d, want 400", req, abiErr.HTTPStatus)
		}
		if abiErr.Code != "request_scoped" {
			t.Errorf("req %+v: Code = %q, want request_scoped", req, abiErr.Code)
		}
		if abiErr.Message != "missing WorkBuddy credential payload" {
			t.Errorf("req %+v: Message = %q", req, abiErr.Message)
		}
	}
}

func TestExpiredPackagesExcludedFromExpiringSoon(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	// "Expired" ended yesterday (UTC+8) and must not count as expiring soon;
	// "Future" expires in 2 days and must count.
	body := `{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[
		{"PackageName":"Expired","CapacityUnit":"credits","CycleCapacitySize":100,"CycleCapacityRemain":40,"CycleEndTime":"2026-12-15 12:00:00"},
		{"PackageName":"Future","CapacityUnit":"credits","CycleCapacitySize":50,"CycleCapacityRemain":20,"CycleEndTime":"2026-12-18 12:00:00"}
	]}}}}`
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){okJSON(body)}}
	p := newTestProvider(client, now)
	summary, err := p.FetchBalance(context.Background(), cnCredential())
	if err != nil {
		t.Fatalf("FetchBalance: %v", err)
	}
	if summary.ActivePackages != 2 {
		t.Errorf("ActivePackages = %d, want 2", summary.ActivePackages)
	}
	if summary.ExpiringSoon != 20 {
		t.Errorf("ExpiringSoon = %v, want 20", summary.ExpiringSoon)
	}
}

func TestEmptyPackagesStillValidResponse(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){
		okJSON(`{"code":0,"data":{"Response":{"Data":{"TotalDosage":0,"Accounts":[]}}}}`),
	}}
	p := newTestProvider(client, now)

	resp, err := p.FetchQuota(context.Background(), pluginapi.QuotaFetchRequest{
		Provider:    region.ProviderCN,
		StorageJSON: []byte(`{"type":"workbuddy-cn","realm":"cn","access_token":"cn-token","uid":"uid-cn-1"}`),
	})
	if err != nil {
		t.Fatalf("FetchQuota: %v", err)
	}
	if resp.Subscription == nil || resp.Subscription.Plan != "WorkBuddy CN" {
		t.Errorf("Subscription = %+v", resp.Subscription)
	}
	if len(resp.Summary) != 1 || resp.Summary[0].Key != "credits_remaining" ||
		resp.Summary[0].Label != "剩余积分" || resp.Summary[0].Unit != "积分" {
		t.Errorf("Summary = %+v, want 1 credits_remaining metric", resp.Summary)
	}
	if resp.Subscription.TierName != "无可用积分" {
		t.Errorf("TierName = %q, want 无可用积分", resp.Subscription.TierName)
	}
	if len(resp.Groups) != 1 {
		t.Fatalf("Groups len = %d, want 1", len(resp.Groups))
	}
	if resp.Groups[0].DisplayName != "" {
		t.Errorf("Group DisplayName = %q, want empty", resp.Groups[0].DisplayName)
	}
	if len(resp.Groups[0].Buckets) != 1 {
		t.Fatalf("Buckets = %d, want 1", len(resp.Groups[0].Buckets))
	}
	b := resp.Groups[0].Buckets[0]
	if b.RemainingFraction != 0 {
		t.Errorf("RemainingFraction = %v, want 0", b.RemainingFraction)
	}
	if b.ResetTime != "" {
		t.Errorf("ResetTime = %q, want empty", b.ResetTime)
	}
	if b.Window != "总积分" || b.Description != "0 / 0 积分" {
		t.Errorf("Description = %q", b.Description)
	}
}

func TestAuthErrorHTTP401(t *testing.T) {
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){
		func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: http.StatusUnauthorized, Body: []byte(`{"code":401,"msg":"unauthorized"}`)}, nil
		},
	}}
	p := newTestProvider(client, time.Now())
	_, err := p.FetchBalance(context.Background(), cnCredential())
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("err = %T %v, want *pluginabi.Error", err, err)
	}
	if abiErr.HTTPStatus != http.StatusUnauthorized {
		t.Errorf("HTTPStatus = %d, want 401", abiErr.HTTPStatus)
	}
	if abiErr.Code != "authentication_error" {
		t.Errorf("Code = %q, want authentication_error", abiErr.Code)
	}
	if !abiErr.CredentialScoped {
		t.Errorf("CredentialScoped = false, want true")
	}
}

func TestAuthErrorBusiness12153(t *testing.T) {
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){
		okJSON(`{"code":12153,"msg":"token expired"}`),
	}}
	p := newTestProvider(client, time.Now())
	_, err := p.FetchBalance(context.Background(), cnCredential())
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("err = %T %v, want *pluginabi.Error", err, err)
	}
	if abiErr.HTTPStatus != http.StatusUnauthorized {
		t.Errorf("HTTPStatus = %d, want 401", abiErr.HTTPStatus)
	}
	if abiErr.Code != "authentication_error" {
		t.Errorf("Code = %q, want authentication_error", abiErr.Code)
	}
	if !abiErr.CredentialScoped {
		t.Errorf("CredentialScoped = false, want true")
	}
}

func TestRateLimitError429(t *testing.T) {
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){
		func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return pluginapi.HTTPResponse{StatusCode: http.StatusTooManyRequests, Body: []byte(`{"code":429}`)}, nil
		},
	}}
	p := newTestProvider(client, time.Now())
	_, err := p.FetchBalance(context.Background(), cnCredential())
	var abiErr *pluginabi.Error
	if !errors.As(err, &abiErr) {
		t.Fatalf("err = %T %v, want *pluginabi.Error", err, err)
	}
	if abiErr.HTTPStatus != http.StatusTooManyRequests {
		t.Errorf("HTTPStatus = %d, want 429", abiErr.HTTPStatus)
	}
	if abiErr.Code != pluginabi.ErrorCodeTransientRateLimit {
		t.Errorf("Code = %q, want %q", abiErr.Code, pluginabi.ErrorCodeTransientRateLimit)
	}
}

func TestStringEncodedNumbersAccepted(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	body := `{"code":"0","data":{"Response":{"Data":{"TotalDosage":"600","Accounts":[
		{"PackageName":"Str","CapacityUnit":"credits","CycleCapacitySize":"500","CycleCapacityRemain":"300","CycleCapacityUsed":"150"}
	]}}}}`
	client := &fakeHTTPClient{handlers: []func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error){okJSON(body)}}
	p := newTestProvider(client, now)
	summary, err := p.FetchBalance(context.Background(), cnCredential())
	if err != nil {
		t.Fatalf("FetchBalance: %v", err)
	}
	if summary.Remaining != 300 || summary.Used != 300 || summary.Total != 600 {
		t.Errorf("summary = %+v", summary)
	}
}

func TestIsCreditPackageAcceptsSingularCredit(t *testing.T) {
	cases := []struct {
		name string
		cap  string
		orig string
		want bool
	}{
		{name: "singular both", cap: "credit", orig: "credit", want: true},
		{name: "singular capacity only", cap: "credit", orig: "", want: true},
		{name: "singular origin only", cap: "", orig: "credit", want: true},
		{name: "singular mixed case", cap: "Credit", orig: "CREDIT", want: true},
		{name: "plural mixed case", cap: "CrEdItS", orig: "", want: true},
		{name: "empty defaults to credit", cap: "", orig: "", want: true},
		{name: "points excluded", cap: "points", orig: "points", want: false},
		{name: "singular point excluded", cap: "point", orig: "point", want: false},
		{name: "credit capacity with point origin excluded", cap: "credit", orig: "point", want: false},
		{name: "other unit excluded", cap: "tokens", orig: "credits", want: false},
	}
	for _, tc := range cases {
		if got := isCreditPackage(tc.cap, tc.orig); got != tc.want {
			t.Errorf("%s: isCreditPackage(%q, %q) = %v, want %v", tc.name, tc.cap, tc.orig, got, tc.want)
		}
	}
}

func TestAggregatePersonalPackagesSingularCreditGlobalBonus(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	data := userResourceData{
		Accounts: []userResourceAccount{
			{
				PackageName:         "Global Bonus Pack",
				CapacityUnit:        "credit",
				OriginUnit:          "credit",
				CycleCapacitySize:   200,
				CycleCapacityRemain: 50,
				CycleCapacityUsed:   150,
				CycleEndTime:        "2026-12-17 12:00:00",
			},
			{
				PackageName:         "Global Points Pack",
				CapacityUnit:        "point",
				OriginUnit:          "point",
				CycleCapacitySize:   999,
				CycleCapacityRemain: 999,
			},
		},
	}
	summary := aggregatePersonalPackages(region.RegionGlobal, data, now)
	if len(summary.Packages) != 1 {
		t.Fatalf("Packages = %+v, want only the singular-credit bonus pack", summary.Packages)
	}
	if summary.Packages[0].Name != "Global Bonus Pack" {
		t.Errorf("package name = %q, want Global Bonus Pack", summary.Packages[0].Name)
	}
	if summary.Remaining != 50 || summary.Total != 200 || summary.Used != 150 {
		t.Errorf("summary = %+v, want remaining=50 total=200 used=150", summary)
	}
	if summary.ExpiringSoon != 50 {
		t.Errorf("ExpiringSoon = %v, want 50", summary.ExpiringSoon)
	}
}

func TestLocalizedQuotaLabelsBothRegions(t *testing.T) {
	pkgs := []PackageInfo{
		{Name: "Buddy AI Free Plan Subscription", Remaining: 50, Total: 100, Used: 50},
		{Name: "个人免费版", Remaining: 40, Total: 40},
		{Name: "  bonus pack  ", Remaining: 30, Total: 30},
		{Name: "Check-in Bonus Credits", Remaining: 20, Total: 20},
		{Name: "Mystery Pack", Remaining: 10, Total: 10},
	}
	wantWindows := []string{"总积分", "免费额度", "免费版", "Mystery Pack", "奖励积分", "签到积分"}

	for _, reg := range []region.Region{region.RegionCN, region.RegionGlobal} {
		summary := BalanceSummary{
			Region:         reg,
			Plan:           planForPackages(reg, pkgs),
			Packages:       pkgs,
			Remaining:      150,
			Used:           50,
			Total:          200,
			ActivePackages: len(pkgs),
			ExpiringSoon:   20,
		}
		if summary.Plan != "免费版" {
			t.Errorf("%s Plan = %q, want 免费版", reg, summary.Plan)
		}
		resp := buildFetchResponse(summary)
		if resp.Subscription == nil || resp.Subscription.TierName != "免费版" {
			t.Errorf("%s Subscription = %+v, want TierName 免费版", reg, resp.Subscription)
		}
		if len(resp.Summary) != 3 {
			t.Fatalf("%s Summary = %+v, want 3 metrics", reg, resp.Summary)
		}
		if resp.Summary[0].Key != "credits_remaining" || resp.Summary[0].Value != 150 ||
			resp.Summary[0].Label != "剩余积分" || resp.Summary[0].Unit != "积分" {
			t.Errorf("%s remaining metric = %+v", reg, resp.Summary[0])
		}
		if resp.Summary[1].Key != "expiring_7d" || resp.Summary[1].Label != "即将过期(7天)" || resp.Summary[1].Unit != "积分" {
			t.Errorf("%s expiring metric = %+v", reg, resp.Summary[1])
		}
		if resp.Summary[2].Key != "active_packages" || resp.Summary[2].Label != "有效套餐包" {
			t.Errorf("%s active metric = %+v", reg, resp.Summary[2])
		}
		if len(resp.Groups) != 1 {
			t.Fatalf("%s Groups = %+v, want 1 group", reg, resp.Groups)
		}
		buckets := resp.Groups[0].Buckets
		if len(buckets) != len(wantWindows) {
			t.Fatalf("%s buckets = %+v, want %d buckets", reg, buckets, len(wantWindows))
		}
		for i, want := range wantWindows {
			if buckets[i].Window != want {
				t.Errorf("%s bucket[%d].Window = %q, want %q", reg, i, buckets[i].Window, want)
			}
		}
		if buckets[0].Description != "150 / 200 积分" {
			t.Errorf("%s overview Description = %q", reg, buckets[0].Description)
		}
		if buckets[1].Description != "50 / 100 积分" {
			t.Errorf("%s free plan Description = %q", reg, buckets[1].Description)
		}
	}
}

func TestMergeActivePackagesGroupsByRawName(t *testing.T) {
	pkgs := []PackageInfo{
		{Name: "Bonus Pack", Remaining: 10, Total: 10},
		{Name: "Buddy AI Bonus Pack", Remaining: 5, Total: 5},
		{Name: "奖励积分", Remaining: 20, Total: 20},
		{Name: "WorkBuddy Mystery Pack", Remaining: 30, Total: 30},
		{Name: "Mystery Pack", Remaining: 40, Total: 40},
		{Remaining: 1, Total: 1},
	}
	groups := mergeActivePackages(pkgs)
	if len(groups) != 4 {
		t.Fatalf("groups = %+v, want 4 distinct raw groups", groups)
	}
	byRaw := make(map[string]mergedPackageGroup, len(groups))
	var fallback *mergedPackageGroup
	for i := range groups {
		g := groups[i]
		if g.DisplayName == "套餐" {
			fallback = &groups[i]
			continue
		}
		byRaw[g.RawName] = g
	}
	bonus, ok := byRaw["Bonus Pack"]
	if !ok || bonus.DisplayName != "奖励积分" || bonus.ActiveCount != 2 || bonus.Remaining != 15 || bonus.Total != 15 {
		t.Errorf("Bonus Pack group = %+v", bonus)
	}
	chineseBonus, ok := byRaw["奖励积分"]
	if !ok || chineseBonus.DisplayName != "奖励积分" || chineseBonus.ActiveCount != 1 || chineseBonus.Remaining != 20 {
		t.Errorf("奖励积分 group = %+v", chineseBonus)
	}
	mystery, ok := byRaw["Mystery Pack"]
	if !ok || mystery.DisplayName != "Mystery Pack" || mystery.ActiveCount != 2 || mystery.Remaining != 70 {
		t.Errorf("Mystery Pack group = %+v", mystery)
	}
	if fallback == nil || fallback.DisplayName != "套餐" || fallback.ActiveCount != 1 {
		t.Errorf("empty-name fallback group = %+v", fallback)
	}

	resp := buildFetchResponse(BalanceSummary{
		Region:         region.RegionCN,
		Plan:           planForPackages(region.RegionCN, pkgs),
		Packages:       pkgs,
		Remaining:      106,
		Total:          106,
		ActivePackages: len(pkgs),
	})
	buckets := resp.Groups[0].Buckets
	wantWindows := []string{"总积分", "Mystery Pack (2)", "套餐", "奖励积分", "奖励积分 (2)"}
	if len(buckets) != len(wantWindows) {
		t.Fatalf("buckets = %+v, want %d buckets", buckets, len(wantWindows))
	}
	for i, want := range wantWindows {
		if buckets[i].Window != want {
			t.Errorf("bucket[%d].Window = %q, want %q", i, buckets[i].Window, want)
		}
	}
}

func TestPlanStatesLocalizedForBothRegions(t *testing.T) {
	pkgs := []PackageInfo{
		{Name: "Bonus Pack", Remaining: 10, Total: 10},
		{Name: "Check-in Bonus Credits", Remaining: 10, Total: 10},
	}
	for _, reg := range []region.Region{region.RegionCN, region.RegionGlobal} {
		if got := planForPackages(reg, nil); got != "无可用积分" {
			t.Errorf("%s empty plan = %q, want 无可用积分", reg, got)
		}
		if got := planForPackages(reg, []PackageInfo{{Name: "个人体验版", Remaining: 0, Total: 10}}); got != "积分已耗尽" {
			t.Errorf("%s depleted plan = %q, want 积分已耗尽", reg, got)
		}
		if got := planForPackages(reg, pkgs); got != "个人版" {
			t.Errorf("%s multi-promo plan = %q, want 个人版", reg, got)
		}
		if got := planForPackages(reg, []PackageInfo{{Name: "Bonus Pack", Remaining: 10, Total: 10}}); got != "个人版" {
			t.Errorf("%s single-promo plan = %q, want 个人版", reg, got)
		}
		if got := planForPackages(reg, []PackageInfo{{Name: "个人拉新权益包", Remaining: 1303, Total: 1500}}); got != "个人版" {
			t.Errorf("%s referral promo plan = %q, want 个人版", reg, got)
		}
		if got := planForPackages(reg, []PackageInfo{
			{Name: "个人拉新权益包", Remaining: 1303, Total: 1500},
			{Name: "个人国内运营裂变包", Remaining: 309, Total: 626},
		}); got != "个人版" {
			t.Errorf("%s referral + viral promo plan = %q, want 个人版", reg, got)
		}
		cases := map[string]string{
			"WorkBuddy Free Plan Subscription": "免费版",
			"个人免费版":                            "免费版",
			"个人体验版":                            "体验版",
			"Enterprise Plan":                  "企业版",
			"Enterprise Unlimited":             "企业无限版",
			"Custom Unknown Pack":              "Custom Unknown Pack",
		}
		for raw, want := range cases {
			got := planForPackages(reg, []PackageInfo{{Name: raw, Remaining: 10, Total: 10}})
			if got != want {
				t.Errorf("%s plan for %q = %q, want %q", reg, raw, got, want)
			}
		}
	}
}

func TestPlanSelectionDeterministic(t *testing.T) {
	for _, reg := range []region.Region{region.RegionCN, region.RegionGlobal} {
		if got := planForPackages(reg, []PackageInfo{{Remaining: 10, Total: 10}}); got != "套餐" {
			t.Errorf("%s blank active package plan = %q, want 套餐", reg, got)
		}

		ordered := []PackageInfo{
			{Name: "Bonus Pack", Remaining: 10, Total: 10},
			{Name: "Mystery Pack", Remaining: 10, Total: 10},
			{Name: "个人免费版", Remaining: 10, Total: 10},
			{Name: "个人体验版", Remaining: 10, Total: 10},
			{Name: "Enterprise Plan", Remaining: 10, Total: 10},
		}
		reversed := make([]PackageInfo, len(ordered))
		for i := range ordered {
			reversed[len(ordered)-1-i] = ordered[i]
		}
		cases := []struct {
			pkgs []PackageInfo
			want string
		}{
			{ordered, "企业版"},
			{reversed, "企业版"},
			{ordered[:4], "体验版"},
			{reversed[1:], "体验版"},
			{ordered[:3], "免费版"},
			{reversed[2:], "免费版"},
			{ordered[:2], "Mystery Pack"},
			{reversed[3:], "Mystery Pack"},
		}
		for _, tc := range cases {
			if got := planForPackages(reg, tc.pkgs); got != tc.want {
				t.Errorf("%s plan for shuffled packages = %q, want %q", reg, got, tc.want)
			}
		}
	}
}
