package authstore

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestParseNativeCN(t *testing.T) {
	raw := []byte(`{
		"type": "workbuddy-cn",
		"realm": "cn",
		"access_token": "acc-cn",
		"refresh_token": "ref-cn",
		"expires_at": 1700000000,
		"uid": "uid-cn",
		"enterprise_id": "ent-1",
		"nickname": "CN User",
		"domain": "www.codebuddy.cn",
		"device_token": "dev-1",
		"region": "cn",
		"skip_tasks": true,
		"disabled": true,
		"disabled_reason": "manual",
		"consecutive_auth_failures": 2,
		"last_refresh_at": 1690000000,
		"proxy_url": "http://proxy.local:8080",
		"prefix": "cn:",
		"priority": 7,
		"note": "my note"
	}`)
	cred, handled, err := Parse(raw, "")
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if !handled {
		t.Fatal("handled = false, want true")
	}
	if cred.Type != region.ProviderCN || cred.Realm != "cn" {
		t.Errorf("region fields mismatch: %+v", cred)
	}
	if cred.AccessToken != "acc-cn" || cred.RefreshToken != "ref-cn" || cred.ExpiresAt != 1700000000 {
		t.Errorf("token fields mismatch: %+v", cred)
	}
	if cred.UID != "uid-cn" || cred.EnterpriseID != "ent-1" || cred.Nickname != "CN User" || cred.Domain != "www.codebuddy.cn" {
		t.Errorf("identity fields mismatch: %+v", cred)
	}
	if !cred.SkipTasks || !cred.Disabled || cred.DisabledReason != "manual" {
		t.Errorf("flag fields mismatch: %+v", cred)
	}
	if cred.ConsecutiveAuthFailures != 2 || cred.LastRefreshAt != 1690000000 {
		t.Errorf("numeric fields mismatch: %+v", cred)
	}
	wantExtra := map[string]any{
		"proxy_url": "http://proxy.local:8080",
		"prefix":    "cn:",
		"priority":  float64(7),
		"note":      "my note",
	}
	if !reflect.DeepEqual(cred.Extra, wantExtra) {
		t.Errorf("Extra = %#v, want %#v", cred.Extra, wantExtra)
	}
}

func TestParseNormalizesMillisecondTimestampsAndUserId(t *testing.T) {
	raw := []byte(`{
		"type": "workbuddy-cn",
		"realm": "cn",
		"access_token": "acc",
		"refresh_token": "ref",
		"user_id": "uid-from-user-id",
		"expires_at": 1700000000123,
		"last_refresh_at": 1690000000456
	}`)
	cred, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse = (%+v, %v, %v)", cred, handled, err)
	}
	if cred.ExpiresAt != 1700000000 {
		t.Errorf("ExpiresAt = %d, want 1700000000", cred.ExpiresAt)
	}
	if cred.LastRefreshAt != 1690000000 {
		t.Errorf("LastRefreshAt = %d, want 1690000000", cred.LastRefreshAt)
	}
	if cred.UID != "uid-from-user-id" {
		t.Errorf("UID = %q, want uid-from-user-id", cred.UID)
	}
	if _, exists := cred.Extra["user_id"]; exists {
		t.Errorf("user_id must be a managed field, Extra = %v", cred.Extra)
	}
}

func TestParseNativeGlobal(t *testing.T) {
	raw := []byte(`{
		"type": "workbuddy-global",
		"realm": "global",
		"access_token": "acc-gl",
		"refresh_token": "ref-gl",
		"expires_at": 1800000000,
		"uid": "uid-gl",
		"domain": "www.workbuddy.ai"
	}`)
	cred, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse = (%+v, %v, %v)", cred, handled, err)
	}
	if cred.Type != region.ProviderGlobal || cred.Realm != "global" {
		t.Errorf("Global fields mismatch: %+v", cred)
	}
	if cred.ProviderID() != region.ProviderGlobal || cred.RegionEnum() != region.RegionGlobal {
		t.Errorf("region resolution mismatch: %+v", cred)
	}
}

func TestParseLegacyNested(t *testing.T) {
	raw := []byte(`{
		"auth": {
			"accessToken": "nested-access",
			"refreshToken": "nested-refresh",
			"expiresAt": 1700001234,
			"domain": "www.codebuddy.cn",
			"realm": "cn"
		},
		"account": {
			"uid": "nested-uid",
			"enterpriseId": "nested-ent",
			"nickname": "Nested User",
			"region": "us"
		}
	}`)
	cred, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse = (%+v, %v, %v)", cred, handled, err)
	}
	if cred.AccessToken != "nested-access" || cred.RefreshToken != "nested-refresh" || cred.ExpiresAt != 1700001234 {
		t.Errorf("nested token fields mismatch: %+v", cred)
	}
	if cred.UID != "nested-uid" || cred.EnterpriseID != "nested-ent" || cred.Nickname != "Nested User" {
		t.Errorf("nested account fields mismatch: %+v", cred)
	}
	if cred.Region != "US" {
		t.Errorf("country region = %q, want US", cred.Region)
	}
	if cred.Type != region.ProviderCN || cred.Realm != "cn" {
		t.Errorf("nested realm resolution mismatch: %+v", cred)
	}
}

func TestParseLegacyFlatWorkBuddyAIDomain(t *testing.T) {
	raw := []byte(`{
		"accessToken": "flat-access",
		"refreshToken": "flat-refresh",
		"expiresAt": 1700002222,
		"domain": "www.workbuddy.ai",
		"uid": "flat-uid"
	}`)
	cred, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse = (%+v, %v, %v)", cred, handled, err)
	}
	if cred.Type != region.ProviderGlobal || cred.Realm != "global" {
		t.Errorf("workbuddy.ai domain must resolve Global: %+v", cred)
	}
	if cred.AccessToken != "flat-access" || cred.RefreshToken != "flat-refresh" || cred.ExpiresAt != 1700002222 {
		t.Errorf("flat token fields mismatch: %+v", cred)
	}
}

func TestParseHintProviderAndLegacyWorkBuddyType(t *testing.T) {
	raw := []byte(`{"access_token": "a", "refresh_token": "r", "uid": "u"}`)
	cred, handled, err := Parse(raw, region.ProviderGlobal)
	if err != nil || !handled {
		t.Fatalf("Parse with global hint = (%+v, %v, %v)", cred, handled, err)
	}
	if cred.Type != region.ProviderGlobal || cred.Realm != "global" {
		t.Errorf("hint provider must resolve Global: %+v", cred)
	}

	legacy := []byte(`{"type": "workbuddy", "realm": "global", "access_token": "a", "refresh_token": "r"}`)
	cred, handled, err = Parse(legacy, "")
	if err != nil || !handled {
		t.Fatalf("Parse legacy type = (%+v, %v, %v)", cred, handled, err)
	}
	if cred.Type != region.ProviderGlobal {
		t.Errorf("legacy type + realm global must resolve Global: %+v", cred)
	}
}

func TestParseUnrelatedProvidersNotHandled(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		hint string
	}{
		{"claude", `{"type": "claude", "access_token": "a"}`, ""},
		{"codex", `{"type": "codex", "access_token": "a"}`, ""},
		{"empty bytes", ``, ""},
		{"empty object", `{}`, ""},
		{"non-json", `not json`, ""},
		{"json array", `[1,2,3]`, ""},
		{"json string", `"hello"`, ""},
		{"no wb shape", `{"access_token": "a", "refresh_token": "r"}`, ""},
		{"wb shape but no tokens", `{"type": "workbuddy-cn", "uid": "u"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, handled, err := Parse([]byte(tc.raw), tc.hint)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if handled {
				t.Fatal("handled = true, want false")
			}
		})
	}
}

func TestParseInvalidJSONReturnsError(t *testing.T) {
	if _, _, err := Parse([]byte(`{"type": "workbuddy-cn", "access_token":`), ""); err == nil {
		t.Fatal("expected decode error for truncated JSON object")
	}
}

func TestMarshalPreservesExtraRoundTrip(t *testing.T) {
	orig := Credential{
		Type:         region.ProviderCN,
		Realm:        "cn",
		AccessToken:  "acc",
		RefreshToken: "ref",
		ExpiresAt:    1700000000,
		UID:          "uid-1",
		Nickname:     "Nick",
		Domain:       "www.codebuddy.cn",
		Extra: map[string]any{
			"proxy_url": "http://proxy.local:8080",
			"prefix":    "wb:",
			"priority":  float64(5),
			"note":      "keep me",
		},
	}
	raw, err := Marshal(orig)
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	parsed, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse(Marshal()) = (%+v, %v, %v)", parsed, handled, err)
	}
	if parsed.AccessToken != orig.AccessToken || parsed.RefreshToken != orig.RefreshToken || parsed.ExpiresAt != orig.ExpiresAt {
		t.Errorf("managed token fields did not round-trip: %+v", parsed)
	}
	if parsed.Type != region.ProviderCN || parsed.Realm != "cn" || parsed.UID != "uid-1" {
		t.Errorf("identity fields did not round-trip: %+v", parsed)
	}
	for k, want := range orig.Extra {
		got, ok := parsed.Extra[k]
		if !ok {
			t.Errorf("extra key %q lost in round-trip", k)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("extra key %q = %#v, want %#v", k, got, want)
		}
	}
	// Marshal must not mutate Extra.
	if len(orig.Extra) != 4 {
		t.Errorf("Marshal mutated Extra: %v", orig.Extra)
	}
}

func TestFileNameRegionSeparation(t *testing.T) {
	cn := Credential{Type: region.ProviderCN, UID: "shared-uid"}
	gl := Credential{Type: region.ProviderGlobal, UID: "shared-uid"}
	if cn.FileName() != "workbuddy-cn-shared-uid.json" {
		t.Errorf("CN FileName = %q", cn.FileName())
	}
	if gl.FileName() != "workbuddy-global-shared-uid.json" {
		t.Errorf("Global FileName = %q", gl.FileName())
	}
	if cn.FileName() == gl.FileName() {
		t.Fatal("CN and Global FileNames must be distinct")
	}
	// Unsafe characters sanitized and fallback to nickname/account.
	unsafe := Credential{Type: region.ProviderCN, UID: "a/b:c d"}
	if got := unsafe.FileName(); got != "workbuddy-cn-a_b_c_d.json" {
		t.Errorf("sanitized FileName = %q", got)
	}
	nickOnly := Credential{Type: region.ProviderGlobal, Nickname: "My Nick"}
	if got := nickOnly.FileName(); got != "workbuddy-global-My_Nick.json" {
		t.Errorf("nickname fallback FileName = %q", got)
	}
	empty := Credential{Type: region.ProviderCN}
	if got := empty.FileName(); got != "workbuddy-cn-account.json" {
		t.Errorf("account fallback FileName = %q", got)
	}
}

func TestNeedsRefresh(t *testing.T) {
	now := time.Unix(1700000000, 0)
	if (Credential{}).NeedsRefresh(now, 5*time.Minute) {
		t.Error("zero expires_at must not need refresh")
	}
	c := Credential{ExpiresAt: 1700000300}
	if c.NeedsRefresh(now, time.Minute) {
		t.Error("not near expiry must not need refresh")
	}
	if !c.NeedsRefresh(now, 5*time.Minute) {
		t.Error("within skew must need refresh")
	}
	if c.NeedsRefresh(now, time.Second) {
		t.Error("skew smaller than remaining lifetime must not need refresh")
	}
	if !c.NeedsRefresh(now.Add(300*time.Second), 0) {
		t.Error("at expires_at boundary must need refresh")
	}
	if !(Credential{ExpiresAt: 1699999999}).NeedsRefresh(now, 0) {
		t.Error("past expiry must need refresh")
	}
}

func TestNextRefreshAfter(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	if got := (Credential{}).NextRefreshAfter(now); !got.Equal(now.Add(12 * time.Hour)) {
		t.Errorf("zero expiry NextRefreshAfter = %v", got)
	}
	future := Credential{ExpiresAt: now.Add(time.Hour).Unix()}
	want := time.Unix(future.ExpiresAt, 0).UTC().Add(-10 * time.Minute)
	if got := future.NextRefreshAfter(now); !got.Equal(want) {
		t.Errorf("NextRefreshAfter = %v, want %v", got, want)
	}
	past := Credential{ExpiresAt: now.Add(-time.Hour).Unix()}
	if got := past.NextRefreshAfter(now); !got.Equal(now.Add(time.Minute)) {
		t.Errorf("expired NextRefreshAfter = %v, want now+1m", got)
	}
}

func TestToAuthData(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	c := Credential{
		Type:         region.ProviderGlobal,
		Realm:        "global",
		AccessToken:  "acc",
		RefreshToken: "ref",
		ExpiresAt:    now.Add(time.Hour).Unix(),
		UID:          "uid-gl",
		Nickname:     "Global User",
		Domain:       "www.workbuddy.ai",
		EnterpriseID: "ent-9",
		Disabled:     true,
		Extra:        map[string]any{"note": "keep"},
	}
	data, err := c.ToAuthData("", now)
	if err != nil {
		t.Fatalf("ToAuthData error: %v", err)
	}
	if data.Provider != region.ProviderGlobal {
		t.Errorf("Provider = %q", data.Provider)
	}
	if data.ID != "workbuddy-global-uid-gl.json" || data.FileName != data.ID {
		t.Errorf("ID/FileName = %q / %q", data.ID, data.FileName)
	}
	if data.Label != "Global User" {
		t.Errorf("Label = %q", data.Label)
	}
	if !data.Disabled {
		t.Error("Disabled not propagated")
	}
	if data.Metadata["type"] != region.ProviderGlobal || data.Metadata["realm"] != "global" ||
		data.Metadata["uid"] != "uid-gl" || data.Metadata["oauth_provider"] != region.ProviderGlobal {
		t.Errorf("Metadata mismatch: %v", data.Metadata)
	}
	if data.Metadata["nickname"] != "Global User" || data.Metadata["domain"] != "www.workbuddy.ai" || data.Metadata["enterprise_id"] != "ent-9" {
		t.Errorf("Metadata optional fields mismatch: %v", data.Metadata)
	}
	if data.Attributes["oauth_provider"] != region.ProviderGlobal || data.Attributes["region"] != "global" || data.Attributes["uid"] != "uid-gl" {
		t.Errorf("Attributes mismatch: %v", data.Attributes)
	}
	var stored map[string]any
	if err := json.Unmarshal(data.StorageJSON, &stored); err != nil {
		t.Fatalf("StorageJSON invalid: %v", err)
	}
	if stored["type"] != region.ProviderGlobal || stored["note"] != "keep" {
		t.Errorf("StorageJSON mismatch: %v", stored)
	}
	if !data.NextRefreshAfter.Equal(c.NextRefreshAfter(now)) {
		t.Errorf("NextRefreshAfter = %v, want %v", data.NextRefreshAfter, c.NextRefreshAfter(now))
	}

	// Existing filename is preserved (base name only).
	data2, err := c.ToAuthData("/some/dir/custom-name.json", now)
	if err != nil {
		t.Fatalf("ToAuthData with existing name error: %v", err)
	}
	if data2.FileName != "custom-name.json" || data2.ID != "custom-name.json" {
		t.Errorf("existing filename not preserved: %q / %q", data2.FileName, data2.ID)
	}

	// Degenerate existing names fall back to the canonical filename.
	for _, bad := range []string{"/", ".", "..", "/some/dir/.", "/some/dir/.."} {
		data3, err := c.ToAuthData(bad, now)
		if err != nil {
			t.Fatalf("ToAuthData(%q) error: %v", bad, err)
		}
		if data3.FileName != c.FileName() || data3.ID != c.FileName() {
			t.Errorf("ToAuthData(%q) filename = %q / %q, want %q", bad, data3.FileName, data3.ID, c.FileName())
		}
	}
}

func TestRefreshFlightDeduplicatesConcurrentCalls(t *testing.T) {
	flight := NewRefreshFlight()
	var calls atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})

	const goroutines = 8
	results := make([]Credential, goroutines)
	errs := make([]error, goroutines)
	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cred, err := flight.Do("workbuddy-cn:uid-1", func() (Credential, error) {
				if calls.Add(1) == 1 {
					close(started)
				}
				<-release
				return Credential{Type: region.ProviderCN, AccessToken: "fresh", RefreshToken: "fresh-ref", UID: "uid-1"}, nil
			})
			results[idx] = cred
			errs[idx] = err
		}(i)
	}

	<-started
	// Give the other goroutines time to contend on the same key before releasing fn.
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("fn invoked %d times, want 1", got)
	}
	for i := range results {
		if errs[i] != nil {
			t.Errorf("goroutine %d error: %v", i, errs[i])
		}
		if results[i].AccessToken != "fresh" || results[i].RefreshToken != "fresh-ref" {
			t.Errorf("goroutine %d credential = %+v", i, results[i])
		}
	}
}

func TestRefreshFlightClonesExtraMap(t *testing.T) {
	flight := NewRefreshFlight()
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]Credential, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		cred, err := flight.Do("workbuddy-cn:uid-extra", func() (Credential, error) {
			close(started)
			<-release
			return Credential{
				AccessToken: "fresh",
				Extra:       map[string]any{"note": "original"},
			}, nil
		})
		if err != nil {
			t.Errorf("goroutine 0 error: %v", err)
		}
		results[0] = cred
	}()
	<-started
	wg.Add(1)
	go func() {
		defer wg.Done()
		cred, err := flight.Do("workbuddy-cn:uid-extra", func() (Credential, error) {
			t.Errorf("second waiter should share in-flight refresh")
			return Credential{}, nil
		})
		if err != nil {
			t.Errorf("goroutine 1 error: %v", err)
		}
		results[1] = cred
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	results[0].Extra["note"] = "mutated"
	if results[1].Extra["note"] != "original" {
		t.Errorf("concurrent waiters share Extra map: %v", results[1].Extra)
	}
}

func TestRefreshFlightErrorsAndDistinctKeys(t *testing.T) {
	flight := NewRefreshFlight()
	wantErr := errors.New("refresh failed")
	_, err := flight.Do("key-a", func() (Credential, error) { return Credential{}, wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
	// After a failed call completes, the key is released and a retry runs again.
	var ran atomic.Int64
	cred, err := flight.Do("key-a", func() (Credential, error) {
		ran.Add(1)
		return Credential{AccessToken: "ok"}, nil
	})
	if err != nil || cred.AccessToken != "ok" || ran.Load() != 1 {
		t.Fatalf("retry after failure = (%+v, %v, runs=%d)", cred, err, ran.Load())
	}

	// Distinct keys run independently.
	var a, b atomic.Int64
	if _, err := flight.Do("key-b", func() (Credential, error) { a.Add(1); return Credential{}, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := flight.Do("key-c", func() (Credential, error) { b.Add(1); return Credential{}, nil }); err != nil {
		t.Fatal(err)
	}
	if a.Load() != 1 || b.Load() != 1 {
		t.Errorf("distinct keys calls = %d, %d", a.Load(), b.Load())
	}

	// Nil flight and empty key bypass deduplication.
	var nilFlight *RefreshFlight
	if _, err := nilFlight.Do("k", func() (Credential, error) { return Credential{AccessToken: "nil-flight"}, nil }); err != nil {
		t.Fatal(err)
	}
	var emptyCalls atomic.Int64
	if _, err := flight.Do("   ", func() (Credential, error) {
		emptyCalls.Add(1)
		return Credential{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if emptyCalls.Load() != 1 {
		t.Errorf("empty key calls = %d, want 1", emptyCalls.Load())
	}
}

func TestMaskedUIDAndLabel(t *testing.T) {
	long := Credential{Type: region.ProviderCN, UID: "1234567890", Nickname: "Alice"}
	if got := long.MaskedUID(); got != "123***890" {
		t.Errorf("MaskedUID = %q", got)
	}
	if got := (Credential{UID: "short"}).MaskedUID(); got != "s***t" {
		t.Fatalf("short MaskedUID = %q, want s***t", got)
	}
	if got := long.Label(); got != "Alice" {
		t.Errorf("Label = %q", got)
	}
	if got := (Credential{Type: region.ProviderGlobal, UID: "uid-gl"}).Label(); got != "uid-gl" {
		t.Errorf("fallback Label = %q", got)
	}
	// Custom nicknames are preserved verbatim, including parentheses or
	// region-like suffixes that a user may deliberately include.
	for _, nickname := range []string{"Alice (CN)", "Ops (GLOBAL)", "  Bob  "} {
		cred := Credential{Type: region.ProviderCN, UID: "uid-1", Nickname: nickname}
		if got, want := cred.Label(), strings.TrimSpace(nickname); got != want {
			t.Errorf("Label with nickname %q = %q, want %q", nickname, got, want)
		}
	}
	if got := (Credential{Type: region.ProviderCN, UID: "  uid-trim  "}).Label(); got != "uid-trim" {
		t.Errorf("trimmed fallback Label = %q, want uid-trim", got)
	}
	if got := (Credential{Type: region.ProviderCN}).Label(); got != "account" {
		t.Errorf("empty Label = %q, want account", got)
	}
	// Multi-byte UTF-8 UIDs must be masked on rune boundaries, not bytes.
	multi := Credential{UID: "用户标识码123456"}
	if got := multi.MaskedUID(); got != "用户标***456" {
		t.Errorf("MaskedUID multi-byte = %q, want 用户标***456", got)
	}
}

func TestDisabledByRoundTrip(t *testing.T) {
	cred := Credential{
		Type:           region.ProviderCN,
		Realm:          string(region.RegionCN),
		AccessToken:    "acc",
		RefreshToken:   "ref",
		UID:            "uid-1",
		Disabled:       true,
		DisabledReason: "auth rejected",
		DisabledBy:     DisabledBySchedulerAuth,
	}
	raw, err := Marshal(cred)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got, _ := obj["disabled_by"].(string); got != DisabledBySchedulerAuth {
		t.Fatalf("disabled_by = %v, want %q", obj["disabled_by"], DisabledBySchedulerAuth)
	}
	parsed, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse: handled=%v err=%v", handled, err)
	}
	if parsed.DisabledBy != DisabledBySchedulerAuth || !parsed.Disabled || parsed.DisabledReason != "auth rejected" {
		t.Errorf("parsed = %+v", parsed)
	}
	if _, leaked := parsed.Extra["disabled_by"]; leaked {
		t.Errorf("disabled_by must be a managed field, Extra = %v", parsed.Extra)
	}
	if !parsed.IsAutoDisabled() {
		t.Error("IsAutoDisabled() = false, want true")
	}

	// Clearing provenance deletes the managed key.
	cred.DisabledBy = ""
	cred.Disabled = false
	cred.DisabledReason = ""
	raw, err = Marshal(cred)
	if err != nil {
		t.Fatalf("Marshal cleared: %v", err)
	}
	var cleared map[string]any
	if err := json.Unmarshal(raw, &cleared); err != nil {
		t.Fatalf("unmarshal cleared: %v", err)
	}
	if _, exists := cleared["disabled_by"]; exists {
		t.Errorf("disabled_by should be deleted when empty, json = %s", raw)
	}
	if _, exists := cleared["disabled"]; exists {
		t.Errorf("disabled should be deleted when false, json = %s", raw)
	}
}

func TestIsAutoDisabled(t *testing.T) {
	for _, tc := range []struct {
		name string
		cred Credential
		want bool
	}{
		{"scheduler auto-disabled", Credential{Disabled: true, DisabledBy: DisabledBySchedulerAuth}, true},
		{"manual user disable", Credential{Disabled: true, DisabledBy: DisabledByUser}, false},
		{"legacy manual disable empty disabled_by", Credential{Disabled: true}, false},
		{"not disabled but provenance set", Credential{Disabled: false, DisabledBy: DisabledBySchedulerAuth}, false},
		{"plain enabled credential", Credential{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cred.IsAutoDisabled(); got != tc.want {
				t.Errorf("IsAutoDisabled() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseLegacyDisabledWithoutDisabledByIsManual(t *testing.T) {
	raw := []byte(`{
		"type": "workbuddy-cn",
		"realm": "cn",
		"access_token": "acc",
		"refresh_token": "ref",
		"uid": "uid-legacy-disabled",
		"disabled": true,
		"disabled_reason": "manual"
	}`)
	cred, handled, err := Parse(raw, "")
	if err != nil || !handled {
		t.Fatalf("Parse: handled=%v err=%v", handled, err)
	}
	if cred.DisabledBy != "" {
		t.Errorf("DisabledBy = %q, want empty", cred.DisabledBy)
	}
	if cred.IsAutoDisabled() {
		t.Error("legacy disabled credential must not be treated as auto-disabled")
	}
}
