package authstore

import (
	"testing"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

func TestATOnlyRevocationFingerprintPersistReloadAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	cred := Credential{
		Type:        region.ProviderCN,
		Realm:       string(region.RegionCN),
		UID:         "uid-at-only-1",
		AccessToken: "at-only-v1",
	}
	wantFP := "at:" + TokenFingerprint("at-only-v1")
	if got := cred.SessionRevocationFingerprint(); got != wantFP {
		t.Fatalf("SessionRevocationFingerprint() = %q, want %q", got, wantFP)
	}
	if cred.IsRevokedForCurrentRT() {
		t.Fatal("fresh AT-only credential must not be revoked")
	}

	// Mark revoked and serialize -> simulate restart reload via Parse.
	cred.MarkSessionRevoked(now)
	if cred.RevokedRTFingerprint != wantFP || cred.SessionRevokedAt != now.Unix() {
		t.Fatalf("MarkSessionRevoked() set fp=%q at=%d", cred.RevokedRTFingerprint, cred.SessionRevokedAt)
	}
	if !cred.IsRevokedForCurrentRT() {
		t.Fatal("marked AT-only credential must report IsRevokedForCurrentRT=true")
	}

	raw, err := Marshal(cred)
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	reloaded, handled, err := Parse(raw, region.ProviderCN)
	if err != nil || !handled {
		t.Fatalf("Parse error=%v handled=%v", err, handled)
	}
	if !reloaded.IsRevokedForCurrentRT() || reloaded.RevokedRTFingerprint != wantFP {
		t.Fatalf("reloaded AT-only credential lost revocation state: %+v", reloaded)
	}

	// Replacing AT automatically clears stale AT revocation on Parse/Marshal.
	replaced := reloaded.Clone()
	replaced.AccessToken = "at-only-v2"
	if replaced.IsRevokedForCurrentRT() {
		t.Fatal("replaced AT must not match old revocation marker")
	}
	rawReplaced, err := Marshal(replaced)
	if err != nil {
		t.Fatalf("Marshal(replaced) error: %v", err)
	}
	reloaded2, _, err := Parse(rawReplaced, region.ProviderCN)
	if err != nil {
		t.Fatalf("Parse(replaced) error: %v", err)
	}
	if reloaded2.RevokedRTFingerprint != "" || reloaded2.SessionRevokedAt != 0 || reloaded2.IsRevokedForCurrentRT() {
		t.Fatalf("replaced AT must clear persisted revocation marker: %+v", reloaded2)
	}

	// Legacy bare hex RT fingerprint remains recognized for backward compatibility.
	legacyRT := Credential{
		Type:                 region.ProviderCN,
		Realm:                string(region.RegionCN),
		UID:                  "uid-legacy-rt",
		AccessToken:          "at-1",
		RefreshToken:         "rt-legacy-1",
		RevokedRTFingerprint: TokenFingerprint("rt-legacy-1"),
		SessionRevokedAt:     now.Unix(),
	}
	if !legacyRT.IsRevokedForCurrentRT() {
		t.Fatal("legacy bare hex RT fingerprint must still be recognized as revoked")
	}
	rawLegacy, err := Marshal(legacyRT)
	if err != nil {
		t.Fatalf("Marshal(legacyRT) error: %v", err)
	}
	parsedLegacy, _, err := Parse(rawLegacy, region.ProviderCN)
	if err != nil {
		t.Fatalf("Parse(legacyRT) error: %v", err)
	}
	if !parsedLegacy.IsRevokedForCurrentRT() {
		t.Fatalf("reloaded legacy bare hex RT fingerprint lost revocation state: %+v", parsedLegacy)
	}
}

func TestReloginTrackerOrdering(t *testing.T) {
	tr := NewReloginTracker()
	t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Second)

	if tr.HasNewerRelogin(region.RegionCN, "u1", "rt:old", t1) {
		t.Fatal("empty tracker must report false")
	}

	tr.Record(region.RegionCN, "u1", "rt:new", t2)
	if !tr.HasNewerRelogin(region.RegionCN, "u1", "rt:old", t1) {
		t.Fatal("newer relogin with different fp must return true")
	}
	if !tr.HasNewerRelogin(region.RegionCN, "u1", "rt:old", t2) {
		t.Fatal("same-timestamp relogin with different fp must return true")
	}
	if tr.HasNewerRelogin(region.RegionCN, "u1", "rt:new", t1) {
		t.Fatal("matching fingerprint must not report newer relogin")
	}
	if tr.HasNewerRelogin(region.RegionCN, "u1", "rt:old", t2.Add(time.Second)) {
		t.Fatal("revocation observed AFTER relogin must not be blocked by older relogin")
	}
	if tr.HasNewerRelogin(region.RegionGlobal, "u1", "rt:old", t1) {
		t.Fatal("different region must remain isolated")
	}
}
