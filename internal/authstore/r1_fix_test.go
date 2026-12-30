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

	// RT credentials emit rollback-compatible bare hex SHA-256 (no "rt:" prefix).
	rtCred := Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-rt-bare",
		AccessToken:  "at-1",
		RefreshToken: "rt-bare-1",
	}
	wantRTBare := TokenFingerprint("rt-bare-1")
	if got := rtCred.SessionRevocationFingerprint(); got != wantRTBare {
		t.Fatalf("RT SessionRevocationFingerprint() = %q, want bare hex %q", got, wantRTBare)
	}
	rtCred.MarkSessionRevoked(now)
	if rtCred.RevokedRTFingerprint != wantRTBare {
		t.Fatalf("RT MarkSessionRevoked wrote %q, want bare hex %q", rtCred.RevokedRTFingerprint, wantRTBare)
	}
	rawRT, err := Marshal(rtCred)
	if err != nil {
		t.Fatalf("Marshal(rtCred) error: %v", err)
	}
	parsedRT, _, err := Parse(rawRT, region.ProviderCN)
	if err != nil {
		t.Fatalf("Parse(rtCred) error: %v", err)
	}
	if !parsedRT.IsRevokedForCurrentRT() || parsedRT.RevokedRTFingerprint != wantRTBare {
		t.Fatalf("reloaded bare hex RT fingerprint mismatch: %+v", parsedRT)
	}

	// Prefixed "rt:<hex>" RT fingerprints remain accepted on read for compatibility.
	prefixedRT := Credential{
		Type:                 region.ProviderCN,
		Realm:                string(region.RegionCN),
		UID:                  "uid-prefixed-rt",
		AccessToken:          "at-1",
		RefreshToken:         "rt-prefixed-1",
		RevokedRTFingerprint: "rt:" + TokenFingerprint("rt-prefixed-1"),
		SessionRevokedAt:     now.Unix(),
	}
	if !prefixedRT.IsRevokedForCurrentRT() {
		t.Fatal("prefixed rt:<hex> fingerprint must remain recognized as revoked")
	}
	rawPrefixed, err := Marshal(prefixedRT)
	if err != nil {
		t.Fatalf("Marshal(prefixedRT) error: %v", err)
	}
	parsedPrefixed, _, err := Parse(rawPrefixed, region.ProviderCN)
	if err != nil {
		t.Fatalf("Parse(prefixedRT) error: %v", err)
	}
	if !parsedPrefixed.IsRevokedForCurrentRT() {
		t.Fatalf("reloaded prefixed rt:<hex> fingerprint lost revocation state: %+v", parsedPrefixed)
	}
}

func TestCredentialGenerationKey(t *testing.T) {
	c1 := Credential{AccessToken: "at-1", RefreshToken: "rt-1"}
	want := TokenFingerprint("at-1") + ":" + TokenFingerprint("rt-1")
	if got := c1.GenerationKey(); got != want {
		t.Fatalf("GenerationKey() = %q, want %q", got, want)
	}
	// Rotating AT while keeping RT must produce a distinct generation key.
	c2 := Credential{AccessToken: "at-2", RefreshToken: "rt-1"}
	if c2.GenerationKey() == c1.GenerationKey() {
		t.Fatalf("AT rotation with same RT must yield distinct GenerationKey: %q", c2.GenerationKey())
	}
	// AT-only credential produces "<sha256(at)>:".
	cAT := Credential{AccessToken: "at-only"}
	if got := cAT.GenerationKey(); got != TokenFingerprint("at-only")+":" {
		t.Fatalf("AT-only GenerationKey() = %q", got)
	}
	// Empty credential produces "".
	if got := (Credential{}).GenerationKey(); got != "" {
		t.Fatalf("empty GenerationKey() = %q, want empty", got)
	}
}

func TestReloginTrackerOrderingAndLockAccount(t *testing.T) {
	tr := NewReloginTracker()
	t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Second)

	gOld := Credential{AccessToken: "at-old", RefreshToken: "rt-old"}.GenerationKey()
	gNew := Credential{AccessToken: "at-new", RefreshToken: "rt-new"}.GenerationKey()
	gSameRTNewAT := Credential{AccessToken: "at-new", RefreshToken: "rt-old"}.GenerationKey()

	if tr.HasNewerRelogin(region.RegionCN, "u1", gOld, t1) {
		t.Fatal("empty tracker must report false")
	}

	tr.Record(region.RegionCN, "u1", gNew, t2)
	if !tr.HasNewerRelogin(region.RegionCN, "u1", gOld, t1) {
		t.Fatal("newer relogin with different generation key must return true")
	}
	if !tr.HasNewerRelogin(region.RegionCN, "u1", gOld, t2) {
		t.Fatal("same-timestamp relogin with different generation key must return true")
	}
	if !tr.HasNewerRelogin(region.RegionCN, "u1", gOld, time.Time{}) {
		t.Fatal("zero observedAt with different generation key must return true")
	}
	if tr.HasNewerRelogin(region.RegionCN, "u1", gNew, t1) {
		t.Fatal("matching generation key must not report newer relogin")
	}
	if tr.HasNewerRelogin(region.RegionCN, "u1", gOld, t2.Add(time.Second)) {
		t.Fatal("revocation observed AFTER relogin must not be blocked by older relogin")
	}
	if tr.HasNewerRelogin(region.RegionGlobal, "u1", gOld, t1) {
		t.Fatal("different region must remain isolated")
	}

	// Same RT with rotated AT is a distinct generation key.
	tr.Record(region.RegionCN, "u2", gSameRTNewAT, t2)
	if !tr.HasNewerRelogin(region.RegionCN, "u2", gOld, t1) {
		t.Fatal("AT-only rotation relogin must be treated as newer generation")
	}

	// LockAccount serializes concurrent callers on the same (region, uid)
	// while allowing different regions/UIDs to proceed without blocking.
	unlock := tr.LockAccount(region.RegionCN, "u1")
	acquired := make(chan struct{})
	go func() {
		u2 := tr.LockAccount(region.RegionCN, "u1")
		close(acquired)
		u2()
	}()
	select {
	case <-acquired:
		t.Fatal("second LockAccount on same (region, uid) acquired while first held")
	case <-time.After(30 * time.Millisecond):
	}
	// Different region must not be blocked.
	unlockOther := tr.LockAccount(region.RegionGlobal, "u1")
	unlockOther()

	unlock()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("second LockAccount did not acquire after first unlocked")
	}
}

func TestReloginTrackerSupersededSetAndEviction(t *testing.T) {
	tr := NewReloginTracker()
	t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tAfter := t1.Add(10 * time.Second)

	g0 := Credential{AccessToken: "at-0", RefreshToken: "rt-0"}.GenerationKey()
	g1 := Credential{AccessToken: "at-1", RefreshToken: "rt-1"}.GenerationKey()

	tr.RecordWithPrevious(region.RegionCN, "u-sup", g0, g1, t1)

	// Explicitly superseded G0 is blocked inside the 15s commit window even when observedAt > RecordedAt.
	if !tr.HasNewerRelogin(region.RegionCN, "u-sup", g0, tAfter) {
		t.Fatal("superseded G0 must report HasNewerRelogin=true inside commit window when observedAt > RecordedAt")
	}
	// Current generation G1 is never blocked.
	if tr.HasNewerRelogin(region.RegionCN, "u-sup", g1, tAfter) {
		t.Fatal("current generation G1 must report HasNewerRelogin=false")
	}

	// Re-logging with G0 removes it from Superseded and supersedes G1.
	t2 := t1.Add(time.Second)
	tr.RecordWithPrevious(region.RegionCN, "u-sup", g1, g0, t2)
	if tr.HasNewerRelogin(region.RegionCN, "u-sup", g0, tAfter) {
		t.Fatal("re-activated G0 must report HasNewerRelogin=false")
	}
	if !tr.HasNewerRelogin(region.RegionCN, "u-sup", g1, tAfter) {
		t.Fatal("newly superseded G1 must report HasNewerRelogin=true inside commit window")
	}

	// Superseded set is bounded to 8 entries, evicting the oldest active superseded key
	// when all entries are still within their commit window.
	trBound := NewReloginTracker()
	gens := make([]string, 11)
	for i := range gens {
		gens[i] = Credential{
			AccessToken:  "at-b-" + string(rune('a'+i)),
			RefreshToken: "rt-b-" + string(rune('a'+i)),
		}.GenerationKey()
	}
	curT := t1
	for i := 1; i < len(gens); i++ {
		curT = curT.Add(time.Second)
		trBound.RecordWithPrevious(region.RegionCN, "u-bound", gens[i-1], gens[i], curT)
	}
	// Active generation is gens[10] (recorded at t1+10s); superseded set retains
	// gens[2..9] (8 entries with expiries t1+18s..t1+25s), having evicted gens[0..1].
	withinWindow := curT.Add(5 * time.Second) // t1+15s: strictly after RecordedAt, within all retained windows
	if trBound.HasNewerRelogin(region.RegionCN, "u-bound", gens[0], withinWindow) {
		t.Fatal("oldest evicted generation gens[0] should no longer be in Superseded")
	}
	if trBound.HasNewerRelogin(region.RegionCN, "u-bound", gens[1], withinWindow) {
		t.Fatal("evicted generation gens[1] should no longer be in Superseded")
	}
	for i := 2; i <= 9; i++ {
		if !trBound.HasNewerRelogin(region.RegionCN, "u-bound", gens[i], withinWindow) {
			t.Fatalf("retained superseded generation gens[%d] must still report HasNewerRelogin=true inside window", i)
		}
	}
	if trBound.HasNewerRelogin(region.RegionCN, "u-bound", gens[10], withinWindow) {
		t.Fatal("active generation gens[10] must report HasNewerRelogin=false")
	}
	// Once past the commit window for all retained entries, none remain blocked.
	pastAllWindows := curT.Add(time.Minute)
	for i := 2; i <= 9; i++ {
		if trBound.HasNewerRelogin(region.RegionCN, "u-bound", gens[i], pastAllWindows) {
			t.Fatalf("expired superseded generation gens[%d] must report HasNewerRelogin=false past commit window", i)
		}
	}
}

func TestReloginTrackerSupersededBoundedTTL(t *testing.T) {
	tr := NewReloginTracker()
	t1 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	nowVal := t1.Add(5 * time.Second)
	tr.SetClock(func() time.Time { return nowVal })

	g0 := Credential{AccessToken: "at-ttl-0", RefreshToken: "rt-ttl-0"}.GenerationKey()
	g1 := Credential{AccessToken: "at-ttl-1", RefreshToken: "rt-ttl-1"}.GenerationKey()

	tr.RecordWithPrevious(region.RegionCN, "u-ttl", g0, g1, t1)

	// Inside 15s window (t1 + 5s): blocked.
	if !tr.HasNewerRelogin(region.RegionCN, "u-ttl", g0, t1.Add(5*time.Second)) {
		t.Fatal("superseded G0 at t1+5s must be blocked")
	}
	// Exact 15s boundary (t1 + 15s): still blocked.
	if !tr.HasNewerRelogin(region.RegionCN, "u-ttl", g0, t1.Add(15*time.Second)) {
		t.Fatal("superseded G0 at t1+15s boundary must be blocked")
	}
	// Past 15s window (t1 + 16s): no longer blocked.
	if tr.HasNewerRelogin(region.RegionCN, "u-ttl", g0, t1.Add(16*time.Second)) {
		t.Fatal("superseded G0 at t1+16s must not be blocked after commit window expiry")
	}

	// Zero observedAt uses tracker clock against expiry.
	nowVal = t1.Add(15 * time.Second)
	if !tr.HasNewerRelogin(region.RegionCN, "u-ttl", g0, time.Time{}) {
		t.Fatal("superseded G0 with zero observedAt at t1+15s must be blocked")
	}
	nowVal = t1.Add(16 * time.Second)
	if tr.HasNewerRelogin(region.RegionCN, "u-ttl", g0, time.Time{}) {
		t.Fatal("superseded G0 with zero observedAt at t1+16s must not be blocked")
	}

	// Re-recording G0 as active clears it from Superseded immediately.
	t2 := t1.Add(2 * time.Second)
	tr.RecordWithPrevious(region.RegionCN, "u-ttl", g1, g0, t2)
	if tr.HasNewerRelogin(region.RegionCN, "u-ttl", g0, t2.Add(time.Second)) {
		t.Fatal("re-recorded active G0 must not be blocked")
	}
	if !tr.HasNewerRelogin(region.RegionCN, "u-ttl", g1, t2.Add(15*time.Second)) {
		t.Fatal("newly superseded G1 at t2+15s must be blocked")
	}
	if tr.HasNewerRelogin(region.RegionCN, "u-ttl", g1, t2.Add(16*time.Second)) {
		t.Fatal("newly superseded G1 at t2+16s must expire")
	}
}
