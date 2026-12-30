package authstore

import (
	"strings"
	"sync"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	reloginTrackerMaxEntries       = 2048
	reloginTrackerMaxSuperseded    = 8
	defaultReloginSupersededWindow = 15 * time.Second
)

// ReloginRecord captures the latest completed OAuth re-login generation for a
// (region, uid) pair along with a bounded set of generation keys explicitly
// superseded by newer re-logins, each mapped to its commit-window expiry.
type ReloginRecord struct {
	GenerationKey   string
	RecordedAt      time.Time
	Superseded      map[string]time.Time
	supersededOrder []string
}

func (r *ReloginRecord) addSuperseded(genKey string, expiresAt, now time.Time) {
	if genKey == "" {
		return
	}
	if r.Superseded == nil {
		r.Superseded = make(map[string]time.Time, reloginTrackerMaxSuperseded)
	}
	if existingExp, exists := r.Superseded[genKey]; exists {
		if expiresAt.After(existingExp) {
			r.Superseded[genKey] = expiresAt
		}
		for i, k := range r.supersededOrder {
			if k == genKey {
				r.supersededOrder = append(r.supersededOrder[:i], r.supersededOrder[i+1:]...)
				break
			}
		}
		r.supersededOrder = append(r.supersededOrder, genKey)
		return
	}
	r.Superseded[genKey] = expiresAt
	r.supersededOrder = append(r.supersededOrder, genKey)
	if len(r.Superseded) > reloginTrackerMaxSuperseded {
		if !now.IsZero() {
			kept := r.supersededOrder[:0]
			for _, k := range r.supersededOrder {
				exp, ok := r.Superseded[k]
				if !ok {
					continue
				}
				if now.After(exp) {
					delete(r.Superseded, k)
					continue
				}
				kept = append(kept, k)
			}
			r.supersededOrder = kept
		}
		for len(r.Superseded) > reloginTrackerMaxSuperseded && len(r.supersededOrder) > 0 {
			oldest := r.supersededOrder[0]
			r.supersededOrder = r.supersededOrder[1:]
			delete(r.Superseded, oldest)
		}
	}
}

func (r *ReloginRecord) removeSuperseded(genKey string) {
	if genKey == "" || len(r.Superseded) == 0 {
		return
	}
	if _, exists := r.Superseded[genKey]; !exists {
		return
	}
	delete(r.Superseded, genKey)
	for i, k := range r.supersededOrder {
		if k == genKey {
			r.supersededOrder = append(r.supersededOrder[:i], r.supersededOrder[i+1:]...)
			break
		}
	}
}

// ReloginTracker coordinates completed OAuth re-logins against asynchronous
// revocation persistence so a delayed revocation write never overwrites a newer
// credential generation returned by PollLogin.
type ReloginTracker struct {
	mu               sync.RWMutex
	records          map[string]ReloginRecord
	acctLocks        map[string]*sync.Mutex
	clock            func() time.Time
	supersededWindow time.Duration
}

// NewReloginTracker constructs an empty ReloginTracker.
func NewReloginTracker() *ReloginTracker {
	return &ReloginTracker{
		records:          make(map[string]ReloginRecord),
		acctLocks:        make(map[string]*sync.Mutex),
		clock:            time.Now,
		supersededWindow: defaultReloginSupersededWindow,
	}
}

// SetClock overrides the wall clock used when timestamps are omitted (primarily
// for deterministic tests). Passing nil restores time.Now.
func (t *ReloginTracker) SetClock(fn func() time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if fn == nil {
		t.clock = time.Now
	} else {
		t.clock = fn
	}
	t.mu.Unlock()
}

// SetSupersededWindow overrides the bounded commit window during which
// explicitly superseded generation keys remain blocked. Non-positive values
// restore defaultReloginSupersededWindow.
func (t *ReloginTracker) SetSupersededWindow(d time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if d <= 0 {
		t.supersededWindow = defaultReloginSupersededWindow
	} else {
		t.supersededWindow = d
	}
	t.mu.Unlock()
}

func (t *ReloginTracker) nowLocked() time.Time {
	if t != nil && t.clock != nil {
		return t.clock()
	}
	return time.Now()
}

// SupersededWindow returns the active bounded commit window duration.
func (t *ReloginTracker) SupersededWindow() time.Duration {
	if t == nil {
		return defaultReloginSupersededWindow
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.supersededWindowLocked()
}

func (t *ReloginTracker) supersededWindowLocked() time.Duration {
	if t != nil && t.supersededWindow > 0 {
		return t.supersededWindow
	}
	return defaultReloginSupersededWindow
}

func reloginTrackerKey(reg region.Region, uid string) string {
	uid = strings.TrimSpace(uid)
	if !reg.Valid() || uid == "" {
		return ""
	}
	return string(reg) + ":" + uid
}

// LockAccount acquires a per-(region, uid) mutex to serialize plugin-internal
// re-login publish against asynchronous revocation persistence. Returns a
// release function (safe to call once; no-op when tracker or key is empty).
func (t *ReloginTracker) LockAccount(reg region.Region, uid string) func() {
	if t == nil {
		return func() {}
	}
	key := reloginTrackerKey(reg, uid)
	if key == "" {
		return func() {}
	}

	t.mu.Lock()
	if t.acctLocks == nil {
		t.acctLocks = make(map[string]*sync.Mutex)
	}
	acctMu, ok := t.acctLocks[key]
	if !ok {
		acctMu = &sync.Mutex{}
		t.acctLocks[key] = acctMu
	}
	t.mu.Unlock()

	acctMu.Lock()
	var once sync.Once
	return func() {
		once.Do(acctMu.Unlock)
	}
}

// Record stores the newly completed re-login composite AT/RT generation key
// and timestamp for (reg, uid).
func (t *ReloginTracker) Record(reg region.Region, uid, genKey string, at time.Time) {
	t.RecordWithPrevious(reg, uid, "", genKey, at)
}

// RecordWithPrevious stores the newly completed re-login generation key
// newGenKey at timestamp at for (reg, uid), marking both prevGenKey and any
// prior tracked generation key as explicitly superseded.
func (t *ReloginTracker) RecordWithPrevious(reg region.Region, uid, prevGenKey, newGenKey string, at time.Time) {
	if t == nil {
		return
	}
	key := reloginTrackerKey(reg, uid)
	newGK := strings.ToLower(strings.TrimSpace(newGenKey))
	prevGK := strings.ToLower(strings.TrimSpace(prevGenKey))
	if key == "" || newGK == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if at.IsZero() {
		at = t.nowLocked()
	}
	if t.records == nil {
		t.records = make(map[string]ReloginRecord)
	}
	rec, exists := t.records[key]
	if exists && rec.RecordedAt.After(at) {
		return
	}
	if !exists && len(t.records) >= reloginTrackerMaxEntries {
		var oldestKey string
		var oldestAt time.Time
		first := true
		for k, v := range t.records {
			if first || v.RecordedAt.Before(oldestAt) || (v.RecordedAt.Equal(oldestAt) && k < oldestKey) {
				first = false
				oldestKey = k
				oldestAt = v.RecordedAt
			}
		}
		if !first {
			delete(t.records, oldestKey)
		}
	}
	expiresAt := at.Add(t.supersededWindowLocked())
	if rec.GenerationKey != "" && rec.GenerationKey != newGK {
		rec.addSuperseded(rec.GenerationKey, expiresAt, at)
	}
	if prevGK != "" && prevGK != newGK {
		rec.addSuperseded(prevGK, expiresAt, at)
	}
	rec.removeSuperseded(newGK)
	rec.GenerationKey = newGK
	rec.RecordedAt = at
	t.records[key] = rec
}

// HasNewerRelogin reports whether staleGenKey has been superseded by a newer
// re-login for (reg, uid):
//   - Returns false when no record exists or staleGenKey matches the latest
//     recorded generation (so the latest generation's own revocation persists).
//   - When staleGenKey is in the explicitly superseded set, returns true while
//     within its bounded commit window (observedAt <= expiresAt, or now <=
//     expiresAt when observedAt is zero) even when observedAt > RecordedAt; once
//     past the commit window, returns false so an uncommitted re-login never
//     permanently suppresses revocation of the generation still on disk.
//   - Otherwise returns true when observedAt is zero or not after RecordedAt.
func (t *ReloginTracker) HasNewerRelogin(reg region.Region, uid, staleGenKey string, observedAt time.Time) bool {
	if t == nil {
		return false
	}
	key := reloginTrackerKey(reg, uid)
	if key == "" {
		return false
	}
	staleGK := strings.ToLower(strings.TrimSpace(staleGenKey))

	t.mu.RLock()
	defer t.mu.RUnlock()
	rec, ok := t.records[key]
	if !ok || rec.GenerationKey == "" {
		return false
	}
	if staleGK != "" && rec.GenerationKey == staleGK {
		return false
	}
	if staleGK != "" {
		if exp, superseded := rec.Superseded[staleGK]; superseded {
			if observedAt.IsZero() {
				return !t.nowLocked().After(exp)
			}
			return !observedAt.After(exp)
		}
	}
	if !observedAt.IsZero() && observedAt.After(rec.RecordedAt) {
		return false
	}
	return true
}

// SupersededRemaining reports whether staleGenKey is currently within its
// explicitly superseded commit window at timestamp at (using tracker clock
// when at is zero). When pending, it returns the remaining duration until
// window expiry (which may be 0 right at the boundary) and true.
func (t *ReloginTracker) SupersededRemaining(reg region.Region, uid, staleGenKey string, at time.Time) (time.Duration, bool) {
	if t == nil {
		return 0, false
	}
	key := reloginTrackerKey(reg, uid)
	staleGK := strings.ToLower(strings.TrimSpace(staleGenKey))
	if key == "" || staleGK == "" {
		return 0, false
	}

	t.mu.RLock()
	defer t.mu.RUnlock()
	rec, ok := t.records[key]
	if !ok || rec.GenerationKey == "" || staleGK == rec.GenerationKey {
		return 0, false
	}
	if exp, superseded := rec.Superseded[staleGK]; superseded {
		ref := at
		if ref.IsZero() {
			ref = t.nowLocked()
		}
		if !ref.After(exp) {
			return exp.Sub(ref), true
		}
	}
	return 0, false
}
