package authstore

import (
	"strings"
	"sync"
	"time"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const reloginTrackerMaxEntries = 2048

// ReloginRecord captures the latest completed OAuth re-login generation for a
// (region, uid) pair.
type ReloginRecord struct {
	GenerationKey string
	RecordedAt    time.Time
}

// ReloginTracker coordinates completed OAuth re-logins against asynchronous
// revocation persistence so a delayed revocation write never overwrites a newer
// credential generation returned by PollLogin.
type ReloginTracker struct {
	mu        sync.RWMutex
	records   map[string]ReloginRecord
	acctLocks map[string]*sync.Mutex
}

// NewReloginTracker constructs an empty ReloginTracker.
func NewReloginTracker() *ReloginTracker {
	return &ReloginTracker{
		records:   make(map[string]ReloginRecord),
		acctLocks: make(map[string]*sync.Mutex),
	}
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
	if t == nil {
		return
	}
	key := reloginTrackerKey(reg, uid)
	gk := strings.ToLower(strings.TrimSpace(genKey))
	if key == "" || gk == "" {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.records == nil {
		t.records = make(map[string]ReloginRecord)
	}
	if existing, ok := t.records[key]; ok && existing.RecordedAt.After(at) {
		return
	}
	if _, exists := t.records[key]; !exists && len(t.records) >= reloginTrackerMaxEntries {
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
	t.records[key] = ReloginRecord{
		GenerationKey: gk,
		RecordedAt:    at,
	}
}

// HasNewerRelogin reports whether a different AT/RT token generation was
// recorded for (reg, uid) at or after observedAt (or unconditionally when
// observedAt is zero).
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
	rec, ok := t.records[key]
	t.mu.RUnlock()
	if !ok || rec.GenerationKey == "" {
		return false
	}
	if staleGK != "" && rec.GenerationKey == staleGK {
		return false
	}
	if !observedAt.IsZero() && observedAt.After(rec.RecordedAt) {
		return false
	}
	return true
}
