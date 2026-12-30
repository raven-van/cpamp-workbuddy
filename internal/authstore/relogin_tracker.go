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
	Fingerprint string
	RecordedAt  time.Time
}

// ReloginTracker coordinates completed OAuth re-logins against asynchronous
// revocation persistence so a delayed revocation write never overwrites a newer
// credential generation returned by PollLogin.
type ReloginTracker struct {
	mu      sync.RWMutex
	records map[string]ReloginRecord
}

// NewReloginTracker constructs an empty ReloginTracker.
func NewReloginTracker() *ReloginTracker {
	return &ReloginTracker{
		records: make(map[string]ReloginRecord),
	}
}

func reloginTrackerKey(reg region.Region, uid string) string {
	uid = strings.TrimSpace(uid)
	if !reg.Valid() || uid == "" {
		return ""
	}
	return string(reg) + ":" + uid
}

// Record stores the newly completed re-login fingerprint and timestamp for (reg, uid).
func (t *ReloginTracker) Record(reg region.Region, uid, fingerprint string, at time.Time) {
	if t == nil {
		return
	}
	key := reloginTrackerKey(reg, uid)
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if key == "" || fp == "" {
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
		Fingerprint: fp,
		RecordedAt:  at,
	}
}

// HasNewerRelogin reports whether a different token generation was recorded for
// (reg, uid) at or after observedAt.
func (t *ReloginTracker) HasNewerRelogin(reg region.Region, uid, oldFingerprint string, observedAt time.Time) bool {
	if t == nil {
		return false
	}
	key := reloginTrackerKey(reg, uid)
	if key == "" {
		return false
	}
	oldFP := strings.ToLower(strings.TrimSpace(oldFingerprint))

	t.mu.RLock()
	rec, ok := t.records[key]
	t.mu.RUnlock()
	if !ok || rec.Fingerprint == "" {
		return false
	}
	if oldFP != "" && rec.Fingerprint == oldFP {
		return false
	}
	if !observedAt.IsZero() && rec.RecordedAt.Before(observedAt) {
		return false
	}
	return true
}
