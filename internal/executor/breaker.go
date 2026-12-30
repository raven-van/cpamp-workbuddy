package executor

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"

	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

// ErrorCodeCNPoolCircuitOpen is returned by CN executor calls while the CN
// cascading session-revocation circuit breaker is open.
const ErrorCodeCNPoolCircuitOpen = "cn_pool_circuit_open"

// CNBreakerConfig configures the CN cascading session-revocation circuit breaker.
type CNBreakerConfig struct {
	Enabled   bool
	Threshold int
	Window    time.Duration
	Pause     time.Duration
}

// CNBreakerConfigFromConfig extracts breaker settings from plugin config.
func CNBreakerConfigFromConfig(cfg config.Config) CNBreakerConfig {
	threshold := cfg.CNRevocationBreakerThreshold
	if threshold < 2 {
		threshold = 2
	}
	windowSec := cfg.CNRevocationBreakerWindowSeconds
	if windowSec <= 0 {
		windowSec = 60
	}
	pauseMin := cfg.CNRevocationBreakerPauseMinutes
	if pauseMin <= 0 {
		pauseMin = 30
	}
	return CNBreakerConfig{
		Enabled:   cfg.CNRevocationBreakerEnabled,
		Threshold: threshold,
		Window:    time.Duration(windowSec) * time.Second,
		Pause:     time.Duration(pauseMin) * time.Minute,
	}
}

// CNBreakerSnapshot is a read-only point-in-time view of the breaker state.
type CNBreakerSnapshot struct {
	Open              bool       `json:"open"`
	TriggeredAccounts int        `json:"triggered_accounts"`
	OpenedAt          *time.Time `json:"opened_at,omitempty"`
	ResumeAt          *time.Time `json:"resume_at,omitempty"`
	RemainingSeconds  int        `json:"remaining_seconds"`
}

// CNRevocationBreaker tracks distinct CN UIDs experiencing confirmed
// Auth401SessionRevoked within a sliding window and opens a CN-only circuit
// breaker when the distinct account count reaches Threshold.
// RegionGlobal is never affected.
type CNRevocationBreaker struct {
	mu             sync.Mutex
	cfg            CNBreakerConfig
	clock          func() time.Time
	events         map[string]time.Time
	open           bool
	openedAt       time.Time
	resumeAt       time.Time
	lastResetAt    time.Time
	triggeredCount int
}

// NewCNRevocationBreaker constructs a CN cascading revocation circuit breaker.
func NewCNRevocationBreaker(cfg CNBreakerConfig) *CNRevocationBreaker {
	return &CNRevocationBreaker{
		cfg:    normalizeBreakerConfig(cfg),
		clock:  time.Now,
		events: make(map[string]time.Time),
	}
}

func normalizeBreakerConfig(cfg CNBreakerConfig) CNBreakerConfig {
	if cfg.Threshold < 2 {
		cfg.Threshold = 2
	}
	if cfg.Window <= 0 {
		cfg.Window = 60 * time.Second
	}
	if cfg.Pause <= 0 {
		cfg.Pause = 30 * time.Minute
	}
	return cfg
}

// SetClock overrides the clock for deterministic tests.
func (b *CNRevocationBreaker) SetClock(fn func() time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if fn == nil {
		b.clock = time.Now
	} else {
		b.clock = fn
	}
	b.mu.Unlock()
}

// Reconfigure updates breaker parameters dynamically. Disabling the breaker
// closes any active open state and clears buffered events.
func (b *CNRevocationBreaker) Reconfigure(cfg CNBreakerConfig) {
	if b == nil {
		return
	}
	norm := normalizeBreakerConfig(cfg)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg == norm {
		return
	}
	b.cfg = norm
	if !norm.Enabled {
		b.resetLocked()
	}
}

func (b *CNRevocationBreaker) now() time.Time {
	if b == nil {
		return time.Now()
	}
	b.mu.Lock()
	now := b.nowLocked()
	b.mu.Unlock()
	return now
}

// RecordRevocation records a confirmed Auth401SessionRevoked for (reg, uid)
// observed at the breaker's current clock time.
// Only RegionCN with a non-empty UID is tracked; RegionGlobal is ignored.
// Returns true if the breaker is open after recording the event.
func (b *CNRevocationBreaker) RecordRevocation(reg region.Region, uid string) bool {
	if b == nil || reg != region.RegionCN {
		return false
	}
	return b.RecordRevocationAt(reg, uid, b.now())
}

// RecordRevocationAt records a confirmed Auth401SessionRevoked for (reg, uid)
// observed at observedAt. Events observed at or before the last manual Reset()
// are ignored so stale asynchronous completions cannot re-open a manually reset
// breaker.
func (b *CNRevocationBreaker) RecordRevocationAt(reg region.Region, uid string, observedAt time.Time) bool {
	if b == nil || reg != region.RegionCN {
		return false
	}
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return false
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Enabled {
		return false
	}
	now := b.nowLocked()
	b.expireIfDueLocked(now)
	if observedAt.IsZero() {
		observedAt = now
	}
	if !b.lastResetAt.IsZero() && !observedAt.After(b.lastResetAt) {
		return b.open
	}
	b.pruneWindowLocked(now)
	if now.Sub(observedAt) >= b.cfg.Window {
		return b.open
	}

	if b.events == nil {
		b.events = make(map[string]time.Time)
	}
	ts := observedAt
	if ts.After(now) {
		ts = now
	}
	if existing, ok := b.events[uid]; !ok || ts.After(existing) {
		b.events[uid] = ts
	}

	if b.open {
		if len(b.events) > b.triggeredCount {
			b.triggeredCount = len(b.events)
		}
		return true
	}
	if len(b.events) >= b.cfg.Threshold {
		b.open = true
		b.openedAt = now
		b.resumeAt = now.Add(b.cfg.Pause)
		b.triggeredCount = len(b.events)
		return true
	}
	return false
}

// Check returns a 503 cn_pool_circuit_open pluginabi.Error when reg is RegionCN
// and the circuit breaker is currently open; otherwise it returns nil.
// RegionGlobal always bypasses immediately with zero lock contention.
func (b *CNRevocationBreaker) Check(reg region.Region) *pluginabi.Error {
	if b == nil || reg != region.RegionCN {
		return nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Enabled || !b.open {
		return nil
	}
	now := b.nowLocked()
	if b.expireIfDueLocked(now) {
		return nil
	}
	rem := remainingSeconds(b.resumeAt, now)
	return &pluginabi.Error{
		Code:             ErrorCodeCNPoolCircuitOpen,
		Message:          fmt.Sprintf("CN account pool circuit breaker is open; retry after %ds or reset manually", rem),
		HTTPStatus:       http.StatusServiceUnavailable,
		Retryable:        false,
		CredentialScoped: false,
	}
}

// IsOpen reports whether the breaker is currently open for reg.
func (b *CNRevocationBreaker) IsOpen(reg region.Region) bool {
	return b.Check(reg) != nil
}

// RemainingPause returns the remaining open duration for reg, or 0 when closed.
func (b *CNRevocationBreaker) RemainingPause(reg region.Region) time.Duration {
	if b == nil || reg != region.RegionCN {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Enabled || !b.open {
		return 0
	}
	now := b.nowLocked()
	if b.expireIfDueLocked(now) {
		return 0
	}
	rem := b.resumeAt.Sub(now)
	if rem <= 0 {
		return 0
	}
	return rem
}

// Snapshot returns the current breaker state suitable for management status APIs.
func (b *CNRevocationBreaker) Snapshot() CNBreakerSnapshot {
	if b == nil {
		return CNBreakerSnapshot{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.cfg.Enabled {
		return CNBreakerSnapshot{}
	}
	now := b.nowLocked()
	b.expireIfDueLocked(now)
	b.pruneWindowLocked(now)

	if b.open {
		opened := b.openedAt.UTC()
		resume := b.resumeAt.UTC()
		return CNBreakerSnapshot{
			Open:              true,
			TriggeredAccounts: b.triggeredCount,
			OpenedAt:          &opened,
			ResumeAt:          &resume,
			RemainingSeconds:  remainingSeconds(b.resumeAt, now),
		}
	}
	return CNBreakerSnapshot{
		Open:              false,
		TriggeredAccounts: len(b.events),
		RemainingSeconds:  0,
	}
}

// Reset manually closes the breaker and clears recorded revocation events,
// recording lastResetAt so older async revocations cannot re-open it.
func (b *CNRevocationBreaker) Reset() CNBreakerSnapshot {
	if b == nil {
		return CNBreakerSnapshot{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastResetAt = b.nowLocked()
	b.resetLocked()
	return CNBreakerSnapshot{
		Open:              false,
		TriggeredAccounts: 0,
		RemainingSeconds:  0,
	}
}

func (b *CNRevocationBreaker) resetLocked() {
	b.open = false
	b.openedAt = time.Time{}
	b.resumeAt = time.Time{}
	b.triggeredCount = 0
	clear(b.events)
}

func (b *CNRevocationBreaker) nowLocked() time.Time {
	if b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

func (b *CNRevocationBreaker) expireIfDueLocked(now time.Time) bool {
	if !b.open {
		return false
	}
	if !now.Before(b.resumeAt) {
		b.resetLocked()
		return true
	}
	return false
}

func (b *CNRevocationBreaker) pruneWindowLocked(now time.Time) {
	if len(b.events) == 0 {
		return
	}
	for uid, ts := range b.events {
		if now.Sub(ts) >= b.cfg.Window {
			delete(b.events, uid)
		}
	}
}

func remainingSeconds(resumeAt, now time.Time) int {
	rem := int(math.Ceil(resumeAt.Sub(now).Seconds()))
	if rem < 1 {
		return 1
	}
	return rem
}
