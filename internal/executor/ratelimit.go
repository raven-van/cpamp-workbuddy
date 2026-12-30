package executor

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"

	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

const (
	cnRateLimitJitterFraction = 0.15
	cnRateLimitIdleTTL        = 10 * time.Minute
	cnRateLimitMaxAccounts    = 1024
)

type cnRateReservation struct {
	id          uint64
	scheduledAt time.Time
	gap         time.Duration
}

type cnAccountRateState struct {
	committedNext time.Time
	lastSeen      time.Time
	queue         []*cnRateReservation
}

func (st *cnAccountRateState) tailLocked(now time.Time) time.Time {
	cursor := st.committedNext
	for _, r := range st.queue {
		if cursor.Before(r.scheduledAt) {
			cursor = r.scheduledAt
		}
		if cursor.Before(now) {
			cursor = now
		}
		cursor = cursor.Add(r.gap)
	}
	return cursor
}

func (st *cnAccountRateState) removeReservationLocked(id uint64) bool {
	for i, r := range st.queue {
		if r.id == id {
			copy(st.queue[i:], st.queue[i+1:])
			st.queue[len(st.queue)-1] = nil
			st.queue = st.queue[:len(st.queue)-1]
			return true
		}
	}
	return false
}

// CNRateLimiter enforces a per-account soft RPM pacing limit strictly for
// RegionCN accounts. RegionGlobal requests bypass the limiter immediately with
// zero lock acquisition or overhead.
type CNRateLimiter struct {
	mu             sync.Mutex
	maxRPM         int
	maxWaitSeconds int
	nextResID      uint64
	clock          func() time.Time
	// jitterFn returns a signed factor in [-1.0, +1.0], scaled by ±15%.
	jitterFn func() float64
	sleepFn  func(context.Context, time.Duration) error
	accounts map[string]*cnAccountRateState
}

// NewCNRateLimiter constructs a CN per-account soft rate limiter.
func NewCNRateLimiter(maxRPM, maxWaitSeconds int) *CNRateLimiter {
	if maxRPM < 0 {
		maxRPM = 0
	}
	if maxWaitSeconds < 0 {
		maxWaitSeconds = 0
	}
	return &CNRateLimiter{
		maxRPM:         maxRPM,
		maxWaitSeconds: maxWaitSeconds,
		clock:          time.Now,
		jitterFn:       cryptoSignedUnitFloat,
		sleepFn:        sleepWithContext,
		accounts:       make(map[string]*cnAccountRateState),
	}
}

// Reconfigure updates RPM and max-wait limits dynamically.
func (l *CNRateLimiter) Reconfigure(maxRPM, maxWaitSeconds int) {
	if l == nil {
		return
	}
	if maxRPM < 0 {
		maxRPM = 0
	}
	if maxWaitSeconds < 0 {
		maxWaitSeconds = 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.maxRPM == maxRPM && l.maxWaitSeconds == maxWaitSeconds {
		return
	}
	prevRPM := l.maxRPM
	l.maxRPM = maxRPM
	l.maxWaitSeconds = maxWaitSeconds

	if maxRPM == 0 {
		clear(l.accounts)
		return
	}
	if prevRPM > 0 && maxRPM > prevRPM && len(l.accounts) > 0 {
		now := l.nowLocked()
		maxGap := time.Duration(float64(time.Minute/time.Duration(maxRPM)) * (1 + cnRateLimitJitterFraction))
		capAt := now.Add(maxGap)
		for _, st := range l.accounts {
			if st == nil {
				continue
			}
			if st.committedNext.After(capAt) {
				st.committedNext = capAt
			}
			for _, r := range st.queue {
				if r.gap > maxGap {
					r.gap = maxGap
				}
			}
		}
	}
}

// SetClock overrides the wall clock for deterministic tests.
func (l *CNRateLimiter) SetClock(fn func() time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if fn == nil {
		l.clock = time.Now
	} else {
		l.clock = fn
	}
	l.mu.Unlock()
}

// SetJitterFunc overrides the jitter source for deterministic tests.
// Return values are clamped to [-1.0, +1.0] and scaled by ±15%.
func (l *CNRateLimiter) SetJitterFunc(fn func() float64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if fn == nil {
		l.jitterFn = cryptoSignedUnitFloat
	} else {
		l.jitterFn = fn
	}
	l.mu.Unlock()
}

// SetSleepFunc overrides the wait function for deterministic tests.
func (l *CNRateLimiter) SetSleepFunc(fn func(context.Context, time.Duration) error) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if fn == nil {
		l.sleepFn = sleepWithContext
	} else {
		l.sleepFn = fn
	}
	l.mu.Unlock()
}

// Wait enforces per-account CN soft rate limiting before an upstream HTTP call.
// RegionGlobal bypasses the limiter immediately with zero overhead.
//
// If the required wait is within maxWaitSeconds, Wait sleeps respecting ctx.Done()
// and returns ctx.Err() if canceled. If the required wait exceeds maxWaitSeconds
// (or maxWaitSeconds == 0), Wait returns a retryable HTTP 429 transient_rate_limit
// pluginabi.Error with CredentialScoped=false.
func (l *CNRateLimiter) Wait(ctx context.Context, reg region.Region, uid string) error {
	if l == nil || reg != region.RegionCN {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	if l.maxRPM <= 0 {
		l.mu.Unlock()
		return nil
	}

	now := l.nowLocked()
	key := strings.TrimSpace(uid)
	if key == "" {
		key = "_default"
	}
	if l.accounts == nil {
		l.accounts = make(map[string]*cnAccountRateState)
	}
	if len(l.accounts) >= cnRateLimitMaxAccounts {
		l.pruneIdleLocked(now)
	}

	st := l.accounts[key]
	if st == nil {
		st = &cnAccountRateState{}
		l.accounts[key] = st
	}

	tail := st.tailLocked(now)
	var wait time.Duration
	if !tail.IsZero() && tail.After(now) {
		wait = tail.Sub(now)
	}

	maxWait := time.Duration(l.maxWaitSeconds) * time.Second
	if wait > maxWait {
		l.mu.Unlock()
		waitSec := int(math.Ceil(wait.Seconds()))
		if waitSec < 1 {
			waitSec = 1
		}
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           fmt.Sprintf("CN per-account soft rate limit exceeded; retry after %ds", waitSec),
			HTTPStatus:        http.StatusTooManyRequests,
			Retryable:         true,
			RetryAfterSeconds: waitSec,
			CredentialScoped:  false,
		}
	}

	scheduledAt := now.Add(wait)
	gap := l.jitteredIntervalLocked(l.maxRPM)
	if wait == 0 {
		next := scheduledAt.Add(gap)
		if next.After(st.committedNext) {
			st.committedNext = next
		}
		st.lastSeen = scheduledAt
		l.mu.Unlock()
		return nil
	}

	l.nextResID++
	res := &cnRateReservation{
		id:          l.nextResID,
		scheduledAt: scheduledAt,
		gap:         gap,
	}
	st.queue = append(st.queue, res)
	st.lastSeen = scheduledAt
	sleepFn := l.sleepFn
	l.mu.Unlock()

	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	if err := sleepFn(ctx, wait); err != nil {
		l.mu.Lock()
		if cur := l.accounts[key]; cur == st {
			cur.removeReservationLocked(res.id)
		}
		l.mu.Unlock()
		return err
	}

	l.mu.Lock()
	if cur := l.accounts[key]; cur == st {
		cur.removeReservationLocked(res.id)
		start := l.nowLocked()
		if res.scheduledAt.After(start) {
			start = res.scheduledAt
		}
		next := start.Add(res.gap)
		if next.After(cur.committedNext) {
			cur.committedNext = next
		}
		if start.After(cur.lastSeen) {
			cur.lastSeen = start
		}
	}
	l.mu.Unlock()
	return nil
}

func (l *CNRateLimiter) nowLocked() time.Time {
	if l.clock != nil {
		return l.clock()
	}
	return time.Now()
}

func (l *CNRateLimiter) jitteredIntervalLocked(maxRPM int) time.Duration {
	base := time.Minute / time.Duration(maxRPM)
	if base <= 0 {
		return time.Millisecond
	}
	factor := 0.0
	if l.jitterFn != nil {
		factor = l.jitterFn()
	}
	if math.IsNaN(factor) || math.IsInf(factor, 0) {
		factor = 0
	}
	if factor < -1 {
		factor = -1
	} else if factor > 1 {
		factor = 1
	}
	scaled := float64(base) * (1.0 + factor*cnRateLimitJitterFraction)
	d := time.Duration(math.Round(scaled))
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return d
}

func (l *CNRateLimiter) pruneIdleLocked(now time.Time) {
	for k, st := range l.accounts {
		if st == nil {
			delete(l.accounts, k)
			continue
		}
		if len(st.queue) == 0 && !st.committedNext.After(now) && !st.lastSeen.IsZero() && now.Sub(st.lastSeen) >= cnRateLimitIdleTTL {
			delete(l.accounts, k)
		}
	}
	for len(l.accounts) >= cnRateLimitMaxAccounts {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, st := range l.accounts {
			if st != nil && len(st.queue) > 0 {
				continue
			}
			var ts time.Time
			if st != nil {
				ts = st.lastSeen
			}
			if first || ts.Before(oldestTime) || (ts.Equal(oldestTime) && k < oldestKey) {
				first = false
				oldestKey = k
				oldestTime = ts
			}
		}
		if first {
			break
		}
		delete(l.accounts, oldestKey)
	}
}

func cryptoSignedUnitFloat() float64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	// Uniform in [0, 1) using top 53 bits, then mapped to [-1.0, +1.0).
	u := binary.BigEndian.Uint64(buf[:]) >> 11
	unit := float64(u) / float64(1<<53)
	return unit*2.0 - 1.0
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
