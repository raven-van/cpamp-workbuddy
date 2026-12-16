package scheduler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// TaskKind identifies a scheduled or manually triggered background task.
type TaskKind string

const (
	TaskCheckin      TaskKind = "checkin"
	TaskKeepalive    TaskKind = "keepalive"
	TaskActivity     TaskKind = "activity"
	TaskTravel       TaskKind = "travel"
	TaskExperimental TaskKind = "experimental"
)

// AllTaskKinds returns all supported scheduler task kinds in canonical order.
func AllTaskKinds() []TaskKind {
	return []TaskKind{
		TaskCheckin,
		TaskKeepalive,
		TaskActivity,
		TaskTravel,
		TaskExperimental,
	}
}

// ValidTaskKind reports whether kind is a recognized scheduler task.
func ValidTaskKind(kind TaskKind) bool {
	switch kind {
	case TaskCheckin, TaskKeepalive, TaskActivity, TaskTravel, TaskExperimental:
		return true
	default:
		return false
	}
}

// ParseTaskKind normalizes and validates a raw task name.
func ParseTaskKind(raw string) (TaskKind, bool) {
	k := TaskKind(strings.ToLower(strings.TrimSpace(raw)))
	if !ValidTaskKind(k) {
		return "", false
	}
	return k, true
}

// SlotKey formats the canonical per-day/per-hour deduplication key (YYYY-MM-DD-HH).
func SlotKey(day time.Time, hour int) string {
	return fmt.Sprintf("%s-%02d", day.Format("2006-01-02"), hour)
}

// ScheduledSlot computes the deterministic fire time for (seed, day, hour, kind)
// within [HH:00:00, HH:59:59]. A delayMinutes <= 0 returns the exact hour slot.
func ScheduledSlot(seed string, day time.Time, hour int, kind TaskKind, delayMinutes int) time.Time {
	base := time.Date(day.Year(), day.Month(), day.Day(), hour, 0, 0, 0, day.Location())
	if delayMinutes <= 0 {
		return base
	}
	seconds := delayMinutes * 60
	if seconds > 3599 {
		seconds = 3599
	}
	identity := fmt.Sprintf("%s\x00%s\x00%d\x00%s", seed, base.Format("2006-01-02"), hour, string(kind))
	digest := sha256.Sum256([]byte(identity))
	offset := binary.BigEndian.Uint64(digest[:8]) % uint64(seconds+1)
	return base.Add(time.Duration(offset) * time.Second)
}

// NextScheduledFire computes the earliest eligible fire time and slot key (YYYY-MM-DD-HH)
// across today and tomorrow for the given task hours.
//
// Slots already present in lastFired are skipped. A slot for today whose computed time is
// strictly before now is still fired immediately if now remains within that slot's hour;
// once the hour has passed, it is skipped in favor of later hours or tomorrow's earliest slot.
func NextScheduledFire(
	now time.Time,
	seed string,
	hours []int,
	kind TaskKind,
	delayMinutes int,
	lastFired map[string]struct{},
) (time.Time, string, bool) {
	validHours := normalizeHours(hours)
	if len(validHours) == 0 {
		return time.Time{}, "", false
	}

	loc := now.Location()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	days := []time.Time{today, today.AddDate(0, 0, 1)}

	for _, day := range days {
		for _, h := range validHours {
			base := time.Date(day.Year(), day.Month(), day.Day(), h, 0, 0, 0, loc)
			key := SlotKey(base, h)
			if lastFired != nil {
				if _, ok := lastFired[key]; ok {
					continue
				}
			}
			slot := ScheduledSlot(seed, day, h, kind, delayMinutes)
			if !slot.Before(now) {
				return slot, key, true
			}
			// Slot is in the past: fire immediately if we are still within its scheduled hour.
			if !now.Before(base) && now.Before(base.Add(time.Hour)) {
				return now, key, true
			}
		}
	}
	return time.Time{}, "", false
}

// normalizeHours filters hours to [0, 23], removes duplicates, and sorts ascending.
func normalizeHours(hours []int) []int {
	if len(hours) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(hours))
	out := make([]int, 0, len(hours))
	for _, h := range hours {
		if h < 0 || h > 23 {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	sort.Ints(out)
	return out
}

// AccountPacer applies optional per-account stagger between accounts that actually
// issue upstream requests during scheduled runs.
type AccountPacer struct {
	scheduled   bool
	baseGap     time.Duration
	minSec      int
	maxSec      int
	sleepFn     func(context.Context, time.Duration) error
	randIntn    func(int) int
	activeCount int
}

// NewAccountPacer constructs a pacer for one task execution.
// Stagger is applied only when scheduled is true, maxSec > 0, minSec >= 0, and minSec <= maxSec.
func NewAccountPacer(
	scheduled bool,
	baseGap time.Duration,
	minSec int,
	maxSec int,
	sleepFn func(context.Context, time.Duration) error,
	randIntn func(int) int,
) *AccountPacer {
	if baseGap < 0 {
		baseGap = 0
	}
	if sleepFn == nil {
		sleepFn = SleepWithContext
	}
	if randIntn == nil {
		randIntn = cryptoRandIntn
	}
	return &AccountPacer{
		scheduled: scheduled,
		baseGap:   baseGap,
		minSec:    minSec,
		maxSec:    maxSec,
		sleepFn:   sleepFn,
		randIntn:  randIntn,
	}
}

// Enabled reports whether stagger is active for subsequent accounts on this run.
func (p *AccountPacer) Enabled() bool {
	return p != nil && p.scheduled && p.maxSec > 0 && p.minSec >= 0 && p.minSec <= p.maxSec
}

// WaitNext must be called immediately before an account that actually requires an
// upstream request. Skipped accounts must not call WaitNext.
// The first active account never waits; subsequent active accounts wait
// baseGap + (minSec + randIntn(maxSec-minSec+1)) seconds when stagger is enabled.
func (p *AccountPacer) WaitNext(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if p == nil {
		return nil
	}
	if p.activeCount == 0 {
		p.activeCount++
		return nil
	}
	p.activeCount++
	if !p.Enabled() {
		return nil
	}

	delay := p.nextDelay()
	if delay <= 0 {
		return nil
	}
	return p.sleepFn(ctx, delay)
}

// ActiveCount returns the number of active accounts observed so far.
func (p *AccountPacer) ActiveCount() int {
	if p == nil {
		return 0
	}
	return p.activeCount
}

func (p *AccountPacer) nextDelay() time.Duration {
	lo := p.minSec
	hi := p.maxSec
	extra := lo
	if span := hi - lo + 1; span > 1 {
		r := p.randIntn(span)
		if r < 0 {
			r = -r
		}
		extra += r % span
	}
	return p.baseGap + time.Duration(extra)*time.Second
}

// SleepWithContext waits for d or returns ctx.Err() if ctx is cancelled first.
func SleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}
	if ctx == nil {
		time.Sleep(d)
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}
