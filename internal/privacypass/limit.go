package privacypass

import (
	"errors"
	"sync"
	"time"

	"github.com/otus-foss/relay-server/internal/clientkey"
)

// Issuance limits (docs/protocol.md, "Issuance limits"): tokens per client key per rolling 24
// hours, counted in hourly buckets. The window is the current hour and the 23 before it, so a
// token counts for between 23 and 24 hours.

const (
	// DefaultIssuancePerDay is the default number of tokens per client per rolling 24 hours.
	DefaultIssuancePerDay = 5000
	// DefaultLimitTableSize is the default number of client keys the limiter tracks.
	DefaultLimitTableSize = 1 << 18
)

var errLimitBusy = errors.New("privacypass: limit table full")

// bucket returns the bucket of hour h. h may be negative (times before 1970): the result is
// always in [0, 24).
func bucket(h int64) int64 { return (h%24 + 24) % 24 }

type usage struct {
	hours [24]uint32
	last  int64 // hour index (unix seconds / 3600) of the newest bucket
}

// advance moves the window to hour h, clearing buckets that left it.
func (u *usage) advance(h int64) {
	if h <= u.last {
		return
	}
	if h-u.last >= 24 {
		u.hours = [24]uint32{}
	} else {
		for x := u.last + 1; x <= h; x++ {
			u.hours[bucket(x)] = 0
		}
	}
	u.last = h
}

func (u *usage) total() int {
	t := 0
	for _, c := range u.hours {
		t += int(c)
	}
	return t
}

type limiter struct {
	perDay int
	max    int

	mu sync.Mutex
	m  map[clientkey.Key]*usage
}

func newLimiter(perDay, maxKeys int) *limiter {
	return &limiter{perDay: perDay, max: maxKeys, m: map[clientkey.Key]*usage{}}
}

// take counts n tokens for k at now and returns true. When that would pass the limit it counts
// nothing and returns false and how long until enough of the window frees up. It returns
// errLimitBusy when the table is full. A request for more than the whole limit is refused without
// adding k to the table.
func (l *limiter) take(k clientkey.Key, n int, now time.Time) (bool, time.Duration, error) {
	h := hourOf(now)
	if n > l.perDay {
		return false, 24 * time.Hour, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	u, ok := l.m[k]
	if !ok {
		if len(l.m) >= l.max {
			l.pruneLocked(h)
			if len(l.m) >= l.max {
				return false, 0, errLimitBusy
			}
		}
		u = &usage{last: h}
		l.m[k] = u
	}
	u.advance(h)
	if fit, retry := l.fits(u, n, h, now); !fit {
		return false, retry, nil
	}
	u.hours[bucket(h)] += uint32(n) //nolint:gosec // 0 < n <= perDay, an int from config
	return true, 0, nil
}

// check reports whether take(k, n, now) would succeed as far as the limit goes, without counting
// anything or adding k to the table.
func (l *limiter) check(k clientkey.Key, n int, now time.Time) (bool, time.Duration) {
	h := hourOf(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	u, ok := l.m[k]
	if !ok {
		u = &usage{last: h}
	} else {
		cp := *u
		u = &cp
	}
	u.advance(h)
	return l.fits(u, n, h, now)
}

// fits reports whether n more tokens fit u's window at hour h, and if not, how long until they
// do. u must be advanced to h.
func (l *limiter) fits(u *usage, n int, h int64, now time.Time) (bool, time.Duration) {
	total := u.total()
	if total+n <= l.perDay {
		return true, 0
	}
	if n > l.perDay {
		return false, 24 * time.Hour
	}
	// Walk the window from its oldest hour; hour x leaves the window at the start of hour x+24.
	freed := 0
	for x := h - 23; x <= h; x++ {
		freed += int(u.hours[bucket(x)])
		if total-freed+n <= l.perDay {
			return false, time.Unix((x+24)*3600, 0).Sub(now)
		}
	}
	return false, 24 * time.Hour
}

func (l *limiter) prune(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(hourOf(now))
}

// hourOf returns the hour index of now: unix seconds / 3600, rounded down also before 1970.
func hourOf(now time.Time) int64 {
	s := now.Unix()
	h := s / 3600
	if s%3600 < 0 {
		h--
	}
	return h
}

func (l *limiter) pruneLocked(h int64) {
	for k, u := range l.m {
		u.advance(h)
		if u.total() == 0 {
			delete(l.m, k)
		}
	}
}
