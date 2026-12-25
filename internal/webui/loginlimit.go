package webui

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

const (
	maxFailedLogins = 5
	loginLockout    = time.Minute
	// nameBurst and nameInterval limit a name over all addresses together.
	nameBurst    = 30
	nameInterval = 5 * time.Second
	// maxLoginWait bounds how long an attempt waits for its turn; reverse
	// proxies often give up after 15 seconds.
	maxLoginWait = 10 * time.Second
	// maxTrackedLogins bounds each map of the limiter: every attempted name gets
	// an entry, known or not, so the response does not reveal which names exist.
	maxTrackedLogins = 10000
	// maxPasswordChecks caps concurrent bcrypt comparisons in login.
	maxPasswordChecks = 4
	// maxLimiterKey caps the bytes of a name kept as a limiter key.
	maxLimiterKey = 64
)

// limiterKey truncates a name; configured usernames are far shorter.
func limiterKey(username string) string {
	if len(username) > maxLimiterKey {
		return username[:maxLimiterKey]
	}
	return username
}

// loginSource is where login attempts for a name come from: a client address,
// or a browser that logged in as this user before.
type loginSource struct{ name, from string }

type failedLogins struct {
	count int
	last  time.Time
}

// loginLimiter has two limits. A source is locked for a minute after
// maxFailedLogins failures in a row; every further failure locks it again. All
// sources of a name that are not a known browser also share nameBurst attempts
// and then one per nameInterval, so many addresses do not add up. That limit
// slows down and never locks a name.
// ponytail: both maps are capped and drop the entry that ends first, so a flood
// of ~10k fresh sources unlocks one early; the bcrypt slots make that take
// minutes, and a name under attack is the last to be dropped.
type loginLimiter struct {
	mu     sync.Mutex
	failed map[loginSource]failedLogins
	names  map[string]time.Time // when all attempts of a name are available again
	now    func() time.Time
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	if now == nil {
		now = time.Now
	}
	return &loginLimiter{failed: map[loginSource]failedLogins{}, names: map[string]time.Time{}, now: now}
}

// attempt reserves one try and counts it as a failure until success. The caller
// must wait before it checks the password; false means that it must refuse.
// Check and reservation share one lock, so concurrent tries cannot overrun the
// limits.
func (l *loginLimiter) attempt(username, from string, known bool) (time.Duration, bool) {
	src := loginSource{limiterKey(username), from}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	f := l.failed[src]
	if f.count >= maxFailedLogins && now.Before(f.end()) {
		return 0, false
	}
	var wait time.Duration
	if !known {
		full := now
		if t := l.names[src.name]; t.After(now) {
			full = t
		}
		full = full.Add(nameInterval)
		if wait = full.Sub(now) - nameBurst*nameInterval; wait > maxLoginWait {
			return 0, false
		}
		makeRoom(l.names, src.name, now, func(t time.Time) time.Time { return t })
		l.names[src.name] = full
	}
	makeRoom(l.failed, src, now, failedLogins.end)
	l.failed[src] = failedLogins{count: f.count + 1, last: now}
	return max(wait, 0), true
}

func (f failedLogins) end() time.Time { return f.last.Add(loginLockout) }

// makeRoom keeps m within maxTrackedLogins when key is added: it drops the
// entries that ended, or the one that ends first.
func makeRoom[K comparable, V any](m map[K]V, key K, now time.Time, end func(V) time.Time) {
	if _, tracked := m[key]; tracked || len(m) < maxTrackedLogins {
		return
	}
	var first K
	var firstEnd time.Time
	for k, v := range m {
		e := end(v)
		if !now.Before(e) {
			delete(m, k)
			continue
		}
		if firstEnd.IsZero() || e.Before(firstEnd) {
			first, firstEnd = k, e
		}
	}
	if len(m) >= maxTrackedLogins {
		delete(m, first)
	}
}

// success gives the attempt back.
func (l *loginLimiter) success(username, from string, known bool) {
	src := loginSource{limiterKey(username), from}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failed, src)
	if t, tracked := l.names[src.name]; tracked && !known {
		l.names[src.name] = t.Add(-nameInterval)
	}
}

// addressSource names a client address. IPv6 clients usually have a whole /64.
func addressSource(addr netip.Addr) string {
	if addr.Is6() {
		if p, err := addr.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

// waitForLogin returns false if ctx ends first.
func waitForLogin(ctx context.Context, wait time.Duration) bool {
	if wait <= 0 {
		return true
	}
	select {
	case <-time.After(wait):
		return true
	case <-ctx.Done():
		return false
	}
}
