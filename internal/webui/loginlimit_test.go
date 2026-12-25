package webui

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	badAddress   = "192.0.2.1"
	ownerAddress = "198.51.100.7"
)

// simLimiter is a limiter with a clock that the test moves.
func simLimiter() (*loginLimiter, *time.Time) {
	now := time.Unix(1_800_000_000, 0)
	return newLoginLimiter(func() time.Time { return now }), &now
}

func TestFailuresFromOneAddressKeepOthersFree(t *testing.T) {
	l, now := simLimiter()
	for range 24 * 60 * 2 { // a day, twice a minute
		l.attempt(testAlice, badAddress, false)
		*now = now.Add(30 * time.Second)
	}
	for range maxFailedLogins {
		l.attempt(testAlice, badAddress, false)
	}
	if _, ok := l.attempt(testAlice, badAddress, false); ok {
		t.Error("the address is not locked")
	}
	if wait, ok := l.attempt(testAlice, ownerAddress, false); !ok || wait != 0 {
		t.Errorf("another address: wait %v, allowed %v", wait, ok)
	}
	if wait, ok := l.attempt(testBob, badAddress, false); !ok || wait != 0 {
		t.Errorf("another name: wait %v, allowed %v", wait, ok)
	}
}

func TestManyAddressesShareTheLimitOfTheName(t *testing.T) {
	l, now := simLimiter()
	const minutes = 60
	allowed := 0
	for i := range minutes * 60 * 10 { // ten new addresses a second
		if _, ok := l.attempt(testAlice, fmt.Sprintf("addr%d", i), false); ok {
			allowed++
		}
		*now = now.Add(100 * time.Millisecond)
	}
	if limit := nameBurst + minutes*60/int(nameInterval/time.Second) + 2; allowed > limit {
		t.Errorf("%d attempts in an hour, limit is %d", allowed, limit)
	}
	if wait, ok := l.attempt(testAlice, ownerAddress, true); !ok || wait != 0 {
		t.Errorf("a known browser: wait %v, allowed %v", wait, ok)
	}
	if wait, ok := l.attempt(testBob, ownerAddress, false); !ok || wait != 0 {
		t.Errorf("another name: wait %v, allowed %v", wait, ok)
	}
	*now = now.Add(maxLoginWait)
	if wait, ok := l.attempt(testAlice, ownerAddress, false); !ok || wait > maxLoginWait {
		t.Errorf("a new address after the guessing: wait %v, allowed %v", wait, ok)
	}
}

func TestAttemptsOverTheNameLimitWait(t *testing.T) {
	l, _ := simLimiter()
	waits := make([]time.Duration, 0, nameBurst+3)
	for i := range nameBurst + 3 {
		wait, ok := l.attempt(testAlice, fmt.Sprintf("addr%d", i), false)
		if !ok {
			wait = -1
		}
		waits = append(waits, wait)
	}
	want := fmt.Sprint([]time.Duration{0, nameInterval, 2 * nameInterval, -1})
	if got := fmt.Sprint(waits[nameBurst-1:]); got != want {
		t.Fatalf("waits %s, want %s", got, want)
	}
}

func TestKnownBrowserHasItsOwnLimit(t *testing.T) {
	l, _ := simLimiter()
	for range maxFailedLogins {
		if _, ok := l.attempt(testAlice, "browser a", true); !ok {
			t.Fatal("refused too early")
		}
	}
	if _, ok := l.attempt(testAlice, "browser a", true); ok {
		t.Error("a known browser may guess without a limit")
	}
	if _, ok := l.attempt(testAlice, "browser b", true); !ok {
		t.Error("another known browser is locked")
	}
}

func TestSuccessGivesTheAttemptBack(t *testing.T) {
	l, now := simLimiter()
	for range nameBurst * 3 {
		if wait, ok := l.attempt(testAlice, ownerAddress, false); !ok || wait != 0 {
			t.Fatalf("wait %v, allowed %v", wait, ok)
		}
		l.success(testAlice, ownerAddress, false)
	}
	if l.names[testAlice].After(*now) || len(l.failed) != 0 {
		t.Fatalf("logins count as failures: %v %v", l.names, l.failed)
	}
}

func TestLoginLimiterStaysBounded(t *testing.T) {
	l, now := simLimiter()
	for i := range nameBurst { // the longest entry, and the oldest
		l.attempt(testAlice, fmt.Sprintf("addr%d", i), false)
	}
	for i := range maxTrackedLogins + 100 {
		if i%1000 == 0 {
			*now = now.Add(time.Millisecond)
		}
		if _, ok := l.attempt(fmt.Sprintf("name%d", i), badAddress, false); !ok {
			t.Fatal("first attempt of a new name refused")
		}
	}
	if len(l.failed) > maxTrackedLogins || len(l.names) > maxTrackedLogins {
		t.Fatalf("limiter tracks %d sources and %d names, cap is %d", len(l.failed), len(l.names), maxTrackedLogins)
	}
	if _, ok := l.failed[loginSource{testAlice, "addr0"}]; ok {
		t.Error("the source that ends first must be dropped first")
	}
	if wait, _ := l.attempt(testAlice, ownerAddress, false); wait == 0 {
		t.Error("new names reset the limit of a name under attack")
	}
	*now = now.Add(time.Hour)
	l.attempt(testBob, badAddress, false)
	if len(l.failed) != 1 || len(l.names) != 1 {
		t.Errorf("ended entries stay: %d sources, %d names", len(l.failed), len(l.names))
	}
}

func TestLoginLimiterKeysAreBounded(t *testing.T) {
	l := newLoginLimiter(nil)
	l.attempt(strings.Repeat("x", 10000), badAddress, false)
	for k := range l.failed {
		if len(k.name) > maxLimiterKey {
			t.Fatalf("limiter key of %d bytes kept", len(k.name))
		}
	}
	for k := range l.names {
		if len(k) > maxLimiterKey {
			t.Fatalf("limiter name of %d bytes kept", len(k))
		}
	}
}

func TestAddressSourceGroupsAnIPv6Network(t *testing.T) {
	source := func(addr string) string { return addressSource(netip.MustParseAddr(addr)) }
	if source("2001:db8:1:2::1") != source("2001:db8:1:2:ffff::9") {
		t.Error("addresses of one /64 count separately")
	}
	if source("2001:db8:1:2::1") == source("2001:db8:1:3::1") || source(badAddress) == source(ownerAddress) {
		t.Error("different networks count together")
	}
	if addressSource(netip.Addr{}) == "" {
		t.Error("an unknown address has no name")
	}
}

func TestWaitForLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if !waitForLogin(t.Context(), nameInterval) || time.Since(start) != nameInterval {
			t.Errorf("waited %v, want %v", time.Since(start), nameInterval)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if waitForLogin(ctx, nameInterval) {
			t.Error("a cancelled request goes on")
		}
	})
}

func TestPasswordChecksWaitForAFreeSlot(t *testing.T) {
	ui := &WebUI{passwordChecks: make(chan struct{}, maxPasswordChecks)}
	for range maxPasswordChecks {
		ui.passwordChecks <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, checked := ui.checkPassword(ctx, "", "pw"); checked {
		t.Fatal("a password was checked although every slot was busy")
	}
}
