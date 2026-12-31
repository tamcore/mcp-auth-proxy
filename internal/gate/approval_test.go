package gate

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestPendingApprovalDuration(t *testing.T) {
	for _, all := range []bool{false, true} {
		e := newScopeEnv(t)
		ch := e.block(t)
		e.advance(time.Minute)
		got, err := e.gate.ApprovePending(t.Context(), ch.ID, ownerID, Approval{AllServers: all, Duration: 24 * time.Hour})
		want := e.gate.now().Add(24 * time.Hour)
		if err != nil || !got.Expires.Equal(want) || (got.Server == "") != all {
			t.Fatalf("grant: %+v, %v", got, err)
		}
		e.wantScope(t, "pending", true, all)
		if _, err = e.gate.Approve(t.Context(), ch.ID, e.gate.sig(ch.ID)); !errors.Is(err, ErrApproved) {
			t.Errorf("replay: %v", err)
		}
		sess, err := e.st.SessionFor(t.Context(), e.key.ID, ch.Scope(), e.gate.now())
		if err != nil || !sess.ExpiresAt.Equal(want) {
			t.Fatalf("session: %+v, %v", sess, err)
		}
		key, err := e.st.KeyByID(t.Context(), e.key.ID)
		if err != nil || key.TTLSeconds != e.key.TTLSeconds {
			t.Fatal("key default changed")
		}
	}
}

func TestPendingApprovalChecks(t *testing.T) {
	e := newScopeEnv(t)
	ch := e.block(t)
	approve := func(uid string, d time.Duration) error {
		_, err := e.gate.ApprovePending(t.Context(), ch.ID, uid, Approval{Duration: d})
		return err
	}
	if err := approve("other", time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("wrong owner: %v", err)
	}
	for _, d := range []time.Duration{-time.Hour, time.Second, time.Minute + 1, 2 * time.Hour, 169 * time.Hour} {
		if err := approve(ownerID, d); !errors.Is(err, ErrApprovalDuration) {
			t.Errorf("%v: %v", d, err)
		}
	}
	if e.status(t, ch.ID) != store.ChallengePending {
		t.Fatal("invalid choice consumed request")
	}
	e.advance(ch.ExpiresAt.Sub(e.now))
	if err := approve(ownerID, time.Hour); !errors.Is(err, ErrExpired) {
		t.Fatalf("at expiry: %v", err)
	}
	e.wantScope(t, "expired", false, false)
}

func TestPendingExpiresDuringLookup(t *testing.T) {
	e := newScopeEnv(t)
	ch := e.block(t)
	e.gate.SetProviders(func(context.Context, *store.Key, string) (string, error) {
		e.advance(ch.ExpiresAt.Sub(e.now))
		return ch.Provider, nil
	})
	_, err := e.gate.ApprovePending(t.Context(), ch.ID, ownerID, Approval{Duration: time.Hour})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	e.wantScope(t, "expired", false, false)
}

func TestCompetingPendingDurations(t *testing.T) {
	e := newScopeEnv(t)
	ch := e.block(t)
	var wg sync.WaitGroup
	wins := make(chan Granted, 3)
	for _, choice := range []Approval{{Duration: time.Hour}, {AllServers: true, Duration: 24 * time.Hour}, {}} {
		wg.Go(func() {
			var got Granted
			var err error
			if choice.Duration == 0 {
				got, err = e.gate.Approve(t.Context(), ch.ID, e.gate.sig(ch.ID))
			} else {
				got, err = e.gate.ApprovePending(t.Context(), ch.ID, ownerID, choice)
			}
			if err == nil {
				wins <- got
			} else if !errors.Is(err, ErrApproved) {
				t.Errorf("lost decision: %v", err)
			}
		})
	}
	wg.Wait()
	if len(wins) != 1 {
		t.Fatalf("%d approvals", len(wins))
	}
	winner := <-wins
	e.wantScope(t, "winner", true, winner.Server == "")
	sess, err := e.st.SessionFor(t.Context(), ch.KeyID, ch.Scope(), e.now)
	if err != nil || !sess.ExpiresAt.Equal(winner.Expires) {
		t.Fatalf("session %+v, %v, winner %+v", sess, err, winner)
	}
}
