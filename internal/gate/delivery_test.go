package gate

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDeliveryIsKnownWhileTheRequestIsOpen(t *testing.T) {
	const noPush = "No phone notification went out"
	for name, pushErr := range map[string]error{"delivered": nil, "failed": errors.New("ntfy down")} {
		e := newTestEnv(t)
		e.ntf.err = pushErr
		first, err := e.gate.Block(t.Context(), e.key, tool("t"))
		if err != nil {
			t.Fatal(err)
		}
		id := e.ntf.last().ID
		d, known := e.gate.Delivery(id)
		want := Delivery{Sent: []string{testChannel}}
		if pushErr != nil {
			want = Delivery{Failed: []string{testChannel}}
		}
		if !known || !slices.Equal(d.Sent, want.Sent) || !slices.Equal(d.Failed, want.Failed) {
			t.Errorf("%s: %+v, known %v", name, d, known)
		}
		e.advance(10 * time.Second) // no new push, so the answer must not change
		again, err := e.gate.Block(t.Context(), e.key, tool("t"))
		if err != nil || e.ntf.count() != 1 {
			t.Fatalf("%d pushes, %v", e.ntf.count(), err)
		}
		for _, msg := range []string{first, again} {
			if strings.Contains(msg, noPush) != (pushErr != nil) {
				t.Errorf("%s: the client is told %q", name, msg)
			}
		}
		e.advance(4 * time.Minute)
		if _, known := e.gate.Delivery(id); known {
			t.Errorf("%s: still known after the request expired", name)
		}
	}
}

func TestDeliveryIsUnknownBeforeTheNotifierIsDone(t *testing.T) {
	e := newTestEnv(t)
	e.gate.SetNotifier(nil)
	if _, err := e.gate.Block(t.Context(), e.key, tool("t")); err != nil {
		t.Fatal(err)
	}
	ch, err := e.st.PendingChallenge(t.Context(), e.key.ID, e.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{ch.ID, "c_unknown"} {
		if d, known := e.gate.Delivery(id); known {
			t.Errorf("%s: %+v", id, d)
		}
	}
}
