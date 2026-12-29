package gate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func otherTool() store.ToolTarget {
	return store.ToolTarget{Provider: "config:wiki", Server: wiki, Tool: "t"}
}

// newScopeEnv has a key with the servers echo and wiki.
func newScopeEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	uid := ownerID
	if err := e.st.CreateUser(t.Context(), &store.User{ID: uid, Username: "alice", CreatedAt: e.now}); err != nil {
		t.Fatal(err)
	}
	e.gate.approvalDurations = []time.Duration{time.Hour, 24 * time.Hour}
	e.key = &store.Key{ID: "k_scope", UserID: &uid, Kind: store.KeyKindStatic, Label: "scoped", SecretHash: "h_scope",
		Upstreams: []string{echo, wiki}, CreatedAt: e.now}
	if err := e.st.CreateKey(t.Context(), e.key); err != nil {
		t.Fatal(err)
	}
	e.gate.SetProviders(func(_ context.Context, _ *store.Key, server string) (string, error) {
		return "config:" + server, nil
	})
	return e
}

func (e *testEnv) wantScope(t *testing.T, what string, wantEcho, wantWiki bool) {
	t.Helper()
	_, gotEcho := e.gate.Check(t.Context(), e.key.ID, tool("t"))
	_, gotWiki := e.gate.Check(t.Context(), e.key.ID, otherTool())
	if gotEcho != wantEcho || gotWiki != wantWiki {
		t.Errorf("%s: echo %t, wiki %t, want %t and %t", what, gotEcho, gotWiki, wantEcho, wantWiki)
	}
}

func TestDecisionCoversTheServerOfTheRequest(t *testing.T) {
	for name, decide := range map[string]func(*testEnv, *store.Challenge) (Granted, error){
		"code": func(e *testEnv, ch *store.Challenge) (Granted, error) {
			return e.gate.Verify(t.Context(), e.key, ch.PendingOTP)
		},
		"signed link": func(e *testEnv, ch *store.Challenge) (Granted, error) {
			return e.gate.Approve(t.Context(), ch.ID, e.gate.sig(ch.ID))
		},
	} {
		e := newScopeEnv(t)
		msg, err := e.gate.Block(t.Context(), e.key, tool("t"))
		if err != nil || !strings.Contains(msg, `covers the server "echo" only`) {
			t.Fatalf("%s: %q, %v", name, msg, err)
		}
		ch := e.ntf.last()
		msg, err = e.gate.Block(t.Context(), e.key, otherTool())
		if err != nil || !strings.Contains(msg, `request for the server "echo" is still open`) || e.ntf.count() != 1 {
			t.Errorf("%s: a call to the other server: %q, %v", name, msg, err)
		}
		granted, err := decide(e, ch)
		if err != nil || granted.Server != echo || !strings.Contains(AuthorizedMessage(granted), `"echo" only`) {
			t.Fatalf("%s: %+v, %v", name, granted, err)
		}
		e.wantScope(t, name, true, false)
		if _, err := e.gate.Block(t.Context(), e.key, otherTool()); err != nil || e.ntf.last().Server != wiki {
			t.Errorf("%s: the other server gets no request of its own: %v", name, err)
		}
		e.wantCodeRefused(t, name, ch.PendingOTP)
	}
}

// wantCodeRefused uses the code of an earlier request for the open one.
func (e *testEnv) wantCodeRefused(t *testing.T, what, old string) {
	t.Helper()
	if e.ntf.last().PendingOTP == old { // one in 100000
		return
	}
	if _, err := e.gate.Verify(t.Context(), e.key, old); !errors.Is(err, ErrWrongCode) {
		t.Errorf("%s: the code of the first request for the other server: %v", what, err)
	}
}

func TestApproveAllCoversEveryServer(t *testing.T) {
	e := newScopeEnv(t)
	e.block(t)
	granted, err := e.gate.ApprovePending(t.Context(), e.ntf.last().ID, ownerID, Approval{AllServers: true})
	if err != nil || granted.Server != "" {
		t.Fatalf("for all servers: %+v, %v", granted, err)
	}
	e.wantScope(t, "all servers", true, true)
}

func TestApprovalOfAReplacedServerAuthorizesNothing(t *testing.T) {
	for name, decide := range map[string]func(*testEnv, *store.Challenge) error{
		"code": func(e *testEnv, ch *store.Challenge) error {
			_, err := e.gate.Verify(t.Context(), e.key, ch.PendingOTP)
			return err
		},
		"signed link": func(e *testEnv, ch *store.Challenge) error {
			_, err := e.gate.Approve(t.Context(), ch.ID, e.gate.sig(ch.ID))
			return err
		},
		"all servers": func(e *testEnv, ch *store.Challenge) error {
			_, err := e.gate.ApprovePending(t.Context(), ch.ID, ownerID, Approval{AllServers: true, Duration: time.Hour})
			return err
		},
	} {
		e := newScopeEnv(t)
		ch := e.block(t)
		failure := errors.New("database is locked")
		e.gate.SetProviders(func(context.Context, *store.Key, string) (string, error) { return "", failure })
		if err := decide(e, ch); !errors.Is(err, failure) {
			t.Errorf("%s: a failed lookup: %v", name, err)
		}
		if got, err := e.st.ChallengeByID(t.Context(), ch.ID); err != nil || got.Status != store.ChallengePending {
			t.Errorf("%s: a failed lookup ended the request: %+v, %v", name, got, err)
		}
		e.gate.SetProviders(func(context.Context, *store.Key, string) (string, error) { return "config:new", nil })
		if err := decide(e, ch); !errors.Is(err, ErrServerChanged) {
			t.Errorf("%s: a replaced server: %v", name, err)
		}
		e.wantScope(t, name, false, false)
		if got, err := e.st.ChallengeByID(t.Context(), ch.ID); err != nil || got.Status != store.ChallengeSuperseded {
			t.Errorf("%s: the request is %+v, %v", name, got, err)
		}
	}
}

func TestAuthorizeAheadIsForTheChosenServer(t *testing.T) {
	e := newScopeEnv(t)
	ch := e.block(t) // for echo
	ahead := store.Scope{Server: wiki, Provider: "config:wiki"}
	if _, err := e.gate.Authorize(t.Context(), e.key, ahead, time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	e.wantScope(t, "wiki ahead", false, true)
	if _, err := e.gate.Verify(t.Context(), e.key, ch.PendingOTP); err != nil {
		t.Errorf("the open request for echo ended: %v", err)
	}
	_, err := e.gate.Authorize(t.Context(), e.key, store.Scope{}, time.Time{}, false)
	if !errors.Is(err, store.ErrNoScope) {
		t.Errorf("no choice: %v", err)
	}
	if _, err := e.gate.Authorize(t.Context(), e.key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	if all, ok := e.gate.Check(t.Context(), e.key.ID, tool("t")); !all || !ok {
		t.Errorf("all %t, ok %t", all, ok)
	}
}
