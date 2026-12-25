package mcpserver

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	teamServer   = "team" // configured for ann only
	openServer   = "open" // configured for everybody
	annID, benID = "u_ann", "u_ben"
)

// newAccessProxy has a restricted and an open configured server, and the users
// ann, who may use both, and ben.
func newAccessProxy(t *testing.T) *Proxy {
	t.Helper()
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	p.pool = upstream.NewPool(identified(
		config.UpstreamConfig{Name: teamServer, URL: echoUpstream(t).URL, Users: []string{"ann"}},
		config.UpstreamConfig{Name: openServer, URL: echoUpstream(t).URL},
	), p.store, nil, p.logger)
	for id, name := range map[string]string{annID: "ann", benID: "ben"} {
		if err := p.store.CreateUser(t.Context(), &store.User{ID: id, Username: name, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func accessKey(t *testing.T, p *Proxy, id, owner string, upstreams ...string) *store.Key {
	t.Helper()
	k := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: id, SecretHash: id, Upstreams: upstreams,
		CreatedAt: time.Now().UTC(), UserID: &owner}
	if err := p.store.CreateKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	if _, err := p.gate.Authorize(t.Context(), k, store.AllServers(), time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	return k
}

// servers returns the servers whose tools the key's client sees, and checks
// that a call to each of the others fails.
func servers(t *testing.T, p *Proxy, k *store.Key) []string {
	t.Helper()
	srv, err := p.ServerFor(t.Context(), k)
	if err != nil {
		t.Fatal(err)
	}
	sess := connectClient(t, srv)
	res, err := sess.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tool := range res.Tools {
		if name, _, ok := strings.Cut(tool.Name, NamespaceSep); ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	for _, name := range []string{teamServer, openServer} {
		called, err := p.callProxied(t.Context(), k, name, echoToolName, toolselect.Call{Arguments: []byte(`{"text":"x"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if listed := slices.Contains(out, name); called.IsError == listed {
			t.Errorf("%s: listed %v, call failed %v", name, listed, called.IsError)
		}
	}
	return slices.Compact(out)
}

func TestConfiguredServersFollowTheOwnersAccess(t *testing.T) {
	p := newAccessProxy(t)
	ann := accessKey(t, p, "k_ann", annID, teamServer, openServer)
	ben := accessKey(t, p, "k_ben", benID, teamServer, openServer, teamServer) // repeated, as earlier versions stored it
	both, open := []string{openServer, teamServer}, []string{openServer}
	own := &store.UserUpstream{ID: "us_team", UserID: benID, Name: teamServer, URL: echoUpstream(t).URL,
		CreatedAt: time.Now()}

	for _, step := range []struct {
		name   string
		change func() error
		ben    []string
	}{
		{"no own server", func() error { return nil }, open},
		{"own server of that name", func() error { return p.store.CreateUserUpstream(t.Context(), own) }, both},
		{"own server deleted", func() error { return p.store.DeleteUserUpstream(t.Context(), benID, own.ID) }, open},
		{"own command, which ben may not run", func() error {
			return p.store.CreateUserUpstream(t.Context(), &store.UserUpstream{ID: "us_cmd", UserID: benID,
				Name: teamServer, Command: []string{"true"}, CreatedAt: time.Now()})
		}, open},
	} {
		if err := step.change(); err != nil {
			t.Fatal(err)
		}
		p.ForgetUser(benID)
		for _, catalog := range []string{"cold", "warm"} {
			if got := servers(t, p, ben); !slices.Equal(got, step.ben) {
				t.Errorf("%s, %s catalog: ben has %q, want %q", step.name, catalog, got, step.ben)
			}
			if got := servers(t, p, ann); !slices.Equal(got, both) {
				t.Errorf("%s, %s catalog: ann has %q, want %q", step.name, catalog, got, both)
			}
		}
	}
}

func TestUnknownOwnerGetsNoServer(t *testing.T) {
	p := newAccessProxy(t)
	ghost := "u_ghost"
	k := &store.Key{ID: "k_ghost", Upstreams: []string{openServer}, UserID: &ghost}
	if u, err := resolveKeyUpstream(t.Context(), p, k, openServer); err == nil {
		t.Fatalf("resolved %v for an owner that cannot be loaded", u)
	}
}
