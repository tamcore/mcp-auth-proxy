package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// openRequests blocks a call on two keys with the same label and different
// session lengths, and returns their open challenges by key.
func openRequests(t *testing.T, s *Server) map[string]*store.Challenge {
	t.Helper()
	open := map[string]*store.Challenge{}
	for id, ttl := range map[string]int64{"k_short": 90, "k_default": 0} {
		key := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: "laptop", SecretHash: store.HashSecret(id),
			Upstreams: []string{"echo"}, TTLSeconds: ttl, CreatedAt: time.Now().UTC()}
		if err := s.webuiStore().CreateKey(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		if _, err := s.gate.Block(t.Context(), key, "echo__"+id); err != nil {
			t.Fatal(err)
		}
		ch, err := s.webuiStore().PendingChallenge(t.Context(), id, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		open[id] = ch
	}
	return open
}

func send(t *testing.T, ts *httptest.Server, method, link string) (int, string) {
	t.Helper()
	path := link[strings.Index(link, "/approve/"):]
	req, err := http.NewRequestWithContext(t.Context(), method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func TestOpenedLinkShowsTheRequestAndChangesNothing(t *testing.T) {
	s := newTestSrv(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	open := openRequests(t, s)
	for id, ttl := range map[string]string{"k_short": "1m30s", "k_default": "8h"} {
		ch := open[id]
		link := s.gate.ApproveURL(ch.ID)
		for _, method := range []string{http.MethodHead, http.MethodPut, http.MethodGet} {
			if code, _ := send(t, ts, method, link); code != http.StatusOK {
				t.Errorf("%s: status %d", method, code)
			}
		}
		_, body := send(t, ts, http.MethodGet, link)
		key, err := s.webuiStore().KeyByID(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"laptop", "#" + key.Ref(), "echo__" + id, "Approve for " + ttl,
			ch.ExpiresAt.Format(time.RFC3339), "the whole key for " + ttl, "tell it to try again"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q", id, want)
			}
		}
		if strings.Contains(body, `"`+id+`"`) || strings.Contains(body, ch.PendingOTP) && ch.PendingOTP != "" {
			t.Errorf("%s: the page shows the key ID or the code", id)
		}
		if _, err := s.webuiStore().GetSession(t.Context(), id, time.Now().UTC()); err == nil {
			t.Errorf("%s: an opened link authorized the key", id)
		}
		if got, err := s.webuiStore().ChallengeByID(t.Context(), ch.ID); err != nil || got.Status != store.ChallengePending {
			t.Errorf("%s: the request is no longer open: %+v, %v", id, got, err)
		}
	}
}

func TestLinkThatDecidesNothingShowsNoContext(t *testing.T) {
	s := newTestSrv(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	ch := openRequests(t, s)["k_short"]
	link := s.gate.ApproveURL(ch.ID)
	if code, _ := send(t, ts, http.MethodPost, link); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	for name, tc := range map[string]struct {
		link string
		want int
	}{
		"wrong signature": {link[:len(link)-4] + "0000", http.StatusForbidden},
		"no signature":    {"/approve/" + ch.ID, http.StatusForbidden},
		"decided before":  {link, http.StatusNotFound},
	} {
		code, body := send(t, ts, http.MethodGet, tc.link)
		if code != tc.want || strings.Contains(body, "laptop") || strings.Contains(body, "<form method=\"post\"") {
			t.Errorf("%s: status %d, want %d without a form or the key", name, code, tc.want)
		}
	}
}
