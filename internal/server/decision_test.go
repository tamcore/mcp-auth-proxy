package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const shortKey, defaultKey = "k_short", "k_default"

func requestedTool(keyID string) string {
	if keyID == shortKey {
		return "echo__first"
	}
	return "echo__second"
}

// echoTarget is a tool of the server echo as the key reaches it now.
func echoTarget(t *testing.T, s *Server, key *store.Key, fullName string) store.ToolTarget {
	t.Helper()
	provider, err := s.proxy.ProviderOf(t.Context(), key, echoName)
	if err != nil || provider == "" {
		t.Fatalf("the server echo is %q, %v", provider, err)
	}
	return store.ToolTarget{Provider: provider, Server: echoName, Tool: strings.TrimPrefix(fullName, "echo__")}
}

// openRequests blocks a call on two keys with the same label and different
// session lengths, and returns their open challenges by key, with the code.
func openRequests(t *testing.T, s *Server) map[string]*store.Challenge {
	t.Helper()
	challenges := map[string]*store.Challenge{}
	for id, ttl := range map[string]int64{shortKey: 90, defaultKey: 0} {
		key := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: "laptop", SecretHash: store.HashSecret(id),
			Upstreams: []string{echoName}, TTLSeconds: ttl, CreatedAt: time.Now().UTC()}
		if err := s.webuiStore().CreateKey(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		if _, err := s.gate.Block(t.Context(), key, echoTarget(t, s, key, requestedTool(id))); err != nil {
			t.Fatal(err)
		}
		ch, err := s.webuiStore().PendingChallenge(t.Context(), id, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		code, ok := s.gate.PendingCode(ch.ID)
		if !ok || code == "" {
			t.Fatal("the open request has no code")
		}
		ch.PendingOTP = code
		challenges[id] = ch
	}
	return challenges
}

// send opens the path of a signed link. Its failures never show the link.
func send(t *testing.T, ts *httptest.Server, method, link string) (int, string) {
	t.Helper()
	_, path, _ := strings.Cut(link, "://proxy.local")
	status, body, err := open(t.Context(), ts.URL+path, method)
	if err != nil {
		t.Fatal(err)
	}
	return status, body
}

func open(ctx context.Context, address, method string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return 0, "", errors.New("the link does not parse")
	}
	resp, err := http.DefaultClient.Do(req)
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		return 0, "", fmt.Errorf("open the link: %w", urlErr.Err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func TestLinkErrorsNeverShowTheLink(t *testing.T) {
	const secret = "synthetic-signature"
	for _, address := range []string{"http://127.0.0.1:1/approve/c?sig=" + secret, "http://%zz/?sig=" + secret} {
		if _, _, err := open(t.Context(), address, http.MethodGet); err == nil || strings.Contains(err.Error(), secret) {
			t.Error("the error is missing or shows the signature")
		}
	}
}

func TestOpenedLinkShowsTheRequestAndChangesNothing(t *testing.T) {
	s := newTestSrv(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	challenges := openRequests(t, s)
	for id, ttl := range map[string]string{shortKey: "1m30s", defaultKey: "8h"} {
		ch := challenges[id]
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
		for _, want := range []string{"laptop", "#" + key.Ref(), requestedTool(id), "Approve echo only · " + ttl,
			ch.ExpiresAt.Format(time.RFC3339), "for the server echo for " + ttl,
			"Other servers need their own approval", "tell it to try again"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not say %q", id, want)
			}
		}
		_, denyPage := send(t, ts, http.MethodGet, s.gate.DenyURL(ch.ID))
		if !strings.Contains(denyPage, requestedTool(id)) {
			t.Errorf("%s: the deny page does not name the tool", id)
		}
		for _, page := range []string{body, denyPage} {
			if strings.Contains(page, id) || strings.Contains(page, ch.PendingOTP) {
				t.Errorf("%s: a page shows the key ID or the code", id)
			}
		}
		if _, err := s.webuiStore().SessionFor(t.Context(), id, store.Scope{}, time.Now().UTC()); err == nil {
			t.Errorf("%s: an opened link authorized the key", id)
		}
		if got, err := s.webuiStore().ChallengeByID(t.Context(), ch.ID); err != nil || got.Status != store.ChallengePending {
			t.Errorf("%s: the request is no longer open: %+v, %v", id, got, err)
		}
	}
}

// withOtherSignature changes the last digit of the signature.
func withOtherSignature(link string) string {
	last := "0"
	if strings.HasSuffix(link, last) {
		last = "1"
	}
	return link[:len(link)-1] + last
}

func TestLinkThatDecidesNothingShowsNoContext(t *testing.T) {
	s := newTestSrv(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	ch := openRequests(t, s)[shortKey]
	link := s.gate.ApproveURL(ch.ID)
	if code, _ := send(t, ts, http.MethodPost, link); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	for name, tc := range map[string]struct {
		link string
		want int
	}{
		"wrong signature": {withOtherSignature(link), http.StatusForbidden},
		"no signature":    {link[:strings.Index(link, "?")], http.StatusForbidden},
		"decided before":  {link, http.StatusGone},
	} {
		code, body := send(t, ts, http.MethodGet, tc.link)
		if code != tc.want || strings.Contains(body, "laptop") || strings.Contains(body, "<form method=\"post\"") {
			t.Errorf("%s: status %d, want %d without a form or the key", name, code, tc.want)
		}
	}
}

func TestRepeatedDecisionNamesTheEarlierOne(t *testing.T) {
	s := newTestSrv(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	challenges := openRequests(t, s)
	for id, tc := range map[string]struct{ first, want, status string }{
		shortKey:   {s.gate.ApproveURL(challenges[shortKey].ID), "Already approved", store.ChallengeApproved},
		defaultKey: {s.gate.DenyURL(challenges[defaultKey].ID), "Already denied", store.ChallengeDenied},
	} {
		if code, _ := send(t, ts, http.MethodPost, tc.first); code != http.StatusOK {
			t.Fatalf("%s: first decision: status %d", id, code)
		}
		before, _ := s.webuiStore().SessionFor(t.Context(), id, store.Scope{}, time.Now().UTC())
		for _, link := range []string{s.gate.ApproveURL(challenges[id].ID), s.gate.DenyURL(challenges[id].ID)} {
			for _, method := range []string{http.MethodPost, http.MethodGet} {
				code, body := send(t, ts, method, link)
				if code != http.StatusGone || !strings.Contains(body, tc.want) || strings.Contains(body, "Not found") {
					t.Errorf("%s: %s after the decision: status %d without %q", id, method, code, tc.want)
				}
			}
		}
		after, _ := s.webuiStore().SessionFor(t.Context(), id, store.Scope{}, time.Now().UTC())
		if (before == nil) != (after == nil) || before != nil && *before != *after {
			t.Errorf("%s: the session changed from %+v to %+v", id, before, after)
		}
		if got, err := s.webuiStore().ChallengeByID(t.Context(), challenges[id].ID); err != nil || got.Status != tc.status {
			t.Errorf("%s: %+v, %v, want status %s", id, got, err, tc.status)
		}
	}
}

func TestSignedLinkIgnoresPortalOptions(t *testing.T) {
	s := newTestSrv(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	ch := openRequests(t, s)[shortKey]
	link := strings.Replace(s.gate.ApproveURL(ch.ID), "http://proxy.local", ts.URL, 1)
	resp, err := http.PostForm(link+"&duration=24h", url.Values{"duration": {"4h"}, "session": {"all"}})
	if err != nil {
		t.Fatal("could not post signed decision")
	}
	_ = resp.Body.Close()
	sess, err := s.webuiStore().SessionFor(t.Context(), ch.KeyID, ch.Scope(), time.Now())
	if err != nil || resp.StatusCode != http.StatusOK || sess.Scope != ch.Scope() ||
		sess.ExpiresAt.Sub(sess.CreatedAt) != 90*time.Second {
		t.Fatalf("signed approval changed: status %d, session %+v, %v", resp.StatusCode, sess, err)
	}
}
