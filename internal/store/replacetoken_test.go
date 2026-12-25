package store

import (
	"errors"
	"testing"
	"time"
)

// TestReplaceUpstreamTokenComparesAllValues forces equal timestamps, as if both
// token sets were stored within one tick of the clock.
func TestReplaceUpstreamTokenComparesAllValues(t *testing.T) {
	soon, later := time.Unix(2_000_000_000, 0).UTC(), time.Unix(2_000_009_000, 0).UTC()
	first := UpstreamToken{Upstream: "mail", UserID: "u_ann", AccessToken: "a1", RefreshToken: "r1", ExpiresAt: &soon}
	for name, tc := range map[string]struct {
		change  func(*UpstreamToken)
		wantErr error
	}{
		"unchanged":           {func(*UpstreamToken) {}, nil},
		"other server":        {func(u *UpstreamToken) { u.Server = "https://other.example" }, ErrNotFound},
		"no expiry":           {func(u *UpstreamToken) { u.ExpiresAt = nil }, ErrNotFound},
		"other expiry":        {func(u *UpstreamToken) { u.ExpiresAt = &later }, ErrNotFound},
		"other access token":  {func(u *UpstreamToken) { u.AccessToken = "a2" }, ErrNotFound},
		"other refresh token": {func(u *UpstreamToken) { u.RefreshToken = "r2" }, ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			st := openTest(t)
			save := func(u UpstreamToken) *UpstreamToken {
				t.Helper()
				if err := st.SaveUpstreamToken(t.Context(), &u); err != nil {
					t.Fatal(err)
				}
				if _, err := st.db.ExecContext(t.Context(), `UPDATE upstream_tokens SET updated_at = ?`,
					FormatTime(soon)); err != nil {
					t.Fatal(err)
				}
				got, err := st.GetUpstreamToken(t.Context(), u.Upstream, u.UserID)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			old := save(first)
			linked := first
			tc.change(&linked)
			current := save(linked)
			refreshed := first
			refreshed.AccessToken = "refreshed"
			if err := st.ReplaceUpstreamToken(t.Context(), old, &refreshed); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			want := current.AccessToken
			if tc.wantErr == nil {
				want = "refreshed"
			}
			got, err := st.GetUpstreamToken(t.Context(), first.Upstream, first.UserID)
			if err != nil || got.AccessToken != want || got.RefreshToken != linked.RefreshToken {
				t.Errorf("stored %+v, %v", got, err)
			}
		})
	}
}
