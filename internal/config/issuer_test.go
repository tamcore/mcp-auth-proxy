package config

import "testing"

func TestIssuerFits(t *testing.T) {
	const own, api = "https://idp.example", "https://api.example"
	derived := UpstreamOAuthConfig{AuthorizeURL: own + "/authorize", TokenURL: api + "/token"}
	exact := derived
	exact.Issuer = own + "/tenant"
	for name, tc := range map[string]struct {
		config UpstreamOAuthConfig
		iss    string
		sent   bool
		want   bool
	}{
		"not sent":                     {derived, "", false, true},
		"own origin":                   {derived, own, true, true},
		"path of a tenant":             {derived, own + "/tenant", true, true},
		"origin of the token":          {derived, api, true, true},
		"another server":               {derived, "https://other.example", true, false},
		"another scheme":               {derived, "http://idp.example", true, false},
		"empty":                        {derived, "", true, false},
		"no address":                   {derived, "idp.example", true, false},
		"configured":                   {exact, own + "/tenant", true, true},
		"configured, other tenant":     {exact, own + "/other", true, false},
		"configured, trailing slash":   {exact, own + "/tenant/", true, false},
		"configured, but it is absent": {exact, "", false, false},
	} {
		if got := tc.config.IssuerFits(tc.iss, tc.sent); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
}
