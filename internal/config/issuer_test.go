package config

import (
	"net/url"
	"strings"
	"testing"
)

func TestAnswerNeedsTheIssuerOfTheUpstream(t *testing.T) {
	const own, tenant = "https://idp.example", "https://idp.example/tenant-a"
	plain := UpstreamOAuthConfig{AuthorizeURL: own + "/tenant-a/authorize", TokenURL: "https://api.example/token"}
	exact := plain
	exact.Issuer = tenant
	iss := func(values ...string) string { return url.Values{"code": {"c"}, "iss": values}.Encode() }
	for name, tc := range map[string]struct {
		config UpstreamOAuthConfig
		query  string
		want   bool
	}{
		"not sent":                     {plain, "code=c", true},
		"the origin of authorize_url":  {plain, iss(own), true},
		"a path on that origin":        {plain, iss(tenant), false},
		"a trailing slash":             {plain, iss(own + "/"), false},
		"the origin of token_url":      {plain, iss("https://api.example"), false},
		"another server":               {plain, iss("https://other.example"), false},
		"another scheme":               {plain, iss("http://idp.example"), false},
		"another case":                 {plain, iss("https://IDP.example"), false},
		"empty":                        {plain, "code=c&iss=", false},
		"the same twice":               {plain, iss(own, own), false},
		"own, then one with a path":    {plain, iss(own, tenant), false},
		"invalid escape":               {plain, "code=c&iss=https%3A%2F%2Fidp.example%zz", false},
		"invalid escape elsewhere":     {plain, "code=c&x=%zz", false},
		"two codes":                    {plain, "code=c&code=d", false},
		"configured":                   {exact, iss(tenant), true},
		"configured, other tenant":     {exact, iss(own + "/tenant-b"), false},
		"configured, only the origin":  {exact, iss(own), false},
		"configured, trailing slash":   {exact, iss(tenant + "/"), false},
		"configured, twice":            {exact, iss(tenant, tenant), false},
		"configured, but it is absent": {exact, "code=c", false},
	} {
		q, err := tc.config.Answer(tc.query)
		if (err == nil) != tc.want || err == nil && q.Get("code") != "c" {
			t.Errorf("%s: %v, %v, want accepted %t", name, q, err, tc.want)
		}
	}
}

func TestConfiguredIssuerIsAnAddress(t *testing.T) {
	for issuer, want := range map[string]bool{
		"https://idp.example": true, "https://idp.example/tenant-a": true, "http://127.0.0.1:9000/x": true,
		"idp.example": false, "https://": false, "ftp://idp.example": false, "https://u:p@idp.example": false,
		"https://idp.example?a=b": false, "https://idp.example?": false, "https://idp.example#f": false,
		"https://idp.example/%zz": false,
	} {
		_, err := Load(writeCfg(t, `base_url: https://x.example
users: [alice]
upstreams:
  - name: tenant
    url: https://mcp.example
    oauth:
      authorize_url: https://idp.example/a
      token_url: https://idp.example/t
      client_id: c
      issuer: "`+issuer+`"
`))
		if (err == nil) != want || err != nil && !strings.Contains(err.Error(), "oauth.issuer") {
			t.Errorf("%q: %v, want accepted %t", issuer, err, want)
		}
	}
}
