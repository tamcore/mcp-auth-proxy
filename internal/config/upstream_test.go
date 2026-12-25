package config

import "testing"

func TestTokenServerNamesTheServerAndItsTokenEndpoint(t *testing.T) {
	upstream := func(url, token string) *UpstreamConfig {
		return &UpstreamConfig{Name: "u", URL: url, OAuth: &UpstreamOAuthConfig{AuthorizeURL: "https://idp.example/authorize",
			TokenURL: token, ClientID: "c"}}
	}
	const url, token, idp = "https://mcp.example", "https://idp.example/token", "https://idp.example"
	first := upstream(url, token)
	renamed := upstream(url, token)
	renamed.Name, renamed.OAuth.ClientID = "other", "d"
	explicit := upstream(url, token)
	explicit.OAuth.Issuer, explicit.OAuth.AuthorizeURL = idp, idp+"/other/authorize"
	for name, same := range map[string]*UpstreamConfig{"name and client": renamed, "the same issuer, explicit": explicit} {
		if first.TokenServer() == "" || first.TokenServer() != same.TokenServer() {
			t.Errorf("%s: another server", name)
		}
	}
	tenant, moved := upstream(url, token), upstream(url, token)
	tenant.OAuth.Issuer, moved.OAuth.AuthorizeURL = idp+"/tenant", "https://login.example/authorize"
	for name, other := range map[string]*UpstreamConfig{
		"another address": upstream(url+"/x", token), "another token endpoint": upstream(url, token+"/x"),
		"moved border": upstream(url+token, ""), "another issuer": tenant, "another origin of authorize_url": moved,
		"no oauth": {Name: "u", URL: url},
	} {
		if other.TokenServer() == first.TokenServer() {
			t.Errorf("%s has the same server", name)
		}
	}
}
