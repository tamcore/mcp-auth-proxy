package config

import "testing"

func TestTokenServerNamesTheServerAndItsTokenEndpoint(t *testing.T) {
	upstream := func(url, token string) *UpstreamConfig {
		return &UpstreamConfig{Name: "u", URL: url, OAuth: &UpstreamOAuthConfig{TokenURL: token, ClientID: "c"}}
	}
	const url, token = "https://mcp.example", "https://idp.example/token"
	first := upstream(url, token)
	renamed := upstream(url, token)
	renamed.Name, renamed.OAuth.ClientID = "other", "d"
	if first.TokenServer() == "" || first.TokenServer() != renamed.TokenServer() {
		t.Error("the name or the client changes the server")
	}
	for name, other := range map[string]*UpstreamConfig{
		"another address": upstream(url+"/x", token), "another token endpoint": upstream(url, token+"/x"),
		"moved border": upstream(url+token, ""), "no oauth": {Name: "u", URL: url},
	} {
		if other.TokenServer() == first.TokenServer() {
			t.Errorf("%s has the same server", name)
		}
	}
}
