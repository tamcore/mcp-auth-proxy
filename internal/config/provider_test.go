package config

import "testing"

func TestProviderChangesWithTheServerOnly(t *testing.T) {
	base := UpstreamConfig{Name: "github", URL: "https://mcp.example/mcp"}
	same := base
	same.Headers = map[string]string{"Authorization": "Bearer new"}
	same.Users = []string{"ann"}
	if base.Provider() == "" || same.Provider() != base.Provider() {
		t.Errorf("a new token or user list changed the server: %q, %q", base.Provider(), same.Provider())
	}
	seen := map[string]string{base.Provider(): "the configured server"}
	for name, u := range map[string]UpstreamConfig{
		"another name":            {Name: "github2", URL: base.URL},
		"another address":         {Name: base.Name, URL: "https://mcp.example/other"},
		"a command":               {Name: base.Name, Command: []string{"mcp", "a b"}},
		"a command with two args": {Name: base.Name, Command: []string{"mcp", "a", "b"}},
		"an own server":           {OwnID: "us_1", Name: base.Name, URL: base.URL},
		"another own server":      {OwnID: "us_2", Name: base.Name, URL: base.URL},
	} {
		if other, ok := seen[u.Provider()]; ok {
			t.Errorf("%s counts as %s", name, other)
		}
		seen[u.Provider()] = name
	}
}
