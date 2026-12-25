package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestProviderChangesWithTheServerAndTheAccount(t *testing.T) {
	const secret = "first-credential"
	header := func(value string) map[string]string { return map[string]string{"Authorization": value} }
	base := UpstreamConfig{Name: "github", URL: "https://mcp.example/mcp", Headers: header(secret)}
	same := base
	same.Users = []string{"ann"}
	if base.Provider() == "" || same.Provider() != base.Provider() {
		t.Errorf("a new user list changed the server: %q, %q", base.Provider(), same.Provider())
	}
	if strings.Contains(base.Provider(), secret) {
		t.Error("the credential is readable")
	}
	seen := map[string]string{base.Provider(): "the configured server"}
	for name, u := range map[string]UpstreamConfig{
		"another credential":      {Name: base.Name, URL: base.URL, Headers: header("second-credential")},
		"no credential":           {Name: base.Name, URL: base.URL},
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

func TestProviderDoesNotDependOnTheOrderOfHeaders(t *testing.T) {
	const headers = 20
	up, down := map[string]string{}, map[string]string{}
	for i := range headers {
		up[fmt.Sprint(i)] = "v"
		down[fmt.Sprint(headers-1-i)] = "v"
	}
	a, b := UpstreamConfig{Name: "a", Headers: up}, UpstreamConfig{Name: "a", Headers: down}
	for range headers {
		if a.Provider() != b.Provider() {
			t.Fatal("equal headers give two servers")
		}
	}
}
