package config

import (
	"fmt"
	"testing"
)

const providerKey = "key of the server"

func providerWith(key string, u UpstreamConfig) string {
	return WithProviders([]UpstreamConfig{u}, []byte(key))[0].KeyedID
}

func TestProviderChangesWithTheServerAndTheAccount(t *testing.T) {
	const secret = "first-credential"
	header := func(value string) map[string]string { return map[string]string{"Authorization": value} }
	base := UpstreamConfig{Name: "github", URL: "https://mcp.example/mcp", Headers: header(secret)}
	same := base
	same.Users = []string{"ann"}
	first := providerWith(providerKey, base)
	if providerWith(providerKey, base) != first || providerWith(providerKey, same) != first {
		t.Error("a restart or a new user list changed the server")
	}
	seen := map[string]string{first: "the configured server", "": "nothing",
		providerWith("another key", base): "another key"}
	if len(seen) != 3 {
		t.Error("the key does not matter")
	}
	for name, u := range map[string]UpstreamConfig{
		"another credential":      {Name: base.Name, URL: base.URL, Headers: header("second-credential")},
		"no credential":           {Name: base.Name, URL: base.URL},
		"another name":            {Name: "github2", URL: base.URL, Headers: base.Headers},
		"another address":         {Name: base.Name, URL: "https://mcp.example/other", Headers: base.Headers},
		"a command":               {Name: base.Name, Command: []string{"mcp", "a b"}},
		"a command with two args": {Name: base.Name, Command: []string{"mcp", "a", "b"}},
	} {
		got := providerWith(providerKey, u)
		if other, ok := seen[got]; ok {
			t.Errorf("%s counts as %s", name, other)
		}
		seen[got] = name
	}
}

func TestProviderWithoutAKeyAndOfAnOwnServer(t *testing.T) {
	configured, own := UpstreamConfig{Name: "a"}, UpstreamConfig{Name: "a", OwnID: "us_1"}
	if configured.Provider() != "" || own.Provider() != "own:us_1" {
		t.Errorf("configured %q, own %q", configured.Provider(), own.Provider())
	}
}

func TestProviderDoesNotDependOnTheOrderOfHeaders(t *testing.T) {
	const headers = 20
	up, down := map[string]string{}, map[string]string{}
	for i := range headers {
		up[fmt.Sprint(i)] = "v"
		down[fmt.Sprint(headers-1-i)] = "v"
	}
	for range headers {
		a, b := UpstreamConfig{Headers: up}, UpstreamConfig{Headers: down}
		if providerWith(providerKey, a) != providerWith(providerKey, b) {
			t.Fatal("equal headers give two servers")
		}
	}
}
