package webui

import (
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestInactiveServerIsUsedByNoKey(t *testing.T) {
	const name = "files"
	configured := []config.UpstreamConfig{{Name: name, URL: "https://mcp.example/mcp"}}
	own := []*store.UserUpstream{{ID: "us_1", Name: name, Command: []string{"server"}}}
	keys := []*store.Key{{ID: "k_1", Label: "tablet", Upstreams: []string{name}}}
	tablet := "tablet #" + keys[0].Ref()
	for title, tc := range map[string]struct {
		configured []config.UpstreamConfig
		admin      bool
		want       map[string]string // keys by the kind of the server
	}{
		"admin, own command wins":     {configured, true, map[string]string{serverOwn: tablet}},
		"former admin, configured":    {configured, false, map[string]string{serverOwn: "", serverGlobal: tablet}},
		"former admin, no other one":  {nil, false, map[string]string{serverOwn: ""}},
		"admin, only the own command": {nil, true, map[string]string{serverOwn: tablet}},
	} {
		d := portalData(tc.configured, own, keys, &config.Config{}, "", nil, tc.admin)
		if len(d.Servers) != len(tc.want) {
			t.Errorf("%s: %d servers, want %d", title, len(d.Servers), len(tc.want))
		}
		for _, s := range d.Servers {
			if want, ok := tc.want[s.Kind]; !ok || s.UsedBy != want {
				t.Errorf("%s: the %s server is used by %q, want %q", title, s.Kind, s.UsedBy, want)
			}
		}
	}
}
