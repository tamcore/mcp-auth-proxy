package mcpserver

import (
	"testing"
)

// assertCount checks that one labelled counter in the proxy's registry is 1.
func assertCount(t *testing.T, p *Proxy, name string, labels map[string]string) {
	t.Helper()
	fams, err := p.metrics.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			got := map[string]string{}
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			match := len(got) == len(labels)
			for k, v := range labels {
				match = match && got[k] == v
			}
			if match {
				if m.GetCounter().GetValue() != 1 {
					t.Fatalf("%s%v = %v, want 1", name, labels, m.GetCounter().GetValue())
				}
				return
			}
		}
	}
	t.Fatalf("%s%v is missing", name, labels)
}

// assertCall checks that one echo call with this outcome was counted.
func assertCall(t *testing.T, p *Proxy, user, keyLabel, outcome string) {
	t.Helper()
	assertCount(t, p, "mcp_proxy_tool_calls_total", map[string]string{"user": user, "key": keyLabel,
		"upstream": echoToolName, "tool": echoToolName, "outcome": outcome})
}

// assertGateFlowMetrics checks what TestProxyGateFlow records: one blocked and
// one successful echo call, one wrong code and one grant, all under the key.
func assertGateFlowMetrics(t *testing.T, p *Proxy, keyLabel string) {
	t.Helper()
	assertCall(t, p, "", keyLabel, "blocked")
	assertCall(t, p, "", keyLabel, "success")
	assertAuthEvent(t, p, keyLabel, "wrong_code")
	assertAuthEvent(t, p, keyLabel, "granted")
}

// assertAuthEvent checks that one auth call with this result was counted.
func assertAuthEvent(t *testing.T, p *Proxy, keyLabel, result string) {
	t.Helper()
	assertCount(t, p, "mcp_proxy_auth_events_total", map[string]string{"user": "", "key": keyLabel, "result": result})
}
