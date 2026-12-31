package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestApprovalDurations(t *testing.T) {
	check := func(file string, want ...time.Duration) {
		t.Helper()
		cfg, err := Load(writeCfg(t, file))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.ApprovalDurations, want) {
			t.Errorf("approval durations %v, want %v", cfg.ApprovalDurations, want)
		}
	}
	check(minimal, time.Hour, 4*time.Hour, 8*time.Hour, 24*time.Hour)
	check(minimal+"approval_durations: [1m, 90s, 168h]\n", time.Minute, 90*time.Second, 168*time.Hour)
	check(minimal + "approval_durations: []\n")
	t.Setenv("MCP_PROXY_APPROVAL_DURATIONS", "30m 2h")
	check(minimal+"approval_durations: [4h]\n", 30*time.Minute, 2*time.Hour)
}

func TestInvalidApprovalDurations(t *testing.T) {
	invalid := []string{"[0s]", "[59s]", "[61.5s]", "[169h]", "[1h,60m]", "[1h,3600]",
		"[bad]", "42", "[false]", "[1h, '']"}
	for _, bad := range invalid {
		_, err := Load(writeCfg(t, yamlFor(keyApprovalDurations, bad)))
		if err == nil || !strings.Contains(err.Error(), keyApprovalDurations) {
			t.Errorf("approval_durations: %s: %v", bad, err)
		}
	}
}
