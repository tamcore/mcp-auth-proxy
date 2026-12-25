package config

import (
	"strings"
	"testing"
	"time"
)

// yamlFor returns a config with one setting, which can be in a section.
func yamlFor(key, value string) string {
	if section, name, ok := strings.Cut(key, "."); ok {
		return minimal + section + ":\n  " + name + ": " + value + "\n"
	}
	return minimal + key + ": " + value + "\n"
}

func TestDurationsNeedAUnit(t *testing.T) {
	for key, least := range minDurations() {
		env := "MCP_PROXY_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
		for _, bad := range []string{"30", "3600", "1.5", "30 s", "30d", "soon", "-5m", "true", "[1h]", "0", `"0"`, "+0",
			"-0", `"-0"`} {
			if _, err := Load(writeCfg(t, yamlFor(key, bad))); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s: %s in the file: %v, want an error with the key", key, bad, err)
			}
			t.Setenv(env, bad)
			if _, err := Load(writeCfg(t, minimal)); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s=%s: %v, want an error with the key", env, bad, err)
			}
			t.Setenv(env, "")
		}
		if least > 0 {
			if _, err := Load(writeCfg(t, yamlFor(key, (least-time.Millisecond).String()))); err == nil {
				t.Errorf("%s below %v is accepted", key, least)
			}
		}
		for _, good := range []string{least.String(), "2h", `"90m"`} {
			if _, err := Load(writeCfg(t, yamlFor(key, good))); err != nil {
				t.Errorf("%s: %s: %v", key, good, err)
			}
		}
	}
}

func TestDurationsAreReadExactly(t *testing.T) {
	cfg, err := Load(writeCfg(t, minimal+`session_ttl: 90m
otp: {expiry: 2m, renotify_floor: 0s}
audit: {retention: 48h}
oauth: {token_ttl: 12h, authorize_code_ttl: 5m}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := []time.Duration{cfg.SessionTTL, cfg.OTP.Expiry, cfg.OTP.RenotifyFloor, cfg.Audit.Retention,
		cfg.OAuth.TokenTTL, cfg.OAuth.AuthorizeCodeTTL}
	want := []time.Duration{90 * time.Minute, 2 * time.Minute, 0, 48 * time.Hour, 12 * time.Hour, 5 * time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("duration %d is %v, want %v", i, got[i], want[i])
		}
	}
}

func TestAllWrongDurationsAreNamed(t *testing.T) {
	_, err := Load(writeCfg(t, minimal+"session_ttl: 1\naudit: {retention: 30}\n"))
	if err == nil || !strings.Contains(err.Error(), "session_ttl") || !strings.Contains(err.Error(), "audit.retention") {
		t.Errorf("error %v does not name both settings", err)
	}
}
