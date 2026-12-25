package config

import (
	"strings"
	"testing"
)

func TestBooleansMustBeTrueOrFalse(t *testing.T) {
	for _, key := range booleanKeys() {
		env := "MCP_PROXY_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
		for _, bad := range []string{"yes", "on", "no", "off", "ture", "2", "[true]", "{a: true}", `""`} {
			if _, err := Load(writeCfg(t, yamlFor(key, bad))); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s: %s in the file: %v, want an error with the key", key, bad, err)
			}
			if bad == `""` {
				continue // an empty variable counts as not set
			}
			t.Setenv(env, bad)
			if _, err := Load(writeCfg(t, minimal)); err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s=%s: %v, want an error with the key", env, bad, err)
			}
			t.Setenv(env, "")
		}
	}
}

func booleansOf(cfg *Config) map[string]bool {
	return map[string]bool{
		keyEgressRestrict:    !cfg.EgressAllow.Any,
		keyAuditEnabled:      cfg.Audit.Enabled,
		keyAuditLogResponses: cfg.Audit.LogResponses,
	}
}

func TestBooleansAreReadFromFileAndEnvironment(t *testing.T) {
	for _, key := range booleanKeys() {
		env := "MCP_PROXY_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
		for value, want := range map[string]bool{"true": true, "false": false, "True": true, "1": true, "0": false} {
			cfg, err := Load(writeCfg(t, yamlFor(key, value)))
			if err != nil || booleansOf(cfg)[key] != want {
				t.Errorf("%s: %s in the file: %v, want %v", key, value, err, want)
			}
			t.Setenv(env, value)
			cfg, err = Load(writeCfg(t, minimal))
			if err != nil || booleansOf(cfg)[key] != want {
				t.Errorf("%s=%s: %v, want %v", env, value, err, want)
			}
			t.Setenv(env, "")
		}
	}
}

func TestBooleanDefaults(t *testing.T) {
	cfg, err := Load(writeCfg(t, minimal+"egress_restrict:\naudit:\n"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{keyEgressRestrict: false, keyAuditEnabled: true, keyAuditLogResponses: false} {
		if booleansOf(cfg)[key] != want {
			t.Errorf("%s is %v without a value, want %v", key, !want, want)
		}
	}
}

func TestWrongConfidentialIsNamed(t *testing.T) {
	_, err := Load(writeCfg(t, minimal+
		"oauth: {clients: [{client_id: c, redirect_uris: [https://c/cb], confidential: yes}]}\n"))
	if err == nil || !strings.Contains(err.Error(), "confidential") || !strings.Contains(err.Error(), "oauth.clients") {
		t.Errorf("error %v does not name the setting", err)
	}
}

func TestWrongBooleansAndDurationsAreNamedTogether(t *testing.T) {
	_, err := Load(writeCfg(t, minimal+"egress_restrict: yes\naudit: {enabled: on, retention: 30}\n"))
	for _, key := range []string{keyEgressRestrict, keyAuditEnabled, "audit.retention"} {
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("error %v does not name %s", err, key)
		}
	}
}
