package config

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

const (
	configDoc     = "../../docs/configuration.md"
	configExample = "../../config.example.yaml"
	entryStart    = minimal + "  - name: other\n    url: https://u.example/mcp\n"
)

func TestUnknownSettingsAreRefused(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"top level":     {minimal + "egress_restict: true\n", `"egress_restict"`},
		"without value": {minimal + "trusted_proxy:\n", `"trusted_proxy"`},
		"new section":   {minimal + "logging: {level: debug}\n", `"logging.level"`},
		"in a section":  {minimal + "audit: {enabeld: false}\n", `"audit.enabeld"`},
		"below a value": {minimal + "session_ttl: {default: 1h}\n", `"session_ttl.default"`},
		"in an upstream": {entryStart + "    user: [alice]\n",
			`"upstreams[1].user"`},
		"in the oauth block of an upstream": {entryStart + "    oauth: {client: x}\n", `"upstreams[1].oauth.client"`},
		"in an oauth client": {minimal + "oauth: {clients: [{client_id: c, redirect_uri: https://c/cb}]}\n",
			`"oauth.clients[0].redirect_uri"`},
	} {
		if _, err := Load(writeCfg(t, tc.body)); err == nil || !strings.Contains(err.Error(), "unknown setting "+tc.want) {
			t.Errorf("%s: %v, want the unknown setting %s", name, err, tc.want)
		}
	}
}

func TestAllUnknownSettingsAreNamed(t *testing.T) {
	_, err := Load(writeCfg(t, minimal+"b: 1\na: 1\naudit: {enabled: on}\n"))
	for _, want := range []string{`"a"`, `"b"`, keyAuditEnabled} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not name %s", err, want)
		}
	}
}

func TestKeysThatStayAccepted(t *testing.T) {
	for name, body := range map[string]string{
		"removed ntfy block":      "ntfy: {enabled: true, url: https://ntfy.sh, topic: t, token: x, other: 1}\n",
		"empty ntfy block":        "ntfy:\n",
		"upper case":              "Session_TTL: 1h\nOTP: {Digits: 6}\n",
		"sections without values": "otp:\naudit:\noauth:\n",
		"free header names":       "",
	} {
		full := minimal + "  - name: h\n    url: https://u.example/mcp\n    headers: {X-Any.Name: v}\n" + body
		if _, err := Load(writeCfg(t, full)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

var codeSpan = regexp.MustCompile("`([a-z_.]+)(\\[\\])?`")

func codeSpans(cell string) []string {
	spans := codeSpan.FindAllStringSubmatch(cell, -1)
	out := make([]string, 0, len(spans))
	for _, m := range spans {
		out = append(out, m[1])
	}
	return out
}

// documented returns the settings of the table in the documentation, and the
// text about each list of entries.
func documented(t *testing.T) (keys []string, entries map[string]string) {
	t.Helper()
	doc, err := os.ReadFile(configDoc)
	if err != nil {
		t.Fatal(err)
	}
	entries = map[string]string{}
	for line := range strings.Lines(string(doc)) {
		cells := strings.Split(line, "|")
		if len(cells) < 5 || !strings.HasPrefix(cells[1], " `") {
			continue
		}
		names := codeSpans(cells[1])
		section, _, inSection := strings.Cut(names[0], ".")
		for i, name := range names {
			if i > 0 && inSection {
				name = section + "." + name // `otp.digits` / `expiry`
			}
			keys = append(keys, name)
		}
		if strings.Contains(cells[1], "[]") {
			entries[names[0]] = cells[3]
		}
	}
	return keys, entries
}

func TestDocumentationHasEverySetting(t *testing.T) {
	defaults := viper.New()
	setDefaults(defaults)
	want := defaults.AllKeys()
	got, entries := documented(t)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%s has %q, the proxy reads %q", configDoc, got, want)
	}
	for key, entry := range map[string]reflect.Type{
		keyUpstreams:    reflect.TypeFor[UpstreamConfig](),
		keyOAuthClients: reflect.TypeFor[ClientConfig](),
	} {
		if got, want := codeSpans(entries[key]), entryKeys(entry); !sameSet(got, want) {
			t.Errorf("%s: %s has %q, the proxy reads %q", configDoc, key, got, want)
		}
	}
}

// entryKeys returns the keys of a list entry and of the blocks in it.
func entryKeys(entry reflect.Type) []string {
	var out []string
	for field := range entry.Fields() {
		if name := field.Tag.Get("mapstructure"); name != "-" { // not read from the file
			out = append(out, name)
		}
		if field.Type.Kind() == reflect.Pointer {
			out = append(out, entryKeys(field.Type.Elem())...)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	unique := func(s []string) []string { return slices.Compact(slices.Sorted(slices.Values(s))) }
	return slices.Equal(unique(a), unique(b))
}

func TestExampleConfigurationIsAccepted(t *testing.T) {
	if _, err := Load(configExample); err != nil {
		t.Error(err)
	}
	example, err := os.ReadFile(configExample)
	if err != nil {
		t.Fatal(err)
	}
	// The commented upstream shows the optional keys.
	full := regexp.MustCompile(`(?m)^  # ( *[a-zA-Z_-]+:|- )`).ReplaceAllString(string(example), "  $1")
	cfg, err := Load(writeCfg(t, full))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Upstreams) != 2 || cfg.Upstreams[1].OAuth == nil {
		t.Errorf("the commented upstream was not read: %+v", cfg.Upstreams)
	}
}
