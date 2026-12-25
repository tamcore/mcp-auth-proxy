package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const programFlag = "run-the-program"

// TestProgram is not a test: it is the program that the other tests start.
func TestProgram(t *testing.T) {
	i := slices.Index(os.Args, programFlag)
	if i < 0 {
		t.Skip("only runs as a child process")
	}
	os.Args = append([]string{"mcp-auth-proxy"}, os.Args[i+1:]...)
	Execute()
	os.Exit(0)
}

type program struct {
	config, state string
}

// newProgram writes a configuration: alice may use both upstreams, bob only one.
func newProgram(t *testing.T, upstreams string) program {
	t.Helper()
	dir := t.TempDir()
	p := program{config: filepath.Join(dir, "config.yaml"), state: filepath.Join(dir, "state")}
	text := "state_dir: " + p.state + "\nusers: [alice, bob]\n" + upstreams
	if err := os.WriteFile(p.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// run returns the exit code and both outputs.
func (p program) run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestProgram$", programFlag}, args...)...)
	cmd.Env = append(os.Environ(), "MCP_PROXY_CONFIG="+p.config)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if exit, ok := errors.AsType[*exec.ExitError](err); err != nil && !ok {
		t.Fatal(err)
	} else if ok {
		code = exit.ExitCode()
	}
	return code, out.String(), errOut.String()
}

func createKey(label string) []string { return strings.Fields("key create --label " + label) }

func (p program) addUsers(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(p.state, "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.EnsureConfigUsers(t.Context(), []string{"alice", "bob"}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	return st
}

const twoUpstreams = `upstreams:
  - {name: shared, command: ["true"]}
  - {name: private, command: ["true"], users: [alice]}
`

func TestMistakesFailAndStoreNothing(t *testing.T) {
	p := newProgram(t, twoUpstreams)
	st := p.addUsers(t)
	with := func(args ...string) []string { return append(createKey("l"), args...) }
	for want, args := range map[string][]string{
		`unknown command "revok"`:        {"key", "revok", "k_1"},
		`unknown command "stats"`:        {"upstream", "stats"},
		`unknown command "private"`:      with("--upstreams", "shared,", "private"),
		"has an empty name":              with("--upstreams", "shared,"),
		"--upstreams is empty":           with("--upstreams", ""),
		`upstream "typo" is not avail`:   with("--upstreams", "shared,typo"),
		`upstream "private" is not avai`: with("--user", "bob", "--upstreams", "private"),
		"--ttl 500ms":                    with("--ttl", "500ms"),
		"--ttl -5m0s":                    with("--ttl=-5m"),
		"--ttl 1.5s":                     with("--ttl", "1500ms"),
		"--ttl 0s":                       with("--ttl", "0"),
		`user "carol"`:                   with("--user", "carol"),
		"key k_none":                     {"key", "revoke", "k_none"},
	} {
		code, stdout, stderr := p.run(t, args...)
		if code != 1 || stdout != "" || strings.Count(stderr, want) != 1 {
			t.Errorf("%q: exit code %d, output %q, error %q; want one %q", args, code, stdout, stderr, want)
		}
	}
	if keys, err := st.ListKeys(t.Context()); err != nil || len(keys) != 0 {
		t.Errorf("%d keys are stored, %v", len(keys), err)
	}
}

func TestKeyGetsTheServersOfItsUser(t *testing.T) {
	p := newProgram(t, twoUpstreams)
	st := p.addUsers(t)
	bob, err := st.UserByName(t.Context(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	own := &store.UserUpstream{ID: "us_1", UserID: bob.ID, Name: "own", URL: "https://own.invalid", CreatedAt: time.Now()}
	if err := st.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string][]string{"bob": {"shared", "own"}, "alice": {"shared", "private"}} {
		if code, _, stderr := p.run(t, append(createKey(user), "--user", user, "--ttl", "90s")...); code != 0 {
			t.Fatalf("%s: exit code %d, %s", user, code, stderr)
		}
		keys, err := st.ListKeys(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(keys, func(k *store.Key) bool { return k.Label == user })
		if i < 0 || !slices.Equal(keys[i].Upstreams, want) || keys[i].TTLSeconds != 90 {
			t.Errorf("%s: %+v, want upstreams %q", user, keys, want)
		}
	}
}

func TestUpstreamStatusFailsWithAnUpstream(t *testing.T) {
	p := newProgram(t, "upstreams:\n  - {name: gone, command: [\"/nonexistent/server\"]}\n"+
		"  - {name: linked, url: \"https://mcp.invalid\", oauth: {authorize_url: \"https://idp.invalid/a\", "+
		"token_url: \"https://idp.invalid/t\", client_id: c}}\n")
	code, stdout, stderr := p.run(t, "upstream", "status")
	if code != 1 || !strings.Contains(stdout, "gone\tERROR") || !strings.Contains(stdout, "linked\tnot checked") ||
		!strings.Contains(stderr, "1 of 2 upstreams failed") {
		t.Errorf("exit code %d, output %q, error %q", code, stdout, stderr)
	}
}

// TestUpstreamStatusEndsWithAStalledUpstream runs the command, so it takes as
// long as the limit for one upstream.
func TestUpstreamStatusEndsWithAStalledUpstream(t *testing.T) {
	t.Parallel()
	asked, release := make(chan struct{}, 100), make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		asked <- struct{}{}
		<-release
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) })
	p := newProgram(t, "upstreams:\n  - {name: stalled, url: \""+ts.URL+"\"}\n")
	begin := time.Now()
	code, stdout, stderr := p.run(t, "upstream", "status")
	took := time.Since(begin)
	if code != 1 || !strings.Contains(stdout, "stalled\tERROR: no answer within "+statusTimeout.String()) ||
		strings.Count(stderr, "1 of 1 upstreams failed") != 1 || strings.Contains(stdout, "upstreams failed") {
		t.Errorf("exit code %d, output %q, error %q", code, stdout, stderr)
	}
	if took < statusTimeout || took > 2*statusTimeout {
		t.Errorf("the command took %v, the limit for an upstream is %v", took, statusTimeout)
	}
	if len(asked) == 0 {
		t.Error("the upstream was not asked")
	}
}

func TestStalledUpstreamIsNotAwaited(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) })
	pool := upstream.NewPool([]config.UpstreamConfig{{Name: "stalled", URL: ts.URL}}, nil, nil, newLogger())
	line, ok := checkUpstream(t.Context(), pool, "stalled", 100*time.Millisecond)
	if ok || !strings.HasPrefix(line, "ERROR: ") {
		t.Errorf("%q, %v", line, ok)
	}
}

func TestDoctorNamesAWrongConfigurationOnce(t *testing.T) {
	p := newProgram(t, "")
	const cause = "session_ttl"
	for name, text := range map[string]string{
		"wrong value": "users: [alice]\nsession_ttl: 30\n", "no YAML": "session_ttl: [\n", "no file": "",
	} {
		if err := os.Remove(p.config); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if text != "" {
			if err := os.WriteFile(p.config, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		code, stdout, stderr := p.run(t, "doctor")
		if code != 1 || strings.Count(stdout+stderr, "FAIL\tconfig: ") != 1 || strings.Count(stdout+stderr, "\n") != 2 ||
			stderr != errDoctor.Error()+"\n" {
			t.Errorf("%s: exit code %d, output %q, error %q", name, code, stdout, stderr)
		}
		if n := strings.Count(stdout+stderr, cause); name == "wrong value" && n != 1 {
			t.Errorf("the setting is named %d times: %q, %q", n, stdout, stderr)
		}
		if _, err := os.Stat(p.state); err == nil {
			t.Errorf("%s: doctor created the state directory", name)
		}
	}
}

const laterMigration = `INSERT INTO schema_migrations VALUES (9999, 'later', 'x', 'x')`

// afterStart changes the database of a proxy that ran before.
func afterStart(change func(t *testing.T, db string)) func(*testing.T, program) {
	return func(t *testing.T, p program) {
		_ = p.addUsers(t).Close()
		change(t, filepath.Join(p.state, "proxy.db"))
	}
}

func TestDoctor(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, p program)
		want    string // the failed check, empty for success
	}{
		"before the first start": {func(*testing.T, program) {}, ""},
		"after it":               {afterStart(func(*testing.T, string) {}), ""},
		"damaged database": {afterStart(func(t *testing.T, db string) {
			if err := os.WriteFile(db, bytes.Repeat([]byte("x"), 8192), 0o600); err != nil {
				t.Fatal(err)
			}
		}), "FAIL\tdatabase"},
		"too new database": {afterStart(func(t *testing.T, path string) {
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if _, err := db.ExecContext(t.Context(), laterMigration); err != nil {
				t.Fatal(err)
			}
		}), "FAIL\tdatabase: store: database schema is newer"},
		"open secret": {func(t *testing.T, p program) {
			secret := filepath.Join(p.state, store.SignSecretFile)
			if err := errors.Join(os.MkdirAll(p.state, 0o700), os.WriteFile(secret, []byte("s"), 0o644)); err != nil {
				t.Fatal(err)
			}
		}, "FAIL\tsign secret"},
		"file as state dir": {func(t *testing.T, p program) {
			if err := os.WriteFile(p.state, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "FAIL\tstate dir"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProgram(t, "")
			tc.prepare(t, p)
			before, _ := os.ReadDir(p.state)
			if code, stdout, stderr := p.run(t, "doctor"); (code == 0) != (tc.want == "") ||
				!strings.Contains(stdout, tc.want) {
				t.Errorf("exit code %d, output %q, error %q", code, stdout, stderr)
			}
			if after, _ := os.ReadDir(p.state); len(after) != len(before) {
				t.Errorf("doctor changed the state directory: %v", after)
			}
		})
	}
}
