package scrub

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/egress"
)

const marker = "SENTINEL"

func TestCauseNamesACategoryOnly(t *testing.T) {
	wrap := func(err error) error {
		return fmt.Errorf("%s: %w", marker, &url.Error{Op: http.MethodPost, URL: "https://x.example/" + marker, Err: err})
	}
	dial := func(err error) error { return wrap(&net.OpError{Op: "dial", Err: err}) }
	for want, err := range map[string]error{
		"it answered 403 Forbidden":    wrap(StatusError(http.StatusForbidden)),
		"it answered 799":              StatusError(799),
		"it did not answer in time":    dial(os.ErrDeadlineExceeded),
		"its name was not found":       dial(&net.DNSError{Name: marker, IsNotFound: true}),
		"it refused the connection":    dial(os.NewSyscallError("connect", syscall.ECONNREFUSED)),
		"its certificate is not valid": wrap(&tls.CertificateVerificationError{Err: errors.New(marker)}),
		"the request was cancelled":    wrap(context.Canceled),
		"the connection failed":        wrap(errors.New("provider says " + marker)),
	} {
		if got := Cause(err); got != want {
			t.Errorf("Cause = %q, want %q", got, want)
		}
	}
	if got := Cause(wrap(context.DeadlineExceeded)); got != "it did not answer in time" {
		t.Errorf("deadline: %q", got)
	}
}

func TestCauseOfRealRequests(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	loopback := egress.Allow{Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	for name, tc := range map[string]struct {
		allow egress.Allow
		want  string
	}{
		"private address":     {egress.Allow{}, "its address is not public, and the proxy does not allow it"},
		"unknown certificate": {loopback, "its certificate is not valid"},
	} {
		resp, err := egress.New(tc.allow).Client(0).Get(ts.URL + "/" + marker)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("%s: no error", name)
		}
		if got := Cause(err); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestAddressAndCommandKeepNoSecret(t *testing.T) {
	const plain = "https://mcp.example"
	marked := "https://" + marker + ":" + marker + "@mcp.example:8443/" + marker + "?k=" + marker + "#" + marker
	for in, want := range map[string]string{
		marked: "https://mcp.example:8443/…", plain: plain, plain + "/": plain, marker + ".example/mcp": "[url]",
	} {
		if got := URL(in); got != want {
			t.Errorf("URL = %q, want %q", got, want)
		}
	}
	for want, command := range map[string]([]string){
		"npx": {"/opt/" + marker + "/bin/npx", "-y", "server", "--token=" + marker},
		"env": {"env", "TOKEN=" + marker, "server"},
		"":    nil,
	} {
		if got := Command(command); got != want || strings.Contains(got, marker) {
			t.Errorf("Command = %q, want %q", got, want)
		}
	}
}
