package cmd

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

func newUpstreamCmd() *cobra.Command {
	c := newGroup("upstream", "Inspect and link upstream MCP servers")
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List configured upstreams",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			for _, u := range cfg.Upstreams {
				src := u.URL
				if src == "" {
					src = "command: " + fmt.Sprintf("%v", u.Command)
				}
				oauth := ""
				if u.OAuth != nil {
					oauth = " (oauth)"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s%s\n", u.Name, src, oauth)
			}
			return nil
		},
	}, &cobra.Command{
		Use:   "status",
		Short: "Connect to each upstream and report tool counts; fails if one does not answer",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return runUpstreamStatus(cmd) },
	}, &cobra.Command{
		Use:   "link <name>",
		Short: "Link an OAuth upstream for keys without a user (users link their own account in the web portal)",
		Args:  cobra.ExactArgs(1),
		RunE:  func(cmd *cobra.Command, args []string) error { return runUpstreamLink(cmd, args[0]) },
	})
	return c
}

func runUpstreamLink(cmd *cobra.Command, name string) error {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	st, err := openStore(cmd.Context(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	pool := upstream.NewPool(cfg.Upstreams, st, nil, newLogger())
	u, err := pool.Get(name)
	if err != nil {
		return err
	}
	return u.Link(cmd.Context(), upstream.LinkOptions{
		Stdout:      cmd.OutOrStdout(),
		OpenBrowser: openBrowser,
	})
}

// statusTimeout bounds the check of one upstream.
const statusTimeout = 15 * time.Second

func runUpstreamStatus(cmd *cobra.Command) error {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	st, err := openStore(cmd.Context(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	pool := upstream.NewPool(cfg.Upstreams, st, nil, newLogger())
	failed := 0
	for _, name := range pool.Names() {
		line, ok := checkUpstream(cmd.Context(), pool, name, statusTimeout)
		if !ok {
			failed++
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", name, line)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d upstreams failed", failed, len(pool.Names()))
	}
	return nil
}

// checkUpstream says how an upstream answers, and whether that is fine. Without
// a link of its own, the command line cannot check an OAuth upstream.
func checkUpstream(ctx context.Context, pool *upstream.Pool, name string,
	timeout time.Duration) (line string, ok bool) {
	u, err := pool.Get(name)
	if err != nil {
		return "ERROR: " + err.Error(), false
	}
	if u.OAuth() {
		linked, err := u.Linked(ctx)
		if err != nil {
			return "ERROR: " + err.Error(), false
		}
		if !linked {
			return "not checked: only linked accounts can use it", true
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type answer struct {
		tools int
		err   error
	}
	answers := make(chan answer, 1)
	go func() { // a stalled server can hold the connection attempt longer than ctx
		_, tools, err := u.Status(ctx)
		answers <- answer{tools, err}
		_ = u.Close()
	}()
	a := answer{}
	select {
	case a = <-answers:
	case <-ctx.Done():
		a.err = fmt.Errorf("no answer within %s", timeout)
	}
	if a.err != nil {
		return "ERROR: " + a.err.Error(), false
	}
	return fmt.Sprintf("connected\ttools=%d", a.tools), true
}

func openBrowser(url string) error {
	return exec.Command(browserCommand(runtime.GOOS), url).Start()
}

func browserCommand(goos string) string {
	if goos == "darwin" {
		return "open"
	}
	return "xdg-open"
}
