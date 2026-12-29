package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/egress"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/mcpserver"
	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/ntfy"
	"github.com/tamcore/mcp-auth-proxy/internal/server"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
	"github.com/tamcore/mcp-auth-proxy/internal/webpush"
)

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Args:  cobra.NoArgs,
		Short: "Run the auth proxy HTTP server",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServe(cmd)
		},
	}
}

func runServe(cmd *cobra.Command) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	logger := newServeLogger()
	st, err := openState(ctx, cfg, logger, openStore)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	secret, err := prepareState(ctx, cfg, st, logger)
	if err != nil {
		return err
	}
	cfg.Upstreams = config.WithProviders(cfg.Upstreams, secret)
	httpClient := &http.Client{Timeout: 30 * time.Second}
	g := newGate(cfg, st, secret)
	m := metrics.New(nil, st, logger)
	var janitor sync.WaitGroup
	defer janitor.Wait() // before the store closes
	defer stop()
	janitor.Go(func() { purgeExpired(ctx, st, m, cfg.Audit.Retention, cfg.OAuth.AuthorizeCodeTTL, logger) })
	g.OnChallenge = func(ctx context.Context, key *store.Key) { m.Challenge(metrics.WhoOf(ctx, st, key)) }
	pushKeys, err := webpush.EnsureKeys(cfg.StateDir)
	if err != nil {
		return err
	}
	guard := egress.New(cfg.EgressAllow)
	userHTTP := guard.Client(30 * time.Second)
	devices := webpush.New(st, userHTTP, pushKeys, cfg.BaseURL, logger)
	defer devices.Wait() // before the store closes
	g.SetNotifier(ntfy.NewUserNotifier(st, userHTTP, logger, g.ApproveURL, g.DenyURL).WithDevices(devices))
	pool := upstream.NewPool(cfg.Upstreams, st, httpClient, logger)
	proxy := mcpserver.New(mcpserver.Options{
		Pool: pool, Store: st, Gate: g, Metrics: m, Logger: logger,
		AuditEnabled: cfg.Audit.Enabled, LogResponses: cfg.Audit.LogResponses,
		UserClient: guard.Client(0),
	})
	defer proxy.Stop()
	srv, err := server.New(ctx, cfg, st, g, proxy, m, secret, logger)
	if err != nil {
		return err
	}
	srv.SetDevices(devices)
	app := newHTTPServer(cfg.ListenAddr, srv.Handler())
	ops := newHTTPServer(cfg.OpsListenAddr, srv.OpsHandler())
	logStart(logger, cfg)
	return serveUntilDone(ctx, logger, shutdownGrace, app, ops)
}

// prepareState creates the configured users and returns the secret that signs
// links. It logs the applied migrations, the open invites and an ignored setting.
func prepareState(ctx context.Context, cfg *config.Config, st *store.Store, logger *slog.Logger) ([]byte, error) {
	for _, m := range st.MigrationsApplied() {
		logger.Info("migration applied", "migration", m, "backup", st.MigrationBackup())
	}
	secret, err := store.EnsureSignSecret(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	invites, err := st.EnsureConfigUsers(ctx, cfg.Users, cfg.Admins, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	for name, token := range invites {
		logger.Warn("invite link for user without password (replaces earlier links)",
			"user", name, "url", strings.TrimRight(cfg.BaseURL, "/")+"/invite/"+token)
	}
	if cfg.LegacyNtfy {
		logger.Warn("config: the global ntfy block is ignored; every user sets their own push target in the portal")
	}
	return secret, nil
}

func newGate(cfg *config.Config, st *store.Store, secret []byte) *gate.Gate {
	return gate.New(gate.Options{
		Store:         st,
		Digits:        cfg.OTP.Digits,
		Expiry:        cfg.OTP.Expiry,
		MaxAttempts:   cfg.OTP.Attempts,
		RenotifyFloor: cfg.OTP.RenotifyFloor,
		DefaultTTL:    cfg.SessionTTL,
		BaseURL:       cfg.BaseURL,
		SignSecret:    secret,

		ApprovalDurations: cfg.ApprovalDurations,
	})
}

func logStart(logger *slog.Logger, cfg *config.Config) {
	logger.Info("starting", "addr", cfg.ListenAddr, "ops_addr", cfg.OpsListenAddr, "base_url", cfg.BaseURL,
		"egress_restrict", !cfg.EgressAllow.Any,
		"audit_enabled", cfg.Audit.Enabled, "audit_log_responses", cfg.Audit.LogResponses)
}

// openState secures the state dir before anything in it is opened or created.
func openState(ctx context.Context, cfg *config.Config, logger *slog.Logger,
	open func(context.Context, *config.Config) (*store.Store, error)) (*store.Store, error) {
	if err := restrictStateDir(cfg.StateDir, os.Chmod, logger); err != nil {
		return nil, err
	}
	st, err := open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	servers := map[string]string{}
	for i := range cfg.Upstreams {
		if u := &cfg.Upstreams[i]; u.OAuth != nil {
			servers[u.Name] = u.TokenServer()
		}
	}
	if err := st.BindUpstreamTokens(ctx, servers); err != nil {
		return nil, errors.Join(err, st.Close())
	}
	return st, nil
}

// restrictStateDir creates or tightens the state dir to 0700. A volume root
// this process does not own (Kubernetes fsGroup) cannot be changed; its files
// stay 0600.
func restrictStateDir(dir string, chmod func(string, os.FileMode) error, logger *slog.Logger) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if perm&0o077 == 0 {
		return nil
	}
	err = chmod(dir, 0o700)
	if errors.Is(err, fs.ErrPermission) {
		logger.Warn("state dir is open to group or others and not owned by this process; its files stay owner-only",
			"dir", dir, "mode", fmt.Sprintf("%04o", perm))
		return nil
	}
	return err
}

// newHTTPServer bounds how long a client may take to send a request and keep
// an idle connection. No WriteTimeout: it would cut streamed MCP responses.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
}

const shutdownGrace = 5 * time.Second

// serveUntilDone runs the servers until ctx ends or one of them fails, then
// shuts all of them down within grace.
func serveUntilDone(ctx context.Context, logger *slog.Logger, grace time.Duration, srvs ...*http.Server) error {
	errCh := make(chan error, len(srvs))
	for _, s := range srvs {
		go func() {
			logger.Info("listening", "addr", s.Addr)
			errCh <- s.ListenAndServe()
		}()
	}
	var errs []error
	pending := len(srvs)
	select {
	case <-ctx.Done():
	case err := <-errCh:
		pending--
		errs = append(errs, err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	shutdownErrs := make([]error, len(srvs))
	var wg sync.WaitGroup
	for i, s := range srvs {
		wg.Go(func() { shutdownErrs[i] = s.Shutdown(shutdownCtx) })
	}
	wg.Wait()
	errs = append(errs, shutdownErrs...)
	for range pending {
		errs = append(errs, <-errCh)
	}
	for i, err := range errs {
		if errors.Is(err, http.ErrServerClosed) {
			errs[i] = nil
		}
	}
	return errors.Join(errs...)
}
