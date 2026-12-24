package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/identity"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

type keyOptions struct {
	label, upstreams, user string
	ttl                    time.Duration
	json                   bool
}

func newKeyCreateCmd() *cobra.Command {
	var o keyOptions
	c := &cobra.Command{
		Use:   "create",
		Short: "Create a static key (token is shown exactly once)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("ttl") && (o.ttl < time.Second || o.ttl%time.Second != 0) {
				return fmt.Errorf("--ttl %s: give whole seconds, at least 1s", o.ttl)
			}
			if cmd.Flags().Changed("upstreams") && strings.TrimSpace(o.upstreams) == "" {
				return errors.New("--upstreams is empty: name at least one, or leave it out for all")
			}
			return runKeyCreate(cmd, o)
		},
	}
	c.Flags().StringVar(&o.label, "label", "", "human-readable label (required)")
	c.Flags().StringVar(&o.upstreams, "upstreams", "", "comma-separated upstream names (default: all available)")
	c.Flags().DurationVar(&o.ttl, "ttl", 0, "session TTL override (default: config session_ttl)")
	c.Flags().StringVar(&o.user, "user", "", "username to bind the key to (from config users)")
	c.Flags().BoolVar(&o.json, "json", false, "machine-readable output")
	_ = c.MarkFlagRequired("label")
	return c
}

func runKeyCreate(cmd *cobra.Command, o keyOptions) error {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	st, err := openStore(cmd.Context(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	var user *store.User
	available := cfg.UpstreamNames()
	if o.user != "" {
		if user, err = st.UserByName(cmd.Context(), o.user); err != nil {
			return fmt.Errorf("user %q: %w", o.user, err)
		}
		if available, err = usableUpstreams(cmd.Context(), cfg, st, user); err != nil {
			return err
		}
	}
	names, err := chooseUpstreams(o.upstreams, available)
	if err != nil {
		return err
	}
	key, token, err := newStaticKey(o.label, names, o.ttl)
	if err != nil {
		return err
	}
	if user != nil {
		key.UserID = &user.ID
	}
	if err := st.CreateKey(cmd.Context(), key); err != nil {
		return err
	}
	ttl := o.ttl
	if ttl == 0 { // the key follows session_ttl, also after a change
		ttl = cfg.SessionTTL
	}
	if err := printKey(cmd.OutOrStdout(), keyOutput(cfg, key, token, ttl), o.json); err != nil {
		return fmt.Errorf("key %s is stored but its token could not be shown; revoke it with \"key revoke %s\": %w",
			key.ID, key.ID, err)
	}
	return nil
}

// usableUpstreams names the configured upstreams that user may use, and the
// user's own ones.
func usableUpstreams(ctx context.Context, cfg *config.Config, st *store.Store, user *store.User) ([]string, error) {
	var names []string
	for _, u := range cfg.Upstreams {
		if u.Allows(user.Username) {
			names = append(names, u.Name)
		}
	}
	own, err := st.RunnableUserUpstreams(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	for _, u := range own {
		if !slices.Contains(names, u.Name) {
			names = append(names, u.Name)
		}
	}
	return names, nil
}

// chooseUpstreams reads the comma-separated list; an empty one means all that
// are available.
func chooseUpstreams(list string, available []string) ([]string, error) {
	if list == "" {
		if len(available) == 0 {
			return nil, errors.New("there is no upstream that this key could use")
		}
		return available, nil
	}
	var names []string
	for name := range strings.SplitSeq(list, ",") {
		name = strings.TrimSpace(name)
		switch {
		case name == "":
			return nil, fmt.Errorf("--upstreams %q has an empty name; write the list without spaces or in quotes", list)
		case !slices.Contains(available, name):
			return nil, fmt.Errorf("upstream %q is not available; available: %s", name, strings.Join(available, ", "))
		case !slices.Contains(names, name):
			names = append(names, name)
		}
	}
	return names, nil
}

func newStaticKey(label string, upstreams []string, ttl time.Duration) (key *store.Key, token string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	id := make([]byte, 8) // the ID is public, so it must not repeat token bytes
	if _, err := rand.Read(id); err != nil {
		return nil, "", err
	}
	token = identity.StaticPrefix + hex.EncodeToString(raw)
	return &store.Key{
		ID:         "k_" + hex.EncodeToString(id),
		Kind:       store.KeyKindStatic,
		Label:      label,
		SecretHash: store.HashSecret(token),
		Upstreams:  upstreams,
		TTLSeconds: int64(ttl / time.Second),
		CreatedAt:  time.Now().UTC(),
	}, token, nil
}

func keyOutput(cfg *config.Config, key *store.Key, token string, ttl time.Duration) map[string]string {
	endpoint := strings.TrimRight(cfg.BaseURL, "/") + "/mcp"
	return map[string]string{
		"id":           key.ID,
		"label":        key.Label,
		"token":        token,
		"mcp_endpoint": endpoint,
		"mcp_url":      endpoint + "/" + token,
		"bearer":       "Authorization: Bearer " + token,
		"upstreams":    strings.Join(key.Upstreams, ","),
		"session_ttl":  ttl.String(),
	}
}

func printKey(w io.Writer, out map[string]string, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	_, err := fmt.Fprintf(w, `Created key %s (%s)
Token (shown once): %s
MCP endpoint:      %s   (recommended, with the header below)
Header:            %s
URL-only clients:  %s   (token in the URL; may end up in logs)
Upstreams:         %s
Session TTL:       %s
`, out["id"], out["label"], out["token"], out["mcp_endpoint"], out["bearer"],
		out["mcp_url"], out["upstreams"], out["session_ttl"])
	return err
}
