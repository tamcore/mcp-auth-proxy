package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// newGroup is a command that only has subcommands. Any other argument is a
// mistyped one and must not look like a success.
func newGroup(use, short string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short, RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("unknown command %q for %q; see %q", args[0], cmd.CommandPath(), cmd.CommandPath()+" --help")
		}
		return cmd.Help()
	}}
}

func newKeyCmd() *cobra.Command {
	c := newGroup("key", "Manage client API keys")
	c.AddCommand(newKeyCreateCmd(), &cobra.Command{
		Use:   "list",
		Short: "List keys (no token material)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runKeyList(cmd)
		},
	}, &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke a key (kills its session and pending challenge)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runKeyRevoke(cmd, args[0])
		},
	})
	return c
}

func runKeyList(cmd *cobra.Command) error {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	st, err := openStore(cmd.Context(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	keys, err := st.ListKeys(cmd.Context())
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no keys")
		return nil
	}
	for _, k := range keys {
		state := "active"
		if k.Revoked() {
			state = "revoked"
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\tupstreams=%s\tttl=%ds\t%s\n",
			k.ID, k.Kind, k.Label, strings.Join(k.Upstreams, ","), k.TTLSeconds, state)
	}
	return nil
}

func runKeyRevoke(cmd *cobra.Command, id string) error {
	cfg, err := loadConfig(cmd)
	if err != nil {
		return err
	}
	st, err := openStore(cmd.Context(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if _, err := st.KeyByID(cmd.Context(), id); err != nil {
		return fmt.Errorf("key %s: %w", id, err)
	}
	if err := st.RevokeKey(cmd.Context(), id, time.Now().UTC()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "revoked %s\n", id)
	return nil
}
