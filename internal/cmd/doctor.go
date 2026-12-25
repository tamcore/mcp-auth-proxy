package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

var errDoctor = errors.New("doctor: one or more checks failed")

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check config, state dir, database, and users without changing anything",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(cmd)
		},
	}
}

func runDoctor(cmd *cobra.Command) error {
	failed := false
	check := func(name string, err error) {
		if err != nil {
			failed = true
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "FAIL\t%s: %v\n", name, err)
			return
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "PASS\t%s\n", name)
	}
	cfg, err := loadConfig(cmd)
	check("config", err)
	if err != nil {
		return errDoctor // the check has named the cause
	}
	check("state dir", checkStateDir(cfg.StateDir))
	check("sign secret", checkSignSecret(cfg.StateDir))
	check("database", store.CheckDatabase(cmd.Context(), databasePath(cfg)))
	check("users", usersSanity(cfg))
	if failed {
		return errDoctor
	}
	return nil
}

func usersSanity(cfg *config.Config) error {
	if len(cfg.Users) == 0 {
		return fmt.Errorf("no users configured; add `users: [alice, ...]` or the web UI has no logins")
	}
	return nil
}

// checkStateDir accepts a missing directory if serve can create it.
func checkStateDir(dir string) error {
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		parent := filepath.Dir(dir)
		if parent == dir {
			return err
		}
		return checkStateDir(parent)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	const writeAndSearch = 0o3
	if err := syscall.Access(dir, writeAndSearch); err != nil {
		return fmt.Errorf("%s is not writable: %w", dir, err)
	}
	return nil
}

// checkSignSecret accepts a missing file: serve creates it.
func checkSignSecret(stateDir string) error {
	err := store.CheckSignSecretPerms(stateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
