// Command coffer is a local credential vault and SSH agent.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"coffer/internal/cli"
	"coffer/internal/vault"

	"coffer/internal/hw/platform"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "dev"

// backends supplies the hardware selection; test-hook builds (testhooks.go,
// build tag testhooks) replace it. Release builds always use
// platform.Select (Windows Hello / TPM / Secure Enclave where available,
// each falling back to package soft).
var backends = platform.Select

// pipedSecrets lets passphrases and confirmations come from a non-terminal
// stdin. Only test-hook builds set it.
var pipedSecrets = false

// preRun, if set, runs before any command; an error ends the process with
// exit 1. Only test-hook builds set it (testHookHomeGuard).
var preRun func() error

// lockKDF is the item-lock Argon2id parameters of the agent this process
// runs; zero: the default. Only test-hook builds set it
// (COFFER_TEST_LOCK_KDF=min).
var lockKDF vault.LockKDF

// teamSyncInterval is the background team sync interval of the agent this
// process runs; zero: the default. Only test-hook builds set it
// (COFFER_TEST_TEAM_SYNC).
var teamSyncInterval time.Duration

func main() {
	if preRun != nil {
		if err := preRun(); err != nil {
			fmt.Fprintln(os.Stderr, "coffer:", err)
			os.Exit(1)
		}
	}
	args := os.Args[1:]
	env := cli.DefaultEnv(Version, backends, pipedSecrets)
	env.LockKDF = lockKDF
	env.TeamSyncInterval = teamSyncInterval
	os.Exit(runMain(args, func() int { return cli.Run(args, env) }))
}

// testHookHomeGuard refuses to run a test-hook build (audit C-05) unless
// COFFER_HOME is an absolute path under the system temp directory: such a
// build trusts piped passphrases and can approve every prompt, so it must
// never open a real data directory.
func testHookHomeGuard(getenv func(string) string) error {
	refuse := errors.New("this is a TEST-HOOKS build (not for real vaults): it runs only with COFFER_HOME set to a " +
		"directory under the system temp directory (" + os.TempDir() + ")")
	home := getenv("COFFER_HOME")
	if home == "" || !filepath.IsAbs(home) {
		return refuse
	}
	home = filepath.Clean(home)
	tmp := filepath.Clean(os.TempDir())
	roots := []string{tmp}
	if r, err := filepath.EvalSymlinks(tmp); err == nil && r != tmp {
		roots = append(roots, r) // macOS: /var → /private/var
	}
	for _, root := range roots {
		rel, err := filepath.Rel(root, home)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil
		}
	}
	return refuse
}
