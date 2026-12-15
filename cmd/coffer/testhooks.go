//go:build testhooks

// Test hooks (ruling R7), compiled only with -tags testhooks; release builds
// do not contain this file (see TestReleaseBuildExcludesTestHooks):
//
//	COFFER_TEST_PLATFORM=real  use platform.Select (Windows Hello, TPM,
//	                           Secure Enclave ...); by default a test build
//	                           uses the all-software selection, so tests
//	                           never reach the OS hardware or its prompts
//	COFFER_TEST_TPM_SOCKET=P   Linux: the TPM selection on the swtpm
//	                           socket P (testhooks_linux.go; Task 12)
//	COFFER_TEST_BACKEND=fake   file-backed fake hardware key (below)
//	COFFER_TEST_PRESENCE=auto  presence prompts approve immediately
//	COFFER_TEST_LOCK_KDF=min   item locks use the cheapest Argon2id
//	                           parameters (8 MiB, t=1, p=1) instead of 256 MiB
//	COFFER_TEST_TEAM_SYNC=D    the agent syncs its team and runs its re-share
//	                           jobs every D (a Go duration, at least 1s)
//	                           instead of every 15 minutes
//
// and passphrases / confirmations may be piped on stdin. COFFER_HOME (data
// directory) is honoured by every build; a test-hook build refuses to run
// unless COFFER_HOME is under the system temp directory (testHookHomeGuard,
// audit C-05). Test-hook binaries are built only by the testhooks-cross
// target, as dist-testhooks/coffer-TESTHOOKS-<os>-<arch>.

package main

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"coffer/internal/crypto/sym"
	"coffer/internal/hw"
	"coffer/internal/hw/platform"
	"coffer/internal/hw/soft"
	"coffer/internal/vault"
)

func init() {
	Version += "+testhooks"
	pipedSecrets = true
	if os.Getenv("COFFER_TEST_LOCK_KDF") == "min" {
		lockKDF = vault.LockKDF{Memory: 8192, Time: 1, Threads: 1}
	}
	if d, err := time.ParseDuration(os.Getenv("COFFER_TEST_TEAM_SYNC")); err == nil && d >= time.Second {
		teamSyncInterval = d
	}
	preRun = func() error {
		if len(os.Args) == 2 && os.Args[1] == "version" { // touches no data directory
			return nil
		}
		return testHookHomeGuard(os.Getenv)
	}
	// Test builds only: a vault whose slot says fake-hardware opens with
	// the file-backed fake even when another backend is the default.
	hw.Register("fake-hardware", func(dir string) (hw.Backend, error) { return fileFake{dir: dir}, nil })
	release := backends
	backends = func(dir string) hw.Selection {
		var sel hw.Selection
		switch {
		case os.Getenv("COFFER_TEST_TPM_SOCKET") != "":
			sel = testTPMSelection(dir, os.Getenv("COFFER_TEST_TPM_SOCKET"))
		case os.Getenv("COFFER_TEST_PLATFORM") == "real":
			sel = release(dir)
		default:
			sel = platform.Soft(dir)
		}
		if os.Getenv("COFFER_TEST_BACKEND") == "fake" {
			sel.Backend, sel.Fallback = fileFake{dir: dir}, soft.NewNone()
		}
		if os.Getenv("COFFER_TEST_PRESENCE") == "auto" {
			sel.Presence, sel.PresenceName = soft.NewPresence(true), "auto-approve (test hook)"
		}
		return sel
	}
}

// fileFake is soft.FakeHardware made usable across processes (`coffer init`
// enrolls in the CLI process, the agent unlocks in another): its master key
// lives in <dir>/fakehw.key (0600) instead of process memory, and any handle
// is accepted. Test use only: anyone who can read the data directory can
// compute the "hardware" secret.
type fileFake struct{ dir string }

func (fileFake) Name() string          { return "fake-hardware" }
func (fileFake) Strength() hw.Strength { return hw.StrengthHardware }

func (fileFake) Enroll([]byte) ([]byte, error) {
	h := make([]byte, 16)
	_, err := rand.Read(h)
	return h, err
}

func (f fileFake) Secret(handle []byte, _ hw.Prompt) ([]byte, error) {
	m, err := f.master()
	if err != nil {
		return nil, err
	}
	return sym.Derive(m, "fake hw", handle), nil
}

func (fileFake) Delete([]byte) error { return nil }

func (f fileFake) master() ([]byte, error) {
	p := filepath.Join(f.dir, "fakehw.key")
	if m, err := os.ReadFile(p); err == nil && len(m) == 32 {
		return m, nil
	}
	m := make([]byte, 32)
	if _, err := rand.Read(m); err != nil {
		return nil, err
	}
	fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) { // created concurrently
		return os.ReadFile(p)
	}
	if err != nil {
		return nil, err
	}
	_, err = fh.Write(m)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return m, err
}
