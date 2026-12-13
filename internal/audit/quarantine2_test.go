package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Once QuarantineStop has moved the log, every failure still returns the
// side file's path, so the caller can report where the log went: here a
// file over the fresh-log cap is planted INSIDE QuarantineStop, right
// after its rename.
func TestQuarantineReturnsSideFileAfterMove(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	real := renameLog
	renameLog = func(o, n string) error {
		if err := real(o, n); err != nil {
			return err
		}
		bigLog(t, o, MaxFreshLog+1)
		return nil
	}
	t.Cleanup(func() { renameLog = real })
	np, err := Quarantine(p)
	if !errors.Is(err, ErrFreshLogTooLarge) {
		t.Fatalf("Quarantine = %v, want ErrFreshLogTooLarge", err)
	}
	if np == "" || !strings.HasPrefix(filepath.Base(np), "audit.log.tampered-") {
		t.Fatalf("Quarantine returned side file %q after its move", np)
	}
	if b, err := os.ReadFile(np); err != nil || string(b) != "old\n" {
		t.Fatalf("side file %s = %q, %v", np, b, err)
	}
	// A failure before the move returns no path.
	renameLog = func(string, string) error { return errors.New("rename refused") }
	if np, err := Quarantine(p); err == nil || np != "" {
		t.Fatalf("Quarantine with the rename refused = %q, %v", np, err)
	}
}
