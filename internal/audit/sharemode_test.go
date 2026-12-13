package audit

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/store"
)

// A reader's open handle never makes a rename (Quarantine, the CLI's
// move-aside) or a truncation (torn-write recovery, rollback) of the log
// fail: on Windows the handle shares delete access. The reader keeps the
// file it opened.
func TestOpenRegularAllowsRenameAndTruncate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(p, []byte("line one\nline two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenRegular(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Truncate(p, 9); err != nil {
		t.Fatalf("truncate with a reader open: %v", err)
	}
	np := p + ".tampered-x"
	if err := store.Rename(p, np); err != nil {
		t.Fatalf("rename with a reader open: %v", err)
	}
	b, err := io.ReadAll(f)
	if err != nil || string(b) != "line one\n" {
		t.Fatalf("reader after rename: %q, %v", b, err)
	}
	// A new log can be started at the path while the old handle is open.
	if l, err := Open(p, nil); err != nil {
		t.Fatalf("Open after rename: %v", err)
	} else {
		l.Close()
	}
}

// OpenRegular refuses a directory and a missing file as before.
func TestOpenRegularRefusesDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenRegular(dir); err == nil {
		t.Fatal("directory opened")
	}
	if _, err := OpenRegular(filepath.Join(dir, "nope")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}
