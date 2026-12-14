package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCorruptPendingSkipped: a damaged pending file is removed at Open
// instead of stopping the server; the other pending entries load.
func TestCorruptPendingSkipped(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	good := PendingEntry{ID: [32]byte{1}, Proposer: [32]byte{2}, Entry: []byte("entry"), Created: 5}
	if err := s.PutPending(good); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "pending", strings.Repeat("02", 32)) // a well-named but damaged file
	if err := os.WriteFile(bad, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pending", "not-hex"), []byte{1}, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if ps := s.Pending(); len(ps) != 1 || ps[0].ID != good.ID {
		t.Fatalf("pending after corruption: %+v", ps)
	}
	for _, f := range []string{bad, filepath.Join(dir, "pending", "not-hex")} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("%s not removed: %v", f, err)
		}
	}
}
