package store

import (
	"errors"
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

// TestUpdatePending (PF3-1): a co-signature rewrites the pending entry in
// place; the rewrite survives Open, Created and Proposer are kept, and a
// missing id is ErrNotFound.
func TestUpdatePending(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	p := PendingEntry{ID: [32]byte{1}, Proposer: [32]byte{2}, Entry: []byte("one signature"), Created: 5}
	if err := s.PutPending(p); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePending(p.ID, []byte("two signatures")); err != nil {
		t.Fatal(err)
	}
	check := func(s *Store) {
		t.Helper()
		got, err := s.PendingByID(p.ID)
		if err != nil || string(got.Entry) != "two signatures" || got.Created != 5 || got.Proposer != p.Proposer {
			t.Fatalf("after update: %+v %v", got, err)
		}
	}
	check(s)
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	check(s)
	if err := s.UpdatePending([32]byte{9}, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing id: %v", err)
	}
	if err := s.DropPending(p.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePending(p.ID, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dropped id: %v", err)
	}
}
