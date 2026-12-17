package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"coffer/internal/team/chain"
)

// TestFlagsAddReload: AddFlags writes one file per batch; Flags returns
// each flag once (a repeat merged, with its latest time), in order, and
// the same after a reopen; a flag that does not encode is refused before
// anything is written.
func TestFlagsAddReload(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	a := chain.Flag{Item: [16]byte{2}, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: [32]byte{5}, Time: 100}
	b := chain.Flag{Item: [16]byte{1}, V: 3, Scope: "ops", Reason: chain.FlagGroupGrant, Member: [32]byte{5}, Time: 100}
	c := chain.Flag{Item: [16]byte{1}, V: 1, Scope: "db", Reason: chain.FlagAdminK1, Member: [32]byte{6}, Time: 100}
	if err := s.AddFlags([]chain.Flag{a, b}); err != nil {
		t.Fatal(err)
	}
	a2 := a
	a2.Time = 200 // the same flag, later
	if err := s.AddFlags([]chain.Flag{c, a2}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddFlags(nil); err != nil {
		t.Fatal(err)
	}
	bad := a
	bad.Reason = 9
	if err := s.AddFlags([]chain.Flag{b, bad}); err == nil {
		t.Fatal("a flag with an unknown reason was stored")
	}
	want := []chain.Flag{c, b, a2} // by scope, item, version, member, reason
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}
	if ns, _ := names(filepath.Join(dir, "flags")); len(ns) != 2 {
		t.Fatalf("%d flags files, want one per batch (2)", len(ns))
	}
	got := s.Flags()
	got[0].V = 99 // a copy
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if got := s.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after reopen: %+v, want %+v", got, want)
	}
	if err := s.AddFlags([]chain.Flag{a}); err != nil {
		t.Fatal(err)
	}
	if ns, _ := names(filepath.Join(dir, "flags")); len(ns) != 3 {
		t.Fatalf("%d flags files after reopen and a batch, want 3 (no file overwritten)", len(ns))
	}
	// A flags file that does not decode is corrupt: Open refuses.
	s.Close()
	if err := os.WriteFile(filepath.Join(dir, "flags", num(3)), []byte{0, 0, 0, 1, 9}, 0o600); err != nil {
		t.Fatal(err)
	}
	if s2, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		if s2 != nil {
			s2.Close()
		}
		t.Fatalf("a corrupt flags file: %v, want ErrCorrupt", err)
	}
	if err := os.Remove(filepath.Join(dir, "flags", num(3))); err != nil {
		t.Fatal(err)
	}
	open(t, dir, nil).Close()
}

// TestCompleteGrantsNeverDropped (P6-16): a complete grant's releases stay
// readable whatever happens to the grant: revoked, its group's keys
// dropped (the group or its scope deleted), or a drop attempted (refused,
// ErrComplete); a pending grant is still dropped.
func TestCompleteGrantsNeverDropped(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	id := groupGrant(t, s, 1, 0, true)
	pending := groupGrant(t, s, 2, 0, false)
	now := time.Unix(1_800_000_000, 0)
	if err := s.RecordRelease(id, [32]byte{5}, 1, now); err != nil {
		t.Fatal(err)
	}
	want := []Release{{Member: [32]byte{5}, V: 1, Time: now.Unix()}}
	check := func(when string) {
		t.Helper()
		if rs, err := s.Releases(id); err != nil || !reflect.DeepEqual(rs, want) {
			t.Fatalf("%s: releases %+v %v, want %+v", when, rs, err, want)
		}
	}
	if _, err := s.Revoke(id); err != nil {
		t.Fatal(err)
	}
	check("revoked")
	if err := s.DropGroup(testGroup); err != nil {
		t.Fatal(err)
	}
	check("group dropped")
	if err := s.DropGrant(id); !errors.Is(err, ErrComplete) {
		t.Fatalf("drop of a complete grant: %v, want ErrComplete", err)
	}
	check("drop refused")
	if err := s.DropGrant(pending); err != nil {
		t.Fatalf("drop of a pending grant: %v", err)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	check("reopened")
}
