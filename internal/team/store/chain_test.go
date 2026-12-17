package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/teamlog"
)

func chainRec(i int) []byte {
	return chain.Record{
		Kind: chain.KindVersion, Time: int64(1000 + i), Actor: [32]byte{byte(i)},
		Scope: "ops", V: uint64(i), Body: bytes.Repeat([]byte{byte(i)}, 10+i),
	}.Marshal()
}

func TestChainAppendReload(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	var recs [][]byte
	for i := 0; i < 3; i++ {
		rec := chainRec(i)
		got, err := s.AppendChain(rec)
		if err != nil || got != uint64(i) {
			t.Fatalf("append %d: %d %v", i, got, err)
		}
		recs = append(recs, rec)
	}
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	if n := s.ChainLen(); n != 3 {
		t.Fatalf("ChainLen %d", n)
	}
	leaves := s.ChainLeaves()
	for i, want := range recs {
		got, err := s.ChainRecord(uint64(i))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("record %d: %v", i, err)
		}
		if leaves[i] != chain.LeafHash(want) {
			t.Fatalf("leaf %d", i)
		}
	}
	if len(leaves) != 3 {
		t.Fatalf("%d leaves", len(leaves))
	}
	if _, err := s.ChainRecord(3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("past the end: %v", err)
	}
	// ChainLeaves is a copy.
	leaves[0] = [32]byte{}
	if s.ChainLeaves()[0] == ([32]byte{}) {
		t.Fatal("ChainLeaves shares the store's slice")
	}
	// A record that does not decode is refused and leaves no file.
	if _, err := s.AppendChain([]byte("not a record")); err == nil {
		t.Fatal("bad record appended")
	}
	if s.ChainLen() != 3 {
		t.Fatalf("ChainLen %d after a refused append", s.ChainLen())
	}
}

func TestChainAtomic(t *testing.T) {
	for _, point := range []string{pointTemp, pointSync, pointRename} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, dir, nil)
			if _, err := s.AppendChain(chainRec(0)); err != nil {
				t.Fatal(err)
			}
			testHook = func(p string, f *os.File, tmp string) error {
				if p != point {
					return nil
				}
				if p == pointTemp {
					if err := f.Truncate(7); err != nil {
						t.Error(err)
					}
				}
				return errCrash
			}
			_, err := s.AppendChain(chainRec(1))
			testHook = nil
			if !errors.Is(err, errCrash) {
				t.Fatalf("hook not reached: %v", err)
			}
			s.Close()

			s = open(t, dir, nil)
			defer s.Close()
			want := uint64(1)
			if point == pointRename {
				want = 2
			}
			if n := s.ChainLen(); n != want {
				t.Fatalf("ChainLen %d, want %d", n, want)
			}
			for i := uint64(0); i < want; i++ {
				got, err := s.ChainRecord(i)
				if err != nil || !bytes.Equal(got, chainRec(int(i))) {
					t.Fatalf("record %d differs: %v", i, err)
				}
			}
		})
	}
}

func TestChainCorruptRefused(t *testing.T) {
	for name, mutate := range map[string]func(dir string) error{
		"does not decode": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "chain", num(1)), []byte("garbage"), 0o600)
		},
		"trailing byte": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "chain", num(1)), append(chainRec(1), 0), 0o600)
		},
		"gap": func(dir string) error {
			return os.Rename(filepath.Join(dir, "chain", num(1)), filepath.Join(dir, "chain", num(5)))
		},
		"stray file": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "chain", "stray"), nil, 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, dir, nil)
			for i := 0; i < 3; i++ {
				if _, err := s.AppendChain(chainRec(i)); err != nil {
					t.Fatal(err)
				}
			}
			s.Close()
			if err := mutate(dir); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(dir); !errors.Is(err, ErrCorrupt) {
				if err == nil {
					s.Close()
				}
				t.Fatalf("Open: %v", err)
			}
		})
	}
}

// TestChainHeadMismatchRefused (F12): a record covered by the stored head's
// chain reference that is rewritten with another valid record, or a chain
// shorter than the reference, fails Open with ErrCorrupt; a record past the
// reference's size is not checked against it.
func TestChainHeadMismatchRefused(t *testing.T) {
	setup := func(t *testing.T) string {
		dir := t.TempDir()
		s := open(t, dir, nil)
		var leaves [][32]byte
		for i := 0; i < 3; i++ {
			if _, err := s.AppendChain(chainRec(i)); err != nil {
				t.Fatal(err)
			}
			leaves = append(leaves, chain.LeafHash(chainRec(i)))
		}
		h := teamlog.TreeHead{TeamID: testTeam, Size: 1, Time: 9,
			Chains: []chain.Ref{{Shard: [32]byte{1}, Size: 2, Root: merkle.Root(leaves[:2])}}}
		if err := s.PutHead(teamlog.CoSigned{Head: h}); err != nil {
			t.Fatal(err)
		}
		s.Close()
		return dir
	}
	rewrite := func(dir string, i uint64, rec []byte) {
		if err := os.WriteFile(filepath.Join(dir, "chain", num(i)), rec, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("intact", func(t *testing.T) {
		open(t, setup(t), nil).Close()
	})
	t.Run("covered record rewritten", func(t *testing.T) {
		dir := setup(t)
		rewrite(dir, 1, chainRec(9)) // still decodes
		if s, err := Open(dir); !errors.Is(err, ErrCorrupt) {
			if err == nil {
				s.Close()
			}
			t.Fatalf("Open: %v", err)
		}
	})
	t.Run("chain shorter than the head", func(t *testing.T) {
		dir := setup(t)
		for _, i := range []uint64{2, 1} {
			if err := os.Remove(filepath.Join(dir, "chain", num(i))); err != nil {
				t.Fatal(err)
			}
		}
		if s, err := Open(dir); !errors.Is(err, ErrCorrupt) {
			if err == nil {
				s.Close()
			}
			t.Fatalf("Open: %v", err)
		}
	})
	t.Run("record past the head", func(t *testing.T) {
		dir := setup(t)
		rewrite(dir, 2, chainRec(9))
		open(t, dir, nil).Close()
	})
}
