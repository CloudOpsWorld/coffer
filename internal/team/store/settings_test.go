package store

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestSettingsPutAndReload (P6-14, P6-23): each applied setting is its
// own file; the latest of each target is served, kept across a reopen;
// targets and kinds are apart.
func TestSettingsPutAndReload(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key32(t))
	rules := [16]byte{}
	item := [16]byte{0xbe}
	if _, err := s.Setting(2, rules); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no setting yet: %v", err)
	}
	put := func(kind uint8, target [16]byte, body string, sigs ...string) {
		t.Helper()
		var bs [][]byte
		for _, x := range sigs {
			bs = append(bs, []byte(x))
		}
		if err := s.PutSetting(kind, target, []byte(body), bs); err != nil {
			t.Fatal(err)
		}
	}
	put(2, rules, "rules 1", "a", "b")
	put(2, rules, "rules 2", "c", "d")
	put(1, item, "decoy 1", "e", "f")
	put(1, [16]byte{0x01}, "decoy other", "g", "h")
	check := func(s *Store) {
		t.Helper()
		got, err := s.Setting(2, rules)
		if err != nil || string(got.Body) != "rules 2" || len(got.Sigs) != 2 || string(got.Sigs[0]) != "c" || string(got.Sigs[1]) != "d" ||
			got.Kind != 2 || got.Target != rules {
			t.Fatalf("latest rules %+v %v", got, err)
		}
		if got, err := s.Setting(1, item); err != nil || string(got.Body) != "decoy 1" {
			t.Fatalf("decoy %+v %v", got, err)
		}
		if _, err := s.Setting(2, item); !errors.Is(err, ErrNotFound) {
			t.Fatalf("another kind's target: %v", err)
		}
		l := s.Settings(1)
		if len(l) != 2 || l[0].Target != [16]byte{0x01} || l[1].Target != item {
			t.Fatalf("decoys %+v", l)
		}
		if l := s.Settings(2); len(l) != 1 || string(l[0].Body) != "rules 2" {
			t.Fatalf("rules list %+v", l)
		}
	}
	check(s)
	s.Close()
	s = open(t, dir, nil)
	defer s.Close()
	check(s)
	ns, err := names(filepath.Join(dir, "settings", "02"+hex.EncodeToString(rules[:])))
	if err != nil || !slices.Equal(ns, []string{num(0), num(1)}) {
		t.Fatalf("one file per applied setting: %v %v", ns, err)
	}
	if err := s.PutSetting(2, rules, nil, [][]byte{[]byte("a")}); err == nil {
		t.Error("an empty body stored")
	}
	if err := s.PutSetting(2, rules, []byte("x"), nil); err == nil {
		t.Error("a setting without signatures stored")
	}
}

// TestSettingsCorruptRefused: a damaged settings file stops Open (they
// are durable state, P6-23), and so does a gap in a target's files.
func TestSettingsCorruptRefused(t *testing.T) {
	for name, damage := range map[string]func(dir string){
		"damaged": func(dir string) {
			os.WriteFile(filepath.Join(dir, num(1)), []byte{1, 2, 3}, 0o600)
		},
		"gap": func(dir string) {
			os.Rename(filepath.Join(dir, num(1)), filepath.Join(dir, num(2)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, dir, key32(t))
			for _, b := range []string{"one", "two"} {
				if err := s.PutSetting(2, [16]byte{}, []byte(b), [][]byte{[]byte("s")}); err != nil {
					t.Fatal(err)
				}
			}
			s.Close()
			damage(filepath.Join(dir, "settings", "02"+hex.EncodeToString(make([]byte, 16))))
			if s, err := Open(dir); err == nil {
				s.Close()
				t.Fatal("opened")
			}
		})
	}
}
