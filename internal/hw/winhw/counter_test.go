//go:build windows

package winhw

// The DPAPI counter tests use the real CryptProtectData/CryptUnprotectData
// of the current user. DPAPI (CRYPTPROTECT_UI_FORBIDDEN) raises no prompt
// and touches no TPM or other hardware, so they run in plain go test
// (ruling R18: the Windows counter is the DPAPI file, not a TBS NV index,
// so the brief's realhw TestRealCounter does not apply).

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/hw"
)

// counterMagic is the plaintext prefix of a store written before store
// ids (storectr format v1: magic, value), still read and migrated.
const counterMagic = "coffer-ctr-v1\x00"

func TestCounterIncrementPersist(t *testing.T) {
	dir := t.TempDir()
	c, err := NewCounter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := c.Read(); err != nil || v != 0 {
		t.Fatalf("initial Read = %d, %v; want 0", v, err)
	}
	for want := uint64(1); want <= 3; want++ {
		got, err := c.Increment()
		if err != nil || got != want {
			t.Fatalf("Increment = %d, %v; want %d", got, err, want)
		}
		if v, err := c.Read(); err != nil || v != want {
			t.Fatalf("Read after Increment = %d, %v; want %d", v, err, want)
		}
	}
	// Persisted across instances.
	c2, err := NewCounter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := c2.Read(); err != nil || v != 3 {
		t.Fatalf("persisted Read = %d, %v; want 3", v, err)
	}
	// The file is a DPAPI blob, not the plaintext value.
	b, err := os.ReadFile(filepath.Join(dir, counterFileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("coffer-ctr-v")) {
		t.Fatal("counter2.dpapi holds the plaintext magic; not DPAPI-protected")
	}
	// No temp files left behind (atomic write).
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != counterFileName {
		t.Fatalf("data dir holds %v, want only %s", ents, counterFileName)
	}
}

func TestCounterStrength(t *testing.T) {
	c, err := NewCounter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.Strength() != hw.StrengthSoftware {
		t.Fatalf("Strength = %v, want software (R18: DPAPI file)", c.Strength())
	}
}

func TestNewCounterRejectsBadDir(t *testing.T) {
	for _, d := range []string{"", "relative\\dir"} {
		if _, err := NewCounter(d); err == nil {
			t.Errorf("NewCounter(%q) succeeded", d)
		}
	}
}

// A tampered or unreadable counter file is refused by both Read and
// Increment, never read as 0, and Increment does not overwrite it.
func TestCounterTamperedFileRefused(t *testing.T) {
	good := func(t *testing.T, dir string) []byte {
		c, err := NewCounter(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Increment(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, counterFileName))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	plain := func(v uint64) []byte {
		return binary.BigEndian.AppendUint64([]byte(counterMagic), v)
	}
	mustProtect := func(t *testing.T, p, entropy []byte) []byte {
		b, err := dpapiProtect(p, entropy)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		name string
		file func(t *testing.T, dir string) []byte
	}{
		{"flipped byte", func(t *testing.T, dir string) []byte {
			b := good(t, dir)
			b[len(b)/2] ^= 0x01
			return b
		}},
		{"flipped last byte", func(t *testing.T, dir string) []byte {
			b := good(t, dir)
			b[len(b)-1] ^= 0x80
			return b
		}},
		{"truncated", func(t *testing.T, dir string) []byte {
			b := good(t, dir)
			return b[:len(b)-8]
		}},
		{"empty", func(*testing.T, string) []byte { return []byte{} }},
		{"garbage", func(*testing.T, string) []byte { return []byte("not a dpapi blob at all") }},
		{"wrong entropy", func(t *testing.T, _ string) []byte {
			return mustProtect(t, plain(5), []byte("coffer counter v0"))
		}},
		{"no entropy", func(t *testing.T, _ string) []byte {
			return mustProtect(t, plain(5), nil)
		}},
		{"short plaintext", func(t *testing.T, _ string) []byte {
			return mustProtect(t, plain(5)[:len(counterMagic)+4], []byte(counterEntropy))
		}},
		{"long plaintext", func(t *testing.T, _ string) []byte {
			return mustProtect(t, append(plain(5), 0), []byte(counterEntropy))
		}},
		{"wrong magic", func(t *testing.T, _ string) []byte {
			p := plain(5)
			p[0] ^= 0xFF
			return mustProtect(t, p, []byte(counterEntropy))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bad := tc.file(t, dir)
			path := filepath.Join(dir, counterFileName)
			if err := os.WriteFile(path, bad, 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := NewCounter(dir)
			if err != nil {
				t.Fatal(err)
			}
			if v, err := c.Read(); err == nil {
				t.Fatalf("Read of a tampered file = %d, nil error", v)
			} else if !errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "coffer restore --force") {
				// T9 ruling: DPAPI key loss maps to the restore guidance.
				t.Fatalf("Read of a tampered file: %v, want hw.ErrHardwareGone with restore guidance", err)
			}
			if v, err := c.Increment(); err == nil {
				t.Fatalf("Increment over a tampered file = %d, nil error", v)
			}
			if b, _ := os.ReadFile(path); !bytes.Equal(b, bad) {
				t.Fatal("Increment rewrote the tampered file")
			}
		})
	}
	// A correctly formed blob with the right entropy is accepted (the
	// cases above fail for the reason they name, not for their framing).
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, counterFileName),
		mustProtect(t, plain(41), []byte(counterEntropy)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewCounter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := c.Read(); err != nil || v != 41 {
		t.Fatalf("Read of a well-formed blob = %d, %v; want 41", v, err)
	}
	if v, err := c.Increment(); err != nil || v != 42 {
		t.Fatalf("Increment = %d, %v; want 42", v, err)
	}
}

func TestCounterExhausted(t *testing.T) {
	dir := t.TempDir()
	b, err := dpapiProtect(binary.BigEndian.AppendUint64([]byte(counterMagic), ^uint64(0)), []byte(counterEntropy))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, counterFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := NewCounter(dir)
	if _, err := c.Increment(); err == nil {
		t.Fatal("Increment past 2^64-1 succeeded")
	}
}

// Plan 1 vaults on Windows used the soft per-vault counter.json, so the
// DPAPI counter reads it (read only) for migration.
func TestCounterReadsPlan1Legacy(t *testing.T) {
	dir := t.TempDir()
	id := []byte("0123456789abcdef")
	legacy := []byte(`{"` + hex.EncodeToString(id) + `":7}`)
	lp := filepath.Join(dir, "counter.json")
	if err := os.WriteFile(lp, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewCounter(dir)
	if err != nil {
		t.Fatal(err)
	}
	lc, ok := c.(hw.LegacyCounter)
	if !ok {
		t.Fatal("DPAPI counter does not implement hw.LegacyCounter")
	}
	if v, err := lc.ReadLegacy(id); err != nil || v != 7 {
		t.Fatalf("ReadLegacy = %d, %v; want 7", v, err)
	}
	if v, err := lc.ReadLegacy([]byte("other")); err != nil || v != 0 {
		t.Fatalf("ReadLegacy(other) = %d, %v; want 0", v, err)
	}
	if v, _ := c.Read(); v != 0 {
		t.Fatalf("machine counter = %d, want 0 (legacy is separate)", v)
	}
	if _, err := c.Increment(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(lp); string(b) != string(legacy) {
		t.Fatalf("counter.json changed: %s", b)
	}
}

// Audit E-10: creating the store (Get found none) never replaces a store
// another coffer process created in the meantime; the second creator
// fails and the first store, and its id, stay.
func TestCounterCreateIsExclusive(t *testing.T) {
	dir := t.TempDir()
	st := dpapiStore{path: filepath.Join(dir, counterFileName)}
	if err := st.Put([]byte("first"), false); err != nil {
		t.Fatal(err)
	}
	if err := st.Put([]byte("second"), false); err == nil {
		t.Fatal("a second create replaced the store")
	}
	got, found, err := st.Get()
	if err != nil || !found || string(got) != "first" {
		t.Fatalf("store after a racing create: %q, %v, %v", got, found, err)
	}
	// An update of an existing store still replaces it.
	if err := st.Put([]byte("third"), true); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.Get(); string(got) != "third" {
		t.Fatalf("update: %q", got)
	}
	// No temporary file is left behind by the refused create.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("directory holds %d entries, want 1", len(ents))
	}
}
