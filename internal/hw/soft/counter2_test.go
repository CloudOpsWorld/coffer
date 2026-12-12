package soft_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

func TestCounter2IncrementPersist(t *testing.T) {
	dir := t.TempDir()
	c := soft.NewCounter(dir)
	if v, err := c.Read(); err != nil || v != 0 {
		t.Fatalf("initial Read = %d, %v; want 0", v, err)
	}
	for want := uint64(1); want <= 3; want++ {
		got, err := c.Increment()
		if err != nil || got != want {
			t.Fatalf("Increment = %d, %v; want %d", got, err, want)
		}
	}
	if c.Strength() != hw.StrengthSoftware {
		t.Fatalf("Strength = %v, want software", c.Strength())
	}
	// Persisted in counter2.json as {"value": N}, across instances.
	b, err := os.ReadFile(filepath.Join(dir, "counter2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Value uint64 }
	if err := json.Unmarshal(b, &f); err != nil || f.Value != 3 {
		t.Fatalf("counter2.json = %s (%v)", b, err)
	}
	if v, _ := soft.NewCounter(dir).Read(); v != 3 {
		t.Fatalf("persisted Read = %d, want 3", v)
	}
	// No temp files left behind (atomic write).
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("data dir holds %d entries, want only counter2.json", len(ents))
	}
}

func TestCounter2CorruptRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "counter2.json"), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := soft.NewCounter(dir)
	if _, err := c.Read(); err == nil {
		t.Fatal("Read of a corrupt counter2.json succeeded")
	}
	if _, err := c.Increment(); err == nil {
		t.Fatal("Increment over a corrupt counter2.json succeeded")
	}
}

// The Plan 1 per-vault counter.json is read for migration only: never
// written, and independent of the machine counter.
func TestCounter2ReadsPlan1Legacy(t *testing.T) {
	dir := t.TempDir()
	id := []byte("0123456789abcdef")
	legacy := []byte(`{"` + hex.EncodeToString(id) + `":7}`)
	lp := filepath.Join(dir, "counter.json")
	if err := os.WriteFile(lp, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	c := soft.NewCounter(dir)
	lc, ok := c.(hw.LegacyCounter)
	if !ok {
		t.Fatal("soft counter does not implement hw.LegacyCounter")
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
