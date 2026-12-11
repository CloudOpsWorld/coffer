package vault

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"coffer/internal/crypto/recovery"
	"coffer/internal/hw/soft"
)

func fileSlots(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := InspectFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return fi.SlotTypes
}

func transferKey(t *testing.T) *recovery.Key {
	t.Helper()
	tk, err := recovery.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tk.Wipe)
	return tk
}

func TestAddTransferSlotValidates(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	tk := transferKey(t)
	if err := v.AddTransferSlot(tk.KEM().Public()[:100], time.Now().Add(time.Minute)); err == nil {
		t.Error("short public key accepted")
	}
	if err := v.AddTransferSlot(tk.KEM().Public(), time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := fileSlots(t, e.path); !slices.Equal(got, []string{"device", "recovery", "transfer"}) {
		t.Fatalf("slots = %v", got)
	}
	v.RemoveTransferSlots()
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := fileSlots(t, e.path); !slices.Equal(got, []string{"device", "recovery"}) {
		t.Fatalf("slots after RemoveTransferSlots = %v", got)
	}
}

// An expired transfer slot is dropped by the old machine's next Save, so it
// cannot be forgotten in the file.
func TestExpiredTransferSlotPrunedOnSave(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	tk := transferKey(t)
	exp := time.Now().Add(15 * time.Minute)
	if err := v.AddTransferSlot(tk.KEM().Public(), exp); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := fileSlots(t, e.path); !slices.Contains(got, "transfer") {
		t.Fatalf("unexpired slot not saved: %v", got)
	}
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return exp.Add(time.Minute) }
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if got := fileSlots(t, e.path); slices.Contains(got, "transfer") {
		t.Fatalf("expired transfer slot kept: %v", got)
	}
}

func TestSaveNewWritesElsewhere(t *testing.T) {
	src := newEnv(t, soft.NewFakeHardware())
	v, _ := src.create(t)
	putAll(t, v, sampleItems()[:2])
	tk := transferKey(t)
	if err := v.AddTransferSlot(tk.KEM().Public(), time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	gen := v.Generation()
	srcBytes, _ := os.ReadFile(src.path)

	// The "new machine": its own dir, counter and backend.
	dst := newEnv(t, soft.NewFakeHardware())
	w, err := OpenWithKEM(src.path, tk.KEM(), dst.ctr)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.EnrollDevice(pass, dst.be); err != nil {
		t.Fatal(err)
	}
	w.RemoveTransferSlots()

	// Refuses an existing destination, touching nothing.
	if err := os.WriteFile(dst.path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.SaveNew(dst.path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("SaveNew over existing file: %v", err)
	}
	os.Remove(dst.path)

	if err := w.SaveNew(dst.path); err != nil {
		t.Fatalf("SaveNew: %v", err)
	}
	if w.Path() != dst.path || w.Generation() != gen+1 {
		t.Errorf("path %s gen %d", w.Path(), w.Generation())
	}
	if got := fileSlots(t, dst.path); !slices.Equal(got, []string{"device", "recovery"}) {
		t.Errorf("new file slots = %v", got)
	}
	if b, _ := os.ReadFile(src.path); string(b) != string(srcBytes) {
		t.Error("source file modified")
	}
	// Later Saves go to the new path.
	putAll(t, w, sampleItems()[2:3])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	x, err := Open(dst.path, pass, dst.be, dst.ctr)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	checkAllSecrets(t, x, sampleItems()[:3])
	if _, err := os.Stat(filepath.Join(dst.dir, "vault.coffer.lock")); err != nil {
		t.Errorf("lock file: %v", err)
	}
}

// A failed SaveNew (counter cannot advance) leaves no file behind and the
// device key enrolled for it is deleted on Close.
func TestSaveNewCounterFailureCleansUp(t *testing.T) {
	src := newEnv(t, soft.NewNone())
	v, _ := src.create(t)
	tk := transferKey(t)
	if err := v.AddTransferSlot(tk.KEM().Public(), time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dest := filepath.Join(dir, "vault.coffer")
	fh := soft.NewFakeHardware()
	w, err := OpenWithKEM(src.path, tk.KEM(), lenientThenFailing{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.EnrollDevice(pass, fh); err != nil {
		t.Fatal(err)
	}
	if err := w.SaveNew(dest); err == nil {
		t.Fatal("SaveNew succeeded with a failing counter")
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dest left behind: %v", err)
	}
	w.Close()
	if countCalls(fh.Calls(), "Delete") != 1 {
		t.Errorf("enrolled handle not deleted: %v", fh.Calls())
	}
}

// lenientThenFailing reads 0 and accepts the catch-up Advance done while
// opening (to the file's generation) but refuses any further one.
type lenientThenFailing struct{}

func (lenientThenFailing) Read([]byte) (uint64, error) { return 0, nil }
func (lenientThenFailing) Advance(_ []byte, to uint64) error {
	if to <= 2 {
		return nil
	}
	return errors.New("counter store unavailable")
}

// A vault whose RECOVERY slot is wrapped to the transfer key opens with
// OpenWithKEM but never with OpenWithTransferKey.
func TestOpenWithTransferKeyIgnoresRecoverySlot(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	tk := transferKey(t)
	pub := tk.KEM().Public()
	rs, err := newKEMSlot(slotRecovery, v.hdr.VaultID, pub, v.vdk, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range v.hdr.Slots {
		if v.hdr.Slots[i].Type == slotRecovery {
			v.hdr.Slots[i] = rs
		}
	}
	v.hdr.RecoveryPub = pub
	v.dirty = true
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWithKEM(e.path, tk.KEM(), e.ctr)
	if err != nil {
		t.Fatalf("OpenWithKEM via recovery slot: %v", err)
	}
	w.Close()
	if _, err := OpenWithTransferKey(e.path, tk.KEM(), e.ctr, nil); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("OpenWithTransferKey via recovery slot: %v", err)
	}
	// With a real transfer slot it opens.
	if err := v.AddTransferSlot(pub, time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	x, err := OpenWithTransferKey(e.path, tk.KEM(), e.ctr, nil)
	if err != nil {
		t.Fatalf("OpenWithTransferKey via transfer slot: %v", err)
	}
	x.Close()
}

// A failing verify (wrong vault) leaves this machine's counter untouched.
func TestOpenWithTransferKeyVerifiesBeforeCounter(t *testing.T) {
	src := newEnv(t, soft.NewNone())
	v, _ := src.create(t)
	tk := transferKey(t)
	if err := v.AddTransferSlot(tk.KEM().Public(), time.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	dst := newEnv(t, soft.NewNone())
	boom := errors.New("not the approved vault")
	var seen []byte
	if _, err := OpenWithTransferKey(src.path, tk.KEM(), dst.ctr, func(w *Vault) error {
		seen = w.BackupSigningPublic()
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("verify error not returned: %v", err)
	}
	if !bytes.Equal(seen, v.BackupSigningPublic()) {
		t.Error("verify did not see the opened vault")
	}
	if c, _ := dst.ctr.Read(v.hdr.VaultID); c != 0 {
		t.Fatalf("counter advanced to %d before verification passed", c)
	}
	w, err := OpenWithTransferKey(src.path, tk.KEM(), dst.ctr, func(*Vault) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if c, _ := dst.ctr.Read(v.hdr.VaultID); c != v.Generation() {
		t.Fatalf("counter %d after a verified open, want %d", c, v.Generation())
	}
}

func TestStartNewLog(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.SetLogHead(7, bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := v.Rekey(); err != nil { // leaves a previous log key behind
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if n := len(v.LogKeys()); n != 2 {
		t.Fatalf("setup: %d log keys", n)
	}
	before := v.LogKey()
	seq, mac, err := v.StartNewLog()
	if err != nil {
		t.Fatal(err)
	}
	if seq != 7 || !bytes.Equal(mac, bytes.Repeat([]byte{9}, 32)) {
		t.Errorf("old head = %d %x", seq, mac)
	}
	if v.PrevLogKey() != nil {
		t.Error("previous log key kept")
	}
	if bytes.Equal(v.LogKey(), before) {
		t.Error("log key not replaced")
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	w := e.open(t, pass)
	if n := len(w.LogKeys()); n != 1 {
		t.Errorf("LogKeys after StartNewLog+Save: %d, want 1", n)
	}
	if s, m := w.LogHead(); s != 0 || m != nil {
		t.Errorf("LogHead = %d %x, want 0, nil", s, m)
	}
	if !bytes.Equal(w.LogKey(), v.LogKey()) {
		t.Error("new log key not persisted")
	}
}
