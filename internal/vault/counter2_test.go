package vault

// Counter v2 (ruling R20): one machine counter, advanced by exactly one at
// structural saves; audit-only saves (SetLogHead) do not move it.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/store"
)

func machineCount(t *testing.T, c hw.Counter) uint64 {
	t.Helper()
	n, err := c.Read()
	if err != nil {
		t.Fatalf("counter Read: %v", err)
	}
	return n
}

func fileHeader(t *testing.T, path string) *header {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h, _, _, err := parseFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// bump increments c n times (another vault's or an earlier history on the
// machine), so tests do not pass because two counters coincide.
func bump(t *testing.T, c hw.Counter, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := c.Increment(); err != nil {
			t.Fatal(err)
		}
	}
}

// expectStep checks that the machine counter and the file's header counter
// are both want.
func expectStep(t *testing.T, e *env, want uint64, what string) {
	t.Helper()
	if c := machineCount(t, e.ctr); c != want {
		t.Fatalf("%s: machine counter = %d, want %d", what, c, want)
	}
	if h := fileHeader(t, e.path); h.Counter != want {
		t.Fatalf("%s: header counter = %d, want %d", what, h.Counter, want)
	}
}

func TestStructuralSaveIncrements(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	bump(t, e.ctr, 3)
	v, _ := e.create(t)
	expectStep(t, e, 4, "Create")

	steps := []struct {
		name string
		do   func() error
	}{
		{"Put", func() error { it := sampleItems()[0]; return v.Put(it, sampleValues(it)) }},
		{"Delete", func() error { return v.Delete(v.Items()[0].ID) }},
		{"ChangePassphrase", func() error { return v.ChangePassphrase(pass) }},
		{"EnrollDevice", func() error { return v.EnrollDevice(pass, e.be) }},
		{"RotateRecovery", func() error {
			rk, err := v.RotateRecovery()
			if err == nil {
				rk.Wipe()
			}
			return err
		}},
		{"Rekey", v.Rekey},
		{"StartNewLog", func() error { _, _, err := v.StartNewLog(); return err }},
		{"AddTransferSlot", func() error {
			return v.AddTransferSlot(transferKey(t).KEM().Public(), time.Now().Add(15*time.Minute))
		}},
		{"RemoveTransferSlots", func() error { v.RemoveTransferSlots(); return nil }},
	}
	want := uint64(4)
	for _, s := range steps {
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if err := v.Save(); err != nil {
			t.Fatalf("%s: Save: %v", s.name, err)
		}
		want++
		expectStep(t, e, want, s.name)
	}
	// Several changes plus an audit anchor in one Save: exactly one step.
	putAll(t, v, sampleItems()[1:4])
	if err := v.SetLogHead(9, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	want++
	expectStep(t, e, want, "batched Save")
	v.Close()
	w := e.open(t, pass)
	if n := len(w.Items()); n != 3 {
		t.Fatalf("items after reopen = %d, want 3", n)
	}
	expectStep(t, e, want, "reopen")
}

func TestAuditSaveDoesNotIncrement(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:1])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	expectStep(t, e, 2, "Put")
	gen := v.Generation()
	for i := uint64(1); i <= 3; i++ {
		if err := v.SetLogHead(i, bytes.Repeat([]byte{byte(i)}, 32)); err != nil {
			t.Fatal(err)
		}
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
		expectStep(t, e, 2, "SetLogHead")
	}
	// A Save with nothing changed does not step either.
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	expectStep(t, e, 2, "clean Save")
	if g := v.Generation(); g != gen+4 {
		t.Fatalf("generation = %d, want %d (display generation still counts every save)", g, gen+4)
	}
	v.Close()
	w := e.open(t, pass)
	if s, _ := w.LogHead(); s != 3 {
		t.Fatalf("log head after reopen = %d, want 3", s)
	}
	expectStep(t, e, 2, "reopen")
}

// crashCounter simulates a crash between the vault write and the counter
// increment: Increment fails without incrementing.
type crashCounter struct{ hw.Counter }

func (crashCounter) Increment() (uint64, error) { return 0, errors.New("simulated crash") }

func TestCounterCrashCatchUp(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	bump(t, e.ctr, 5)
	v, _ := e.create(t)
	v.Close()
	older, _ := os.ReadFile(e.path)
	c := machineCount(t, e.ctr) // 6

	w, err := Open(e.path, pass, e.be, crashCounter{e.ctr})
	if err != nil {
		t.Fatal(err)
	}
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err == nil {
		t.Fatal("Save succeeded although Increment failed")
	}
	w.Close()
	if h := fileHeader(t, e.path); h.Counter != c+1 {
		t.Fatalf("file counter = %d, want %d (written before the increment)", h.Counter, c+1)
	}
	if got := machineCount(t, e.ctr); got != c {
		t.Fatalf("machine counter = %d, want %d (increment skipped)", got, c)
	}
	x := e.open(t, pass)
	if n := len(x.Items()); n != 1 {
		t.Fatalf("items = %d, want 1", n)
	}
	expectStep(t, e, c+1, "catch-up open")
	x.Close()
	// The copy from before the crash is now refused.
	if err := os.WriteFile(e.path, older, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrRollback) {
		t.Fatalf("older copy after catch-up: %v, want ErrRollback", err)
	}
}

// The catch-up increment at open runs under store.Lock on the vault path:
// a held lock makes the open fail without touching the counter (two
// openers can never both increment).
func TestCounterCatchUpTakesLock(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	v.Close()
	w, err := Open(e.path, pass, e.be, crashCounter{e.ctr})
	if err != nil {
		t.Fatal(err)
	}
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err == nil {
		t.Fatal("Save succeeded although Increment failed")
	}
	w.Close()
	c := machineCount(t, e.ctr) // file is at c+1
	unlock, err := store.Lock(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, store.ErrBusy) {
		unlock()
		t.Fatalf("catch-up open under a held lock: %v, want store.ErrBusy", err)
	}
	if got := machineCount(t, e.ctr); got != c {
		unlock()
		t.Fatalf("counter moved to %d under a held lock", got)
	}
	unlock()
	x := e.open(t, pass)
	x.Close()
	expectStep(t, e, c+1, "catch-up after the lock is released")
	// Already caught up: a second open neither increments nor needs to.
	e.open(t, pass).Close()
	expectStep(t, e, c+1, "second open")
}

// A Save whose increment failed leaves v ahead of the counter by one; the
// next Save catches the counter up first instead of refusing.
func TestSaveAfterFailedIncrement(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	v.Close()
	w, err := Open(e.path, pass, e.be, crashCounter{e.ctr})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err == nil {
		t.Fatal("Save succeeded although Increment failed")
	}
	w.ctr = e.ctr // the counter works again
	putAll(t, w, sampleItems()[1:2])
	if err := w.Save(); err != nil {
		t.Fatalf("Save after a failed increment: %v", err)
	}
	expectStep(t, e, 3, "Save after catch-up")
}

func TestOlderCopyRefused(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.SetLogHead(1, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	older, _ := os.ReadFile(e.path)
	putAll(t, v, sampleItems()[:1])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.WriteFile(e.path, older, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(e.path, pass, e.be, e.ctr)
	if !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), "restore --force") {
		t.Fatalf("older copy: %v, want ErrRollback with the restore hint", err)
	}
	if !strings.Contains(err.Error(), "counter 1") || !strings.Contains(err.Error(), "counter 2") {
		t.Fatalf("refusal does not name both counter values: %v", err)
	}
}

func TestTwoStepsBehindRefused(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, rk := e.create(t)
	older, _ := os.ReadFile(e.path)
	for i := 0; i < 2; i++ {
		putAll(t, v, sampleItems()[i:i+1])
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
	}
	v.Close()
	if err := os.WriteFile(e.path, older, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrRollback) {
		t.Fatalf("two steps behind: %v, want ErrRollback", err)
	}
	if _, err := OpenWithRecovery(e.path, rk, e.ctr); !errors.Is(err, ErrRollback) {
		t.Fatalf("two steps behind via recovery: %v, want ErrRollback", err)
	}
	// Two steps ahead (the counter was reset or the file comes from another
	// machine's history) is refused too: no jumps.
	fresh := soft.NewCounter(t.TempDir())
	cur := newEnv(t, soft.NewNone())
	w, _ := cur.create(t)
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := Open(cur.path, pass, cur.be, fresh); !errors.Is(err, ErrRollback) {
		t.Fatalf("file two steps ahead: %v, want ErrRollback", err)
	}
	if c := machineCount(t, fresh); c != 0 {
		t.Fatalf("refused open moved the counter to %d", c)
	}
}

// plan1Header is the vault header exactly as Plan 1 wrote it: no counter.
type plan1Header struct {
	VaultID       []byte   `json:"vault_id"`
	Generation    uint64   `json:"generation"`
	KDF           kdfJSON  `json:"kdf"`
	Slots         []slot   `json:"slots"`
	RecoveryPub   []byte   `json:"recovery_pub"`
	BackupSignPub []byte   `json:"backup_sign_pub"`
	LogHead       *logHead `json:"log_head,omitempty"`
}

// writePlan1Fixture rewrites v's saved state as a Plan 1 file at path (the
// Plan 1 header, body re-sealed with it as AAD) and writes the Plan 1
// per-vault counter.json {"<hex id>": legacy} into dir.
func writePlan1Fixture(t *testing.T, v *Vault, path, dir string, legacy uint64) {
	t.Helper()
	v.mu.Lock()
	h := v.hdr
	hb, err := json.Marshal(plan1Header{h.VaultID, h.Generation, h.KDF, h.Slots, h.RecoveryPub, h.BackupSignPub, h.LogHead})
	if err == nil {
		var data []byte
		data, err = v.encodeHeaderBytes(hb, h.VaultID, h.Generation)
		if err == nil {
			err = os.WriteFile(path, data, 0o600)
		}
	}
	v.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(hb, []byte(`"counter"`)) {
		t.Fatalf("fixture header has a counter: %s", hb)
	}
	ctr, _ := json.Marshal(map[string]uint64{hex.EncodeToString(h.VaultID): legacy})
	if err := os.WriteFile(filepath.Join(dir, "counter.json"), ctr, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rawHeader(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, hb, _, err := parseFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return hb
}

func TestMigratePlan1Vault(t *testing.T) {
	// Build the vault's content, then hand it to a "Plan 1 machine": a data
	// directory with only the Plan 1 counter.json and a Plan 1 header.
	src := newEnv(t, soft.NewFakeHardware())
	sv, _ := src.create(t)
	putAll(t, sv, sampleItems()[:3])
	if err := sv.SetLogHead(4, bytes.Repeat([]byte{4}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := sv.Save(); err != nil {
		t.Fatal(err)
	}
	gen := sv.Generation()
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.coffer")
	writePlan1Fixture(t, sv, path, dir, gen)
	plan1, _ := os.ReadFile(path)
	e := &env{dir: dir, path: path, be: src.be, ctr: soft.NewCounter(dir)}

	v := e.open(t, pass)
	if !v.Migrated() {
		t.Fatal("Migrated() = false for a Plan 1 header")
	}
	if n := len(v.Items()); n != 3 {
		t.Fatalf("items = %d, want 3", n)
	}
	if c := machineCount(t, e.ctr); c != 0 {
		t.Fatalf("open wrote the counter: %d", c)
	}
	// The next save, even an audit-only one, writes the counter (one step).
	if err := v.SetLogHead(5, bytes.Repeat([]byte{5}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	expectStep(t, e, 1, "migration save")
	if !bytes.Contains(rawHeader(t, path), []byte(`"counter":1`)) {
		t.Fatalf("migrated header: %s", rawHeader(t, path))
	}
	if !v.Migrated() {
		t.Fatal("Migrated() must stay true for the session (audit Method)")
	}
	// Later audit-only saves are audit-only again.
	if err := v.SetLogHead(6, bytes.Repeat([]byte{6}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	expectStep(t, e, 1, "audit save after migration")
	v.Close()
	w := e.open(t, pass)
	if w.Migrated() {
		t.Fatal("Migrated() = true for a v2 header")
	}
	w.Close()
	// The Plan 1 file put back after migration is refused, although the
	// Plan 1 counter.json still accepts it.
	if err := os.WriteFile(path, plan1, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, pass, e.be, e.ctr); !errors.Is(err, ErrRollback) {
		t.Fatalf("Plan 1 copy after migration: %v, want ErrRollback", err)
	}
}

func TestMigratePlan1VaultRollbackRefused(t *testing.T) {
	src := newEnv(t, soft.NewNone())
	sv, _ := src.create(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.coffer")
	// The Plan 1 counter saw a later generation than this file's.
	writePlan1Fixture(t, sv, path, dir, sv.Generation()+1)
	if _, err := Open(path, pass, src.be, soft.NewCounter(dir)); !errors.Is(err, ErrRollback) {
		t.Fatalf("Plan 1 rollback: %v, want ErrRollback", err)
	}
	// A counter that cannot read the Plan 1 counter fails closed.
	writePlan1Fixture(t, sv, path, dir, sv.Generation())
	if _, err := Open(path, pass, src.be, noLegacy{soft.NewCounter(dir)}); err == nil {
		t.Fatal("Plan 1 header opened without a Plan 1 counter to check it")
	}
}

// noLegacy hides the soft counter's hw.LegacyCounter.
type noLegacy struct{ c hw.Counter }

func (n noLegacy) Read() (uint64, error)      { return n.c.Read() }
func (n noLegacy) Increment() (uint64, error) { return n.c.Increment() }
func (n noLegacy) Strength() hw.Strength      { return n.c.Strength() }

func TestRestoreNoJump(t *testing.T) {
	src := newEnv(t, soft.NewNone())
	bump(t, src.ctr, 7)
	v, rk := src.create(t)
	putAll(t, v, sampleItems()[:2])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	snap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	srcCounter := fileHeader(t, src.path).Counter // 9
	for _, pre := range []int{2, 20} {            // machine counter below and above the backup's
		m := newEnv(t, soft.NewFakeHardware())
		bump(t, m.ctr, pre)
		r, err := Restore(snap.Data, rk, m.path, pass, m.be, m.ctr)
		if err != nil {
			t.Fatalf("Restore (counter %d, backup %d): %v", pre, srcCounter, err)
		}
		r.Close()
		expectStep(t, m, uint64(pre)+1, "Restore")
		if g := fileHeader(t, m.path).Generation; g != snap.Generation+1 {
			t.Fatalf("restored generation = %d, want %d", g, snap.Generation+1)
		}
		w := m.open(t, pass)
		if n := len(w.Items()); n != 2 {
			t.Fatalf("restored items = %d", n)
		}
		w.Close()
		// Non-force restore over an existing file: ErrVaultKnownHere (also
		// fs.ErrExist); nothing changes.
		before, _ := os.ReadFile(m.path)
		if _, err := Restore(snap.Data, rk, m.path, pass, m.be, m.ctr); !errors.Is(err, ErrVaultKnownHere) || !errors.Is(err, fs.ErrExist) {
			t.Fatalf("Restore over a file: %v, want ErrVaultKnownHere", err)
		}
		if after, _ := os.ReadFile(m.path); !bytes.Equal(before, after) {
			t.Fatal("refused Restore changed the file")
		}
		expectStep(t, m, uint64(pre)+1, "refused Restore")
		// Force: one more step, no jump.
		f, err := RestoreForce(snap.Data, rk, m.path, pass, m.be, m.ctr)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		expectStep(t, m, uint64(pre)+2, "RestoreForce")
		m.open(t, pass).Close()
	}
}

func TestEnrollCompleteNoJump(t *testing.T) {
	for _, pre := range []int{0, 2, 30} { // new machine below, near and above the source
		src := newEnv(t, soft.NewNone())
		bump(t, src.ctr, 10)
		v, _ := src.create(t)
		tk := transferKey(t)
		if err := v.AddTransferSlot(tk.KEM().Public(), time.Now().Add(15*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
		xfer := filepath.Join(t.TempDir(), "transfer.coffer")
		b, err := v.ExportForTransfer()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(xfer, b, 0o600); err != nil {
			t.Fatal(err)
		}
		dst := newEnv(t, soft.NewFakeHardware())
		bump(t, dst.ctr, pre)
		w, err := OpenWithTransferKey(xfer, tk.KEM(), dst.ctr, nil)
		if err != nil {
			t.Fatalf("OpenWithTransferKey (dst counter %d, file counter 12): %v", pre, err)
		}
		if c := machineCount(t, dst.ctr); c != uint64(pre) {
			t.Fatalf("transfer open moved the counter: %d, want %d", c, pre)
		}
		if err := w.EnrollDevice(pass, dst.be); err != nil {
			t.Fatal(err)
		}
		w.RemoveTransferSlots()
		if _, _, err := w.StartNewLog(); err != nil {
			t.Fatal(err)
		}
		if err := w.SaveNew(dst.path); err != nil {
			t.Fatal(err)
		}
		w.Close()
		expectStep(t, dst, uint64(pre)+1, "SaveNew")
		dst.open(t, pass).Close()
		// The source machine's counter is unaffected.
		if c := machineCount(t, src.ctr); c != 12 {
			t.Fatalf("source counter = %d, want 12", c)
		}
	}
}

func TestDiscardFreshAfterV2(t *testing.T) {
	fh := soft.NewFakeHardware()
	e := newEnv(t, fh)
	bump(t, e.ctr, 4)
	v, rk := e.create(t)
	rk.Wipe()
	expectStep(t, e, 5, "Create")
	if err := v.Discard(); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if _, err := os.Stat(e.path); !os.IsNotExist(err) {
		t.Fatalf("vault file still there: %v", err)
	}
	// The counter never goes back; a new vault takes the next step.
	if c := machineCount(t, e.ctr); c != 5 {
		t.Fatalf("counter after Discard = %d, want 5", c)
	}
	w, _ := e.create(t)
	expectStep(t, e, 6, "Create after Discard")
	w.Close()
	e.open(t, pass).Close()
	// A saved (structural or audit-only) vault is no longer discardable.
	x := e.open(t, pass)
	if err := x.SetLogHead(1, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := x.Save(); err != nil {
		t.Fatal(err)
	}
	if err := x.Discard(); !errors.Is(err, ErrNotFresh) {
		t.Fatalf("Discard of an opened vault: %v, want ErrNotFresh", err)
	}
}
