package vault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// hwCounter is a machine counter of another kind that succeeds the soft
// counter (like the DPAPI, NV and Keychain counters of package platform).
// With provisioned set it also needs a one-time setup (like the NV index).
type hwCounter struct {
	hw.Counter
	prev        hw.Counter
	provisioned *bool // nil: no setup needed
}

func (c hwCounter) CounterKind() string  { return "test-hw" }
func (c hwCounter) Previous() hw.Counter { return c.prev }

type provCounter struct {
	hwCounter
	mu    sync.Mutex
	set   bool
	calls int
}

// InUse follows hw.ProvisionedCounter: a counter not set up is
// ErrHardwareGone, never (false, nil).
func (c *provCounter) InUse() (bool, error) {
	v, err := c.Read()
	return err == nil && v > 0, err
}

func (c *provCounter) Provision() (hw.Counter, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.set = true
	c.calls++
	return c, nil
}

func (c *provCounter) Read() (uint64, error) {
	c.mu.Lock()
	set := c.set
	c.mu.Unlock()
	if !set {
		return 0, hw.ErrHardwareGone
	}
	return c.hwCounter.Read()
}

func newHWCounter(t *testing.T, prev hw.Counter) hwCounter {
	return hwCounter{Counter: soft.NewCounter(t.TempDir()), prev: prev}
}

func headerOf(t *testing.T, path string) *header {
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

// A vault guarded by the soft counter opens under it and stays there (its
// saves too) until an explicit RebaseCounter: the next save then moves it
// onto the successor counter (header := new.Read()+1, increment); the soft
// counter is retired, and the pre-rebase file is refused.
func TestCounterRebase(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:2])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	hc := newHWCounter(t, e.ctr) // never used yet (in use = it would refuse)
	w, err := Open(e.path, pass, e.be, hc)
	if err != nil {
		t.Fatalf("Open under the successor: %v", err)
	}
	defer w.Close()
	if got := w.CounterUpgrade(); got != "test-hw" {
		t.Fatalf("CounterUpgrade = %q", got)
	}
	// Ordinary saves stay on the soft counter.
	putAll(t, w, sampleItems()[2:3])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if h := headerOf(t, e.path); h.CounterKind != "" || machineCount(t, hc) != 0 || w.CounterRebased() != "" {
		t.Fatalf("an ordinary save moved the counter: kind %q, test-hw at %d", h.CounterKind, machineCount(t, hc))
	}
	softBefore := machineCount(t, e.ctr)
	old, _ := os.ReadFile(e.path)

	if err := w.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	if err := w.RebaseCounter(); err == nil {
		t.Fatal("a second RebaseCounter was accepted")
	}
	if err := w.Save(); err != nil {
		t.Fatalf("rebasing save: %v", err)
	}
	if got := w.CounterRebased(); got != "soft → test-hw" || w.CounterUpgrade() != "" {
		t.Fatalf("CounterRebased = %q, CounterUpgrade %q", got, w.CounterUpgrade())
	}
	h := headerOf(t, e.path)
	if h.CounterKind != "test-hw" || h.Counter != 1 || machineCount(t, hc) != 1 {
		t.Fatalf("after rebase: header kind %q counter %d, machine %d; want test-hw 1 1", h.CounterKind, h.Counter, machineCount(t, hc))
	}
	if got := machineCount(t, e.ctr); got != softBefore+1 {
		t.Fatalf("soft counter %d, want retired to %d", got, softBefore+1)
	}
	putAll(t, w, sampleItems()[3:4])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if machineCount(t, hc) != 2 {
		t.Fatalf("structural save after rebase: counter %d, want 2", machineCount(t, hc))
	}
	w.Close()
	x, err := Open(e.path, pass, e.be, hc)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if x.CounterRebased() != "" || x.CounterUpgrade() != "" {
		t.Fatal("a file already under the counter reports a rebase")
	}
	x.Close()

	// The soft-era copy put back is refused: the machine moved on.
	if err := os.WriteFile(e.path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, hc); !errors.Is(err, ErrRollback) {
		t.Fatalf("soft-era copy after the rebase: %v, want ErrRollback", err)
	}
}

// A soft-guarded file is refused once the successor counter is in use; a
// file guarded by a kind this machine does not use is refused; a hardware
// file is never downgraded to the soft counter.
func TestCounterRebaseRefusals(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	v.Close()
	hc := newHWCounter(t, e.ctr)
	bump(t, hc, 1)
	if _, err := Open(e.path, pass, e.be, hc); !errors.Is(err, ErrRollback) {
		t.Fatalf("soft file with the successor in use: %v, want ErrRollback", err)
	}
	// A counter of an unrelated kind.
	other := hwCounter{Counter: soft.NewCounter(t.TempDir())} // no predecessor
	if _, err := Open(e.path, pass, e.be, other); err == nil || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("soft file under an unrelated counter: %v", err)
	}

	// Header says test-hw, the selection fell back to soft: refused (not
	// opened under the soft counter), and not as "restore".
	he := newEnv(t, soft.NewNone())
	hv, _, err := Create(filepath.Join(t.TempDir(), "hw.coffer"), pass, he.be, newHWCounter(t, he.ctr))
	if err != nil {
		t.Fatal(err)
	}
	hpath := hv.path
	hv.Close()
	_, err = Open(hpath, pass, he.be, soft.NewCounter(t.TempDir()))
	if err == nil || errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "not reachable") ||
		!strings.Contains(err.Error(), "do NOT restore") {
		t.Fatalf("hardware file under the soft fallback: %v", err)
	}
}

// A hardware counter whose data was deleted or reset (a DPAPI/Keychain
// counter reads 0 again) makes its files refuse with ErrHardwareGone.
func TestCounterResetIsGone(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	cdir := t.TempDir()
	hc := hwCounter{Counter: soft.NewCounter(cdir), prev: e.ctr}
	v, rk, err := Create(e.path, pass, e.be, hc)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	v.Close()
	if err := os.RemoveAll(cdir); err != nil {
		t.Fatal(err)
	}
	_, err = Open(e.path, pass, e.be, hwCounter{Counter: soft.NewCounter(cdir), prev: e.ctr})
	if !errors.Is(err, hw.ErrHardwareGone) || !strings.Contains(err.Error(), "coffer restore --force") {
		t.Fatalf("open with the counter data deleted: %v, want ErrHardwareGone with restore guidance", err)
	}
}

// A counter that needs a setup (an NV index) is provisioned by Create and
// by an explicit rebase, never by an open: a missing index refuses the
// files guarded by it and is not redefined; a soft file under a machine
// whose index is missing stays on the soft counter.
func TestCounterProvisioning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.coffer")
	pc := &provCounter{hwCounter: newHWCounter(t, soft.NewCounter(dir))}
	v, rk, err := Create(path, pass, soft.NewNone(), pc)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	rk.Wipe()
	v.Close()
	if pc.calls != 1 || headerOf(t, path).CounterKind != "test-hw" {
		t.Fatalf("Create: %d provisions, kind %q", pc.calls, headerOf(t, path).CounterKind)
	}
	// The index is deleted after provisioning: refused, not redefined.
	pc.set = false
	if _, err := Open(path, pass, soft.NewNone(), pc); !errors.Is(err, hw.ErrHardwareGone) ||
		!strings.Contains(err.Error(), "coffer restore --force") {
		t.Fatalf("open with the counter gone: %v, want ErrHardwareGone", err)
	}
	if pc.calls != 1 || pc.set {
		t.Fatal("an open provisioned the counter")
	}

	// Explicit rebase onto a counter not set up yet: its save sets it up.
	e := newEnv(t, soft.NewNone())
	sv, _ := e.create(t)
	sv.Close()
	pc2 := &provCounter{hwCounter: newHWCounter(t, e.ctr)}
	w, err := Open(e.path, pass, e.be, pc2)
	if err != nil {
		t.Fatalf("open with the index missing: %v", err)
	}
	defer w.Close()
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if pc2.calls != 0 || headerOf(t, e.path).CounterKind != "" {
		t.Fatal("an open or ordinary save provisioned the counter")
	}
	if err := w.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if pc2.calls != 1 || headerOf(t, e.path).CounterKind != "test-hw" {
		t.Fatalf("rebase: %d provisions, kind %q", pc2.calls, headerOf(t, e.path).CounterKind)
	}
}

// A Plan 1 vault migrates under the soft counter (its Plan 1 check) even
// when the machine has a successor counter; an explicit rebase follows.
func TestPlan1MigratesThenRebases(t *testing.T) {
	src := newEnv(t, soft.NewNone())
	sv, _ := src.create(t)
	putAll(t, sv, sampleItems()[:1])
	if err := sv.Save(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.coffer")
	writePlan1Fixture(t, sv, path, dir, sv.Generation())
	softCtr := soft.NewCounter(dir)
	hc := newHWCounter(t, softCtr)
	v, err := Open(path, pass, src.be, hc)
	if err != nil {
		t.Fatalf("open Plan 1 under the successor: %v", err)
	}
	defer v.Close()
	if !v.Migrated() || v.CounterUpgrade() != "test-hw" {
		t.Fatalf("Migrated %v, CounterUpgrade %q", v.Migrated(), v.CounterUpgrade())
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if h := headerOf(t, path); h.CounterKind != "" || h.Counter != 1 || machineCount(t, softCtr) != 1 {
		t.Fatalf("migration: header kind %q counter %d", h.CounterKind, h.Counter)
	}
	if err := v.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if h := headerOf(t, path); h.CounterKind != "test-hw" || h.Counter != 1 {
		t.Fatalf("rebase: header kind %q counter %d", h.CounterKind, h.Counter)
	}
}

type recordingNone struct {
	hw.Backend
	mu      sync.Mutex
	deleted [][]byte
}

func (r *recordingNone) Name() string { return "rec-none" }
func (r *recordingNone) Delete(h []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleted = append(r.deleted, bytes.Clone(h))
	return nil
}
func (r *recordingNone) Enroll([]byte) ([]byte, error) { return []byte("old-handle"), nil }

// PrepareDevice checks the current passphrase; ApplyDevice moves the slot,
// and the old key is deleted only after the save.
func TestDeviceChange(t *testing.T) {
	old := &recordingNone{Backend: soft.NewNone()}
	e := newEnv(t, old)
	v, _ := e.create(t)
	fake := soft.NewFakeHardware()
	if _, err := v.PrepareDevice([]byte("wrong passphrase"), fake); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if len(fake.Calls()) != 0 {
		t.Fatal("enrolled despite a wrong passphrase")
	}
	if _, err := v.PrepareDevice(pass, old); err == nil {
		t.Fatal("upgrade to the same backend accepted")
	}
	dc, err := v.PrepareDevice(pass, fake)
	if err != nil {
		t.Fatalf("PrepareDevice: %v", err)
	}
	defer dc.Discard()
	if err := v.ApplyDevice(dc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v.Protection(), "fake-hardware backend, hardware") || v.Weak() {
		t.Fatalf("after apply: %s", v.Protection())
	}
	if len(old.deleted) != 0 {
		t.Fatal("old key deleted before the save")
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if len(old.deleted) != 1 || string(old.deleted[0]) != "old-handle" {
		t.Fatalf("old key deletions: %q", old.deleted)
	}
	v.Close()
	if _, err := Open(e.path, pass, fake, e.ctr); err != nil {
		t.Fatalf("open with the new backend: %v", err)
	}
}

// famCounter is a counter family like the per-user TPM NV counter: each
// instance ("fam:N") is its own counter; Provision takes the next free one.
type famCounter struct {
	base       string
	idx        int
	prev       hw.Counter
	provisions *int
}

func (f famCounter) CounterKind() string {
	if f.idx == 0 {
		return "fam"
	}
	return fmt.Sprintf("fam:%d", f.idx)
}
func (f famCounter) Previous() hw.Counter  { return f.prev }
func (f famCounter) Strength() hw.Strength { return hw.StrengthHardware }
func (f famCounter) inst() (hw.Counter, error) {
	if f.idx == 0 {
		return nil, hw.ErrHardwareGone
	}
	d := filepath.Join(f.base, strconv.Itoa(f.idx))
	if _, err := os.Stat(d); err != nil {
		return nil, fmt.Errorf("%w: %v", hw.ErrHardwareGone, err)
	}
	return soft.NewCounter(d), nil
}
func (f famCounter) Read() (uint64, error) {
	c, err := f.inst()
	if err != nil {
		return 0, err
	}
	return c.Read()
}
func (f famCounter) Increment() (uint64, error) {
	c, err := f.inst()
	if err != nil {
		return 0, err
	}
	return c.Increment()
}
func (f famCounter) InUse() (bool, error) {
	v, err := f.Read()
	return err == nil && v > 0, err
}
func (f famCounter) Provision() (hw.Counter, error) {
	*f.provisions++
	b := famCounter{base: f.base, idx: *f.provisions, prev: f.prev, provisions: f.provisions}
	if err := os.MkdirAll(filepath.Join(f.base, strconv.Itoa(b.idx)), 0o700); err != nil {
		return nil, err
	}
	if _, err := soft.NewCounter(filepath.Join(f.base, strconv.Itoa(b.idx))).Increment(); err != nil { // written on setup
		return nil, err
	}
	return b, nil
}
func (f famCounter) Bind(kind string) (hw.Counter, bool) {
	s, ok := strings.CutPrefix(kind, "fam:")
	n, err := strconv.Atoi(s)
	if !ok || err != nil || n <= 0 {
		return nil, false
	}
	return famCounter{base: f.base, idx: n, prev: f.prev, provisions: f.provisions}, true
}

// Per-user counter instances: each new vault (another user) provisions its
// own instance, recorded in the header; an open uses the header's instance
// only, and a vanished instance is gone, not re-provisioned.
func TestCounterFamilyUsesHeaderInstance(t *testing.T) {
	base := t.TempDir()
	n := 0
	fam := func(prev hw.Counter) famCounter { return famCounter{base: base, prev: prev, provisions: &n} }
	ea, eb := newEnv(t, soft.NewNone()), newEnv(t, soft.NewNone())
	va, rk, err := Create(ea.path, pass, ea.be, fam(ea.ctr))
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	va.Close()
	vb, rk, err := Create(eb.path, pass, eb.be, fam(eb.ctr))
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	vb.Close()
	if ka, kb := headerOf(t, ea.path).CounterKind, headerOf(t, eb.path).CounterKind; ka != "fam:1" || kb != "fam:2" {
		t.Fatalf("instances %q %q, want fam:1 fam:2", ka, kb)
	}
	read := func(i int) uint64 {
		v, _ := soft.NewCounter(filepath.Join(base, strconv.Itoa(i))).Read()
		return v
	}
	b2 := read(2)
	w, err := Open(ea.path, pass, ea.be, fam(ea.ctr))
	if err != nil {
		t.Fatalf("open a: %v", err)
	}
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if read(2) != b2 || headerOf(t, ea.path).Counter != read(1) {
		t.Fatalf("vault a's save used another instance: 1=%d 2=%d (was %d)", read(1), read(2), b2)
	}
	if err := os.RemoveAll(filepath.Join(base, "1")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ea.path, pass, ea.be, fam(ea.ctr)); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("vanished instance: %v", err)
	}
	if n != 2 {
		t.Fatalf("an open provisioned: %d provisions", n)
	}
}
