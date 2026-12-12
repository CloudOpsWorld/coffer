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

// famState is one user's counter family on one machine, like the per-user
// TPM NV index: at most one instance ("fam:N"), found or created by
// Provision and then reused.
type famState struct {
	base       string
	mine       int // the user's instance (0: none yet)
	provisions int
}

// famCounter is the family (idx 0: "this user's instance") or a bound
// instance.
type famCounter struct {
	st   *famState
	idx  int
	prev hw.Counter
}

func (f famCounter) CounterKind() string {
	if f.idx == 0 {
		return "fam"
	}
	return fmt.Sprintf("fam:%d", f.idx)
}
func (f famCounter) Previous() hw.Counter  { return f.prev }
func (f famCounter) Strength() hw.Strength { return hw.StrengthHardware }
func (f famCounter) dir(i int) string      { return filepath.Join(f.st.base, strconv.Itoa(i)) }
func (f famCounter) inst() (hw.Counter, error) {
	i := f.idx
	if i == 0 {
		i = f.st.mine
	}
	if i == 0 {
		return nil, fmt.Errorf("%w: no instance for this user yet", hw.ErrHardwareGone)
	}
	if _, err := os.Stat(f.dir(i)); err != nil {
		return nil, fmt.Errorf("%w: %v", hw.ErrHardwareGone, err)
	}
	return soft.NewCounter(f.dir(i)), nil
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
	if f.st.mine == 0 {
		f.st.provisions++
		f.st.mine = f.st.provisions
		if err := os.MkdirAll(f.dir(f.st.mine), 0o700); err != nil {
			return nil, err
		}
		if _, err := soft.NewCounter(f.dir(f.st.mine)).Increment(); err != nil { // written on setup
			return nil, err
		}
	}
	return famCounter{st: f.st, idx: f.st.mine, prev: f.prev}, nil
}
func (f famCounter) Bind(kind string) (hw.Counter, bool) {
	s, ok := strings.CutPrefix(kind, "fam:")
	n, err := strconv.Atoi(s)
	if !ok || err != nil || n <= 0 {
		return nil, false
	}
	return famCounter{st: f.st, idx: n, prev: f.prev}, true
}

// The user's one instance: created by the first new vault and reused by
// the next (create twice: one instance); an open uses the header's
// instance; a vanished instance is gone and not re-created.
func TestCounterFamilyReusesInstance(t *testing.T) {
	st := &famState{base: t.TempDir()}
	ea, eb := newEnv(t, soft.NewNone()), newEnv(t, soft.NewNone())
	fa := famCounter{st: st, prev: ea.ctr}
	va, rk, err := Create(ea.path, pass, ea.be, fa)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	va.Close()
	vb, rk, err := Create(eb.path, pass, eb.be, famCounter{st: st, prev: eb.ctr})
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	vb.Close()
	if ka, kb := headerOf(t, ea.path).CounterKind, headerOf(t, eb.path).CounterKind; ka != "fam:1" || kb != "fam:1" ||
		st.provisions != 1 {
		t.Fatalf("instances %q %q, %d provisions; want fam:1 twice, 1", ka, kb, st.provisions)
	}
	// vb's create stepped the shared counter past va's header (R20: one
	// counter per user): open b, whose header is current.
	w, err := Open(eb.path, pass, eb.be, famCounter{st: st, prev: eb.ctr})
	if err != nil {
		t.Fatalf("open b: %v", err)
	}
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if err := os.RemoveAll(filepath.Join(st.base, "1")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(eb.path, pass, eb.be, famCounter{st: st, prev: eb.ctr}); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("vanished instance: %v", err)
	}
	if st.provisions != 1 {
		t.Fatalf("an open re-created the instance: %d provisions", st.provisions)
	}
}

// Once the user has an instance, a vault file still on the soft counter is
// a downgrade (an older copy): refused, with the restore remedy. Without
// one, it opens under the soft counter and the explicit upgrade creates
// the instance.
func TestCounterFamilySoftFile(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	sv, _ := e.create(t)
	sv.Close()

	st := &famState{base: t.TempDir()}
	w, err := Open(e.path, pass, e.be, famCounter{st: st, prev: e.ctr})
	if err != nil {
		t.Fatalf("soft file, no instance yet: %v", err)
	}
	if w.CounterUpgrade() == "" {
		t.Fatal("no counter upgrade offered")
	}
	old, _ := os.ReadFile(e.path)
	if err := w.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if k := headerOf(t, e.path).CounterKind; k != "fam:1" || st.provisions != 1 {
		t.Fatalf("upgrade: kind %q, %d provisions", k, st.provisions)
	}

	// The soft-era copy is back, and the soft counter rolled back too:
	// still refused, because the user's instance exists.
	if err := os.WriteFile(e.path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.dir, "counter2.json")); err != nil {
		t.Fatal(err)
	}
	softCtr := soft.NewCounter(e.dir)
	for range headerOf(t, e.path).Counter {
		if _, err := softCtr.Increment(); err != nil {
			t.Fatal(err)
		}
	}
	_, err = Open(e.path, pass, e.be, famCounter{st: st, prev: softCtr})
	if !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("soft-era copy with the user's instance present: %v", err)
	}
}

// dpapiCounter behaves like platform's machineCounter around the DPAPI or
// Keychain counter: set up by Provision's first increment, and not set up
// (ErrHardwareGone) at 0.
type dpapiCounter struct {
	hw.Counter
	prev hw.Counter
}

func (d dpapiCounter) CounterKind() string  { return "dpapi-test" }
func (d dpapiCounter) Previous() hw.Counter { return d.prev }
func (d dpapiCounter) InUse() (bool, error) {
	v, err := d.Read()
	if err == nil && v == 0 {
		return false, hw.ErrHardwareGone
	}
	return err == nil, err
}
func (d dpapiCounter) Provision() (hw.Counter, error) {
	if v, err := d.Read(); err != nil || v > 0 {
		return d, err
	}
	_, err := d.Increment()
	return d, err
}

// Ruling T11 I2: the counter store exists before the first vault write, so
// a crash between that write and its increment is caught up on the next
// open, not reported as a lost counter.
func TestCounterFirstWriteCrashCatchesUp(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	cdir := t.TempDir()
	dc := dpapiCounter{Counter: soft.NewCounter(cdir), prev: e.ctr}
	v, rk, err := Create(e.path, pass, e.be, dc)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	v.Close()
	h := headerOf(t, e.path)
	if h.Counter != 2 || machineCount(t, dc) != 2 {
		t.Fatalf("header %d, counter %d; want 2 2 (set up at 1, then the create's step)", h.Counter, machineCount(t, dc))
	}
	// Simulate the crash: the counter one step behind the file.
	if err := os.WriteFile(filepath.Join(cdir, "counter2.json"), []byte(`{"value":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Open(e.path, pass, e.be, dc)
	if err != nil {
		t.Fatalf("reopen after the crash: %v", err)
	}
	w.Close()
	if machineCount(t, dc) != 2 {
		t.Fatalf("not caught up: %d", machineCount(t, dc))
	}
	// A store deleted afterwards is gone.
	if err := os.Remove(filepath.Join(cdir, "counter2.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, dc); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("deleted store: %v", err)
	}
}

// flakyCounter fails Increment while fail is set.
type flakyCounter struct {
	hw.Counter
	fail *bool
}

func (f flakyCounter) Increment() (uint64, error) {
	if *f.fail {
		return 0, errors.New("test: increment failed")
	}
	return f.Counter.Increment()
}

// The soft counter's retirement after a rebase is checked and retried by
// later saves until it succeeds.
func TestCounterRetirementRetried(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	v.Close()
	fail := true
	prev := flakyCounter{Counter: e.ctr, fail: &fail}
	hc := newHWCounter(t, prev)
	w, err := Open(e.path, pass, e.be, hc)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	before := machineCount(t, e.ctr)
	if err := w.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	if err := w.Save(); err != nil {
		t.Fatalf("rebasing save: %v", err)
	}
	if w.RetireError() == nil || machineCount(t, e.ctr) != before {
		t.Fatal("a failed retirement was not reported")
	}
	fail = false
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if w.RetireError() != nil || machineCount(t, e.ctr) != before+1 {
		t.Fatalf("retirement not retried: %v, soft at %d", w.RetireError(), machineCount(t, e.ctr))
	}
}
