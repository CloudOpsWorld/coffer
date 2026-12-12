package vault

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/hw/storectr"
)

// testStore is a storectr.Store in memory: bad makes it unreadable (as a
// DPAPI blob whose key is lost), failPut makes the next writes fail.
type testStore struct {
	mu      sync.Mutex
	data    []byte
	found   bool
	bad     bool
	failPut int
	failGet int // the next reads fail transiently (not "unreadable")
	aside   int
	puts    int
}

func (s *testStore) Get() ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bad {
		return nil, false, &storectr.UnreadableError{Family: "dpapi", Why: "its DPAPI key is lost (test)"}
	}
	if s.failGet > 0 {
		s.failGet--
		return nil, false, errors.New("device not ready (test)")
	}
	return append([]byte(nil), s.data...), s.found, nil
}

func (s *testStore) Put(d []byte, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPut > 0 {
		s.failPut--
		return errors.New("disk full (test)")
	}
	s.puts++
	s.data, s.found = append([]byte(nil), d...), true
	return nil
}

func (s *testStore) MoveAside() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aside++
	s.data, s.found, s.bad = nil, false, false
	return "counter2.dpapi.unreadable-test", nil
}

// storeCounter is a storectr family that succeeds the soft counter (as
// package platform wraps the DPAPI counter).
type storeCounter struct {
	*storectr.Counter
	prev hw.Counter
}

func (c storeCounter) Previous() hw.Counter { return c.prev }

func (c storeCounter) Bind(kind string) (hw.Counter, bool) {
	b, ok := c.Counter.Bind(kind)
	if !ok {
		return nil, false
	}
	return storeCounter{Counter: b.(*storectr.Counter), prev: c.prev}, true
}

func (c storeCounter) Provision() (hw.Counter, error) {
	p, err := c.Counter.Provision()
	if err != nil {
		return nil, err
	}
	return storeCounter{Counter: p.(*storectr.Counter), prev: c.prev}, nil
}

func v1Store(v uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte("coffer-ctr-v1\x00"), v)
}

// C1: when the counter store cannot be read, open refuses with the
// restore guidance; `restore --force` with the recovery key moves the
// store aside, starts a new one and succeeds; afterwards every copy
// guarded by the old store is refused, both one that names the old
// store's id and one from before store ids (whose counter would line up
// with the new store's small value).
func TestUnreadableCounterStoreRestore(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, rk := e.create(t) // soft counter at 1, header counter 1
	st := &testStore{data: v1Store(1), found: true}
	fam := storeCounter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), prev: e.ctr}
	// A vault guarded by a store from before store ids (bare kind).
	bare, _ := fam.Bind("dpapi")
	v.mu.Lock()
	v.ctr = bare
	v.mu.Unlock()
	putAll(t, v, sampleItems()[:1])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if h := headerOf(t, e.path); h.CounterKind != "dpapi" || h.Counter != 2 {
		t.Fatalf("bare save: kind %q counter %d; want dpapi 2", h.CounterKind, h.Counter)
	}
	bareCopy, _ := os.ReadFile(e.path)
	v.Close()
	// It opens under the machine's (now id-carrying, legacy) store.
	w, err := Open(e.path, pass, e.be, fam)
	if err != nil {
		t.Fatalf("open a bare-kind file: %v", err)
	}
	putAll(t, w, sampleItems()[1:2])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if h := headerOf(t, e.path); !strings.HasPrefix(h.CounterKind, "dpapi:") || h.Counter != 3 {
		t.Fatalf("save after migration: kind %q counter %d", h.CounterKind, h.Counter)
	}
	oldKind := headerOf(t, e.path).CounterKind
	idCopy, _ := os.ReadFile(e.path)
	snap, err := w.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	st.bad = true
	if _, err := Open(e.path, pass, e.be, fam); !errors.Is(err, hw.ErrHardwareGone) ||
		!strings.Contains(err.Error(), "restore --force") {
		t.Fatalf("open with the store unreadable: %v, want ErrHardwareGone with the restore guidance", err)
	}
	// A plain restore never replaces the store.
	if _, err := Restore(snap.Data, rk, e.path+".new", pass, e.be, fam); !errors.Is(err, hw.ErrHardwareGone) || st.aside != 0 {
		t.Fatalf("non-force restore: %v (moved aside %d), want a refusal that touches nothing", err, st.aside)
	}
	r, err := RestoreForce(snap.Data, rk, e.path, pass, e.be, fam)
	if err != nil {
		t.Fatalf("restore --force over an unreadable store: %v", err)
	}
	if st.aside != 1 || r.CounterReplaced() == "" {
		t.Fatalf("store moved aside %d times, CounterReplaced %q", st.aside, r.CounterReplaced())
	}
	newKind := headerOf(t, e.path).CounterKind
	if newKind == oldKind || !strings.HasPrefix(newKind, "dpapi:") || headerOf(t, e.path).Counter != 2 {
		t.Fatalf("restored kind %q (old %q), counter %d; want a new store at 2", newKind, oldKind, headerOf(t, e.path).Counter)
	}
	r.Close()
	if x, err := Open(e.path, pass, e.be, fam); err != nil {
		t.Fatalf("open the restored vault: %v", err)
	} else {
		x.Close()
	}
	for name, b := range map[string][]byte{"old store id": idCopy, "before store ids": bareCopy} {
		if err := os.WriteFile(e.path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Open(e.path, pass, e.be, fam)
		if !errors.Is(err, ErrRollback) || !errors.Is(err, hw.ErrCounterReplaced) {
			t.Errorf("%s copy: %v, want a rollback refusal naming the replaced store", name, err)
		}
	}
}

// I2: Create and restore enroll the device key before they set up the
// counter, so a cancelled enrollment sets up nothing.
func TestCancelledEnrollSetsUpNoCounter(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	st := &testStore{}
	fam := storeCounter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), prev: e.ctr}
	if _, _, err := Create(e.path, pass, denyBackend{}, fam); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("Create with a cancelled enrollment: %v", err)
	}
	if st.found {
		t.Fatal("a cancelled Create set up the counter")
	}
	// A soft vault on this machine, then a forced restore whose
	// enrollment is cancelled: the soft vault still opens.
	v, rk := e.create(t)
	snap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if _, err := RestoreForce(snap.Data, rk, e.path, pass, denyBackend{}, fam); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("restore with a cancelled enrollment: %v", err)
	}
	if st.found {
		t.Fatal("a cancelled restore set up the counter")
	}
	x, err := Open(e.path, pass, e.be, fam)
	if err != nil {
		t.Fatalf("the vault after a cancelled restore: %v", err)
	}
	x.Close()
}

// denyBackend is a device backend whose enrollment prompt is cancelled.
type denyBackend struct{}

func (denyBackend) Name() string                             { return "deny" }
func (denyBackend) Strength() hw.Strength                    { return hw.StrengthHardware }
func (denyBackend) Enroll([]byte) ([]byte, error)            { return nil, hw.ErrDenied }
func (denyBackend) Secret([]byte, hw.Prompt) ([]byte, error) { return nil, hw.ErrDenied }
func (denyBackend) Delete([]byte) error                      { return nil }

// I2: a counter rebase (`coffer device upgrade`) that fails at any step
// after it started leaves a vault that opens, and a retry completes it.
func TestInterruptedRebaseStaysOpenable(t *testing.T) {
	steps := []struct {
		name string
		// fail arranges one failure; the rebasing Save must then fail.
		fail func(st *testStore, v *Vault)
	}{
		// The counter cannot be set up (its first write fails): nothing is
		// recorded, nothing set up.
		{"provision", func(st *testStore, _ *Vault) { st.failPut = 1 }},
		// The counter is set up, then the rebasing write fails.
		{"write", func(st *testStore, v *Vault) {
			v.afterMove = func() error { return errors.New("disk full (test)") }
		}},
		// Everything written, the increment fails (a crash after the
		// write): the next open catches up.
		{"increment", func(st *testStore, v *Vault) {
			v.afterMove = func() error { st.failPut = 1; return nil }
		}},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			e := newEnv(t, soft.NewNone())
			v, _ := e.create(t)
			putAll(t, v, sampleItems()[:2])
			if err := v.Save(); err != nil {
				t.Fatal(err)
			}
			v.Close()
			st := &testStore{}
			fam := storeCounter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), prev: e.ctr}
			w, err := Open(e.path, pass, e.be, fam)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.RebaseCounter(); err != nil {
				t.Fatal(err)
			}
			step.fail(st, w)
			err = w.Save()
			w.afterMove = nil
			if step.name != "increment" && err == nil {
				t.Fatal("the failing rebase save succeeded")
			}
			gen := w.Generation()
			w.AbortRebase()
			w.Close() // the agent discards or locks: reopen from disk

			x, err := Open(e.path, pass, e.be, fam)
			if err != nil {
				t.Fatalf("open after a rebase that failed at %s: %v", step.name, err)
			}
			if len(x.Items()) != 2 {
				t.Fatalf("items after reopen: %d", len(x.Items()))
			}
			if step.name != "increment" {
				wantPending := "dpapi"
				if step.name == "provision" {
					wantPending = ""
				}
				if x.CounterMovePending() != wantPending || x.CounterUpgrade() == "" || gen == 0 {
					t.Fatalf("pending %q, upgrade %q", x.CounterMovePending(), x.CounterUpgrade())
				}
				// Ordinary saves keep the record.
				putAll(t, x, sampleItems()[2:3])
				if err := x.Save(); err != nil {
					t.Fatal(err)
				}
				pre, _ := os.ReadFile(e.path)
				// Retry: completes the move.
				if err := x.RebaseCounter(); err != nil {
					t.Fatal(err)
				}
				if err := x.Save(); err != nil {
					t.Fatalf("retried rebase: %v", err)
				}
				if h := headerOf(t, e.path); !strings.HasPrefix(h.CounterKind, "dpapi:") || h.CounterMove != "" {
					t.Fatalf("after the retry: kind %q move %q", h.CounterKind, h.CounterMove)
				}
				x.Close()
				// The marked soft copy from before the completed move is an
				// older copy now: refused.
				done, _ := os.ReadFile(e.path)
				if err := os.WriteFile(e.path, pre, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := Open(e.path, pass, e.be, fam); !errors.Is(err, ErrRollback) {
					t.Fatalf("marked copy after the completed move: %v, want ErrRollback", err)
				}
				os.WriteFile(e.path, done, 0o600)
			} else {
				x.Close()
			}
			y, err := Open(e.path, pass, e.be, fam)
			if err != nil {
				t.Fatal(err)
			}
			y.Close()
		})
	}
}

// A transient read error while checking whether the new counter is in use
// stops the move before anything is set up or moved aside (a read error
// is never taken for "not in use").
func TestRebaseInUseErrorTouchesNothing(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	st := &testStore{}
	fam := storeCounter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), prev: e.ctr}
	w, err := Open(e.path, pass, e.be, fam)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	st.failGet = 1
	if err := w.Save(); err == nil || !strings.Contains(err.Error(), "read counter") {
		t.Fatalf("save with a failing counter read: %v", err)
	}
	if st.puts != 0 || st.aside != 0 || headerOf(t, e.path).CounterMove != "" {
		t.Fatalf("puts %d, moved aside %d, record %q: want nothing touched", st.puts, st.aside, headerOf(t, e.path).CounterMove)
	}
}

// I2: the exact record ("<kind>@<value>") is accepted only while the new
// counter is still at that value, even with the soft counter put back
// (soft counter files are same-user writable): after the move completed,
// a copy of the file taken between the record and the move is refused.
func TestMoveRecordRefusedAfterCompletedMove(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	v.Close()
	st := &testStore{}
	fam := storeCounter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), prev: e.ctr}
	w, err := Open(e.path, pass, e.be, fam)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.RebaseCounter(); err != nil {
		t.Fatal(err)
	}
	var marked []byte
	var softAt uint64
	w.afterMove = func() error {
		marked, _ = os.ReadFile(e.path)
		softAt = machineCount(t, e.ctr)
		return nil
	}
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if h := parseHeader(t, marked); !strings.Contains(h.CounterMove, "@") || h.CounterKind != "" {
		t.Fatalf("record before the move: %q (kind %q)", h.CounterMove, h.CounterKind)
	}
	// The new counter advances further.
	putAll(t, w, sampleItems()[:1])
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if machineCount(t, fam) < 3 {
		t.Fatalf("new counter at %d, want advanced past the move", machineCount(t, fam))
	}
	// Put the soft counter back to the marked copy's value and the copy
	// in place: the new counter has moved past the recorded value.
	if err := os.WriteFile(e.path, marked, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.dir+"/counter2.json", []byte(`{"value":`+itoa(softAt)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, fam); !errors.Is(err, ErrRollback) {
		t.Fatalf("marked copy after the completed move: %v, want ErrRollback", err)
	}
}

func parseHeader(t *testing.T, b []byte) *header {
	t.Helper()
	h, _, _, err := parseFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func itoa(v uint64) string { return strconv.FormatUint(v, 10) }
