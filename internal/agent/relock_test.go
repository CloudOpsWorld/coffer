package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
	"coffer/internal/ipc/ipctest"
	"coffer/internal/store"
	"coffer/internal/vault"
)

func waitLocked(t *testing.T, c *Client) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		st, err := c.Status()
		if err != nil {
			t.Fatal(err)
		}
		if !st.Unlocked {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the vault was not locked")
		}
	}
}

// waitClosed waits, without a request, until a lock event has closed the
// vault. A request (Status) holds s.mu briefly: one that overlapped the
// event made lockAll find s.mu busy and wipe at once with an unkeyed
// entry (correct, but not the keyed one these tests check). Once the
// vault is closed, the lock has taken s.mu, so waitLocked is safe.
func waitClosed(t *testing.T, e *env) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); e.srv.installed.Load() != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the vault was not closed")
		}
	}
}

// An OS lock event (screen lock, sleep) locks the vault with a keyed lock
// event naming it; other strings are ignored. A source that closes while
// the agent runs fails closed (final-review I1): the vault is locked with
// a keyed "lock-events-lost" entry, and status and later unlock entries
// say lock events are not watched any more.
func TestRelockOnEvent(t *testing.T) {
	ev := make(chan string, 4)
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) { s.Events = ev })
	c := e.client(t)
	for _, which := range []string{hw.EventScreenLock, hw.EventSleep} {
		if _, err := c.Unlock(pass); err != nil {
			t.Fatal(err)
		}
		ev <- "something-else"
		ev <- which
		waitClosed(t, e)
		waitLocked(t, c)
		lk, ok := lastOfKind(e.events(t), audit.KindLock)
		if !ok || lk.Method != which || !lk.Keyed {
			t.Fatalf("lock event for %q: %+v", which, lk)
		}
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	close(ev)
	waitClosed(t, e)
	waitLocked(t, c)
	lk, ok := lastOfKind(e.events(t), audit.KindLock)
	if !ok || lk.Method != "lock-events-lost" || !lk.Keyed {
		t.Fatalf("lock entry after the event source closed: %+v", lk)
	}
	st, err := c.Status()
	if err != nil || !strings.Contains(strings.Join(st.Notes, "|"), "lock events: not watched any more") {
		t.Fatalf("status after the event source closed: %+v, %v", st, err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if ue, _ := lastOfKind(e.events(t), audit.KindUnlock); !strings.Contains(ue.Method, "lock events: not watched any more") {
		t.Fatalf("unlock entry %q does not record the lost lock events", ue.Method)
	}
}

// A lock-event source that closes while the vault is locked records an
// unkeyed entry (nothing to lock).
func TestEventsLostWhileLocked(t *testing.T) {
	ev := make(chan string)
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) { s.Events = ev })
	c := e.client(t)
	close(ev)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(e.logPath); err != nil {
			if time.Now().After(deadline) {
				t.Fatal("no audit log written for the lost lock events")
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if lk, ok := lastOfKind(e.events(t), audit.KindLock); ok {
			if lk.Method != "lock-events-lost (vault already locked)" || lk.Keyed {
				t.Fatalf("entry %+v", lk)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no entry for the lost lock events")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st, _ := c.Status(); st.Unlocked || len(st.Notes) != 1 {
		t.Fatalf("status %+v", st)
	}
}

// fakeOSPresence is an OS presence: it does not implement NeedsTerminal.
type fakeOSPresence struct{}

func (fakeOSPresence) Confirm(context.Context, hw.Prompt) error { return nil }

// With an OS presence (Windows Hello, LocalAuthentication, fprintd/PIN), a
// client may auto-start a detached agent again (Plan 1's terminal prompt
// forbade it).
func TestAutoSpawnWithOSPresence(t *testing.T) {
	if hw.NeedsTerminal(fakeOSPresence{}) {
		t.Fatal("an OS presence must not need a terminal")
	}
	t.Setenv("COFFER_HOME", ipctest.Dir(t)) // the socket goes in it: short (sun_path)
	sock, err := store.SocketPath()
	if err != nil {
		t.Fatal(err)
	}
	spawned := 0
	old := spawnAgent
	t.Cleanup(func() { spawnAgent = old })
	spawnAgent = func() error {
		spawned++
		newEnvAt(t, sock)
		return nil
	}
	c, err := EnsureRunning(fakeOSPresence{})
	if err != nil {
		t.Fatalf("EnsureRunning with an OS presence: %v", err)
	}
	defer c.Close()
	if spawned != 1 {
		t.Fatalf("spawned %d agents, want 1", spawned)
	}
	if _, err := EnsureRunning(soft.NewPresence(false)); err != nil {
		t.Fatalf("a running agent must be used whatever the presence: %v", err)
	}
	if spawned != 1 {
		t.Fatal("spawned a second agent")
	}
}

// The unlock entry records the machine counter, a counter the vault can
// move to, and the selection's fallbacks; the move itself is explicit
// (device-upgrade, counter only here: the slot already uses the hardware
// backend), checks the passphrase and is audited.
func TestUnlockMethodAndCounterUpgrade(t *testing.T) {
	var hc *kindCounter
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		hc = &kindCounter{Counter: soft.NewCounter(filepath.Join(filepath.Dir(s.Vault), "hw")), prev: s.Counter}
		s.Counter = hc
		s.Notes = []string{"presence: no OS prompt (test)"}
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	ue, _ := lastOfKind(e.events(t), audit.KindUnlock)
	for _, want := range []string{"guarded by the soft counter, fake-nv counter available",
		"fallbacks: presence: no OS prompt (test)", "rollback counter fake-nv (software)"} {
		if !strings.Contains(ue.Method, want) {
			t.Errorf("unlock Method %q lacks %q", ue.Method, want)
		}
	}
	if v, _ := hc.Read(); v != 0 {
		t.Fatalf("the unlock moved the vault onto the new counter (%d): only device-upgrade may", v)
	}
	st, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Counter != "fake-nv (software)" || len(st.Notes) != 1 || !st.Upgrade || st.CounterUpgrade != "fake-nv" {
		t.Fatalf("status %+v", st)
	}
	if err := c.DeviceUpgrade([]byte("wrong passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := c.DeviceUpgrade(pass); err != nil {
		t.Fatalf("counter upgrade: %v", err)
	}
	if v, _ := hc.Read(); v != 1 {
		t.Fatalf("new counter at %d after the upgrade, want 1", v)
	}
	up, ok := lastOfKind(e.events(t), audit.KindDeviceUpgrade)
	if !ok || !strings.HasSuffix(up.Method, "; rollback counter soft → fake-nv") {
		t.Fatalf("device-upgrade entry %+v", up)
	}
	if st, _ := c.Status(); st.Upgrade || st.CounterUpgrade != "" {
		t.Fatalf("status after the upgrade: %+v", st)
	}
	if err := c.DeviceUpgrade(pass); err == nil || !strings.Contains(err.Error(), "already uses") {
		t.Fatalf("second upgrade: %v", err)
	}
}

// T3 ruling: a Plan 1 vault's migration is named in the agent's unlock
// entry (the first keyed entry after the migrating save).
func TestUnlockAuditMigrated(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"vault.coffer", "counter.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", "plan1", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sock := endpoint(t)
	l, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Vault: filepath.Join(dir, "vault.coffer"), Log: filepath.Join(dir, "audit.log"), Socket: sock,
		Listener: l, Backend: soft.NewNone(), Presence: soft.NewPresence(true), Counter: soft.NewCounter(dir)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done; waitStopped(t, srv) })
	c, err := Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("unlock the Plan 1 vault: %v", err)
	}
	e := &env{logPath: srv.Log}
	ue, ok := lastOfKind(e.events(t), audit.KindUnlock)
	if !ok || !strings.Contains(ue.Method, "migrated to the machine rollback counter") || !ue.Keyed {
		t.Fatalf("unlock entry %+v, want the migration in Method", ue)
	}
	if s, err := c.Get("github"); err != nil || string(s) != "hunter2" {
		t.Fatalf("get after migration: %q %v", s, err)
	}
}

// kindCounter is a machine counter of another kind succeeding prev.
type kindCounter struct {
	hw.Counter
	prev hw.Counter
}

func (k *kindCounter) CounterKind() string  { return "fake-nv" }
func (k *kindCounter) Previous() hw.Counter { return k.prev }

// recNone is a passphrase-only backend under its own name that records
// deletions, so the test can see the old device key go.
type recNone struct {
	hw.Backend
	mu      sync.Mutex
	deleted int
}

func (r *recNone) Name() string { return "rec-none" }
func (r *recNone) Delete([]byte) error {
	r.mu.Lock()
	r.deleted++
	r.mu.Unlock()
	return nil
}
func (r *recNone) count() int { r.mu.Lock(); defer r.mu.Unlock(); return r.deleted }

// device-upgrade: soft → (fake) hardware, after the counter rebase of the
// unlock; it needs presence and the current passphrase, deletes the old
// device key after the save, and is audited from → to.
func TestDeviceUpgrade(t *testing.T) {
	dir := t.TempDir()
	vp := filepath.Join(dir, "vault.coffer")
	old := &recNone{Backend: soft.NewNone()}
	hw.Register(old.Name(), func(string) (hw.Backend, error) { return old, nil })
	softCtr := soft.NewCounter(dir)
	v, rk, err := vault.Create(vp, pass, old, softCtr)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	v.Close()

	fake := soft.NewFakeHardware()
	hc := &kindCounter{Counter: soft.NewCounter(filepath.Join(dir, "hw")), prev: softCtr}
	p := &switchPresence{}
	sock := endpoint(t)
	l, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Vault: vp, Log: filepath.Join(dir, "audit.log"), Socket: sock, Listener: l,
		Backend: fake, Presence: p, Counter: hc}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done; waitStopped(t, srv) })
	c, err := Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	st, _ := c.Status()
	if !st.Weak || !st.Upgrade {
		t.Fatalf("status before the upgrade: %+v (want weak, upgrade suggested)", st)
	}
	if err := c.DeviceUpgrade([]byte("wrong passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	p.set(true)
	if err := c.DeviceUpgrade(pass); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied presence: %v", err)
	}
	p.set(false)
	if got := len(fake.Calls()); got != 0 {
		t.Fatalf("refused upgrades touched the new backend: %d calls", got)
	}
	if err := c.DeviceUpgrade(pass); err != nil {
		t.Fatalf("device upgrade: %v", err)
	}
	if old.count() != 1 {
		t.Fatalf("old device key deletions: %d, want 1", old.count())
	}
	st, _ = c.Status()
	if st.Weak || st.Upgrade || !strings.HasPrefix(st.Protection, "fake-hardware backend, hardware") {
		t.Fatalf("status after the upgrade: %+v", st)
	}
	evs := (&env{logPath: srv.Log}).events(t)
	up, ok := lastOfKind(evs, audit.KindDeviceUpgrade)
	if !ok || !up.Keyed || up.Method != "from rec-none backend, passphrase-only (weak) to fake-hardware backend, hardware; "+
		"rollback counter soft → fake-nv" {
		t.Fatalf("device-upgrade entry %+v", up)
	}
	if err := c.DeviceUpgrade(pass); err == nil || !strings.Contains(err.Error(), "already uses") {
		t.Fatalf("second upgrade: %v", err)
	}
	if v, _ := hc.Read(); v != 1 {
		t.Fatalf("the upgrade did not move the vault onto the new counter: %d", v)
	}
	// Locked and reopened with the new backend under the new counter.
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Open(vp, pass, fake, hc); err != nil {
		t.Fatalf("reopen after the upgrade: %v", err)
	}
}

// device-pin enrolls only after re-checking, under s.mu, that the vault
// verified against is still unlocked: a lock between the passphrase check
// and the enrollment changes no PIN, and the client is told "locked".
// Every enrollment (also a failing one) is audited.
func TestDevicePINRelockBeforeEnroll(t *testing.T) {
	var mu sync.Mutex
	var enrolled [][]byte
	var failEnroll bool
	var relock atomic.Bool
	e := newEnv(t, &switchPresence{}, 0, func(s *Server) {
		s.afterPINVerify = func() {
			if relock.Load() {
				s.mu.Lock()
				s.lockLocked("test", nil)
				s.mu.Unlock()
			}
		}
		s.EnrollPIN = func(pin []byte) error {
			mu.Lock()
			defer mu.Unlock()
			enrolled = append(enrolled, append([]byte(nil), pin...))
			if failEnroll {
				return errors.New("test: the PIN file could not be synced")
			}
			return nil
		}
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	relock.Store(true)
	if err := c.DevicePIN(pass, []byte("123456")); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked between verify and enroll: %v, want ErrLocked", err)
	}
	mu.Lock()
	n := len(enrolled)
	mu.Unlock()
	if n != 0 {
		t.Fatal("the PIN was enrolled although the vault was locked")
	}

	relock.Store(false)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := c.DevicePIN(pass, []byte("654321")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	failEnroll = true
	mu.Unlock()
	if err := c.DevicePIN(pass, []byte("111111")); err == nil || !strings.Contains(err.Error(), "could not be synced") {
		t.Fatalf("failing enrollment: %v", err)
	}
	mu.Lock()
	got := enrolled
	mu.Unlock()
	if len(got) != 2 || string(got[0]) != "654321" {
		t.Fatalf("enrollments %q", got)
	}
	var pins []audit.Event
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindDevicePIN {
			pins = append(pins, ev)
		}
	}
	if len(pins) != 2 || pins[0].Decision == "error" || pins[1].Decision != "error" {
		t.Fatalf("device-pin audit entries: %+v", pins)
	}
}

// Concurrent device-pin requests are serialised as a whole: no two are
// ever between their passphrase check (outside s.mu) and their enrollment
// at the same time.
func TestDevicePINSerialised(t *testing.T) {
	var active, overlap atomic.Int32
	e := newEnv(t, &switchPresence{}, 0, func(s *Server) {
		s.EnrollPIN = func([]byte) error { return nil }
		s.afterPINVerify = func() {
			if active.Add(1) > 1 {
				overlap.Store(1)
			}
			time.Sleep(30 * time.Millisecond)
			active.Add(-1)
		}
	})
	if _, err := e.client(t).Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		c := e.client(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.DevicePIN(pass, []byte("123456")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if overlap.Load() != 0 {
		t.Fatal("device-pin requests overlapped")
	}
}

// F-3: the idle clock starts when an unlock completes. An unlock whose
// own audit write (under s.mu) outlasts the idle timeout must still
// succeed; before the fix the timer armed at attach fired during the
// write, found s.mu busy, wiped the vault, and the unlock answered
// "locked" (CI: TestIdleRelock on a loaded Windows runner).
func TestUnlockOutlastsIdleTimeout(t *testing.T) {
	const idle = 50 * time.Millisecond
	e := newEnv(t, soft.NewPresence(true), idle, func(s *Server) {
		s.beforeAppend = func(ev audit.Event) error {
			if ev.Kind == audit.KindUnlock {
				<-time.After(6 * idle) // hold the unlock open past the idle timeout
			}
			return nil
		}
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("an unlock held open past the idle timeout answered %v; want success", err)
	}
	// The idle clock then runs from the unlock's end: the vault re-locks.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err := c.Status()
		if err != nil {
			t.Fatal(err)
		}
		if !st.Unlocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("vault not re-locked after the idle timeout that followed the unlock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ev, ok := lastOfKind(e.events(t), audit.KindLock); !ok || !strings.HasPrefix(ev.Method, "idle") {
		t.Fatalf("idle lock event after the unlock: %+v (%v)", ev, ok)
	}
}

// F-5: an unlock whose audit write hangs is wiped once its bound passes,
// though nothing else ends it and other clients are active meanwhile; it
// answers "locked" when the write returns, reinstalls nothing and leaves
// nothing of itself behind: the next unlock works and idle-locks.
func TestHungUnlockWipedAtBound(t *testing.T) {
	const idle, bound = 50 * time.Millisecond, 400 * time.Millisecond
	entered, release := make(chan struct{}), make(chan struct{})
	var hung atomic.Bool
	e := newEnv(t, soft.NewPresence(true), idle, func(s *Server) {
		s.unlockBound = bound
		s.beforeAppend = func(ev audit.Event) error {
			if ev.Kind == audit.KindUnlock && hung.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
			return nil
		}
	})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free()
	c, c2 := e.client(t), e.client(t)
	res := make(chan error, 1)
	start := time.Now()
	go func() { _, err := c.Unlock(pass); res <- err }()
	<-entered
	v := e.srv.installed.Load()
	if v == nil {
		t.Fatal("no vault installed while the unlock writes its entry")
	}
	// Activity must not extend the bound: requests, and the last use
	// moved on all the time, as uses of the vault would.
	active, idleAgain := make(chan struct{}), make(chan struct{})
	var stopOnce sync.Once
	stopActivity := func() { stopOnce.Do(func() { close(active); <-idleAgain }) }
	defer stopActivity()
	go func() {
		defer close(idleAgain)
		for {
			select {
			case <-active:
				return
			case <-time.After(5 * time.Millisecond):
				e.srv.touchLocked()
			}
		}
	}()
	if _, err := c2.Status(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); !v.Wiped(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a hung unlock's vault was not wiped")
		}
	}
	stopActivity()
	if d := time.Since(start); d < bound {
		t.Fatalf("wiped after %v, before the bound %v", d, bound)
	}
	select {
	case err := <-res:
		t.Fatalf("the hung unlock answered: %v", err)
	default:
	}
	free()
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("the late unlock answered %v; want locked", err)
	}
	waitClosed(t, e)
	if e.srv.unlocking.Load() {
		t.Fatal("unlocking is still set after the unlock ended")
	}
	if ev, ok := lastOfKind(e.events(t), audit.KindUnlock); ok {
		t.Fatalf("a wiped unlock is on record as done: %+v", ev)
	}
	// This test's short bound is for the hung unlock only: on a loaded
	// machine an ordinary unlock's own writes can take longer.
	e.srv.mu.Lock()
	e.srv.unlockBound = 0
	e.srv.mu.Unlock()
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("the next unlock: %v", err)
	}
	for deadline := time.Now().Add(5 * time.Second); e.srv.installed.Load() != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the next unlock did not idle-lock")
		}
	}
	// The entry is written after the vault is closed: wait for it.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		n := 0
		for _, ev := range e.events(t) {
			if ev.Kind == audit.KindLock && strings.HasPrefix(ev.Method, "idle") {
				n++
			}
		}
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d idle lock entries, want 1", n)
		}
	}
}

// hungUnlocks makes every unlock's audit write wait until free is called.
func hungUnlocks(t *testing.T, s *Server) (free func()) {
	release := make(chan struct{})
	s.beforeAppend = func(ev audit.Event) error {
		if ev.Kind == audit.KindUnlock {
			<-release
		}
		return nil
	}
	var once sync.Once
	free = func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	return free
}

// waitBoundWipe waits until the unlock under way has been wiped.
func waitBoundWipe(t *testing.T, e *env) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if v := e.srv.installed.Load(); v != nil && v.Wiped() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a hung unlock was not wiped at its bound")
		}
	}
}

// F-9: the bound is the same however long the idle timeout is, and the
// wipe has its own reason in the audit log, not "idle".
func TestUnlockBoundIgnoresIdleTimeout(t *testing.T) {
	var free func()
	e := newEnv(t, soft.NewPresence(true), time.Hour, func(s *Server) {
		s.unlockBound = 100 * time.Millisecond
		free = hungUnlocks(t, s)
	})
	defer free()
	c := e.client(t)
	res := make(chan error, 1)
	go func() { _, err := c.Unlock(pass); res <- err }()
	waitBoundWipe(t, e)
	free()
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("the late unlock answered %v; want locked", err)
	}
	want := unlockOverran + "; recorded unkeyed"
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		found := false
		for _, ev := range e.events(t) {
			if ev.Kind == audit.KindLock && strings.HasPrefix(ev.Method, "idle") {
				t.Fatalf("the wipe is recorded as idle: %+v", ev)
			}
			found = found || ev.Kind == audit.KindLock && strings.HasPrefix(ev.Method, want)
		}
		if found {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no lock entry %q", want)
		}
	}
}

// F-9: an unlock that ends just as its bound fires stands: the idle
// timeout decides then, even with another operation holding s.mu.
func TestUnlockEndsAsBoundFires(t *testing.T) {
	var free func()
	held := make(chan struct{})
	e := newEnv(t, soft.NewPresence(true), time.Hour, func(s *Server) {
		s.unlockBound = 50 * time.Millisecond
		free = hungUnlocks(t, s)
	})
	defer free()
	f := func() {
		free()
		for e.srv.unlocking.Load() {
			time.Sleep(time.Millisecond)
		}
		e.srv.mu.Lock() // another operation
		close(held)
	}
	idleDecided.Store(&f)
	defer idleDecided.Store(nil)
	defer time.AfterFunc(10*time.Second, free).Stop() // the bound never fired
	if _, err := e.client(t).Unlock(pass); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the bound did not fire")
	}
	v := e.srv.installed.Load()
	time.Sleep(200 * time.Millisecond)
	wiped := v == nil || v.Wiped()
	e.srv.mu.Unlock()
	if wiped {
		t.Fatal("an unlock that had ended was wiped at its bound")
	}
}

// F-9: an idle check that stalls before it sets the timer again, while the
// vault is locked and a new unlock installs one, does not replace that
// unlock's bound with the idle timeout.
func TestStaleIdleCheckKeepsUnlockBound(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), time.Hour)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	var free func()
	e.srv.beforeIdleRearm = func() { // in this goroutine; the timer itself is an hour away
		e.srv.beforeIdleRearm = nil
		if err := c.Lock(); err != nil {
			t.Error(err)
		}
		e.srv.mu.Lock()
		e.srv.unlockBound = 300 * time.Millisecond
		free = hungUnlocks(t, e.srv)
		e.srv.mu.Unlock()
		go func() { _, err := c.Unlock(pass); res <- err }()
		for deadline := time.Now().Add(10 * time.Second); !e.srv.unlocking.Load() || e.srv.installed.Load() == nil; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the second unlock did not start")
				return
			}
		}
		time.Sleep(50 * time.Millisecond) // attach sets the timer last
	}
	e.srv.idleCheck()
	defer free()
	waitBoundWipe(t, e)
	free()
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("the late unlock answered %v; want locked", err)
	}
}

// F-5: a lock that lands when the unlock's entry is written already is
// answered "locked" too, never as a success.
func TestUnlockWipedAfterItsEntry(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		s.afterUnlockEntry = func() { s.lockAll("idle", nil, true) } // s.mu is held: out of band
	})
	if _, err := e.client(t).Unlock(pass); !errors.Is(err, ErrLocked) {
		t.Fatalf("unlock = %v; want locked", err)
	}
	waitClosed(t, e)
}
