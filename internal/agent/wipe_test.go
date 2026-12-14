package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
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
	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// A lock wipes the decrypted vault at once, before any file I/O and
// without waiting for s.mu, which an operation stuck in file I/O (a Save,
// an audit append) holds. These tests stand in for a stalled filesystem
// with hooks that block inside that I/O.

// stuckSaves makes every agent Save block at g (holding whatever its
// caller holds: s.mu for every audited operation) and reports the vault.
func stuckSaves(t *testing.T, g *gate) chan *vault.Vault {
	t.Helper()
	vs := make(chan *vault.Vault, 8)
	real := saveVault
	saveVault = func(v *vault.Vault) error {
		vs <- v
		g.hook()
		return real(v)
	}
	t.Cleanup(func() { saveVault = real })
	return vs
}

// agentLog captures what the agent writes to agent.log (the log package).
type agentLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (a *agentLog) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.Write(p)
}

func (a *agentLog) String() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.String()
}

func captureAgentLog(t *testing.T) *agentLog {
	t.Helper()
	a := &agentLog{}
	w, f := log.Writer(), log.Flags()
	log.SetOutput(a)
	t.Cleanup(func() { log.SetOutput(w); log.SetFlags(f) })
	return a
}

// promptlyG runs fn and fails (releasing g) unless it returns in time.
func promptlyG(t *testing.T, g *gate, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(prompt):
		close(g.release)
		t.Fatalf("%s waited for file I/O", what)
		return nil
	}
}

func wipeEnv(t *testing.T, opts ...func(*Server)) (*env, *Client) {
	t.Helper()
	e := newEnv(t, &countingPresence{}, 0, opts...)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	return e, c
}

// testWipeWhileStuck runs op (which ends up stuck at g holding s.mu, the
// vault v unlocked), then lock; lock must return promptly with v wiped.
func testWipeWhileStuck(t *testing.T, g *gate, vs chan *vault.Vault, e *env, op func() error, lock func() error) {
	t.Helper()
	res := make(chan error, 1)
	go func() { res <- op() }()
	g.wait(t)
	v := <-vs
	if v.Wiped() {
		close(g.release)
		t.Fatal("vault wiped before the lock")
	}
	if err := promptlyG(t, g, "lock", lock); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	if !v.Wiped() {
		close(g.release)
		t.Fatal("the lock returned with the decrypted vault still in memory")
	}
	if _, err := v.Get("github"); !errors.Is(err, vault.ErrClosed) {
		close(g.release)
		t.Fatalf("vault usable after the lock: %v", err)
	}
	close(g.release)
	if err := <-res; err == nil {
		t.Fatal("the stuck operation succeeded across the lock")
	}
}

// Save stuck in file I/O (holding s.mu): `coffer lock` wipes at once;
// the lock is recorded (unkeyed, as the key is gone) once s.mu is free,
// and the log still verifies at the next unlock.
func TestLockWhileSaveStuck(t *testing.T) {
	g := newGate()
	e, c := wipeEnv(t)
	vs := stuckSaves(t, g)
	testWipeWhileStuck(t, g, vs, e, func() error { _, err := c.Get("github"); return err }, e.client(t).Lock)
	saveVault = func(v *vault.Vault) error { return v.Save() }
	st, err := e.client(t).Status()
	if err != nil || st.Unlocked {
		t.Fatalf("status after the lock: unlocked=%v, %v", st.Unlocked, err)
	}
	waitFor(t, "the lock entry", func() bool {
		ev, ok := lastOfKind(e.events(t), audit.KindLock)
		return ok && !ev.Keyed && strings.HasPrefix(ev.Method, "user")
	})
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatalf("verify after a lock while a Save was stuck: %v", err)
	}
}

// The same for an audit append stuck under s.mu (a reveal: the revealed
// secret is not released), for idle locking and for a screen lock event.
func TestLockWhileAppendStuck(t *testing.T) {
	g := newGate()
	vs := make(chan *vault.Vault, 8)
	var armed atomic.Bool
	e, c := wipeEnv(t, func(s *Server) {
		s.beforeAppend = func(audit.Event) error {
			if armed.Load() {
				vs <- s.v
				g.hook()
			}
			return nil
		}
	})
	armed.Store(true)
	testWipeWhileStuck(t, g, vs, e, func() error { _, err := c.Get("github"); return err }, e.client(t).Lock)
}

func TestIdleWhileSaveStuck(t *testing.T) {
	g := newGate()
	e := newEnv(t, &countingPresence{}, 1500*time.Millisecond)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	vs := stuckSaves(t, g)
	res := make(chan error, 1)
	go func() { _, err := c.Get("github"); res <- err }()
	g.wait(t)
	v := <-vs
	deadline := time.Now().Add(prompt)
	for !v.Wiped() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	wiped := v.Wiped()
	close(g.release)
	<-res
	if !wiped {
		t.Fatal("idle did not wipe the vault while a Save was stuck")
	}
}

// Shutdown while a Save is stuck: the vault is wiped and shutdown answers
// promptly, and Serve still ends (bounded waits).
func TestShutdownWhileSaveStuck(t *testing.T) {
	g := newGate()
	e, c := wipeEnv(t)
	vs := stuckSaves(t, g)
	defer func() {
		select {
		case <-g.release:
		default:
			close(g.release)
		}
	}()
	res := make(chan error, 1)
	go func() { _, err := c.Get("github"); res <- err }()
	g.wait(t)
	v := <-vs
	if err := promptlyG(t, g, "shutdown", e.client(t).Shutdown); err != nil {
		t.Fatal(err)
	}
	if !v.Wiped() {
		t.Fatal("shutdown answered with the decrypted vault still in memory")
	}
}

// The keyed lock entry is sealed before the wipe and written after it.
// Normally it is written before lock answers (keyed, as before); if the
// write does not finish within lockWriteDeadline, lock answers anyway,
// agent.log says so, locked-time events are queued meanwhile, unlocks are
// refused until the write ends, and then everything is written in order.
func TestLockEntryWrittenAfterWipe(t *testing.T) {
	e, c := wipeEnv(t)
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindLock)
	if !ok || !ev.Keyed || ev.Method != "user" {
		t.Fatalf("lock entry %+v, %v; want a keyed user lock", ev, ok)
	}
}

func TestLockEntryWriteStalled(t *testing.T) {
	al := captureAgentLog(t)
	old := lockWriteDeadline
	lockWriteDeadline = 300 * time.Millisecond
	t.Cleanup(func() { lockWriteDeadline = old })
	g := newGate()
	e, c := wipeEnv(t, func(s *Server) { s.beforeLockCommit = g.hook })
	vs := make(chan *vault.Vault, 1)
	e.srv.mu.Lock()
	vs <- e.srv.v
	e.srv.mu.Unlock()
	v := <-vs
	if err := promptlyG(t, g, "lock", e.client(t).Lock); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	g.wait(t)
	if !v.Wiped() {
		close(g.release)
		t.Fatal("vault not wiped before the lock entry was written")
	}
	if !strings.Contains(al.String(), "lock") || !strings.Contains(al.String(), "not written within") {
		close(g.release)
		t.Fatalf("agent.log does not record the stalled lock entry: %q", al.String())
	}
	// Locked-time events are queued meanwhile; unlocks are refused.
	if _, err := e.client(t).Get("github"); !errors.Is(err, ErrLocked) {
		close(g.release)
		t.Fatalf("get while locked = %v", err)
	}
	if _, err := e.client(t).Unlock(pass); !errors.Is(err, ErrLogStalled) {
		close(g.release)
		t.Fatalf("unlock while the lock entry is still being written = %v, want ErrLogStalled", err)
	}
	close(g.release)
	waitFor(t, "the queued refusal", func() bool {
		ev, ok := lastOfKind(e.events(t), audit.KindDenied)
		return ok && ev.Decision == "locked"
	})
	evs := e.events(t)
	li := -1
	for i, ev := range evs {
		if ev.Kind == audit.KindLock && ev.Keyed {
			li = i
		}
	}
	if li < 0 || li == len(evs)-1 || evs[len(evs)-1].Kind != audit.KindDenied {
		t.Fatalf("log order after the stalled write: %+v", evs)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatal(err)
	}
}

// waitFor polls cond until it holds or prompt passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(prompt); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// registered returns the vaults and key rings the agent would wipe.
func registered(s *Server) ([]*vault.Vault, []*keyRing) {
	s.wipe.mu.Lock()
	defer s.wipe.mu.Unlock()
	var vs []*vault.Vault
	for v := range s.wipe.vaults {
		vs = append(vs, v)
	}
	var rs []*keyRing
	for r := range s.wipe.rings {
		rs = append(rs, r)
	}
	return vs, rs
}

// An unlock whose log open is stuck (no s.mu; the vault decrypted but not
// installed): a lock wipes that vault and the open's log-key copies at
// once; the unlock is then refused.
func TestLockWipesVaultBeingUnlocked(t *testing.T) {
	g := newGate()
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { s.beforeOpenLog = g.hook })
	c := e.client(t)
	res := make(chan error, 1)
	go func() { _, err := c.Unlock(pass); res <- err }()
	g.wait(t)
	vs, _ := registered(e.srv)
	if len(vs) != 1 || vs[0].Wiped() {
		close(g.release)
		t.Fatalf("registered vaults during the unlock: %v", vs)
	}
	if err := promptlyG(t, g, "lock", e.client(t).Lock); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	if !vs[0].Wiped() {
		close(g.release)
		t.Fatal("the vault being unlocked survived the lock")
	}
	close(g.release)
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("unlock across the lock = %v", err)
	}
	if vs, rs := registered(e.srv); len(vs)+len(rs) != 0 {
		t.Fatalf("left registered: %v %v", vs, rs)
	}
}

// A whole-log read stuck outside s.mu holds its log-key copies only in a
// key ring: a lock wipes them at once.
func TestLockWipesLogReadKeys(t *testing.T) {
	g := newGate()
	e, _ := logReadEnv(t, g)
	res := make(chan error, 1)
	go func() { _, err := e.client(t).AuditVerify(); res <- err }()
	g.wait(t)
	_, rs := registered(e.srv)
	if len(rs) != 1 || rs[0].isDead() {
		close(g.release)
		t.Fatalf("key rings during the read: %v", rs)
	}
	if err := promptlyG(t, g, "lock", e.client(t).Lock); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	if !rs[0].isDead() || !rs[0].zero() {
		close(g.release)
		t.Fatal("the read's log-key copies survived the lock")
	}
	close(g.release)
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("read across the lock = %v", err)
	}
}

// N2b: the unlock's own entry failing after a quarantine keeps the notice:
// agent.log names the side file and the next unlock reports it.
func TestUnlockEntryFailsAfterQuarantineKeepsNotice(t *testing.T) {
	al := captureAgentLog(t)
	var fail atomic.Bool
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) {
		s.beforeAppend = func(ev audit.Event) error {
			if fail.Load() && ev.Kind == audit.KindUnlock {
				return errors.New("planted append failure")
			}
			return nil
		}
	})
	c := e.client(t)
	tamperLog(t, e, c)
	fail.Store(true)
	if _, err := c.Unlock(pass); err == nil {
		t.Fatal("unlock with a failing unlock entry succeeded")
	}
	sides, err := audit.SideLogs(e.logPath)
	if err != nil || len(sides) != 1 {
		t.Fatalf("side logs %v, %v", sides, err)
	}
	if !strings.Contains(al.String(), sides[0]) {
		t.Fatalf("agent.log does not name %s: %q", sides[0], al.String())
	}
	fail.Store(false)
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatal(err)
	}
	if info.LogQuarantined != sides[0] && !containsStr(info.EarlierQuarantined, sides[0]) {
		t.Fatalf("next unlock reports %+v, want %s", info, sides[0])
	}
}

// N2a: QuarantineStop failing after its move returns the side file; the
// agent keeps it (agent.log, the error, the next unlock).
func TestQuarantineFailsAfterMoveKeepsNotice(t *testing.T) {
	al := captureAgentLog(t)
	e := newEnv(t, &countingPresence{}, 0)
	c := e.client(t)
	tamperLog(t, e, c)
	real := quarantineLogFile
	quarantineLogFile = func(p string, stop func() error) (string, string, error) {
		np, sum, err := real(p, stop)
		if err != nil {
			return np, sum, err
		}
		return np, sum, errors.New("planted failure after the move")
	}
	t.Cleanup(func() { quarantineLogFile = real })
	_, err := c.Unlock(pass)
	quarantineLogFile = real
	sides, serr := audit.SideLogs(e.logPath)
	if serr != nil || len(sides) != 1 {
		t.Fatalf("side logs %v, %v", sides, serr)
	}
	if err == nil || !strings.Contains(err.Error(), sides[0]) {
		t.Fatalf("unlock error %v does not name %s", err, sides[0])
	}
	if !strings.Contains(al.String(), sides[0]) {
		t.Fatalf("agent.log does not name %s", sides[0])
	}
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatal(err)
	}
	if info.LogQuarantined != sides[0] && !containsStr(info.EarlierQuarantined, sides[0]) {
		t.Fatalf("next unlock reports %+v, want %s", info, sides[0])
	}
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// A use between the idle timer's decision and its lock (the timer then
// finds the vault in use and does not lock) must re-arm the timer: the
// vault still locks one idle timeout after that use.
func TestIdleRearmedAfterUseDuringCheck(t *testing.T) {
	const idle = 400 * time.Millisecond
	e := newEnv(t, &countingPresence{}, idle)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var once atomic.Bool
	hook := func() {
		if once.CompareAndSwap(false, true) {
			// A use lands after the decision (as an operation's
			// touchLocked under s.mu would).
			e.srv.mu.Lock()
			e.srv.touchLocked()
			e.srv.mu.Unlock()
		}
	}
	idleDecided.Store(&hook)
	t.Cleanup(func() { idleDecided.Store(nil) })
	deadline := time.Now().Add(idle*2 + 3*time.Second)
	for time.Now().Before(deadline) {
		if st, err := c.Status(); err == nil && !st.Unlocked {
			if !once.Load() {
				t.Fatal("the hook did not run")
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("still unlocked well past the idle timeout (%s) after the last use: the idle timer was not re-armed", idle)
}

// A stop of the service (Serve's context cancelled, not the shutdown op)
// while a Save is stuck: the vault is wiped at once and Serve returns
// within its bounded waits, the Save still stuck.
func TestServeStopWhileSaveStuck(t *testing.T) {
	old := shutdownWait
	shutdownWait = 300 * time.Millisecond
	t.Cleanup(func() { shutdownWait = old })
	g := newGate()
	dir := t.TempDir()
	e := newEnv(t, &countingPresence{}, 0) // only for a vault to copy
	b, err := os.ReadFile(e.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	vp := filepath.Join(dir, "vault.coffer")
	if err := os.WriteFile(vp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sock := endpoint(t)
	l, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Vault: vp, Log: filepath.Join(dir, "audit.log"), Socket: sock, Listener: l,
		Backend: e.be, Presence: &countingPresence{}, Counter: e.ctr}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	c, err := Dial(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	vs := stuckSaves(t, g)
	getDone := make(chan struct{})
	go func() { _, _ = c.Get("github"); close(getDone) }()
	// Serve returned with the stuck operation still holding s.mu: once it
	// ends, the stopped agent closes the log (WaitStopped), so the
	// directory can be removed.
	defer func() {
		close(g.release)
		<-getDone
		if !srv.WaitStopped(10 * time.Second) {
			t.Error("WaitStopped: the stuck operation ended but the stop did not finish")
		}
		srv.mu.Lock()
		open := srv.log != nil
		srv.mu.Unlock()
		if open {
			t.Error("the audit log is still open after the stuck operation ended")
		}
	}()
	g.wait(t)
	v := <-vs
	start := time.Now()
	cancel()
	deadline := time.Now().Add(prompt)
	for !v.Wiped() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !v.Wiped() {
		t.Fatal("stopping the service did not wipe the vault while a Save was stuck")
	}
	select {
	case <-done:
	case <-time.After(5 * shutdownWait):
		t.Fatalf("Serve did not return within its bounded waits (%s)", time.Since(start))
	}
}

// A lock during an unlock's vault.Open (the KDF), while s.mu is held by
// stuck I/O, must still wipe the vault that Open then returns: the unlock
// registers it and checks for the lock before it waits for s.mu (I-1).
func TestLockDuringUnlockKDFWhileBusy(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c, c2 := e.client(t), e.client(t)
	opened := make(chan *vault.Vault, 1)
	real := openVault
	openVault = func(p string, src vault.PassSource, be hw.Backend, ctr hw.Counter) (*vault.Vault, error) {
		// The lock lands during the key derivation, once Open holds its
		// private copy (a lock before that stops the open: no vault).
		inKDF := func(use func([]byte) error) error {
			return src(func(pass []byte) error {
				e.srv.mu.Lock() // s.mu stuck (as in hung log I/O)
				if err := c2.Lock(); err != nil {
					t.Errorf("lock: %v", err)
				}
				return use(pass)
			})
		}
		v, err := real(p, inKDF, be, ctr)
		opened <- v
		return v, err
	}
	t.Cleanup(func() { openVault = real })
	res := make(chan error, 1)
	go func() { _, err := c.Unlock(pass); res <- err }()
	v := <-opened
	deadline := time.Now().Add(prompt)
	for v != nil && !v.Wiped() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	wiped := v != nil && v.Wiped()
	e.srv.mu.Unlock()
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Errorf("unlock = %v, want ErrLocked", err)
	}
	if !wiped {
		t.Fatal("the vault opened during a lock stayed decrypted while s.mu was busy")
	}
}

// setOpenTailHook makes openTailLog call fn until the test ends.
func setOpenTailHook(t *testing.T, fn func(string, []byte) (*audit.Log, error)) {
	t.Helper()
	openTailHook.Store(&fn)
	t.Cleanup(func() { openTailHook.Store(nil) })
}

// hangTailOpens makes every locked-time open of the audit log (a hung log
// directory) block until the returned release is called (test cleanup
// calls it too).
func hangTailOpens(t *testing.T) (entered chan struct{}, release func()) {
	t.Helper()
	gate := make(chan struct{})
	entered = make(chan struct{}, 16)
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	setOpenTailHook(t, func(p string, id []byte) (*audit.Log, error) {
		entered <- struct{}{}
		<-gate
		return audit.OpenTail(p, id)
	})
	t.Cleanup(release) // runs before the hook is restored (cleanups run last in, first out)
	return entered, release
}

// Shutdown with the vault locked and the log directory hung: its final
// audit write is bounded, so it still answers (I-2).
func TestShutdownBoundedWhenLogHung(t *testing.T) {
	old := shutdownWait
	shutdownWait = 300 * time.Millisecond
	t.Cleanup(func() { shutdownWait = old })
	e := newEnv(t, &countingPresence{}, 0)
	c := e.client(t)
	_, release := hangTailOpens(t)
	defer release()
	done := make(chan error, 1)
	go func() { done <- c.Shutdown() }()
	select {
	case <-done:
	case <-time.After(10 * shutdownWait):
		t.Fatal("shutdown waited for a hung audit-log write")
	}
}

// A service stop with a queued audit entry and the log directory hung:
// Serve still returns within its bounded waits (I-2).
func TestServeStopBoundedWhenLogHung(t *testing.T) {
	old := shutdownWait
	shutdownWait = 300 * time.Millisecond
	t.Cleanup(func() { shutdownWait = old })
	dir := t.TempDir()
	e := newEnv(t, &countingPresence{}, 0)
	b, err := os.ReadFile(e.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	vp := filepath.Join(dir, "vault.coffer")
	if err := os.WriteFile(vp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sock := endpoint(t)
	l, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Vault: vp, Log: filepath.Join(dir, "audit.log"), Socket: sock, Listener: l,
		Backend: e.be, Presence: &countingPresence{}, Counter: e.ctr}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	entered, release := hangTailOpens(t)
	srv.wipe.queue(audit.Event{Kind: audit.KindLock, Method: "test"})
	cancel()
	select {
	case <-done:
	case <-time.After(10 * shutdownWait):
		t.Fatal("Serve waited for a hung audit-log write")
	}
	select {
	case <-entered:
	default:
		t.Fatal("the queued entry's write was not attempted")
	}
	// The final writes go on in the background: WaitStopped says so
	// until they end, then the log is closed (so the directory can be
	// removed, on Windows too).
	if srv.WaitStopped(50 * time.Millisecond) {
		t.Fatal("WaitStopped returned with the final write still hung")
	}
	release()
	if !srv.WaitStopped(10 * time.Second) {
		t.Fatal("WaitStopped: the final writes did not end after the release")
	}
	srv.mu.Lock()
	open := srv.log != nil
	srv.mu.Unlock()
	if open {
		t.Fatal("the audit log is still open after WaitStopped")
	}
}

// A planted "fresh quarantine" log naming a side file of the planter's
// choice (here the genuine log, renamed) must not make the agent anchor
// that file: only the agent's own record of a move it made is trusted
// (security review of r4d). The unlock quarantines the planted log as
// usual and rebases on it.
func TestPlantedFreshLogNotAnchored(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	// The genuine log, under a side-file name; then a lone "fresh" log
	// naming it written over audit.log (built elsewhere: the agent holds
	// the log open).
	forged := e.logPath + ".tampered-20000101T000000.000000000Z"
	if err := os.WriteFile(forged, b, 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(tmp, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if _, err := audit.RequarantineStop(tmp, nil, filepath.Base(forged), hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	planted, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.logPath, planted, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := c.AuditVerify()
	if err != nil {
		t.Fatal(err)
	}
	if rep.QuarantinedName == filepath.Base(forged) {
		t.Fatalf("the agent anchored the planted log's side file %s", rep.QuarantinedName)
	}
	if info.LogQuarantined == "" || rep.QuarantinedName != filepath.Base(info.LogQuarantined) {
		t.Fatalf("unlock %q, verify rebased from %q: want the planted log quarantined and rebased on",
			info.LogQuarantined, rep.QuarantinedName)
	}
}

// parkedNow returns what the wipe set holds parked: copies of request
// secrets (boxes, read under their mutex) and plaintext buffers, and, for
// function-registered secrets, whether they were wiped.
func parkedNow(s *Server) (bufs [][]byte, fnWiped []bool) {
	s.wipe.mu.Lock()
	defer s.wipe.mu.Unlock()
	for p := range s.wipe.parked {
		if p.box != nil {
			p.box.mu.Lock()
			bufs = append(bufs, bytes.Clone(p.box.b))
			p.box.mu.Unlock()
		}
		if len(p.fns) > 0 {
			fnWiped = append(fnWiped, p.wiped)
		}
	}
	return bufs, fnWiped
}

// A put whose Save is stuck: a lock zeroes the request's secret values at
// once (I-3b); the put fails and stores nothing.
func TestPutSecretWipedByLockDuringSave(t *testing.T) {
	g := newGate()
	e, c := wipeEnv(t)
	var cmu sync.Mutex
	var copies [][]byte // every private copy of the request's secret
	e.srv.secretCopied = func(b []byte) {
		cmu.Lock()
		copies = append(copies, b)
		cmu.Unlock()
	}
	vs := stuckSaves(t, g)
	defer func() {
		select {
		case <-g.release:
		default:
			close(g.release)
		}
	}()
	res := make(chan error, 1)
	go func() {
		_, err := putMain(c, PutArgs{Name: "aws", Type: "token"}, []byte("topsecret-value"))
		res <- err
	}()
	g.wait(t)
	<-vs
	// No private copy outlives its step: by the time the save runs, every
	// copy is zeroed (none is held across file I/O, out of a lock's reach).
	cmu.Lock()
	if len(copies) == 0 {
		t.Error("no private copy of the secret was seen")
	}
	for _, b := range copies {
		if !allZero(b) {
			t.Errorf("a private copy of the request's secret is live during the save (%d bytes)", len(b))
		}
	}
	cmu.Unlock()
	if err := promptlyG(t, g, "lock", e.client(t).Lock); err != nil {
		t.Fatal(err)
	}
	bufs, _ := parkedNow(e.srv)
	if len(bufs) == 0 {
		t.Fatal("the put's secret is not in the wipe set")
	}
	for _, b := range bufs {
		if len(b) == 0 || !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("parked request secret not zeroed by the lock (%d bytes)", len(b))
		}
	}
	close(g.release)
	if err := <-res; err == nil {
		t.Fatal("the put succeeded across the lock")
	}
	saveVault = func(v *vault.Vault) error { return v.Save() }
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Show("aws"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("show aws after the failed put: %v, want ErrNotFound", err)
	}
}

// passwd whose Save is stuck: the prepared device KEK is registered and
// wiped by a lock (I-3a); the passphrase is unchanged.
func TestPasswdKEKWipedByLock(t *testing.T) {
	g := newGate()
	e, c := wipeEnv(t)
	vs := stuckSaves(t, g)
	defer func() {
		select {
		case <-g.release:
		default:
			close(g.release)
		}
	}()
	res := make(chan error, 1)
	go func() { res <- c.Passwd(pass, []byte("another long passphrase 42")) }()
	g.waitOr(t, res) // after two KDFs: slow under -race
	<-vs
	if err := promptlyG(t, g, "lock", e.client(t).Lock); err != nil {
		t.Fatal(err)
	}
	_, fw := parkedNow(e.srv)
	if len(fw) == 0 {
		t.Fatal("the prepared KEK is not in the wipe set")
	}
	for _, w := range fw {
		if !w {
			t.Fatal("the prepared KEK was not wiped by the lock")
		}
	}
	close(g.release)
	if err := <-res; err == nil {
		t.Fatal("passwd succeeded across the lock")
	}
	saveVault = func(v *vault.Vault) error { return v.Save() }
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("unlock with the old passphrase: %v", err)
	}
}

// rotate-recovery locked after its Save committed (ruling r4c): the new
// key is wiped, not returned; the rotation stands and the log says the key
// was not delivered, so the user rotates again.
func TestRotateRecoveryKeyWipedByLock(t *testing.T) {
	e := newEnv(t, &recPresence{}, 0)
	c, c2 := e.client(t), e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	before := recoveryPub(t, e)
	e.srv.afterRotateSave = func(context.Context) {
		if err := c2.Lock(); err != nil { // s.mu is held: wiped out of band
			t.Errorf("lock: %v", err)
		}
	}
	k, err := c.RotateRecovery(pass)
	if err == nil || len(k) != 0 || !strings.Contains(err.Error(), "rotate-recovery` again") {
		t.Fatalf("rotate-recovery across a lock = %d bytes, %v; want no key and the rotate-again error", len(k), err)
	}
	if recoveryPub(t, e) == before {
		t.Fatal("the rotation does not stand")
	}
	found := false
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindRotateRecovery && strings.Contains(ev.Method, "not delivered (wiped by a lock") {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit entry says the key was not delivered")
	}
}

// A lock just before an item lock's derivation zeroes the new lock
// password (parked request secret); the operation then fails closed: no
// lock under a zeroed password is ever set (I-3b).
func TestItemLockSetFailsClosedWhenPasswordWiped(t *testing.T) {
	le := newLockEnv(t, &countingPresence{})
	c2 := le.client(t)
	var once atomic.Bool
	zeroed := false
	le.srv.lockDeriveHook = func() {
		if !once.CompareAndSwap(false, true) {
			return
		}
		if err := c2.Lock(); err != nil {
			t.Errorf("lock: %v", err)
		}
		bufs, _ := parkedNow(le.srv)
		zeroed = len(bufs) > 0
		for _, b := range bufs {
			if !bytes.Equal(b, make([]byte, len(b))) {
				zeroed = false
			}
		}
	}
	if err := le.c.ItemLockSet("github", []string{"password"}, lockPW); err == nil {
		t.Fatal("lock-set succeeded across a lock")
	}
	if !zeroed {
		t.Fatal("the lock password was not zeroed by the lock before the derivation")
	}
	if _, err := le.c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if m := mustShow(t, le.c, "github"); m.Locked {
		t.Fatalf("an item lock was set across the lock: %+v", m)
	}
	if v, _, err := le.c.RevealField("github", "password", nil); err != nil || string(v) != "hunter2" {
		t.Fatalf("password after the refused lock-set: %q, %v", v, err)
	}
}

// status while an operation is stuck in file I/O after a lock: it answers
// within its bound, saying locked (M-3).
func TestStatusWhileSaveStuck(t *testing.T) {
	old := statusWait
	statusWait = 200 * time.Millisecond
	t.Cleanup(func() { statusWait = old })
	g := newGate()
	e, c := wipeEnv(t)
	vs := stuckSaves(t, g)
	defer close(g.release)
	go func() { _, _ = c.Get("github") }()
	g.wait(t)
	<-vs
	if err := e.client(t).Lock(); err != nil {
		t.Fatal(err)
	}
	type res struct {
		st  Status
		err error
	}
	ch := make(chan res, 1)
	go func() { st, err := e.client(t).Status(); ch <- res{st, err} }()
	select {
	case r := <-ch:
		if r.err != nil || r.st.Unlocked {
			t.Fatalf("status = unlocked %v, %v; want locked", r.st.Unlocked, r.err)
		}
	case <-time.After(prompt):
		t.Fatal("status waited for the stuck operation")
	}
}

// S1: a lock (s.mu busy: out of band) just before device-pin enrolls the
// PIN: the PIN object is not touched, the answer is "locked"; a PIN is
// never enrolled from a wiped (zeroed) buffer.
func TestDevicePINNotEnrolledAfterLock(t *testing.T) {
	var mu sync.Mutex
	var enrolled [][]byte
	var c2 *Client
	var arm atomic.Bool
	e := newEnv(t, &switchPresence{}, 0, func(s *Server) {
		s.EnrollPIN = func(pin []byte) error {
			mu.Lock()
			defer mu.Unlock()
			enrolled = append(enrolled, bytes.Clone(pin))
			return nil
		}
		s.beforePINEnroll = func() {
			if arm.Load() {
				if err := c2.Lock(); err != nil { // s.mu held: wiped out of band
					t.Errorf("lock: %v", err)
				}
			}
		}
	})
	c := e.client(t)
	c2 = e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	arm.Store(true)
	if err := c.DevicePIN(pass, []byte("123456")); !errors.Is(err, ErrLocked) {
		t.Fatalf("device-pin across a lock: %v, want ErrLocked", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range enrolled {
		t.Errorf("PIN enrolled across the lock: %q", p)
	}
}

// S2: a lock that wipes the request's secret after passwd's change was
// saved (during its audit write) does not turn the committed change into
// "locked": the answer is success with the audit error, and the new
// passphrase is in effect.
func TestPasswdCommittedNotReportedLocked(t *testing.T) {
	e, c := wipeEnv(t)
	c2 := e.client(t)
	var arm atomic.Bool
	e.srv.beforeAppend = func(ev audit.Event) error {
		if arm.Load() && ev.Kind == audit.KindPasswd {
			arm.Store(false)
			if err := c2.Lock(); err != nil { // s.mu held: wiped out of band
				t.Errorf("lock: %v", err)
			}
		}
		return nil
	}
	next := []byte("another long passphrase 42")
	arm.Store(true)
	if err := c.Passwd(pass, next); err != nil {
		t.Fatalf("committed passwd answered %v; want success (with an audit error)", err)
	}
	// The lock found s.mu busy: the wiped vault is closed later, by the
	// settler or by the next request's lockMu, and that close wipes every
	// parked secret, an unlock's passphrase included (then "locked"). Let
	// the close happen before unlocking.
	waitClosed(t, e)
	if _, err := c.Unlock(next); err != nil {
		t.Fatalf("unlock with the new passphrase: %v", err)
	}
}

// S2: the same for device-pin: the PIN was enrolled, then a lock wiped
// the secret during the audit write: success, not "locked".
func TestDevicePINCommittedNotReportedLocked(t *testing.T) {
	var c2 *Client
	var arm atomic.Bool
	e := newEnv(t, &switchPresence{}, 0, func(s *Server) {
		s.EnrollPIN = func([]byte) error { return nil }
		s.beforeAppend = func(ev audit.Event) error {
			if arm.Load() && ev.Kind == audit.KindDevicePIN {
				arm.Store(false)
				if err := c2.Lock(); err != nil {
					t.Errorf("lock: %v", err)
				}
			}
			return nil
		}
	})
	c := e.client(t)
	c2 = e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	arm.Store(true)
	if err := c.DevicePIN(pass, []byte("123456")); err != nil {
		t.Fatalf("committed device-pin answered %v; want success", err)
	}
}

// S2 / ruling r4c: a lock during rotate-recovery's audit write (the key
// still registered) goes through the r4c path: no key, the rotate-again
// error, a "not delivered" entry.
func TestRotateRecoveryLockDuringAuditWrite(t *testing.T) {
	e := newEnv(t, &recPresence{}, 0)
	c, c2 := e.client(t), e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var arm atomic.Bool
	e.srv.beforeAppend = func(ev audit.Event) error {
		if arm.Load() && ev.Kind == audit.KindRotateRecovery {
			arm.Store(false)
			if err := c2.Lock(); err != nil {
				t.Errorf("lock: %v", err)
			}
		}
		return nil
	}
	arm.Store(true)
	k, err := c.RotateRecovery(pass)
	if err == nil || len(k) != 0 || !strings.Contains(err.Error(), "rotate-recovery` again") {
		t.Fatalf("rotate-recovery = %d bytes, %v; want the rotate-again error", len(k), err)
	}
	found := false
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindRotateRecovery && strings.Contains(ev.Method, "not delivered (wiped by a lock") {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit entry says the key was not delivered")
	}
}

// Ruling r4e: a request's secret is read only as a private copy taken
// under the box's mutex; the wipe takes the same mutex, held only for that
// copy, so a lock never waits for a step using the secret (a KDF, a device
// call) and never zeroes a buffer being read. The step's copy is intact,
// zeroed when the step ends; every later step fails closed (ErrLocked).
func TestSecretBoxWipeDoesNotWaitForUse(t *testing.T) {
	sec := []byte("lock=the item lock password")
	q := &Request{Op: "put", box: &secretBox{b: sec}}
	inStep, release := make(chan []byte), make(chan struct{})
	stepDone := make(chan error, 1)
	go func() {
		stepDone <- q.withSecret(func() error {
			inStep <- q.Secret
			<-release
			if string(q.Secret) != "lock=the item lock password" {
				return errors.New("the step's copy changed under it")
			}
			return nil
		})
	}()
	cp := <-inStep
	wiped := make(chan struct{})
	go func() { q.box.wipe(); close(wiped) }()
	select {
	case <-wiped:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the wipe waited for a step using the secret")
	}
	if !allZero(sec) {
		t.Error("the request's buffer was not zeroed by the wipe")
	}
	close(release)
	if err := <-stepDone; err != nil {
		t.Fatal(err)
	}
	if !allZero(cp) {
		t.Error("the step's copy was not zeroed when the step ended")
	}
	ran := false
	if err := q.withSecret(func() error { ran = true; return nil }); !errors.Is(err, ErrLocked) || ran {
		t.Fatalf("a step after the wipe: ran=%v err=%v, want ErrLocked", ran, err)
	}
}

// Minor 4 (r4 re-review): rotate-recovery's own close of the vault spares
// the recovery key it still delivers, without dropping its registration:
// the key stays in the wipe set throughout, so a real lock at any moment
// (here: right after that close) still wipes it and the delivery sees it.
func TestOwnCloseKeepsKeyRegistered(t *testing.T) {
	var w wipeSet
	keyWiped, otherWiped := false, false
	kp := w.parkFuncs(func() { keyWiped = true })
	op := w.parkFuncs(func() { otherWiped = true })
	defer w.unpark(op)
	w.allExcept(kp) // the operation's own close
	if keyWiped || !otherWiped {
		t.Fatalf("own close: key wiped=%v, other wiped=%v; want false, true", keyWiped, otherWiped)
	}
	if w.isWiped(kp) {
		t.Fatal("the kept key is marked wiped")
	}
	w.all(nil) // a real lock right after
	if !keyWiped {
		t.Fatal("a lock after the own close did not wipe the kept key")
	}
	if w.unpark(kp) {
		t.Fatal("unpark reports the key undelivered-safe although a lock wiped it")
	}
}

// stallCounter blocks Read once armed: a vault Save then stalls while it
// holds v.mu (Save reads the counter under v.mu), as on a hung disk.
type stallCounter struct {
	hw.Counter
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newStallCounter(c hw.Counter) *stallCounter {
	return &stallCounter{Counter: c, entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (c *stallCounter) Read() (uint64, error) {
	if c.armed.CompareAndSwap(true, false) {
		c.entered <- struct{}{}
		<-c.release
	}
	return c.Counter.Read()
}

// gatePresence approves; once armed, it signals and waits first.
type gatePresence struct {
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (p *gatePresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	if p.armed.CompareAndSwap(true, false) {
		p.entered <- struct{}{}
		<-p.release
	}
	return nil
}

// N1 (r4 re-review 2): passwd, past its prompt, waits for v.mu while
// another operation's Save holds it across stuck I/O. No copy of either
// passphrase may be live then (the vault takes it only once it read its
// state): a lock leaves none behind, and passwd fails closed.
func TestPasswdNoCopyBehindStuckSave(t *testing.T) {
	gp := &gatePresence{entered: make(chan struct{}, 1), release: make(chan struct{})}
	var sc *stallCounter
	var cmu sync.Mutex
	var copies [][]byte
	e, c := wipeEnv(t, func(s *Server) {
		sc = newStallCounter(s.Counter)
		s.Counter = sc
		s.Presence = gp
		s.secretCopied = func(b []byte) {
			cmu.Lock()
			copies = append(copies, b)
			cmu.Unlock()
		}
	})
	c2, c3 := e.client(t), e.client(t)
	released := false
	defer func() {
		if !released {
			close(sc.release)
		}
	}()
	gp.armed.Store(true)
	res := make(chan error, 1)
	next := []byte("another long passphrase 42")
	go func() { res <- c.Passwd(pass, next) }()
	<-gp.entered // passwd at its prompt, s.mu released
	sc.armed.Store(true)
	putRes := make(chan error, 1)
	go func() {
		_, err := putMain(c3, PutArgs{Name: "aws", Type: "token"}, []byte("topsecret-value"))
		putRes <- err
	}()
	<-sc.entered // the put's Save holds v.mu (and s.mu), stuck
	close(gp.release)
	time.Sleep(300 * time.Millisecond) // passwd now waits for v.mu
	cmu.Lock()
	for _, b := range copies {
		if !allZero(b) {
			t.Errorf("a passphrase copy is live while passwd waits behind the stuck Save (%d bytes)", len(b))
		}
	}
	cmu.Unlock()
	if err := c2.Lock(); err != nil {
		t.Fatal(err)
	}
	close(sc.release)
	released = true
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("passwd across the lock: %v, want locked", err)
	}
	<-putRes
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("the old passphrase no longer unlocks: %v", err)
	}
}

// N1: an item lock change prepared (values, sealed lock) and waiting for
// s.mu, which an operation stuck in a Save holds, is wiped by a lock; the
// operation fails closed and changes nothing.
func TestPreparedLockChangeWipedBehindStuckSave(t *testing.T) {
	le := newLockEnv(t, &countingPresence{})
	sc := newStallCounter(le.srv.Counter)
	// The vault is open: its counter is the one it was opened with, so
	// swap it by locking and unlocking with the stalling counter.
	if err := le.c.Lock(); err != nil {
		t.Fatal(err)
	}
	le.srv.Counter = sc
	if _, err := le.c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	c2, c3 := le.client(t), le.client(t)
	var pv *vault.Vault
	var pc *vault.Change
	ready := make(chan struct{})
	putRes := make(chan error, 1)
	released := false
	defer func() {
		if !released {
			close(sc.release)
		}
	}()
	le.srv.changePrepared = func(v *vault.Vault, c *vault.Change) {
		pv, pc = v, c
		sc.armed.Store(true)
		go func() {
			_, err := putMain(c3, PutArgs{Name: "aws", Type: "token"}, []byte("topsecret-value"))
			putRes <- err
		}()
		<-sc.entered // the put's Save holds s.mu and v.mu, stuck
		close(ready)
	}
	res := make(chan error, 1)
	go func() { res <- le.c.ItemLockSet("github", []string{"password"}, lockPW) }()
	<-ready
	time.Sleep(200 * time.Millisecond) // lock-set waits for s.mu
	if err := c2.Lock(); err != nil {
		t.Fatal(err)
	}
	if !pv.ChangeWiped(pc) {
		t.Error("the prepared change was not wiped by the lock")
	}
	close(sc.release)
	released = true
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("lock-set across the lock: %v, want ErrLocked", err)
	}
	<-putRes
	le.srv.changePrepared = nil
	if _, err := le.c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if m := mustShow(t, le.c, "github"); m.Locked {
		t.Fatalf("an item lock was set across the lock: %+v", m)
	}
}

// Ruling r4f / N1: device-pin's enrollment (a TPM call, then a file
// write) runs with no copy of the request's secret live: only the PIN,
// cloned out of a step that has ended (the passphrase copy is zeroed).
func TestDevicePINEnrollHoldsNoRequestCopy(t *testing.T) {
	var cmu sync.Mutex
	var copies [][]byte
	var got []byte
	live := -1
	e := newEnv(t, &switchPresence{}, 0, func(s *Server) {
		s.secretCopied = func(b []byte) {
			cmu.Lock()
			copies = append(copies, b)
			cmu.Unlock()
		}
		s.EnrollPIN = func(pin []byte) error {
			got = bytes.Clone(pin)
			cmu.Lock()
			live = 0
			for _, b := range copies {
				if !allZero(b) {
					live++
				}
			}
			cmu.Unlock()
			return nil
		}
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := c.DevicePIN(pass, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if string(got) != "123456" {
		t.Fatalf("enrolled PIN %q", got)
	}
	if live != 0 {
		t.Fatalf("%d copies of the request's secret live during the enrollment", live)
	}
}

// typedPresence is the terminal presence's flow, scripted: on Confirm it
// "types" the passphrase into a fresh buffer and hands it to the agent's
// verifier (soft.PassphraseVerifier), after the test says so.
type typedPresence struct {
	armed   atomic.Bool // only the armed prompt is scripted; others approve
	pass    []byte
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	typed   [][]byte
}

func (p *typedPresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	if !p.armed.CompareAndSwap(true, false) {
		return nil
	}
	verify := soft.PassphraseVerifier(ctx)
	if verify == nil {
		return hw.ErrUnavailable
	}
	p.entered <- struct{}{}
	<-p.release
	buf := bytes.Clone(p.pass)
	p.mu.Lock()
	p.typed = append(p.typed, buf)
	p.mu.Unlock()
	err := verify(buf)
	secmem.Wipe(buf)
	return err
}

// P1 (r4 re-review 3, ruling r4g): the passphrase typed at the terminal
// presence is in a lock's reach at once, even while another operation's
// Save is stuck holding s.mu and v.mu: a lock zeroes the typed buffer and
// every copy, and the approval fails closed.
func TestPresencePassphraseWipedBehindStuckSave(t *testing.T) {
	tp := &typedPresence{pass: pass, entered: make(chan struct{}, 1), release: make(chan struct{})}
	var sc *stallCounter
	var cmu sync.Mutex
	var copies [][]byte
	e, c := wipeEnv(t, func(s *Server) {
		sc = newStallCounter(s.Counter)
		s.Counter = sc
		s.Presence = tp
		s.secretCopied = func(b []byte) {
			cmu.Lock()
			copies = append(copies, b)
			cmu.Unlock()
		}
	})
	c2, c3 := e.client(t), e.client(t)
	released := false
	defer func() {
		if !released {
			close(sc.release)
		}
	}()
	tp.armed.Store(true)
	res := make(chan error, 1)
	go func() { _, err := c.Get("github"); res <- err }()
	<-tp.entered // at the prompt, s.mu released
	sc.armed.Store(true)
	putRes := make(chan error, 1)
	go func() {
		_, err := putMain(c3, PutArgs{Name: "aws", Type: "token"}, []byte("topsecret-value"))
		putRes <- err
	}()
	<-sc.entered // the put's Save holds s.mu and v.mu, stuck
	close(tp.release)
	time.Sleep(300 * time.Millisecond) // the passphrase is typed and being checked
	if err := c2.Lock(); err != nil {
		t.Fatal(err)
	}
	tp.mu.Lock()
	if len(tp.typed) != 1 {
		t.Fatalf("%d passphrases typed", len(tp.typed))
	}
	if !allZero(tp.typed[0]) {
		t.Error("the typed passphrase is not zeroed by the lock")
	}
	tp.mu.Unlock()
	cmu.Lock()
	for _, b := range copies {
		if !allZero(b) {
			t.Errorf("a copy of a secret is live after the lock (%d bytes)", len(b))
		}
	}
	cmu.Unlock()
	close(sc.release)
	released = true
	if err := <-res; err == nil {
		t.Fatal("the reveal was approved across the lock")
	}
	<-putRes
}

// P1, the same for the passphrase an unlock request carries: an unlock
// waiting for s.mu (held by a stuck Save) has its passphrase in the wipe
// set, zeroed by a lock; the unlock then fails "locked".
func TestUnlockPassphraseWipedBehindStuckSave(t *testing.T) {
	var sc *stallCounter
	e, _ := wipeEnv(t, func(s *Server) {
		sc = newStallCounter(s.Counter)
		s.Counter = sc
	})
	c2, c3, c4 := e.client(t), e.client(t), e.client(t)
	released := false
	defer func() {
		if !released {
			close(sc.release)
		}
	}()
	sc.armed.Store(true)
	putRes := make(chan error, 1)
	go func() {
		_, err := putMain(c3, PutArgs{Name: "aws", Type: "token"}, []byte("topsecret-value"))
		putRes <- err
	}()
	<-sc.entered // the put's Save holds s.mu and v.mu, stuck
	res := make(chan error, 1)
	go func() { _, err := c4.Unlock(pass); res <- err }()
	time.Sleep(300 * time.Millisecond) // the unlock waits for s.mu
	bufs, _ := parkedNow(e.srv)
	held := false
	for _, b := range bufs {
		held = held || bytes.Equal(b, pass)
	}
	if !held {
		t.Error("the waiting unlock's passphrase is not in the wipe set")
	}
	if err := c2.Lock(); err != nil {
		t.Fatal(err)
	}
	bufs, _ = parkedNow(e.srv)
	for _, b := range bufs {
		if !allZero(b) {
			t.Errorf("a parked secret is live after the lock (%d bytes)", len(b))
		}
	}
	close(sc.release)
	released = true
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Errorf("the waiting unlock across the lock: %v, want ErrLocked", err)
	}
	<-putRes
	if _, err := c2.Unlock(pass); err != nil {
		t.Fatalf("a fresh unlock: %v", err)
	}
}

// Minor (r4 re-review 3): the idle timer's own lock, with nothing holding
// s.mu (polled without it), is the keyed "idle" entry.
func TestIdleRelockKeyed(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 50*time.Millisecond)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.installed.Load() != nil {
		if time.Now().After(deadline) {
			t.Fatal("vault not re-locked after the idle timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The vault is marked locked before the lock entry is written: poll the
	// log (no s.mu) until the lock entry is there.
	var ev audit.Event
	var ok bool
	deadline = time.Now().Add(5 * time.Second)
	for {
		if ev, ok = lastLockSoFar(e.logPath); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no lock entry after the idle lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ev.Method != "idle" || !ev.Keyed {
		t.Fatalf("idle lock event: %+v; want the keyed \"idle\" entry", ev)
	}
}

// lastLockSoFar returns the last lock entry among the complete lines of
// the log at path (a line being written is skipped, not an error).
func lastLockSoFar(path string) (audit.Event, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return audit.Event{}, false
	}
	if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
		b = b[:i+1]
	} else {
		return audit.Event{}, false
	}
	var last audit.Event
	found := false
	for _, line := range bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n")) {
		var ev audit.Event
		if json.Unmarshal(line, &ev) == nil && ev.Kind == audit.KindLock {
			last, found = ev, true
		}
	}
	return last, found
}
