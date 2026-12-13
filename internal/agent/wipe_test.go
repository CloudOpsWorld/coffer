package agent

import (
	"bytes"
	"context"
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
	"coffer/internal/ipc"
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
	quarantineLogFile = func(p string, stop func() error) (string, error) {
		np, err := real(p, stop)
		if err != nil {
			return np, err
		}
		return np, errors.New("planted failure after the move")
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
	idleDecided = func() {
		if once.CompareAndSwap(false, true) {
			// A use lands after the decision (as an operation's
			// touchLocked under s.mu would).
			e.srv.mu.Lock()
			e.srv.touchLocked()
			e.srv.mu.Unlock()
		}
	}
	t.Cleanup(func() { idleDecided = func() {} })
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
	sock := endpoint(t, dir)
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
	// Serve returned with the stuck operation still holding the log (the
	// process would exit): release it and close the log so the directory
	// can be removed.
	defer func() {
		close(g.release)
		<-getDone
		srv.mu.Lock()
		if srv.log != nil {
			srv.log.Close()
			srv.log = nil
		}
		srv.mu.Unlock()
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
