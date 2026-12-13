package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
)

// Fix round 1 of the residual review: what a whole-log read would cost on a
// large log is simulated by slowLogOpens, so a tiny test log no longer
// hides a read under s.mu.

// slowLogOpens makes every whole-log open (openFullLog) behave like a long
// read that checks its stop between blocks: it waits up to 20 s, ending
// early (with the stop error) once stop fails. An open made while s.mu is
// held is counted in underMu (and not slowed, so the test does not hang).
func slowLogOpens(t *testing.T, srv **Server) (underMu, opens *atomic.Int64) {
	t.Helper()
	underMu, opens = new(atomic.Int64), new(atomic.Int64)
	real := openFullLog
	openFullLog = func(p string, id []byte, stop func() error) (*audit.Log, error) {
		opens.Add(1)
		if s := *srv; s != nil {
			if s.mu.TryLock() {
				s.mu.Unlock()
			} else {
				underMu.Add(1)
				return real(p, id, stop)
			}
		}
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if stop != nil {
				if err := stop(); err != nil {
					return nil, err
				}
			}
		}
		return real(p, id, stop)
	}
	t.Cleanup(func() { openFullLog = real })
	return underMu, opens
}

// waitOpens waits until opens reaches n.
func waitOpens(t *testing.T, opens *atomic.Int64, n int64) {
	t.Helper()
	for deadline := time.Now().Add(prompt); opens.Load() < n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("log open not reached")
		}
	}
}

// promptly runs fn and fails the test if it takes longer than prompt.
func promptly(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(prompt):
		t.Fatalf("%s did not return promptly", what)
		return nil
	}
}

// (a, b) A lock during an unlock's (long) log open returns promptly, the
// unlock is refused promptly, the refusal queued meanwhile is recorded, and
// no whole-log open runs under s.mu afterwards.
func TestLockDuringLongUnlockLogOpen(t *testing.T) {
	var srv *Server
	underMu, opens := slowLogOpens(t, &srv)
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { srv = s })
	c1, c2 := e.client(t), e.client(t)
	res := make(chan error, 1)
	go func() { _, err := c1.Unlock(pass); res <- err }()
	waitOpens(t, opens, 1)
	if _, err := c2.Get("github"); !errors.Is(err, ErrLocked) {
		t.Fatalf("get during unlock = %v", err)
	}
	if err := promptly(t, "lock", c2.Lock); err != nil {
		t.Fatal(err)
	}
	if err := promptly(t, "unlock", func() error { return <-res }); !errors.Is(err, ErrLocked) {
		t.Fatalf("unlock across a lock = %v, want ErrLocked", err)
	}
	if n := underMu.Load(); n != 0 {
		t.Fatalf("%d whole-log opens ran under s.mu", n)
	}
	var denied bool
	for _, ev := range e.events(t) {
		denied = denied || ev.Kind == audit.KindDenied && ev.Decision == "locked"
	}
	if !denied {
		t.Fatal("the refusal queued during the open is not in the log")
	}
}

// (c) Shutdown during an unlock's (long) log open returns promptly; the
// vault is not installed and no whole-log open runs under s.mu.
func TestShutdownDuringLongUnlockLogOpen(t *testing.T) {
	var srv *Server
	underMu, opens := slowLogOpens(t, &srv)
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { srv = s })
	c1, c2 := e.client(t), e.client(t)
	res := make(chan error, 1)
	go func() { _, err := c1.Unlock(pass); res <- err }()
	waitOpens(t, opens, 1)
	if err := promptly(t, "shutdown", c2.Shutdown); err != nil {
		t.Fatal(err)
	}
	if err := promptly(t, "unlock", func() error { return <-res }); err == nil {
		t.Fatal("unlock across shutdown succeeded")
	}
	if n := underMu.Load(); n != 0 {
		t.Fatalf("%d whole-log opens ran under s.mu", n)
	}
	e.srv.mu.Lock()
	unlocked := e.srv.v != nil
	e.srv.mu.Unlock()
	if unlocked {
		t.Fatal("vault installed after shutdown")
	}
}

// (I1) A lock request takes effect (lockEvents) even while s.mu is held,
// so an unlock under way sees it without waiting for s.mu.
func TestLockEventCountedBeforeMutex(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c := e.client(t)
	for _, op := range []struct {
		name string
		fn   func() error
	}{{"lock", c.Lock}, {"shutdown", e.client(t).Shutdown}} {
		n := e.srv.lockEvents.Load()
		e.srv.mu.Lock()
		done := make(chan error, 1)
		go func() { done <- op.fn() }()
		seen := false
		for deadline := time.Now().Add(prompt); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if e.srv.lockEvents.Load() != n {
				seen = true
				break
			}
		}
		e.srv.mu.Unlock()
		<-done
		if !seen {
			t.Fatalf("%s: lockEvents not bumped while s.mu was held", op.name)
		}
	}
}

// (d) A lock that lands after the quarantine move wipes the vault being
// unlocked at once (residual r4: secrets first), so the fresh log is not
// anchored then. The next unlock moves that never-anchored log aside too,
// but rebases on the FIRST side file (residual r4d): the log verifies as
// rebased from it and the history in it stays reachable and verified.
// Neither move is lost: that unlock reports both.
func TestLockAfterQuarantineMoveKeepsRebase(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c, c2 := e.client(t), e.client(t)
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
	b = bytes.Replace(b, []byte(`"item":"github"`), []byte(`"item":"gitlab"`), 1)
	if err := os.WriteFile(e.logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	real := quarantineLogFile
	var moved string
	quarantineLogFile = func(p string, stop func() error) (string, string, error) {
		np, sum, err := real(p, stop)
		moved = np
		if err == nil {
			if lerr := c2.Lock(); lerr != nil {
				t.Errorf("lock: %v", lerr)
			}
		}
		return np, sum, err
	}
	t.Cleanup(func() { quarantineLogFile = real })
	if _, err := c.Unlock(pass); !errors.Is(err, ErrLocked) {
		t.Fatalf("unlock with a lock after the move = %v, want ErrLocked", err)
	}
	quarantineLogFile = real
	if moved == "" {
		t.Fatal("no quarantine")
	}
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatal(err)
	}
	// The refused unlock's move is reported as earlier, this unlock's as
	// its own.
	if info.LogQuarantined == "" || info.LogQuarantined == moved ||
		len(info.EarlierQuarantined) != 1 || info.EarlierQuarantined[0] != moved {
		t.Fatalf("unlock reports %q, earlier %q; want a new move and earlier [%s]",
			info.LogQuarantined, info.EarlierQuarantined, moved)
	}
	sides, err := audit.SideLogs(e.logPath)
	if err != nil || len(sides) != 2 {
		t.Fatalf("side logs %v, %v; want two", sides, err)
	}
	rep, err := c.AuditVerify()
	if err != nil || !rep.Rebased || rep.QuarantinedName != filepath.Base(moved) {
		t.Fatalf("verify: %+v, %v (want rebased from %s)", rep, err, filepath.Base(moved))
	}
	// Item history reaches the first side file through the rebase anchor,
	// exactly as after an uninterrupted quarantine: it is checked against
	// the old head (this test's edit makes that check fail at the edited
	// entry), never reported as "not anchored by the current log", which
	// is what a second rebase on the never-anchored log gave.
	h, err := c.ItemHistory("github", time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	for _, r := range h.Records {
		if strings.Contains(r.Gap, "not anchored") {
			t.Fatalf("history: %s: %s", r.Source, r.Gap)
		}
		if r.Source == filepath.Base(moved) {
			reached = true
		}
	}
	if !reached {
		t.Fatalf("history does not reach the first side file %s: %+v", filepath.Base(moved), h.Records)
	}
}
