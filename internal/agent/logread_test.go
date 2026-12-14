package agent

import (
	"errors"
	"testing"
	"time"

	"coffer/internal/audit"
)

// Whole-log reads (item-history, audit-verify) and the log open of an
// unlock never hold up locking: they read outside s.mu, one at a time.

// prompt is how long a request that must not wait on a log read may take.
const prompt = 5 * time.Second

// reach bounds the wait for an operation to get to a test hook. It is no
// promptness contract: the way there may run the passphrase KDF (twice for
// passwd), many seconds under -race on a loaded runner. It only turns a
// hang into a failure.
const reach = 2 * time.Minute

// gate blocks a test hook until released, telling the test once entered.
type gate struct {
	entered chan struct{}
	release chan struct{}
}

func newGate() *gate { return &gate{entered: make(chan struct{}, 8), release: make(chan struct{})} }

func (g *gate) hook() {
	g.entered <- struct{}{}
	<-g.release
}

func (g *gate) wait(t *testing.T) {
	t.Helper()
	g.waitOr(t, nil)
}

// waitOr is wait that also fails at once, with the operation's error, if
// the operation ends (on res) without reaching the hook.
func (g *gate) waitOr(t *testing.T, res <-chan error) {
	t.Helper()
	select {
	case <-g.entered:
	case err := <-res:
		close(g.release)
		t.Fatalf("the operation ended without reaching the hook: %v", err)
	case <-time.After(reach):
		close(g.release)
		t.Fatal("hook not reached")
	}
}

// within runs fn and fails the test (releasing g) if it does not return
// promptly.
func within(t *testing.T, g *gate, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(prompt):
		close(g.release)
		<-done
		t.Fatalf("%s waited for the log read", what)
		return nil
	}
}

// logReadEnv is an unlocked env whose whole-log reads stop at g.
func logReadEnv(t *testing.T, g *gate) (*env, *Client) {
	t.Helper()
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { s.afterLogSnapshot = g.hook })
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	return e, c
}

func testLockDuringRead(t *testing.T, read func(c *Client) error) {
	g := newGate()
	e, _ := logReadEnv(t, g)
	c1 := e.client(t)
	res := make(chan error, 1)
	go func() { res <- read(c1) }()
	g.wait(t)
	if err := within(t, g, "lock", e.client(t).Lock); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	if st, err := e.client(t).Status(); err != nil || st.Unlocked {
		close(g.release)
		t.Fatalf("after lock: unlocked=%v, %v", st.Unlocked, err)
	}
	close(g.release)
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("read across a lock = %v, want ErrLocked", err)
	}
}

func TestLockDuringHistoryRead(t *testing.T) {
	testLockDuringRead(t, func(c *Client) error {
		_, err := c.ItemHistory("github", time.Time{}, 0)
		return err
	})
}

func TestLockDuringAuditVerify(t *testing.T) {
	testLockDuringRead(t, func(c *Client) error {
		_, err := c.AuditVerify()
		return err
	})
}

// A second whole-log read while one runs is refused at once (busy) and
// writes no audit entry; the first one still answers.
func TestConcurrentLogReadBusy(t *testing.T) {
	g := newGate()
	e, _ := logReadEnv(t, g)
	c1 := e.client(t)
	res := make(chan error, 1)
	go func() {
		_, err := c1.ItemHistory("github", time.Time{}, 0)
		res <- err
	}()
	g.wait(t)
	mark := len(e.events(t))
	c2 := e.client(t)
	err := within(t, g, "second history", func() error { _, err := c2.ItemHistory("github", time.Time{}, 0); return err })
	if !errors.Is(err, ErrBusy) {
		close(g.release)
		t.Fatalf("second history = %v, want ErrBusy", err)
	}
	err = within(t, g, "verify", func() error { _, err := c2.AuditVerify(); return err })
	if !errors.Is(err, ErrBusy) {
		close(g.release)
		t.Fatalf("verify during history = %v, want ErrBusy", err)
	}
	if n := len(e.events(t)); n != mark {
		close(g.release)
		t.Fatalf("busy refusals wrote %d audit entries", n-mark)
	}
	close(g.release)
	if err := <-res; err != nil {
		t.Fatalf("first history: %v", err)
	}
	// The slot is free again.
	e.srv.mu.Lock()
	e.srv.afterLogSnapshot = nil
	e.srv.mu.Unlock()
	if _, err := c2.AuditVerify(); err != nil {
		t.Fatalf("verify after the read: %v", err)
	}
}

// Entries appended after the snapshot are not read; the snapshot prefix
// still verifies, and history shows the item up to the snapshot.
func TestLogReadCoversSnapshotPrefix(t *testing.T) {
	g := newGate()
	e, _ := logReadEnv(t, g)
	type out struct {
		h   audit.History
		err error
	}
	c1 := e.client(t)
	res := make(chan out, 1)
	go func() {
		h, err := c1.ItemHistory("github", time.Time{}, 0)
		res <- out{h, err}
	}()
	g.wait(t)
	c2 := e.client(t)
	if err := within(t, g, "reveal", func() error { _, err := c2.Get("github"); return err }); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	close(g.release)
	o := <-res
	if o.err != nil {
		t.Fatalf("history: %v", o.err)
	}
	if n := len(historyEvents(o.h)); n != 1 {
		t.Fatalf("history has %d events, want the 1 reveal before the snapshot", n)
	}
	// Verify (no hook) sees both reveals and the full log verifies.
	e.srv.mu.Lock()
	e.srv.afterLogSnapshot = nil
	e.srv.mu.Unlock()
	if _, err := c2.AuditVerify(); err != nil {
		t.Fatal(err)
	}
	h, err := c2.ItemHistory("github", time.Time{}, 0)
	if err != nil || len(historyEvents(h)) != 2 {
		t.Fatalf("history after: %d events, %v", len(historyEvents(h)), err)
	}
}

// A lock requested while an unlock is opening the audit log completes at
// once; the unlock is refused (ErrLocked) and a refusal made meanwhile is
// still recorded.
func TestLockDuringUnlockLogOpen(t *testing.T) {
	g := newGate()
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { s.beforeOpenLog = g.hook })
	c1 := e.client(t)
	res := make(chan error, 1)
	go func() {
		_, err := c1.Unlock(pass)
		res <- err
	}()
	g.wait(t)
	c2 := e.client(t)
	if err := within(t, g, "refused get", func() error { _, err := c2.Get("github"); return err }); !errors.Is(err, ErrLocked) {
		close(g.release)
		t.Fatalf("get during unlock = %v, want ErrLocked", err)
	}
	if err := within(t, g, "lock", c2.Lock); err != nil {
		close(g.release)
		t.Fatal(err)
	}
	close(g.release)
	if err := <-res; !errors.Is(err, ErrLocked) {
		t.Fatalf("unlock across a lock = %v, want ErrLocked", err)
	}
	if st, err := c2.Status(); err != nil || st.Unlocked {
		t.Fatalf("unlocked=%v, %v", st.Unlocked, err)
	}
	evs := e.events(t)
	var denied, failed bool
	for _, ev := range evs {
		denied = denied || ev.Kind == audit.KindDenied && ev.Decision == "locked"
		failed = failed || ev.Kind == audit.KindUnlockFailed && ev.Decision == "locked"
	}
	if !denied || !failed {
		t.Fatalf("log misses the refusal (%v) or the refused unlock (%v): %+v", denied, failed, evs)
	}
	// The stopped log open quarantined nothing.
	if sides, err := audit.SideLogs(e.logPath); err != nil || len(sides) != 0 {
		t.Fatalf("side logs after a stopped unlock: %v, %v", sides, err)
	}
	// A later unlock works and the log verifies.
	e.srv.mu.Lock()
	e.srv.beforeOpenLog = nil
	e.srv.mu.Unlock()
	if _, err := c2.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.AuditVerify(); err != nil {
		t.Fatal(err)
	}
}

// Shutdown during an unlock's log open answers promptly, and the log is
// closed by then.
func TestShutdownDuringUnlockLogOpen(t *testing.T) {
	g := newGate()
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { s.beforeOpenLog = g.hook })
	c1 := e.client(t)
	res := make(chan error, 1)
	go func() {
		_, err := c1.Unlock(pass)
		res <- err
	}()
	g.wait(t)
	c2 := e.client(t)
	sd := make(chan error, 1)
	go func() { sd <- c2.Shutdown() }()
	// Shutdown waits for the log open to end; the open stops at the next
	// read once released, so shutdown answers right after.
	time.Sleep(50 * time.Millisecond)
	close(g.release)
	select {
	case err := <-sd:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(prompt):
		t.Fatal("shutdown did not answer")
	}
	// ErrLocked, or the connection closed by the ending Serve first.
	if err := <-res; err == nil {
		t.Fatal("unlock across shutdown succeeded")
	}
	e.srv.mu.Lock()
	open, unlocked := e.srv.log != nil, e.srv.v != nil
	e.srv.mu.Unlock()
	if open || unlocked {
		t.Fatalf("after shutdown: log open %v, vault unlocked %v", open, unlocked)
	}
}
