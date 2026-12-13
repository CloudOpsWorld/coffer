package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"coffer/internal/audit"
)

// Fix round 2 of the residual review.

// tamperLog makes the agent's log fail verification at the next unlock.
func tamperLog(t *testing.T, e *env, c *Client) {
	t.Helper()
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
}

// plantAfterMove puts a file larger than audit.MaxFreshLog at the log path
// right after the quarantine move, then runs then (if set).
func plantAfterMove(t *testing.T, then func()) {
	t.Helper()
	real := quarantineLogFile
	quarantineLogFile = func(p string, stop func() error) (string, string, error) {
		np, sum, err := real(p, stop)
		if err == nil {
			if werr := os.WriteFile(p, bytes.Repeat([]byte("x"), 4*audit.MaxFreshLog), 0o600); werr != nil {
				t.Error(werr)
			}
			if then != nil {
				then()
			}
		}
		return np, sum, err
	}
	t.Cleanup(func() { quarantineLogFile = real })
}

// A large file put at the log path after the quarantine move is not read
// beyond the fresh-log cap: the unlock fails closed with that reason.
func TestLargeFileAfterQuarantineMoveRefused(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c := e.client(t)
	tamperLog(t, e, c)
	plantAfterMove(t, nil)
	_, err := c.Unlock(pass)
	if err == nil || !strings.Contains(err.Error(), "not the one just started") {
		t.Fatalf("unlock with a large file after the move = %v, want the fresh-log cap refusal", err)
	}
	if st, err := c.Status(); err != nil || st.Unlocked {
		t.Fatalf("unlocked=%v, %v", st.Unlocked, err)
	}
	// The error names the side file the log was moved to (N2).
	sides, err2 := audit.SideLogs(e.logPath)
	if err2 != nil || len(sides) != 1 {
		t.Fatalf("side logs %v, %v", sides, err2)
	}
	first := sides[0]
	if !strings.Contains(err.Error(), filepath.Base(first)) {
		t.Fatalf("unlock error %q does not name the side file %s", err, filepath.Base(first))
	}
	// The next unlock quarantines the planted file in its turn and reports
	// both moves: its own and the carried one (N2, N3).
	quarantineLogFile = audit.QuarantineStopSum
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatal(err)
	}
	if info.LogQuarantined == "" || info.LogQuarantined == first || len(info.EarlierQuarantined) != 1 || info.EarlierQuarantined[0] != first {
		t.Fatalf("unlock reports %q and earlier %q, want a new one and earlier %q", info.LogQuarantined, info.EarlierQuarantined, first)
	}
}

// Shutdown right after the move (with the large file planted) returns
// promptly and leaves no vault installed.
func TestShutdownAfterQuarantineMovePrompt(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c, c2 := e.client(t), e.client(t)
	tamperLog(t, e, c)
	sd := make(chan error, 1)
	plantAfterMove(t, func() { go func() { sd <- c2.Shutdown() }() })
	res := make(chan error, 1)
	go func() { _, err := c.Unlock(pass); res <- err }()
	if err := promptly(t, "shutdown", func() error { return <-sd }); err != nil {
		t.Fatal(err)
	}
	if err := promptly(t, "unlock", func() error { return <-res }); err == nil {
		t.Fatal("unlock succeeded")
	}
	e.srv.mu.Lock()
	unlocked := e.srv.v != nil
	e.srv.mu.Unlock()
	if unlocked {
		t.Fatal("vault installed")
	}
}

// Locked-time writes open the log through openTailLog, never a whole-log
// open, and need nothing from the vault file: a refusal while locked is
// recorded even if the vault file is not a readable vault.
func TestLockedWriteOpensTailOnly(t *testing.T) {
	var srv *Server
	underMu, opens := slowLogOpens(t, &srv)
	var tails atomic.Int64
	real := openTailLog
	openTailLog = func(p string, id []byte) (*audit.Log, error) { tails.Add(1); return real(p, id) }
	t.Cleanup(func() { openTailLog = real })
	e := newEnv(t, &countingPresence{}, 0, func(s *Server) { srv = s })
	// The vault file's content is never read under s.mu (a FIFO or a huge
	// file there must not stall it): garbage in its place changes nothing.
	if err := os.WriteFile(e.vaultPath, bytes.Repeat([]byte("g"), 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.client(t)
	if _, err := c.Get("github"); !errors.Is(err, ErrLocked) {
		t.Fatalf("get while locked = %v", err)
	}
	if tails.Load() != 1 || opens.Load() != 0 || underMu.Load() != 0 {
		t.Fatalf("tail opens %d, whole-log opens %d (%d under s.mu)", tails.Load(), opens.Load(), underMu.Load())
	}
	var denied bool
	for _, ev := range e.events(t) {
		denied = denied || ev.Kind == audit.KindDenied && ev.Decision == "locked"
	}
	if !denied {
		t.Fatal("the locked refusal was not recorded")
	}
}
