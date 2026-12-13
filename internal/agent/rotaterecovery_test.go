package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/vault"
)

// recoveryPub returns the vault file's backup-signing public key, which
// rotate-recovery replaces with the recovery key.
func recoveryPub(t *testing.T, e *env) string {
	t.Helper()
	b, err := os.ReadFile(e.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(fi.BackupSignPub)
}

// V-AB-02: the requester goes away after approving, before the rotation:
// nothing is rotated, and the refusal is on record as "cancelled".
func TestRotateRecoveryRequesterGoneBeforeRotation(t *testing.T) {
	e := newEnv(t, &recPresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	before := recoveryPub(t, e)
	e.srv.beforeKeyOp = func(ctx context.Context) {
		c.conn.Close()
		waitDone(t, ctx)
	}
	if k, err := c.RotateRecovery(pass); err == nil || k != nil {
		t.Fatalf("rotate-recovery for a client that is gone: %q %v", k, err)
	}
	e.srv.mu.Lock()
	e.srv.mu.Unlock() // the request has finished
	if _, ok := lastOfKind(e.events(t), audit.KindRotateRecovery); ok {
		t.Fatal("rotate-recovery recorded although nothing was rotated")
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != "cancelled" || ev.Method != "rotate-recovery" {
		t.Fatalf("denied entry %+v", ev)
	}
	if recoveryPub(t, e) != before {
		t.Fatal("recovery key rotated for a requester that was gone")
	}
}

// V-AB-02: the requester goes away after the rotation was saved: the
// rotation stands, and the audit entry says the key was not delivered
// (never "released to the requester").
func TestRotateRecoveryRequesterGoneAfterRotation(t *testing.T) {
	e := newEnv(t, &recPresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	before := recoveryPub(t, e)
	e.srv.afterRotateSave = func(ctx context.Context) {
		c.conn.Close()
		waitDone(t, ctx)
	}
	if k, err := c.RotateRecovery(pass); err == nil || k != nil {
		t.Fatalf("client that is gone got %q %v", k, err)
	}
	e.srv.mu.Lock()
	e.srv.mu.Unlock()
	ev, ok := lastOfKind(e.events(t), audit.KindRotateRecovery)
	if !ok || !ev.Keyed || ev.Method != "rotated; key not delivered (requester gone)" {
		t.Fatalf("rotate-recovery entry %+v", ev)
	}
	if recoveryPub(t, e) == before {
		t.Fatal("the rotation does not stand")
	}
}

// V-AB-02: the audit log hand-off fails after the rotation was saved: the
// rotation stands and the key is still returned; the vault is locked (no
// keyed append before the hand-off is anchored), and the log records the
// rotation as in effect with the hand-off error, never "discarded".
func TestRotateRecoveryHandoverFailureAudited(t *testing.T) {
	e := newEnv(t, &recPresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	e.srv.logHandoverErr = func() error { return errors.New("injected hand-off failure") }
	k, err := c.RotateRecovery(pass)
	if err != nil || len(k) == 0 {
		t.Fatalf("rotate-recovery: %q %v (the rotation stands: the key must be returned)", k, err)
	}
	e.srv.logHandoverErr = nil
	if st, err := c.Status(); err != nil || st.Unlocked {
		t.Fatalf("status after a failed hand-off: %+v %v", st, err)
	}
	evs := e.events(t)
	for _, ev := range evs {
		if strings.Contains(ev.Method, "discarded") {
			t.Fatalf("entry says discarded: %+v", ev)
		}
	}
	ev, ok := lastOfKind(evs, audit.KindRotateRecovery)
	if !ok || !strings.Contains(ev.Method, "rotated; new recovery key in effect") ||
		!strings.Contains(ev.Method, "released to the requester") ||
		!strings.Contains(ev.Method, "injected hand-off failure") {
		t.Fatalf("rotate-recovery entry %+v", ev)
	}
	// The new key opens the vault; the next unlock completes the hand-off.
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("unlock after a failed hand-off: %v", err)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindLogKeyRotated); !ok {
		t.Fatal("hand-off not completed at the next unlock")
	}
}

func waitDone(t *testing.T, ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Error("the request context did not end after the client went away")
	}
}
