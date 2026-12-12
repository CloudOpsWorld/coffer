//go:build linux && dbusint

package linuxhw

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"coffer/internal/dbus"
	"coffer/internal/hw"
)

func realSystemBus(t *testing.T) *dbus.Conn {
	t.Helper()
	if _, err := os.Stat(dbus.SystemBusSocket); err != nil {
		t.Skip("no system bus:", err)
	}
	c, err := dbus.SystemBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	body, err := c.Call(dbus.BusName, string(dbus.BusPath), dbus.BusInterface, "NameHasOwner", login1Name)
	if err != nil {
		t.Fatal(err)
	}
	if has, _ := body[0].(bool); !has {
		t.Skip("systemd-logind is not running")
	}
	return c
}

// LockEvents subscribes against the real logind (no events are caused).
func TestRealLockEvents(t *testing.T) {
	c := realSystemBus(t)
	owner, err := c.GetNameOwner(context.Background(), login1Name)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ownSession(context.Background(), c, owner)
	t.Logf("own session: %q (%v)", sess, err)
	if err == nil {
		si, err := sessionProps(context.Background(), c, owner, sess)
		t.Logf("session: %+v (%v); local active: %v", si, err, si.localActive())
	}
	if _, err := LockEvents(c); err != nil {
		t.Fatal(err)
	}
}

// Audit D-01 against the real logind: setting coffer's own session's
// LockedHint (what a desktop's screen locker does) is a screen-lock event.
// The hint is set back to false afterwards. Skips without a session.
func TestRealLockedHint(t *testing.T) {
	c := realSystemBus(t)
	owner, err := c.GetNameOwner(context.Background(), login1Name)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ownSession(context.Background(), c, owner)
	if err != nil {
		t.Skip("no session:", err)
	}
	ev, err := LockEvents(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(login1Name, string(sess), login1Session, "SetLockedHint", true); err != nil {
		t.Skip("SetLockedHint refused:", err)
	}
	t.Cleanup(func() { c.Call(login1Name, string(sess), login1Session, "SetLockedHint", false) })
	select {
	case e := <-ev:
		if e != EventScreenLock {
			t.Fatal(e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no screen-lock event for LockedHint=true")
	}
}

// Without an active local session or without fprintd, the presence is
// unavailable (never denied, never granted). Only reads: if a session
// and a reader exist, the test skips rather than ask for a finger.
func TestRealFprintdUnavailable(t *testing.T) {
	c := realSystemBus(t)
	owner, _ := c.GetNameOwner(context.Background(), login1Name)
	if sess, err := ownSession(context.Background(), c, owner); err == nil {
		if si, err := sessionProps(context.Background(), c, owner, sess); err == nil && si.localActive() {
			body, _ := c.Call(dbus.BusName, string(dbus.BusPath), dbus.BusInterface, "ListActivatableNames")
			if names, _ := body[0].([]string); contains(names, fprintName) {
				t.Skip("active local session with fprintd: would prompt for a finger")
			}
		}
	}
	err := NewFprintdPresence(c).Confirm(context.Background(), hw.Prompt{Item: "x", Reason: "test"})
	if !errors.Is(err, hw.ErrUnavailable) {
		t.Fatal(err)
	}
	t.Log(err)
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}
