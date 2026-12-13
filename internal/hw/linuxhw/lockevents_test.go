//go:build linux

package linuxhw

import (
	"strings"
	"testing"
	"time"

	"coffer/internal/dbus"
	"coffer/internal/dbus/dbustest"
)

const sessIface = "org.freedesktop.login1.Session"

func propsChanged(b *dbustest.Bus, sender string, path dbus.ObjectPath, iface string, changed map[string]dbus.Variant, invalidated ...string) {
	if invalidated == nil {
		invalidated = []string{}
	}
	b.Emit(sender, path, "org.freedesktop.DBus.Properties", "PropertiesChanged", iface, changed, invalidated)
}

func boolProp(v bool) dbus.Variant { return dbus.Variant{Sig: "b", Value: v} }

func noEvent(t *testing.T, ev <-chan string) {
	t.Helper()
	select {
	case e := <-ev:
		t.Fatalf("unexpected event %q", e)
	case <-time.After(150 * time.Millisecond):
	}
}

// Audit D-01: desktops lock the screen themselves and only set the
// session's LockedHint (no Session.Lock signal). A LockedHint=true change
// from logind for coffer's session is a screen lock, and so is the
// session becoming inactive (a switch to another session or VT).
// Look-alikes from other peers, other sessions or other interfaces, and
// changes the other way, are not.
func TestLockEventsLockedHint(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	b := f.bus
	locked := map[string]dbus.Variant{"LockedHint": boolProp(true)}
	propsChanged(b, ":1.66", fakeSession, sessIface, locked)
	propsChanged(b, fakeLogind, fakeSession2, sessIface, locked)
	propsChanged(b, fakeLogind, fakeSession, "org.freedesktop.login1.User", locked)
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{"LockedHint": boolProp(false)})
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{"Active": boolProp(true), "IdleHint": boolProp(true)})
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{"LockedHint": {Sig: "s", Value: "true"}})
	noEvent(t, ev)

	propsChanged(b, fakeLogind, fakeSession, sessIface, locked)
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	// The switch away from coffer's session.
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{"Active": boolProp(false)})
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	// Invalidated without a value: re-read from logind.
	f.mu.Lock()
	f.locked = false
	f.mu.Unlock()
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{}, "LockedHint")
	noEvent(t, ev)
	f.mu.Lock()
	f.locked = true
	f.mu.Unlock()
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{}, "LockedHint")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
}

// Audit D-03: the session is not resolved once for good. When coffer's
// session ends (logout), that is treated as a lock and the session is
// resolved again: locks of the new display session are watched, the old
// one's are not.
func TestLockEventsSessionReplaced(t *testing.T) {
	f := local()
	f.byPID = false // the agent runs as a user service: User.Display
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.display = fakeSession2
	f.mu.Unlock()
	f.bus.Emit(":1.66", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionRemoved", "1", fakeSession)
	noEvent(t, ev)
	f.bus.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionRemoved", "1", fakeSession)
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	waitMatchN(t, f.bus, "path='"+string(fakeSession2)+"'", 2)
	f.bus.Emit(fakeLogind, fakeSession, sessIface, "Lock")
	noEvent(t, ev)
	f.bus.Emit(fakeLogind, fakeSession2, sessIface, "Lock")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	for _, m := range f.bus.Matches() {
		if strings.Contains(m, "path='"+string(fakeSession)+"'") {
			t.Fatalf("old session still watched: %q", f.bus.Matches())
		}
	}
}

// Audit D-03: without a session at start, a session that appears later
// (a graphical login while the agent runs) is picked up; if it is already
// locked, that is reported at once.
func TestLockEventsSessionNew(t *testing.T) {
	f := local()
	f.byPID = false
	f.display = "/"
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	if m := f.bus.Matches(); len(m) != 4 { // no session: no Lock, no PropertiesChanged
		t.Fatalf("matches %q", m)
	}
	f.mu.Lock()
	f.display = fakeSession2
	f.mu.Unlock()
	f.bus.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionNew", "2", fakeSession2)
	waitMatchN(t, f.bus, "path='"+string(fakeSession2)+"'", 2)
	noEvent(t, ev)
	propsChanged(f.bus, fakeLogind, fakeSession2, sessIface, map[string]dbus.Variant{"LockedHint": boolProp(true)})
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}

	// A new session that is already locked when it is picked up.
	f2 := local()
	f2.byPID = false
	f2.display = "/"
	sys2 := newFakeSystem(t, f2)
	ev2, err := LockEvents(sys2)
	if err != nil {
		t.Fatal(err)
	}
	f2.mu.Lock()
	f2.display, f2.locked = fakeSession2, true
	f2.mu.Unlock()
	f2.bus.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionNew", "2", fakeSession2)
	if got := next(t, ev2); got != EventScreenLock {
		t.Fatal(got)
	}
}

func waitMatchN(t *testing.T, b *dbustest.Bus, sub string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		for _, m := range b.Matches() {
			if strings.Contains(m, sub) {
				n++
			}
		}
		if n >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fewer than %d match rules with %q: %q", want, sub, b.Matches())
}

// Controller ruling on the D-03 fix (fail closed): moving the watcher from
// one session to another is a lock, then the new session is watched; a
// new session of another user changes nothing.
func TestLockEventsSwitchLocks(t *testing.T) {
	f := local()
	f.byPID = false
	f.otherUser = true
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.display = fakeSession2 // would be picked if the new session counted
	f.mu.Unlock()
	f.bus.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionNew", "2", fakeSession2)
	noEvent(t, ev)
	for _, m := range f.bus.Matches() {
		if strings.Contains(m, string(fakeSession2)) {
			t.Fatalf("another user's session watched: %q", f.bus.Matches())
		}
	}

	f.mu.Lock()
	f.otherUser = false
	f.mu.Unlock()
	f.bus.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionNew", "2", fakeSession2)
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	waitMatchN(t, f.bus, "path='"+string(fakeSession2)+"'", 2)
	noEvent(t, ev)
	f.bus.Emit(fakeLogind, fakeSession2, sessIface, "Lock")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
}

// Controller ruling on the D-03 fix: a session that cannot be resolved
// again while one is watched re-locks and keeps the watched session's
// subscriptions (never drops to "no session").
func TestLockEventsResolveErrorLocksAndKeeps(t *testing.T) {
	f := local()
	f.byPID = false
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.noUser = true
	f.mu.Unlock()
	f.bus.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "SessionNew", "2", fakeSession2)
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	noEvent(t, ev)
	if m := f.bus.Matches(); len(m) != 6 {
		t.Fatalf("subscriptions changed: %q", m)
	}
	f.bus.Emit(fakeLogind, fakeSession, sessIface, "Lock")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
}

// V-CDE-03 (fail closed): a LockedHint or Active that is only invalidated
// and cannot be read again is a lock; so is a LockedHint that cannot be
// read after logind restarts (new owner).
func TestLockEventsUnreadablePropertyLocks(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	b := f.bus
	// Readable and not locked: nothing.
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{}, "Active")
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{}, "LockedHint")
	noEvent(t, ev)
	f.mu.Lock()
	f.propErr = true
	f.mu.Unlock()
	for _, name := range []string{"LockedHint", "Active"} {
		propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{}, name)
		if got := next(t, ev); got != EventScreenLock {
			t.Fatalf("%s unreadable: %q", name, got)
		}
	}
	// Other invalidated properties are not re-read.
	propsChanged(b, fakeLogind, fakeSession, sessIface, map[string]dbus.Variant{}, "IdleHint")
	noEvent(t, ev)
	// logind restarts and its LockedHint cannot be read: a lock.
	b.SetOwner("org.freedesktop.login1", ":1.77")
	b.Emit(dbus.BusName, dbus.BusPath, dbus.BusInterface, "NameOwnerChanged", "org.freedesktop.login1", fakeLogind, ":1.77")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatalf("owner change, LockedHint unreadable: %q", got)
	}
}
