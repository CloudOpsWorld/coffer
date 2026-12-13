//go:build linux

package linuxhw

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"coffer/internal/dbus"
	"coffer/internal/dbus/dbustest"
	"coffer/internal/hw"
)

// In-process fake system bus over a socketpair: logind (":1.3") and
// fprintd (":1.4") are simulated by one handler.
const (
	fakeLogind     = ":1.3"
	fakeFprintd    = ":1.4"
	fakeSession    = dbus.ObjectPath("/org/freedesktop/login1/session/_31")
	fakeDevice     = dbus.ObjectPath("/net/reactivated/Fprint/Device/0")
	managerSession = dbus.ObjectPath("/org/freedesktop/login1/session/c2")
	fakeSession2   = dbus.ObjectPath("/org/freedesktop/login1/session/_32")
)

type fakeSystem struct {
	mu        sync.Mutex
	bus       *dbustest.Bus
	byPID     bool // GetSessionByPID succeeds (else fall back to User.Display)
	active    bool
	remote    bool
	typ       string
	noDevice  bool
	noPrints  bool
	verify    func(b *dbustest.Bus) // run after VerifyStart's reply
	before    func(b *dbustest.Bus) // run before VerifyStart's reply
	manager   bool                  // GetSessionByPID returns a class=manager session
	verifyErr string
	display   dbus.ObjectPath // User.Display's session ("" = fakeSession, "/" = none)
	locked    bool            // Session.LockedHint
	otherUser bool            // fakeSession2 belongs to another user
	noUser    bool            // GetUser fails (logind cannot resolve the user)
	propErr   bool            // Get of Session.LockedHint / Session.Active fails (logind busy)
}

func (f *fakeSystem) handle(m *dbus.Message) ([]any, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch m.Interface() + "." + m.Member() {
	case "org.freedesktop.login1.Manager.GetSessionByPID":
		if !f.byPID {
			return nil, &dbus.Error{Name: "org.freedesktop.login1.NoSessionForPID", Body: []any{"no session"}}
		}
		if f.manager {
			return []any{managerSession}, nil
		}
		return []any{fakeSession}, nil
	case "org.freedesktop.login1.Manager.GetUser":
		if f.noUser {
			return nil, &dbus.Error{Name: "org.freedesktop.login1.NoSuchUser", Body: []any{"no user (test)"}}
		}
		return []any{dbus.ObjectPath("/org/freedesktop/login1/user/_1000")}, nil
	case "org.freedesktop.DBus.Properties.Get":
		if m.Path() == "/org/freedesktop/login1/user/_1000" && reflect.DeepEqual(m.Body, []any{"org.freedesktop.login1.User", "Display"}) {
			d := f.display
			if d == "" {
				d = fakeSession
			}
			return []any{dbus.Variant{Sig: "(so)", Value: []any{"1", d}}}, nil
		}
		if reflect.DeepEqual(m.Body, []any{"org.freedesktop.login1.Session", "User"}) && (m.Path() == fakeSession || m.Path() == fakeSession2) {
			uid := uint32(os.Getuid())
			if f.otherUser && m.Path() == fakeSession2 {
				uid++
			}
			return []any{dbus.Variant{Sig: "(uo)", Value: []any{uid, dbus.ObjectPath("/org/freedesktop/login1/user/_1000")}}}, nil
		}
		for _, name := range []string{"LockedHint", "Active"} {
			if reflect.DeepEqual(m.Body, []any{"org.freedesktop.login1.Session", name}) && (m.Path() == fakeSession || m.Path() == fakeSession2) {
				if f.propErr {
					return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply", Body: []any{"timeout (test)"}}
				}
				v := f.locked
				if name == "Active" {
					v = f.active
				}
				return []any{dbus.Variant{Sig: "b", Value: v}}, nil
			}
		}
		if reflect.DeepEqual(m.Body, []any{"org.freedesktop.login1.Session", "Class"}) {
			switch m.Path() {
			case fakeSession, fakeSession2:
				return []any{dbus.Variant{Sig: "s", Value: "user"}}, nil
			case managerSession:
				return []any{dbus.Variant{Sig: "s", Value: "manager"}}, nil
			}
		}
	case "org.freedesktop.DBus.Properties.GetAll":
		if m.Path() == fakeSession {
			return []any{map[string]dbus.Variant{
				"Active": {Sig: "b", Value: f.active},
				"Remote": {Sig: "b", Value: f.remote},
				"Type":   {Sig: "s", Value: f.typ},
				"Id":     {Sig: "s", Value: "1"},
			}}, nil
		}
	case "net.reactivated.Fprint.Manager.GetDefaultDevice":
		if f.noDevice {
			return nil, &dbus.Error{Name: "net.reactivated.Fprint.Error.NoSuchDevice", Body: []any{"No devices available"}}
		}
		return []any{fakeDevice}, nil
	case "net.reactivated.Fprint.Device.Claim", "net.reactivated.Fprint.Device.Release",
		"net.reactivated.Fprint.Device.VerifyStop":
		return nil, nil
	case "net.reactivated.Fprint.Device.VerifyStart":
		if f.noPrints {
			return nil, &dbus.Error{Name: "net.reactivated.Fprint.Error.NoEnrolledPrints", Body: []any{"none"}}
		}
		if f.before != nil {
			f.before(f.bus)
		}
		if f.verify != nil {
			v, b := f.verify, f.bus
			b.Later(func() { v(b) })
		}
		return nil, nil
	}
	return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod", Body: []any{m.Member()}}
}

// socketpair returns both ends of an AF_UNIX stream socketpair.
func socketpair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "socketpair")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return conn(fds[0]), conn(fds[1])
}

func newFakeSystem(t *testing.T, f *fakeSystem) *dbus.Conn {
	t.Helper()
	a, b := socketpair(t)
	f.bus = dbustest.Serve(b, map[string]string{
		"org.freedesktop.login1": fakeLogind,
		"net.reactivated.Fprint": fakeFprintd,
	}, f.handle)
	c, err := dbus.NewConn(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); f.bus.Close() })
	return c
}

func local() *fakeSystem {
	return &fakeSystem{byPID: true, active: true, typ: "wayland"}
}

func status(result string, done bool) func(b *dbustest.Bus) {
	return func(b *dbustest.Bus) {
		b.Emit(fakeFprintd, fakeDevice, "net.reactivated.Fprint.Device", "VerifyStatus", result, done)
	}
}

func confirm(t *testing.T, f *fakeSystem) error {
	t.Helper()
	sys := newFakeSystem(t, f)
	p := NewFprintdPresence(sys).(*fprintdPresence)
	p.timeout = 2 * time.Second
	err := p.Confirm(context.Background(), hw.Prompt{Item: "x", Requester: "ssh", Reason: "unlock"})
	return err
}

func TestFprintdMatch(t *testing.T) {
	f := local()
	f.verify = func(b *dbustest.Bus) {
		status("verify-retry-scan", false)(b)
		status("verify-match", true)(b)
	}
	if err := confirm(t, f); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"org.freedesktop.login1.Manager.GetSessionByPID",
		"org.freedesktop.DBus.Properties.Get", // Session.Class
		"org.freedesktop.DBus.Properties.GetAll",
		"net.reactivated.Fprint.Manager.GetDefaultDevice",
		"net.reactivated.Fprint.Device.Claim",
		"net.reactivated.Fprint.Device.VerifyStart",
		"net.reactivated.Fprint.Device.VerifyStop",
		"net.reactivated.Fprint.Device.Release",
	}
	if got := f.bus.Calls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %q", got)
	}
	if m := f.bus.Matches(); len(m) != 0 {
		t.Fatalf("match rules left: %q", m)
	}
}

func TestFprintdNoMatchDenied(t *testing.T) {
	f := local()
	f.verify = status("verify-no-match", true)
	if err := confirm(t, f); !errors.Is(err, hw.ErrDenied) {
		t.Fatal(err)
	}
	calls := f.bus.Calls()
	if calls[len(calls)-2] != "net.reactivated.Fprint.Device.VerifyStop" || calls[len(calls)-1] != "net.reactivated.Fprint.Device.Release" {
		t.Fatalf("no cleanup: %q", calls)
	}
}

// A look-alike VerifyStatus from another bus peer, or for another
// device, is ignored: only fprintd's owner can confirm.
func TestFprintdSpoofedSignalIgnored(t *testing.T) {
	f := local()
	f.verify = func(b *dbustest.Bus) {
		b.Emit(":1.66", fakeDevice, "net.reactivated.Fprint.Device", "VerifyStatus", "verify-match", true)
		b.Emit(fakeFprintd, "/net/reactivated/Fprint/Device/1", "net.reactivated.Fprint.Device", "VerifyStatus", "verify-match", true)
		status("verify-no-match", true)(b)
	}
	if err := confirm(t, f); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("spoofed match accepted: %v", err)
	}
	f = local()
	f.verify = func(b *dbustest.Bus) {
		b.Emit(":1.66", fakeDevice, "net.reactivated.Fprint.Device", "VerifyStatus", "verify-match", true)
	}
	if err := confirm(t, f); !errors.Is(err, hw.ErrDenied) { // times out
		t.Fatalf("spoofed match accepted: %v", err)
	}
}

func TestFprintdUnavailable(t *testing.T) {
	for name, f := range map[string]*fakeSystem{
		"no device":    {byPID: true, active: true, typ: "x11", noDevice: true},
		"no prints":    {byPID: true, active: true, typ: "tty", noPrints: true},
		"inactive":     {byPID: true, active: false, typ: "wayland"},
		"remote":       {byPID: true, active: true, remote: true, typ: "tty"},
		"unspecified":  {byPID: true, active: true, typ: "unspecified"},
		"disconnected": {byPID: true, active: true, typ: "wayland", verify: status("verify-disconnected", true)},
	} {
		if err := confirm(t, f); !errors.Is(err, hw.ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "inactive" || name == "remote" || name == "unspecified" {
			for _, c := range f.bus.Calls() {
				if c == "net.reactivated.Fprint.Device.Claim" || c == "net.reactivated.Fprint.Manager.GetDefaultDevice" {
					t.Errorf("%s: fprintd used: %q", name, f.bus.Calls())
				}
			}
		}
	}
}

// Without a session of its own, coffer uses its user's display session.
func TestFprintdUserDisplayFallback(t *testing.T) {
	f := local()
	f.byPID = false
	f.verify = status("verify-match", true)
	if err := confirm(t, f); err != nil {
		t.Fatal(err)
	}
}

func TestFprintdCancel(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	f.verify = func(*dbustest.Bus) { cancel() }
	err := NewFprintdPresence(sys).Confirm(ctx, hw.Prompt{})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	calls := f.bus.Calls()
	if calls[len(calls)-1] != "net.reactivated.Fprint.Device.Release" {
		t.Fatalf("not released: %q", calls)
	}
	if err := NewFprintdPresence(nil).Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestLockEvents(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	// NameOwnerChanged, PrepareForSleep, SessionNew, SessionRemoved, Lock,
	// PropertiesChanged (audit D-01, D-03).
	if m := f.bus.Matches(); len(m) != 6 {
		t.Fatalf("matches %q", m)
	}
	b := f.bus
	// Ignored: spoofed sender, another session, PrepareForSleep(false).
	b.Emit(":1.66", fakeSession, "org.freedesktop.login1.Session", "Lock")
	b.Emit(fakeLogind, "/org/freedesktop/login1/session/_32", "org.freedesktop.login1.Session", "Lock")
	b.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", false)
	b.Emit(":1.66", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", true)
	b.Emit(fakeLogind, fakeSession, "org.freedesktop.login1.Session", "Lock")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
	b.Emit(fakeLogind, "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", true)
	if got := next(t, ev); got != EventSleep {
		t.Fatal(got)
	}
	select {
	case e := <-ev:
		t.Fatalf("extra event %q", e)
	case <-time.After(100 * time.Millisecond):
	}
	sys.Close()
	select {
	case _, ok := <-ev:
		if ok {
			t.Fatal("event after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("channel not closed")
	}
}

func next(t *testing.T, ev <-chan string) string {
	t.Helper()
	select {
	case e := <-ev:
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	return ""
}

// Security review: a VerifyStatus already on its way before our
// VerifyStart was answered (e.g. the end of another client's verification
// on the same reader) is not our result.
func TestFprintdStaleMatchIgnored(t *testing.T) {
	f := local()
	f.before = status("verify-match", true)    // sent before VerifyStart's reply
	f.verify = status("verify-no-match", true) // after it
	if err := confirm(t, f); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("stale match accepted: %v", err)
	}
}

// A process in the user manager's session (class "manager", e.g. a
// systemd user service on some systemd versions) uses the user's display
// session instead.
func TestFprintdManagerSessionFallsBackToDisplay(t *testing.T) {
	f := local()
	f.manager = true
	f.verify = status("verify-match", true)
	if err := confirm(t, f); err != nil {
		t.Fatal(err)
	}
	sys := newFakeSystem(t, f)
	p, err := ownSession(context.Background(), sys, fakeLogind)
	if err != nil || p != fakeSession {
		t.Fatal(p, err)
	}
}

// Look-alike Lock signals from other peers (unicast signals bypass the
// bus's match rules) cannot crowd out the real one.
func TestLockEventsSpoofFlood(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		f.bus.Emit(":1.66", fakeSession, "org.freedesktop.login1.Session", "Lock")
	}
	f.bus.Emit(fakeLogind, fakeSession, "org.freedesktop.login1.Session", "Lock")
	if got := next(t, ev); got != EventScreenLock {
		t.Fatal(got)
	}
}

// After logind restarts (new unique owner), events from the new owner are
// accepted and the old owner's are not.
func TestLockEventsLogindRestart(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	f.bus.SetOwner("org.freedesktop.login1", ":1.77")
	f.bus.Emit(dbus.BusName, dbus.BusPath, dbus.BusInterface, "NameOwnerChanged", "org.freedesktop.login1", fakeLogind, ":1.77")
	waitMatch(t, f.bus, "sender=':1.77'")
	f.bus.Emit(fakeLogind, fakeSession, "org.freedesktop.login1.Session", "Lock")
	f.bus.Emit(":1.77", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", true)
	if got := next(t, ev); got != EventSleep {
		t.Fatal(got)
	}
	select {
	case e := <-ev:
		t.Fatalf("event from the old owner: %q", e)
	case <-time.After(100 * time.Millisecond):
	}
}

func waitMatch(t *testing.T, b *dbustest.Bus, sub string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		for _, m := range b.Matches() {
			if strings.Contains(m, sub) {
				n++
			}
		}
		if n >= 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no match rules with %q: %q", sub, b.Matches())
}

// Final-review I1: when the subscriptions cannot be renewed for a
// restarted logind, the watcher stops and closes its channel (the agent
// then locks), rather than going on without events.
func TestLockEventsResubscribeFailureCloses(t *testing.T) {
	f := local()
	sys := newFakeSystem(t, f)
	ev, err := LockEvents(sys)
	if err != nil {
		t.Fatal(err)
	}
	f.bus.RefuseMatches("sender=':1.77'")
	f.bus.SetOwner("org.freedesktop.login1", ":1.77")
	f.bus.Emit(dbus.BusName, dbus.BusPath, dbus.BusInterface, "NameOwnerChanged", "org.freedesktop.login1", fakeLogind, ":1.77")
	select {
	case e, ok := <-ev:
		if ok {
			t.Fatalf("event %q, want the channel closed", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher went on without its subscriptions")
	}
}
