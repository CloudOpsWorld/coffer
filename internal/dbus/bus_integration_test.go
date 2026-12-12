//go:build dbusint

// Integration tests against the real buses of the machine (run in WSL:
// GOOS=linux go test -c -tags dbusint, then run the binary there). They
// only read: ListNames, GetAll, ListSessions, and a NameOwnerChanged
// signal caused by opening a second connection.
package dbus_test

import (
	"os"
	"slices"
	"testing"
	"time"

	"coffer/internal/dbus"
)

func systemBus(t *testing.T) *dbus.Conn {
	t.Helper()
	if _, err := os.Stat(dbus.SystemBusSocket); err != nil {
		t.Skip("no system bus:", err)
	}
	c, err := dbus.SystemBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestListNames(t *testing.T) {
	c := systemBus(t)
	body, err := c.Call(dbus.BusName, string(dbus.BusPath), dbus.BusInterface, "ListNames")
	if err != nil {
		t.Fatal(err)
	}
	names, ok := body[0].([]string)
	if !ok || !slices.Contains(names, dbus.BusName) || !slices.Contains(names, c.UniqueName()) {
		t.Fatalf("ListNames: %v", body)
	}
	t.Logf("%d names on the system bus; we are %s", len(names), c.UniqueName())

	// a{sv} from the daemon itself.
	body, err = c.Call(dbus.BusName, string(dbus.BusPath), "org.freedesktop.DBus.Properties", "GetAll", dbus.BusInterface)
	if err != nil {
		t.Fatal(err)
	}
	props, ok := body[0].(map[string]dbus.Variant)
	if !ok || props["Features"].Sig != "as" {
		t.Fatalf("GetAll: %#v", body)
	}

	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		s, err := dbus.SessionBus()
		if err != nil {
			t.Logf("session bus unavailable: %v", err)
		} else {
			defer s.Close()
			if _, err := s.Call(dbus.BusName, string(dbus.BusPath), dbus.BusInterface, "ListNames"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestLogindSessionQuery(t *testing.T) {
	c := systemBus(t)
	body, err := c.Call(dbus.BusName, string(dbus.BusPath), dbus.BusInterface, "NameHasOwner", "org.freedesktop.login1")
	if err != nil {
		t.Fatal(err)
	}
	if has, _ := body[0].(bool); !has {
		t.Skip("systemd-logind is not running")
	}
	body, err = c.Call("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ListSessions")
	if err != nil {
		t.Fatal(err)
	}
	sessions, _ := body[0].([]any) // a(susso)
	if len(sessions) == 0 {
		t.Skip("no logind sessions")
	}
	for _, s := range sessions {
		st := s.([]any)
		path := st[4].(dbus.ObjectPath)
		body, err := c.Call("org.freedesktop.login1", string(path), "org.freedesktop.DBus.Properties", "GetAll", "org.freedesktop.login1.Session")
		if err != nil {
			t.Fatal(err)
		}
		props := body[0].(map[string]dbus.Variant)
		typ, ok1 := props["Type"].Value.(string)
		active, ok2 := props["Active"].Value.(bool)
		remote, ok3 := props["Remote"].Value.(bool)
		if !ok1 || !ok2 || !ok3 {
			t.Fatalf("session %s: %v", path, props)
		}
		t.Logf("session %s (%v, uid %v): type=%s active=%v remote=%v", st[0], path, st[1], typ, active, remote)
	}
}

// AddMatch + signal delivery: a second connection makes the daemon emit
// NameOwnerChanged for its unique name.
func TestSubscribeNameOwnerChanged(t *testing.T) {
	c := systemBus(t)
	ch, err := c.Subscribe("type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',path='/org/freedesktop/DBus'")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := dbus.SystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case s := <-ch:
			if s.Sender != dbus.BusName {
				t.Fatalf("sender %q", s.Sender)
			}
			if len(s.Body) == 3 && s.Body[0] == c2.UniqueName() && s.Body[2] == c2.UniqueName() {
				if err := c.Unsubscribe(ch); err != nil {
					t.Fatal(err)
				}
				return
			}
		case <-deadline:
			t.Fatal("no NameOwnerChanged for the second connection")
		}
	}
}
