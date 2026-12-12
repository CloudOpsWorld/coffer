//go:build linux

package linuxhw

import (
	"context"
	"errors"
	"fmt"
	"os"

	"coffer/internal/dbus"
)

// systemd-logind (org.freedesktop.login1) names.
const (
	login1Name    = "org.freedesktop.login1"
	login1Path    = "/org/freedesktop/login1"
	login1Manager = "org.freedesktop.login1.Manager"
	login1Session = "org.freedesktop.login1.Session"
	login1User    = "org.freedesktop.login1.User"
	propsIface    = "org.freedesktop.DBus.Properties"
)

// ErrNoSession: coffer's process belongs to no logind session and its user
// has no display session.
var ErrNoSession = errors.New("linuxhw: no logind session for this process or user")

// sessionInfo is the part of a logind session coffer checks.
type sessionInfo struct {
	Path   dbus.ObjectPath
	Active bool
	Remote bool
	Type   string
}

// ownSession resolves the logind session coffer runs in: the session of
// this process (GetSessionByPID), or else its user's display session
// (User.Display: the usual case for an agent started as a systemd user
// service, which belongs to no session or to the user manager's class
// "manager" session). owner is logind's unique name;
// every call goes to it, so every reply must come from it.
func ownSession(ctx context.Context, sys *dbus.Conn, owner string) (dbus.ObjectPath, error) {
	body, err := sys.CallContext(ctx, owner, login1Path, login1Manager, "GetSessionByPID", uint32(os.Getpid()))
	if err == nil {
		// Only a "user" session counts: a process of the per-user service
		// manager may belong to its class "manager" session, which never
		// locks and is never at a seat.
		if p, ok := one[dbus.ObjectPath](body); ok && p != "/" {
			if v, err := getProp(ctx, sys, owner, p, login1Session, "Class"); err == nil && v.Value == any("user") {
				return p, nil
			}
		}
	}
	body, err = sys.CallContext(ctx, owner, login1Path, login1Manager, "GetUser", uint32(os.Getuid()))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoSession, err)
	}
	user, ok := one[dbus.ObjectPath](body)
	if !ok {
		return "", fmt.Errorf("%w: GetUser returned %v", ErrNoSession, body)
	}
	v, err := getProp(ctx, sys, owner, user, login1User, "Display")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoSession, err)
	}
	// Display is (so): session id and object path; "/" when none.
	st, ok := v.Value.([]any)
	if v.Sig != "(so)" || !ok || len(st) != 2 {
		return "", fmt.Errorf("%w: User.Display has type %s", ErrNoSession, v.Sig)
	}
	p, _ := st[1].(dbus.ObjectPath)
	if p == "" || p == "/" {
		return "", ErrNoSession
	}
	return p, nil
}

// sessionProps reads Active, Remote and Type of session path.
func sessionProps(ctx context.Context, sys *dbus.Conn, owner string, path dbus.ObjectPath) (sessionInfo, error) {
	body, err := sys.CallContext(ctx, owner, string(path), propsIface, "GetAll", login1Session)
	if err != nil {
		return sessionInfo{}, err
	}
	props, ok := one[map[string]dbus.Variant](body)
	if !ok {
		return sessionInfo{}, fmt.Errorf("linuxhw: session GetAll returned %T", body)
	}
	si := sessionInfo{Path: path}
	var ok1, ok2, ok3 bool
	si.Active, ok1 = props["Active"].Value.(bool)
	si.Remote, ok2 = props["Remote"].Value.(bool)
	si.Type, ok3 = props["Type"].Value.(string)
	if !ok1 || !ok2 || !ok3 {
		return sessionInfo{}, errors.New("linuxhw: session lacks Active/Remote/Type")
	}
	return si, nil
}

// localActive reports whether s is the active local session at a seat or
// console: Active, not Remote, and of type x11, wayland or tty.
func (s sessionInfo) localActive() bool {
	if !s.Active || s.Remote {
		return false
	}
	switch s.Type {
	case "x11", "wayland", "tty":
		return true
	}
	return false
}

func getProp(ctx context.Context, sys *dbus.Conn, dest string, path dbus.ObjectPath, iface, name string) (dbus.Variant, error) {
	body, err := sys.CallContext(ctx, dest, string(path), propsIface, "Get", iface, name)
	if err != nil {
		return dbus.Variant{}, err
	}
	v, ok := one[dbus.Variant](body)
	if !ok {
		return dbus.Variant{}, fmt.Errorf("linuxhw: Get %s.%s returned %v", iface, name, body)
	}
	return v, nil
}

// one returns the single value of a reply body as T.
func one[T any](body []any) (T, bool) {
	var zero T
	if len(body) != 1 {
		return zero, false
	}
	v, ok := body[0].(T)
	return v, ok
}

// Lock events.
const (
	EventScreenLock = "screen-lock"
	EventSleep      = "sleep"
)

// LockEvents emits EventScreenLock when logind asks coffer's session to
// lock (Session.Lock, e.g. `loginctl lock-session`) and EventSleep when
// the machine is about to sleep (Manager.PrepareForSleep(true)).
//
// Any bus peer can send look-alike signals, and a unicast signal reaches
// coffer whatever its match rules say. So the subscriptions name logind's
// current *unique* owner as sender, which the connection checks before a
// signal is queued: spoofed signals are dropped without being queued and
// cannot crowd out the real ones. When logind restarts, the bus driver's
// NameOwnerChanged (accepted only from org.freedesktop.DBus itself)
// moves the subscriptions to the new owner.
//
// If coffer has no session (see ownSession) only sleep is watched. The
// channel is closed when sys closes, and whenever the watcher cannot go
// on delivering events: a subscription that ends, or one that cannot be
// renewed after logind restarted. The agent then locks the vault and
// records that lock events are no longer watched (final-review I1: fail
// closed, never a silent watcher without events). At most a few events
// are queued; a lock that is already pending is enough.
func LockEvents(sys *dbus.Conn) (<-chan string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbus.DefaultTimeout)
	defer cancel()
	// Watch owner changes first, so a restart right after the lookup
	// below is not missed.
	owners, err := sys.Subscribe("type='signal',sender='" + dbus.BusName + "',interface='" + dbus.BusInterface +
		"',member='NameOwnerChanged',path='" + string(dbus.BusPath) + "',arg0='" + login1Name + "'")
	if err != nil {
		return nil, err
	}
	owner, err := sys.GetNameOwner(ctx, login1Name)
	if err != nil {
		sys.Unsubscribe(owners)
		return nil, fmt.Errorf("linuxhw: logind: %w", err)
	}
	w := &lockWatch{sys: sys, owner: owner}
	if sess, err := ownSession(ctx, sys, owner); err == nil {
		w.sess = sess
	}
	if err := w.subscribe(); err != nil {
		sys.Unsubscribe(owners)
		return nil, err
	}
	out := make(chan string, 4)
	go w.run(owners, out)
	return out, nil
}

type lockWatch struct {
	sys         *dbus.Conn
	owner       string          // logind's unique name ("" while it is gone)
	sess        dbus.ObjectPath // "" if coffer has no session
	sleep, lock <-chan *dbus.Signal
}

// subscribe subscribes to PrepareForSleep and (with a session) Lock from
// the current owner.
func (w *lockWatch) subscribe() error {
	if w.owner == "" {
		return nil
	}
	var err error
	w.sleep, err = w.sys.Subscribe("type='signal',sender='" + w.owner + "',interface='" + login1Manager +
		"',member='PrepareForSleep',path='" + login1Path + "'")
	if err != nil {
		return err
	}
	if w.sess != "" {
		w.lock, err = w.sys.Subscribe("type='signal',sender='" + w.owner + "',interface='" + login1Session +
			"',member='Lock',path='" + string(w.sess) + "'")
		if err != nil {
			w.unsubscribe()
			return err
		}
	}
	return nil
}

func (w *lockWatch) unsubscribe() {
	if w.sleep != nil {
		w.sys.Unsubscribe(w.sleep)
	}
	if w.lock != nil {
		w.sys.Unsubscribe(w.lock)
	}
	w.sleep, w.lock = nil, nil
}

func (w *lockWatch) run(owners <-chan *dbus.Signal, out chan<- string) {
	defer close(out)
	emit := func(ev string) {
		select {
		case out <- ev:
		default: // a lock is already pending
		}
	}
	for {
		select {
		case s, ok := <-owners:
			if !ok {
				return // connection closed
			}
			if s.Sender != dbus.BusName || len(s.Body) != 3 || s.Body[0] != any(login1Name) {
				continue
			}
			n, _ := s.Body[2].(string)
			if n == w.owner {
				continue
			}
			w.unsubscribe()
			w.owner = n
			if err := w.subscribe(); err != nil {
				return // no events from the new logind: stop visibly
			}
		case s, ok := <-w.sleep:
			if !ok {
				return // the subscription ended: stop visibly
			}
			if b, ok := one[bool](s.Body); ok && b && s.Sender == w.owner && s.Path == login1Path {
				emit(EventSleep)
			}
		case s, ok := <-w.lock:
			if !ok {
				return // the subscription ended: stop visibly
			}
			if s.Sender == w.owner && s.Path == w.sess {
				emit(EventScreenLock)
			}
		}
	}
}
