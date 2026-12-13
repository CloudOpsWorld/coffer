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

// LockEvents emits EventScreenLock when coffer's session locks or stops
// being the one in front, and EventSleep when the machine is about to
// sleep (Manager.PrepareForSleep(true)). A session lock is any of:
//
//   - Session.Lock: logind asks the screen locker to lock (`loginctl
//     lock-session`, Manager.LockSessions);
//   - LockedHint becoming true (PropertiesChanged): GNOME, KDE and most
//     desktops lock the screen themselves (Super+L, idle auto-lock, lid
//     close) and only report it through SetLockedHint, never through
//     Session.Lock (audit D-01);
//   - Active becoming false: a switch to another session or VT (audit
//     D-01 ruling);
//   - the session being removed (logout; audit D-03).
//
// The session is not resolved once for good (audit D-03): on a SessionNew
// of coffer's own user, and on the SessionRemoved of the watched session,
// it is resolved again (see ownSession). It fails closed: moving off a
// watched session (to another or to none) is a lock, so is a new session
// that is already locked, and a resolution that fails while a session is
// watched is a lock that keeps the old subscriptions.
//
// Any bus peer can send look-alike signals, and a unicast signal reaches
// coffer whatever its match rules say. So the subscriptions name logind's
// current *unique* owner as sender, which the connection checks before a
// signal is queued: spoofed signals are dropped without being queued and
// cannot crowd out the real ones. When logind restarts, the bus driver's
// NameOwnerChanged (accepted only from org.freedesktop.DBus itself)
// moves the subscriptions to the new owner.
//
// If coffer has no session only sleep (and new sessions) is watched. The
// channel is closed when sys closes, and whenever the watcher cannot go
// on delivering events: a subscription that ends, or one that cannot be
// renewed. The agent then locks the vault and records that lock events
// are no longer watched (final-review I1: fail closed, never a silent
// watcher without events). At most a few events are queued; a lock that
// is already pending is enough.
//
// Not covered: logind gives no delay inhibitor to this client (that needs
// unix-fd passing, which coffer's D-Bus client refuses), so the vault is
// re-locked in a race with the suspend (docs/security/known-limitations.md
// §20, audit D-02).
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
	sys   *dbus.Conn
	owner string          // logind's unique name ("" while it is gone)
	sess  dbus.ObjectPath // "" if coffer has no session

	sleep, sessNew, sessRemoved <-chan *dbus.Signal // from the manager
	lock, props                 <-chan *dbus.Signal // for sess
}

func (w *lockWatch) managerRule(member string) string {
	return "type='signal',sender='" + w.owner + "',interface='" + login1Manager +
		"',member='" + member + "',path='" + login1Path + "'"
}

// subscribe subscribes to PrepareForSleep, SessionNew and SessionRemoved
// and (with a session) to the session's signals, from the current owner.
func (w *lockWatch) subscribe() error {
	if w.owner == "" {
		return nil
	}
	for _, s := range []struct {
		ch     *<-chan *dbus.Signal
		member string
	}{{&w.sleep, "PrepareForSleep"}, {&w.sessNew, "SessionNew"}, {&w.sessRemoved, "SessionRemoved"}} {
		ch, err := w.sys.Subscribe(w.managerRule(s.member))
		if err != nil {
			w.unsubscribe()
			return err
		}
		*s.ch = ch
	}
	if err := w.subscribeSession(); err != nil {
		w.unsubscribe()
		return err
	}
	return nil
}

// subscribeSession subscribes to Session.Lock and to the session's
// PropertiesChanged (LockedHint, Active) of w.sess, if any.
func (w *lockWatch) subscribeSession() error {
	if w.owner == "" || w.sess == "" {
		return nil
	}
	var err error
	w.lock, err = w.sys.Subscribe("type='signal',sender='" + w.owner + "',interface='" + login1Session +
		"',member='Lock',path='" + string(w.sess) + "'")
	if err != nil {
		return err
	}
	w.props, err = w.sys.Subscribe("type='signal',sender='" + w.owner + "',interface='" + propsIface +
		"',member='PropertiesChanged',path='" + string(w.sess) + "',arg0='" + login1Session + "'")
	if err != nil {
		w.unsubscribeSession()
		return err
	}
	return nil
}

func (w *lockWatch) unsubscribeSession() {
	for _, ch := range []*<-chan *dbus.Signal{&w.lock, &w.props} {
		if *ch != nil {
			w.sys.Unsubscribe(*ch)
		}
		*ch = nil
	}
}

func (w *lockWatch) unsubscribe() {
	for _, ch := range []*<-chan *dbus.Signal{&w.sleep, &w.sessNew, &w.sessRemoved} {
		if *ch != nil {
			w.sys.Unsubscribe(*ch)
		}
		*ch = nil
	}
	w.unsubscribeSession()
}

// lockedNow reads the session's LockedHint. One that cannot be read
// counts as locked (fail closed, V-CDE-03): a re-lock costs an unlock,
// a missed lock leaves the vault open.
func (w *lockWatch) lockedNow() bool {
	if w.owner == "" || w.sess == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbus.DefaultTimeout)
	defer cancel()
	v, err := getProp(ctx, w.sys, w.owner, w.sess, login1Session, "LockedHint")
	if err != nil {
		return true
	}
	b, ok := v.Value.(bool)
	return ok && v.Sig == "b" && b
}

// resolve resolves coffer's session again and, if it changed, moves the
// session subscriptions to it. It fails closed (controller ruling on the
// D-03 fix): lock is true whenever the watcher moves away from a session
// it was watching (to another session, or to none), when the new session
// is locked already, and when the resolution fails while a session is
// watched; a failed resolution keeps the old subscriptions unless that
// session is gone (removed). err means the new session's signals cannot
// be subscribed.
func (w *lockWatch) resolve(gone bool) (lock bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbus.DefaultTimeout)
	sess, rerr := ownSession(ctx, w.sys, w.owner)
	cancel()
	if rerr != nil {
		if w.sess != "" && !gone {
			return true, nil // keep watching the live session; re-lock
		}
		sess = "" // as at start: no session, only sleep and new sessions
	}
	if sess == w.sess {
		return false, nil
	}
	lock = w.sess != "" && !gone // a removal was already reported as a lock
	w.unsubscribeSession()
	w.sess = sess
	if err := w.subscribeSession(); err != nil {
		return false, err
	}
	return lock || w.lockedNow(), nil
}

// ownUser reports whether session path belongs to coffer's user
// (Session.User, (uo)). A session that cannot be read is not.
func (w *lockWatch) ownUser(path dbus.ObjectPath) bool {
	ctx, cancel := context.WithTimeout(context.Background(), dbus.DefaultTimeout)
	defer cancel()
	v, err := getProp(ctx, w.sys, w.owner, path, login1Session, "User")
	if err != nil || v.Sig != "(uo)" {
		return false
	}
	st, ok := v.Value.([]any)
	if !ok || len(st) != 2 {
		return false
	}
	uid, ok := st[0].(uint32)
	return ok && int64(uid) == int64(os.Getuid())
}

// propsLock reports whether a PropertiesChanged of the session interface
// (body sa{sv}as) means a lock: LockedHint true or Active false, given in
// the change or, when only invalidated, read again from logind; a re-read
// that fails is a lock too (fail closed, V-CDE-03).
func (w *lockWatch) propsLock(body []any) bool {
	if len(body) != 3 || body[0] != any(login1Session) {
		return false
	}
	changed, ok1 := body[1].(map[string]dbus.Variant)
	invalidated, ok2 := body[2].([]string)
	if !ok1 || !ok2 {
		return false
	}
	isBool := func(v dbus.Variant, want bool) bool {
		b, ok := v.Value.(bool)
		return ok && v.Sig == "b" && b == want
	}
	if v, ok := changed["LockedHint"]; ok && isBool(v, true) {
		return true
	}
	if v, ok := changed["Active"]; ok && isBool(v, false) {
		return true
	}
	for _, name := range invalidated {
		if name != "LockedHint" && name != "Active" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), dbus.DefaultTimeout)
		v, err := getProp(ctx, w.sys, w.owner, w.sess, login1Session, name)
		cancel()
		if err != nil || isBool(v, name == "LockedHint") {
			return true
		}
	}
	return false
}

func (w *lockWatch) run(owners <-chan *dbus.Signal, out chan<- string) {
	defer close(out)
	defer w.unsubscribe()
	emit := func(ev string) {
		select {
		case out <- ev:
		default: // a lock is already pending
		}
	}
	fromOwner := func(s *dbus.Signal, path dbus.ObjectPath) bool {
		return s.Sender == w.owner && s.Path == path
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
			if w.lockedNow() {
				emit(EventScreenLock)
			}
		case s, ok := <-w.sleep:
			if !ok {
				return // the subscription ended: stop visibly
			}
			if b, ok := one[bool](s.Body); ok && b && fromOwner(s, login1Path) {
				emit(EventSleep)
			}
		case s, ok := <-w.lock:
			if !ok {
				return
			}
			if fromOwner(s, w.sess) {
				emit(EventScreenLock)
			}
		case s, ok := <-w.props:
			if !ok {
				return
			}
			if fromOwner(s, w.sess) && w.propsLock(s.Body) {
				emit(EventScreenLock)
			}
		case s, ok := <-w.sessNew:
			if !ok {
				return
			}
			if !fromOwner(s, login1Path) || len(s.Body) != 2 {
				continue
			}
			// Only a new session of coffer's own user can change its
			// display session.
			if p, _ := s.Body[1].(dbus.ObjectPath); p == "" || !w.ownUser(p) {
				continue
			}
			lock, err := w.resolve(false)
			if lock {
				emit(EventScreenLock)
			}
			if err != nil {
				return
			}
		case s, ok := <-w.sessRemoved:
			if !ok {
				return
			}
			if !fromOwner(s, login1Path) || len(s.Body) != 2 {
				continue
			}
			// Only the removal of the watched session matters.
			if p, _ := s.Body[1].(dbus.ObjectPath); p == "" || p != w.sess {
				continue
			}
			emit(EventScreenLock) // coffer's session ended: fail closed
			lock, err := w.resolve(true)
			if lock {
				emit(EventScreenLock)
			}
			if err != nil {
				return
			}
		}
	}
}
