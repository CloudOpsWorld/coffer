//go:build linux

package linuxhw

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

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
// service, which belongs to no session). owner is logind's unique name;
// every call goes to it, so every reply must come from it.
func ownSession(ctx context.Context, sys *dbus.Conn, owner string) (dbus.ObjectPath, error) {
	body, err := sys.CallContext(ctx, owner, login1Path, login1Manager, "GetSessionByPID", uint32(os.Getpid()))
	if err == nil {
		if p, ok := one[dbus.ObjectPath](body); ok && p != "/" {
			return p, nil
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
// the machine is about to sleep (Manager.PrepareForSleep(true)). Signals
// are accepted only from the unique name that owns org.freedesktop.login1
// (re-resolved if logind restarts): any bus peer can emit look-alike
// signals. If coffer has no session (see ownSession) only sleep is
// watched. The channel is closed when sys closes. Events are never
// queued more than a few deep; a lock that is already pending is enough.
func LockEvents(sys *dbus.Conn) (<-chan string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbus.DefaultTimeout)
	defer cancel()
	owner, err := sys.GetNameOwner(ctx, login1Name)
	if err != nil {
		return nil, fmt.Errorf("linuxhw: logind: %w", err)
	}
	sleep, err := sys.Subscribe("type='signal',sender='" + login1Name + "',interface='" + login1Manager +
		"',member='PrepareForSleep',path='" + login1Path + "'")
	if err != nil {
		return nil, err
	}
	var lock <-chan *dbus.Signal
	sess, err := ownSession(ctx, sys, owner)
	if err == nil {
		lock, err = sys.Subscribe("type='signal',sender='" + login1Name + "',interface='" + login1Session +
			"',member='Lock',path='" + string(sess) + "'")
		if err != nil {
			sys.Unsubscribe(sleep)
			return nil, err
		}
	}
	out := make(chan string, 4)
	go func() {
		defer close(out)
		emit := func(ev string) {
			select {
			case out <- ev:
			default: // a lock is already pending
			}
		}
		// fromLogind checks the sender, re-resolving the owner once if
		// logind may have restarted.
		fromLogind := func(s *dbus.Signal) bool {
			if s.Sender == owner {
				return true
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			o, err := sys.GetNameOwner(ctx, login1Name)
			if err != nil {
				return false
			}
			owner = o
			return s.Sender == owner
		}
		for sleep != nil || lock != nil {
			select {
			case s, ok := <-sleep:
				if !ok {
					sleep = nil
					continue
				}
				if b, ok := one[bool](s.Body); ok && b && s.Path == login1Path && fromLogind(s) {
					emit(EventSleep)
				}
			case s, ok := <-lock:
				if !ok {
					lock = nil
					continue
				}
				if s.Path == sess && fromLogind(s) {
					emit(EventScreenLock)
				}
			}
		}
	}()
	return out, nil
}
