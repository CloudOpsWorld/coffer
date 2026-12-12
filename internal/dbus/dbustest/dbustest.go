// Package dbustest is an in-process fake message bus for tests: it speaks
// the server side of SASL EXTERNAL and the bus driver (Hello, AddMatch,
// RemoveMatch, GetNameOwner) over one stream, and hands every other method
// call to a Handler. It is imported only by _test.go files.
package dbustest

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"coffer/internal/dbus"
)

// ClientName is the unique name the fake bus gives its client.
const ClientName = ":1.42"

// Handler answers a method call. Returning a non-nil *dbus.Error sends it
// as an error reply.
type Handler func(m *dbus.Message) ([]any, *dbus.Error)

// Bus is the fake bus.
type Bus struct {
	rwc     io.ReadWriteCloser
	handler Handler
	wmu     sync.Mutex
	mu      sync.Mutex
	serial  uint32
	owners  map[string]string // well-known name -> unique name
	calls   []*dbus.Message
	matches []string
	refuse  string // AddMatch fails for rules containing it ("" = none)
	later   []func()
	changed chan struct{}
	Err     error // first serving error
}

// Serve runs the fake bus on rwc (one end of a socketpair or net.Pipe).
// owners maps well-known names to the unique names that own them; replies
// to calls addressed to a well-known name carry its owner as sender.
func Serve(rwc io.ReadWriteCloser, owners map[string]string, h Handler) *Bus {
	if owners == nil {
		owners = map[string]string{}
	}
	b := &Bus{rwc: rwc, handler: h, owners: owners, changed: make(chan struct{}, 1)}
	go b.serve()
	return b
}

// RefuseMatches makes AddMatch fail for every rule containing sub (as a
// bus over its match-rule limit would); "" accepts all again.
func (b *Bus) RefuseMatches(sub string) {
	b.mu.Lock()
	b.refuse = sub
	b.mu.Unlock()
}

// Later queues f to run after the reply to the call being handled has been
// written (e.g. emit a signal that follows a method's reply).
func (b *Bus) Later(f func()) {
	b.mu.Lock()
	b.later = append(b.later, f)
	b.mu.Unlock()
}

// Calls returns "Interface.Member" of every non-driver call so far.
func (b *Bus) Calls() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, m := range b.calls {
		out = append(out, m.Interface()+"."+m.Member())
	}
	return out
}

// Matches returns the match rules added and not removed.
func (b *Bus) Matches() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.matches...)
}

// Changed is signalled whenever a call or match arrives.
func (b *Bus) Changed() <-chan struct{} { return b.changed }

// Emit sends a signal from sender to the client.
func (b *Bus) Emit(sender string, path dbus.ObjectPath, iface, member string, args ...any) error {
	m, err := dbus.NewSignal(path, iface, member, args...)
	if err != nil {
		return err
	}
	m.SetField(dbus.FieldSender, sender)
	return b.write(m)
}

// Close closes the stream.
func (b *Bus) Close() error { return b.rwc.Close() }

func (b *Bus) write(m *dbus.Message) error {
	b.mu.Lock()
	b.serial++
	m.Serial = b.serial
	b.mu.Unlock()
	raw, err := m.Marshal()
	if err != nil {
		return err
	}
	b.wmu.Lock()
	defer b.wmu.Unlock()
	_, err = b.rwc.Write(raw)
	return err
}

func (b *Bus) fail(err error) {
	b.mu.Lock()
	if b.Err == nil {
		b.Err = err
	}
	b.mu.Unlock()
	b.rwc.Close()
}

func (b *Bus) notify() {
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

func (b *Bus) serve() {
	if err := b.auth(); err != nil {
		b.fail(err)
		return
	}
	for {
		m, err := dbus.ReadMessage(b.rwc)
		if err != nil {
			b.fail(err)
			return
		}
		if m.Type != dbus.TypeMethodCall {
			continue
		}
		m.SetField(dbus.FieldSender, ClientName)
		var body []any
		var derr *dbus.Error
		sender := m.Destination()
		if m.Destination() == dbus.BusName {
			body, derr = b.driver(m)
		} else {
			if o, ok := b.owner(sender); ok {
				sender = o
			}
			b.mu.Lock()
			b.calls = append(b.calls, m)
			b.mu.Unlock()
			body, derr = b.handler(m)
		}
		var reply *dbus.Message
		if derr != nil {
			msg, _ := firstString(derr.Body)
			reply, err = dbus.NewError(m, derr.Name, msg)
		} else {
			reply, err = dbus.NewMethodReturn(m, body...)
		}
		if err != nil {
			b.fail(err)
			return
		}
		reply.SetField(dbus.FieldSender, sender)
		if err := b.write(reply); err != nil {
			b.fail(err)
			return
		}
		b.mu.Lock()
		later := b.later
		b.later = nil
		b.mu.Unlock()
		for _, f := range later {
			f()
		}
		b.notify()
	}
}

func firstString(body []any) (string, bool) {
	if len(body) == 0 {
		return "", false
	}
	s, ok := body[0].(string)
	return s, ok
}

func (b *Bus) driver(m *dbus.Message) ([]any, *dbus.Error) {
	arg, _ := firstString(m.Body)
	switch m.Member() {
	case "Hello":
		return []any{ClientName}, nil
	case "AddMatch":
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.refuse != "" && strings.Contains(arg, b.refuse) {
			return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.LimitsExceeded", Body: []any{"match refused (test)"}}
		}
		b.matches = append(b.matches, arg)
		return nil, nil
	case "RemoveMatch":
		b.mu.Lock()
		for i, x := range b.matches {
			if x == arg {
				b.matches = append(b.matches[:i:i], b.matches[i+1:]...)
				break
			}
		}
		b.mu.Unlock()
		return nil, nil
	case "GetNameOwner":
		if o, ok := b.owner(arg); ok {
			return []any{o}, nil
		}
		return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner", Body: []any{"no owner for " + arg}}
	}
	return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod", Body: []any{m.Member()}}
}

// auth is the server side of SASL EXTERNAL: it accepts any uid (the
// kernel credential check is the real bus's job).
func (b *Bus) auth() error {
	var nul [1]byte
	if _, err := io.ReadFull(b.rwc, nul[:]); err != nil {
		return err
	}
	if nul[0] != 0 {
		return errors.New("dbustest: no leading NUL")
	}
	line, err := readLine(b.rwc)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "AUTH EXTERNAL ") {
		io.WriteString(b.rwc, "REJECTED EXTERNAL\r\n")
		return fmt.Errorf("dbustest: unexpected %q", line)
	}
	if _, err := io.WriteString(b.rwc, "OK 0123456789abcdef0123456789abcdef\r\n"); err != nil {
		return err
	}
	line, err = readLine(b.rwc)
	if err != nil {
		return err
	}
	if line != "BEGIN" {
		return fmt.Errorf("dbustest: unexpected %q", line)
	}
	return nil
}

func readLine(r io.Reader) (string, error) {
	var out []byte
	var c [1]byte
	for len(out) < 1024 {
		if _, err := io.ReadFull(r, c[:]); err != nil {
			return "", err
		}
		if c[0] == '\n' {
			return strings.TrimSuffix(string(out), "\r"), nil
		}
		out = append(out, c[0])
	}
	return "", errors.New("dbustest: line too long")
}

// WriteRaw writes b to the client as is (for malformed-message tests).
func (b *Bus) WriteRaw(raw []byte) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	_, err := b.rwc.Write(raw)
	return err
}

// SetOwner changes the unique name owning a well-known name.
func (b *Bus) SetOwner(name, unique string) {
	b.mu.Lock()
	b.owners[name] = unique
	b.mu.Unlock()
}

func (b *Bus) owner(name string) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.owners[name]
	return o, ok
}
