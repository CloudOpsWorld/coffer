package dbus_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"coffer/internal/dbus"
	"coffer/internal/dbus/dbustest"
)

func pair(t *testing.T, owners map[string]string, h dbustest.Handler) (*dbus.Conn, *dbustest.Bus) {
	t.Helper()
	a, b := net.Pipe()
	bus := dbustest.Serve(b, owners, h)
	c, err := dbus.NewConnUID(a, 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); bus.Close() })
	return c, bus
}

func echo(m *dbus.Message) ([]any, *dbus.Error) {
	switch m.Member() {
	case "Echo":
		return m.Body, nil
	case "Fail":
		return nil, &dbus.Error{Name: "org.example.Error.Nope", Body: []any{"no"}}
	case "Hang":
		select {}
	}
	return nil, &dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownMethod"}
}

func TestCallRoundTrip(t *testing.T) {
	c, _ := pair(t, map[string]string{"org.example.Svc": ":1.7"}, echo)
	if c.UniqueName() != dbustest.ClientName {
		t.Fatal(c.UniqueName())
	}
	args := []any{"a", "bc", map[string]dbus.Variant{"k": {Sig: "u", Value: uint32(7)}}}
	got, err := c.Call("org.example.Svc", "/org/example/Obj", "org.example.Iface", "Echo", args...)
	if err != nil || !reflect.DeepEqual(got, args) {
		t.Fatalf("%#v %v", got, err)
	}
	_, err = c.Call("org.example.Svc", "/", "org.example.Iface", "Fail")
	var de *dbus.Error
	if !errors.As(err, &de) || de.Name != "org.example.Error.Nope" {
		t.Fatalf("%v", err)
	}
	// Calls to a unique name must be answered by that name.
	if _, err := c.Call(":1.7", "/", "org.example.Iface", "Echo"); err != nil {
		t.Fatal(err)
	}
	owner, err := c.GetNameOwner(context.Background(), "org.example.Svc")
	if err != nil || owner != ":1.7" {
		t.Fatal(owner, err)
	}
}

func TestReplyFromWrongSenderRefused(t *testing.T) {
	// The fake answers calls to ":1.7" as ":1.8".
	c, _ := pair(t, map[string]string{":1.7": ":1.8"}, echo)
	if _, err := c.Call(":1.7", "/", "org.example.Iface", "Echo"); !errors.Is(err, dbus.ErrInvalid) {
		t.Fatalf("spoofed reply accepted: %v", err)
	}
}

func TestCallTimeoutAndClose(t *testing.T) {
	c, _ := pair(t, nil, echo)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	// The fake handles calls serially, so Hang blocks it for good.
	if _, err := c.CallContext(ctx, "org.example.Svc", "/", "org.example.Iface", "Hang"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.Call("org.example.Svc", "/", "org.example.Iface", "Echo")
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, dbus.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pending call not failed by Close")
	}
	if _, err := c.Call("org.example.Svc", "/", "org.example.Iface", "Echo"); !errors.Is(err, dbus.ErrClosed) {
		t.Fatal(err)
	}
}

func TestSubscribe(t *testing.T) {
	c, bus := pair(t, nil, echo)
	rule := "type='signal',sender=':1.9',interface='org.example.Iface',member='Ping',path='/p'"
	ch, err := c.Subscribe(rule)
	if err != nil {
		t.Fatal(err)
	}
	if m := bus.Matches(); len(m) != 1 || m[0] != rule {
		t.Fatalf("matches %q", m)
	}
	// Not matching: other sender, member, path.
	bus.Emit(":1.10", "/p", "org.example.Iface", "Ping", "spoof")
	bus.Emit(":1.9", "/p", "org.example.Iface", "Pong", "x")
	bus.Emit(":1.9", "/q", "org.example.Iface", "Ping", "x")
	bus.Emit(":1.9", "/p", "org.example.Iface", "Ping", "real", true)
	select {
	case s := <-ch:
		if s.Sender != ":1.9" || !reflect.DeepEqual(s.Body, []any{"real", true}) {
			t.Fatalf("%+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no signal")
	}
	if err := c.Unsubscribe(ch); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-ch; ok {
		t.Fatal("channel not closed")
	}
	if m := bus.Matches(); len(m) != 0 {
		t.Fatalf("matches left %q", m)
	}
	ch2, err := c.Subscribe("type='signal',member='Ping'")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, ok := <-ch2; ok {
		t.Fatal("channel not closed by Close")
	}
	if _, err := c.Subscribe("bogus"); err == nil {
		t.Fatal("bad rule accepted")
	}
}

// A subscriber that never reads cannot stall calls.
func TestSlowSubscriberDoesNotBlock(t *testing.T) {
	c, bus := pair(t, nil, echo)
	if _, err := c.Subscribe("type='signal',member='Ping'"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if err := bus.Emit(":1.9", "/p", "org.example.Iface", "Ping"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Call("org.example.Svc", "/", "org.example.Iface", "Echo", "x"); err != nil {
		t.Fatal(err)
	}
}

// A well-framed message the client refuses (here: body signature 'h') is
// dropped; the connection, its calls and its subscriptions survive.
func TestUndecodableMessageDropped(t *testing.T) {
	c, bus := pair(t, nil, echo)
	ch, err := c.Subscribe("type='signal',member='Ping'")
	if err != nil {
		t.Fatal(err)
	}
	m, err := dbus.NewSignal("/p", "org.example.Iface", "Ping", uint32(0))
	if err != nil {
		t.Fatal(err)
	}
	m.Serial = 99
	m.SetField(dbus.FieldSender, ":1.9")
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(raw, []byte{1, 'u', 0})
	raw[i+1] = 'h' // signature "u" -> "h"
	if err := bus.WriteRaw(raw); err != nil {
		t.Fatal(err)
	}
	bus.Emit(":1.9", "/p", "org.example.Iface", "Ping", "ok")
	select {
	case s := <-ch:
		if !reflect.DeepEqual(s.Body, []any{"ok"}) {
			t.Fatalf("%+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connection lost after an undecodable message")
	}
	if _, err := c.Call("org.example.Svc", "/", "org.example.Iface", "Echo", "x"); err != nil {
		t.Fatal(err)
	}
}

// Signals received after a reply have a greater Seq than the reply.
func TestSignalSeqOrdersAfterReply(t *testing.T) {
	c, bus := pair(t, nil, func(m *dbus.Message) ([]any, *dbus.Error) {
		return nil, nil
	})
	_ = bus
	ch, err := c.Subscribe("type='signal',member='Ping'")
	if err != nil {
		t.Fatal(err)
	}
	bus.Emit(":1.9", "/p", "org.example.Iface", "Ping", "before")
	_, seq, err := c.CallContextSeq(context.Background(), "org.example.Svc", "/", "org.example.Iface", "M")
	if err != nil {
		t.Fatal(err)
	}
	bus.Emit(":1.9", "/p", "org.example.Iface", "Ping", "after")
	before, after := <-ch, <-ch
	if !(before.Seq < seq && seq < after.Seq) {
		t.Fatalf("seq before %d reply %d after %d", before.Seq, seq, after.Seq)
	}
}

// Review fix round 1: an unsolicited frame over MaxRecvLen (any local
// process can unicast one) is skipped unread and counted; the connection
// keeps working and a following reply still arrives.
func TestOversizedFrameSkipped(t *testing.T) {
	c, bus := pair(t, nil, echo)
	ch, err := c.Subscribe("type='signal',member='Ping'")
	if err != nil {
		t.Fatal(err)
	}
	big := make([]any, 0, 600_000) // av: ~2.4 MiB on the wire
	for i := 0; i < cap(big); i++ {
		big = append(big, dbus.Variant{Sig: "y", Value: byte(i)})
	}
	m, err := dbus.NewSignal("/p", "org.example.Iface", "Ping", dbus.Variant{Sig: "av", Value: big})
	if err != nil {
		t.Fatal(err)
	}
	m.Serial = 77
	m.SetField(dbus.FieldSender, ":1.9")
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= dbus.MaxRecvLen {
		t.Fatalf("test frame only %d bytes", len(raw))
	}
	if err := bus.WriteRaw(raw); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Call("org.example.Svc", "/", "org.example.Iface", "Echo", "after"); err != nil || !reflect.DeepEqual(got, []any{"after"}) {
		t.Fatalf("call after oversized frame: %v %v", got, err)
	}
	bus.Emit(":1.9", "/p", "org.example.Iface", "Ping", "small")
	select {
	case s := <-ch:
		if !reflect.DeepEqual(s.Body, []any{"small"}) {
			t.Fatalf("oversized signal delivered: %d values", len(s.Body))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no signal after oversized frame")
	}
	if st := c.Stats(); st.Skipped != 1 || st.Undecodable != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// An in-cap message with too many values is refused (decode amplification
// bound) and counted as undecodable; the connection survives.
func TestValueBudgetDropsMessage(t *testing.T) {
	c, bus := pair(t, nil, echo)
	many := make([]string, 70_000) // as of empty strings: ~350 KiB
	m, err := dbus.NewSignal("/p", "org.example.Iface", "Ping", many)
	if err != nil {
		t.Fatal(err)
	}
	m.Serial = 78
	m.SetField(dbus.FieldSender, ":1.9")
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.WriteRaw(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call("org.example.Svc", "/", "org.example.Iface", "Echo"); err != nil {
		t.Fatal(err)
	}
	if st := c.Stats(); st.Undecodable != 1 || st.Skipped != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// A peer's error text is made safe before it reaches logs.
func TestErrorTextCleaned(t *testing.T) {
	e := &dbus.Error{Name: "org.example.Error\n.Bad", Body: []any{"line\nbreak \u202e" + strings.Repeat("x", 400)}}
	s := e.Error()
	if strings.ContainsAny(s, "\n\u202e") || len(s) > 600 {
		t.Fatalf("error text not cleaned: %q", s)
	}
}
