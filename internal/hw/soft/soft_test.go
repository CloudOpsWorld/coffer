package soft_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

func TestCounterMonotonic(t *testing.T) {
	dir := t.TempDir()
	c := soft.NewCounter(dir)
	vid := []byte("vault-1")
	if v, err := c.Read(vid); err != nil || v != 0 {
		t.Fatalf("initial read = %d, %v", v, err)
	}
	if err := c.Advance(vid, 5); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Read(vid); v != 5 {
		t.Fatalf("read = %d, want 5", v)
	}
	if err := c.Advance(vid, 3); !errors.Is(err, hw.ErrCounterBackwards) {
		t.Fatalf("advance 3 = %v, want ErrCounterBackwards", err)
	}
	if err := c.Advance(vid, 5); err != nil {
		t.Fatalf("advance to equal value: %v", err)
	}
	// persisted across instances, independent per vault
	c2 := soft.NewCounter(dir)
	if v, _ := c2.Read(vid); v != 5 {
		t.Fatalf("persisted read = %d", v)
	}
	if v, _ := c2.Read([]byte("other")); v != 0 {
		t.Fatalf("other vault = %d", v)
	}
}

func TestNoneBackendReturnsEmptySecret(t *testing.T) {
	b := soft.NewNone()
	if b.Strength() != hw.StrengthNone {
		t.Fatal("strength")
	}
	h, err := b.Enroll([]byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := b.Secret(h, hw.Prompt{})
	if err != nil || len(s) != 0 {
		t.Fatalf("secret = %x, %v", s, err)
	}
	if err := b.Delete(h); err != nil {
		t.Fatal(err)
	}
}

func TestFakeHardwareStableSecret(t *testing.T) {
	f := soft.NewFakeHardware()
	if f.Strength() != hw.StrengthHardware {
		t.Fatal("strength")
	}
	h1, err := f.Enroll([]byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := f.Enroll([]byte("v"))
	if bytes.Equal(h1, h2) {
		t.Fatal("handles must be unique")
	}
	a, err := f.Secret(h1, hw.Prompt{Item: "x"})
	if err != nil || len(a) != 32 {
		t.Fatalf("secret len %d, %v", len(a), err)
	}
	b, _ := f.Secret(h1, hw.Prompt{})
	if !bytes.Equal(a, b) {
		t.Fatal("not stable")
	}
	c, _ := f.Secret(h2, hw.Prompt{})
	if bytes.Equal(a, c) {
		t.Fatal("different handles same secret")
	}
	if bytes.Equal(a, otherSecret(t, h1)) {
		t.Fatal("secret derivable from handle alone")
	}
	if err := f.Delete(h1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Secret(h1, hw.Prompt{}); err == nil {
		t.Fatal("secret after delete should fail")
	}
	if len(f.Calls()) == 0 {
		t.Fatal("no calls recorded")
	}
}

func TestDenyingPresence(t *testing.T) {
	if err := soft.NewDenyingPresence().Confirm(context.Background(), hw.Prompt{}); !errors.Is(err, hw.ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if err := soft.NewPresence(true).Confirm(context.Background(), hw.Prompt{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := soft.NewPresence(true).Confirm(ctx, hw.Prompt{}); err == nil {
		t.Fatal("cancelled ctx should error")
	}
}

func TestDefault(t *testing.T) {
	b, p, c := soft.Default(t.TempDir())
	if b.Strength() != hw.StrengthNone || p == nil || c == nil {
		t.Fatal("bad default")
	}
}

// otherSecret returns what a different FakeHardware instance yields for a
// handle it never enrolled (it must not be able to derive the same secret).
func otherSecret(t *testing.T, h []byte) []byte {
	t.Helper()
	o := soft.NewFakeHardware()
	s, err := o.Secret(h, hw.Prompt{})
	if err != nil {
		return []byte("unenrolled")
	}
	return s
}

func TestNoneRegistered(t *testing.T) {
	be, err := hw.Lookup("none", t.TempDir())
	if err != nil || be.Name() != "none" {
		t.Fatalf("Lookup(none) = %v, %v", be, err)
	}
	if _, err := hw.Lookup("fake-hardware", t.TempDir()); err == nil {
		t.Fatal("the fake-hardware test double is registered in a non-test build path")
	}
}
