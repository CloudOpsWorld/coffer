package clipboard

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

// memClip is an in-memory Clipboard: Write bumps a generation, Holds
// compares it, Other simulates another program copying.
type memClip struct {
	mu      sync.Mutex
	gen     int
	content []byte
	clears  int
}

func (c *memClip) Write(b []byte) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.content = append([]byte(nil), b...)
	return c.gen, nil
}
func (c *memClip) Holds(tok any) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return tok == c.gen
}
func (c *memClip) Clear() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clears++
	c.content = nil
	return nil
}
func (c *memClip) other() { c.mu.Lock(); c.gen++; c.content = []byte("x"); c.mu.Unlock() }
func (c *memClip) state() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.content, c.clears
}

func TestCopyForClearsAfter(t *testing.T) {
	c := &memClip{}
	secret := []byte("hunter2")
	if _, err := CopyFor(c, secret, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret, make([]byte, 7)) {
		t.Fatalf("secret not wiped: %q", secret)
	}
	if got, _ := c.state(); string(got) != "hunter2" {
		t.Fatalf("clipboard = %q", got)
	}
	time.Sleep(150 * time.Millisecond)
	if got, n := c.state(); got != nil || n != 1 {
		t.Fatalf("not cleared after d: %q, %d clears", got, n)
	}
}

func TestCopyForKeepsOtherContent(t *testing.T) {
	c := &memClip{}
	if _, err := CopyFor(c, []byte("hunter2"), 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	c.other()
	time.Sleep(150 * time.Millisecond)
	if got, n := c.state(); string(got) != "x" || n != 0 {
		t.Fatalf("cleared another program's content: %q, %d clears", got, n)
	}
}

func TestCopyForStopClearsNow(t *testing.T) {
	c := &memClip{}
	stop, err := CopyFor(c, []byte("hunter2"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if got, n := c.state(); got != nil || n != 1 {
		t.Fatalf("stop did not clear: %q, %d", got, n)
	}
	stop() // a second stop is harmless
	if _, n := c.state(); n != 1 {
		t.Fatalf("second stop cleared again")
	}
}

func TestCopyForRefusesNonText(t *testing.T) {
	for _, v := range [][]byte{[]byte("a\x00b"), {0xff, 0xfe}} {
		c := &memClip{}
		v2 := append([]byte(nil), v...)
		_, err := CopyFor(c, v2, time.Second)
		if !errors.Is(err, ErrNotText) {
			t.Fatalf("%q: err = %v", v, err)
		}
		if got, _ := c.state(); got != nil {
			t.Fatalf("%q was copied", v)
		}
		if !bytes.Equal(v2, make([]byte, len(v2))) {
			t.Fatalf("refused secret not wiped")
		}
	}
}
