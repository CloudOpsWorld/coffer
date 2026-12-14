package ipc

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"coffer/internal/ipc/ipctest"
)

// testName returns a fresh endpoint name: a pipe name on Windows, a socket
// path inside a not-yet-existing directory elsewhere (Listen creates it),
// under a short directory (t.TempDir can exceed sun_path on macOS).
func testName(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	rand.Read(b)
	if runtime.GOOS == "windows" {
		return "coffer-test-" + hex.EncodeToString(b)
	}
	return filepath.Join(ipctest.Dir(t), "s", "a.sock")
}

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	name := testName(t)
	l, err := Listen(name)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l, name
}

// pair returns a connected (server, client) pair.
func pair(t *testing.T) (net.Conn, net.Conn, string) {
	t.Helper()
	l, name := listen(t)
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := l.Accept()
		ch <- res{c, err}
	}()
	cc, err := Dial(name)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { cc.Close() })
	r := <-ch
	if r.err != nil {
		t.Fatalf("Accept: %v", r.err)
	}
	t.Cleanup(func() { r.c.Close() })
	return r.c, cc, name
}

func TestPipeOrSocketOnlyCurrentUser(t *testing.T) {
	l, name := listen(t)
	checkOnlyCurrentUser(t, l, name)
}

func TestPeerReportsOwnPID(t *testing.T) {
	sc, _, _ := pair(t)
	pid, exe, err := Peer(sc)
	if err != nil {
		t.Fatalf("Peer: %v", err)
	}
	if pid != os.Getpid() {
		t.Fatalf("pid = %d, want %d", pid, os.Getpid())
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a, err1 := os.Stat(exe)
	b, err2 := os.Stat(self)
	if err1 != nil || err2 != nil || !os.SameFile(a, b) {
		t.Fatalf("exe = %q, want %q (%v, %v)", exe, self, err1, err2)
	}
}

func TestRoundTripLargeAndEOF(t *testing.T) {
	sc, cc, _ := pair(t)
	msg := make([]byte, 300_000)
	rand.Read(msg)
	go func(c net.Conn) {
		c.Write(msg)
		c.Close()
	}(cc)
	got, err := io.ReadAll(sc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %d bytes, want %d (equal=%v)", len(got), len(msg), bytes.Equal(got, msg))
	}
	// The other direction on a fresh pair: buffered data written just before
	// the server closes must still reach the client, followed by EOF.
	sc, cc, _ = pair(t)
	go func(c net.Conn) {
		c.Write([]byte("pong\n"))
		c.Close()
	}(sc)
	got, err = io.ReadAll(cc)
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if string(got) != "pong\n" {
		t.Fatalf("client got %q", got)
	}
}

func TestCloseUnblocksAcceptAndRead(t *testing.T) {
	l, _ := listen(t)
	done := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	l.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close: %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept not unblocked by Close")
	}

	sc, _, _ := pair(t)
	rd := make(chan error, 1)
	go func() {
		_, err := sc.Read(make([]byte, 10))
		rd <- err
	}()
	time.Sleep(50 * time.Millisecond)
	sc.Close()
	select {
	case err := <-rd:
		if err == nil {
			t.Fatal("Read after Close returned nil error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read not unblocked by Close")
	}
}

func TestSecondListenRefused(t *testing.T) {
	_, name := listen(t)
	l2, err := Listen(name)
	if err == nil {
		l2.Close()
		t.Fatal("second Listen on a live endpoint succeeded")
	}
	if !errors.Is(err, ErrInUse) {
		t.Fatalf("second Listen: %v, want ErrInUse", err)
	}
}

func TestManyClients(t *testing.T) {
	l, name := listen(t)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	errs := make(chan error, 10)
	for i := 0; i < 10; i++ {
		go func() {
			c, err := Dial(name)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			if _, err := c.Write([]byte("hi")); err != nil {
				errs <- err
				return
			}
			b := make([]byte, 2)
			_, err = io.ReadFull(c, b)
			errs <- err
		}()
	}
	for i := 0; i < 10; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("client: %v", err)
		}
	}
}

func TestParentChain(t *testing.T) {
	ch := ParentChain(os.Getpid(), 4)
	if len(ch) > 4 {
		t.Fatalf("chain longer than max: %v", ch)
	}
	if len(ch) == 0 {
		t.Fatal("empty parent chain for the test process")
	}
	t.Logf("chain: %v", ch)
}
