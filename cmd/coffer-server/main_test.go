package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/wire"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestInitAndServe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "srv")
	addr := freePort(t)
	var out bytes.Buffer
	if err := run([]string{"init", "--dir", dir, "--listen", addr}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	code := lines[len(lines)-1]
	gotAddr, node, kk, token, err := ParseBootstrapCode(code)
	if err != nil || gotAddr != addr || len(kk) != 32 || token == ([32]byte{}) {
		t.Fatalf("bootstrap code: %v %q", err, gotAddr)
	}
	id := wire.KeyID(node)
	if !strings.Contains(out.String(), hex.EncodeToString(id[:])) {
		t.Fatal("fingerprint not printed")
	}
	seed, err := os.ReadFile(filepath.Join(dir, nodeKeyFile))
	if err != nil || !ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey).Equal(node) {
		t.Fatal("node key file does not match the code")
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{nodeKeyFile, storageKeyFile} {
			fi, err := os.Stat(filepath.Join(dir, f))
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s: mode %v", f, fi.Mode())
			}
		}
	}
	// The token is never stored in the clear.
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, token[:]) || bytes.Contains(b, kk) {
				t.Errorf("%s holds the token or the knock key in clear", p)
			}
		}
		return nil
	})
	if err := run([]string{"init", "--dir", dir, "--listen", addr}, &out); err == nil {
		t.Fatal("second init succeeded")
	}

	ctx, cancel := context.WithCancel(context.Background())
	var sout syncBuf
	done := make(chan error, 1)
	go func() { done <- serve(ctx, dir, &sout) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(sout.String(), "serving on") {
		if time.Now().After(deadline) {
			t.Fatal("serve did not start")
		}
		select {
		case err := <-done:
			t.Fatalf("serve: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestInitRefusesHostNames(t *testing.T) {
	for _, a := range []string{"localhost:7000", "example.com:1", "127.0.0.1", "127.0.0.1:0"} {
		if err := run([]string{"init", "--dir", t.TempDir(), "--listen", a}, &bytes.Buffer{}); err == nil {
			t.Fatalf("listen %q accepted", a)
		}
	}
	if err := run([]string{"bogus"}, &bytes.Buffer{}); err == nil {
		t.Fatal("unknown command accepted")
	}
}
