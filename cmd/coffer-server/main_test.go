package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/server"
	tstore "coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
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

// TestInitUnspecifiedNeedsPublic (M8): a wildcard listen address needs
// --public, the address the bootstrap code carries; both are literal.
func TestInitUnspecifiedNeedsPublic(t *testing.T) {
	for _, a := range []string{"0.0.0.0:7000", "[::]:7000", "[::ffff:0.0.0.0]:7000"} {
		if err := run([]string{"init", "--dir", t.TempDir(), "--listen", a}, &bytes.Buffer{}); err == nil {
			t.Fatalf("listen %q accepted without --public", a)
		}
	}
	for _, p := range []string{"0.0.0.0:7000", "[::]:7000", "example.com:7000", "192.0.2.1:0"} {
		if err := run([]string{"init", "--dir", t.TempDir(), "--listen", "0.0.0.0:7000", "--public", p}, &bytes.Buffer{}); err == nil {
			t.Fatalf("--public %q accepted", p)
		}
	}
	var out bytes.Buffer
	if err := run([]string{"init", "--dir", t.TempDir(), "--listen", "0.0.0.0:7000", "--public", "192.0.2.1:7000"}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if addr, _, _, _, err := ParseBootstrapCode(lines[len(lines)-1]); err != nil || addr != "192.0.2.1:7000" {
		t.Fatalf("bootstrap code address %q, %v", addr, err)
	}
}

// TestInitCleansUpOnFailure (M8): a failed init leaves no key files, and
// removes the directory it created; a non-empty directory is refused.
func TestInitCleansUpOnFailure(t *testing.T) {
	serverInit = func(string, []byte, time.Time) ([32]byte, []byte, error) {
		return [32]byte{}, nil, errors.New("injected")
	}
	defer func() { serverInit = server.Init }()
	parent := t.TempDir()
	dir := filepath.Join(parent, "srv")
	if err := run([]string{"init", "--dir", dir, "--listen", "127.0.0.1:7000"}, &bytes.Buffer{}); err == nil {
		t.Fatal("init succeeded")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("created directory left behind: %v", err)
	}
	empty := filepath.Join(parent, "empty")
	os.Mkdir(empty, 0o700)
	if err := run([]string{"init", "--dir", empty, "--listen", "127.0.0.1:7000"}, &bytes.Buffer{}); err == nil {
		t.Fatal("init succeeded")
	}
	if es, err := os.ReadDir(empty); err != nil || len(es) != 0 {
		t.Fatalf("files left behind: %v %v", es, err)
	}
	full := filepath.Join(parent, "full")
	os.Mkdir(full, 0o700)
	os.WriteFile(filepath.Join(full, "keep"), []byte("x"), 0o600)
	serverInit = server.Init
	if err := run([]string{"init", "--dir", full, "--listen", "127.0.0.1:7000"}, &bytes.Buffer{}); err == nil {
		t.Fatal("init into a non-empty directory succeeded")
	}
	if es, _ := os.ReadDir(full); len(es) != 1 {
		t.Fatalf("non-empty directory changed: %v", es)
	}
}

// TestServeRefusesSharedKeyFile (M6): serve refuses a key file others can
// read (mode on Unix; owner and DACL on Windows).
func TestServeRefusesSharedKeyFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "srv")
	if err := run([]string{"init", "--dir", dir, "--listen", freePort(t)}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, storageKeyFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(p)
	if err := os.WriteFile(p, b, 0o644); err != nil { // Windows: the folder's inherited ACL
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second) // a wrong success returns too
	defer cancel()
	err = serve(ctx, dir, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), storageKeyFile) {
		t.Fatalf("serve with a shared key file: %v", err)
	}
}

// TestWitnessCommands: witness-code gives the server's address, node key
// and current knock key (while serve holds the directory); witness init
// makes a user-only key once and prints its public key and fingerprint;
// witness run refuses a bad code and needs one the first time.
func TestWitnessCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "srv")
	addr := freePort(t)
	var out bytes.Buffer
	if err := run([]string{"init", "--dir", dir, "--listen", addr}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	_, node, _, _, err := ParseBootstrapCode(lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}

	// R29: no witness code before the genesis (the code pins the team).
	if err := run([]string{"witness-code", "--dir", dir}, &out); err == nil || !strings.Contains(err.Error(), "genesis") {
		t.Fatalf("witness-code before the genesis: %v", err)
	}
	gen := writeGenesis(t, dir, node)

	// witness-code works while serve runs (it takes no lock).
	ctx, cancel := context.WithCancel(context.Background())
	var sout syncBuf
	done := make(chan error, 1)
	go func() { done <- serve(ctx, dir, &sout) }()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(sout.String(), "serving on"); {
		if time.Now().After(deadline) {
			t.Fatal("serve did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	out.Reset()
	if err := run([]string{"witness-code", "--dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	srv, err := witness.ParseCode(lines[len(lines)-1])
	if err != nil || srv.Addr != addr || !srv.Node.Equal(node) || len(srv.Knock) != 32 {
		t.Fatalf("witness code: %v %+v", err, srv)
	}
	if srv.TeamID != gen.TeamID || srv.Genesis != gen.GenesisHash {
		t.Fatal("the witness code does not pin the team's id and genesis")
	}
	out.Reset()
	if err := run([]string{"witness-code", "--dir", dir, "--public", "192.0.2.9:7443"}, &out); err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	if srv, err := witness.ParseCode(lines[len(lines)-1]); err != nil || srv.Addr != "192.0.2.9:7443" {
		t.Fatalf("--public: %v %q", err, srv.Addr)
	}
	for _, p := range []string{"example.com:1", "0.0.0.0:7443"} {
		if err := run([]string{"witness-code", "--dir", dir, "--public", p}, &out); err == nil {
			t.Fatalf("--public %q accepted", p)
		}
	}

	wdir := filepath.Join(t.TempDir(), "wit")
	out.Reset()
	if err := run([]string{"witness", "init", "--dir", wdir}, &out); err != nil {
		t.Fatal(err)
	}
	k, err := witness.LoadKey(wdir)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public().(ed25519.PublicKey)
	if !strings.Contains(out.String(), hex.EncodeToString(pub)) || !strings.Contains(out.String(), witness.Fingerprint(pub)) {
		t.Fatalf("witness init output: %q", out.String())
	}
	if err := run([]string{"witness", "init", "--dir", wdir}, &out); err == nil {
		t.Fatal("second witness init succeeded")
	}
	if err := run([]string{"witness", "run", "--dir", wdir, "--server", "coffer-witness-1:AAAA"}, &out); err == nil {
		t.Fatal("bad witness code accepted")
	}
	if err := run([]string{"witness", "run", "--dir", wdir}, &out); err == nil || !strings.Contains(err.Error(), "no server") {
		t.Fatalf("run without a code: %v", err)
	}
	if err := run([]string{"witness", "run", "--dir", t.TempDir()}, &out); err == nil {
		t.Fatal("run without a key succeeded")
	}
}

// writeGenesis appends a valid genesis (log node: node) to the server
// store in dir, as the founders would, and returns its state.
func writeGenesis(t *testing.T, dir string, node ed25519.PublicKey) *teamlog.State {
	t.Helper()
	team := [16]byte{0xaa, 1}
	var fs [2]teamlog.Founder
	var ids []*identity.Identity
	for i, n := range []string{"alice", "bob"} {
		id, err := identity.New(team)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		fs[i] = teamlog.Founder{Public: id.Public(), Name: n}
	}
	wpub, _, _ := ed25519.GenerateKey(nil)
	g := teamlog.Genesis{
		Header:    teamlog.Header{TeamID: team, Proposer: wire.KeyID(ids[0].Public().Sign)},
		Name:      "acme",
		Founders:  fs,
		Nodes:     []teamlog.Node{{Key: node, Role: teamlog.RoleLog, Addr: "127.0.0.1:7000"}},
		Witnesses: []ed25519.PublicKey{wpub}, Quorum: 1, KnockPort: 7000, Created: time.Now().Unix(),
	}
	body := g.Marshal()
	e := teamlog.Entry{Kind: teamlog.KindGenesis, Body: body}
	for _, id := range ids {
		e.Sigs = append(e.Sigs, wire.Sign(id.Sign, teamlog.KindGenesis.Domain(), body))
	}
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	st, err := teamlog.Apply(nil, e)
	if err != nil {
		t.Fatal(err)
	}
	s, err := tstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.AppendLog(e); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestServeWiresRefusals (P6-12): serve's listener reports a refused knock
// to the server, which counts its source.
func TestServeWiresRefusals(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "srv")
	addr := freePort(t)
	if err := run([]string{"init", "--dir", dir, "--listen", addr}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	got := make(chan *server.Server, 1)
	serveHook = func(s *server.Server) { got <- s }
	refused := make(chan struct{}, 1)
	refuseHook = func(netip.Addr, transport.RefuseStage) { refused <- struct{}{} }
	t.Cleanup(func() { serveHook, refuseHook = nil, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, dir, &syncBuf{}) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("serve did not stop")
		}
	}()
	var srv *server.Server
	select {
	case srv = <-got:
	case err := <-done:
		t.Fatalf("serve: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not start")
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(bytes.Repeat([]byte{0x5a}, 96)) // a knock that does not check
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	io.Copy(io.Discard, c)
	select {
	case <-refused:
	case <-time.After(10 * time.Second):
		t.Fatal("the refused knock was not reported")
	}
	if n := srv.RefusalSources(); n != 1 {
		t.Fatalf("%d sources counted, want 1", n)
	}
}
