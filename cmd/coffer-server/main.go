// Command coffer-server is the team relay server (spec §10).
//
//	coffer-server init  --dir D --listen IP:PORT [--public IP:PORT]
//	coffer-server serve --dir D
//
// init creates the node key, the storage key, the bootstrap token and the
// bootstrap knock key in D (which must be absent or empty), and prints the
// node key's fingerprint and the bootstrap code. A wildcard --listen
// address (0.0.0.0, ::) needs --public, the address the founders dial; a
// failed init removes what it created. The bootstrap code is a secret (it holds the knock key
// and the one-time token): give it to the founders privately, as with a
// device-transfer code.
//
// The node and storage keys are files readable by the current user only
// (mode 0600, or on Windows a protected DACL granting only the user).
// Sealing them with the TPM is not done yet (see known-limitations).
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"coffer/internal/secmem"
	fsx "coffer/internal/store"
	"coffer/internal/team/knock"
	"coffer/internal/team/server"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

const (
	nodeKeyFile    = "node.key"
	storageKeyFile = "storage.key"
	listenFile     = "listen"
	// BootstrapPrefix starts every bootstrap code.
	bootstrapPrefix = "coffer-bootstrap-1:"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "coffer-server:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New("usage: coffer-server init --dir D --listen IP:PORT [--public IP:PORT] | serve --dir D")
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "server directory")
	switch args[0] {
	case "init":
		listen := fs.String("listen", "", "listen address, literal IP:PORT")
		public := fs.String("public", "", "address the founders dial, literal IP:PORT (default: --listen)")
		if err := fs.Parse(args[1:]); err != nil || *dir == "" || *listen == "" || fs.NArg() != 0 {
			return usage()
		}
		return initDir(*dir, *listen, *public, out)
	case "serve":
		if err := fs.Parse(args[1:]); err != nil || *dir == "" || fs.NArg() != 0 {
			return usage()
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx, *dir, out)
	case "witness":
		return errors.New("witness: not in this version")
	}
	return usage()
}

// serverInit is server.Init (tests replace it).
var serverInit = server.Init

// literalAddr parses a literal IP:PORT with a non-zero port.
func literalAddr(flag, s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return ap, fmt.Errorf("--%s must be a literal IP:PORT (no host names): %q", flag, s)
	}
	return ap, nil
}

// initDir creates a server directory, which must be absent or empty. On
// failure it removes what it created (the directory too, if it made it).
func initDir(dir, listen, public string, out io.Writer) (err error) {
	ap, err := literalAddr("listen", listen)
	if err != nil {
		return err
	}
	pub := ap
	if public != "" {
		if pub, err = literalAddr("public", public); err != nil {
			return err
		}
	}
	// Unmap: [::ffff:0.0.0.0] is the IPv4 wildcard too.
	if pub.Addr().Unmap().IsUnspecified() {
		if public != "" {
			return fmt.Errorf("--public must be the address the founders dial, not a wildcard: %q", public)
		}
		return fmt.Errorf("--listen %s is a wildcard: give --public IP:PORT, the address the founders dial", listen)
	}
	created := false
	switch es, err := os.ReadDir(dir); {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		created = true
	case err != nil:
		return err
	case len(es) != 0:
		return fmt.Errorf("%s is not empty (init needs a new or empty directory)", dir)
	}
	defer func() {
		if err == nil {
			return
		}
		// The directory was empty or new: everything in it is ours.
		if created {
			os.RemoveAll(dir)
			return
		}
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}()
	seed := make([]byte, ed25519.SeedSize)
	skey := make([]byte, 32)
	defer secmem.Wipe(seed)
	defer secmem.Wipe(skey)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	if _, err := rand.Read(skey); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{nodeKeyFile, seed}, {storageKeyFile, skey}, {listenFile, []byte(ap.String())}} {
		if err := writePrivate(filepath.Join(dir, f.name), f.data); err != nil {
			return err
		}
	}
	token, kk, err := serverInit(dir, skey, time.Now())
	if err != nil {
		return err
	}
	defer secmem.Wipe(kk)
	priv := ed25519.NewKeyFromSeed(seed)
	defer secmem.Wipe(priv)
	node := priv.Public().(ed25519.PublicKey)
	id := wire.KeyID(node)
	fmt.Fprintf(out, "node key fingerprint: %s\n", hex.EncodeToString(id[:]))
	fmt.Fprintf(out, "bootstrap code (secret: give it to the founders privately):\n%s\n",
		BootstrapCode(pub.String(), node, kk, token))
	return nil
}

// BootstrapCode encodes the founders' bootstrap code: address, node key,
// bootstrap knock key and token.
func BootstrapCode(addr string, node ed25519.PublicKey, knockKey []byte, token [32]byte) string {
	var e wire.Enc
	e.String(addr)
	e.Fixed(node)
	e.Bytes(knockKey)
	e.Fixed(token[:])
	return bootstrapPrefix + base64.RawURLEncoding.EncodeToString(e.Out())
}

// ParseBootstrapCode decodes a bootstrap code.
func ParseBootstrapCode(code string) (addr string, node ed25519.PublicKey, knockKey []byte, token [32]byte, err error) {
	rest, ok := strings.CutPrefix(code, bootstrapPrefix)
	if !ok {
		return "", nil, nil, token, errors.New("not a bootstrap code")
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return "", nil, nil, token, err
	}
	d := wire.NewDec(b, 512)
	addr = d.String(64)
	node = ed25519.PublicKey(d.Fixed(ed25519.PublicKeySize))
	knockKey = d.Bytes(64)
	copy(token[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return "", nil, nil, token, err
	}
	return addr, node, knockKey, token, nil
}

// writePrivate creates a new file readable by the current user only.
func writePrivate(path string, data []byte) error {
	f, err := fsx.CreatePrivate(path)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return fsx.SyncDir(filepath.Dir(path))
}

// readPrivate reads a key file of exactly n bytes (n < 0: up to 256) that
// only the current user can read: owned by the user, and mode 0600 on
// Unix or a DACL granting no one else on Windows (checked on the open
// file).
func readPrivate(path string, n int) ([]byte, error) {
	f, err := fsx.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := fsx.CheckPrivate(f); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil {
		return nil, err
	}
	if (n >= 0 && len(b) != n) || len(b) > 256 {
		secmem.Wipe(b)
		return nil, fmt.Errorf("%s: unexpected size", path)
	}
	return b, nil
}

func serve(ctx context.Context, dir string, out io.Writer) error {
	seed, err := readPrivate(filepath.Join(dir, nodeKeyFile), ed25519.SeedSize)
	if err != nil {
		return err
	}
	defer secmem.Wipe(seed)
	skey, err := readPrivate(filepath.Join(dir, storageKeyFile), 32)
	if err != nil {
		return err
	}
	defer secmem.Wipe(skey)
	la, err := readPrivate(filepath.Join(dir, listenFile), -1)
	if err != nil {
		return err
	}
	addr := strings.TrimSpace(string(la))
	if _, err := netip.ParseAddrPort(addr); err != nil {
		return fmt.Errorf("%s: not a literal IP:PORT", listenFile)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	defer secmem.Wipe(priv) // deferred first: runs after srv.Close
	srv, err := server.New(server.Config{Dir: dir, NodeKey: priv, StorageKey: skey})
	if err != nil {
		return err
	}
	defer srv.Close()
	ln, err := transport.Listen(addr, srv.TLSConfig(), knock.NewChecker(srv.KnockKeys))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "serving on %s\n", ln.Addr())
	return srv.Serve(ctx, ln)
}
