// Command coffer-server is the team relay server (spec §10).
//
//	coffer-server init  --dir D --listen IP:PORT [--public IP:PORT]
//	coffer-server serve --dir D
//	coffer-server witness-code --dir D [--public IP:PORT]
//	coffer-server witness init --dir W
//	coffer-server witness run  --dir W [--server CODE|-] [--poll DURATION]
//
// init creates the node key, the storage key, the bootstrap token and the
// bootstrap knock key in D (which must be absent or empty), and prints the
// node key's fingerprint and the bootstrap code. A wildcard --listen
// address (0.0.0.0, ::) needs --public, the address the founders dial; a
// failed init removes what it created. The bootstrap code is a secret (it holds the knock key
// and the one-time token): give it to the founders privately, as with a
// device-transfer code.
//
// witness-code prints the witness code of the server in D: its address
// (--public, default the listen address), its node key, its current knock
// key, and the team id and genesis entry hash, which pin the team in the
// witness (R29: no trust on first use; so it refuses before the genesis). It reads D without its lock, so it works while serve runs.
// The code is a secret (it holds the knock key): give it to the witness
// operators privately. Run it again after a knock rotation if a witness
// was offline for longer than the replaced key stays valid (24 hours).
//
// witness init creates a witness key in W (spec §9.3; a team admin runs
// the witness on a host the server operator does not control) and prints
// its public key, which the team admins put in the witness set, and its
// fingerprint, to compare. witness run co-signs the team log's heads (see
// package witness) until stopped. --server takes the witness code, or "-"
// to read it from standard input (keeping it out of the process list); it
// is stored in W (user-only), so later runs may omit it. The witness
// fetches each new knock key from the server itself. run exits non-zero
// when the witness raises the alarm (a rule broken or a fork; the evidence
// is in its log and sent to the team admins), and every later run does so
// too; it exits 0 when the witness was removed from the witness set.
//
// The node and storage keys are files readable by the current user only
// (mode 0600, or on Windows a protected DACL granting only the user).
// Sealing them with the TPM is not done yet (see known-limitations).
package main

import (
	"bufio"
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
	tstore "coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
	"coffer/internal/team/witness"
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
		if errors.Is(err, witness.ErrRetired) {
			fmt.Fprintln(os.Stderr, "coffer-server:", err)
			return
		}
		fmt.Fprintln(os.Stderr, "coffer-server:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New("usage: coffer-server init --dir D --listen IP:PORT [--public IP:PORT] | serve --dir D" +
		" | witness-code --dir D [--public IP:PORT] | witness init --dir W | witness run --dir W [--server CODE|-] [--poll DURATION]")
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
	case "witness-code":
		public := fs.String("public", "", "address the witnesses dial, literal IP:PORT (default: the listen address)")
		if err := fs.Parse(args[1:]); err != nil || *dir == "" || fs.NArg() != 0 {
			return usage()
		}
		return witnessCode(*dir, *public, out)
	case "witness":
		return witnessCmd(args[1:], os.Stdin, out)
	}
	return usage()
}

// witnessCmd runs witness init and witness run.
func witnessCmd(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("witness "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "witness directory")
	switch args[0] {
	case "init":
		if err := fs.Parse(args[1:]); err != nil || *dir == "" || fs.NArg() != 0 {
			return usage()
		}
		pub, err := witness.Init(*dir)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "witness public key (for the team admins' witness set): %s\n", hex.EncodeToString(pub))
		fmt.Fprintf(out, "witness key fingerprint: %s\n", witness.Fingerprint(pub))
		return nil
	case "run":
		code := fs.String("server", "", "witness code, or - to read it from standard input (default: the stored one)")
		poll := fs.Duration("poll", witness.DefaultPoll, "how often to ask the server for a new head")
		if err := fs.Parse(args[1:]); err != nil || *dir == "" || fs.NArg() != 0 || *poll <= 0 {
			return usage()
		}
		var srv witness.ServerInfo
		if *code != "" {
			c := *code
			if c == "-" {
				line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				c = line
			}
			var err error
			if srv, err = witness.ParseCode(c); err != nil {
				return err
			}
			defer secmem.Wipe(srv.Knock)
		}
		key, err := witness.LoadKey(*dir)
		if err != nil {
			return err
		}
		defer secmem.Wipe(key)
		w, err := witness.New(*dir, key)
		if err != nil {
			return err
		}
		defer w.Close()
		if srv.Addr != "" {
			if err := w.Pin(srv.TeamID, srv.Genesis); err != nil {
				return err
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Fprintf(out, "witness %s running\n", witness.Fingerprint(key.Public().(ed25519.PublicKey)))
		if team, gen, ok := w.Pinned(); ok {
			fmt.Fprintf(out, "pinned team id %s, genesis hash %s\n", hex.EncodeToString(team[:]), hex.EncodeToString(gen[:]))
		}
		err = w.Run(ctx, srv, *poll)
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil // stopped by a signal
		}
		return err
	}
	return usage()
}

// witnessCode prints the witness code of the server in dir.
func witnessCode(dir, public string, out io.Writer) error {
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
	if public != "" {
		addr = public
	}
	ap, err := literalAddr("public", addr)
	if err != nil {
		return err
	}
	if ap.Addr().Unmap().IsUnspecified() {
		return fmt.Errorf("the listen address %s is a wildcard: give --public IP:PORT, the address the witnesses dial", addr)
	}
	// R29: the code pins the team, so it exists only after the genesis.
	g, err := tstore.ReadGenesis(dir)
	if errors.Is(err, tstore.ErrNotFound) {
		return errors.New("no team yet: run witness-code after the founders' genesis (the code pins the team)")
	}
	if err != nil {
		return err
	}
	gs, err := teamlog.Apply(nil, g)
	if err != nil {
		return fmt.Errorf("the stored genesis does not check: %w", err)
	}
	ks, err := tstore.ReadKnockKeys(dir, skey)
	if err != nil {
		return err
	}
	defer func() {
		for _, k := range ks {
			secmem.Wipe(k.Key)
		}
	}()
	if len(ks) == 0 {
		return errors.New("no knock key (run init first)")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	defer secmem.Wipe(priv)
	cur := ks[len(ks)-1]
	fmt.Fprintf(out, "witness code (secret: give it to the witness operators privately):\n%s\n",
		witness.EncodeCode(witness.ServerInfo{Addr: ap.String(), Node: priv.Public().(ed25519.PublicKey), Knock: cur.Key,
			TeamID: gs.TeamID, Genesis: gs.GenesisHash}))
	return nil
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

// serveHook, if set (tests), is given the server serve runs, once its
// listener is up.
var serveHook func(*server.Server)

// testHooks, set only by a testhooks build (testhooks.go), reads the
// COFFER_TEST_* knobs into the vars below at serve; a release build has
// none and honours none (T12-1).
var testHooks func(out io.Writer)

// headEvery is the head and alert batch interval a testhooks build may
// set (server.Config.HeadInterval; zero: the server's own,
// server.RepublishAfter and server.AlertBatchInterval).
var headEvery time.Duration

// serverConfig is the server's configuration for serve: the test hooks'
// values are applied (none in a release build).
func serverConfig(out io.Writer, dir string, priv ed25519.PrivateKey, skey []byte) server.Config {
	applyTestHooks(out)
	return server.Config{Dir: dir, NodeKey: priv, StorageKey: skey, HeadInterval: headEvery}
}

// applyTestHooks runs testHooks, if this build has them.
func applyTestHooks(out io.Writer) {
	if testHooks != nil {
		testHooks(out)
	}
}

// refuseHook, set by tests, is called after the server has counted each
// connection the listener refused.
var refuseHook func(netip.Addr, transport.RefuseStage)

// serve runs the server in dir until ctx is done. The listener reports
// every connection it refuses at the knock, TLS or the bind to the server
// (NoteRefusal: the refused-connections rule, P6-12).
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
	srv, err := server.New(serverConfig(out, dir, priv, skey))
	if err != nil {
		return err
	}
	defer srv.Close()
	onRefuse := srv.NoteRefusal
	if hook := refuseHook; hook != nil {
		onRefuse = func(src netip.Addr, stage transport.RefuseStage) {
			srv.NoteRefusal(src, stage)
			hook(src, stage)
		}
	}
	ln, err := transport.ListenWith(addr, srv.TLSConfig(), knock.NewChecker(srv.KnockKeys),
		transport.ListenOptions{OnRefuse: onRefuse})
	if err != nil {
		return err
	}
	if serveHook != nil {
		serveHook(srv)
	}
	fmt.Fprintf(out, "serving on %s\n", ln.Addr())
	return srv.Serve(ctx, ln)
}
