package main_test

// Guard for ruling R16: coffer has no network transport. Its only sockets
// are the local agent endpoints of package internal/ipc (Unix sockets; named
// pipes via x/sys/windows on Windows), the D-Bus bus sockets of package
// internal/dbus (Unix sockets only), plus the swtpm simulator socket of
// the test harness in internal/tpm2 (a file built only with tag swtpm).
//
//   - TestNoNetworkImports: no package linked into coffer (for windows, linux
//     and darwin, with and without test hooks) is net/http(/...), crypto/tls,
//     net/smtp or net/rpc(/...).
//   - TestNoNetworkCalls: a source scan of every non-test .go file of the
//     module (all GOOS / build tags: the parser ignores constraints) finds no
//     such import, no net.Dial* / net.Listen* / net.Dialer / net.ListenConfig
//     / net.File* outside internal/ipc and internal/dbus, only literal "unix"
//     networks inside them (internal/dbus: Dial and DialTimeout only; and
//     inside internal/tpm2 files whose build constraint requires
//     the swtpm tag: the test-only simulator harness), no name resolution (net.Lookup*, net.Resolver, net.DefaultResolver:
//     DNS is network I/O) anywhere, no raw socket syscalls and no SSH
//     client/server connections. It also flags string literals naming a
//     Windows network DLL (ws2_32, winhttp, wininet, ...) or network
//     function (WSAStartup, InternetOpenW, ...), socket syscall numbers and
//     connect calls, and network APIs or headers in cgo preambles and C /
//     Objective-C files (audit C-17).
//   - TestNoNetworkImports runs for windows, linux and darwin with the tag
//     sets "", testhooks, realhw, e2e+testhooks and swtpm, and for darwin
//     with cgo (the machw build).
//
// Known limits, by design:
//   - The binary links golang.org/x/crypto/ssh (key parsing and the agent
//     protocol), which contains TCP client code (ssh.Dial). It is linked but
//     unreachable: no coffer source calls it (checked above).
//   - `coffer run` and the clipboard helpers execute other programs
//     (os/exec); what those programs do on the network is outside coffer.
//     The guard covers coffer's own code only.
//
// TestNetGuardCatches feeds both checks fixtures that must be flagged, so a
// broken guard cannot pass silently.

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenImport reports whether import path p is a network protocol
// package coffer must not use.
func forbiddenImport(p string) bool {
	for _, f := range []string{"net/http", "crypto/tls", "net/smtp", "net/rpc"} {
		if hasPathPrefix(p, f) {
			return true
		}
	}
	return false
}

// netEndpoint lists the net package identifiers that open or wrap sockets.
var netEndpoint = map[string]bool{
	"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
	"Listen": true, "ListenPacket": true, "ListenTCP": true, "ListenUDP": true, "ListenIP": true,
	"ListenUnix": true, "ListenUnixgram": true, "ListenMulticastUDP": true,
	"Dialer": true, "ListenConfig": true, "FileConn": true, "FileListener": true, "FilePacketConn": true,
}

// netResolve reports whether a net package identifier does name resolution
// (DNS / hosts lookups), which is network I/O: forbidden everywhere.
func netResolve(sel string) bool {
	return strings.HasPrefix(sel, "Lookup") || sel == "Resolver" || sel == "DefaultResolver"
}

// rawSocket lists socket-creating functions per package path.
var rawSocket = map[string]map[string]bool{
	"syscall": {"Socket": true, "WSASocket": true, "Connect": true, "SYS_SOCKET": true, "SYS_CONNECT": true,
		"SYS_SOCKETCALL": true},
	"golang.org/x/sys/unix": {"Socket": true, "Connect": true, "SYS_SOCKET": true, "SYS_CONNECT": true,
		"SYS_SOCKETCALL": true},
	"golang.org/x/sys/windows": {"Socket": true, "WSASocket": true, "Connect": true},
	"golang.org/x/crypto/ssh":  {"Dial": true, "NewClient": true, "NewClientConn": true, "NewServerConn": true},
}

// netDLLs are Windows DLLs that do network I/O; a string literal naming one
// (NewLazySystemDLL, LoadLibrary) is a violation (audit C-17).
var netDLLs = map[string]bool{"ws2_32": true, "wsock32": true, "mswsock": true, "winhttp": true, "wininet": true,
	"webio": true, "urlmon": true, "dnsapi": true, "iphlpapi": true, "httpapi": true, "websocket": true}

// netProcs are network functions looked up by name (NewProc, GetProcAddress).
var netProcs = map[string]bool{"WSAStartup": true, "WSASocketW": true, "WSASocketA": true, "getaddrinfo": true, "GetAddrInfoW": true, "gethostbyname": true, "WinHttpOpen": true,
	"WinHttpConnect": true, "InternetOpenW": true, "InternetOpenA": true, "InternetConnectW": true,
	"URLDownloadToFileW": true, "DnsQuery_W": true}

// cgoNet are network APIs and headers that must not appear in a cgo
// preamble (C, Objective-C).
var cgoNet = []string{"NSURL", "NSStream", "CFNetwork", "CFSocket", "CFStream", "CFHTTP", "nw_connection",
	"nw_endpoint", "<Network/", "<sys/socket.h>", "<netdb.h>", "socket(", "connect(", "getaddrinfo(",
	"gethostbyname"}

// scanNetLiterals reports string literals naming a network DLL or
// function, and network APIs in cgo preambles (audit C-17).
func scanNetLiterals(f *ast.File, bad func(ast.Node, string, ...any)) {
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.IMPORT {
			continue
		}
		for _, sp := range g.Specs {
			im := sp.(*ast.ImportSpec)
			if im.Path.Value != `"C"` {
				continue
			}
			pre := ""
			if g.Doc != nil {
				pre += g.Doc.Text()
			}
			if im.Doc != nil {
				pre += im.Doc.Text()
			}
			for _, w := range cgoNet {
				if strings.Contains(pre, w) {
					bad(im, "cgo preamble uses %s (network API)", w)
					break
				}
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		v, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		if base, ok := strings.CutSuffix(strings.ToLower(v), ".dll"); ok && netDLLs[base] {
			bad(lit, "names network DLL %q", v)
		}
		if netProcs[v] {
			bad(lit, "names network function %q", v)
		}
		return true
	})
}

// scanNet reports R16 violations in one Go source file. rel is its
// slash-separated path relative to the module root.
func scanNet(rel string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	// Unix-socket dials are allowed in internal/ipc, in internal/dbus (the
	// D-Bus client: unix bus sockets only), and in internal/tpm2 files that
	// can only be built with the swtpm (test harness) tag.
	inIPC := strings.HasPrefix(rel, "internal/ipc/") || strings.HasPrefix(rel, "internal/dbus/") ||
		(strings.HasPrefix(rel, "internal/tpm2/") && requiresTag(f, "swtpm"))
	var v []string
	bad := func(n ast.Node, format string, a ...any) {
		v = append(v, fset.Position(n.Pos()).String()+": "+fmt.Sprintf(format, a...))
	}
	names := map[string]string{} // local name -> import path, for net and rawSocket packages
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if forbiddenImport(p) {
			bad(im, "imports %s", p)
		}
		if p != "net" && rawSocket[p] == nil {
			continue
		}
		name := p[strings.LastIndexByte(p, '/')+1:]
		if im.Name != nil {
			name = im.Name.Name
		}
		if name == "." {
			bad(im, "dot-imports %s (cannot be checked)", p)
			continue
		}
		names[name] = p
	}
	scanNetLiterals(f, bad)
	// Calls inside internal/ipc whose network is the literal "unix".
	unixCall := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) == 0 {
			return true
		}
		if s, ok := c.Fun.(*ast.SelectorExpr); ok {
			if lit, ok := c.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING && lit.Value == `"unix"` {
				unixCall[s] = true
			}
		}
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := s.X.(*ast.Ident)
		if !ok {
			return true
		}
		p, ok := names[id.Name]
		if !ok {
			return true
		}
		switch {
		case p == "net" && netResolve(s.Sel.Name):
			bad(s, "net.%s (name resolution is network I/O)", s.Sel.Name)
		case p == "net" && netEndpoint[s.Sel.Name]:
			if !inIPC {
				bad(s, "net.%s outside internal/ipc", s.Sel.Name)
			} else if !unixCall[s] {
				bad(s, "net.%s in internal/ipc without the literal network \"unix\"", s.Sel.Name)
			} else if strings.HasPrefix(rel, "internal/dbus/") && s.Sel.Name != "Dial" && s.Sel.Name != "DialTimeout" {
				bad(s, "net.%s in internal/dbus (a bus client only dials)", s.Sel.Name)
			}
		case rawSocket[p][s.Sel.Name]:
			bad(s, "%s.%s", p, s.Sel.Name)
		}
		return true
	})
	return v, nil
}

// requiresTag reports whether file f's //go:build constraint can only be
// satisfied with tag set: every assignment of the other tags it mentions
// evaluates false when tag is false. A file without a constraint, or with
// too many tags to enumerate, does not require it.
func requiresTag(f *ast.File, tag string) bool {
	var expr constraint.Expr
	for _, cg := range f.Comments {
		if cg.Pos() > f.Package {
			break
		}
		for _, c := range cg.List {
			if constraint.IsGoBuild(c.Text) {
				e, err := constraint.Parse(c.Text)
				if err != nil {
					return false
				}
				expr = e
			}
		}
	}
	if expr == nil {
		return false
	}
	var others []string
	seen := map[string]bool{tag: true}
	var walk func(constraint.Expr)
	walk = func(e constraint.Expr) {
		switch e := e.(type) {
		case *constraint.AndExpr:
			walk(e.X)
			walk(e.Y)
		case *constraint.OrExpr:
			walk(e.X)
			walk(e.Y)
		case *constraint.NotExpr:
			walk(e.X)
		case *constraint.TagExpr:
			if !seen[e.Tag] {
				seen[e.Tag] = true
				others = append(others, e.Tag)
			}
		}
	}
	walk(expr)
	if len(others) > 16 {
		return false
	}
	for mask := 0; mask < 1<<len(others); mask++ {
		on := map[string]bool{}
		for i, o := range others {
			on[o] = mask&(1<<i) != 0
		}
		if expr.Eval(func(t string) bool { return t != tag && on[t] }) {
			return false
		}
	}
	return true
}

func TestNetGuardCatches(t *testing.T) {
	cases := []struct {
		name, rel, src string
		want           int // violations
	}{
		{"http import", "internal/x/x.go", `package x; import _ "net/http"`, 1},
		{"httputil import", "internal/x/x.go", `package x; import _ "net/http/httputil"`, 1},
		{"tls import", "internal/agent/a.go", `package a; import "crypto/tls"; var _ = tls.Client`, 1},
		{"smtp import", "cmd/coffer/m.go", `package main; import _ "net/smtp"`, 1},
		{"rpc import", "internal/x/x.go", `package x; import _ "net/rpc/jsonrpc"`, 1},
		{"tcp dial outside ipc", "internal/agent/a.go", `package a; import "net"; func f() { net.Dial("tcp", "h:1") }`, 1},
		{"aliased dial outside ipc", "internal/x/x.go", `package x; import n "net"; func f() { n.DialTimeout("tcp", "h:1", 0) }`, 1},
		{"unix dial outside ipc", "internal/x/x.go", `package x; import "net"; func f() { net.Dial("unix", "/s") }`, 1},
		{"dialer outside ipc", "internal/x/x.go", `package x; import "net"; var d net.Dialer`, 1},
		{"tcp listen in ipc", "internal/ipc/l.go", `package ipc; import "net"; func f() { net.Listen("tcp", ":1") }`, 1},
		{"udp packet in ipc", "internal/ipc/l.go", `package ipc; import "net"; func f() { net.ListenPacket("udp", ":1") }`, 1},
		{"variable network in ipc", "internal/ipc/l.go", `package ipc; import "net"; func f(nw string) { net.Listen(nw, ":1") }`, 1},
		{"listen config in ipc", "internal/ipc/l.go", `package ipc; import "net"; var lc net.ListenConfig`, 1},
		{"dot import", "internal/x/x.go", `package x; import . "net"; var _ = Dial`, 1},
		{"raw socket", "internal/x/x.go", `package x; import "syscall"; func f() { syscall.Socket(2, 1, 0) }`, 1},
		{"x/sys/unix socket", "internal/ipc/l.go", `package ipc; import u "golang.org/x/sys/unix"; func f() { u.Socket(2, 1, 0) }`, 1},
		{"dns lookup", "internal/x/x.go", `package x; import "net"; func f() { net.LookupHost("example.com") }`, 1},
		{"ip lookup in ipc", "internal/ipc/l.go", `package ipc; import "net"; func f() { net.LookupIP("h") }`, 1},
		{"resolver", "internal/x/x.go", `package x; import "net"; var r net.Resolver`, 1},
		{"default resolver", "internal/x/x.go", `package x; import "net"; var _ = net.DefaultResolver`, 1},
		{"ssh client", "internal/sshagent/k.go", `package s; import "golang.org/x/crypto/ssh"; func f() { ssh.Dial("tcp", "h:22", nil) }`, 1},
		{"untagged unix dial in tpm2", "internal/tpm2/t.go", `package tpm2; import "net"; func f() { net.Dial("unix", "/s") }`, 1},
		{"tcp dial in swtpm tpm2 file", "internal/tpm2/t.go", "//go:build swtpm && linux\n\npackage tpm2; import \"net\"; func f() { net.Dial(\"tcp\", \"h:1\") }", 1},
		{"unix dial in swtpm-or-linux tpm2 file", "internal/tpm2/t.go", "//go:build swtpm || linux\n\npackage tpm2; import \"net\"; func f() { net.Dial(\"unix\", \"/s\") }", 1},
		{"unix dial in !linux tpm2 file", "internal/tpm2/t.go", "//go:build !linux\n\npackage tpm2; import \"net\"; func f() { net.Dial(\"unix\", \"/s\") }", 1},
		{"unix dial in swtpm file outside tpm2", "internal/x/t.go", "//go:build swtpm\n\npackage x; import \"net\"; func f() { net.Dial(\"unix\", \"/s\") }", 1},
		{"swtpm tag in a non-constraint comment", "internal/tpm2/t.go", "// go:build swtpm\n\npackage tpm2; import \"net\"; func f() { net.Dial(\"unix\", \"/s\") }", 1},
		{"tcp dial in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f() { net.Dial("tcp", "h:1") }`, 1},
		{"tcp dialtimeout in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f() { net.DialTimeout("tcp", "h:1", 0) }`, 1},
		{"variable network in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f(nw string) { net.Dial(nw, "/s") }`, 1},
		{"unix dial in a dbus look-alike path", "internal/dbusx/c.go", `package dbusx; import "net"; func f() { net.Dial("unix", "/s") }`, 1},
		{"dns lookup in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f() { net.LookupHost("h") }`, 1},
		{"unix listen in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f() { net.Listen("unix", "/s") }`, 1},
		{"unix file conn in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f() { net.FileConn(nil) }`, 1},
		// C-17: Windows network DLLs, raw socket syscall numbers, connect,
		// and network APIs in cgo preambles.
		{"ws2_32 via LazySystemDLL", "internal/hw/winhw/x.go", `package winhw; import "golang.org/x/sys/windows"; var d = windows.NewLazySystemDLL("WS2_32.dll")`, 1},
		{"winhttp via LoadLibrary", "internal/x/x.go", `package x; import "syscall"; var d, _ = syscall.LoadLibrary("winhttp.dll")`, 1},
		{"wininet proc name", "internal/x/x.go", `package x; var p = dll.NewProc("InternetOpenW")`, 1},
		{"winsock proc name", "internal/x/x.go", `package x; var p = dll.NewProc("WSAStartup")`, 1},
		{"SYS_SOCKET", "internal/x/x.go", `package x; import "syscall"; func f() { syscall.Syscall(syscall.SYS_SOCKET, 2, 1, 0) }`, 1},
		{"unix.Connect", "internal/x/x.go", `package x; import "golang.org/x/sys/unix"; func f() { unix.Connect(3, nil) }`, 1},
		{"syscall.Connect", "internal/x/x.go", `package x; import "syscall"; func f() { syscall.Connect(3, nil) }`, 1},
		{"NSURLSession in cgo", "internal/hw/machw/m.go", "package machw\n\n/*\n#import <Foundation/Foundation.h>\nstatic void f(void) { [NSURLSession sharedSession]; }\n*/\nimport \"C\"\n", 1},
		{"socket() in cgo", "internal/hw/machw/m.go", "package machw\n\n/*\n#include <sys/socket.h>\nstatic int f(void) { return socket(2, 1, 0); }\n*/\nimport \"C\"\n", 1},
		{"connect in Go code is fine", "internal/cli/c.go", `package cli; func connect() {}; func f() { connect() }`, 0},
		{"plain dll", "internal/hw/winhw/x.go", `package winhw; import "golang.org/x/sys/windows"; var d = windows.NewLazySystemDLL("ncrypt.dll")`, 0},
		{"benign cgo", "internal/hw/machw/m.go", "package machw\n\n/*\n#import <LocalAuthentication/LocalAuthentication.h>\n*/\nimport \"C\"\n", 0},
		// Allowed.
		{"unix dial in swtpm tpm2 file", "internal/tpm2/t.go", "//go:build swtpm && linux\n\npackage tpm2; import \"net\"; func f() { net.Dial(\"unix\", \"/s\") }", 0},
		{"unix listen in ipc", "internal/ipc/l.go", `package ipc; import "net"; func f() { net.Listen("unix", "/s"); net.DialTimeout("unix", "/s", 0) }`, 0},
		{"unix dial in dbus", "internal/dbus/conn.go", `package dbus; import "net"; func f() { net.DialTimeout("unix", "/run/dbus/system_bus_socket", 0) }`, 0},
		{"net types outside ipc", "internal/agent/a.go", `package a; import "net"; var _ net.Conn; var _ = net.ErrClosed`, 0},
		{"ssh agent protocol", "internal/sshagent/k.go", `package s; import "golang.org/x/crypto/ssh"; var _ = ssh.ParsePublicKey`, 0},
	}
	for _, c := range cases {
		v, err := scanNet(c.rel, []byte(c.src))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(v) != c.want {
			t.Errorf("%s: %d violations %q, want %d", c.name, len(v), v, c.want)
		}
	}
	for p, want := range map[string]bool{
		"net/http": true, "net/http/httptest": true, "crypto/tls": true, "net/smtp": true, "net/rpc": true,
		"net": false, "net/netip": false, "net/httpx": false, "crypto/tlsx": false, "golang.org/x/net/http2": false,
	} {
		if got := forbiddenImport(p); got != want {
			t.Errorf("forbiddenImport(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestNoNetworkCalls(t *testing.T) {
	n := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", ".git", ".superpowers", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(path) {
		case ".c", ".h", ".m", ".mm", ".cc", ".cpp":
			// C / Objective-C sources compiled by cgo (audit C-17).
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, w := range cgoNet {
				if strings.Contains(string(src), w) {
					t.Errorf("R16 violation: %s uses %s (network API)", path, w)
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		v, err := scanNet(filepath.ToSlash(path), src)
		if err != nil {
			return err
		}
		n++
		for _, x := range v {
			t.Errorf("R16 violation: %s", x)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 20 {
		t.Fatalf("scanned only %d files: wrong directory?", n)
	}
	t.Logf("scanned %d non-test source files", n)
}

// buildConfigs are the GOOS x tag sets (and darwin with cgo, the machw
// build) whose import graphs the guards list (audit C-16, C-17).
func buildConfigs() []struct{ goos, tags, cgo string } {
	var cs []struct{ goos, tags, cgo string }
	for _, goos := range []string{"windows", "linux", "darwin"} {
		for _, tags := range []string{"", "testhooks", "realhw", "e2e,testhooks", "swtpm", "e2e,testhooks,swtpm"} {
			cs = append(cs, struct{ goos, tags, cgo string }{goos, tags, "0"})
		}
	}
	return append(cs, struct{ goos, tags, cgo string }{"darwin", "", "1"},
		struct{ goos, tags, cgo string }{"darwin", "realhw", "1"})
}

// goList runs go list for one build configuration.
func goList(t *testing.T, goos, tags, cgo string, args ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-tags", tags}, args...)...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED="+cgo)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list (GOOS=%s tags=%q CGO_ENABLED=%s): %v", goos, tags, cgo, err)
	}
	var pkgs []string // one per line: "-test" entries look like "p [p.test]"
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			pkgs = append(pkgs, l)
		}
	}
	if len(pkgs) < 3 {
		t.Fatalf("go list (GOOS=%s tags=%q): only %d packages", goos, tags, len(pkgs))
	}
	return pkgs
}

func TestNoNetworkImports(t *testing.T) {
	for _, c := range buildConfigs() {
		t.Run(c.goos+"/"+c.tags+"/cgo"+c.cgo, func(t *testing.T) {
			t.Parallel()
			for _, p := range goList(t, c.goos, c.tags, c.cgo, "-deps", "-f", "{{.ImportPath}}", "./...") {
				if forbiddenImport(p) {
					t.Errorf("GOOS=%s tags=%q cgo=%s: coffer links %s (R16: no network transport)", c.goos, c.tags, c.cgo, p)
				}
			}
		})
	}
}
