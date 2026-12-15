package main_test

// Guard for ruling R16, as amended by the team-sharing project (spec §15,
// ruling R6): network code exists only in the team network packages
// (netDirs below):
//
//   - internal/team/transport, internal/team/server and cmd/coffer-server:
//     crypto/tls, and TCP dial and listen;
//   - internal/team/client: crypto/tls and TCP dial only (no listen);
//   - internal/team/witness: TCP dial only, through transport.Dial (the
//     witness of spec §9.3 is a client of the team server, like
//     internal/team/client; no crypto/tls import and no listen). Only
//     cmd/coffer-server links it.
//
// Everywhere else coffer has no network transport. Its only other sockets
// are the local agent endpoints of package internal/ipc (Unix sockets; named
// pipes via x/sys/windows on Windows), the D-Bus bus sockets of package
// internal/dbus (Unix sockets only), plus the swtpm simulator socket of
// the test harness in internal/tpm2 (a file built only with tag swtpm).
// net/http, net/smtp and net/rpc stay forbidden everywhere, the team
// packages included (no HTTP anywhere).
//
//   - TestNoNetworkImports, for windows, linux and darwin, with and without
//     test hooks:
//     (a) no package linked into any coffer binary is net/http(/...),
//     net/smtp or net/rpc(/...);
//     (b) import-graph rule (graphViolations): starting from every module
//     package outside netDirs (so every package of the personal binaries
//     cmd/coffer and cmd/cofferprobe, and every library package), following
//     imports, no path reaches crypto/tls(/...) or a netDirs package, with
//     one exception: an edge into internal/team/client from a package
//     listed in clientImporters (the agent, since Task 10). That edge is
//     the only sanctioned way for the personal binary to link network code; the walk does not continue
//     past it, because internal/team/client is itself scanned by
//     TestNoNetworkCalls. Instead, the import closure of
//     internal/team/client is walked on its own: it may reach crypto/tls
//     and internal/team/transport, but no other netDirs package (the
//     server, cmd/coffer-server). So the personal binary can link at most
//     the client and the transport; the client's source cannot call
//     transport.Listen (source scan).
//   - TestNoNetworkCalls: a source scan of every non-test .go file of the
//     module (all GOOS / build tags: the parser ignores constraints) finds no
//     forbidden import (crypto/tls only in netDirs), no net.Dial* /
//     net.Listen* / net.Dialer / net.ListenConfig / net.File* outside
//     internal/ipc, internal/dbus and netDirs, in netDirs only TCP (a literal
//     "tcp", "tcp4" or "tcp6" network for net.Dial / DialTimeout / DialTCP /
//     Listen / ListenTCP; net.Dialer; net.ListenConfig) and no listening
//     (net.Listen*, net.ListenConfig, tls.Listen / NewListener / Server, or
//     transport.Listen) where only dial is allowed, only literal "unix"
//     networks inside internal/ipc and internal/dbus (internal/dbus: Dial and DialTimeout only; and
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
//   - The personal binary links package net (internal/ipc uses it), so the
//     net package's TCP dial code is in it; no source outside netDirs calls
//     it (TestNoNetworkCalls).
//   - Team addresses are literal IP:port only (ruling R22): transport.Dial
//     parses them with netip.ParseAddrPort and refuses host names, so no
//     resolver runs (tested in the transport package); explicit name
//     resolution stays forbidden everywhere (above). The scan cannot see
//     the address strings passed to Dialer methods, so this rule lives in
//     transport.Dial and its tests.
//   - Inside netDirs, the network argument of methods (net.Dialer.Dial*,
//     net.ListenConfig.Listen) is not checked; only package-level net calls
//     are. Code review covers those few call sites.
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
	"slices"
	"strconv"
	"strings"
	"testing"
)

// forbiddenImport reports whether import path p is a network protocol
// package: forbidden outside netDirs.
func forbiddenImport(p string) bool {
	return alwaysForbidden(p) || hasPathPrefix(p, "crypto/tls")
}

// alwaysForbidden reports whether import path p is a network protocol
// package no coffer package may use, netDirs included (no HTTP anywhere).
func alwaysForbidden(p string) bool {
	for _, f := range []string{"net/http", "net/smtp", "net/rpc"} {
		if hasPathPrefix(p, f) {
			return true
		}
	}
	return false
}

// netRights says what network code a netDirs directory may hold.
type netRights struct{ tls, dial, listen bool }

// netDirs are the module directories (with their subdirectories) allowed
// to hold network code (ruling R6). Everything else stays network-free.
var netDirs = map[string]netRights{
	"internal/team/transport": {tls: true, dial: true, listen: true},
	"internal/team/server":    {tls: true, dial: true, listen: true},
	"internal/team/client":    {tls: true, dial: true},
	// The witness (spec §9.3) dials the server through transport.Dial as a
	// client, like internal/team/client; it needs no crypto/tls import of
	// its own and never listens.
	"internal/team/witness": {dial: true},
	"cmd/coffer-server":     {tls: true, dial: true, listen: true},
}

// teamClientPkg is the one network package the personal binary may link,
// and only through the edges in clientImporters.
const teamClientPkg = "coffer/internal/team/client"

// clientImporters lists the module packages outside netDirs allowed to
// import teamClientPkg: the agent's team module (Task 10), which keeps no
// network code of its own (TestNoNetworkCalls scans it like any other
// package). Adding an entry is a reviewed change to this guard.
var clientImporters = map[string]bool{
	"coffer/internal/agent": true,
}

// fileRights returns the rights of the netDirs directory holding file rel
// (slash-separated, relative to the module root).
func fileRights(rel string) (netRights, bool) {
	dir := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		dir = rel[:i]
	}
	for d, r := range netDirs {
		if hasPathPrefix(dir, d) {
			return r, true
		}
	}
	return netRights{}, false
}

// netPkg reports whether module import path p is in netDirs.
func netPkg(p string) bool {
	for d := range netDirs {
		if hasPathPrefix(p, "coffer/"+d) {
			return true
		}
	}
	return false
}

// graphViolations applies rule (b) to an import graph (import path ->
// direct imports): from every module package outside netDirs, no import
// path may reach crypto/tls or a netDirs package, except an edge into
// teamClientPkg from a package in allowClient, past which the walk does
// not continue.
func graphViolations(graph map[string][]string, allowClient map[string]bool) []string {
	var v []string
	seen := map[string]bool{}
	reported := map[string]bool{}
	var queue []string
	for p := range graph {
		if inModule(p) && !netPkg(p) {
			seen[p] = true
			queue = append(queue, p)
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, w := range graph[u] {
			var msg string
			switch {
			case netPkg(w) && w == teamClientPkg && allowClient[u] && inModule(u):
				continue // the sanctioned edge; client is scanned on its own
			case netPkg(w):
				msg = fmt.Sprintf("%s imports network package %s", u, w)
			case forbiddenImport(w):
				msg = fmt.Sprintf("%s imports %s", u, w)
			default:
				if !seen[w] {
					seen[w] = true
					queue = append(queue, w)
				}
				continue
			}
			if !reported[msg] {
				reported[msg] = true
				v = append(v, msg)
			}
		}
	}
	// What the sanctioned edge links: the closure of the team client may
	// hold crypto/tls and the transport, but no other team network package
	// (the server's listener, cmd/coffer-server, a client subpackage).
	// Checked whether or not clientImporters is empty.
	seen = map[string]bool{teamClientPkg: true}
	queue = []string{teamClientPkg}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, w := range graph[u] {
			if netPkg(w) && w != teamClientPkg && w != transportPkg {
				msg := fmt.Sprintf("%s imports %s (the team client may link only the transport)", u, w)
				if !reported[msg] {
					reported[msg] = true
					v = append(v, msg)
				}
				continue
			}
			if !seen[w] {
				seen[w] = true
				queue = append(queue, w)
			}
		}
	}
	return v
}

// netEndpoint lists the net package identifiers that open or wrap sockets.
var netEndpoint = map[string]bool{
	"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
	"Listen": true, "ListenPacket": true, "ListenTCP": true, "ListenUDP": true, "ListenIP": true,
	"ListenUnix": true, "ListenUnixgram": true, "ListenMulticastUDP": true,
	"Dialer": true, "ListenConfig": true, "FileConn": true, "FileListener": true, "FilePacketConn": true,
}

// tlsListen are the crypto/tls functions that act as a server.
var tlsListen = map[string]bool{"Listen": true, "NewListener": true, "Server": true}

// transportPkg is the team transport (its Listen is a listener).
const transportPkg = "coffer/internal/team/transport"

// netDirCall checks a net package identifier used in a netDirs file with
// rights r: TCP only (tcp is whether its call has a literal TCP network),
// dial and listen only where allowed. It returns "" if allowed.
func netDirCall(sel string, r netRights, tcp bool) string {
	switch sel {
	case "Dial", "DialTimeout", "DialTCP":
		if !r.dial {
			return "dialing is not allowed here"
		}
		if !tcp {
			return `the network must be a literal "tcp", "tcp4" or "tcp6"`
		}
	case "Dialer":
		if !r.dial {
			return "dialing is not allowed here"
		}
	case "Listen", "ListenTCP":
		if !r.listen {
			return "listening is not allowed here"
		}
		if !tcp {
			return `the network must be a literal "tcp", "tcp4" or "tcp6"`
		}
	case "ListenConfig":
		if !r.listen {
			return "listening is not allowed here"
		}
	default:
		return "TCP only"
	}
	return ""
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
	// TCP dial (and listen, where allowed) in the team network packages.
	rights, inNet := fileRights(rel)
	var v []string
	bad := func(n ast.Node, format string, a ...any) {
		v = append(v, fset.Position(n.Pos()).String()+": "+fmt.Sprintf(format, a...))
	}
	names := map[string]string{} // local name -> import path, for net and rawSocket packages
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if alwaysForbidden(p) || (forbiddenImport(p) && !rights.tls) {
			bad(im, "imports %s", p)
		}
		if p != "net" && p != "crypto/tls" && p != transportPkg && rawSocket[p] == nil {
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
	// Calls whose network is the literal "unix" (internal/ipc) or a TCP
	// literal (netDirs).
	unixCall := map[*ast.SelectorExpr]bool{}
	tcpCall := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok || len(c.Args) == 0 {
			return true
		}
		if s, ok := c.Fun.(*ast.SelectorExpr); ok {
			if lit, ok := c.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				switch lit.Value {
				case `"unix"`:
					unixCall[s] = true
				case `"tcp"`, `"tcp4"`, `"tcp6"`:
					tcpCall[s] = true
				}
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
		case p == "net" && netEndpoint[s.Sel.Name] && inNet:
			if msg := netDirCall(s.Sel.Name, rights, tcpCall[s]); msg != "" {
				bad(s, "net.%s in a team network package: %s", s.Sel.Name, msg)
			}
		case p == "crypto/tls" && tlsListen[s.Sel.Name] && !rights.listen,
			p == transportPkg && s.Sel.Name == "Listen" && !rights.listen:
			bad(s, "%s.%s where listening is not allowed", p, s.Sel.Name)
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
		// Ruling R6: network code only in the team network packages.
		{"tls in transport", "internal/team/transport/t.go", `package transport; import "crypto/tls"; var _ = tls.Client`, 0},
		{"tls in a transport subpackage", "internal/team/transport/x/t.go", `package x; import _ "crypto/tls"`, 0},
		{"tls in server", "internal/team/server/s.go", `package server; import _ "crypto/tls"`, 0},
		{"tls in client", "internal/team/client/c.go", `package client; import _ "crypto/tls"`, 0},
		{"tls in coffer-server", "cmd/coffer-server/main.go", `package main; import _ "crypto/tls"`, 0},
		{"tcp dial and listen in transport", "internal/team/transport/t.go",
			`package transport; import "net"; var d net.Dialer; func f() { net.Listen("tcp", ":1"); net.DialTimeout("tcp6", "h:1", 0) }`, 0},
		{"tcp dial in client", "internal/team/client/c.go",
			`package client; import "net"; var d net.Dialer; func f() { net.Dial("tcp", "h:1") }`, 0},
		{"tcp listen in server", "internal/team/server/s.go", `package server; import "net"; var lc net.ListenConfig; func f() { net.ListenTCP("tcp", nil) }`, 0},
		{"transport listen in server", "internal/team/server/s.go",
			`package server; import "coffer/internal/team/transport"; func f() { transport.Listen(":1", nil, nil) }`, 0},
		{"tls in teamlog", "internal/team/teamlog/x.go", `package teamlog; import "crypto/tls"; var _ = tls.Client`, 1},
		{"tls in knock", "internal/team/knock/x.go", `package knock; import _ "crypto/tls"`, 1},
		{"tls in vault", "internal/vault/v.go", `package vault; import "crypto/tls"; var _ = tls.Client`, 1},
		{"tls in coffer", "cmd/coffer/main.go", `package main; import _ "crypto/tls"`, 1},
		{"tls in a transport look-alike", "internal/team/transportx/t.go", `package transportx; import _ "crypto/tls"`, 1},
		{"tls in a coffer-server look-alike", "cmd/coffer-serverx/m.go", `package main; import _ "crypto/tls"`, 1},
		{"tcp dial in teamlog", "internal/team/teamlog/x.go", `package teamlog; import "net"; func f() { net.Dial("tcp", "h:1") }`, 1},
		{"listen in client", "internal/team/client/c.go", `package client; import "net"; func f() { net.Listen("tcp", ":1") }`, 1},
		{"listen config in client", "internal/team/client/c.go", `package client; import "net"; var lc net.ListenConfig`, 1},
		{"tls server in client", "internal/team/client/c.go", `package client; import "crypto/tls"; var _ = tls.Server`, 1},
		{"tls listener in client", "internal/team/client/c.go", `package client; import t "crypto/tls"; var _ = t.NewListener`, 1},
		{"transport listen in client", "internal/team/client/c.go",
			`package client; import "coffer/internal/team/transport"; func f() { transport.Listen(":1", nil, nil) }`, 1},
		{"http in transport", "internal/team/transport/t.go", `package transport; import _ "net/http"`, 1},
		{"rpc in server", "internal/team/server/s.go", `package server; import _ "net/rpc"`, 1},
		{"dns lookup in transport", "internal/team/transport/t.go", `package transport; import "net"; func f() { net.LookupHost("h") }`, 1},
		{"udp in transport", "internal/team/transport/t.go", `package transport; import "net"; func f() { net.ListenPacket("udp", ":1") }`, 1},
		{"udp dial in transport", "internal/team/transport/t.go", `package transport; import "net"; func f() { net.Dial("udp", "h:1") }`, 1},
		{"variable network in transport", "internal/team/transport/t.go", `package transport; import "net"; func f(n string) { net.Listen(n, ":1") }`, 1},
		{"unix listen in transport", "internal/team/transport/t.go", `package transport; import "net"; func f() { net.ListenUnix("unix", nil) }`, 1},
		{"file conn in transport", "internal/team/transport/t.go", `package transport; import "net"; func f() { net.FileConn(nil) }`, 1},
		{"raw socket in server", "internal/team/server/s.go", `package server; import "syscall"; func f() { syscall.Socket(2, 1, 0) }`, 1},
		{"ssh dial in client", "internal/team/client/c.go", `package client; import "golang.org/x/crypto/ssh"; func f() { ssh.Dial("tcp", "h:22", nil) }`, 1},
		{"transport dial in witness", "internal/team/witness/w.go",
			`package witness; import "coffer/internal/team/transport"; func f() { transport.Dial(nil, "", nil, nil) }`, 0},
		{"tls in witness", "internal/team/witness/w.go", `package witness; import _ "crypto/tls"`, 1},
		{"listen in witness", "internal/team/witness/w.go", `package witness; import "net"; func f() { net.Listen("tcp", ":1") }`, 1},
		{"transport listen in witness", "internal/team/witness/w.go",
			`package witness; import "coffer/internal/team/transport"; func f() { transport.Listen(":1", nil, nil) }`, 1},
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
	for p, want := range map[string]bool{"net/http": true, "net/smtp": true, "net/rpc/jsonrpc": true, "crypto/tls": false} {
		if got := alwaysForbidden(p); got != want {
			t.Errorf("alwaysForbidden(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestNetGraphCatches feeds rule (b) synthetic import graphs.
func TestNetGraphCatches(t *testing.T) {
	const (
		coffer    = "coffer/cmd/coffer"
		agent     = "coffer/internal/agent"
		vault     = "coffer/internal/vault"
		teamlog   = "coffer/internal/team/teamlog"
		client    = "coffer/internal/team/client"
		transport = "coffer/internal/team/transport"
		server    = "coffer/internal/team/server"
		srvMain   = "coffer/cmd/coffer-server"
	)
	base := func() map[string][]string {
		return map[string][]string{
			coffer:       {agent, vault},
			agent:        {vault, "net"},
			vault:        {"crypto/aes"},
			teamlog:      {"crypto/sha256"},
			client:       {transport},
			transport:    {"crypto/tls", teamlog, "net"},
			server:       {transport, teamlog},
			srvMain:      {server, client},
			"crypto/tls": {"crypto/tls/internal/fips140tls", "net"},
			"net":        nil,
		}
	}
	cases := []struct {
		name  string
		edit  func(g map[string][]string)
		allow map[string]bool
		want  int
	}{
		{"team packages use tls, personal binary does not", func(map[string][]string) {}, nil, 0},
		{"vault imports tls", func(g map[string][]string) { g[vault] = append(g[vault], "crypto/tls") }, nil, 1},
		{"vault reaches tls through the standard library", func(g map[string][]string) {
			g[vault] = append(g[vault], "some/std")
			g["some/std"] = []string{"crypto/tls"}
		}, nil, 1},
		{"teamlog imports tls", func(g map[string][]string) { g[teamlog] = append(g[teamlog], "crypto/tls") }, nil, 1},
		{"coffer imports transport", func(g map[string][]string) { g[coffer] = append(g[coffer], transport) }, nil, 1},
		{"teamlog imports transport", func(g map[string][]string) { g[teamlog] = append(g[teamlog], transport) }, nil, 1},
		{"agent imports client, not allowed", func(g map[string][]string) { g[agent] = append(g[agent], client) }, nil, 1},
		{"agent imports client, allowed", func(g map[string][]string) { g[agent] = append(g[agent], client) },
			map[string]bool{agent: true}, 0},
		{"vault imports client, only agent allowed", func(g map[string][]string) { g[vault] = append(g[vault], client) },
			map[string]bool{agent: true}, 1},
		{"agent imports server, agent allowed for client", func(g map[string][]string) { g[agent] = append(g[agent], server) },
			map[string]bool{agent: true}, 1},
		{"subpackage of client is not the sanctioned edge", func(g map[string][]string) {
			g[agent] = append(g[agent], client+"/x")
			g[client+"/x"] = nil
		}, map[string]bool{agent: true}, 1},
		{"client links server through agent's edge", func(g map[string][]string) {
			g[agent] = append(g[agent], client)
			g[client] = append(g[client], server)
		}, map[string]bool{agent: true}, 1},
		{"transport imports server", func(g map[string][]string) { g[transport] = append(g[transport], server) }, nil, 1},
		{"client imports coffer-server", func(g map[string][]string) { g[client] = append(g[client], srvMain) }, nil, 1},
		{"server may import transport and client", func(g map[string][]string) { g[server] = append(g[server], client) }, nil, 0},
		{"http anywhere in the graph is rule (a), not (b)", func(g map[string][]string) { g[transport] = append(g[transport], "net/http") }, nil, 0},
	}
	for _, c := range cases {
		g := base()
		c.edit(g)
		if v := graphViolations(g, c.allow); len(v) != c.want {
			t.Errorf("%s: %d violations %q, want %d", c.name, len(v), v, c.want)
		}
	}
	if len(clientImporters) != 0 {
		t.Log("clientImporters:", clientImporters)
	}
}

// skipScanDir reports whether the source scan skips the directory at
// path, walked from root: vendored, test data, build output and git
// metadata, and any nested git worktree or checkout (a directory other
// than root holding a .git file or directory), which is another tree.
func skipScanDir(root, path string, d fs.DirEntry) bool {
	switch d.Name() {
	case "vendor", "testdata", ".git", ".superpowers", "dist":
		return true
	}
	if filepath.Clean(path) == filepath.Clean(root) {
		return false
	}
	_, err := os.Lstat(filepath.Join(path, ".git"))
	return err == nil
}

// TestSkipScanDirNestedWorktree: a nested directory with a .git file (a
// git worktree) is skipped, with all its files; the root and ordinary
// directories are not.
func TestSkipScanDirNestedWorktree(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{".git", "a/x.go", "wt/.git", "wt/net.go", "wt/sub/y.go"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var seen []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipScanDir(root, path, d) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		seen = append(seen, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".git", "a/x.go"}; !slices.Equal(seen, want) {
		t.Fatalf("visited %q, want %q", seen, want)
	}
}

func TestNoNetworkCalls(t *testing.T) {
	n := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipScanDir(".", path, d) {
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
			graph := map[string][]string{}
			for _, line := range goList(t, c.goos, c.tags, c.cgo, "-deps", "-f",
				"{{.ImportPath}}{{range .Imports}} {{.}}{{end}}", "./...") {
				f := strings.Fields(line)
				graph[f[0]] = f[1:]
				// (a) No HTTP, SMTP or RPC anywhere.
				if alwaysForbidden(f[0]) {
					t.Errorf("GOOS=%s tags=%q cgo=%s: coffer links %s (R16: no HTTP, SMTP or RPC)", c.goos, c.tags, c.cgo, f[0])
				}
			}
			if len(graph["coffer/cmd/coffer"]) == 0 {
				t.Fatalf("GOOS=%s tags=%q: import graph has no coffer/cmd/coffer", c.goos, c.tags)
			}
			// (b) Network code only through the team network packages.
			for _, x := range graphViolations(graph, clientImporters) {
				t.Errorf("GOOS=%s tags=%q cgo=%s: %s (R16/R6: network code outside the team network packages)", c.goos, c.tags, c.cgo, x)
			}
		})
	}
}

// desktopRoots reports whether module package p is the desktop app's
// (desktop spec §6: no network code at all).
func desktopRoots(p string) bool {
	return hasPathPrefix(p, "coffer/internal/desktop") || hasPathPrefix(p, "coffer/cmd/coffer-desktop")
}

// desktopAgent is how the desktop app reaches the agent. Packages in its
// import closure (the personal binary's own, which TestNoNetworkImports
// guards; e.g. golang.org/x/sys/windows, which imports net for socket
// types) are not walked again from the desktop packages.
const desktopAgent = "coffer/internal/agent"

// desktopNetPkg reports whether p is a network package for the desktop
// rule: net, any net/... (net/url included) and crypto/tls.
func desktopNetPkg(p string) bool {
	return hasPathPrefix(p, "net") || hasPathPrefix(p, "crypto/tls")
}

// desktopNetViolations walks the import graph from every desktop package
// and reports each edge to a network package. It does not walk into the
// agent's closure (desktopAgent), but an edge from a desktop package, or
// from anything only it pulls in, to a network package is always reported.
func desktopNetViolations(graph map[string][]string) []string {
	agentClosure := map[string]bool{desktopAgent: true}
	for queue := []string{desktopAgent}; len(queue) > 0; queue = queue[1:] {
		for _, w := range graph[queue[0]] {
			if !agentClosure[w] {
				agentClosure[w] = true
				queue = append(queue, w)
			}
		}
	}
	var v []string
	reported := map[string]bool{}
	seen := map[string]bool{}
	var queue []string
	for p := range graph {
		if desktopRoots(p) {
			seen[p] = true
			queue = append(queue, p)
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, w := range graph[u] {
			switch {
			case desktopNetPkg(w):
				if msg := fmt.Sprintf("%s imports %s", u, w); !reported[msg] {
					reported[msg] = true
					v = append(v, msg)
				}
			case agentClosure[w] && !desktopRoots(w):
			case !seen[w]:
				seen[w] = true
				queue = append(queue, w)
			}
		}
	}
	return v
}

func TestDesktopNetGraphCatches(t *testing.T) {
	graph := map[string][]string{
		"coffer/internal/desktop/bridge": {"coffer/internal/agent", "encoding/json", "coffer/internal/desktop/x"},
		"coffer/internal/desktop/x":      {"net/url"},
		"coffer/internal/agent":          {"coffer/internal/ipc", "golang.org/x/sys/windows"},
		"coffer/internal/ipc":            {"golang.org/x/sys/windows"},
		"golang.org/x/sys/windows":       {"net"},
		"coffer/internal/desktop/wv":     {"golang.org/x/sys/windows", "coffer/internal/desktop/y", "net"},
		"coffer/internal/desktop/y":      {"example.org/lib"},
		"example.org/lib":                {"crypto/tls"},
		"coffer/cmd/coffer-desktop":      {"crypto/tls"},
		"encoding/json":                  {"reflect"},
	}
	got := desktopNetViolations(graph)
	want := []string{"coffer/internal/desktop/x imports net/url", "coffer/cmd/coffer-desktop imports crypto/tls",
		"coffer/internal/desktop/wv imports net", "example.org/lib imports crypto/tls"}
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Fatalf("missing %q in %q", w, got)
		}
	}
}

func TestDesktopNoNet(t *testing.T) {
	for _, c := range []struct{ goos, tags string }{{"windows", ""}, {"windows", "webview2"}, {"linux", ""}, {"darwin", ""}} {
		t.Run(c.goos+"/"+c.tags, func(t *testing.T) {
			t.Parallel()
			graph := map[string][]string{}
			roots := 0
			for _, line := range goList(t, c.goos, c.tags, "0", "-deps", "-f",
				"{{.ImportPath}}{{range .Imports}} {{.}}{{end}}", "./...") {
				f := strings.Fields(line)
				graph[f[0]] = f[1:]
				if desktopRoots(f[0]) {
					roots++
				}
			}
			if c.goos == "windows" && roots < 3 {
				t.Fatalf("only %d desktop packages in the graph", roots)
			}
			for _, x := range desktopNetViolations(graph) {
				t.Errorf("GOOS=%s tags=%q: %s (desktop spec §6: the app has no network code)", c.goos, c.tags, x)
			}
		})
	}
}
