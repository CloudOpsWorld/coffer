//go:build e2e

// End-to-end tests of team sharing (spec §14 "End to end"): real coffer
// agents (one COFFER_HOME each), a real coffer-server and a real witness
// process, on loopback.
//
// The server binary is built from coffer/cmd/coffer-server, or taken from
// COFFER_E2E_SERVER_BIN (as COFFER_E2E_BIN for coffer). Codes that are
// secrets (bootstrap, founding, answer, invite, witness codes) go through
// owner-only files or standard input and are never logged; team item values
// are never logged either.

package e2e

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	srvOnce sync.Once
	srvPath string
	srvErr  error
	srvDir  string
)

// cofferServer returns the path of a coffer-server binary.
func cofferServer(t *testing.T) string {
	t.Helper()
	srvOnce.Do(func() {
		if p := os.Getenv("COFFER_E2E_SERVER_BIN"); p != "" {
			srvPath, srvErr = filepath.Abs(p)
			return
		}
		srvDir, srvErr = os.MkdirTemp("", "coffer-e2e-srv")
		if srvErr != nil {
			return
		}
		srvPath = filepath.Join(srvDir, "coffer-server")
		if runtime.GOOS == "windows" {
			srvPath += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", srvPath, "coffer/cmd/coffer-server")
		cmd.Dir = ".." // module root
		if out, err := cmd.CombinedOutput(); err != nil {
			srvErr = fmt.Errorf("go build coffer-server: %v\n%s", err, out)
		}
	})
	if srvErr != nil {
		t.Fatalf("coffer-server binary: %v", srvErr)
	}
	return srvPath
}

// teamPaceGap is the least time between two `coffer team` commands of a
// test. Every agent and the witness connect from 127.0.0.1, one source for
// the server's per-source connection rate limit (transport.SourceRate: 5
// connections a second after a burst of SourceBurst, 20), and the server
// drops the excess silently, as it must for a stranger. One CLI command
// opens one to three connections (each team operation dials anew), and the
// witness one a second, so one command a second stays under the limit. A
// real team behind one NAT address shares the limit the same way
// (known-limitations §50).
const teamPaceGap = time.Second

var (
	paceMu   sync.Mutex
	paceLast time.Time
)

// paceTeam waits until teamPaceGap has passed since the last team command.
func paceTeam() {
	paceMu.Lock()
	defer paceMu.Unlock()
	if d := time.Until(paceLast.Add(teamPaceGap)); d > 0 {
		time.Sleep(d)
	}
	paceLast = time.Now()
}

// freePort returns a loopback TCP port that was free a moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// srvRun runs coffer-server to completion (init, witness init,
// witness-code) and returns its stdout. It may print secrets: only the
// exit status and stderr are shown on failure.
func srvRun(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command(cofferServer(t), args...)
	cmd.Stdin = strings.NewReader(stdin)
	var errb strings.Builder
	cmd.Stderr = &errb
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("coffer-server %s: %v (stdout withheld: may hold secrets)\nstderr:\n%s", args[0], err, errb.String())
	}
	t.Logf("coffer-server %s: exit 0", strings.Join(args[:min(len(args), 2)], " "))
	return string(out)
}

// proc is a long-running coffer-server process (serve or witness run).
type proc struct {
	t      *testing.T
	name   string
	cmd    *exec.Cmd
	log    string
	exited chan struct{}
}

// startProc starts coffer-server args with stdin, its output to a file,
// and waits until that output matches ready. stop runs at cleanup (it is
// registered after the caller's t.TempDir, so it runs before the directory
// is removed).
func startProc(t *testing.T, name, stdin string, ready *regexp.Regexp, args ...string) *proc {
	t.Helper()
	p, out, ok := tryStartProc(t, name, stdin, ready, args...)
	if !ok {
		t.Fatalf("%s exited:\n%s", name, out)
	}
	return p
}

// tryStartProc is startProc that reports an early exit (with the output)
// instead of failing the test.
func tryStartProc(t *testing.T, name, stdin string, ready *regexp.Regexp, args ...string) (*proc, []byte, bool) {
	t.Helper()
	p := &proc{t: t, name: name, log: filepath.Join(t.TempDir(), name+".out"), exited: make(chan struct{})}
	f, err := os.Create(p.log)
	if err != nil {
		t.Fatal(err)
	}
	p.cmd = exec.Command(cofferServer(t), args...)
	p.cmd.Stdin = strings.NewReader(stdin)
	p.cmd.Stdout, p.cmd.Stderr = f, f
	if err := p.cmd.Start(); err != nil {
		f.Close()
		t.Fatalf("start %s: %v", name, err)
	}
	go func() { p.cmd.Wait(); f.Close(); close(p.exited) }()
	t.Cleanup(p.stop)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		b, _ := os.ReadFile(p.log)
		if ready.Match(b) {
			t.Logf("%s: started", name)
			return p, b, true
		}
		select {
		case <-p.exited:
			b, _ = os.ReadFile(p.log)
			return p, b, false
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not come up:\n%s", name, b)
		}
	}
}

// stop kills the process and waits for it (Windows has no SIGTERM; the
// server and the witness write every state change durably before acting
// on it, so a kill is a crash they must survive anyway).
func (p *proc) stop() {
	select {
	case <-p.exited:
		return
	default:
	}
	p.cmd.Process.Kill()
	select {
	case <-p.exited:
	case <-time.After(15 * time.Second):
		p.t.Errorf("%s did not exit after kill", p.name)
	}
}

// output returns the process's output so far (server and witness logs hold
// no secrets).
func (p *proc) output() string {
	b, _ := os.ReadFile(p.log)
	return string(b)
}

var (
	bootstrapRE  = regexp.MustCompile(`(?m)^(coffer-bootstrap-1:\S+)\s*$`)
	witnessPubRE = regexp.MustCompile(`witness public key \(for the team admins' witness set\): ([0-9a-f]{64})`)
	witnessCdRE  = regexp.MustCompile(`(?m)^(coffer-witness-\S+)\s*$`)
	servingRE    = regexp.MustCompile(`serving on `)
	witRunRE     = regexp.MustCompile(`witness \S+ running`)
	logSizeRE    = regexp.MustCompile(`(?m)^log:\s+size (\d+)`)
	proposedIDRE = regexp.MustCompile(`(?m)^id ([0-9a-f]+)\s*$`)
	fingerRE     = regexp.MustCompile(`Your fingerprint:\s+([A-Z2-7]{8}(?:-[A-Z2-7]{8}){3})`)
	itemIDRE     = regexp.MustCompile(`\b([0-9a-f]{32})\b`)
	requestIDRE  = regexp.MustCompile(`Request (\S+) sent`)
	grantIDRE    = regexp.MustCompile(`Grant (\S+) delivered`)
)

// teamServer is a coffer-server directory being served on loopback.
type teamServer struct {
	dir, addr, boot string
	p               *proc
}

// newTeamServer runs coffer-server init and serve on a free loopback port.
// The port comes from freePort, which closes its listener before the
// server binds it, so another process can take it in between: on a bind
// failure, init and serve are retried once on a new port and directory.
func newTeamServer(t *testing.T) *teamServer {
	t.Helper()
	for attempt := 1; ; attempt++ {
		s := &teamServer{dir: filepath.Join(t.TempDir(), "srv"), addr: "127.0.0.1:" + strconv.Itoa(freePort(t))}
		out := srvRun(t, "", "init", "--dir", s.dir, "--listen", s.addr)
		m := bootstrapRE.FindStringSubmatch(out)
		if m == nil {
			t.Fatal("coffer-server init printed no bootstrap code")
		}
		s.boot = m[1]
		p, log, ok := tryStartProc(t, "server", "", servingRE, "serve", "--dir", s.dir)
		if ok {
			s.p = p
			return s
		}
		if attempt > 1 || !bytes.Contains(log, []byte("bind")) {
			t.Fatalf("server exited:\n%s", log)
		}
		t.Logf("server could not bind %s, retrying once on another port:\n%s", s.addr, log)
	}
}

// witnessProc is a witness directory and (while running) its process.
type witnessProc struct {
	dir, pub string
	p        *proc
}

func newWitness(t *testing.T) *witnessProc {
	t.Helper()
	w := &witnessProc{dir: filepath.Join(t.TempDir(), "wit")}
	m := witnessPubRE.FindStringSubmatch(srvRun(t, "", "witness", "init", "--dir", w.dir))
	if m == nil {
		t.Fatal("witness init printed no public key")
	}
	w.pub = m[1]
	return w
}

// run starts the witness; code (the witness code) is given on standard
// input the first time and stored by the witness.
func (w *witnessProc) run(t *testing.T, code string) {
	t.Helper()
	args := []string{"witness", "run", "--dir", w.dir, "--poll", "1s"}
	stdin := ""
	if code != "" {
		args = append(args, "--server", "-")
		stdin = code + "\n"
	}
	w.p = startProc(t, "witness", stdin, witRunRE, args...)
}

// teamLogSize returns the verified log size `coffer team status` shows.
func (m *machine) teamLogSize() int {
	m.t.Helper()
	r := m.ok("", true, "team", "status")
	mm := logSizeRE.FindStringSubmatch(r.stdout)
	if mm == nil {
		m.t.Fatalf("team status shows no log size:\n%s", r.stdout)
	}
	n, _ := strconv.Atoi(mm[1])
	return n
}

// waitLog syncs until the verified log has at least n entries (the witness
// co-signs a head covering them, the server publishes it).
func (m *machine) waitLog(n int) {
	m.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		r := m.run("", "team", "sync")
		if size := m.teamLogSize(); size >= n {
			return
		} else if time.Now().After(deadline) {
			m.t.Fatalf("%s: verified log size %d, want %d (last sync: exit %d %s %s)", filepath.Base(m.home), size, n, r.code, r.stdout, r.stderr)
		}
	}
}

// codeFile is a path for a secret code file, not yet created (the CLI
// creates it owner-only and refuses an existing one).
func codeFile(t *testing.T, name string) string {
	return filepath.Join(t.TempDir(), name)
}

// govern has a propose a change (args after `coffer team`) and b co-sign
// it; it returns the new log size once both have verified it.
func govern(t *testing.T, a, b *machine, size int, args ...string) int {
	t.Helper()
	r := a.ok("", true, append([]string{"team"}, args...)...)
	m := proposedIDRE.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("team %s printed no proposal id:\n%s", strings.Join(args, " "), r.stdout)
	}
	b.ok("", true, "team", "cosign", m[1])
	a.waitLog(size + 1)
	b.waitLog(size + 1)
	return size + 1
}

// joinTeam has inviter invite (to scope ops) and newcomer join; the join
// waits only briefly (no admission yet) and fails. It returns the
// newcomer's fingerprint.
func joinTeam(t *testing.T, inviter, newcomer *machine, name string) string {
	t.Helper()
	inv := codeFile(t, "invite.code")
	inviter.ok("", true, "team", "invite", "--scope", "ops", "--out", inv)
	r := newcomer.run("", "team", "join", "--code-file", inv, "--name", name, "--timeout", "2s")
	if r.code == 0 || !strings.Contains(r.stderr, "not admitted yet") {
		t.Fatalf("join before admission: exit %d, want a failure \"not admitted yet\"\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	m := fingerRE.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("join printed no fingerprint:\n%s", r.stdout)
	}
	t.Logf("%s joined: fingerprint %s, waiting for admission", name, m[1])
	return m[1]
}

// joinID returns admin's JOINID for the join request of name.
func joinID(t *testing.T, admin *machine, name string) string {
	t.Helper()
	admin.ok("", true, "team", "sync")
	r := admin.ok("", true, "team", "admit")
	for _, l := range strings.Split(r.stdout, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[1] == name {
			return f[0]
		}
	}
	t.Fatalf("%s has no join request from %s:\n%s", filepath.Base(admin.home), name, r.stdout)
	return ""
}

// admitBoth has a, then b, admit name's join request after "comparing"
// fingerprint fp; it returns b's admit output (the admission).
func admitBoth(t *testing.T, a, b *machine, name, fp string) string {
	t.Helper()
	r := a.ok("", true, "team", "admit", joinID(t, a, name), "--fingerprint", fp, "--scope", "ops")
	if !strings.Contains(r.stdout, "Admission proposed") {
		t.Fatalf("first admit: %s", r.stdout)
	}
	r = b.ok("", true, "team", "admit", joinID(t, b, name), "--fingerprint", fp, "--scope", "ops")
	if !strings.Contains(r.stdout, "Admitted "+fp) {
		t.Fatalf("second admit: %s", r.stdout)
	}
	return r.stdout
}

// teamGet runs `coffer team get ID --force` (stdout is a pipe).
func teamGet(m *machine, id string) result {
	m.t.Helper()
	return m.run("", "team", "get", id, "--force")
}

// mustGet checks that the member's get returns want; the value is not
// logged.
func mustGet(t *testing.T, m *machine, id, want string) {
	t.Helper()
	r := teamGet(m, id)
	if r.code != 0 {
		t.Fatalf("team get: exit %d\nstderr:\n%s", r.code, r.stderr)
	}
	if r.stdout != want {
		t.Fatalf("team get: the value differs from the one shared (got %d bytes, want %d)", len(r.stdout), len(want))
	}
	t.Logf("team get %s: value matches", id)
}

// mustRefuse checks that the member's get is refused with an error
// containing every one of wants, and releases nothing on stdout.
func mustRefuse(t *testing.T, m *machine, id, what string, wants ...string) {
	t.Helper()
	r := teamGet(m, id)
	if r.code == 0 || r.stdout != "" {
		t.Fatalf("%s: team get exit %d with %d bytes on stdout, want a refusal and nothing released", what, r.code, len(r.stdout))
	}
	for _, w := range wants {
		if !strings.Contains(r.stderr, w) {
			t.Fatalf("%s: team get refused without %q:\n%s", what, w, r.stderr)
		}
	}
	t.Logf("%s: team get refused (exit %d): %s", what, r.code, strings.TrimSpace(r.stderr))
}

// request has member ask for item id and admin approve (with extra approve
// flags); it returns the grant id once the member has synced it.
func request(t *testing.T, member, admin *machine, id, forD, approveFor string, extra ...string) string {
	t.Helper()
	r := member.ok("", true, "team", "request", id, "--for", forD, "--reason", "e2e deploy")
	m := requestIDRE.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("team request printed no request id:\n%s", r.stdout)
	}
	admin.ok("", true, "team", "sync")
	if r := admin.ok("", true, "team", "requests"); !strings.Contains(r.stdout, m[1]) || !strings.Contains(r.stdout, "reason: e2e deploy") {
		t.Fatalf("the admin's inbox lacks request %s with its reason:\n%s", m[1], r.stdout)
	}
	args := append([]string{"team", "approve", m[1], "--for", approveFor, "--reason", "e2e approved"}, extra...)
	r = admin.ok("", true, args...)
	g := grantIDRE.FindStringSubmatch(r.stdout)
	if g == nil {
		t.Fatalf("team approve printed no grant id:\n%s", r.stdout)
	}
	member.ok("", true, "team", "sync")
	return g[1]
}

// TestTeamEndToEnd is the team-sharing slice end to end (Task 13, spec
// §14): server and witness, founding by two founders, a member invited and
// admitted by both, a scope and a sensitive item, request, approve, use,
// edit (a new version the old grant does not open), revoke, a witness
// outage (the head is not published; clients say so), and the member's
// removal.
//
// Deviation from the brief's order: scope ops is created before the
// member is invited, because a member enters a scope only by its admission
// (`coffer team admit --scope`); this slice has no "add an existing member
// to a scope" change.
func TestTeamEndToEnd(t *testing.T) {
	// 1. Server and witness.
	srv := newTeamServer(t)
	wit := newWitness(t)

	// 2. Two founders, each an agent with its own vault.
	a, _, _ := newUnlocked(t, "a")
	b, _, _ := newUnlocked(t, "b")
	fc, ans := codeFile(t, "found.code"), codeFile(t, "answer.code")
	r := a.ok(srv.boot+"\n", true, "team", "found", "start", "--bootstrap-file", "-", "--name", "acme", "--as", "alice",
		"--witness", wit.pub, "--quorum", "1", "--out", fc)
	if !strings.Contains(r.stdout, "founding code is in") {
		t.Fatalf("found start: %s", r.stdout)
	}
	b.ok("", true, "team", "found", "join", fc, "--as", "bob", "--out", ans)
	a.ok("", true, "team", "found", "finish", ans)
	// The witness code pins the team: it exists only after the genesis (R29).
	wc := witnessCdRE.FindStringSubmatch(srvRun(t, "", "witness-code", "--dir", srv.dir))
	if wc == nil {
		t.Fatal("witness-code printed no code")
	}
	wit.run(t, wc[1])
	size := 1
	a.waitLog(size)
	b.waitLog(size)
	for _, x := range []struct {
		m    *machine
		name string
	}{{a, "alice"}, {b, "bob"}} {
		st := x.m.ok("", true, "team", "status").stdout
		if !strings.Contains(st, "acme") || !regexp.MustCompile(`(?m)^you:\s+`+x.name+`\s*$`).MatchString(st) ||
			!regexp.MustCompile(`(?m)^team admin:\s+yes`).MatchString(st) {
			t.Fatalf("%s's team status after founding:\n%s", x.name, st)
		}
	}

	// 4 (first half, see the deviation above). A proposes scope ops, B
	// co-signs it.
	size = govern(t, a, b, size, "scope", "create", "ops")

	// 3. Invite and join a member, admitted by both founders.
	c, _, _ := newUnlocked(t, "c")
	fp := joinTeam(t, a, c, "carol")
	admitBoth(t, a, b, "carol", fp)
	size++
	r = c.ok("", true, "team", "join", "--resume", "--timeout", "60s")
	if !strings.Contains(r.stdout, "Admitted: you are a member (fingerprint "+fp) {
		t.Fatalf("join --resume after both admits: %s", r.stdout)
	}
	c.waitLog(size)
	a.waitLog(size)
	b.waitLog(size)
	if st := c.ok("", true, "team", "status").stdout; !regexp.MustCompile(`(?m)^scopes:\s+ops\s*$`).MatchString(st) {
		t.Fatalf("carol's status after admission:\n%s", st)
	}

	// 4 (second half). A adds ops/db (sensitive) from a personal item.
	const v1, v2 = "e2e-team-secret-version-one", "e2e-team-secret-version-two"
	a.addToken("db", v1)
	a.addToken("db2", v2)
	r = a.ok("", true, "team", "add", "ops/db", "--tier", "sensitive", "--from", "db")
	if !strings.Contains(r.stdout, "Added ops/db") || !strings.Contains(r.stdout, "version 1") {
		t.Fatalf("team add: %s", r.stdout)
	}
	r = c.ok("", true, "team", "list")
	idm := itemIDRE.FindStringSubmatch(r.stdout)
	if idm == nil || !strings.Contains(r.stdout, "sensitive") {
		t.Fatalf("carol's team list shows no sensitive item:\n%s", r.stdout)
	}
	item := idm[1]
	// Without a grant nothing opens.
	mustRefuse(t, c, item, "get without a grant", "no valid grant")

	// 5–6. C requests for 1h with a reason; B approves for 30m. --unlimited
	// (the default is one use, R34), so that steps 7–9 test the version and
	// the revocation, not a spent use count.
	grant := request(t, c, b, item, "1h", "30m", "--unlimited")
	r = c.ok("", true, "team", "grants")
	if !strings.Contains(r.stdout, grant) || !strings.Contains(r.stdout, "unlimited") {
		t.Fatalf("carol's grants lack %s:\n%s", grant, r.stdout)
	}
	// The window is the shorter one the approver gave: 30 minutes, not 1h.
	if until := grantUntil(t, r.stdout, grant); time.Until(until) > 31*time.Minute || time.Until(until) < 25*time.Minute {
		t.Fatalf("grant %s ends at %s, want about 30 minutes from now (the approver's --for)", grant, until)
	}

	// 7. C's get returns the value.
	mustGet(t, c, item, v1)
	mustGet(t, c, item, v1) // unlimited: a second use works too

	// 8. A edits: version 2. C's grant covers version 1 only, and does not
	// open the new version: the refusal says to request again.
	r = a.ok("", true, "team", "edit", "ops/db", "--from", "db2")
	if !strings.Contains(r.stdout, "Wrote version 2 of ops/db") {
		t.Fatalf("team edit: %s", r.stdout)
	}
	mustRefuse(t, c, item, "get after the edit, with the version-1 grant", "re-request", "version 2")

	// 9. C re-requests for version 2, B approves, C reads version 2. Then
	// B revokes:
	//   - an unlimited grant's parts are cached on C's device (R33): they
	//     still open the item until C's agent next syncs, when the
	//     revocation notice drops them (spec §6.4 5.; known-limitations
	//     §49);
	//   - a one-use grant is never cached: the server refuses W at once.
	grant2 := request(t, c, b, item, "1h", "30m", "--unlimited")
	mustGet(t, c, item, v2)
	if r := b.ok("", true, "team", "revoke", grant2); !strings.Contains(r.stdout, "Grant revoked.") {
		t.Fatalf("team revoke: %s", r.stdout)
	}
	mustGet(t, c, item, v2) // cached parts, before C's next sync
	c.ok("", true, "team", "sync")
	if r := c.ok("", true, "team", "grants"); strings.Contains(r.stdout, grant2) {
		t.Fatalf("the revoked grant is still held after sync:\n%s", r.stdout)
	}
	// What is left is the version-1 grant, which does not open version 2.
	mustRefuse(t, c, item, "get after the revoke and a sync", "no grant", "re-request")
	grant3 := request(t, c, b, item, "1h", "30m") // one use (R34), not used
	b.ok("", true, "team", "revoke", grant3)
	mustRefuse(t, c, item, "get with a revoked one-use grant, no sync", "grant revoked")

	// 10. The witness stops; a second member is admitted by both admins.
	// The log grows on the server, but no head covers it: clients report
	// that it waits for the witnesses, and the newcomer is not admitted.
	wit.p.stop()
	d, _, _ := newUnlocked(t, "d")
	fpD := joinTeam(t, a, d, "dave")
	admitBoth(t, a, b, "dave", fpD)
	time.Sleep(3 * time.Second) // several witness poll intervals: nothing co-signs
	r = a.ok("", true, "team", "sync")
	if !strings.Contains(r.stdout, "waiting for witnesses") {
		t.Fatalf("team sync with the witness down does not say it waits for witnesses:\n%s", r.stdout)
	}
	st := a.ok("", true, "team", "status").stdout
	if !strings.Contains(st, "waiting for witnesses") {
		t.Fatalf("team status with the witness down does not say it waits for witnesses:\n%s", st)
	}
	// A second client sees the same, from its own sync.
	b.ok("", true, "team", "sync")
	if st := b.ok("", true, "team", "status").stdout; !strings.Contains(st, "waiting for witnesses") {
		t.Fatalf("B's team status with the witness down does not say it waits for witnesses:\n%s", st)
	}
	if got := a.teamLogSize(); got != size {
		t.Fatalf("verified log size %d with the witness down, want %d (no head published)", got, size)
	}
	r = d.run("", "team", "join", "--resume", "--timeout", "2s")
	if r.code == 0 || strings.Contains(r.stdout, "Admitted") || !strings.Contains(r.stderr, "not admitted yet") {
		t.Fatalf("dave with no witness running: exit %d, want a failure \"not admitted yet\"\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	t.Logf("witness down: log stays at size %d; clients report waiting for witnesses", size)

	// 11. The witness restarts (with its stored code): the head is
	// published and the newcomer is admitted. C gets a live grant again,
	// then is removed (proposed by A, co-signed by B); C's next get is
	// refused, at TLS.
	wit.run(t, "")
	size++
	r = d.ok("", true, "team", "join", "--resume", "--timeout", "60s")
	if !strings.Contains(r.stdout, "Admitted: you are a member (fingerprint "+fpD) {
		t.Fatalf("dave after the witness restart: %s", r.stdout)
	}
	a.waitLog(size)
	b.waitLog(size)
	c.waitLog(size)
	if st := a.ok("", true, "team", "status").stdout; strings.Contains(st, "waiting for witnesses") {
		t.Fatalf("team status still waits for witnesses after the head was published:\n%s", st)
	}
	request(t, c, b, item, "1h", "30m") // one use, left unused
	size = govern(t, a, b, size, "remove", "carol", "--scope", "ops")
	mustRefuse(t, c, item, "get after the removal", "refused the connection at TLS")
	t.Logf("server log tail:\n%s", tail(srv.p.output(), 5))
}

// grantUntil returns the UNTIL column of grant in `coffer team grants`.
func grantUntil(t *testing.T, out, grant string) time.Time {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 6 && f[0] == grant {
			at, err := time.Parse(time.RFC3339, f[len(f)-1])
			if err != nil {
				t.Fatalf("grant %s: UNTIL %q: %v", grant, f[len(f)-1], err)
			}
			return at
		}
	}
	t.Fatalf("no grant %s in:\n%s", grant, out)
	return time.Time{}
}

func tail(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(ls[max(0, len(ls)-n):], "\n")
}

// TestTeamSilenceE2E (spec §10.2): a raw TCP connection to the server's
// port that sends nothing gets zero bytes back and is closed within 4 s
// (the knock read deadline is 3 s).
func TestTeamSilenceE2E(t *testing.T) {
	srv := newTeamServer(t)
	conn, err := net.DialTimeout("tcp", srv.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	conn.SetReadDeadline(start.Add(10 * time.Second))
	b, err := io.ReadAll(bufio.NewReader(conn))
	el := time.Since(start)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the server kept the connection open for %s", el)
	}
	// EOF (ReadAll returns nil) or a reset (Windows): either is a close.
	if len(b) != 0 {
		t.Fatalf("the server sent %d bytes to a connection that never knocked", len(b))
	}
	if el > 4*time.Second {
		t.Fatalf("closed after %s, want within 4 s", el)
	}
	t.Logf("silent: 0 bytes, closed after %s (read: %v)", el.Round(time.Millisecond), err)
}
