//go:build e2e

// End-to-end tests of team sharing (spec §14 "End to end"): real coffer
// agents (one COFFER_HOME each), a real coffer-server and a real witness
// process, on loopback.
//
// The server binary is built from coffer/cmd/coffer-server with -tags
// testhooks (COFFER_TEST_ALERT_BATCH, T12-1), or taken from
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
		cmd := exec.Command("go", "build", "-tags", "testhooks", "-o", srvPath, "coffer/cmd/coffer-server")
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
	return tryStartProcEnv(t, nil, name, stdin, ready, args...)
}

// tryStartProcEnv is tryStartProc with env added to the process's
// environment.
func tryStartProcEnv(t *testing.T, env []string, name, stdin string, ready *regexp.Regexp, args ...string) (*proc, []byte, bool) {
	t.Helper()
	p := &proc{t: t, name: name, log: filepath.Join(t.TempDir(), name+".out"), exited: make(chan struct{})}
	f, err := os.Create(p.log)
	if err != nil {
		t.Fatal(err)
	}
	p.cmd = exec.Command(cofferServer(t), args...)
	p.cmd.Stdin = strings.NewReader(stdin)
	p.cmd.Stdout, p.cmd.Stderr = f, f
	if env != nil {
		p.cmd.Env = append(os.Environ(), env...)
	}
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
	return newTeamServerEnv(t, nil)
}

// newTeamServerEnv is newTeamServer with env added to serve's
// environment (test hooks, like COFFER_TEST_ALERT_BATCH).
func newTeamServerEnv(t *testing.T, env []string) *teamServer {
	t.Helper()
	for attempt := 1; ; attempt++ {
		s := &teamServer{dir: filepath.Join(t.TempDir(), "srv"), addr: "127.0.0.1:" + strconv.Itoa(freePort(t))}
		out := srvRun(t, "", "init", "--dir", s.dir, "--listen", s.addr)
		m := bootstrapRE.FindStringSubmatch(out)
		if m == nil {
			t.Fatal("coffer-server init printed no bootstrap code")
		}
		s.boot = m[1]
		p, log, ok := tryStartProcEnv(t, env, "server", "", servingRE, "serve", "--dir", s.dir)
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

// grantUntil returns the UNTIL column of grant in `coffer team grants`
// (GRANT ITEM VERSION USES RIGHTS UNTIL APPROVED BY: the sixth field; the
// approvers after it may hold spaces).
func grantUntil(t *testing.T, out, grant string) time.Time {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 6 && f[0] == grant {
			at, err := time.Parse(time.RFC3339, f[5])
			if err != nil {
				t.Fatalf("grant %s: UNTIL %q: %v", grant, f[5], err)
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

// teamAdminSync is the background team sync interval of the admin agents
// of TestTeamThresholdE2E (COFFER_TEST_TEAM_SYNC): an agent runs its
// re-share jobs after each background sync (P2-16), never at `coffer team
// sync`, so a re-share completes only after a few of these. Each tick
// opens a few connections (sync, the job list, the jobs), all from
// 127.0.0.1 like the paced commands and the witness: four agents every
// 5 s overran the per-source budget (teamPaceGap) in a trial run, so the
// admins sync every 15 s, under one connection a second in all.
const teamAdminSync = 15 * time.Second

// reshareWait bounds the wait for a re-share to complete: about three
// sync intervals (each sender sends at its next tick, each new holder
// derives at the one after), with room for a slow (-race) run.
const reshareWait = 4 * time.Minute

var (
	approvalOfRE   = regexp.MustCompile(`Approval recorded \((\d+) of (\d+)\)`)
	grantDoneRE    = regexp.MustCompile(`Grant (\S+) complete \((\d+) of (\d+)\) and delivered`)
	reshareEpochRE = regexp.MustCompile(`derived a share: version \d+, epoch (\d+)`)
	policyOpsRE    = regexp.MustCompile(`(?m)^ops\s+sensitive\s+2\s`)
)

// newTeamAdminMachine is newUnlocked for an admin: its agent syncs the
// team and runs its re-share jobs every teamAdminSync.
func newTeamAdminMachine(t *testing.T, name string) *machine {
	t.Helper()
	m := newMachine(t, name)
	m.teamSync = teamAdminSync.String()
	pass := randPass(t)
	m.initVault(pass)
	m.ok(pass+"\n", true, "unlock")
	return m
}

// requestAt has member request item for 1h with reason "r" (the brief's
// values) and returns the request id once each of admins has it.
func requestAt(t *testing.T, member *machine, item string, admins ...*machine) string {
	t.Helper()
	r := member.ok("", true, "team", "request", item, "--for", "1h", "--reason", "r")
	m := requestIDRE.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("team request printed no request id:\n%s", r.stdout)
	}
	for _, a := range admins {
		a.ok("", true, "team", "sync")
		if r := a.ok("", true, "team", "requests"); !strings.Contains(r.stdout, m[1]) || !strings.Contains(r.stdout, "reason: r") {
			t.Fatalf("%s's inbox lacks request %s with its reason:\n%s", filepath.Base(a.home), m[1], r.stdout)
		}
	}
	return m[1]
}

// approveFirst is the first of two approvals: "1 of 2", no grant yet.
func approveFirst(t *testing.T, admin *machine, req, forD string) {
	t.Helper()
	r := admin.ok("", true, "team", "approve", req, "--for", forD, "--reason", "ok")
	if m := approvalOfRE.FindStringSubmatch(r.stdout); m == nil || m[1] != "1" || m[2] != "2" {
		t.Fatalf("first approval of %s: want \"1 of 2\":\n%s", req, r.stdout)
	}
}

// approveLast is the second approval (joining the first's terms): "2 of
// 2"; it returns the grant id.
func approveLast(t *testing.T, admin *machine, req, forD string) string {
	t.Helper()
	r := admin.ok("", true, "team", "approve", req, "--for", forD, "--reason", "ok")
	return grantDone(t, req, r.stdout)
}

func grantDone(t *testing.T, req, out string) string {
	t.Helper()
	m := grantDoneRE.FindStringSubmatch(out)
	if m == nil || m[2] != "2" || m[3] != "2" {
		t.Fatalf("second approval of %s: want \"Grant ... complete (2 of 2)\":\n%s", req, out)
	}
	return m[1]
}

// maxDerivedEpoch is the highest share epoch m's agent has derived a share
// of (its team-reshare audit events, P2-16), or -1.
func maxDerivedEpoch(t *testing.T, m *machine) int {
	t.Helper()
	r := m.ok("", true, "audit", "show", "--last", "500")
	n := -1
	for _, mm := range reshareEpochRE.FindAllStringSubmatch(r.stdout, -1) {
		if e, err := strconv.Atoi(mm[1]); err == nil && e > n {
			n = e
		}
	}
	return n
}

// waitReshared waits until every one of ms has derived a share of the same
// epoch above `above` (their agents' re-share audit events) and returns
// it. When every holder of an epoch has derived its share the epoch is
// complete (ruling P2-6), so ms must be all the new holders.
func waitReshared(t *testing.T, above int, ms ...*machine) int {
	t.Helper()
	start := time.Now()
	for {
		e := maxDerivedEpoch(t, ms[0])
		all := e > above
		for _, m := range ms[1:] {
			all = all && maxDerivedEpoch(t, m) == e
		}
		if all {
			t.Logf("re-share to %d holders: epoch %d complete after %s", len(ms), e, time.Since(start).Round(time.Second))
			return e
		}
		if time.Since(start) > reshareWait {
			t.Fatalf("no re-share above epoch %d completed on all %d holders within %s", above, len(ms), reshareWait)
		}
		time.Sleep(2 * time.Second)
	}
}

// TestTeamThresholdE2E is plan 2 end to end with k = 2 (spec §14): real
// agents, server and witness on loopback, real cryptography (Shamir
// shares, re-share by the admins' agents), presence by the test hook.
//
//  1. founding (A, B); scope ops; a third team admin C and a member M;
//  2. `team policy set ops sensitive --k 2` (A proposes, B co-signs);
//  3. A adds ops/db (sensitive); M requests it;
//  4. A approves: 1 of 2, M's get is refused;
//  5. B approves: 2 of 2, M's get returns the value;
//  6. a fourth team admin D; once the admins' agents have re-shared, D
//     (who had no share before) and C approve a new request, which opens;
//  7. C and D stop being team admins, each once the re-share before it is
//     complete (P2-9: a removal must not strand an epoch): the tier is
//     stuck (status), A's approval of a new request is refused as stuck,
//     and a grant made before (by A and B) still opens after two
//     re-shares.
//
// Deviations from the brief's order: scope ops is created before C and M
// join (a member enters a scope only by its admission, as in
// TestTeamEndToEnd), and C is made a team admin after joining ops. The
// status heading is "Stuck (too few admins ...):", not "Stuck:". M
// requests by item id, not ops/db: a member learns an item's name only
// once it has opened it on its device (the CLI says so).
func TestTeamThresholdE2E(t *testing.T) {
	srv := newTeamServer(t)
	wit := newWitness(t)

	// 1. Founders A and B, then scope ops.
	a := newTeamAdminMachine(t, "a")
	b := newTeamAdminMachine(t, "b")
	fc, ans := codeFile(t, "found.code"), codeFile(t, "answer.code")
	a.ok(srv.boot+"\n", true, "team", "found", "start", "--bootstrap-file", "-", "--name", "acme", "--as", "alice",
		"--witness", wit.pub, "--quorum", "1", "--out", fc)
	b.ok("", true, "team", "found", "join", fc, "--as", "bob", "--out", ans)
	a.ok("", true, "team", "found", "finish", ans)
	wc := witnessCdRE.FindStringSubmatch(srvRun(t, "", "witness-code", "--dir", srv.dir))
	if wc == nil {
		t.Fatal("witness-code printed no code")
	}
	wit.run(t, wc[1])
	size := 1
	a.waitLog(size)
	b.waitLog(size)
	size = govern(t, a, b, size, "scope", "create", "ops")

	// C joins ops and becomes a team admin; M joins ops as a member.
	c := newTeamAdminMachine(t, "c")
	admitBoth(t, a, b, "carol", joinTeam(t, a, c, "carol"))
	size++
	c.ok("", true, "team", "join", "--resume", "--timeout", "60s")
	for _, y := range []*machine{a, b, c} {
		y.waitLog(size)
	}
	size = govern(t, a, b, size, "admin", "add", "carol")
	m, _, _ := newUnlocked(t, "m") // the member: default sync interval
	admitBoth(t, a, b, "mallory", joinTeam(t, a, m, "mallory"))
	size++
	m.ok("", true, "team", "join", "--resume", "--timeout", "60s")
	for _, x := range []*machine{a, b, c, m} {
		x.waitLog(size)
	}

	// 2. k = 2 for ops/sensitive (three admins: A, B, C).
	size = govern(t, a, b, size, "policy", "set", "ops", "sensitive", "--k", "2")
	if r := a.ok("", true, "team", "policy", "ops"); !policyOpsRE.MatchString(r.stdout) {
		t.Fatalf("team policy ops does not show k 2 for sensitive:\n%s", r.stdout)
	}
	c.waitLog(size)
	m.waitLog(size)

	// 3. A adds ops/db (sensitive); M requests it.
	const val = "e2e-threshold-secret-value"
	a.addToken("db", val)
	if r := a.ok("", true, "team", "add", "ops/db", "--tier", "sensitive", "--from", "db"); !strings.Contains(r.stdout, "Added ops/db") {
		t.Fatalf("team add: %s", r.stdout)
	}
	r := m.ok("", true, "team", "list")
	idm := itemIDRE.FindStringSubmatch(r.stdout)
	if idm == nil {
		t.Fatalf("M's team list shows no item:\n%s", r.stdout)
	}
	item := idm[1]
	req1 := requestAt(t, m, item, a, b)

	// 4. A approves: 1 of 2. M has no grant: nothing opens.
	approveFirst(t, a, req1, "30m")
	if r := b.ok("", true, "team", "requests"); !strings.Contains(r.stdout, "approved 1/2 by alice") {
		t.Fatalf("B's inbox does not show A's approval of %s:\n%s", req1, r.stdout)
	}
	m.ok("", true, "team", "sync")
	mustRefuse(t, m, item, "get with one approval of two", "grant")

	// 5. B approves (joining A's terms): 2 of 2; the window is the
	// shorter of the two (30m). M's get returns the value.
	g1 := approveLast(t, b, req1, "45m")
	m.ok("", true, "team", "sync")
	r = m.ok("", true, "team", "grants")
	if until := grantUntil(t, r.stdout, g1); time.Until(until) > 31*time.Minute || time.Until(until) < 25*time.Minute {
		t.Fatalf("grant %s ends at %s, want about 30 minutes from now (the shorter approval)", g1, until)
	}
	mustGet(t, m, item, val)

	// 6. A fourth team admin D. The admins' agents re-share ops/db to
	// A, B, C and D in the background; D can approve only once that epoch
	// is complete (before it D has no share: "no share of yours").
	d := newTeamAdminMachine(t, "d")
	admitBoth(t, a, b, "dave", joinTeam(t, a, d, "dave"))
	size++
	d.ok("", true, "team", "join", "--resume", "--timeout", "60s")
	for _, y := range []*machine{a, b, d} {
		y.waitLog(size)
	}
	size = govern(t, a, b, size, "admin", "add", "dave")
	for _, x := range []*machine{c, d, m} {
		x.waitLog(size)
	}
	req2 := requestAt(t, m, item, c, d)
	start := time.Now()
	for {
		r := d.run("", "team", "approve", req2, "--for", "30m", "--reason", "ok")
		if r.code == 0 {
			if mm := approvalOfRE.FindStringSubmatch(r.stdout); mm == nil || mm[1] != "1" || mm[2] != "2" {
				t.Fatalf("D's approval of %s: want \"1 of 2\":\n%s", req2, r.stdout)
			}
			break
		}
		if !strings.Contains(r.stderr, "no share of yours") {
			t.Fatalf("D's approval of %s: exit %d, want success or \"no share of yours\" (re-share not done yet):\n%s", req2, r.code, r.stderr)
		}
		if time.Since(start) > reshareWait {
			t.Fatalf("D still has no share %s after D became a team admin: %s", time.Since(start).Round(time.Second), r.stderr)
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("re-share to D complete: D approved %s after %s (sync interval %s)", req2, time.Since(start).Round(time.Second), teamAdminSync)
	// D's share came from the re-share: its agent derived it (audited).
	if e := maxDerivedEpoch(t, d); e < 1 {
		t.Fatalf("D's audit shows no share derived by re-share (max epoch %d)", e)
	}
	g2 := approveLast(t, c, req2, "30m")
	m.ok("", true, "team", "sync")
	if r := m.ok("", true, "team", "grants"); !strings.Contains(r.stdout, g2) {
		t.Fatalf("M's grants lack %s:\n%s", g2, r.stdout)
	}
	mustGet(t, m, item, val)

	// 7. A grant by A and B, left unused; then C and D stop being team
	// admins (each proposed by A, co-signed by B).
	req3 := requestAt(t, m, item, a, b)
	approveFirst(t, a, req3, "30m")
	g3 := approveLast(t, b, req3, "30m")
	m.ok("", true, "team", "sync")
	epoch := waitReshared(t, 0, a, b, c, d) // the epoch D approved at
	size = govern(t, a, b, size, "admin", "remove", "carol")
	epoch = waitReshared(t, epoch, a, b, d)
	size = govern(t, a, b, size, "admin", "remove", "dave")
	st := a.ok("", true, "team", "status").stdout
	if !strings.Contains(st, "Stuck (") || !regexp.MustCompile(`(?m)^\s+scope ops, tier sensitive: 2 admins, needs 3 \(k = 2\)`).MatchString(st) {
		t.Fatalf("A's team status does not list ops sensitive as stuck:\n%s", st)
	}
	m.waitLog(size)
	req4 := requestAt(t, m, item, a)
	if r := a.run("", "team", "approve", req4, "--for", "30m", "--reason", "ok"); r.code == 0 || !strings.Contains(r.stderr, "stuck") {
		t.Fatalf("A's approval on a stuck tier: exit %d, want a refusal naming \"stuck\"\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	// D's removal starts a re-share to A and B; the grant made two epochs
	// earlier keeps opening once it is complete.
	waitReshared(t, epoch, a, b)
	m.ok("", true, "team", "sync")
	if r := m.ok("", true, "team", "grants"); !strings.Contains(r.stdout, g3) {
		t.Fatalf("M's grant %s, made before the re-share, is gone after it:\n%s", g3, r.stdout)
	}
	mustGet(t, m, item, val)
	t.Logf("server log tail:\n%s", tail(srv.p.output(), 5))
}

// teamGroupWait bounds each wait for a group member's agent to finish a
// background job (the key job, a re-key, a wrap job). A job normally
// completes within one to three sync intervals of teamAdminSync (2-8 s
// were seen, also under -race); the bound is generous so that a slow,
// loaded (-race) run does not fail on timing alone.
const teamGroupWait = 4 * time.Minute

var (
	groupIDLineRE = regexp.MustCompile(`(?m)^\s+group id: ([0-9a-f]{32})\s*$`)
	cosignedOfRE  = regexp.MustCompile(`Co-signed: (\d+) of (\d+) signatures`)
)

// propose has a propose a change (args after `coffer team`) and returns its
// output and proposal id; nobody co-signs yet.
func propose(t *testing.T, a *machine, args ...string) (result, string) {
	t.Helper()
	r := a.ok("", true, append([]string{"team"}, args...)...)
	m := proposedIDRE.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("team %s printed no proposal id:\n%s", strings.Join(args, " "), r.stdout)
	}
	return r, m[1]
}

// groupBlock returns the block of `coffer team groups` output for group
// scope/name (its heading line and the indented lines under it), or "".
func groupBlock(out, ref string) string {
	var b strings.Builder
	in := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.HasPrefix(l, ref+" "):
			in = true
		case in && !strings.HasPrefix(l, "    "):
			in = false
		}
		if in {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// waitGroupKey polls `coffer team groups --keys` on m until group ref
// shows "rekey N" and "key ready" (the members' agents make, wrap and
// re-wrap the key in the background, P3-14).
func waitGroupKey(t *testing.T, m *machine, ref string, rekey int) {
	t.Helper()
	start := time.Now()
	for {
		m.ok("", true, "team", "sync")
		blk := groupBlock(m.ok("", true, "team", "groups", "--keys").stdout, ref)
		if strings.Contains(blk, fmt.Sprintf("), rekey %d\n", rekey)) && strings.Contains(blk, "    key ready\n") {
			t.Logf("group %s: rekey %d, key ready after %s", ref, rekey, time.Since(start).Round(time.Second))
			return
		}
		if time.Since(start) > teamGroupWait {
			t.Fatalf("group %s shows no ready key at rekey %d within %s:\n%s", ref, rekey, teamGroupWait, blk)
		}
		time.Sleep(2 * time.Second)
	}
}

// TestTeamGroupE2E is plan 3 (groups) end to end (spec §6.2, §10.6, §14):
// real agents, a real coffer-server and witness on loopback, real
// cryptography, presence by the test hook (never Windows Hello), dummy
// secrets only (§16).
//
//  1. founding (A, B); scope ops; members M1, M2 and M3 admitted to ops;
//  2. `team group create ops/oncall` (A proposes, B co-signs; both print
//     the preview with the group id), then `team group add ops/oncall M1
//     M2`;
//  3. M1's agent makes the group key: `team groups --keys` shows rekey 0
//     and "key ready";
//  4. A adds ops/db (sensitive); M1 requests it for the group; A approves
//     (the preview names the group);
//  5. M2, who never requested, syncs and gets the value;
//  6. M2 is removed from the group: after M2's next sync its get is
//     refused; the group re-keys (rekey 1, key ready);
//  7. M3 is added: M3's get returns the value (the wrap catch-up and the
//     re-wraps of the grant to rekey 1);
//  8. a scope with a live group cannot be deleted ("still has groups");
//  9. (PF3-1) with k = 3 in ops, adding M2 back needs three admins: after
//     B's co-sign "Co-signed: 2 of 3 signatures" and M2 is not in the
//     group; C's co-sign applies it.
//
// Deviations from the brief:
//   - M1 requests by item id, not ops/db: a member learns an item's name
//     only once it has opened it on its device (as TestTeamThresholdE2E).
//   - Step 6: the grant is unlimited, so M2's device cached its parts in
//     step 5 (R33, P3-12). The server refuses M2's W at once; the cached
//     parts are dropped at M2's next contact (known limitations §49,
//     §80, §82). M2 therefore syncs before the get that must be refused.
//     The server's immediate refusal of a removed member's W is covered
//     by internal/team/server TestRemovedMemberRefusedAtOnce.
//   - Step 8: the log checks a scope's members before its groups, and a
//     group's members are members of its scope, so `team scope delete
//     ops` is refused with "still has members". The group rule itself
//     ("still has groups") is shown on a second scope, dev, that has no
//     members and one empty group.
//   - Step 9: plan 2 allows k up to the scope's admins minus one, so k = 3
//     needs four admins: C and D join ops and become team admins.
//   - Steps 3, 6 and 7 wait up to teamGroupWait (4 min), not three sync
//     intervals, for the members' background jobs.
func TestTeamGroupE2E(t *testing.T) {
	srv := newTeamServer(t)
	wit := newWitness(t)

	// 1. Founders A and B, then scope ops.
	a, _, _ := newUnlocked(t, "a")
	b, _, _ := newUnlocked(t, "b")
	fc, ans := codeFile(t, "found.code"), codeFile(t, "answer.code")
	a.ok(srv.boot+"\n", true, "team", "found", "start", "--bootstrap-file", "-", "--name", "acme", "--as", "alice",
		"--witness", wit.pub, "--quorum", "1", "--out", fc)
	b.ok("", true, "team", "found", "join", fc, "--as", "bob", "--out", ans)
	a.ok("", true, "team", "found", "finish", ans)
	wc := witnessCdRE.FindStringSubmatch(srvRun(t, "", "witness-code", "--dir", srv.dir))
	if wc == nil {
		t.Fatal("witness-code printed no code")
	}
	wit.run(t, wc[1])
	size := 1
	a.waitLog(size)
	b.waitLog(size)
	size = govern(t, a, b, size, "scope", "create", "ops")

	// Members M1, M2 and M3 of ops. Their agents sync and run group jobs
	// every teamAdminSync: only a member's agent makes, wraps and re-wraps
	// the group key (P3-4).
	ms := make([]*machine, 3)
	for i := range ms {
		name := fmt.Sprintf("m%d", i+1)
		ms[i] = newTeamAdminMachine(t, name)
		admitBoth(t, a, b, name, joinTeam(t, a, ms[i], name))
		size++
		ms[i].ok("", true, "team", "join", "--resume", "--timeout", "60s")
	}
	m1, m2, m3 := ms[0], ms[1], ms[2]
	for _, x := range []*machine{a, b, m1, m2, m3} {
		x.waitLog(size)
	}

	// 2. A proposes group ops/oncall, B co-signs: each prints the preview
	// (stderr) with the same group id.
	r, id := propose(t, a, "group", "create", "ops/oncall")
	gm := groupIDLineRE.FindStringSubmatch(r.stderr)
	if gm == nil || !strings.Contains(r.stderr, `group name: "oncall"`) {
		t.Fatalf("group create printed no preview with the group id and name:\n%s", r.stderr)
	}
	gid := gm[1]
	r = b.ok("", true, "team", "cosign", id)
	if m := groupIDLineRE.FindStringSubmatch(r.stderr); m == nil || m[1] != gid {
		t.Fatalf("the co-sign preview does not show group id %s:\n%s", gid, r.stderr)
	}
	size++
	a.waitLog(size)
	b.waitLog(size)
	size = govern(t, a, b, size, "group", "add", "ops/oncall", "m1", "m2")
	for _, x := range []*machine{m1, m2, m3} {
		x.waitLog(size)
	}
	if blk := groupBlock(a.ok("", true, "team", "groups").stdout, "ops/oncall"); !strings.Contains(blk, "(id "+gid+"), rekey 0") ||
		!strings.Contains(blk, "2 members: m1, m2") {
		t.Fatalf("A's team groups after the add:\n%s", blk)
	}

	// 3. A member's agent makes the key (rekey 0) and wraps it to both.
	waitGroupKey(t, m1, "ops/oncall", 0)

	// 4. A adds ops/db; M1 requests it for the group; A approves.
	const val = "e2e-group-dummy-secret"
	a.addToken("db", val)
	if r := a.ok("", true, "team", "add", "ops/db", "--tier", "sensitive", "--from", "db"); !strings.Contains(r.stdout, "Added ops/db") {
		t.Fatalf("team add: %s", r.stdout)
	}
	r = m1.ok("", true, "team", "list")
	idm := itemIDRE.FindStringSubmatch(r.stdout)
	if idm == nil {
		t.Fatalf("M1's team list shows no item:\n%s", r.stdout)
	}
	item := idm[1]
	mustRefuse(t, m2, item, "M2's get before any grant", "grant")
	r = m1.ok("", true, "team", "request", item, "--for", "1h", "--reason", "r", "--group", "oncall")
	rm := requestIDRE.FindStringSubmatch(r.stdout)
	if rm == nil {
		t.Fatalf("team request --group printed no request id:\n%s", r.stdout)
	}
	req := rm[1]
	a.ok("", true, "team", "sync")
	if r := a.ok("", true, "team", "requests"); !strings.Contains(r.stdout, req) || !strings.Contains(r.stdout, "group ops/oncall") {
		t.Fatalf("A's inbox lacks group request %s:\n%s", req, r.stdout)
	}
	r = a.ok("", true, "team", "approve", req, "--for", "30m", "--unlimited", "--reason", "ok")
	if !strings.Contains(r.stderr, "group id: "+gid) || !strings.Contains(r.stderr, `group name: "oncall"`) ||
		!strings.Contains(r.stderr, "group key: rekey 0") {
		t.Fatalf("the approve preview does not name the group:\n%s", r.stderr)
	}
	if grantIDRE.FindStringSubmatch(r.stdout) == nil {
		t.Fatalf("team approve printed no grant:\n%s", r.stdout)
	}

	// 5. M2 never requested; the grant is the group's.
	m2.ok("", true, "team", "sync")
	mustGet(t, m2, item, val)
	m1.ok("", true, "team", "sync")
	mustGet(t, m1, item, val)

	// 6. M2 leaves the group. The server refuses M2's W at once; M2's
	// cached parts go at its next contact.
	size = govern(t, a, b, size, "group", "remove", "ops/oncall", "m2")
	m2.waitLog(size)
	mustRefuse(t, m2, item, "M2's get after its removal from the group and a sync", "no valid grant")
	waitGroupKey(t, m1, "ops/oncall", 1)

	// 7. M3 joins the group: a wrap job gives M3 the rekey-1 key, and the
	// grant (approved at rekey 0) opens through its re-wraps.
	size = govern(t, a, b, size, "group", "add", "ops/oncall", "m3")
	m3.waitLog(size)
	start := time.Now()
	for {
		m3.ok("", true, "team", "sync")
		r := teamGet(m3, item)
		if r.code == 0 {
			if r.stdout != val {
				t.Fatalf("M3's team get: the value differs from the one shared (got %d bytes, want %d)", len(r.stdout), len(val))
			}
			t.Logf("M3 opened the group grant through the re-wraps after %s", time.Since(start).Round(time.Second))
			break
		}
		if time.Since(start) > teamGroupWait {
			t.Fatalf("M3 cannot open the group grant %s after joining the group: exit %d\n%s", time.Since(start).Round(time.Second), r.code, r.stderr)
		}
		time.Sleep(2 * time.Second)
	}
	mustGet(t, m1, item, val) // M1 too, through the re-wraps

	// 8. B (a team admin outside the group) cannot delete a scope with a
	// live group. ops is refused (its members come first, see above); dev,
	// with no members and one empty group, shows the group rule.
	if r := b.run("", "team", "scope", "delete", "ops"); r.code == 0 || !strings.Contains(r.stderr, "still has") {
		t.Fatalf("team scope delete ops: exit %d, want a refusal\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	size = govern(t, a, b, size, "scope", "create", "dev")
	size = govern(t, a, b, size, "group", "create", "dev/empty")
	if r := b.run("", "team", "scope", "delete", "dev"); r.code == 0 || !strings.Contains(r.stderr, "still has groups") {
		t.Fatalf("team scope delete dev: exit %d, want a refusal \"still has groups\"\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}

	// 9. (PF3-1) Third and fourth admins C and D; k = 3 for ops/sensitive.
	c, _, _ := newUnlocked(t, "c")
	d, _, _ := newUnlocked(t, "d")
	for _, x := range []struct {
		m    *machine
		name string
	}{{c, "carol"}, {d, "dave"}} {
		admitBoth(t, a, b, x.name, joinTeam(t, a, x.m, x.name))
		size++
		x.m.ok("", true, "team", "join", "--resume", "--timeout", "60s")
		a.waitLog(size)
		b.waitLog(size)
		size = govern(t, a, b, size, "admin", "add", x.name)
	}
	size = govern(t, a, b, size, "policy", "set", "ops", "sensitive", "--k", "3")
	c.waitLog(size)
	_, id = propose(t, a, "group", "add", "ops/oncall", "m2")
	b.ok("", true, "team", "sync")
	r = b.ok("", true, "team", "cosign", id)
	if m := cosignedOfRE.FindStringSubmatch(r.stdout); m == nil || m[1] != "2" || m[2] != "3" {
		t.Fatalf("B's co-sign of a group add at k = 3: want \"Co-signed: 2 of 3 signatures\":\n%s", r.stdout)
	}
	if blk := groupBlock(a.ok("", true, "team", "groups").stdout, "ops/oncall"); !strings.Contains(blk, "2 members: m1, m3") {
		t.Fatalf("M2 is in the group with 2 signatures of 3:\n%s", blk)
	}
	c.ok("", true, "team", "sync")
	if r := c.ok("", true, "team", "cosign", id); !strings.Contains(r.stdout, "Co-signed. Applied") {
		t.Fatalf("C's co-sign (the third signature): %s", r.stdout)
	}
	size++
	a.waitLog(size)
	if blk := groupBlock(a.ok("", true, "team", "groups").stdout, "ops/oncall"); !strings.Contains(blk, "3 members: m1, m2, m3") {
		t.Fatalf("A's team groups after the third signature:\n%s", blk)
	}
	t.Logf("server log tail:\n%s", tail(srv.p.output(), 5))
}

// detectInterval is TestTeamDetectionE2E's head and alert batch interval
// (the server's testhooks knob COFFER_TEST_HEAD_INTERVAL, T12-1, T12-7),
// instead of 4 minutes; the server acts on it at its ticks
// (server.TickInterval, 30 s).
const detectInterval = 10 * time.Second

// detectDue is how long after an act its alert batch, or a head over
// its record, is sure to exist: the interval, then the server's next tick
// (server.TickInterval, 30 s), and a few seconds to write it.
const detectDue = detectInterval + 30*time.Second + 5*time.Second

// detectWait bounds the wait for what a batch or a head brings: due, then
// two of the admins' syncs (teamAdminSync apart).
const detectWait = detectDue + 2*teamAdminSync

var (
	pendingRE    = regexp.MustCompile(`(?m)^chain: (\d+) records pending, (\d+) missing`)
	hexIDRE      = regexp.MustCompile(`\b[0-9a-f]{16,}\b`)
	alertHeadRE  = regexp.MustCompile(`^\S+  (\S+)$`)
	chainRecRE   = regexp.MustCompile(`(?m)^  chain record \d+$`)
	signedOfRE   = regexp.MustCompile(`Signed: 1 of 2 signatures`)
	burstRuleRE  = regexp.MustCompile(`(?m)^\s+request-burst\s+n 20, window 1h0m0s `)
	rotateDbRE   = regexp.MustCompile(`(?m)^db\s+1\s+ops\s+released to a removed member\s+mallory\s`)
	releasedDbRE = regexp.MustCompile(`(?m)^db\s+1\s+ops\s`)
	reportRowRE  = map[string]*regexp.Regexp{
		"request": regexp.MustCompile(`(?m)^\S+\s+request\s+mallory -> mallory\s+ops\s+db\s`),
		"release": regexp.MustCompile(`(?m)^\S+\s+release\s+mallory -> mallory\s+ops\s+db\s`),
	}
	reportAlertRE = map[string]*regexp.Regexp{
		"decoy":         regexp.MustCompile(`(?m)^\s+\S+\s+decoy\s+about mallory\s+scope ops\s`),
		"request-burst": regexp.MustCompile(`(?m)^\s+\S+\s+request-burst\s+about mallory\s+scope ops\s`),
	}
)

// alertBlocks splits `coffer team alerts` into its blocks, by rule.
func alertBlocks(out string) map[string][]string {
	m := map[string][]string{}
	for _, b := range strings.Split(strings.TrimSpace(out), "\n\n") {
		if h := alertHeadRE.FindStringSubmatch(strings.SplitN(b, "\n", 2)[0]); h != nil {
			m[h[1]] = append(m[h[1]], b)
		}
	}
	return m
}

// naming reports whether one of blocks names member name as its subject
// and has a chain record (it came in a batch).
func naming(blocks []string, name string) bool {
	for _, b := range blocks {
		if strings.Contains(b, "subject: "+name+" (fingerprint ") && chainRecRE.MatchString(b) {
			return true
		}
	}
	return false
}

// listedID reports whether `coffer team list` output lists item id.
func listedID(out, id string) bool { return strings.Contains(out, id) }

// itemIDOf returns the ID column of ref (SCOPE/NAME) in `team list`.
func itemIDOf(t *testing.T, out, ref string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == ref {
			return f[1]
		}
	}
	t.Fatalf("team list has no %s:\n%s", ref, out)
	return ""
}

// waitAlert has admin sync until its alerts hold one of rule naming
// member name, from a batch: the act was at start, so the batch is due by
// start+detectDue, and the alert must be in by the second of the admin's
// syncs (teamAdminSync apart) from then on (the brief's "within two
// syncs"). Before that it polls, so a batch that is in sooner ends the
// wait sooner. It returns how long it took.
func waitAlert(t *testing.T, admin *machine, rule, name string, start time.Time) time.Duration {
	t.Helper()
	syncs := 0 // the syncs since the batch was due
	for {
		due := !time.Now().Before(start.Add(detectDue))
		admin.ok("", true, "team", "sync")
		out := admin.ok("", true, "team", "alerts").stdout
		if naming(alertBlocks(out)[rule], name) {
			return time.Since(start)
		}
		if due {
			if syncs++; syncs == 2 || time.Since(start) > detectWait {
				t.Fatalf("no %s alert naming %s within two syncs of its batch being due (%s after the act, at most %s):\n%s", rule, name, time.Since(start).Round(time.Second), detectWait, out)
			}
			time.Sleep(teamAdminSync)
			continue
		}
		time.Sleep(min(2*time.Second, time.Until(start.Add(detectDue))+time.Millisecond))
	}
}

// normIDs is out with its hex ids replaced, to compare two outputs.
func normIDs(out string) string { return hexIDRE.ReplaceAllString(out, "ID") }

// TestTeamDetectionE2E is plan 6 end to end (Task 12): receipts, alerts
// reaching the admins through the alert batches without their subject
// being told, a decoy that looks to a member like any item, tightened
// alert rules, a signed report verified offline (and a tampered copy
// refused), the rotation lists after a member's removal, and the
// emergency stop refused. Real coffer and coffer-server processes and a
// witness on loopback, dummy secrets, presence by the test hook, every
// agent syncing every 15 s (COFFER_TEST_TEAM_SYNC), and the server's
// heads and alert batches every detectInterval (COFFER_TEST_HEAD_INTERVAL).
//
// "Within two syncs" of an alert is two of A's syncs once its batch is
// due (waitAlert).
//
// Deviations from the brief:
//   - Scope ops is created before M joins (a member enters a scope only
//     by its admission, as in TestTeamEndToEnd).
//   - M requests and gets db by its id (`team get ID --force`), and B
//     marks the decoy by its id: a vault learns an item's name only once
//     it wrote or opened it.
//   - The rotation list's reason is "released to a removed member", with
//     M's name in its MEMBER column.
func TestTeamDetectionE2E(t *testing.T) {
	start := time.Now()
	srv := newTeamServerEnv(t, []string{"COFFER_TEST_HEAD_INTERVAL=" + detectInterval.String()})
	if !strings.Contains(srv.p.output(), "test hook: heads and alert batches every "+detectInterval.String()) {
		t.Fatalf("the server does not honour COFFER_TEST_HEAD_INTERVAL (not a testhooks build?):\n%s", srv.p.output())
	}
	wit := newWitness(t)

	// 1. Founders A and B, scope ops, member M.
	a := newTeamAdminMachine(t, "a")
	b := newTeamAdminMachine(t, "b")
	fc, ans := codeFile(t, "found.code"), codeFile(t, "answer.code")
	a.ok(srv.boot+"\n", true, "team", "found", "start", "--bootstrap-file", "-", "--name", "acme", "--as", "alice",
		"--witness", wit.pub, "--quorum", "1", "--out", fc)
	b.ok("", true, "team", "found", "join", fc, "--as", "bob", "--out", ans)
	a.ok("", true, "team", "found", "finish", ans)
	wc := witnessCdRE.FindStringSubmatch(srvRun(t, "", "witness-code", "--dir", srv.dir))
	if wc == nil {
		t.Fatal("witness-code printed no code")
	}
	wit.run(t, wc[1])
	size := 1
	a.waitLog(size)
	b.waitLog(size)
	size = govern(t, a, b, size, "scope", "create", "ops")
	m := newTeamAdminMachine(t, "m") // a plain member; the brief's sync interval
	admitBoth(t, a, b, "mallory", joinTeam(t, a, m, "mallory"))
	size++
	m.ok("", true, "team", "join", "--resume", "--timeout", "60s")
	for _, x := range []*machine{a, b, m} {
		x.waitLog(size)
	}

	// 2. A adds ops/db and ops/bait (sensitive), each from a personal item.
	const dbVal, baitVal, bait2Val = "e2e-detect-db-value", "e2e-detect-bait-value", "e2e-detect-bait-value-two"
	a.addToken("db", dbVal)
	a.addToken("bait", baitVal)
	a.addToken("bait2", bait2Val)
	if r := a.ok("", true, "team", "add", "ops/db", "--tier", "standard", "--from", "db"); !strings.Contains(r.stdout, "Added ops/db") {
		t.Fatalf("team add ops/db: %s", r.stdout)
	}
	if r := a.ok("", true, "team", "add", "ops/bait", "--tier", "sensitive", "--from", "bait"); !strings.Contains(r.stdout, "Added ops/bait") {
		t.Fatalf("team add ops/bait: %s", r.stdout)
	}
	la := a.ok("", true, "team", "list").stdout
	dbID, baitID := itemIDOf(t, la, "ops/db"), itemIDOf(t, la, "ops/bait")
	if lm := m.ok("", true, "team", "list").stdout; !listedID(lm, dbID) || !listedID(lm, baitID) {
		t.Fatalf("M's list before the mark lacks db or bait:\n%s", lm)
	}

	// 3. A and B mark ops/bait a decoy: A's is 1 of 2, B's applies it.
	// It leaves M's and A's lists; A's decoys show it; A still edits it.
	if r := a.ok("", true, "team", "decoy", "mark", "ops/bait"); !signedOfRE.MatchString(r.stdout) {
		t.Fatalf("A's decoy mark: want \"Signed: 1 of 2\":\n%s", r.stdout)
	}
	b.ok("", true, "team", "sync")
	if r := b.ok("", true, "team", "decoy", "mark", baitID); strings.TrimSpace(r.stdout) != "Applied" {
		t.Fatalf("B's decoy mark: want \"Applied\":\n%s", r.stdout)
	}
	a.ok("", true, "team", "sync")
	m.ok("", true, "team", "sync")
	if lm := m.ok("", true, "team", "list").stdout; listedID(lm, baitID) || !listedID(lm, dbID) {
		t.Fatalf("M's list after the mark (bait %s must be gone, db %s kept):\n%s", baitID, dbID, lm)
	}
	if la := a.ok("", true, "team", "list").stdout; strings.Contains(la, "ops/bait") || listedID(la, baitID) {
		t.Fatalf("A's list after the mark still shows bait:\n%s", la)
	}
	if r := a.ok("", true, "team", "decoys").stdout; !regexp.MustCompile(`(?m)^ops/bait\s+` + baitID + `\s+decoy\s`).MatchString(r) {
		t.Fatalf("A's decoys do not show ops/bait as a decoy:\n%s", r)
	}
	if r := a.ok("", true, "team", "edit", "ops/bait", "--from", "bait2"); !strings.Contains(r.stdout, "Wrote version 2 of ops/bait") {
		t.Fatalf("A's edit of the decoy: %s", r.stdout)
	}

	// 4. M requests the decoy; within two syncs A has a decoy alert
	// naming M. M's request, and its view of it, are any request's
	// (compared with db's in step 5).
	baitAt := time.Now()
	rb := m.ok("", true, "team", "request", baitID, "--for", "1h", "--reason", "r")
	if requestIDRE.FindStringSubmatch(rb.stdout) == nil {
		t.Fatalf("M's request of the decoy printed no request id:\n%s", rb.stdout)
	}
	viewBait := m.run("", "team", "requests")
	t.Logf("decoy alert in %s", waitAlert(t, a, "decoy", "mallory", baitAt).Round(time.Second))

	// 5. A shorter window is a loosening: refused before any prompt, and
	// nothing is signed. A and B set request-burst's N to 3 (the window
	// stays 1 hour); M then requests db three times, and A has a
	// request-burst alert naming M.
	r := a.run("", "team", "alerts", "rules", "set", "request-burst", "--window", "10m")
	if r.code == 0 || !strings.Contains(r.stderr, "loosening an alert threshold needs security keys (plan 4)") {
		t.Fatalf("a shorter window: exit %d, want the loosening refusal\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	if r := a.ok("", true, "team", "alerts", "rules").stdout; strings.Contains(r, "waiting") || !burstRuleRE.MatchString(r) {
		t.Fatalf("the refused change left something waiting:\n%s", r)
	}
	if r := a.ok("", true, "team", "alerts", "rules", "set", "request-burst", "--n", "3"); !signedOfRE.MatchString(r.stdout) {
		t.Fatalf("A's rules set: want \"Signed: 1 of 2\":\n%s", r.stdout)
	}
	b.ok("", true, "team", "sync")
	if r := b.ok("", true, "team", "alerts", "rules", "set", "request-burst", "--n", "3"); strings.TrimSpace(r.stdout) != "Applied" {
		t.Fatalf("B's rules set: want \"Applied\":\n%s", r.stdout)
	}
	var dbReqs []string
	var burstAt time.Time // the third request: the burst
	for i := range 3 {
		burstAt = time.Now()
		r := m.ok("", true, "team", "request", dbID, "--for", "1h", "--reason", "r")
		id := requestIDRE.FindStringSubmatch(r.stdout)
		if id == nil {
			t.Fatalf("M's request %d of db printed no request id:\n%s", i+1, r.stdout)
		}
		dbReqs = append(dbReqs, id[1])
		if i > 0 {
			continue
		}
		if normIDs(r.stdout) != normIDs(rb.stdout) || r.stderr != rb.stderr {
			t.Fatalf("M's request of the decoy reads differently from one of db:\n%q %q\n%q %q", rb.stdout, rb.stderr, r.stdout, r.stderr)
		}
		if v := m.run("", "team", "requests"); v.code != viewBait.code || normIDs(v.stdout) != normIDs(viewBait.stdout) || v.stderr != viewBait.stderr {
			t.Fatalf("M's view of its requests differs, after the decoy's and after db's:\n%+v\n%+v", viewBait, v)
		}
	}
	t.Logf("request-burst alert in %s", waitAlert(t, a, "request-burst", "mallory", burstAt).Round(time.Second))
	m.ok("", true, "team", "sync")
	if r := m.ok("", true, "team", "alerts").stdout; strings.TrimSpace(r) != "No alerts." {
		t.Fatalf("M is told of an alert:\n%s", r)
	}

	// 6. A approves one db request; M uses it. Once a head over its
	// records is due (detectDue after the get), one more sync leaves none
	// of its receipts pending or missing.
	a.ok("", true, "team", "sync")
	if r := a.ok("", true, "team", "requests").stdout; !strings.Contains(r, dbReqs[0]) {
		t.Fatalf("A's inbox lacks M's request %s:\n%s", dbReqs[0], r)
	}
	if r := a.ok("", true, "team", "approve", dbReqs[0], "--for", "30m", "--reason", "ok"); grantIDRE.FindStringSubmatch(r.stdout) == nil {
		t.Fatalf("A's approval printed no grant:\n%s", r.stdout)
	}
	m.ok("", true, "team", "sync")
	got := time.Now()
	mustGet(t, m, dbID, dbVal)
	for {
		due := !time.Now().Before(got.Add(detectDue))
		m.ok("", true, "team", "sync")
		st := m.ok("", true, "team", "status").stdout
		p := pendingRE.FindStringSubmatch(st)
		if p == nil || p[2] != "0" {
			t.Fatalf("M's receipts: missing, or no chain line:\n%s", st)
		}
		if p[1] == "0" {
			t.Logf("receipts confirmed %s after the get", time.Since(got).Round(time.Second))
			break
		}
		if due {
			t.Fatalf("M's receipts still pending after a sync once a head over them was due (%s after the get):\n%s", time.Since(got).Round(time.Second), st)
		}
		time.Sleep(min(2*time.Second, time.Until(got.Add(detectDue))+time.Millisecond))
	}

	// 7. A's signed report of M, verified offline; a tampered copy is
	// refused for its signature.
	rep := filepath.Join(t.TempDir(), "mallory.report")
	if r := a.ok("", true, "team", "report", "--member", "mallory", "--out", rep); !strings.Contains(r.stdout, "signed by you: "+rep) {
		t.Fatalf("team report: %s", r.stdout)
	}
	v := a.ok("", true, "team", "report", "verify", rep).stdout
	if !strings.Contains(v, "Report signed by alice") {
		t.Fatalf("report verify: %s", v)
	}
	for kind, re := range reportRowRE {
		if !re.MatchString(v) {
			t.Fatalf("the verified report lists no %s record of db by mallory:\n%s", kind, v)
		}
	}
	for rule, re := range reportAlertRE {
		if !re.MatchString(v) {
			t.Fatalf("the verified report holds no proven %s alert about mallory:\n%s", rule, v)
		}
	}
	body, err := os.ReadFile(rep)
	if err != nil {
		t.Fatal(err)
	}
	body[len(body)/2] ^= 1
	bad := filepath.Join(t.TempDir(), "tampered.report")
	if err := os.WriteFile(bad, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := a.run("", "team", "report", "verify", bad); r.code == 0 || !strings.Contains(r.stderr, "report: signature: wire: bad signature") {
		t.Fatalf("a tampered report: exit %d, want the signature refusal\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}

	// 8. A and B remove M: db, released to M, is on the rotation list and
	// on the list of versions released.
	size = govern(t, a, b, size, "remove", "mallory", "--scope", "ops")
	if rl := a.ok("", true, "team", "rotate-list").stdout; !rotateDbRE.MatchString(rl) {
		t.Fatalf("A's rotate-list does not list db released to mallory:\n%s", rl)
	}
	if rr := a.ok("", true, "team", "rotate-list", "--released").stdout; !releasedDbRE.MatchString(rr) {
		t.Fatalf("A's rotate-list --released does not list db:\n%s", rr)
	}

	// 9. The emergency stop is refused with plan 4's text, before any
	// prompt.
	r = a.run("", "team", "emergency-stop")
	if r.code == 0 || !strings.Contains(r.stderr, "the emergency stop needs two team admins' security keys, which this version does not support (plan 4)") {
		t.Fatalf("emergency-stop: exit %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}
	t.Logf("TestTeamDetectionE2E took %s; server log tail:\n%s", time.Since(start).Round(time.Second), tail(srv.p.output(), 5))
}
