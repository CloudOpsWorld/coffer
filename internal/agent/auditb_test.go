package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

// recPresence approves and records every prompt.
type recPresence struct {
	mu      sync.Mutex
	prompts []hw.Prompt
}

func (p *recPresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	p.mu.Lock()
	p.prompts = append(p.prompts, pr)
	p.mu.Unlock()
	return nil
}

func (p *recPresence) all() []hw.Prompt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]hw.Prompt(nil), p.prompts...)
}

// localBind is a valid, non-forwarded session binding (graceable).
var localBind = sshagent.Binding{Bound: true, HostKey: "SHA256:host"}

func selfExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// B-01: a grace grant made by an SSH signature never covers a `get` (an
// export of the whole private key) by the same executable, and the export
// prompt says so.
func TestSignGrantNeverCoversExport(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key", Policy: "grace", GraceMinutes: 1440}, testKey("PRIVATE KEY"))
	if err != nil {
		t.Fatal(err)
	}
	// The control client is this test binary: give it a live sign grant.
	r := policy.Requester{PID: os.Getpid(), Exe: selfExe(t)}
	signed := 0
	for i := 0; i < 2; i++ {
		err := e.srv.UseSSHKey(context.Background(), m.ID, "SHA256:x", r, localBind, func([]byte) (string, error) { signed++; return "", nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	base := len(p.all())
	if signed != 2 {
		t.Fatalf("signed %d", signed)
	}
	for i := 0; i < 2; i++ {
		sec, err := c.Get("deploy")
		if err != nil || string(sec) != string(testKey("PRIVATE KEY")) {
			t.Fatalf("get: %q %v", sec, err)
		}
	}
	ps := p.all()[base:]
	if len(ps) != 2 {
		t.Fatalf("exports prompted %d times, want 2 (never graced)", len(ps))
	}
	if !strings.HasPrefix(ps[0].Reason, "EXPORT private key") {
		t.Fatalf("export prompt reason %q", ps[0].Reason)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindReveal)
	if ev.Method != "presence" {
		t.Fatalf("reveal method %q", ev.Method)
	}
}

// B-07: an edit that lands after the authorisation (here: during the
// grace hit) but before the secret is read aborts the use with a conflict;
// the new secret is never released under the old grant.
func TestUseRechecksItemAfterAuthorize(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	e.srv.afterAuthorize = func() {
		once.Do(func() {
			c2 := e.client(t)
			if _, err := putMain(c2, PutArgs{ID: mustShow(t, c2, "github").ID}, []byte("NEW SECRET")); err != nil {
				t.Errorf("put: %v", err)
			}
		})
	}
	_, sec, err := e.srv.Use(context.Background(), "github", policy.Requester{PID: 1, Exe: "/bin/x"}, audit.KindReveal)
	if !errors.Is(err, ErrConflict) || sec != nil {
		t.Fatalf("use across an edit: %q %v, want ErrConflict", sec, err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindDenied)
	if ev.Decision != "revoked" {
		t.Fatalf("denied decision %q", ev.Decision)
	}
}

func mustShow(t *testing.T, c *Client, name string) ItemMeta {
	t.Helper()
	m, err := c.Show(name)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// B-02 / P2: passwd and rotate-recovery need the current passphrase,
// checked by the agent after the presence confirmation; a wrong one
// changes nothing, releases nothing and is audited "wrong-passphrase".
// The rotate-recovery prompt says a new key is shown to the requester.
func TestKeyOpsRequireCurrentPassphrase(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	wrong := []byte("not the passphrase")
	newPass := []byte("another long passphrase")
	// The old wire forms are refused before any prompt.
	if resp, _ := c.Call(Request{Op: "passwd", Secret: newPass}); resp.OK {
		t.Fatal("passwd without the current passphrase accepted")
	}
	if resp, _ := c.Call(Request{Op: "rotate-recovery"}); resp.OK || resp.Err != ErrBadRequest.Error() {
		t.Fatalf("rotate-recovery without a passphrase: %+v", resp)
	}
	n0 := len(p.all())
	if err := c.Passwd(wrong, newPass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("passwd with a wrong current passphrase: %v", err)
	}
	if k, err := c.RotateRecovery(wrong); !errors.Is(err, ErrWrongPassphrase) || k != nil {
		t.Fatalf("rotate-recovery with a wrong passphrase: %q %v", k, err)
	}
	evs := e.events(t)
	n := 0
	for _, ev := range evs {
		if ev.Kind == audit.KindDenied && ev.Decision == "wrong-passphrase" && (ev.Method == "passwd" || ev.Method == "rotate-recovery") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d wrong-passphrase entries, want 2", n)
	}
	ps := p.all()[n0:]
	if len(ps) != 2 || !strings.Contains(ps[1].Reason, "NEW recovery key") {
		t.Fatalf("prompts %+v", ps)
	}
	// Right passphrase: both work.
	k, err := c.RotateRecovery(pass)
	if err != nil || len(k) == 0 {
		t.Fatalf("rotate-recovery: %v", err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindRotateRecovery)
	if !strings.Contains(ev.Method, "new recovery key released") {
		t.Fatalf("rotate-recovery entry method %q", ev.Method)
	}
	if err := c.Passwd(pass, newPass); err != nil {
		t.Fatalf("passwd: %v", err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(newPass); err != nil {
		t.Fatalf("unlock with the new passphrase: %v", err)
	}
}

// verifierPresence calls the passphrase verifier the agent puts on the
// Confirm context (P3) with each of tries, recording the results, and
// approves if the last one was accepted.
type verifierPresence struct {
	mu      sync.Mutex
	tries   [][]byte
	results []error
	verify  func([]byte) error
}

func (p *verifierPresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	v := soft.PassphraseVerifier(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.verify = v
	if v == nil {
		return hw.ErrUnavailable
	}
	var err error
	for _, t := range p.tries {
		err = v(append([]byte(nil), t...))
		p.results = append(p.results, err)
	}
	return err
}

// P3 / C-01: every presence prompt of the agent (uses and changes) carries
// a verifier bound to the open vault: the right passphrase passes, a wrong
// one is vault.ErrWrongPassphrase, and once locked it is ErrUnavailable.
func TestPresenceGetsPassphraseVerifier(t *testing.T) {
	p := &verifierPresence{tries: [][]byte{[]byte("wrong"), pass}}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if s, err := c.Get("github"); err != nil || string(s) != "hunter2" {
		t.Fatalf("get: %q %v", s, err)
	}
	if err := c.Delete("github"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	p.mu.Lock()
	res, verify := p.results, p.verify
	p.mu.Unlock()
	if len(res) != 4 || !errors.Is(res[0], vault.ErrWrongPassphrase) || res[1] != nil || res[3] != nil {
		t.Fatalf("verifier results %v", res)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := verify(bytes.Clone(pass)); !errors.Is(err, hw.ErrUnavailable) { // verify may zero its argument
		t.Fatalf("verifier while locked: %v", err)
	}
}

// B-04: what the OS prompt shows (hw.ComposePrompt, Windows' 256 units)
// keeps a secret replacement and a policy change visible however long
// the requester-chosen new name or output path is; the put audit entry
// records the change.
func TestPromptKeepsSecurityChangesVisible(t *testing.T) {
	p := &recPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key"}, testKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	long := "deploy-old-2026-key-" + strings.Repeat("x", 200)
	if _, err := putMain(c, PutArgs{ID: m.ID, Name: long, Policy: "grace", GraceMinutes: 1440}, testKey("new")); err != nil {
		t.Fatal(err)
	}
	ps := p.all()
	shown := hw.ComposePrompt(ps[len(ps)-1], 256)
	for _, want := range []string{"REPLACE SECRET", "policy→grace 1440m", "deploy", "for "} {
		if !strings.Contains(shown, want) {
			t.Fatalf("prompt %q lacks %q", shown, want)
		}
	}
	ev, _ := lastOfKind(e.events(t), audit.KindPut)
	for _, want := range []string{"REPLACE SECRET", "policy confirm→grace 1440m", "rename to deploy-old-2026-key-"} {
		if !strings.Contains(ev.Method, want) {
			t.Fatalf("put entry method %q lacks %q", ev.Method, want)
		}
	}
	// backup: the fixed words stay, the path is the part that is cut.
	out := t.TempDir() + "/" + strings.Repeat("d", 230) + ".cofferbak"
	c.Backup(out)
	ps = p.all()
	shown = hw.ComposePrompt(ps[len(ps)-1], 256)
	if !strings.HasPrefix(shown, "coffer: write backup to ") || !strings.Contains(shown, " for ") {
		t.Fatalf("backup prompt %q", shown)
	}
}

// B-05: request argument values are bounded before anything is recorded,
// and locked refusals cannot be multiplied by varying the requester-chosen
// item name or key fingerprint: the log stays small and readable.
func TestLockedRefusalsBounded(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	for _, a := range []map[string]string{
		{"name": strings.Repeat("<", 300)},
		{"out": strings.Repeat("a", 20<<10)},
	} {
		resp, err := c.Call(Request{Op: "reveal-field", Args: a})
		if err != nil || resp.Err != ErrBadRequest.Error() {
			t.Fatalf("oversized argument: %+v %v", resp, err)
		}
	}
	if _, err := os.Stat(e.logPath); err == nil {
		t.Fatalf("oversized requests recorded: %+v", e.events(t))
	}
	for i := 0; i < 1500; i++ {
		c.Get(fmt.Sprintf("name-%d", i))
	}
	r := policy.Requester{PID: 1, Exe: "/bin/x"}
	for i := 0; i < 1500; i++ {
		e.srv.SSHRefused(r, "", fmt.Sprintf("SHA256:%d", i), "unknown-key")
		e.srv.SSHRefused(policy.Requester{PID: 2, Exe: fmt.Sprintf("/tmp/copy-%d", i)}, "", "SHA256:x", "locked")
	}
	if n := countKind(e.events(t), audit.KindDenied); n > refusalGlobalMax+1 {
		t.Fatalf("%d refusal entries for 4500 refusals, want at most %d", n, refusalGlobalMax+1)
	}
	st, err := os.Stat(e.logPath)
	if err != nil || st.Size() > 256<<10 {
		t.Fatalf("audit log size %v %v", st.Size(), err)
	}
	// The log still verifies after an unlock.
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
}

// B-06: a name equal to another item's id is refused (it would shadow
// that item and misdirect the audit entry and the grant revoke); a put's
// audit entry names the item that was changed.
func TestPutNameEqualsOtherID(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	gh := mustShow(t, c, "github")
	other, err := putMain(c, PutArgs{Name: "other", Type: "password"}, []byte("o1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := putMain(c, PutArgs{ID: other.ID, Name: gh.ID}, []byte("o2")); !errors.Is(err, ErrExists) {
		t.Fatalf("rename to another item's id: %v, want ErrExists", err)
	}
	if _, err := putMain(c, PutArgs{Name: gh.ID, Type: "password"}, []byte("x")); !errors.Is(err, ErrExists) {
		t.Fatalf("new item named like another item's id: %v, want ErrExists", err)
	}
	m, err := putMain(c, PutArgs{ID: other.ID, Name: "other2"}, []byte("o3"))
	if err != nil || m.ID != other.ID {
		t.Fatalf("rename: %+v %v", m, err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindPut)
	if ev.ItemID != other.ID || ev.Item != "other2" {
		t.Fatalf("put entry %+v", ev)
	}
}

func suppressedEntries(evs []audit.Event, requester string) []audit.Event {
	var out []audit.Event
	for _, ev := range evs {
		if ev.Kind == audit.KindDenied && ev.Decision == decisionSuppressed && ev.Requester == requester {
			out = append(out, ev)
		}
	}
	return out
}

// B-05 (controller ruling): one noisy requester cannot use up the refusal
// budget of another; hitting a cap writes one notice entry.
func TestNoisyRequesterCannotHideOthers(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	a := policy.Requester{PID: 1, Exe: "/bin/noisy"}
	for i := 0; i < 200; i++ {
		e.srv.SSHRefused(a, "", fmt.Sprintf("SHA256:%d", i), fmt.Sprintf("reason-%d", i%40))
	}
	b := policy.Requester{PID: 2, Exe: "/bin/quiet"}
	e.srv.SSHRefused(b, "", "SHA256:b", "unknown-key")
	evs := e.events(t)
	nA, nB := 0, 0
	for _, ev := range evs {
		switch {
		case ev.Requester == "/bin/noisy" && ev.Decision != decisionSuppressed:
			nA++
		case ev.Requester == "/bin/quiet":
			nB++
		}
	}
	if nA > refusalExeMax || nB != 1 {
		t.Fatalf("noisy wrote %d entries (cap %d), quiet %d (want 1)", nA, refusalExeMax, nB)
	}
	if n := len(suppressedEntries(evs, "/bin/noisy")); n != 1 {
		t.Fatalf("%d cap notices, want 1", n)
	}
}

// B-05 (controller ruling): suppressed refusals are recorded in aggregate
// (requester, count, distinct keys) when the window rolls over, on lock
// and on shutdown.
func TestSuppressedRefusalsFlushed(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	now := time.Now().Round(0)
	var mu sync.Mutex
	e.srv.mu.Lock()
	e.srv.refusalClock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e.srv.mu.Unlock()
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	a := policy.Requester{PID: 1, Exe: "/bin/a"}
	refuse := func(n int, tag string) {
		for i := 0; i < n; i++ {
			e.srv.SSHRefused(a, "", fmt.Sprintf("SHA256:%s%d", tag, i%3), "unknown-key")
		}
	}
	// Rollover: 1 written, 4 suppressed (3 distinct keys), flushed when
	// the next window starts.
	refuse(5, "x")
	advance(refusalWindow + time.Second)
	refuse(1, "y")
	fl := suppressedEntries(e.events(t), "/bin/a")
	if len(fl) != 1 || !strings.Contains(fl[0].Method, "unknown-key: 4 refusals") || !strings.Contains(fl[0].Method, "(3 distinct") {
		t.Fatalf("rollover flush %+v", fl)
	}
	// Lock (unlocked vault): pending counts are flushed before the lock.
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	refuse(3, "z")
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if fl = suppressedEntries(e.events(t), "/bin/a"); len(fl) != 2 || !strings.Contains(fl[1].Method, ": 3 refusals") {
		t.Fatalf("lock flush %+v", fl)
	}
	// Shutdown (locked): flushed before the log closes.
	advance(refusalWindow + time.Second)
	refuse(4, "w")
	if err := c.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if fl = suppressedEntries(e.events(t), "/bin/a"); len(fl) != 3 || !strings.Contains(fl[2].Method, ": 3 refusals") {
		t.Fatalf("shutdown flush %+v", fl)
	}
}

// B-08: a change that was approved but then failed, a plan-stage refusal
// and a get of an unknown item are all on record.
func TestFailuresAudited(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	find := func(decision, method string) bool {
		for _, ev := range e.events(t) {
			if ev.Kind == audit.KindDenied && ev.Decision == decision && strings.Contains(ev.Method, method) {
				return true
			}
		}
		return false
	}
	// Plan stage: a backup into the data directory.
	if err := c.Backup(e.dir + "/x.cofferbak"); err == nil {
		t.Fatal("backup into the data dir accepted")
	}
	if !find("refused", "backup") {
		t.Fatal("plan-stage refusal not audited")
	}
	// After approval: the backup cannot be written.
	if err := c.Backup(t.TempDir() + "/missing/dir/x.cofferbak"); err == nil {
		t.Fatal("backup into a missing directory succeeded")
	}
	if !find("error", "backup") {
		t.Fatal("approved-then-failed backup not audited")
	}
	// An unknown item.
	if _, err := c.Get("no-such-item"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get unknown: %v", err)
	}
	if !find("not-found", audit.KindReveal) {
		t.Fatal("get of an unknown item not audited")
	}
}

// B-05 (controller ruling 2): requesters cycling executable names cannot
// grow the limiter state or the flush: at most refusalGlobalMax buckets
// per window, the rest summarised in one entry; subjects are kept as
// fixed-size hashes, however large.
func TestRefusalStateBounded(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	huge := strings.Repeat("F", 10<<10)
	for i := 0; i < 500; i++ {
		r := policy.Requester{PID: i + 1, Exe: fmt.Sprintf("/tmp/cycle-%d", i)}
		e.srv.SSHRefused(r, "", "SHA256:a", "unknown-key")
		e.srv.SSHRefused(r, "", fmt.Sprintf("%s%d", huge, i), "unknown-key")
	}
	e.srv.mu.Lock()
	nb := len(e.srv.refusals.buckets)
	var subjects int
	for _, rf := range e.srv.refusals.buckets {
		subjects += len(rf.subjects)
		if len(rf.subjects) > refusalDistinct || len(rf.exes) > refusalDistinct {
			t.Errorf("bucket counts %d subjects, %d requesters", len(rf.subjects), len(rf.exes))
		}
	}
	e.srv.mu.Unlock()
	if nb > refusalGlobalMax+1 {
		t.Fatalf("%d buckets, want at most %d", nb, refusalGlobalMax+1)
	}
	c := e.client(t)
	if err := c.Shutdown(); err != nil {
		t.Fatal(err)
	}
	evs := e.events(t)
	fl, summary := 0, 0
	for _, ev := range evs {
		if ev.Decision == decisionSuppressed && ev.Method != "" && strings.Contains(ev.Method, "not recorded individually") {
			fl++
			if ev.Requester == "(other requesters)" {
				summary++
				if !strings.Contains(ev.Method, "other requesters") {
					t.Errorf("summary %q", ev.Method)
				}
			}
		}
		if strings.Contains(ev.Method+ev.Key+ev.Item, huge[:100]) {
			t.Fatal("a huge subject reached the log")
		}
	}
	if summary != 1 || fl > refusalGlobalMax+1 {
		t.Fatalf("%d flush entries (%d summaries), want at most %d and one summary", fl, summary, refusalGlobalMax+1)
	}
	if len(evs) > 2*refusalGlobalMax+3 {
		t.Fatalf("%d entries for 1000 refusals", len(evs))
	}
}

// blockingPresence signals entry and waits for ctx (then reports it).
type blockingPresence struct {
	entered   chan struct{}
	cancelled chan struct{}
}

func (p *blockingPresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	p.entered <- struct{}{}
	select {
	case <-ctx.Done():
		close(p.cancelled)
		return hw.ErrUnavailable
	case <-time.After(10 * time.Second):
		return nil
	}
}

// B-10: a control client that goes away while its prompt is open cancels
// the prompt; nothing is revealed or recorded as allowed.
func TestControlDisconnectCancelsPrompt(t *testing.T) {
	p := &blockingPresence{entered: make(chan struct{}, 1), cancelled: make(chan struct{})}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	c2, err := Dial(e.sock)
	if err != nil {
		t.Fatal(err)
	}
	go c2.Get("github")
	<-p.entered
	c2.Close()
	select {
	case <-p.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("prompt not cancelled when the client went away")
	}
	time.Sleep(100 * time.Millisecond)
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindReveal {
			t.Fatalf("reveal recorded for a client that went away: %+v", ev)
		}
	}
}

// B-16: answers larger than a request line still reach the client (list
// of large items), and audit-show stays within one request line however
// much its entries grow when re-encoded.
func TestLargeResponses(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("<", 15<<10) // JSON-escaped to 6x
	for i := 0; i < 20; i++ {
		if _, err := putMain(c, PutArgs{Name: fmt.Sprintf("big-%d", i), Type: "note"}, []byte("x"), map[string]string{"notes": big}); err != nil {
			t.Fatal(err)
		}
	}
	items, err := c.List(ListFilter{})
	if err != nil || len(items) != 21 {
		t.Fatalf("list of large items: %d %v", len(items), err)
	}
	// Grow the log tail with entries that re-encode to 6x their size.
	f, err := os.OpenFile(e.logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		fmt.Fprintf(f, "{\"kind\":\"x\",\"item\":\"%s\"}\n", strings.Repeat("<", 2500))
	}
	f.Close()
	resp, err := c.Call(Request{Op: "audit-show", Args: map[string]string{"last": "1000"}})
	if err != nil || !resp.OK {
		t.Fatalf("audit-show: %+v %v", resp.Err, err)
	}
	if len(resp.Data) > maxLine {
		t.Fatalf("audit-show answer %d bytes, over %d", len(resp.Data), maxLine)
	}
}

// B-14: the idle re-lock compares wall-clock times and is re-checked on
// every request, so a timer delayed by a suspend (Linux, macOS monotonic
// clocks stop) cannot keep the vault open past its idle timeout.
func TestIdleExpiryCheckedOnRequest(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), time.Hour)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	e.srv.mu.Lock()
	e.srv.lastUse.Store(time.Now().Add(-time.Hour - time.Second).UnixNano()) // as after a long sleep
	e.srv.mu.Unlock()
	if _, err := c.Get("github"); !errors.Is(err, ErrLocked) {
		t.Fatalf("get past the idle timeout: %v, want ErrLocked", err)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindLock)
	if ev.Method != "idle" {
		t.Fatalf("lock entry %+v", ev)
	}
}

// V-AB-04: a flush timer callback that fired but was still waiting for
// s.mu when the window was flushed (Stop returned false) is stale: it must
// neither drop the next window's timer nor flush that window early.
func TestStaleRefusalTimerIgnored(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	now := time.Now().Round(0)
	s := e.srv
	s.mu.Lock()
	s.refusalClock = func() time.Time { return now }
	rs := &s.refusals
	rs.buckets, rs.perExe = map[refusalKey]*refusal{}, map[string]int{}
	k := refusalKey{"/bin/a", "unknown-key"}
	// A window that has already ended: its timer fires at once and blocks
	// on s.mu.
	rs.start = now.Add(-refusalWindow)
	rs.buckets[k] = &refusal{}
	s.suppressRefusal(rs.buckets[k], "SHA256:x", "")
	time.Sleep(100 * time.Millisecond)
	s.flushRefusals() // the stale callback is now waiting
	rs.buckets[k] = &refusal{}
	s.suppressRefusal(rs.buckets[k], "SHA256:y", "") // the new window's timer
	next := rs.timer
	s.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if next == nil || rs.timer != next {
		t.Fatal("the new window's flush timer was dropped by a stale callback")
	}
	if rf := rs.buckets[k]; rf == nil || rf.suppressed != 1 {
		t.Fatalf("the new window was flushed early: %+v", rf)
	}
	rs.timer.Stop()
}
