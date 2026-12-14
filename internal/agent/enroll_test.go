package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc/ipctest"
	"coffer/internal/transfer"
	"coffer/internal/vault"
)

func fileSlotTypes(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return fi.SlotTypes
}

func fileGeneration(t *testing.T, path string) uint64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Generation
}

// newRequest makes an enrollment request in a separate "new machine" home.
func newRequest(t *testing.T) *transfer.Request {
	t.Helper()
	t.Setenv("COFFER_HOME", ipctest.Dir(t)) // a COFFER_HOME: short, as its sockets need (sun_path)
	req, err := transfer.NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(req.Wipe)
	return req
}

func TestEnrollApprove(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	req := newRequest(t)
	if _, err := c.EnrollApprove(req.Encode(), filepath.Join(t.TempDir(), "x.coffer")); !errors.Is(err, ErrLocked) {
		t.Fatalf("approve while locked: %v", err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "for-new-machine.coffer")
	info, err := c.EnrollApprove(req.Encode(), out)
	if err != nil {
		t.Fatalf("EnrollApprove: %v", err)
	}
	if info.Fingerprint != req.Fingerprint() {
		t.Errorf("fingerprint %q, want %q", info.Fingerprint, req.Fingerprint())
	}
	if len(info.VaultFP) != 16 {
		t.Errorf("vault fingerprint %q", info.VaultFP)
	}
	if info.Vault != e.vaultPath || info.Out != out {
		t.Errorf("info = %+v", info)
	}
	if d := time.Until(info.Expires); d < 14*time.Minute || d > transfer.Lifetime {
		t.Errorf("expires in %v", d)
	}
	if got := fileSlotTypes(t, e.vaultPath); !slices.Contains(got, "transfer") {
		t.Fatalf("vault slots = %v", got)
	}
	// The transfer file is an export: recovery + transfer slots, no device
	// slot (so it cannot be attacked through a passphrase-only device slot),
	// same vault and generation as the saved file.
	if got := fileSlotTypes(t, out); slices.Contains(got, "device") || !slices.Contains(got, "transfer") ||
		!slices.Contains(got, "recovery") {
		t.Fatalf("transfer file slots = %v, want recovery + transfer only", got)
	}
	if fileGeneration(t, out) != fileGeneration(t, e.vaultPath) {
		t.Fatal("transfer file generation differs from the saved vault")
	}
	// The new machine (COFFER_HOME set by newRequest) completes from it.
	nv, _, err := transfer.Complete(out, req, info.VaultFP, []byte("new machine pass"), soft.NewNone(),
		soft.NewCounter(t.TempDir()), nil)
	if err != nil {
		t.Fatalf("complete from the transfer file: %v", err)
	}
	if _, err := nv.Get("github"); err != nil {
		t.Fatalf("item missing after completing: %v", err)
	}
	nv.Close()
	ev, ok := lastOfKind(e.events(t), audit.KindEnrollApprove)
	if !ok || !ev.Keyed || !strings.Contains(ev.Item, req.Fingerprint()) {
		t.Fatalf("enroll-approve event: %+v %v", ev, ok)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	// --out is required, must be absolute on the wire, and never inside the
	// data directory.
	for _, o := range []string{"", "rel.coffer", e.vaultPath, e.logPath, filepath.Join(e.dir, "copy.coffer"),
		filepath.Join(e.dir, "sub", "copy.coffer"), strings.ToUpper(filepath.Join(e.dir, "x.coffer"))} {
		resp, err := c.Call(Request{Op: "enroll-approve", Args: map[string]string{"code": req.Encode(), "out": o}})
		if err != nil {
			t.Fatal(err)
		}
		if resp.OK {
			t.Errorf("out %q accepted", o)
		}
	}
}

func TestApproveRequiresPresence(t *testing.T) {
	e := newEnv(t, soft.NewDenyingPresence(), 0)
	c := e.client(t)
	req := newRequest(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	before := fileGeneration(t, e.vaultPath)
	out := filepath.Join(t.TempDir(), "out.coffer")
	if _, err := c.EnrollApprove(req.Encode(), out); !errors.Is(err, ErrDenied) {
		t.Fatalf("EnrollApprove with presence denied: %v", err)
	}
	// The only write is the anchor of the keyed "denied" audit event.
	if after := fileGeneration(t, e.vaultPath); after > before+1 {
		t.Errorf("vault saved %d times for a denied approve", after-before)
	}
	if got := fileSlotTypes(t, e.vaultPath); slices.Contains(got, "transfer") {
		t.Errorf("transfer slot added: %v", got)
	}
	// Nothing pending in memory either: a later save (lock) adds no slot.
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if got := fileSlotTypes(t, e.vaultPath); slices.Contains(got, "transfer") {
		t.Errorf("transfer slot reached disk later: %v", got)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Error("--out written despite denial")
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != "denied" || ev.Method != "enroll-approve" {
		t.Fatalf("denied event: %+v %v", ev, ok)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindEnrollApprove); ok {
		t.Error("enroll-approve recorded despite denial")
	}
}

// The prompt names the request fingerprint and, with --out, the copy's
// destination; it never contains the (long, public) code itself.
func TestEnrollApprovePromptText(t *testing.T) {
	p := &switchPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	req := newRequest(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "copy.coffer")
	if _, err := c.EnrollApprove(req.Encode(), out); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.prompts) == 0 {
		t.Fatal("no presence prompt")
	}
	pr := p.prompts[len(p.prompts)-1]
	// The fingerprint in the (never cut) reason, the path in the item.
	if !strings.Contains(pr.Reason, req.Fingerprint()) || !strings.HasPrefix(pr.Reason, "APPROVE") ||
		!strings.Contains(pr.Item, "write the transfer file") || !strings.Contains(pr.Item, "copy.coffer") ||
		strings.Contains(pr.Reason+pr.Item, req.Encode()[:40]) {
		t.Errorf("prompt %+v", pr)
	}
	if len(pr.Reason) > hw.PromptReasonMax {
		t.Errorf("reason %q is cut by the OS prompt", pr.Reason)
	}
}
