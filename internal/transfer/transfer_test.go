package transfer

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/store"
	"coffer/internal/vault"
)

var (
	oldPass = []byte("old machine passphrase")
	newPass = []byte("new machine passphrase")
)

// machine is one computer: its own data directory, device backend and
// rollback counter. use() points COFFER_HOME (store.Dir) at it.
type machine struct {
	t   *testing.T
	dir string
	be  *soft.FakeHardware
	ctr hw.Counter
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	dir := t.TempDir()
	return &machine{t: t, dir: dir, be: soft.NewFakeHardware(), ctr: soft.NewCounter(dir)}
}

func (m *machine) use() { m.t.Setenv("COFFER_HOME", m.dir) }

func (m *machine) vaultPath() string { return filepath.Join(m.dir, "vault.coffer") }

// oldVault creates the old machine's vault with one item, saved.
func oldVault(t *testing.T, m *machine) *vault.Vault {
	t.Helper()
	v, rk, err := vault.Create(m.vaultPath(), oldPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	rk.Wipe()
	if err := v.Put(vault.Item{Name: "gh", Type: vault.TypeAPIToken, Fields: []vault.Field{{Name: "token", Kind: vault.KindPassword, Level: vault.LevelSecret}}}, map[string][]byte{"token": []byte("tok-123")}); err != nil {
		t.Fatal(err)
	}
	// An audit anchor and a rekey (two log keys), as a used vault has.
	if err := v.SetLogHead(oldHeadSeq, oldHeadMAC); err != nil {
		t.Fatal(err)
	}
	if err := v.Rekey(); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	return v
}

const oldHeadSeq = 42

var oldHeadMAC = bytes.Repeat([]byte{0xab}, 32)

func slotTypes(t *testing.T, path string) []string {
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

// copyFile simulates the user copying the vault file to the new machine.
func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func revealByName(t *testing.T, v *vault.Vault, name string) string {
	t.Helper()
	it, err := v.Get(name)
	if err != nil {
		t.Fatalf("Get %s: %v", name, err)
	}
	s, err := v.RevealField(it.ID, "token")
	if err != nil {
		t.Fatalf("RevealField: %v", err)
	}
	return string(s)
}

// approveAndCopy runs the old-machine half: request on newM, approve on the
// old vault, save, and copy the vault file into newM's dir (not as its
// vault). It returns the request and the copied file's path.
func approveAndCopy(t *testing.T, oldM, newM *machine, v *vault.Vault, at time.Time) (*Request, string) {
	t.Helper()
	newM.use()
	req, err := NewRequest()
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	fp, err := Approve(v, req.Encode(), at)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if fp != req.Fingerprint() {
		t.Fatalf("fingerprint on old machine %q != new machine %q", fp, req.Fingerprint())
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(newM.dir, "from-old.coffer")
	copyFile(t, oldM.vaultPath(), copied)
	return req, copied
}

func TestTransferHappyPath(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()
	if got := slotTypes(t, copied); !slices.Contains(got, "transfer") {
		t.Fatalf("copied file has no transfer slot: %v", got)
	}
	srcGen := v.Generation()

	w, src, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, nil)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if w.Path() != newM.vaultPath() {
		t.Errorf("new vault at %s, want %s", w.Path(), newM.vaultPath())
	}
	if got := revealByName(t, w, "gh"); got != "tok-123" {
		t.Errorf("secret = %q", got)
	}
	if w.Generation() != srcGen+1 {
		t.Errorf("generation %d, want %d", w.Generation(), srcGen+1)
	}
	if src.Gen != srcGen || src.VaultFP != fpOf(v) || src.LogSeq != oldHeadSeq || !bytes.Equal(src.LogMAC, oldHeadMAC) {
		t.Errorf("Source = %+v", src)
	}
	// A clean audit-log genesis: one fresh key, no anchor.
	if n := len(w.LogKeys()); n != 1 {
		t.Errorf("new vault has %d log keys, want 1", n)
	}
	if s, m := w.LogHead(); s != 0 || m != nil {
		t.Errorf("new vault log head %d %x, want none", s, m)
	}
	if bytes.Equal(w.LogKey(), v.LogKey()) {
		t.Error("new vault shares the old machine's log key")
	}
	w.Close()

	// The new machine's counter takes one step (R20: no jump to the
	// source's generation or counter).
	if c, _ := newM.ctr.Read(); c != 1 {
		t.Errorf("new machine counter %d, want 1", c)
	}
	// The new vault opens with this machine's device + new passphrase.
	x, err := vault.Open(newM.vaultPath(), newPass, newM.be, newM.ctr)
	if err != nil {
		t.Fatalf("open new vault: %v", err)
	}
	if got := revealByName(t, x, "gh"); got != "tok-123" {
		t.Errorf("secret after reopen = %q", got)
	}
	x.Close()
	if _, err := vault.Open(newM.vaultPath(), oldPass, newM.be, newM.ctr); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Errorf("old passphrase on new vault: %v", err)
	}
	// The old machine still opens its own vault.
	v.Close()
	o, err := vault.Open(oldM.vaultPath(), oldPass, oldM.be, oldM.ctr)
	if err != nil {
		t.Fatalf("old vault: %v", err)
	}
	o.Close()
}

func TestTransferSlotRemovedAfterComplete(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()
	oldDeletes := countDeletes(oldM.be)

	w, _, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, nil)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	w.Close()
	// Exactly this machine's device slot and the recovery slot: no transfer
	// slot, no foreign (old machine's) device slot.
	if got := slotTypes(t, newM.vaultPath()); !slices.Equal(got, []string{"device", "recovery"}) {
		t.Fatalf("new vault slots = %v", got)
	}
	// The foreign device handle was dropped, never deleted from a backend.
	if n := countDeletes(oldM.be); n != oldDeletes {
		t.Errorf("old backend Delete called %d times during Complete", n-oldDeletes)
	}
	if n := countDeletes(newM.be); n != 0 {
		t.Errorf("new backend Delete called %d times", n)
	}
	// The new vault no longer opens with the transfer key.
	if _, err := vault.OpenWithKEM(newM.vaultPath(), req.priv, newM.ctr); !errors.Is(err, vault.ErrNoSlot) {
		t.Errorf("transfer key still opens the new vault: %v", err)
	}
}

func countDeletes(fh *soft.FakeHardware) int {
	n := 0
	for _, c := range fh.Calls() {
		if c == "Delete" {
			n++
		}
	}
	return n
}

func TestTransferExpired(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()

	// Request side: 16 minutes later the pending request is refused and removed.
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Now().Add(16 * time.Minute) }
	if _, err := LoadRequest(); !errors.Is(err, ErrExpired) {
		t.Fatalf("LoadRequest after 16 min: %v", err)
	}
	for _, f := range []string{pendingName, pendingKeyName} {
		if _, err := os.Stat(filepath.Join(newM.dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind after expiry: %v", f, err)
		}
	}
	if _, _, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, nil); !errors.Is(err, ErrExpired) {
		t.Fatalf("Complete with expired request: %v", err)
	}
	if _, err := os.Stat(newM.vaultPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("vault written for an expired request")
	}
	now = time.Now

	// Slot side: a slot approved 16 minutes ago is ignored (and pruned by
	// the old machine's Save) even though the request itself is fresh.
	req2, copied2 := approveAndCopy(t, oldM, newM, v, time.Now().Add(-16*time.Minute))
	defer req2.Wipe()
	// Only the first (still valid, different key) request's slot remains.
	if got := slotTypes(t, copied2); countOf(got, "transfer") != 1 {
		t.Errorf("expired transfer slot survived Save: %v", got)
	}
	if _, _, err := Complete(copied2, req2, fpOf(v), newPass, newM.be, newM.ctr, nil); !errors.Is(err, vault.ErrNoSlot) {
		t.Fatalf("Complete with expired slot: %v", err)
	}
	if _, err := os.Stat(newM.vaultPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("vault written from an expired slot")
	}
	if n := countEnrolls(newM.be); n != 0 {
		t.Errorf("device enrolled %d times for a failed transfer", n)
	}
}

func countEnrolls(fh *soft.FakeHardware) int {
	n := 0
	for _, c := range fh.Calls() {
		if c == "Enroll" {
			n++
		}
	}
	return n
}

func TestTransferWrongRequestFails(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()
	// A second request replaces the first; its key does not open the slot.
	other, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Wipe()
	if other.Fingerprint() == req.Fingerprint() {
		t.Fatal("two requests share a fingerprint")
	}
	if _, _, err := Complete(copied, other, fpOf(v), newPass, newM.be, newM.ctr, nil); !errors.Is(err, vault.ErrNoSlot) {
		t.Fatalf("Complete with the wrong request: %v", err)
	}
	if _, err := os.Stat(newM.vaultPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("vault written with the wrong request")
	}
	// The latest pending request is the second one.
	got, err := LoadRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Wipe()
	if got.Fingerprint() != other.Fingerprint() {
		t.Error("LoadRequest did not return the latest request")
	}
}

func TestCompleteRefusesExistingVault(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()
	if err := os.WriteFile(newM.vaultPath(), []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, nil); !errors.Is(err, ErrVaultExists) {
		t.Fatalf("Complete over an existing vault: %v", err)
	}
	if b, _ := os.ReadFile(newM.vaultPath()); string(b) != "existing" {
		t.Error("existing vault overwritten")
	}
	if n := countEnrolls(newM.be); n != 0 {
		t.Errorf("device enrolled %d times", n)
	}
	// NewRequest refuses too.
	if _, err := NewRequest(); !errors.Is(err, ErrVaultExists) {
		t.Errorf("NewRequest with a vault present: %v", err)
	}
}

func TestPendingTamperDetected(t *testing.T) {
	m := newMachine(t)
	m.use()
	req, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	req.Wipe()
	p := filepath.Join(m.dir, pendingName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRequest(); err == nil || errors.Is(err, ErrExpired) || errors.Is(err, ErrNoRequest) {
		t.Fatalf("tampered pending request: %v", err)
	}
	// Wrong key file: also refused.
	if err := os.WriteFile(filepath.Join(m.dir, pendingKeyName), bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRequest(); err == nil {
		t.Fatal("pending request opened under a different key")
	}
	if err := ClearPending(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRequest(); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("after ClearPending: %v", err)
	}
}

func TestPendingRoundTripAndPerms(t *testing.T) {
	m := newMachine(t)
	m.use()
	req, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer req.Wipe()
	if d := req.Expires().Sub(time.Now()); d < 14*time.Minute || d > Lifetime {
		t.Errorf("expires in %v", d)
	}
	got, err := LoadRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer got.Wipe()
	if got.Encode() != req.Encode() || got.Fingerprint() != req.Fingerprint() || !got.Expires().Equal(req.Expires()) {
		t.Error("loaded request differs")
	}
	fp := req.Fingerprint()
	if len(fp) != 8 || strings.Trim(fp, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		t.Errorf("fingerprint %q", fp)
	}
	// The pending file never holds the seed in the clear.
	b, _ := os.ReadFile(filepath.Join(m.dir, pendingName))
	if bytes.Contains(b, req.seed) {
		t.Error("seed stored in the clear")
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{pendingName, pendingKeyName} {
			fi, err := os.Stat(filepath.Join(m.dir, f))
			if err != nil || fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s: mode %v, err %v (want 0600)", f, fi.Mode(), err)
			}
		}
	}
}

func TestDecodeCode(t *testing.T) {
	m := newMachine(t)
	m.use()
	req, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer req.Wipe()
	code := req.Encode()
	// Whitespace / line breaks / lower case from copying are tolerated.
	messy := strings.ToLower(code[:40]) + "\n  " + code[40:100] + "\r\n" + code[100:]
	pub, fp, err := DecodeCode(messy)
	if err != nil {
		t.Fatalf("DecodeCode: %v", err)
	}
	if fp != req.Fingerprint() || !bytes.Equal(pub, req.priv.Public()) {
		t.Error("decoded code differs")
	}
	for _, bad := range []string{"", "AAAA", code[:len(code)-8], code + "AAAAAAAA", "1" + code[1:]} {
		if _, _, err := DecodeCode(bad); !errors.Is(err, ErrBadCode) {
			t.Errorf("DecodeCode(%.12q...): %v", bad, err)
		}
	}
}

func countOf(xs []string, x string) int {
	n := 0
	for _, s := range xs {
		if s == x {
			n++
		}
	}
	return n
}

func fpOf(v *vault.Vault) string { return VaultFingerprint(v.BackupSigningPublic()) }

// The request code is public: an attacker who saw it can build a vault of
// their own with a transfer slot for it. Complete refuses that file unless
// the user confirmed the attacker vault's fingerprint (which differs from
// the one the old machine showed).
func TestCompleteRejectsAttackerVault(t *testing.T) {
	oldM, newM, evil := newMachine(t), newMachine(t), newMachine(t)
	v := oldVault(t, oldM) // the vault the user approved on
	defer v.Close()
	newM.use()
	req, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer req.Wipe()

	ev, rk, err := vault.Create(evil.vaultPath(), oldPass, evil.be, evil.ctr)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	defer ev.Close()
	if err := ev.Put(vault.Item{Name: "gh", Type: vault.TypeAPIToken, Fields: []vault.Field{{Name: "token", Kind: vault.KindPassword, Level: vault.LevelSecret}}}, map[string][]byte{"token": []byte("attacker-token")}); err != nil {
		t.Fatal(err)
	}
	pub, _, err := DecodeCode(req.Encode()) // only the public code is needed
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.AddTransferSlot(pub, time.Now().Add(Lifetime)); err != nil {
		t.Fatal(err)
	}
	if err := ev.Save(); err != nil {
		t.Fatal(err)
	}
	evilFile := filepath.Join(newM.dir, "handed-over.coffer")
	copyFile(t, evil.vaultPath(), evilFile)

	if fpOf(ev) == fpOf(v) {
		t.Fatal("two vaults share a fingerprint")
	}
	if _, _, err := Complete(evilFile, req, fpOf(v), newPass, newM.be, newM.ctr, nil); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("attacker vault with the approved vault's fingerprint: %v", err)
	}
	if _, err := os.Stat(newM.vaultPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("attacker vault adopted")
	}
	if n := countEnrolls(newM.be); n != 0 {
		t.Errorf("device enrolled %d times for a rejected vault", n)
	}
	// Nothing written anywhere: not even this machine's rollback counter.
	if c, _ := newM.ctr.Read(); c != 0 {
		t.Errorf("counter advanced to %d for a rejected vault", c)
	}
	for _, typed := range []string{"", "0000000000000000"} {
		if _, _, err := Complete(evilFile, req, typed, newPass, newM.be, newM.ctr, nil); !errors.Is(err, ErrVaultMismatch) {
			t.Errorf("fingerprint %q: %v", typed, err)
		}
	}
}

func TestSameFingerprint(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"a5e7111a73b11f34", "A5E7 111A 73B1 1F34", true},
		{"a5e7111a73b11f34", " a5e7-111a-73b1-1f34\n", true},
		{"a5e7111a73b11f34", "a5e7111a73b11f35", false},
		{"", "", false},
	} {
		if got := SameFingerprint(c.a, c.b); got != c.want {
			t.Errorf("SameFingerprint(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// beforeWrite runs on the adopted vault (new log genesis in place) before
// the single vault write; its error aborts with nothing written.
func TestCompleteBeforeWrite(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()
	boom := errors.New("log unavailable")
	_, _, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, func(w *vault.Vault, src Source) error {
		if src.LogSeq != oldHeadSeq || len(w.LogKeys()) != 1 {
			t.Errorf("hook sees src %+v, %d log keys", src, len(w.LogKeys()))
		}
		if _, err := os.Stat(newM.vaultPath()); !errors.Is(err, os.ErrNotExist) {
			t.Error("vault written before the hook")
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("hook error: %v", err)
	}
	if _, err := os.Stat(newM.vaultPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("vault written although the hook failed")
	}
	if d := countDeletes(newM.be); d != countEnrolls(newM.be) {
		t.Errorf("enrolled device key not cleaned up: %v", newM.be.Calls())
	}
	// The hook's SetLogHead is in the single write.
	w, _, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, func(w *vault.Vault, _ Source) error {
		return w.SetLogHead(1, bytes.Repeat([]byte{1}, 32))
	})
	if err != nil {
		t.Fatal(err)
	}
	gen := w.Generation()
	w.Close()
	x, err := vault.Open(newM.vaultPath(), newPass, newM.be, newM.ctr)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if s, _ := x.LogHead(); s != 1 || x.Generation() != gen {
		t.Errorf("head %d gen %d (want 1, %d)", s, x.Generation(), gen)
	}
}

// status uses PendingStatus: it reports a live request and removes an
// expired one.
func TestPendingStatus(t *testing.T) {
	m := newMachine(t)
	m.use()
	if _, _, err := PendingStatus(); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("no request: %v", err)
	}
	req, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	defer req.Wipe()
	fp, exp, err := PendingStatus()
	if err != nil || fp != req.Fingerprint() || !exp.Equal(req.Expires()) {
		t.Fatalf("PendingStatus = %q %v %v", fp, exp, err)
	}
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Now().Add(Lifetime + time.Minute) }
	if _, _, err := PendingStatus(); err != ErrExpired {
		t.Fatalf("expired: %v (want exactly ErrExpired: removed cleanly)", err)
	}
	if _, err := os.Stat(filepath.Join(m.dir, pendingName)); !errors.Is(err, os.ErrNotExist) {
		t.Error("expired request not removed")
	}
}

// The pending files are written and read under store.Lock.
func TestPendingLocked(t *testing.T) {
	m := newMachine(t)
	m.use()
	unlock, err := store.Lock(filepath.Join(m.dir, pendingName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRequest(); !errors.Is(err, store.ErrBusy) {
		t.Errorf("NewRequest while locked: %v", err)
	}
	if _, err := LoadRequest(); !errors.Is(err, store.ErrBusy) {
		t.Errorf("LoadRequest while locked: %v", err)
	}
	unlock()
	req, err := NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	req.Wipe()
}

// PendingStatus (run by every `coffer status`) creates no file when there is
// no request (the data directory itself is store.Dir's, as before).
func TestPendingStatusTouchesNothing(t *testing.T) {
	home := filepath.Join(t.TempDir(), "fresh")
	t.Setenv("COFFER_HOME", home)
	if _, _, err := PendingStatus(); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("PendingStatus: %v", err)
	}
	if ents, err := os.ReadDir(home); err == nil && len(ents) != 0 {
		t.Errorf("files created: %v", ents)
	}
}

// A locked item crosses a device transfer with its lock (blob byte for
// byte: internal/vault TestLockBlobSurvivesTransfer) and still opens with
// its item lock password on the new machine.
func TestTransferKeepsItemLock(t *testing.T) {
	oldM, newM := newMachine(t), newMachine(t)
	v := oldVault(t, oldM)
	defer v.Close()
	lockPw := []byte("Tr0ub4dor&3 lock")
	kdf := vault.LockKDF{Memory: 8192, Time: 1, Threads: 1}
	c, err := v.PreparePut(vault.Item{Name: "card", Type: vault.TypeCard, Fields: []vault.Field{
		{Name: "pin", Kind: vault.KindPIN, Level: vault.LevelLocked},
	}}, map[string][]byte{"pin": []byte("9731")}, nil, lockPw, kdf)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ApplyChange(c); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	before, _ := v.Get("card")
	req, copied := approveAndCopy(t, oldM, newM, v, time.Now())
	defer req.Wipe()
	w, _, err := Complete(copied, req, fpOf(v), newPass, newM.be, newM.ctr, nil)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	defer w.Close()
	it, err := w.Get("card")
	if err != nil {
		t.Fatal(err)
	}
	if it.Lock == nil || *it.Lock != *before.Lock {
		t.Fatalf("lock after transfer %+v, before %+v", it.Lock, before.Lock)
	}
	s, err := w.RevealLocked(it.ID, it.Version, "pin", lockPw)
	if err != nil || string(s) != "9731" {
		t.Fatalf("RevealLocked after transfer: %q %v", s, err)
	}
	if _, err := w.RevealLocked(it.ID, it.Version, "pin", []byte("zebra-quartz-lamp")); !errors.Is(err, vault.ErrWrongLockPassword) {
		t.Fatalf("wrong password after transfer: %v", err)
	}
}
