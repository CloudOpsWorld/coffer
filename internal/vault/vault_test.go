package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/crypto/recovery"
	"coffer/internal/crypto/sym"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/store"
)

func TestMain(m *testing.M) {
	// Minimum Argon2 parameters accepted by header validation, so tests run
	// fast. Production uses sym.DefaultKDFParams.
	newKDFParams = func() sym.KDFParams {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			panic(err)
		}
		return sym.KDFParams{Memory: 8 * 1024, Time: 1, Threads: 1, Salt: salt}
	}
	os.Exit(m.Run())
}

type env struct {
	dir  string
	path string
	be   hw.Backend
	ctr  hw.Counter
}

func newEnv(t *testing.T, be hw.Backend) *env {
	t.Helper()
	dir := t.TempDir()
	return &env{dir: dir, path: filepath.Join(dir, "vault.coffer"), be: be, ctr: soft.NewCounter(dir)}
}

var pass = []byte("correct horse battery staple")

func (e *env) create(t *testing.T) (*Vault, *recovery.Key) {
	t.Helper()
	v, rk, err := Create(e.path, pass, e.be, e.ctr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { v.Close(); rk.Wipe() })
	return v, rk
}

func (e *env) open(t *testing.T, p []byte) *Vault {
	t.Helper()
	v, err := Open(e.path, p, e.be, e.ctr)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(v.Close)
	return v
}

func sampleItems() []Item {
	var out []Item
	types := []ItemType{TypePassword, TypeSSHKey, TypeNote, TypeToken}
	for _, ty := range types {
		for i := 0; i < 4; i++ {
			it := Item{
				Name:   string(ty) + "-" + string(rune('a'+i)),
				Type:   ty,
				Tags:   []string{"t" + string(rune('0'+i))},
				Fields: map[string]string{"username": "u" + string(rune('a'+i)), "url": "https://example.test"},
				Secret: []byte("secret of " + string(ty) + string(rune('a'+i))),
			}
			if ty == TypeSSHKey {
				it.Policy = Policy{Mode: PolicyGrace, GraceMinutes: 5}
			}
			out = append(out, it)
		}
	}
	return out
}

func putAll(t *testing.T, v *Vault, items []Item) {
	t.Helper()
	for _, it := range items {
		if err := v.Put(it); err != nil {
			t.Fatalf("Put %s: %v", it.Name, err)
		}
	}
}

func mustReveal(t *testing.T, v *Vault, nameOrID string) []byte {
	t.Helper()
	it, err := v.Get(nameOrID)
	if err != nil {
		t.Fatalf("Get %s: %v", nameOrID, err)
	}
	s, err := v.Reveal(it.ID)
	if err != nil {
		t.Fatalf("Reveal %s: %v", nameOrID, err)
	}
	return s
}

func checkAllSecrets(t *testing.T, v *Vault, items []Item) {
	t.Helper()
	for _, it := range items {
		if got := mustReveal(t, v, it.Name); !bytes.Equal(got, it.Secret) {
			t.Fatalf("secret of %s mismatch", it.Name)
		}
	}
}

func TestCreateOpenRoundTrip(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	items := sampleItems()
	putAll(t, v, items)
	if err := v.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	before := v.Items()
	v.Close()

	w := e.open(t, pass)
	after := w.Items()
	if len(after) != len(items) || len(before) != len(after) {
		t.Fatalf("item count: before %d after %d want %d", len(before), len(after), len(items))
	}
	for i := range before {
		b, a := before[i], after[i]
		if b.ID != a.ID || b.Name != a.Name || b.Type != a.Type || b.Version != a.Version ||
			!slices.Equal(b.Tags, a.Tags) || b.Policy != a.Policy ||
			!b.Created.Equal(a.Created) || !b.Updated.Equal(a.Updated) ||
			len(b.Fields) != len(a.Fields) || b.Fields["username"] != a.Fields["username"] {
			t.Fatalf("metadata mismatch:\n before %+v\n after  %+v", b, a)
		}
		if a.Version != 1 || a.ID == "" || a.Created.IsZero() {
			t.Fatalf("bad bookkeeping: %+v", a)
		}
	}
	checkAllSecrets(t, w, items)
	if it, _ := w.Get("note-a"); it.Policy.Mode != PolicyConfirm {
		t.Fatalf("default policy = %q, want confirm", it.Policy.Mode)
	}
}

func TestPutUpdateBumpsVersionAndKeepsSecret(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:1])
	it, _ := v.Get("password-a")
	it.Fields = map[string]string{"username": "changed"}
	it.Secret = nil
	if err := v.Put(it); err != nil {
		t.Fatal(err)
	}
	got, _ := v.Get(it.ID)
	if got.Version != 2 || got.Fields["username"] != "changed" {
		t.Fatalf("update not applied: %+v", got)
	}
	if s := mustReveal(t, v, it.ID); string(s) != "secret of passworda" {
		t.Fatal("secret lost on metadata-only update")
	}
	dup := Item{Name: "password-a", Type: TypeNote, Secret: []byte("x")}
	if err := v.Put(dup); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if err := v.Delete(it.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("password-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := v.Delete(it.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
}

func TestOpenWrongPassphrase(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:2])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(e.path)
	ctrBefore, _ := os.ReadFile(filepath.Join(e.dir, "counter2.json"))
	if _, err := Open(e.path, []byte("wrong"), e.be, e.ctr); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("err = %v, want ErrWrongPassphrase", err)
	}
	now, _ := os.ReadFile(e.path)
	ctrAfter, _ := os.ReadFile(filepath.Join(e.dir, "counter2.json"))
	if !bytes.Equal(orig, now) || !bytes.Equal(ctrBefore, ctrAfter) {
		t.Fatal("failed open modified the vault or counter")
	}
}

func TestOpenWithRecovery(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	items := sampleItems()
	putAll(t, v, items)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	// No device backend at all: only the recovery key and the counter.
	w, err := OpenWithRecovery(e.path, rk, e.ctr)
	if err != nil {
		t.Fatalf("OpenWithRecovery: %v", err)
	}
	defer w.Close()
	checkAllSecrets(t, w, items)

	other, _ := recovery.Generate()
	defer other.Wipe()
	if _, err := OpenWithRecovery(e.path, other, e.ctr); err == nil {
		t.Fatal("wrong recovery key opened the vault")
	}
}

func TestRestoreEnrollsNewDevice(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	items := sampleItems()[:3]
	putAll(t, v, items)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	w, err := OpenWithRecovery(e.path, rk, e.ctr)
	if err != nil {
		t.Fatal(err)
	}
	newBe := soft.NewFakeHardware()
	newPass := []byte("new machine pass")
	if err := w.EnrollDevice(newPass, newBe); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	if err := w.Rekey(); err != nil { // KEK is now known again
		t.Fatalf("Rekey after enroll: %v", err)
	}
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := Open(e.path, pass, e.be, e.ctr); err == nil {
		t.Fatal("old device slot still opens")
	}
	x, err := Open(e.path, newPass, newBe, e.ctr)
	if err != nil {
		t.Fatalf("Open with new device: %v", err)
	}
	defer x.Close()
	checkAllSecrets(t, x, items)
}

func TestRekeyWithoutKEKRefused(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, rk := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	w, err := OpenWithRecovery(e.path, rk, e.ctr)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Rekey(); err == nil {
		t.Fatal("Rekey without device KEK should fail rather than drop the device slot")
	}
}

// flipAndOpen flips byte i of the file and tries to open it.
func flipAndOpen(t *testing.T, e *env, orig []byte, i int) error {
	t.Helper()
	b := bytes.Clone(orig)
	b[i] ^= 0x01
	if err := os.WriteFile(e.path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := Open(e.path, pass, e.be, e.ctr)
	if err == nil {
		v.Close()
	}
	return err
}

func headerRange(t *testing.T, file []byte) (start, end int) {
	t.Helper()
	_, hb, _, err := parseFile(file)
	if err != nil {
		t.Fatal(err)
	}
	start = bytes.Index(file, hb)
	return start, start + len(hb)
}

func TestHeaderTamperDetected(t *testing.T) {
	// The none backend has an empty handle, so every header byte can be
	// flipped without a backend lookup error masking the result.
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:2])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	orig, _ := os.ReadFile(e.path)
	start, end := headerRange(t, orig)
	slotsAt := bytes.Index(orig[start:end], []byte(`"slots"`))
	if slotsAt < 0 {
		t.Fatal("no slots in header")
	}
	tried := 0
	for i := 0; i < len(orig); i += 7 {
		// Dense over the whole slots array and file prefix, sparse elsewhere.
		inSlots := i >= start+slotsAt && i < start+slotsAt+6000
		if !inSlots && i%91 != 0 {
			continue
		}
		tried++
		err := flipAndOpen(t, e, orig, i)
		if err == nil {
			t.Fatalf("flip at %d opened successfully", i)
		}
		// A flipped backend name resolves to no registered backend.
		if !errors.Is(err, ErrWrongPassphrase) && !errors.Is(err, ErrFormat) && !errors.Is(err, hw.ErrUnknownBackend) {
			t.Fatalf("flip at %d: unexpected error %v", i, err)
		}
	}
	t.Logf("tried %d flips", tried)
	if err := os.WriteFile(e.path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	e.open(t, pass)
}

func TestHeaderTamperFakeHardware(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	orig, _ := os.ReadFile(e.path)
	start, end := headerRange(t, orig)
	for i := start; i < end; i += 53 {
		if err := flipAndOpen(t, e, orig, i); err == nil {
			t.Fatalf("flip at %d opened successfully", i)
		}
	}
}

func TestItemSwapImpossible(t *testing.T) {
	be := soft.NewFakeHardware()
	a := newEnv(t, be)
	b := newEnv(t, be)
	// Two vaults, each on its own machine counter (R20: one counter guards
	// one vault file per machine).
	va, _ := a.create(t)
	vb, _ := b.create(t)
	putAll(t, va, sampleItems()[:3])
	putAll(t, vb, sampleItems()[3:5])
	if err := va.Save(); err != nil {
		t.Fatal(err)
	}
	if err := vb.Save(); err != nil {
		t.Fatal(err)
	}
	fa, _ := os.ReadFile(a.path)
	fb, _ := os.ReadFile(b.path)
	_, _, bodyA, err := parseFile(fa)
	if err != nil {
		t.Fatal(err)
	}
	_, hdrB, _, err := parseFile(fb)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.path, encodeFile(hdrB, bodyA), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(b.path, pass, b.be, b.ctr); !errors.Is(err, ErrFormat) {
		t.Fatalf("spliced body: err = %v, want ErrFormat", err)
	}
}

func TestBodyRollbackWithinSameVaultRefused(t *testing.T) {
	// Old body + new header (same vault, same VDK): AAD mismatch.
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:1])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(e.path)
	if err := v.Delete(mustGet(t, v, "password-a").ID); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(e.path)
	_, _, oldBody, _ := parseFile(old)
	_, curHdr, _, _ := parseFile(cur)
	os.WriteFile(e.path, encodeFile(curHdr, oldBody), 0o600)
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrFormat) {
		t.Fatalf("err = %v, want ErrFormat", err)
	}
}

func mustGet(t *testing.T, v *Vault, n string) Item {
	t.Helper()
	it, err := v.Get(n)
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func TestWholeFileRollbackRefused(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:1])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	gen1, _ := os.ReadFile(e.path)
	putAll(t, v, sampleItems()[1:2])
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.WriteFile(e.path, gen1, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), "restore --force") ||
		!strings.Contains(err.Error(), "generation") {
		t.Fatalf("err = %v, want ErrRollback with the generations and a remedy", err)
	}
}

func TestOpenAdvancesLaggingCounter(t *testing.T) {
	// A file exactly one step ahead (crash between write and increment)
	// opens and catches the counter up by one (R20); see counter2_test.go
	// for the crash itself and for larger gaps, which are refused.
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t) // header counter 1
	v.Close()
	freshCtr := soft.NewCounter(t.TempDir())
	w, err := Open(e.path, pass, e.be, freshCtr)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if got, _ := freshCtr.Read(); got != 1 {
		t.Fatalf("counter = %d, want 1", got)
	}
}

func TestItemsDoesNotRevealSecrets(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems())
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	for _, vv := range []*Vault{v, e.open(t, pass)} {
		items := vv.Items()
		if len(items) == 0 {
			t.Fatal("no items")
		}
		for _, it := range items {
			if it.Secret != nil {
				t.Fatalf("Items() leaked secret of %s", it.Name)
			}
			g, _ := vv.Get(it.ID)
			if g.Secret != nil {
				t.Fatalf("Get leaked secret of %s", it.Name)
			}
		}
	}
	// Reveal returns a fresh copy: wiping it does not affect the vault.
	s := mustReveal(t, v, "token-a")
	for i := range s {
		s[i] = 0
	}
	if string(mustReveal(t, v, "token-a")) != "secret of tokena" {
		t.Fatal("Reveal returned shared memory")
	}
	// Put copies the caller's secret.
	sec := []byte("mutable")
	if err := v.Put(Item{Name: "m", Type: TypeNote, Secret: sec}); err != nil {
		t.Fatal(err)
	}
	sec[0] = 'X'
	if string(mustReveal(t, v, "m")) != "mutable" {
		t.Fatal("Put aliased caller's secret")
	}
	// Plaintext secrets must not appear in the file.
	file, _ := os.ReadFile(e.path)
	if bytes.Contains(file, []byte("secret of")) {
		t.Fatal("plaintext secret in file")
	}
}

func TestRekeyKeepsData(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	items := sampleItems()
	putAll(t, v, items)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	oldVDK := bytes.Clone(v.vdk)
	oldSecrets := map[string][]byte{}
	for _, it := range v.items {
		oldSecrets[it.ID] = bytes.Clone(it.Secret)
	}
	if err := v.Rekey(); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if bytes.Equal(oldVDK, v.vdk) {
		t.Fatal("VDK unchanged")
	}
	checkAllSecrets(t, v, items)
	rekeyedVDK := bytes.Clone(v.vdk)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	// The old VDK can no longer open the body or any item secret.
	cur, _ := os.ReadFile(e.path)
	h, hb, sealed, err := parseFile(cur)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openUnder(oldVDK, infoBody, sealed, hb); err == nil {
		t.Fatal("old VDK still opens the rekeyed body")
	}
	newBody, err := openUnder(rekeyedVDK, infoBody, sealed, hb)
	if err != nil {
		t.Fatalf("new VDK cannot open body: %v", err)
	}
	var b body
	if err := json.Unmarshal(newBody, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Items) != len(items) {
		t.Fatalf("items in body: %d", len(b.Items))
	}
	for i := range b.Items {
		it := &b.Items[i]
		if bytes.Equal(it.Secret, oldSecrets[it.ID]) {
			t.Fatalf("item %s ciphertext unchanged", it.Name)
		}
		if _, err := openItem(oldVDK, h.VaultID, it); err == nil {
			t.Fatalf("old VDK opens item %s", it.Name)
		}
	}
	w := e.open(t, pass)
	checkAllSecrets(t, w, items)
	w.Close()
	r, err := OpenWithRecovery(e.path, rk, e.ctr)
	if err != nil {
		t.Fatalf("recovery after rekey: %v", err)
	}
	defer r.Close()
	checkAllSecrets(t, r, items)
}

func TestChangePassphrase(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	items := sampleItems()[:2]
	putAll(t, v, items)
	newPass := []byte("a whole new passphrase")
	if err := v.ChangePassphrase(newPass); err != nil {
		t.Fatalf("ChangePassphrase: %v", err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if _, err := Open(e.path, pass, e.be, e.ctr); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old pass: %v", err)
	}
	w := e.open(t, newPass)
	checkAllSecrets(t, w, items)
}

func TestRotateRecoveryOldKeyFails(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, oldRK := e.create(t)
	oldPub := bytes.Clone(v.hdr.BackupSignPub)
	newRK, err := v.RotateRecovery()
	if err != nil {
		t.Fatalf("RotateRecovery: %v", err)
	}
	defer newRK.Wipe()
	if bytes.Equal(oldPub, v.hdr.BackupSignPub) {
		t.Fatal("backup_sign_pub not refreshed")
	}
	if !bytes.Equal(v.hdr.BackupSignPub, newRK.SigningKey().Public().(ed25519.PublicKey)) {
		t.Fatal("backup_sign_pub does not match new recovery key")
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if _, err := OpenWithRecovery(e.path, oldRK, e.ctr); err == nil {
		t.Fatal("old recovery key still opens")
	}
	w, err := OpenWithRecovery(e.path, newRK, e.ctr)
	if err != nil {
		t.Fatalf("new recovery key: %v", err)
	}
	w.Close()
	e.open(t, pass) // device slot unaffected
}

func TestWeakFlagWithNoneBackend(t *testing.T) {
	weak := newEnv(t, soft.NewNone())
	v, rk := weak.create(t)
	if !v.Weak() {
		t.Fatal("none backend not weak")
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	r, err := OpenWithRecovery(weak.path, rk, weak.ctr)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Weak() {
		t.Fatal("weak flag lost after recovery open")
	}
	if p := r.Protection(); p != "none backend, passphrase-only (weak)" {
		t.Fatalf("Protection (none) = %q", p)
	}
	r.Close()

	strong := newEnv(t, soft.NewFakeHardware())
	s, _ := strong.create(t)
	if s.Weak() {
		t.Fatal("hardware backend reported weak")
	}
	if p := s.Protection(); p != "fake-hardware backend, hardware" {
		t.Fatalf("Protection (fake hardware) = %q", p)
	}
}

func TestCreateRefusesExisting(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	e.create(t)
	if _, _, err := Create(e.path, pass, e.be, e.ctr); err == nil {
		t.Fatal("Create overwrote an existing vault")
	}
}

func TestCloseWipes(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	putAll(t, v, sampleItems()[:1])
	vdk := v.vdk
	v.Close()
	if !bytes.Equal(vdk, make([]byte, len(vdk))) {
		t.Fatal("VDK not wiped")
	}
	if _, err := v.Reveal("x"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Reveal after Close: %v", err)
	}
	if err := v.Save(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Save after Close: %v", err)
	}
	v.Close() // idempotent
}

func TestTransferSlotExpiry(t *testing.T) {
	// Task 13 adds the API; here we only check OpenWithKEM honours a
	// transfer slot and its expiry, using the internal slot helper.
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	tk, _ := recovery.Generate()
	defer tk.Wipe()
	exp := time.Now().Add(15 * time.Minute).UTC().Truncate(time.Second)
	if err := v.addTransferSlot(tk.KEM().Public(), exp); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	w, err := OpenWithKEM(e.path, tk.KEM(), e.ctr)
	if err != nil {
		t.Fatalf("transfer open: %v", err)
	}
	w.Close()
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return exp.Add(time.Minute) }
	if _, err := OpenWithKEM(e.path, tk.KEM(), e.ctr); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("expired transfer slot: %v", err)
	}
}

// failingCounter reads 0 and refuses to increment.
type failingCounter struct{}

func (failingCounter) Read() (uint64, error) { return 0, nil }
func (failingCounter) Increment() (uint64, error) {
	return 0, errors.New("counter store unavailable")
}
func (failingCounter) Strength() hw.Strength { return hw.StrengthSoftware }

func countCalls(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}

func TestCreateCounterFailureCleansUp(t *testing.T) {
	fh := soft.NewFakeHardware()
	path := filepath.Join(t.TempDir(), "vault.coffer")
	v, rk, err := Create(path, pass, fh, failingCounter{})
	if err == nil {
		v.Close()
		rk.Wipe()
		t.Fatal("Create succeeded with a failing counter")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("vault file left behind: %v", err)
	}
	if countCalls(fh.Calls(), "Delete") != 1 {
		t.Fatalf("device handle not deleted: %v", fh.Calls())
	}
}

func TestStaleSaveRefused(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	a, _ := e.create(t)
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	b := e.open(t, pass)
	putAll(t, b, sampleItems()[:1])
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	putAll(t, b, sampleItems()[1:2])
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.path)
	putAll(t, a, sampleItems()[2:3])
	if err := a.Save(); !errors.Is(err, ErrStale) {
		t.Fatalf("stale Save: err = %v, want ErrStale", err)
	}
	after, _ := os.ReadFile(e.path)
	if !bytes.Equal(before, after) {
		t.Fatal("stale Save wrote the file")
	}
	w := e.open(t, pass)
	if n := len(w.Items()); n != 2 {
		t.Fatalf("items after refused stale save: %d, want 2", n)
	}
}

func TestGraceOnlyOnSSHKeys(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	grace := Policy{Mode: PolicyGrace, GraceMinutes: 5}
	for _, ty := range []ItemType{TypePassword, TypeNote, TypeToken} {
		if err := v.Put(Item{Name: "g-" + string(ty), Type: ty, Secret: []byte("s"), Policy: grace}); err == nil {
			t.Fatalf("grace accepted on %s", ty)
		}
	}
	if err := v.Put(Item{Name: "key", Type: TypeSSHKey, Secret: []byte("s"), Policy: grace}); err != nil {
		t.Fatalf("grace on ssh-key: %v", err)
	}
	it := mustGet(t, v, "key")
	it.Type = TypeNote
	if err := v.Put(it); err == nil {
		t.Fatal("changing a grace ssh-key item to note was accepted")
	}
	if got := mustGet(t, v, "key"); got.Type != TypeSSHKey || got.Version != 1 {
		t.Fatalf("rejected update modified the item: %+v", got)
	}
}

func TestGraceOnNonSSHInBodyRejected(t *testing.T) {
	b := body{
		Items:                []itemJSON{{ID: "x", Name: "n", Type: TypeNote, Version: 1, Policy: Policy{Mode: PolicyGrace, GraceMinutes: 1}}},
		LogKeySealed:         []byte{1},
		LogKeyCheck:          make([]byte, 32),
		BackupSignPrivSealed: []byte{1},
	}
	if err := b.validate(); !errors.Is(err, ErrFormat) {
		t.Fatalf("err = %v, want ErrFormat", err)
	}
	b.Items[0].Type = TypeSSHKey
	if err := b.validate(); err != nil {
		t.Fatalf("ssh-key grace rejected: %v", err)
	}
}

func TestRekeyRotatesLogKey(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	if v.PrevLogKey() != nil {
		t.Fatal("PrevLogKey before any Rekey")
	}
	oldLog := bytes.Clone(v.logKey)
	if err := v.Rekey(); err != nil {
		t.Fatal(err)
	}
	prev := v.PrevLogKey()
	if !bytes.Equal(prev, oldLog) {
		t.Fatal("PrevLogKey is not the pre-rekey log key")
	}
	if bytes.Equal(v.logKey, oldLog) {
		t.Fatal("log key not rotated")
	}
	prev[0] ^= 0xff // returned copy must not alias internal state
	if !bytes.Equal(v.PrevLogKey(), oldLog) {
		t.Fatal("PrevLogKey returned shared memory")
	}
	newLog := bytes.Clone(v.logKey)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	internalPrev := v.prevLogKey
	v.Close()
	if !bytes.Equal(internalPrev, make([]byte, 32)) {
		t.Fatal("previous log key not wiped on Close")
	}
	if v.PrevLogKey() != nil {
		t.Fatal("PrevLogKey after Close")
	}
	w := e.open(t, pass)
	if !bytes.Equal(w.logKey, newLog) {
		t.Fatal("rotated log key not persisted")
	}
	if w.PrevLogKey() != nil {
		t.Fatal("PrevLogKey is in-memory only")
	}
}

func TestEnrollDeviceUnsavedHandlesDeleted(t *testing.T) {
	orig := soft.NewFakeHardware()
	e := newEnv(t, orig)
	v, _ := e.create(t)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	b1, b2 := soft.NewFakeHardware(), soft.NewFakeHardware()
	if err := v.EnrollDevice(pass, b1); err != nil {
		t.Fatal(err)
	}
	if err := v.EnrollDevice(pass, b2); err != nil {
		t.Fatal(err)
	}
	if countCalls(b1.Calls(), "Delete") != 1 {
		t.Fatalf("superseded unsaved handle not deleted: %v", b1.Calls())
	}
	v.Close()
	if countCalls(b2.Calls(), "Delete") != 1 {
		t.Fatalf("unsaved handle not deleted on Close: %v", b2.Calls())
	}
	if countCalls(orig.Calls(), "Delete") != 0 {
		t.Fatalf("saved handle deleted without a Save: %v", orig.Calls())
	}
	w := e.open(t, pass) // file still uses the original device
	// Enroll + Save: new handle is kept, old one deleted after Save.
	b3 := soft.NewFakeHardware()
	if err := w.EnrollDevice(pass, b3); err != nil {
		t.Fatal(err)
	}
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if countCalls(b3.Calls(), "Delete") != 0 {
		t.Fatalf("saved handle deleted on Close: %v", b3.Calls())
	}
	if countCalls(orig.Calls(), "Delete") != 1 {
		t.Fatalf("replaced handle not deleted after Save: %v", orig.Calls())
	}
	x, err := Open(e.path, pass, b3, e.ctr)
	if err != nil {
		t.Fatalf("open with newly enrolled device: %v", err)
	}
	x.Close()
}

func TestSaveBusyWhenLocked(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	unlock, err := store.Lock(e.path)
	if err != nil {
		t.Fatal(err)
	}
	err = v.Save()
	unlock()
	if !errors.Is(err, store.ErrBusy) {
		t.Fatalf("want ErrBusy, got %v", err)
	}
	if err := v.Save(); err != nil {
		t.Fatalf("Save after unlock: %v", err)
	}
}

func TestLogHeadAndKeysPersist(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	if s, m := v.LogHead(); s != 0 || m != nil {
		t.Fatal("head before set")
	}
	if err := v.SetLogHead(7, make([]byte, 5)); err == nil {
		t.Fatal("short mac accepted")
	}
	k0 := v.LogKey()
	if err := v.Rekey(); err != nil {
		t.Fatal(err)
	}
	k1 := v.LogKey()
	mac := bytes.Repeat([]byte{9}, 32)
	if err := v.SetLogHead(7, mac); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	w := e.open(t, pass)
	if s, m := w.LogHead(); s != 7 || !bytes.Equal(m, mac) {
		t.Fatal("head not persisted")
	}
	ks := w.LogKeys()
	if len(ks) != 2 || !bytes.Equal(ks[0], k0) || !bytes.Equal(ks[1], k1) {
		t.Fatal("log key history not persisted oldest..current")
	}
}
