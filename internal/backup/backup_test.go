package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/vault"
)

var (
	pass    = []byte("correct horse battery staple")
	newPass = []byte("a different passphrase entirely")
)

type machine struct {
	dir string
	be  *soft.FakeHardware
	ctr hw.Counter
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	dir := t.TempDir()
	return &machine{dir: dir, be: soft.NewFakeHardware(), ctr: soft.NewCounter(dir)}
}

func (m *machine) path(name string) string { return filepath.Join(m.dir, name) }

// sample is a sample item with the value of its Main field.
type sample struct {
	vault.Item
	main   string
	secret []byte
}

func sampleItems() []sample {
	sec := func(n string, k vault.FieldKind) vault.Field {
		return vault.Field{Name: n, Kind: k, Level: vault.LevelSecret}
	}
	return []sample{
		{vault.Item{Name: "github", Type: vault.TypeLogin, Fields: []vault.Field{
			{Name: "username", Kind: vault.KindText, Level: vault.LevelPlain}, sec("password", vault.KindPassword)}},
			"password", []byte("hunter2")},
		{vault.Item{Name: "deploy-key", Type: vault.TypeSSHKey, Policy: vault.Policy{Mode: vault.PolicyGrace, GraceMinutes: 5},
			Fields: []vault.Field{sec("private-key", vault.KindSSHPrivateKey)}},
			"private-key", pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("ssh private key bytes")})},
		{vault.Item{Name: "notes", Type: vault.TypeSecureNote, Tags: []string{"misc"}, Fields: []vault.Field{sec("body", vault.KindMultiline)}},
			"body", []byte("some note")},
	}
}

func (s sample) values() map[string][]byte {
	m := map[string][]byte{s.main: s.secret}
	if _, ok := s.Field("username"); ok {
		m["username"] = []byte("alice")
	}
	return m
}

// putNote adds a secure-note item (body as given; none if body is nil).
func putNote(v *vault.Vault, name string, body []byte) error {
	if body == nil {
		return v.Put(vault.Item{Name: name, Type: vault.TypeSecureNote}, nil)
	}
	return v.Put(vault.Item{Name: name, Type: vault.TypeSecureNote,
		Fields: []vault.Field{{Name: "body", Kind: vault.KindMultiline, Level: vault.LevelSecret}}},
		map[string][]byte{"body": body})
}

// newVault creates a saved vault with sample items on m.
func newVault(t *testing.T, m *machine) (*vault.Vault, *recovery.Key, string) {
	t.Helper()
	p := m.path("vault.coffer")
	v, rk, err := vault.Create(p, pass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { v.Close(); rk.Wipe() })
	for _, it := range sampleItems() {
		if err := v.Put(it.Item, it.values()); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	if err := v.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return v, rk, p
}

func writeBackup(t *testing.T, v *vault.Vault, m *machine) string {
	t.Helper()
	out := m.path("snap.cofferbak")
	if err := Write(v, out); err != nil {
		t.Fatalf("Write: %v", err)
	}
	return out
}

func fingerprint(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:])[:16]
}

func checkItems(t *testing.T, v *vault.Vault) {
	t.Helper()
	want := sampleItems()
	got := v.Items()
	if len(got) != len(want) {
		t.Fatalf("got %d items, want %d", len(got), len(want))
	}
	for _, w := range want {
		it, err := v.Get(w.Name)
		if err != nil {
			t.Fatalf("Get %s: %v", w.Name, err)
		}
		wp := w.Policy
		if wp.Mode == "" {
			wp.Mode = vault.PolicyConfirm
		}
		if it.Type != w.Type || len(it.Tags) != len(w.Tags) || (len(w.Tags) > 0 && !slices.Equal(it.Tags, w.Tags)) ||
			it.Policy != wp || it.Plain("username") != string(w.values()["username"]) {
			t.Fatalf("item %s metadata mismatch: %+v", w.Name, it)
		}
		s, err := v.RevealField(it.ID, w.main)
		if err != nil {
			t.Fatalf("RevealField %s: %v", w.Name, err)
		}
		if !bytes.Equal(s, w.secret) {
			t.Fatalf("secret of %s mismatch", w.Name)
		}
	}
}

// split parses the container independently of the implementation.
func splitT(t *testing.T, b []byte) (manifest, vb, sig []byte) {
	t.Helper()
	const pre = len(magic) + 1
	if len(b) < pre+8+ed25519.SignatureSize || string(b[:len(magic)]) != magic {
		t.Fatal("not a backup container")
	}
	ml := int(binary.BigEndian.Uint32(b[pre:]))
	manifest = b[pre+4 : pre+4+ml]
	vl := int(binary.BigEndian.Uint32(b[pre+4+ml:]))
	vb = b[pre+8+ml : pre+8+ml+vl]
	sig = b[pre+8+ml+vl:]
	return
}

func join(manifest, vb, sig []byte) []byte {
	out := append([]byte(magic), containerVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(manifest)))
	out = append(out, manifest...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(vb)))
	out = append(out, vb...)
	return append(out, sig...)
}

func TestBackupVerifyNoRecoveryKey(t *testing.T) {
	m := newMachine(t)
	v, _, _ := newVault(t, m)
	out := writeBackup(t, v, m)
	if filepath.Ext(out) != Ext {
		t.Fatalf("extension %q", Ext)
	}

	man, err := Verify(out, nil)
	if err != nil {
		t.Fatalf("Verify(nil): %v", err)
	}
	if man.ItemCount != 3 || man.Generation != v.Generation() {
		t.Fatalf("manifest = %+v, want 3 items at generation %d", man, v.Generation())
	}
	if man.Fingerprint != fingerprint(v.BackupSigningPublic()) || len(man.Fingerprint) != 16 {
		t.Fatalf("fingerprint %q", man.Fingerprint)
	}
	if time.Since(man.Created) > time.Minute || man.Created.Location() != time.UTC {
		t.Fatalf("created %v", man.Created)
	}
	if len(man.VaultID) != 32 || len(man.SHA256) != 64 {
		t.Fatalf("manifest ids: %+v", man)
	}

	if _, err := Verify(out, v.BackupSigningPublic()); err != nil {
		t.Fatalf("Verify(expected): %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(out, other); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify(other key) = %v, want ErrSignature", err)
	}
}

func TestBackupTamperedFailsVerify(t *testing.T) {
	m := newMachine(t)
	v, rk, _ := newVault(t, m)
	out := writeBackup(t, v, m)
	orig, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	man, vb, _ := splitT(t, orig)
	vaultStart := len(magic) + 1 + 4 + len(man) + 4
	for _, off := range []int{
		vaultStart + len(vb) - 10, // sealed body
		vaultStart + len(vb)/2,    // somewhere in the vault
		len(magic) + 1 + 4 + 3,    // manifest
		len(orig) - 1,             // signature
	} {
		b := bytes.Clone(orig)
		b[off] ^= 0x01
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(out, nil); !errors.Is(err, ErrSignature) && !errors.Is(err, ErrFormat) {
			t.Fatalf("offset %d: Verify = %v, want signature/format error", off, err)
		}
		if _, err := VerifyDeep(out, rk); err == nil {
			t.Fatalf("offset %d: VerifyDeep accepted tampered backup", off)
		}
	}
	// A body flip specifically is a signature failure.
	b := bytes.Clone(orig)
	b[vaultStart+len(vb)-10] ^= 0x01
	os.WriteFile(out, b, 0o600)
	if _, err := Verify(out, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("body flip: Verify = %v, want ErrSignature", err)
	}
	// Truncated files are format errors.
	for _, n := range []int{0, 5, len(magic) + 3, len(orig) - 1} {
		os.WriteFile(out, orig[:n], 0o600)
		if _, err := Verify(out, nil); !errors.Is(err, ErrFormat) && !errors.Is(err, ErrSignature) {
			t.Fatalf("truncated to %d: Verify = %v", n, err)
		}
	}
}

func TestBackupForgedWithRecomputedHash(t *testing.T) {
	m := newMachine(t)
	v, _, _ := newVault(t, m)
	out := writeBackup(t, v, m)
	orig, _ := os.ReadFile(out)
	man, vb, sig := splitT(t, orig)

	vb = bytes.Clone(vb)
	vb[len(vb)-5] ^= 0xff
	var mm map[string]any
	if err := json.Unmarshal(man, &mm); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(vb)
	mm["sha256"] = hex.EncodeToString(h[:])
	nm, _ := json.Marshal(mm)
	if err := os.WriteFile(out, join(nm, vb, sig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(out, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify = %v, want ErrSignature", err)
	}
	// Recompute the hash with the item_count changed too: still a signature failure.
	mm["item_count"] = 99
	nm, _ = json.Marshal(mm)
	os.WriteFile(out, join(nm, vb, sig), 0o600)
	if _, err := Verify(out, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify = %v, want ErrSignature", err)
	}
}

// An attacker who re-signs with their own key must also swap backup_sign_pub
// in the embedded header. Verify(nil) then reports a different fingerprint,
// and every check that knows the real key fails.
func TestBackupResignedByAttackerShowsDifferentFingerprint(t *testing.T) {
	m := newMachine(t)
	v, rk, _ := newVault(t, m)
	out := writeBackup(t, v, m)
	orig, _ := os.ReadFile(out)
	man, vb, _ := splitT(t, orig)

	apub, apriv, _ := ed25519.GenerateKey(rand.Reader)
	real := v.BackupSigningPublic()
	if !bytes.Contains(vb, mustJSON(t, []byte(real))) {
		t.Fatal("backup_sign_pub not found in header")
	}
	nvb := bytes.Replace(vb, mustJSON(t, []byte(real)), mustJSON(t, []byte(apub)), 1)
	var mm map[string]any
	json.Unmarshal(man, &mm)
	h := sha256.Sum256(nvb)
	mm["sha256"] = hex.EncodeToString(h[:])
	nm, _ := json.Marshal(mm)
	unsigned := join(nm, nvb, nil)
	os.WriteFile(out, append(unsigned, ed25519.Sign(apriv, unsigned)...), 0o600)

	got, err := Verify(out, nil)
	if err != nil {
		t.Fatalf("Verify(nil) of self-consistent forgery: %v", err)
	}
	if got.Fingerprint == fingerprint(real) || got.Fingerprint != fingerprint(apub) {
		t.Fatalf("fingerprint %q should be the attacker's", got.Fingerprint)
	}
	if _, err := Verify(out, real); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify(real) = %v, want ErrSignature", err)
	}
	if _, err := VerifyDeep(out, rk); err == nil {
		t.Fatal("VerifyDeep accepted forgery")
	}
	m2 := newMachine(t)
	if _, _, err := Restore(out, rk, m2.path("v.coffer"), newPass, m2.be, m2.ctr); err == nil {
		t.Fatal("Restore accepted forgery")
	}
}

func mustJSON(t *testing.T, b []byte) []byte {
	t.Helper()
	j, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestVerifyDeep(t *testing.T) {
	m := newMachine(t)
	v, rk, _ := newVault(t, m)
	out := writeBackup(t, v, m)
	before, _ := m.ctr.Read()

	man, err := VerifyDeep(out, rk)
	if err != nil {
		t.Fatalf("VerifyDeep: %v", err)
	}
	if man.ItemCount != 3 || man.Generation != v.Generation() {
		t.Fatalf("manifest %+v", man)
	}
	after, _ := m.ctr.Read()
	if after != before {
		t.Fatalf("VerifyDeep moved the counter %d -> %d", before, after)
	}
	wrong, _ := recovery.Generate()
	defer wrong.Wipe()
	if _, err := VerifyDeep(out, wrong); err == nil {
		t.Fatal("VerifyDeep with wrong recovery key succeeded")
	}
}

func mustInspect(t *testing.T, path string) vault.FileInfo {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := vault.InspectFile(b)
	if err != nil {
		t.Fatalf("InspectFile: %v", err)
	}
	return fi
}

func TestRestoreOnNewMachine(t *testing.T) {
	old := newMachine(t)
	v, rk, _ := newVault(t, old)
	out := writeBackup(t, v, old)
	gen := v.Generation()

	m := newMachine(t) // fresh hardware, fresh counter
	dest := m.path("vault.coffer")
	r, man, err := Restore(out, rk, dest, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if man.Generation != gen || man.ItemCount != 3 {
		t.Fatalf("returned manifest %+v", man)
	}
	checkItems(t, r)
	if r.Generation() != gen+1 {
		t.Fatalf("restored generation %d, want %d", r.Generation(), gen+1)
	}
	// R20: the fresh machine counter takes one step (0 -> 1), whatever
	// the backup's generation or header counter.
	if c, _ := m.ctr.Read(); c != 1 {
		t.Fatalf("counter %d, want 1", c)
	}
	if fi := mustInspect(t, dest); !slices.Equal(fi.SlotTypes, []string{"device", "recovery"}) {
		t.Fatalf("restored slots %v", fi.SlotTypes)
	}
	r.Close()

	// Normal open with the new passphrase and backend works after Close.
	o, err := vault.Open(dest, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("Open restored: %v", err)
	}
	checkItems(t, o)
	if err := o.Save(); err != nil {
		t.Fatalf("Save restored: %v", err)
	}
	o.Close()
	if _, err := vault.Open(dest, pass, m.be, m.ctr); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Fatalf("old passphrase: %v", err)
	}
	// The recovery slot still works with the same recovery key.
	rv, err := vault.OpenWithRecovery(dest, rk, m.ctr)
	if err != nil {
		t.Fatalf("OpenWithRecovery restored: %v", err)
	}
	checkItems(t, rv)
	rv.Close()
}

func TestRestoreWrongRecoveryKey(t *testing.T) {
	old := newMachine(t)
	v, _, _ := newVault(t, old)
	out := writeBackup(t, v, old)

	wrong, _ := recovery.Generate()
	defer wrong.Wipe()
	m := newMachine(t)
	dest := m.path("vault.coffer")
	if _, _, err := Restore(out, wrong, dest, newPass, m.be, m.ctr); err == nil {
		t.Fatal("Restore with wrong recovery key succeeded")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dest exists after failed restore: %v", err)
	}
	if slices.Contains(m.be.Calls(), "Enroll") {
		t.Fatalf("device enrolled on failed restore: %v", m.be.Calls())
	}
}

func TestRestoreRefusesExistingDest(t *testing.T) {
	old := newMachine(t)
	v, rk, _ := newVault(t, old)
	out := writeBackup(t, v, old)

	m := newMachine(t)
	dest := m.path("vault.coffer")
	if err := os.WriteFile(dest, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Restore(out, rk, dest, newPass, m.be, m.ctr); !errors.Is(err, ErrExists) {
		t.Fatalf("Restore over existing = %v, want ErrExists", err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "precious" {
		t.Fatal("existing dest modified")
	}
	r, _, err := RestoreForce(out, rk, dest, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("RestoreForce: %v", err)
	}
	checkItems(t, r)
	r.Close()
	o, err := vault.Open(dest, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("Open after RestoreForce: %v", err)
	}
	o.Close()
}

func TestBackupHasNoDeviceSlot(t *testing.T) {
	m := newMachine(t)
	v, _, p := newVault(t, m)
	if fi := mustInspect(t, p); !slices.Contains(fi.SlotTypes, "device") {
		t.Fatalf("source vault slots %v", fi.SlotTypes)
	}
	out := writeBackup(t, v, m)
	b, _ := os.ReadFile(out)
	_, vb, _ := splitT(t, b)
	fi, err := vault.InspectFile(vb)
	if err != nil {
		t.Fatalf("InspectFile(embedded): %v", err)
	}
	if !slices.Equal(fi.SlotTypes, []string{"recovery"}) {
		t.Fatalf("embedded slots %v, want [recovery]", fi.SlotTypes)
	}
	if bytes.Contains(vb, []byte(`"device"`)) || bytes.Contains(vb, []byte(m.be.Name())) {
		t.Fatal("embedded vault mentions the device slot")
	}
	if !bytes.Equal(fi.BackupSignPub, v.BackupSigningPublic()) {
		t.Fatal("embedded backup_sign_pub mismatch")
	}
	// Exporting must not disturb the live vault: it still saves and reopens.
	if err := v.Save(); err != nil {
		t.Fatalf("Save after backup: %v", err)
	}
	if fi := mustInspect(t, p); !slices.Contains(fi.SlotTypes, "device") {
		t.Fatalf("live vault lost its device slot: %v", fi.SlotTypes)
	}
	o, err := vault.Open(p, pass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("reopen after backup: %v", err)
	}
	o.Close()
}

// Restoring an older backup on the same machine (R14): RestoreForce over the
// original path. The counter is ahead of the backup's generation; the
// restored vault holds the backup's (older) content at a generation above
// the counter, the old device key is deleted, and normal Open works.
func TestRestoreOlderBackupOnSameMachine(t *testing.T) {
	m := newMachine(t)
	v, rk, p := newVault(t, m)
	out := writeBackup(t, v, m)
	backupGen := v.Generation()
	// Change content after the backup.
	if err := v.Put(vault.Item{Name: "added-later", Type: vault.TypeAPIToken,
		Fields: []vault.Field{{Name: "token", Kind: vault.KindPassword, Level: vault.LevelSecret}}}, map[string][]byte{"token": []byte("new")}); err != nil {
		t.Fatal(err)
	}
	notes, _ := v.Get("notes")
	if err := v.Delete(notes.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
	}
	ctrBefore, _ := m.ctr.Read()
	if fc := mustInspectCounter(t, p); fc != ctrBefore {
		t.Fatalf("setup: file counter %d, machine counter %d", fc, ctrBefore)
	}
	v.Close()
	nCalls := len(m.be.Calls())

	r, man, err := RestoreForce(out, rk, p, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("RestoreForce: %v", err)
	}
	if man.Generation != backupGen {
		t.Fatalf("manifest generation %d, want %d", man.Generation, backupGen)
	}
	checkItems(t, r) // the backup's content: notes back, added-later gone
	if _, err := r.Get("added-later"); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("post-backup item present after restore: %v", err)
	}
	if r.Generation() != backupGen+1 {
		t.Fatalf("restored generation %d, want %d", r.Generation(), backupGen+1)
	}
	// R20: one step, no jump.
	if c, _ := m.ctr.Read(); c != ctrBefore+1 {
		t.Fatalf("counter %d, want %d", c, ctrBefore+1)
	}
	if !slices.Contains(m.be.Calls()[nCalls:], "Delete") {
		t.Fatalf("old device key of the superseded vault not deleted: %v", m.be.Calls()[nCalls:])
	}
	r.Close()
	o, err := vault.Open(p, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("normal Open after restore: %v", err)
	}
	checkItems(t, o)
	o.Close()
}

// Non-force restore over the machine's existing vault file is refused
// (R20: ErrVaultKnownHere now means "a vault file exists at the
// destination"): nothing is written or enrolled and the original still
// opens. A restore to another path is allowed; it takes the next step of
// the one machine counter, so the original is refused afterwards.
func TestRestoreSameMachineNonForceRefused(t *testing.T) {
	m := newMachine(t)
	v, rk, p := newVault(t, m)
	out := writeBackup(t, v, m)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	nCalls := len(m.be.Calls())
	before, _ := os.ReadFile(p)
	if _, _, err := Restore(out, rk, p, newPass, m.be, m.ctr); !errors.Is(err, ErrVaultKnownHere) || !errors.Is(err, ErrExists) {
		t.Fatalf("Restore = %v, want ErrVaultKnownHere and ErrExists", err)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("refused restore changed the vault file")
	}
	if c := m.be.Calls()[nCalls:]; len(c) != 0 {
		t.Fatalf("backend used on refused restore: %v", c)
	}
	o, err := vault.Open(p, pass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("original no longer opens: %v", err)
	}
	o.Close()

	dest := m.path("elsewhere.coffer")
	r, _, err := Restore(out, rk, dest, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("Restore to another path: %v", err)
	}
	r.Close()
	if _, err := vault.Open(p, pass, m.be, m.ctr); !errors.Is(err, vault.ErrRollback) {
		t.Fatalf("original after a restore elsewhere: %v, want ErrRollback", err)
	}
}

func mustInspectCounter(t *testing.T, path string) uint64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, hb := splitVaultHeader(t, b)
	var h struct{ Counter uint64 }
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	return h.Counter
}

// splitVaultHeader returns the header bytes of a vault file (layout:
// magic, version byte, u32 header length, header).
func splitVaultHeader(t *testing.T, b []byte) ([]byte, []byte) {
	t.Helper()
	const prefix = len("COFFER\x00") + 1
	if len(b) < prefix+4 {
		t.Fatal("short vault file")
	}
	n := int(binary.BigEndian.Uint32(b[prefix : prefix+4]))
	return b[:prefix+4], b[prefix+4 : prefix+4+n]
}

// RestoreForce over a file holding a different vault must not delete that
// vault's device key (its header is not ours to trust).
func TestRestoreForceOverDifferentVaultKeepsItsDeviceKey(t *testing.T) {
	src := newMachine(t)
	v, rk, _ := newVault(t, src)
	out := writeBackup(t, v, src)

	m := newMachine(t)
	other, _, otherPath := newVault(t, m) // a different vault on m
	other.Close()
	nCalls := len(m.be.Calls())
	r, _, err := RestoreForce(out, rk, otherPath, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("RestoreForce: %v", err)
	}
	r.Close()
	if slices.Contains(m.be.Calls()[nCalls:], "Delete") {
		t.Fatalf("device key of an unrelated vault deleted: %v", m.be.Calls()[nCalls:])
	}
}

func TestNormalOpenStillRejectsRollback(t *testing.T) {
	m := newMachine(t)
	v, rk, p := newVault(t, m)
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// A structural change (R20: only these step the counter).
	if err := putNote(v, "later", nil); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.WriteFile(p, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Open(p, pass, m.be, m.ctr); !errors.Is(err, vault.ErrRollback) {
		t.Fatalf("Open = %v, want ErrRollback", err)
	}
	if _, err := vault.OpenWithRecovery(p, rk, m.ctr); !errors.Is(err, vault.ErrRollback) {
		t.Fatalf("OpenWithRecovery = %v, want ErrRollback", err)
	}
}

func TestEmbeddedVaultCopiedOutIsRefused(t *testing.T) {
	m := newMachine(t)
	v, rk, _ := newVault(t, m)
	out := writeBackup(t, v, m)
	// A structural change puts the counter ahead of the backup (R20).
	if err := putNote(v, "later", nil); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	_, vb, _ := splitT(t, b)
	raw := m.path("raw.coffer")
	os.WriteFile(raw, vb, 0o600)
	if _, err := vault.OpenWithRecovery(raw, rk, m.ctr); !errors.Is(err, vault.ErrRollback) {
		t.Fatalf("OpenWithRecovery(raw backup) = %v, want ErrRollback", err)
	}
}

// vault.Restore itself (not only the backup-level checks in front of it)
// refuses a wrong recovery key before enrolling or writing anything, and
// refuses an existing dest.
func TestVaultRestoreDirect(t *testing.T) {
	old := newMachine(t)
	v, rk, _ := newVault(t, old)
	snap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	vb := snap.Data
	wrong, _ := recovery.Generate()
	defer wrong.Wipe()

	m := newMachine(t)
	dest := m.path("vault.coffer")
	if _, err := vault.Restore(vb, wrong, dest, newPass, m.be, m.ctr); !errors.Is(err, vault.ErrNoSlot) {
		t.Fatalf("vault.Restore(wrong key) = %v, want ErrNoSlot", err)
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dest exists after failed restore: %v", err)
	}
	if _, err := os.Lstat(dest + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file created on failed restore: %v", err)
	}
	if slices.Contains(m.be.Calls(), "Enroll") {
		t.Fatalf("device enrolled on failed restore: %v", m.be.Calls())
	}

	os.WriteFile(dest, []byte("precious"), 0o600)
	if _, err := vault.Restore(vb, rk, dest, newPass, m.be, m.ctr); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("vault.Restore over existing = %v, want fs.ErrExist", err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "precious" {
		t.Fatal("existing dest modified")
	}
	if slices.Contains(m.be.Calls(), "Enroll") {
		t.Fatalf("device enrolled on refused restore: %v", m.be.Calls())
	}
	noFiles(t, dest+".lock")
}

// failCounter wraps a counter whose Increment fails.
type failCounter struct{ hw.Counter }

func (failCounter) Increment() (uint64, error) { return 0, errors.New("counter broken") }

// failEnroll is a backend whose Enroll fails.
type failEnroll struct{ *soft.FakeHardware }

func (failEnroll) Enroll([]byte) ([]byte, error) { return nil, errors.New("enroll broken") }

func noFiles(t *testing.T, paths ...string) {
	t.Helper()
	for _, f := range paths {
		if _, err := os.Lstat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind: %v", f, err)
		}
	}
}

func TestRestoreAdvanceFailureLeavesNothing(t *testing.T) {
	src := newMachine(t)
	v, rk, _ := newVault(t, src)
	out := writeBackup(t, v, src)

	m := newMachine(t)
	dest := m.path("vault.coffer")
	if _, _, err := Restore(out, rk, dest, newPass, m.be, failCounter{m.ctr}); err == nil {
		t.Fatal("Restore with failing counter succeeded")
	}
	noFiles(t, dest, dest+".lock")
	c := m.be.Calls()
	if !slices.Equal(c[:1], []string{"Enroll"}) || c[len(c)-1] != "Delete" {
		t.Fatalf("enrolled key not deleted: %v", c)
	}
}

// Force mode: the old file is already replaced when Advance fails, so the
// complete restored file stays (documented) and opens normally, which
// catches the counter up.
func TestRestoreForceAdvanceFailureKeepsCompleteFile(t *testing.T) {
	m := newMachine(t)
	v, rk, p := newVault(t, m)
	out := writeBackup(t, v, m)
	v.Close()
	nCalls := len(m.be.Calls())
	if _, _, err := RestoreForce(out, rk, p, newPass, m.be, failCounter{m.ctr}); err == nil {
		t.Fatal("RestoreForce with failing counter succeeded")
	}
	if slices.Contains(m.be.Calls()[nCalls:], "Delete") {
		t.Fatalf("keys deleted on failed RestoreForce: %v", m.be.Calls()[nCalls:])
	}
	o, err := vault.Open(p, newPass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("restored file does not open: %v", err)
	}
	checkItems(t, o)
	o.Close()
}

func TestRestoreEnrollFailureLeavesNothing(t *testing.T) {
	src := newMachine(t)
	v, rk, _ := newVault(t, src)
	out := writeBackup(t, v, src)

	m := newMachine(t)
	dest := m.path("vault.coffer")
	if _, _, err := Restore(out, rk, dest, newPass, failEnroll{m.be}, m.ctr); err == nil {
		t.Fatal("Restore with failing enroll succeeded")
	}
	noFiles(t, dest, dest+".lock")
	if c, _ := m.ctr.Read(); c != 0 {
		t.Fatalf("counter advanced to %d", c)
	}
}

func mustInspectBackup(t *testing.T, out string) vault.FileInfo {
	t.Helper()
	b, _ := os.ReadFile(out)
	_, vb, _ := splitT(t, b)
	fi, err := vault.InspectFile(vb)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestWriteRefusesUnsavedChanges(t *testing.T) {
	m := newMachine(t)
	v, _, _ := newVault(t, m)
	if err := putNote(v, "unsaved", []byte("x")); err != nil {
		t.Fatal(err)
	}
	out := m.path("snap" + Ext)
	if err := Write(v, out); !errors.Is(err, vault.ErrUnsaved) {
		t.Fatalf("Write = %v, want ErrUnsaved", err)
	}
	noFiles(t, out)
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if err := Write(v, out); err != nil {
		t.Fatalf("Write after Save: %v", err)
	}
}

func TestWriteRefusesVaultPath(t *testing.T) {
	m := newMachine(t)
	v, _, p := newVault(t, m)
	for _, out := range []string{p, filepath.Join(filepath.Dir(p), ".", filepath.Base(p))} {
		if err := Write(v, out); err == nil {
			t.Fatalf("Write(%s) over the vault succeeded", out)
		}
	}
	o, err := vault.Open(p, pass, m.be, m.ctr)
	if err != nil {
		t.Fatalf("vault damaged: %v", err)
	}
	o.Close()
}

func TestSignBackupOnlySignsContainers(t *testing.T) {
	m := newMachine(t)
	v, _, _ := newVault(t, m)
	if _, err := v.SignBackup([]byte("transfer 1000 EUR")); err == nil {
		t.Fatal("SignBackup signed a non-backup message")
	}
	if _, err := v.SignBackup([]byte(magic + "x")); err != nil {
		t.Fatalf("SignBackup(container prefix): %v", err)
	}
}
