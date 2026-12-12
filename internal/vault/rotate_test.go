package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"coffer/internal/hw/soft"
)

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A-01: RotateRecovery rekeys. Whoever holds the old recovery key and a
// backup made before the rotation gets that backup's VDK and log key, and
// neither opens anything written after the rotation.
func TestRotateRecoveryRevokesOldKeyAndBackups(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, oldRK := e.create(t)
	if err := v.Put(Item{Name: "before", Type: TypeToken, Secret: []byte("OLD-SECRET")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	oldSnap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	oldVDK := bytes.Clone(v.vdk)
	newRK, err := v.RotateRecovery()
	if err != nil {
		t.Fatal(err)
	}
	defer newRK.Wipe()
	if bytes.Equal(oldVDK, v.vdk) {
		t.Fatal("RotateRecovery kept the VDK")
	}
	if p := v.PrevLogKey(); p == nil {
		t.Fatal("RotateRecovery did not rotate the log key")
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(Item{Name: "after", Type: TypeToken, Secret: []byte("NEW-SECRET-42")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	newSnap, err := v.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	// The old key still opens the old backup (inherent) ...
	ov, _, err := openExport(oldSnap.Data, oldRK, "", nil)
	if err != nil {
		t.Fatalf("old key, old backup: %v", err)
	}
	defer ov.Close()
	if bytes.Equal(ov.logKey, v.logKey) {
		t.Fatal("the old backup holds the current log key")
	}
	// ... but its VDK opens neither the live file nor a later backup.
	for name, data := range map[string][]byte{"live vault": mustRead(t, e.path), "new backup": newSnap.Data} {
		h, hb, sealed, err := parseFile(data)
		if err != nil {
			t.Fatal(err)
		}
		if w, err := decryptBody("", h, hb, sealed, bytes.Clone(ov.vdk), nil); err == nil {
			w.Close()
			t.Fatalf("%s: the old VDK still decrypts it", name)
		}
	}
	// The old key does not open the new backup; the new key does not open the old one.
	if _, err := CheckBackup(newSnap.Data, oldRK); err == nil {
		t.Fatal("old key opens the post-rotation backup")
	}
	if _, err := CheckBackup(oldSnap.Data, newRK); err == nil {
		t.Fatal("new key opens the pre-rotation backup")
	}
	if cb, err := CheckBackup(newSnap.Data, newRK); err != nil || cb.ItemCount != 2 {
		t.Fatalf("new key, new backup: %+v %v", cb, err)
	}
	// The device slot and every secret survive.
	v.Close()
	w := e.open(t, pass)
	for name, want := range map[string]string{"before": "OLD-SECRET", "after": "NEW-SECRET-42"} {
		it, err := w.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		s, err := w.Reveal(it.ID)
		if err != nil || string(s) != want {
			t.Fatalf("%s: %q %v", name, s, err)
		}
	}
	if keys := w.LogKeys(); len(keys) != 2 {
		t.Fatalf("log keys after rotation: %d, want 2", len(keys))
	}
}

// A-01 (P1): like Rekey, RotateRecovery needs the device KEK; without it it
// fails and changes nothing.
func TestRotateRecoveryNeedsDeviceKEK(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	v.hasKEK = false
	vdk, hdr := bytes.Clone(v.vdk), v.hdr.RecoveryPub
	rk, err := v.RotateRecovery()
	if err == nil {
		rk.Wipe()
		t.Fatal("RotateRecovery without the device KEK succeeded")
	}
	if !bytes.Equal(vdk, v.vdk) || !bytes.Equal(hdr, v.hdr.RecoveryPub) || v.dirty {
		t.Fatal("a failed RotateRecovery changed the vault")
	}
}

// A-03: a vault built only from the victim's public header (its own VDK
// wrapped to the victim's recovery_pub, its own backup-signing key) does
// not open with the victim's recovery key, nor with the bare KEM key.
func TestForgedVaultRefusedByRecoveryKey(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	victim, rk := e.create(t)
	if err := victim.Save(); err != nil {
		t.Fatal(err)
	}
	victimPub := bytes.Clone(victim.hdr.RecoveryPub)
	c := victim.hdr.Counter
	victim.Close()

	adir := t.TempDir()
	a, ark, err := Create(filepath.Join(adir, "a.coffer"), []byte("x"), soft.NewFakeHardware(), soft.NewCounter(adir))
	if err != nil {
		t.Fatal(err)
	}
	defer ark.Wipe()
	if err := a.Put(Item{Name: "planted", Type: TypeToken, Secret: []byte("attacker-known")}); err != nil {
		t.Fatal(err)
	}
	rs, err := newKEMSlot(slotRecovery, a.hdr.VaultID, victimPub, a.vdk, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.hdr.Slots = []slot{rs}
	a.hdr.RecoveryPub = victimPub
	a.ctr = e.ctr
	data, err := a.encodeAt(5, c)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if err := os.WriteFile(e.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if w, err := OpenWithRecovery(e.path, rk, e.ctr); err == nil {
		w.Close()
		t.Fatal("forged vault opened with the victim's recovery key")
	}
	if w, err := OpenWithKEM(e.path, rk.KEM(), e.ctr); err == nil {
		w.Close()
		t.Fatal("forged vault opened with the victim's recovery KEM key")
	}
}

// A-05: item names reach the audit log; they are bounded.
func TestPutBoundsName(t *testing.T) {
	e := newEnv(t, soft.NewNone())
	v, _ := e.create(t)
	long := string(bytes.Repeat([]byte("n"), MaxNameLen+1))
	if err := v.Put(Item{Name: long, Type: TypeToken}); err == nil {
		t.Fatal("Put accepted an over-long name")
	}
	if err := v.Put(Item{Name: long[:MaxNameLen], Type: TypeToken}); err != nil {
		t.Fatal(err)
	}
}

// A-10: a transfer file carries none of this machine's audit-log keys
// (the new machine starts its own log), only a throw-away one.
func TestTransferExportHasNoLogKeys(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, _ := e.create(t)
	if err := v.Rekey(); err != nil { // a retired log key too
		t.Fatal(err)
	}
	tk := transferKey(t)
	if err := v.AddTransferSlot(tk.KEM().Public(), now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	b, err := v.ExportForTransfer()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(e.dir, "transfer.coffer")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWithTransferKey(p, tk.KEM(), e.ctr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	keys := w.LogKeys()
	if len(keys) != 1 {
		t.Fatalf("transfer file carries %d log keys, want 1 (throw-away)", len(keys))
	}
	for _, k := range v.LogKeys() {
		if bytes.Equal(k, keys[0]) {
			t.Fatal("transfer file carries one of this machine's log keys")
		}
	}
	if len(w.Items()) != len(v.Items()) {
		t.Fatal("items lost")
	}
}

// A-11: Create (like every writeNew) makes the new directory entry durable.
func TestWriteNewSyncsDirectory(t *testing.T) {
	var synced []string
	defer func(f func(string) error) { syncDir = f }(syncDir)
	syncDir = func(d string) error { synced = append(synced, d); return nil }
	e := newEnv(t, soft.NewNone())
	e.create(t)
	if len(synced) != 1 || synced[0] != filepath.Dir(e.path) {
		t.Fatalf("directory syncs: %q", synced)
	}
}
