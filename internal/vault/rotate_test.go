package vault

import (
	"bytes"
	"os"
	"testing"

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
