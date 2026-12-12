//go:build swtpm && linux

package tpm2

import (
	"bytes"
	"errors"
	"testing"
)

// testNVIndex is an owner-range index next to (never on) CofferNVIndex.
const testNVIndex Handle = 0x01AC0F00

func TestSwtpmSealUnseal(t *testing.T) {
	tp := StartSwtpm(t).TPM()
	srk, srkPub, err := tp.CreatePrimaryECC(RHOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(srk) })
	if srkPub.Type != AlgECC || srkPub.CurveID != ECCNistP256 || len(srkPub.X) != 32 || len(srkPub.Y) != 32 {
		t.Fatalf("SRK public %+v", srkPub)
	}
	// Same template, same seed: same key.
	srk2, srkPub2, err := tp.CreatePrimaryECC(RHOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = tp.FlushContext(srk2)
	if !bytes.Equal(srkPub.Name(), srkPub2.Name()) {
		t.Fatal("CreatePrimary is not deterministic")
	}

	secret, err := tp.GetRandom(32)
	if err != nil || len(secret) != 32 {
		t.Fatalf("GetRandom: %d bytes, %v", len(secret), err)
	}
	auth := []byte("object-auth")
	priv, pub, err := tp.Create(srk, secret, auth, PasswordSession(nil))
	if err != nil {
		t.Fatal(err)
	}
	if pub.Type != AlgKeyedHash || pub.Attributes&objNoDA != 0 {
		t.Fatalf("sealed public %+v (want DA-protected keyedhash)", pub)
	}
	obj, err := tp.Load(srk, priv, pub, PasswordSession(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(obj) })
	got, err := tp.Unseal(obj, PasswordSession(auth))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unsealed data differs")
	}

	// A noDA object with the wrong auth: BAD_AUTH, reported as IsAuthFail,
	// without touching the DA counter.
	priv2, pub2, err := tp.CreateSealed(srk, secret, auth, true, PasswordSession(nil))
	if err != nil {
		t.Fatal(err)
	}
	obj2, err := tp.Load(srk, priv2, pub2, PasswordSession(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.FlushContext(obj2) })
	_, err = tp.Unseal(obj2, PasswordSession([]byte("wrong")))
	var rc *RCError
	if !errors.As(err, &rc) || !rc.IsAuthFail() {
		t.Fatalf("wrong auth: %v", err)
	}
}

func TestSwtpmNVCounter(t *testing.T) {
	tp := StartSwtpm(t).TPM()
	if _, err := tp.NVReadPublic(testNVIndex); !isHandleErr(err) {
		t.Fatalf("fresh index: %v, want TPM_RC_HANDLE", err)
	}
	if err := tp.NVDefineCounter(testNVIndex, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.NVUndefine(testNVIndex, PasswordSession(nil), CounterPublic(testNVIndex)) })
	var rc *RCError
	if err := tp.NVDefineCounter(testNVIndex, nil); !errors.As(err, &rc) || !rc.IsNVDefined() {
		t.Fatalf("second define: %v", err)
	}
	pub, err := tp.NVReadPublic(testNVIndex)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(CounterPublic(testNVIndex)) || pub.Written() {
		t.Fatalf("public %+v", pub)
	}
	if _, err := tp.NVReadCounter(testNVIndex); !errors.As(err, &rc) || !rc.IsNVUninitialized() {
		t.Fatalf("read before first increment: %v", err)
	}
	if err := tp.NVIncrement(testNVIndex); err != nil {
		t.Fatal(err)
	}
	first, err := tp.NVReadCounter(testNVIndex)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.NVIncrement(testNVIndex); err != nil {
		t.Fatal(err)
	}
	second, err := tp.NVReadCounter(testNVIndex)
	if err != nil || second != first+1 {
		t.Fatalf("after second increment: %d (first %d), %v", second, first, err)
	}
	pub, err = tp.NVReadPublic(testNVIndex)
	if err != nil || !pub.Written() || !pub.MatchesTemplate(CounterPublic(testNVIndex)) {
		t.Fatalf("public after increment %+v %v", pub, err)
	}
	if err := tp.NVUndefine(testNVIndex, PasswordSession(nil), CounterPublic(testNVIndex)); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.NVReadPublic(testNVIndex); !isHandleErr(err) {
		t.Fatalf("after undefine: %v", err)
	}
}

func TestNVUndefineRefusesForeignIndex(t *testing.T) {
	tp := StartSwtpm(t).TPM()
	foreign := CounterPublic(testNVIndex)
	foreign.Attributes &^= NVNoDA // same everything but one attribute
	if err := tp.nvDefineSpace(foreign, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.NVUndefine(testNVIndex, PasswordSession(nil), foreign) })
	if err := tp.NVUndefine(testNVIndex, PasswordSession(nil), CounterPublic(testNVIndex)); !errors.Is(err, ErrForeignIndex) {
		t.Fatalf("err = %v, want ErrForeignIndex", err)
	}
	if pub, err := tp.NVReadPublic(testNVIndex); err != nil || !pub.Equal(foreign) {
		t.Fatalf("foreign index disturbed: %+v %v", pub, err)
	}
}

func TestSwtpmGetCapability(t *testing.T) {
	m, err := StartSwtpm(t).TPM().GetCapabilityProperties()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m[0x100]; !ok { // TPM_PT_FAMILY_INDICATOR
		t.Fatalf("no TPM_PT_FAMILY_INDICATOR in %d properties", len(m))
	}
	if _, ok := m[0x200]; !ok { // TPM_PT_PERMANENT
		t.Fatal("no TPM_PT_PERMANENT")
	}
}

func isHandleErr(err error) bool {
	var rc *RCError
	return errors.As(err, &rc) && rc.IsHandle()
}
