package tpm2

import (
	"bytes"
	"strings"
	"testing"
)

func allZero(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }

// Audit D-06: the authValue copies a Session keeps (WithAuth,
// PasswordSession) are wiped when the command is done, and a used
// authorization cannot be sent again (a zeroed authValue would be a
// wrong-auth attempt counting toward the DA lockout).
func TestRunWipesSessionAuth(t *testing.T) {
	secret := []byte("device-auth-value")

	ps := PasswordSession(secret)
	pwCopy := ps.(*passwordSession).auth
	tp := New(&fakeTransport{replies: [][]byte{rcOnly(0x98E)}})
	if _, err := tp.Unseal(0x80000001, ps); err == nil {
		t.Fatal("unseal succeeded")
	}
	if !allZero(pwCopy) {
		t.Fatalf("password session copy not wiped: %q", pwCopy)
	}
	if _, err := tp.Unseal(0x80000001, ps); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("reused password session: %v", err)
	}

	hs := &HMACSession{} // closed: the command fails before sending
	as := hs.WithAuth(secret)
	hCopy := as.(*authSession).auth
	if _, err := tp.Unseal(0x80000001, as); err == nil {
		t.Fatal("unseal succeeded")
	}
	if !allZero(hCopy) {
		t.Fatalf("WithAuth copy not wiped: %q", hCopy)
	}
	if string(secret) != "device-auth-value" {
		t.Fatal("the caller's own buffer was modified")
	}
}

// Audit D-06: the parameters holding userAuth and the sealed secret are
// built in one allocation, so no reallocation leaves a cleartext copy.
func TestCreateParamsSingleAllocation(t *testing.T) {
	auth := bytes.Repeat([]byte{0xA5}, 32)
	data := bytes.Repeat([]byte{0x5A}, 32)
	tmpl := sealedPolicyTemplate(false, nil)
	if n := testing.AllocsPerRun(20, func() { _ = createParams(auth, data, tmpl) }); n != 1 {
		t.Fatalf("createParams: %v allocations, want 1", n)
	}
	got := createParams(auth, data, tmpl)
	var want buf
	var in buf
	in.tpm2b(auth)
	in.tpm2b(data)
	want.tpm2b(in)
	want.tpm2b(tmpl)
	want.u16(0)
	want.u32(0)
	if !bytes.Equal(got, want) {
		t.Fatalf("createParams encoding changed:\n%x\n%x", got, want)
	}
	if len(got) != cap(got) {
		t.Fatalf("len %d cap %d", len(got), cap(got))
	}
}
