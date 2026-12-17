package items

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// TestDeny (P6-11): a deny signed by an admin of its scope (a scope admin
// or a team admin) verifies and round-trips; one by a plain member, an
// admin of another scope, for another team, under another domain, or
// tampered with, does not; the largest fits MaxSignedDeny.
func TestDeny(t *testing.T) {
	w := newWorld(t)
	d := Deny{TeamID: testTeam, RequestID: [16]byte{1}, ItemID: testItem, Scope: testScope, Requester: kid(w.m1)}
	for name, signer := range map[string]*identity.Identity{"scope admin": w.sa, "team admin": w.ta1} {
		s, err := NewDeny(signer, d)
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifyDeny(w.st, s)
		if err != nil || got != d {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
		if !bytes.Equal(got.Marshal(), s.Body) {
			t.Fatal("not canonical")
		}
	}
	for name, signer := range map[string]func() (wire.Signed, error){
		"member":      func() (wire.Signed, error) { return NewDeny(w.m2, d) },
		"other scope": func() (wire.Signed, error) { return NewDeny(w.eng, d) },
	} {
		s, err := signer()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyDeny(w.st, s); !errors.Is(err, ErrNotAdmin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := d
	other.TeamID = [16]byte{0xee}
	s, _ := NewDeny(w.sa, other)
	if _, err := VerifyDeny(w.st, s); err == nil {
		t.Error("a deny of another team verified")
	}
	s, _ = NewDeny(w.sa, d)
	s.Domain = DomainRequest
	if _, err := VerifyDeny(w.st, s); err == nil {
		t.Error("another domain verified")
	}
	s, _ = NewDeny(w.sa, d)
	s.Body = bytes.Clone(s.Body)
	s.Body[16] ^= 1
	if _, err := VerifyDeny(w.st, s); err == nil {
		t.Error("a tampered deny verified")
	}
	if _, err := NewDeny(w.sa, Deny{TeamID: testTeam}); err == nil {
		t.Error("a deny without a scope was signed")
	}
	if _, err := UnmarshalDeny(append(d.Marshal(), 0)); err == nil {
		t.Error("trailing bytes accepted")
	}
	big := d
	big.Scope = strings.Repeat("s", maxScope)
	s, err := NewDeny(w.sa, big)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.Marshal()); n > MaxSignedDeny {
		t.Fatalf("largest deny %d > MaxSignedDeny %d", n, MaxSignedDeny)
	}
}
