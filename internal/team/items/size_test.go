package items

import (
	"errors"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/identity"
)

// frameMax mirrors transport.MaxFrame (items links no network code).
const frameMax = 1 << 20

// TestVersionFitsAFrame (R26): the largest version NewVersion builds
// (MaxContent, MaxShares admins, the longest scope), signed, with its def
// and MaxShares share records, plus the PutVersion envelope (W and an edit
// grant id), fits one frame with margin; one byte or one admin more is
// refused with ErrTooLarge.
func TestVersionFitsAFrame(t *testing.T) {
	// Envelope: the length prefixes of the version, def, share count and W,
	// W itself and the edit grant id. Each share record has its own prefix.
	const envelope = 4 + 4 + 4 + 4 + 256 + 16
	total := MaxSignedVersion + MaxShareDef + MaxShares*(4+MaxSignedShare) + envelope
	if total > frameMax-32<<10 {
		t.Fatalf("largest PutVersion %d leaves under 32 KiB of a %d frame", total, frameMax)
	}
	w := newWorld(t)
	admins := make([]identity.Public, 0, MaxShares+1)
	for len(admins) < MaxShares+1 {
		admins = append(admins, newID(t).Public())
	}
	scope := strings.Repeat("s", maxScope)
	big := make([]byte, MaxContent)
	b, err := NewVersion(testTeam, testItem, scope, 1, TierStandard, big, MaxShares-1, admins[:MaxShares], w.sa)
	if err != nil {
		t.Fatal(err)
	}
	s := b.Signed
	if n := len(s.Marshal()); n > MaxSignedVersion {
		t.Fatalf("largest version encodes to %d > MaxSignedVersion %d", n, MaxSignedVersion)
	}
	if _, err := UnmarshalVersion(s.Body); err != nil {
		t.Fatal(err)
	}
	if n := len(b.Def.Marshal()); n > MaxShareDef {
		t.Fatalf("largest def %d > MaxShareDef %d", n, MaxShareDef)
	}
	if _, err := UnmarshalShareDef(b.Def.Marshal()); err != nil {
		t.Fatal(err)
	}
	for _, r := range b.Shares {
		if n := len(r.Marshal()); n > MaxSignedShare {
			t.Fatalf("share record %d > MaxSignedShare %d", n, MaxSignedShare)
		}
	}
	if _, err := NewVersion(testTeam, testItem, "ops", 1, TierStandard, make([]byte, MaxContent+1), 1, admins[:1], w.sa); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("content over MaxContent: %v", err)
	}
	if _, err := NewVersion(testTeam, testItem, "ops", 1, TierStandard, []byte("x"), 1, admins, w.sa); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("more than MaxShares admins: %v", err)
	}
}

// TestLargestRequestAndApproval (final review I-1): a request and an
// approval with the longest reason (its commitment included) and scope
// encode within MaxSignedRequest and MaxSignedApproval.
func TestLargestRequestAndApproval(t *testing.T) {
	w := newWorld(t)
	reason := strings.Repeat("r", maxReason)
	req := Request{RequestID: [16]byte{1}, ItemID: testItem, Want: time.Hour}
	if _, err := SealRequestReason(w.st, testTeam, testScope, kid(w.m1), &req, reason); err != nil {
		t.Fatal(err)
	}
	if len(req.ReasonC) != maxReasonC {
		t.Fatalf("longest ReasonC %d, maxReasonC %d", len(req.ReasonC), maxReasonC)
	}
	sr, err := NewRequest(w.m1, req)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(sr.Marshal()); n > MaxSignedRequest {
		t.Fatalf("largest request %d > MaxSignedRequest %d", n, MaxSignedRequest)
	}
	scope := strings.Repeat("s", maxScope)
	st := w.st.Clone()
	st.Scopes[scope] = map[[32]byte]bool{kid(w.sa): true}
	b, err := NewVersion(testTeam, testItem, scope, 1, TierSensitive, []byte("c"), 1, []identity.Public{w.ta1.Public(), w.ta2.Public(), w.sa.Public()}, w.sa)
	if err != nil {
		t.Fatal(err)
	}
	ver := b.Version
	app := Approval{GrantID: [16]byte{2}, NotBefore: 1, NotAfter: 2, Uses: 1, Rights: RightsEdit}
	if _, err := SealApprovalReason(st, ver, kid(w.sa), w.m1.Public(), &app, reason); err != nil {
		t.Fatal(err)
	}
	sa := approve(t, b, w.sa, w.m1.Public(), app)
	if n := len(sa.Marshal()); n > MaxSignedApproval {
		t.Fatalf("largest approval %d > MaxSignedApproval %d", n, MaxSignedApproval)
	}
	if _, err := UnmarshalApproval(sa.Body); err != nil {
		t.Fatal(err)
	}
}
