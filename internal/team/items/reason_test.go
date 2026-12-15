package items

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// TestReasonSealedToRecipients (R40a): a request reason is sealed to the
// scope's admins and the team admins; each opens it, a member who is not a
// recipient cannot, and neither the ciphertext nor the envelopes hold it.
func TestReasonSealedToRecipients(t *testing.T) {
	w := newWorld(t)
	const reason = "deploy hotfix 4711 to prod"
	req := Request{RequestID: [16]byte{7}, ItemID: testItem, Want: time.Hour}
	envs, err := SealRequestReason(w.st, testTeam, testScope, kid(w.m1), &req, reason)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewRequest(w.m1, req)
	if err != nil {
		t.Fatal(err)
	}
	var all wire.Enc
	all.Fixed(s.Marshal())
	EncodeEnvelopes(&all, envs)
	if bytes.Contains(all.Out(), []byte(reason)) || bytes.Contains(all.Out(), []byte("hotfix")) {
		t.Fatal("the plaintext reason is in the signed request or its envelopes")
	}
	got, err := VerifyRequest(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	rctx := got.ReasonContext(testTeam)
	want := []*identity.Identity{w.ta1, w.ta2, w.sa}
	if len(envs) != len(want) {
		t.Fatalf("%d envelopes, want %d (scope admin and team admins)", len(envs), len(want))
	}
	for _, id := range want {
		r, err := OpenReason(id.Open, kid(id), rctx, got.ReasonC, envs)
		if err != nil || r != reason {
			t.Fatalf("recipient reads %q, %v", r, err)
		}
	}
	for _, id := range []*identity.Identity{w.m1, w.m2, w.eng} {
		if r, err := OpenReason(id.Open, kid(id), rctx, got.ReasonC, envs); !errors.Is(err, ErrReasonUnreadable) || r != "" {
			t.Fatalf("non-recipient read %q, %v", r, err)
		}
		// Even holding another recipient's envelope.
		if _, err := OpenReason(id.Open, kid(w.sa), rctx, got.ReasonC, envs); !errors.Is(err, ErrReasonUnreadable) {
			t.Fatalf("non-recipient opened another's envelope: %v", err)
		}
	}
	// The approval side: grantee plus the scope's admins.
	b, err := NewVersion(testTeam, testItem, testScope, 1, TierSensitive, []byte("c"), 1, w.admins(), w.sa)
	if err != nil {
		t.Fatal(err)
	}
	ver := b.Version
	app := Approval{RequestID: [16]byte{2}, NotBefore: 0, NotAfter: 1 << 40, Uses: 1, Rights: RightsUse}
	aenv, err := SealApprovalReason(w.st, ver, kid(w.sa), w.m1.Public(), &app, "incident 42")
	if err != nil {
		t.Fatal(err)
	}
	sa := approve(t, b, w.sa, w.m1.Public(), app)
	a, err := UnmarshalApproval(sa.Body)
	if err != nil {
		t.Fatal(err)
	}
	// The reason was sealed under the grant id Approve derives from the
	// request id.
	if a.GrantID != app.GrantID || a.GrantID != GrantIDFor(testTeam, [16]byte{2}, testItem, kid(w.m1), 1) {
		t.Fatalf("sealed under grant id %x, signed %x", app.GrantID, a.GrantID)
	}
	for _, id := range []*identity.Identity{w.m1, w.sa, w.ta1, w.ta2} {
		if r, err := OpenReason(id.Open, kid(id), a.ReasonContext(), a.ReasonC, aenv); err != nil || r != "incident 42" {
			t.Fatalf("approval recipient reads %q, %v", r, err)
		}
	}
	if _, err := OpenReason(w.m2.Open, kid(w.m2), a.ReasonContext(), a.ReasonC, aenv); !errors.Is(err, ErrReasonUnreadable) {
		t.Fatalf("non-recipient read the approval reason: %v", err)
	}
	// The reason is bound to its context: the same ciphertext and envelope
	// do not open as another request's.
	other := ReasonContext(DomainRequest, testTeam, [16]byte{8}, kid(w.m1), testItem, [32]byte{}, 0)
	if _, err := OpenReason(w.sa.Open, kid(w.sa), other, got.ReasonC, envs); !errors.Is(err, ErrReasonUnreadable) {
		t.Fatalf("reason opened under another request's context: %v", err)
	}
}

// TestReasonSwappedEnvelope (R40a): envelopes are outside the signature. A
// swapped or forged envelope makes the reason unreadable; it never yields
// another reason, and the request still verifies.
func TestReasonSwappedEnvelope(t *testing.T) {
	w := newWorld(t)
	req := Request{RequestID: [16]byte{7}, ItemID: testItem, Want: time.Hour}
	envs, err := SealRequestReason(w.st, testTeam, testScope, kid(w.m1), &req, "the real reason")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewRequest(w.m1, req)
	if err != nil {
		t.Fatal(err)
	}
	// An envelope for sa from another request (another k), same context:
	// what a server could splice in.
	req2 := req
	envs2, err := SealRequestReason(w.st, testTeam, testScope, kid(w.m1), &req2, "a different reason")
	if err != nil {
		t.Fatal(err)
	}
	// A forged envelope: some k sealed to sa under the right info.
	forged, err := identity.SealTo(w.sa.Public().Enc, envelopeInfo(req.ReasonContext(testTeam), kid(w.sa)), make([]byte, keySize))
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]Envelope{
		"swapped": EnvelopeFor(envs2, kid(w.sa)),
		"forged":  {{To: kid(w.sa), Box: forged}},
		"garbage": {{To: kid(w.sa), Box: bytes.Repeat([]byte{1}, EnvelopeBoxSize)}},
		"none":    nil,
	} {
		got, err := VerifyRequest(w.st, s)
		if err != nil {
			t.Fatalf("%s: the request no longer verifies: %v", name, err)
		}
		r, err := OpenReason(w.sa.Open, kid(w.sa), got.ReasonContext(testTeam), got.ReasonC, bad)
		if !errors.Is(err, ErrReasonUnreadable) || r != "" {
			t.Fatalf("%s envelope: read %q, %v; want ErrReasonUnreadable", name, r, err)
		}
	}
	if r, err := OpenReason(w.sa.Open, kid(w.sa), req.ReasonContext(testTeam), req.ReasonC, EnvelopeFor(envs, kid(w.sa))); err != nil || r != "the real reason" {
		t.Fatalf("the real envelope: %q %v", r, err)
	}
}

// TestReasonEnvelopeCaps: the envelope list is capped at MaxEnvelopes,
// each box has the exact size, and recipient ids are unique.
func TestReasonEnvelopeCaps(t *testing.T) {
	mk := func(n int, dup bool, size int) []byte {
		var e wire.Enc
		envs := make([]Envelope, n)
		for i := range envs {
			envs[i].To[0], envs[i].To[1] = byte(i), byte(i>>8)
			if dup && i > 0 {
				envs[i].To = envs[0].To
			}
			envs[i].Box = make([]byte, size)
		}
		EncodeEnvelopes(&e, envs)
		return e.Out()
	}
	dec := func(b []byte) ([]Envelope, error) {
		d := wire.NewDec(b, MaxEnvelopesSize)
		envs := DecodeEnvelopes(d, MaxEnvelopes)
		return envs, d.Done()
	}
	if envs, err := dec(mk(MaxEnvelopes, false, EnvelopeBoxSize)); err != nil || len(envs) != MaxEnvelopes {
		t.Fatalf("MaxEnvelopes envelopes: %d %v", len(envs), err)
	}
	if n := len(mk(MaxEnvelopes, false, EnvelopeBoxSize)); n != MaxEnvelopesSize {
		t.Fatalf("largest list %d bytes, MaxEnvelopesSize %d", n, MaxEnvelopesSize)
	}
	for name, b := range map[string][]byte{
		"66 envelopes":    mk(MaxEnvelopes+1, false, EnvelopeBoxSize),
		"duplicate id":    mk(2, true, EnvelopeBoxSize),
		"short box":       mk(1, false, EnvelopeBoxSize-1),
		"long box":        mk(1, false, EnvelopeBoxSize+1),
		"truncated count": {0, 0, 0},
	} {
		if _, err := dec(b); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// SealReason refuses a blank or invalid reason and more recipients
	// than MaxEnvelopes.
	for _, r := range []string{" ", " x", "a\x00b"} {
		if _, _, err := SealReason(r, nil, nil); err == nil {
			t.Fatalf("reason %q accepted", r)
		}
	}
	var many []identity.Public
	for range MaxEnvelopes + 1 {
		many = append(many, newID(t).Public())
	}
	if _, _, err := SealReason("r", nil, many); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("%d recipients: %v", len(many), err)
	}
	if _, envs, err := SealReason("r", nil, many[:MaxEnvelopes]); err != nil || !slices.IsSortedFunc(envs, func(a, b Envelope) int { return bytes.Compare(a.To[:], b.To[:]) }) {
		t.Fatalf("MaxEnvelopes recipients: %v", err)
	}
}

// TestReasonKeyCommitment (final review I-1): ReasonC commits to its k. A
// signer who builds one ciphertext that GCM opens under two keys cannot
// show two recipients two reasons: the commitment inside the signed
// ReasonC names one k, and a ciphertext opened under any other k is
// refused before GCM runs.
func TestReasonKeyCommitment(t *testing.T) {
	w := newWorld(t)
	req := Request{RequestID: [16]byte{7}, ItemID: testItem, Want: time.Hour}
	req.Requester = kid(w.m1)
	rctx := req.ReasonContext(testTeam)
	k1, k2 := bytes.Repeat([]byte{1}, keySize), bytes.Repeat([]byte{2}, keySize)
	// commit(k1) ‖ GCM under k2: what a GCM multi-key collision gives a
	// dishonest signer (here k2's part opens, as a real collision would).
	ct2, err := seal(k2, []byte("the other reason"), rctx)
	if err != nil {
		t.Fatal(err)
	}
	c := append(reasonCommit(k1, rctx), ct2...)
	env2, err := identity.SealTo(w.sa.Public().Enc, envelopeInfo(rctx, kid(w.sa)), k2)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := OpenReason(w.sa.Open, kid(w.sa), rctx, c, []Envelope{{To: kid(w.sa), Box: env2}}); !errors.Is(err, ErrReasonUnreadable) || r != "" {
		t.Fatalf("a ciphertext opened under a key it does not commit to: %q %v", r, err)
	}
	// The honest form opens; one flipped commitment bit does not.
	good := append(reasonCommit(k2, rctx), ct2...)
	if r, err := OpenReason(w.sa.Open, kid(w.sa), rctx, good, []Envelope{{To: kid(w.sa), Box: env2}}); err != nil || r != "the other reason" {
		t.Fatalf("committed reason: %q %v", r, err)
	}
	good[0] ^= 1
	if _, err := OpenReason(w.sa.Open, kid(w.sa), rctx, good, []Envelope{{To: kid(w.sa), Box: env2}}); !errors.Is(err, ErrReasonUnreadable) {
		t.Fatalf("a changed commitment opened: %v", err)
	}
	// SealReason's output carries the commitment: commit ‖ nonce ‖ ct.
	sealed, _, err := SealReason("why", rctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != commitSize+nonceSize+len("why")+tagSize || !validReasonC(sealed) || validReasonC(sealed[:commitSize+nonceSize+tagSize]) {
		t.Fatalf("ReasonC of %d bytes", len(sealed))
	}
}

// TestReasonContextBindsSignerAndItem (final review I-1): a reason is
// bound to its signer, its item and, for an approval, its grantee and
// version; moved to another request or approval (another signer signing
// the same ReasonC, another grantee, item or version) it does not open.
func TestReasonContextBindsSignerAndItem(t *testing.T) {
	w := newWorld(t)
	req := Request{RequestID: [16]byte{7}, ItemID: testItem, Want: time.Hour}
	envs, err := SealRequestReason(w.st, testTeam, testScope, kid(w.m1), &req, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if req.Requester != kid(w.m1) {
		t.Fatal("SealRequestReason did not set the requester")
	}
	s, err := NewRequest(w.m1, req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyRequest(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := OpenReason(w.sa.Open, kid(w.sa), got.ReasonContext(testTeam), got.ReasonC, envs); err != nil || r != "r1" {
		t.Fatalf("request reason: %q %v", r, err)
	}
	for name, mv := range map[string]func(*Request){
		"requester": func(r *Request) { r.Requester = kid(w.m2) },
		"item":      func(r *Request) { r.ItemID[0] ^= 1 },
	} {
		r := got
		mv(&r)
		if _, err := OpenReason(w.sa.Open, kid(w.sa), r.ReasonContext(testTeam), got.ReasonC, envs); !errors.Is(err, ErrReasonUnreadable) {
			t.Fatalf("request reason moved to another %s opened: %v", name, err)
		}
	}

	b, err := NewVersion(testTeam, testItem, testScope, 1, TierSensitive, []byte("c"), 1, w.admins(), w.sa)
	if err != nil {
		t.Fatal(err)
	}
	ver := b.Version
	app := Approval{RequestID: [16]byte{2}, NotBefore: 0, NotAfter: 1 << 40, Uses: 1, Rights: RightsUse}
	aenv, err := SealApprovalReason(w.st, ver, kid(w.sa), w.m1.Public(), &app, "a1")
	if err != nil {
		t.Fatal(err)
	}
	a, err := UnmarshalApproval(approve(t, b, w.sa, w.m1.Public(), app).Body)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := OpenReason(w.m1.Open, kid(w.m1), a.ReasonContext(), a.ReasonC, aenv); err != nil || r != "a1" {
		t.Fatalf("approval reason: %q %v", r, err)
	}
	for name, mv := range map[string]func(*Approval){
		"approver": func(x *Approval) { x.Approver = kid(w.ta1) },
		"grantee":  func(x *Approval) { x.Grantee = kid(w.m2) },
		"item":     func(x *Approval) { x.ItemID[0] ^= 1 },
		"version":  func(x *Approval) { x.V++ },
		"grant":    func(x *Approval) { x.GrantID[0] ^= 1 },
	} {
		x := a
		mv(&x)
		if _, err := OpenReason(w.m1.Open, kid(w.m1), x.ReasonContext(), a.ReasonC, aenv); !errors.Is(err, ErrReasonUnreadable) {
			t.Fatalf("approval reason moved to another %s opened: %v", name, err)
		}
	}
}
