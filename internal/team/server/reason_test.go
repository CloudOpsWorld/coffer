package server

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// grepDir fails if any file under dir holds needle.
func grepDir(t *testing.T, dir string, needle []byte) {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "store.lock" { // the lock file is empty and locked (Windows)
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		if bytes.Contains(b, needle) {
			t.Errorf("%s holds the plaintext reason %q", p, needle)
		}
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("walk %s: %v (%d files)", dir, err, n)
	}
}

func openReasoned(t *testing.T, id *identity.Identity, body []byte, rctx func(wire.Signed) ([]byte, []byte)) (string, error) {
	t.Helper()
	r, err := proto.UnmarshalReasoned(body, proto.MaxBodyPostApproval, 1)
	if err != nil {
		t.Fatal(err)
	}
	s, err := wire.UnmarshalSigned(r.Signed)
	if err != nil {
		t.Fatal(err)
	}
	ctx, c := rctx(s)
	return items.OpenReason(id.Open, kid(id), ctx, c, r.Envelopes)
}

// TestReasonsOpaqueToServer (R40a): the server stores and forwards request
// and approval reasons without being able to read them: no stored file and
// no mail holds the plaintext; each recipient's mail carries only that
// recipient's envelope and opens; a member who is not a recipient cannot.
func TestReasonsOpaqueToServer(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x31}, "ops", items.TierSensitive)
	const reqReason, appReason = "REQ-REASON incident 4711", "APP-REASON on call for 4711"

	r := items.Request{RequestID: [16]byte{1}, ItemID: ver.Version.ItemID, Want: time.Hour}
	envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, reqReason)
	if err != nil {
		t.Fatal(err)
	}
	req, err := items.NewRequest(f.m1, r)
	if err != nil {
		t.Fatal(err)
	}
	f.ok(f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: req.Marshal(), Envelopes: envs}.Marshal())
	reqCtx := func(s wire.Signed) ([]byte, []byte) {
		q, err := items.VerifyRequest(f.s.cur, s)
		if err != nil {
			t.Fatal(err)
		}
		return q.ReasonContext(testTeam), q.ReasonC
	}
	for _, adm := range []*identity.Identity{f.f1, f.f2} {
		ms := f.mailOf(adm, proto.MailRequest)
		if len(ms) != 1 {
			t.Fatalf("%d request mails", len(ms))
		}
		if bytes.Contains(ms[0], []byte(reqReason)) {
			t.Fatal("request mail holds the plaintext reason")
		}
		if got, err := openReasoned(t, adm, ms[0], reqCtx); err != nil || got != reqReason {
			t.Fatalf("admin reads %q, %v", got, err)
		}
		// The mail holds this admin's envelope only: another admin's key
		// does not open it.
		other := f.f2
		if adm == f.f2 {
			other = f.f1
		}
		if _, err := openReasoned(t, other, ms[0], reqCtx); !errors.Is(err, items.ErrReasonUnreadable) {
			t.Fatalf("another admin opened this admin's mail: %v", err)
		}
	}

	// The approval: the grantee's view of its grant and the stored grant.
	app := items.Approval{RequestID: r.RequestID, NotBefore: f.clk.Now().Add(-time.Minute).Unix(), NotAfter: f.clk.Now().Add(time.Hour).Unix(), Uses: 1, Rights: items.RightsUse}
	aenv, err := items.SealApprovalReason(f.s.cur, ver.Version, kid(f.f2), f.m1.Public(), &app, appReason)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := items.Approve(ver.Version, ver.Def, recFor(ver, f.f2), f.f2, f.m1.Public(), app)
	if err != nil {
		t.Fatal(err)
	}
	f.ok(f.sess(f.f2), proto.TypePostApproval, proto.Reasoned{Signed: sa.Marshal(), Envelopes: aenv}.Marshal())
	appCtx := func(s wire.Signed) ([]byte, []byte) {
		a, err := items.UnmarshalApproval(s.Body)
		if err != nil {
			t.Fatal(err)
		}
		return a.ReasonContext(), a.ReasonC
	}
	notes := f.mailOf(f.m1, proto.MailGrant)
	if len(notes) != 1 || !bytes.Equal(notes[0], app.GrantID[:]) {
		t.Fatalf("%d grant notices, or not the grant id", len(notes))
	}
	view, perr := f.getGrant(f.m1, app.GrantID)
	if perr != nil || len(view.Approvals) != 1 {
		t.Fatalf("the grantee's view: %v", perr)
	}
	seen := view.Approvals[0].Marshal()
	if bytes.Contains(seen, []byte(appReason)) {
		t.Fatal("the plaintext reason in the grantee's view")
	}
	if got, err := openReasoned(t, f.m1, seen, appCtx); err != nil || got != appReason {
		t.Fatalf("grantee reads %q, %v", got, err)
	}
	if _, err := openReasoned(t, f.m2, seen, appCtx); !errors.Is(err, items.ErrReasonUnreadable) {
		t.Fatalf("a non-recipient member read the approval reason: %v", err)
	}
	g, err := f.s.st.Grant(app.GrantID)
	if err != nil || len(g.Approvals) != 1 {
		t.Fatal(err)
	}
	d := wire.NewDec(g.Approvals[0].Envelopes, items.MaxEnvelopesSize)
	stored := items.DecodeEnvelopes(d, items.MaxEnvelopes)
	if err := d.Done(); err != nil || len(stored) != len(aenv) {
		t.Fatalf("stored envelopes: %d, %v", len(stored), err)
	}
	a, _ := items.UnmarshalApproval(sa.Body)
	for _, id := range []*identity.Identity{f.m1, f.f1, f.f2} {
		if got, err := items.OpenReason(id.Open, kid(id), a.ReasonContext(), a.ReasonC, stored); err != nil || got != appReason {
			t.Fatalf("recipient reads the stored approval reason %q, %v", got, err)
		}
	}
	if _, err := items.OpenReason(f.m2.Open, kid(f.m2), a.ReasonContext(), a.ReasonC, stored); !errors.Is(err, items.ErrReasonUnreadable) {
		t.Fatalf("a non-recipient member read the stored approval reason: %v", err)
	}

	// Nothing the server keeps on disk holds either reason.
	f.s.tick(f.clk.Add(time.Second))
	grepDir(t, f.dir, []byte(reqReason))
	grepDir(t, f.dir, []byte(appReason))
	grepDir(t, f.dir, []byte("4711"))
}

// TestReasonEnvelopeChecks (R40a): the server refuses more than
// MaxEnvelopes envelopes, a duplicate recipient, a wrong box size, an
// envelope for a non-member, and envelopes without a reason; a request
// whose envelopes are missing is accepted (its reason is unreadable).
func TestReasonEnvelopeChecks(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x32}, "ops", items.TierStandard)
	n := byte(0)
	mk := func(reason string) (wire.Signed, []items.Envelope) {
		n++
		r := items.Request{RequestID: [16]byte{n}, ItemID: ver.Version.ItemID, Want: time.Hour}
		envs, err := items.SealRequestReason(f.s.cur, testTeam, "ops", kid(f.m1), &r, reason)
		if err != nil {
			t.Fatal(err)
		}
		s, err := items.NewRequest(f.m1, r)
		if err != nil {
			t.Fatal(err)
		}
		return s, envs
	}
	post := func(s wire.Signed, envs []items.Envelope) *proto.Error {
		_, perr, _ := call(t, f.s, f.sess(f.m1), proto.TypePostRequest, proto.Reasoned{Signed: s.Marshal(), Envelopes: envs}.Marshal())
		return perr
	}
	box := func(e items.Envelope, to [32]byte) items.Envelope { return items.Envelope{To: to, Box: e.Box} }

	s, envs := mk("r")
	var many []items.Envelope
	for i := range items.MaxEnvelopes + 1 {
		many = append(many, box(envs[0], [32]byte{byte(i), byte(i >> 8), 0xee}))
	}
	cases := map[string]struct {
		s    wire.Signed
		envs []items.Envelope
		code uint16
	}{
		"66 envelopes":       {s, many, proto.CodeMalformed},
		"duplicate":          {s, []items.Envelope{envs[0], envs[0]}, proto.CodeMalformed},
		"short box":          {s, []items.Envelope{{To: envs[0].To, Box: envs[0].Box[1:]}}, proto.CodeMalformed},
		"non-member":         {s, []items.Envelope{box(envs[0], kid(f.m3))}, proto.CodeRefused},
		"envelope no reason": {func() wire.Signed { s, _ := mk(""); return s }(), envs[:1], proto.CodeMalformed},
	}
	for name, c := range cases {
		if perr := post(c.s, c.envs); perr == nil || perr.Code != c.code {
			t.Fatalf("%s: %v, want code %d", name, perr, c.code)
		}
	}
	if perr := post(s, nil); perr != nil {
		t.Fatalf("a request without envelopes: %v", perr)
	}
	if perr := post(mk("a valid reason")); perr != nil {
		t.Fatalf("a valid request: %v", perr)
	}
}
