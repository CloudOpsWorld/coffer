package items

import (
	"bytes"
	"testing"
	"time"

	"coffer/internal/team/wire"
)

// FuzzSignedObjects feeds hostile bytes to every decoder and verifier of the
// package. The first byte picks the target; the rest is the input. Decoded
// objects must re-encode to exactly the input (one encoding per value), and
// nothing may panic.
func FuzzSignedObjects(f *testing.F) {
	w := newWorld(f)
	ver := w.version(f, 1, TierSensitive, []byte("seed"))
	vs, err := ver.Sign(w.sa)
	if err != nil {
		f.Fatal(err)
	}
	nb, na := now.Unix()-60, now.Unix()+3600
	as := approve(f, ver, w.sa, w.m1.Public(), Approval{NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse, ReasonC: rc("r")})
	rs, err := NewRequest(w.m1, Request{ItemID: testItem, Want: time.Hour, ReasonC: rc("r")})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(append([]byte{0}, ver.Marshal()...))
	f.Add(append([]byte{1}, as.Body...))
	f.Add(append([]byte{2}, rs.Body...))
	f.Add(append([]byte{3}, vs.Marshal()...))
	f.Add(append([]byte{4}, as.Marshal()...))
	f.Add(append([]byte{5}, rs.Marshal()...))
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 {
			return
		}
		b := in[1:]
		switch in[0] % 6 {
		case 0:
			if v, err := UnmarshalVersion(b); err == nil && !bytes.Equal(v.Marshal(), b) {
				t.Fatalf("version not canonical")
			}
		case 1:
			if a, err := UnmarshalApproval(b); err == nil && !bytes.Equal(a.Marshal(), b) {
				t.Fatalf("approval not canonical")
			}
		case 2:
			if r, err := UnmarshalRequest(b); err == nil && !bytes.Equal(r.Marshal(), b) {
				t.Fatalf("request not canonical")
			}
		case 3:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = AcceptVersion(w.st, s, nil, nil, now, nil)
				_, _ = AcceptVersion(w.st, s, &ver, []wire.Signed{as}, now, nil)
				_, _ = VerifyStored(testTeam, s, w.sa.Public().Sign)
			}
		case 4:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = ValidGrant(w.st, ver, []wire.Signed{s}, now, nil)
			}
		case 5:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = VerifyRequest(w.st, s)
			}
		}
	})
}
