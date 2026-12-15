package items

import (
	"bytes"
	"testing"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// FuzzSignedObjects feeds hostile bytes to every decoder and verifier of the
// package. The first byte picks the target; the rest is the input. Decoded
// objects must re-encode to exactly the input (one encoding per value), and
// nothing may panic.
func FuzzSignedObjects(f *testing.F) {
	w := newWorld(f)
	bb := w.version(f, 1, TierSensitive, []byte("seed"))
	ver, vs := bb.Version, bb.Signed
	nb, na := now.Unix()-60, now.Unix()+3600
	as := approve(f, bb, w.sa, w.m1.Public(), Approval{NotBefore: nb, NotAfter: na, Uses: 1, Rights: RightsUse, ReasonC: rc("r")})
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
	f.Add(append([]byte{6}, bb.Def.Marshal()...))
	f.Add(append([]byte{7}, bb.Shares[0].Body...))
	f.Add(append([]byte{8}, bb.Shares[0].Marshal()...))
	to, err := DefFor(w.st, ver, VersionHash(vs), 1)
	if err != nil {
		f.Fatal(err)
	}
	subs, err := NewSubShares(ver, bb.Def, recOf(bb, w.sa), to, w.sa, pubsOf(w.ta1, w.ta2, w.sa))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(append([]byte{9}, subs[0].Body...))
	f.Add(append([]byte{10}, subs[0].Marshal()...))
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 {
			return
		}
		b := in[1:]
		def, shares := bb.Def, bb.Shares
		switch in[0] % 11 {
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
				_, _ = AcceptVersion(w.st, s, def, shares, nil, nil, now)
				_, _ = AcceptVersion(w.st, s, def, shares, &ver, []wire.Signed{as}, now)
				_, _ = VerifyStored(testTeam, s, w.sa.Public().Sign)
			}
		case 4:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = ValidGrant(w.st, ver, []wire.Signed{s}, now)
			}
		case 5:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = VerifyRequest(w.st, s)
			}
		case 6:
			if d, err := UnmarshalShareDef(b); err == nil && !bytes.Equal(d.Marshal(), b) {
				t.Fatalf("share def not canonical")
			}
		case 7:
			if r, err := UnmarshalShareRecord(b); err == nil && !bytes.Equal(r.Marshal(), b) {
				t.Fatalf("share record not canonical")
			}
		case 8:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = VerifyShareRecord(testTeam, s, def, w.sa.Public().Sign, kid(w.sa))
				_, _ = AcceptVersion(w.st, vs, def, []wire.Signed{s, shares[1], shares[2]}, nil, nil, now)
			}
		case 9:
			if ss, err := UnmarshalSubShare(b); err == nil && !bytes.Equal(ss.Marshal(), b) {
				t.Fatalf("sub-share not canonical")
			}
		case 10:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				if ss, err := VerifySubShare(testTeam, s, def, to, w.sa.Public().Sign); err == nil {
					for _, id := range []*identity.Identity{w.ta1, w.ta2, w.sa} {
						if kid(id) == ss.Recipient {
							_, _ = DeriveShare(ver, def, to, []SubShare{ss}, id)
						}
					}
				}
			}
		}
	})
}
