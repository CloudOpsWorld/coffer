package items

import (
	"bytes"
	"testing"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// FuzzSignedObjects feeds hostile bytes to every decoder and verifier of the
// package. The first byte picks the target; the rest is the input. Decoded
// objects must re-encode to exactly the input (one encoding per value), and
// nothing may panic.
func FuzzSignedObjects(f *testing.F) {
	gw := newGroupWorld(f)
	w := gw.world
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
	// A group approval and a group request (plan 3).
	gk, _ := newGroupKey(f, w.st, testGroup, w.m1)
	gas := approveGroup(f, bb, w.sa, w.m1, gk)
	grs, err := NewRequest(w.m1, Request{ItemID: testItem, Group: testGroup, Want: time.Hour})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(append([]byte{1}, gas.Body...))
	f.Add(append([]byte{2}, grs.Body...))
	f.Add(append([]byte{4}, gas.Marshal()...))
	f.Add(append([]byte{5}, grs.Marshal()...))
	// A deny (P6-11, F14).
	ds, err := NewDeny(w.sa, Deny{TeamID: testTeam, RequestID: [16]byte{1}, ItemID: testItem, Scope: testScope, Requester: kid(w.m1)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(append([]byte{11}, ds.Body...))
	f.Add(append([]byte{12}, ds.Marshal()...))
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 {
			return
		}
		b := in[1:]
		def, shares := bb.Def, bb.Shares
		switch in[0] % 13 {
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
		case 11:
			if d, err := UnmarshalDeny(b); err == nil && !bytes.Equal(d.Marshal(), b) {
				t.Fatalf("deny not canonical")
			}
		case 12:
			if s, err := wire.UnmarshalSigned(b); err == nil {
				_, _ = VerifyDeny(w.st, s)
			}
		}
	})
}

// FuzzUnmarshalRewrap feeds hostile bytes to the re-wrap decoder (first
// byte even) and to VerifyRewrap and GroupGrantKey (odd). A decoded
// re-wrap must re-encode to exactly the input, and nothing may panic.
func FuzzUnmarshalRewrap(f *testing.F) {
	c := newChain(f)
	for _, s := range c.sr1 {
		f.Add(append([]byte{0}, s.Body...))
		f.Add(append([]byte{1}, s.Marshal()...))
	}
	for _, s := range c.sr2 {
		f.Add(append([]byte{1}, s.Marshal()...))
	}
	f.Add([]byte{0})
	f.Add([]byte{1, 0, 0, 0})

	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) == 0 {
			return
		}
		b := in[1:]
		if in[0]%2 == 0 {
			if r, err := UnmarshalRewrap(b); err == nil && !bytes.Equal(r.Marshal(), b) {
				t.Fatalf("re-wrap not canonical")
			}
			return
		}
		s, err := wire.UnmarshalSigned(b)
		if err != nil {
			return
		}
		for _, step := range []struct {
			st   *teamlog.State
			to   groupkey.Key
			p    *groupkey.Private
			good []Rewrap
		}{{c.st1, c.k1, c.p1m1, c.r1}, {c.st2, c.k2, c.p2m1, c.r2}} {
			r, err := VerifyRewrap(step.st, c.g, step.to, s)
			if err != nil {
				continue
			}
			rs := append([]Rewrap{r}, step.good...)
			for i := range rs {
				if a, err := GroupGrantKey(c.b.Version, c.g, step.p, rs[i:min(i+2, len(rs))]); err == nil {
					secmem.Wipe(a)
				}
			}
		}
	})
}
