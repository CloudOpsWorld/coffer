package client

// Final review I-2: a pinned key, a pinned wrap and an older re-wrap whose
// signer is no longer in the verified state are checked against the key
// history (removed members included): a bad signature under a departed
// member's id, and any signer never in the team, are refused.

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// departedChain is rekeyChain (a limited grant, so nothing is cached)
// with m1, who made key 1, wrapped it to m2 and re-wrapped the grant to
// it, then removed from the team: its signatures can be checked only
// against the key history.
func departedChain(t *testing.T) (*team, [16]byte) {
	t.Helper()
	tm, item, _ := rekeyChain(t, 50, nil, false)
	delete(tm.cl, "m1")
	tm.govern("alice", "bob", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: tm.kid("m1"), Scope: "ops"}.Marshal()
	})
	tm.sync("m2")
	if _, ok := tm.cl["m2"].State().Members[tm.kid("m1")]; ok {
		t.Fatal("m1 is still in the team")
	}
	return tm, item
}

// badSig is s with its signature broken.
func badSig(s wire.Signed) wire.Signed {
	s.Sig = append([]byte{}, s.Sig...)
	s.Sig[0] ^= 1
	return s
}

// reSign re-signs a body under the signer of priv.
func reSign(priv ed25519.PrivateKey, domain string, body []byte) wire.Signed {
	return wire.Sign(priv, domain, body)
}

// TestDepartedSignaturesChecked (I-2): with m1 gone from the team, m2's
// use of the grant (through m1's key, wrap and re-wraps at rekey 1) is
// refused when the server serves any of them with a bad signature, or
// rewritten to a signer never in the team, before W is fetched; served
// honestly, it opens, and m2's key job re-wraps it onward.
func TestDepartedSignaturesChecked(t *testing.T) {
	tm, item := departedChain(t)
	_, never, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m1 := tm.ids["m1"].Sign
	neverID := wire.KeyID(never.Public().(ed25519.PublicKey))
	// The honest rekey-1 key record (an admin is served it without a
	// wrap), and the same key claimed by someone never in the team.
	honest := servedKeyRecord(t, tm, "alice", 1)
	hk, err := groupkey.UnmarshalKey(honest.Body)
	if err != nil {
		t.Fatal(err)
	}
	hk.Generator = neverID
	forged := reSign(never, groupkey.DomainKey, hk.Marshal())
	forgedHash := hk.Hash()

	type edit struct {
		key  func(sk, sw wire.Signed) (wire.Signed, wire.Signed) // the key and m2's wrap
		rws  func(rws [][]byte) [][]byte                         // the grant's re-wraps
		want string
	}
	// rehashWrap names the key h in the wrap, re-signed by m1.
	rehashWrap := func(sw wire.Signed, h [32]byte) wire.Signed {
		w, err := groupkey.UnmarshalWrap(sw.Body)
		if err != nil {
			t.Fatal(err)
		}
		w.KeyHash = h
		return reSign(m1, groupkey.DomainWrap, w.Marshal())
	}
	// rewrapAll rewrites each re-wrap with f, signed by priv.
	rewrapAll := func(rws [][]byte, priv ed25519.PrivateKey, f func(*items.Rewrap)) [][]byte {
		var out [][]byte
		for _, b := range rws {
			sr, err := wire.UnmarshalSigned(b)
			if err != nil {
				t.Fatal(err)
			}
			r, err := items.UnmarshalRewrap(sr.Body)
			if err != nil {
				t.Fatal(err)
			}
			f(&r)
			out = append(out, reSign(priv, items.DomainRewrap, r.Marshal()).Marshal())
		}
		return out
	}
	cases := map[string]edit{
		"the key, m1's id with a bad signature": {
			key:  func(sk, sw wire.Signed) (wire.Signed, wire.Signed) { return badSig(sk), sw },
			want: `does not verify as signed by "m1" (unverified)`,
		},
		"m2's wrap, m1's id with a bad signature": {
			key:  func(sk, sw wire.Signed) (wire.Signed, wire.Signed) { return sk, badSig(sw) },
			want: `does not verify as signed by "m1" (unverified)`,
		},
		"the re-wraps, m1's id with a bad signature": {
			rws: func(rws [][]byte) [][]byte {
				var out [][]byte
				for _, b := range rws {
					sr, err := wire.UnmarshalSigned(b)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, badSig(sr).Marshal())
				}
				return out
			},
			want: `does not verify as signed by "m1" (unverified)`,
		},
		// A key made by someone never in the team, with m1's wrap and
		// re-wraps (genuinely signed) naming it: the pin holds, the seed
		// opens; only the generator is wrong.
		"the key, by someone never in the team": {
			key: func(_, sw wire.Signed) (wire.Signed, wire.Signed) { return forged, rehashWrap(sw, forgedHash) },
			rws: func(rws [][]byte) [][]byte {
				return rewrapAll(rws, m1, func(r *items.Rewrap) { r.KeyHash = forgedHash })
			},
			want: "never a member of the team",
		},
		"m2's wrap, by someone never in the team": {
			key: func(sk, sw wire.Signed) (wire.Signed, wire.Signed) {
				w, err := groupkey.UnmarshalWrap(sw.Body)
				if err != nil {
					t.Fatal(err)
				}
				w.Wrapper = neverID
				return sk, reSign(never, groupkey.DomainWrap, w.Marshal())
			},
			want: "never a member of the team",
		},
		"the re-wraps, by someone never in the team": {
			rws: func(rws [][]byte) [][]byte {
				return rewrapAll(rws, never, func(r *items.Rewrap) { r.Rewrapper = neverID })
			},
			want: "never a member of the team",
		},
	}
	tp := tm.tap("m2")
	for name, c := range cases {
		tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
			switch {
			case req == proto.TypeGetGroupKey && typ == proto.Resp(proto.TypeGetGroupKey):
				v, err := proto.UnmarshalGroupKeyView(body)
				if err != nil {
					t.Errorf("%s: key view: %v", name, err)
					return typ, body
				}
				sk, err1 := wire.UnmarshalSigned(v.Key)
				sw, err2 := wire.UnmarshalSigned(v.Wrap)
				if err1 != nil || err2 != nil {
					t.Errorf("%s: key view: %v %v", name, err1, err2)
					return typ, body
				}
				if c.key != nil {
					sk, sw = c.key(sk, sw)
				}
				v.Key, v.Wrap = sk.Marshal(), sw.Marshal()
				return typ, v.Marshal()
			case req == proto.TypeGetGrant && typ == proto.Resp(proto.TypeGetGrant) && c.rws != nil:
				v, err := proto.UnmarshalGrantView(body)
				if err != nil || len(v.Rewraps) == 0 {
					t.Errorf("%s: grant view: %v (%d re-wraps)", name, err, len(v.Rewraps))
					return typ, body
				}
				v.Rewraps = c.rws(v.Rewraps)
				return typ, v.Marshal()
			}
			return typ, body
		})
		fetched := tp.count(proto.TypeFetchW)
		_, err := tm.cl["m2"].Use(ctx(t), item)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: use: %v (want ErrRefused with %q)", name, err, c.want)
		}
		if n := tp.count(proto.TypeFetchW); n != fetched {
			t.Fatalf("%s: W fetched", name)
		}
	}
	// Served honestly: the departed member's key, wrap and re-wraps are
	// accepted on their history-checked signatures (T8-1, T8-3a).
	tp.setEdit(nil)
	tm.use("m2", item, "s3cret")
	r := tm.groupJobs("m2")
	if len(r.Keys) != 1 || r.Keys[0].Rekey != 2 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m2's re-key from the departed m1's key and re-wraps: %+v", r)
	}
}

// servedKeyRecord is the group key record at rekey that the server serves
// name.
func servedKeyRecord(t *testing.T, tm *team, name string, rekey uint32) wire.Signed {
	t.Helper()
	var rec wire.Signed
	err := tm.cl[name].do(ctx(t), func(s *session) error {
		b, err := s.callIO(proto.TypeGetGroupKey, proto.GroupKeyReq{Group: testGroup, Rekey: rekey}.Marshal())
		if err != nil {
			return err
		}
		v, err := proto.UnmarshalGroupKeyView(b)
		if err != nil {
			return err
		}
		rec, err = wire.UnmarshalSigned(v.Key)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}
