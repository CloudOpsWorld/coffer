package teamlog

import (
	"bytes"
	"encoding/binary"
	"maps"
	"reflect"
	"testing"

	"coffer/internal/team/chain"
)

// headerLen is TeamID[16] ‖ Seq[8] ‖ Prev[32] ‖ Proposer[32].
const headerLen = 16 + 8 + 32 + 32

func FuzzUnmarshalEntry(f *testing.F) {
	w := newWorld(f, 2, 1)
	A, B := w.founders[0], w.founders[1]
	ks := keys(f, 4)
	st := w.start(f)
	prefix := []Entry{w.genesisEntry()}
	for _, mk := range []func(*State) Entry{
		func(s *State) Entry { return scopeCreate(s, "eng", A, A, B) },
		func(s *State) Entry { return memberAdd(s, ks[2], "c", "eng", A, A, B) },
		func(s *State) Entry { return scopeAdminAdd(s, ks[2], "eng", A, A, B) },
		func(s *State) Entry { return gCreate(s, gid(1), "eng", "oncall", A, A, B) },
	} {
		e := mk(st)
		st = mustApply(f, st, e)
		prefix = append(prefix, e)
	}

	f.Add(w.genesisEntry().Marshal())
	for _, e := range []Entry{
		scopeCreate(st, "ops", A, A, B),
		scopeAdminRemove(st, ks[2], "eng", A, A, B),
		teamAdminAdd(st, ks[2], A, A, B),
		teamAdminRemove(st, B, A, A, B),
		memberAdd(st, ks[3], "d", "eng", A, A, B),
		memberRemove(st, ks[2], "eng", A, A, B),
		witnessSet(st, w.genesis.Witnesses, 2, A, A, B),
		mkEntry(KindNodeSet, NodeSet{Header: header(st, A), Nodes: w.genesis.Nodes}.Marshal(), A.id.Sign, B.id.Sign),
		policySet(st, "eng", TierSensitive, 2, 3600, true, A, A, B),
		gCreate(st, gid(2), "eng", "dba", A, A, B),
		gMembers(st, gid(1), kids(ks[2]), nil, A, A, B),
		gDelete(st, gid(1), A, A, B),
	} {
		f.Add(e.Marshal())
	}
	f.Add([]byte{})
	f.Add([]byte{byte(KindNodeSet), 0, 0, 0, 0, 0xff, 0xff})

	before := deepClone(st)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := UnmarshalEntry(b)
		if err != nil {
			return
		}
		if !bytes.Equal(e.Marshal(), b) {
			t.Fatalf("not canonical: %x", b)
		}
		_, _ = Apply(nil, e)
		check(t, st, prefix, e)
		if !reflect.DeepEqual(st, before) {
			t.Fatal("Apply mutated its input")
		}

		// Rewrite the header to match the state and re-sign with both team
		// admins, so the fuzzed body reaches the rule checks.
		if e.Kind == KindGenesis || len(e.Body) < headerLen {
			return
		}
		body := bytes.Clone(e.Body)
		copy(body[0:16], st.TeamID[:])
		binary.BigEndian.PutUint64(body[16:24], st.Seq)
		copy(body[24:56], st.LastHash[:])
		pid := A.kid()
		copy(body[56:88], pid[:])
		check(t, st, prefix, mkEntry(e.Kind, body, A.id.Sign, B.id.Sign))

		if !reflect.DeepEqual(st, before) {
			t.Fatal("Apply mutated its input")
		}
	})
}

// check applies e to st; on success the new state must equal a full replay.
func check(t *testing.T, st *State, prefix []Entry, e Entry) {
	ns, err := Apply(st, e)
	if err != nil {
		return
	}
	got, err := Replay(append(append([]Entry{}, prefix...), e))
	if err != nil {
		t.Fatalf("Apply accepted, Replay refused: %v", err)
	}
	if !reflect.DeepEqual(got, ns) {
		t.Fatal("Apply and Replay disagree")
	}
	if ns.Seq != st.Seq+1 || ns.LastHash != EntryHash(e.Kind, e.Body) {
		t.Fatal("seq/hash not advanced")
	}
	// The accepted entry must round-trip exactly.
	d, err := UnmarshalEntry(e.Marshal())
	if err != nil || !bytes.Equal(d.Marshal(), e.Marshal()) {
		t.Fatalf("accepted entry not canonical: %v", err)
	}
}

func FuzzPolicySetBody(f *testing.F) {
	h := Header{TeamID: testTeam, Seq: 3, Prev: [32]byte{9}, Proposer: [32]byte{7}}
	for _, p := range []PolicySet{
		{Header: h, Scope: "ops", Tier: TierSensitive, K: 2, Ceiling: 3600, ReasonRequired: true},
		{Header: h, Scope: "eng", Tier: TierStandard, K: 1},
		{Header: h, Scope: "", Tier: 0xff, K: 0xff, Ceiling: ^uint64(0)},
	} {
		f.Add(p.Marshal())
	}
	f.Add([]byte{})
	f.Add(make([]byte, headerLen+4))
	f.Fuzz(func(t *testing.T, b []byte) {
		var p PolicySet
		if err := p.Unmarshal(b); err != nil {
			if p != (PolicySet{}) {
				t.Fatal("failed Unmarshal changed its target")
			}
			return
		}
		if !bytes.Equal(p.Marshal(), b) {
			t.Fatalf("not canonical: %x", b)
		}
	})
}

func FuzzGroupBodies(f *testing.F) {
	h := Header{TeamID: testTeam, Seq: 3, Prev: [32]byte{9}, Proposer: [32]byte{7}}
	f.Add(GroupCreate{Header: h, GroupID: gid(1), Scope: "ops", Name: "oncall"}.Marshal())
	f.Add(GroupDelete{Header: h, GroupID: gid(1)}.Marshal())
	f.Add(GroupMembers{Header: h, GroupID: gid(1), Add: [][32]byte{{1}, {2}}, Remove: [][32]byte{{3}}}.Marshal())
	f.Add(GroupMembers{Header: h, GroupID: gid(1), Add: [][32]byte{{2}, {1}}}.Marshal())
	f.Add([]byte{})
	f.Add(make([]byte, headerLen+16+4))
	f.Fuzz(func(t *testing.T, b []byte) {
		var c GroupCreate
		if err := c.Unmarshal(b); err != nil {
			if c != (GroupCreate{}) {
				t.Fatal("failed Unmarshal changed its target")
			}
		} else if !bytes.Equal(c.Marshal(), b) {
			t.Fatalf("create not canonical: %x", b)
		}
		var d GroupDelete
		if err := d.Unmarshal(b); err != nil {
			if d != (GroupDelete{}) {
				t.Fatal("failed Unmarshal changed its target")
			}
		} else if !bytes.Equal(d.Marshal(), b) {
			t.Fatalf("delete not canonical: %x", b)
		}
		var m GroupMembers
		if err := m.Unmarshal(b); err != nil {
			if !reflect.DeepEqual(m, GroupMembers{}) {
				t.Fatal("failed Unmarshal changed its target")
			}
			return
		}
		if !bytes.Equal(m.Marshal(), b) {
			t.Fatalf("members not canonical: %x", b)
		}
		if len(m.Add)+len(m.Remove) > MaxGroupBatch {
			t.Fatalf("decoder accepted %d keys", len(m.Add)+len(m.Remove))
		}
		for _, l := range [][][32]byte{m.Add, m.Remove} {
			for i := 1; i < len(l); i++ {
				if bytes.Compare(l[i-1][:], l[i][:]) >= 0 {
					t.Fatal("decoder accepted a list that is not strictly ascending")
				}
			}
		}
	})
}

// deepClone is Clone plus a copy of every group member map, which Clone
// shares (P3-17): a mutation check against it also sees a write into a
// shared member map.
func deepClone(st *State) *State {
	c := st.Clone()
	for id, g := range c.Groups {
		g.Members = maps.Clone(g.Members)
		c.Groups[id] = g
	}
	return c
}

// FuzzUnmarshalTreeHead: a head that decodes re-encodes to the same bytes,
// and its chain references are strictly ascending and at most
// chain.MaxRefs.
func FuzzUnmarshalTreeHead(f *testing.F) {
	h := TreeHead{TeamID: testTeam, GenesisHash: [32]byte{3}, Size: 7, Root: [32]byte{1}, Time: 99}
	f.Add(h.Marshal())
	h.Chains = refs(3)
	f.Add(h.Marshal())
	f.Add(append(h.Marshal(), 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := UnmarshalTreeHead(b)
		if err != nil {
			return
		}
		if !bytes.Equal(h.Marshal(), b) {
			t.Fatal("re-encoding differs")
		}
		if len(h.Chains) > chain.MaxRefs {
			t.Fatalf("%d refs", len(h.Chains))
		}
		for i := 1; i < len(h.Chains); i++ {
			if bytes.Compare(h.Chains[i-1].Shard[:], h.Chains[i].Shard[:]) >= 0 {
				t.Fatal("refs not strictly ascending")
			}
		}
	})
}
