package teamlog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/wire"
)

// ---- group fixtures ----

func gCreate(st *State, id [16]byte, scope, name string, p key, signers ...key) Entry {
	b := GroupCreate{Header: header(st, p), GroupID: id, Scope: scope, Name: name}
	return mkEntry(KindGroupCreate, b.Marshal(), privs(signers)...)
}

func gDelete(st *State, id [16]byte, p key, signers ...key) Entry {
	b := GroupDelete{Header: header(st, p), GroupID: id}
	return mkEntry(KindGroupDelete, b.Marshal(), privs(signers)...)
}

func gMembers(st *State, id [16]byte, add, remove [][32]byte, p key, signers ...key) Entry {
	b := GroupMembers{Header: header(st, p), GroupID: id, Add: add, Remove: remove}
	return mkEntry(KindGroupMembers, b.Marshal(), privs(signers)...)
}

// kids returns the key ids of ks, sorted (the order GroupMembers needs).
func kids(ks ...key) [][32]byte {
	var out [][32]byte
	for _, k := range ks {
		out = append(out, k.kid())
	}
	sortIDs(out)
	return out
}

func sortIDs(ids [][32]byte) {
	slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
}

func gid(b byte) [16]byte { return [16]byte{0xa0, b} }

// fakeID is a key id no real identity has, for hand-built members.
func fakeID(i int) [32]byte {
	var id [32]byte
	id[0] = 0xfe
	binary.BigEndian.PutUint32(id[1:], uint32(i))
	return id
}

// withFakeMembers returns a clone of st with n hand-built members of scope
// (key ids fakeID(0..n-1)) and their ids, sorted. The group rules read only
// Member.Scopes, so the members need no real keys; this keeps large-group
// fixtures cheap.
func withFakeMembers(st *State, scope string, n int) (*State, [][32]byte) {
	c := st.Clone()
	ids := make([][32]byte, n)
	for i := range n {
		ids[i] = fakeID(i)
		c.Members[ids[i]] = Member{Name: fmt.Sprintf("fake %d", i), Scopes: []string{scope}}
		c.names[fold(fmt.Sprintf("fake %d", i))] = ids[i]
	}
	sortIDs(ids)
	return c, ids
}

// groupWorld: scope "ops" with one scope admin S (ks[2]) and members
// ks[5], ks[6], ks[7] (not admins); scope "eng" with scope admin E (ks[3])
// and member ks[8]. The founders A, B are team admins.
type groupWorld struct {
	w          *world
	st         *State
	A, B, S, E key
	m          []key // m[0..2] in ops, m[3] in eng
}

func newGroupWorld(t testing.TB) *groupWorld {
	t.Helper()
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	ks := keys(t, 9)
	g := &groupWorld{w: w, A: A, B: B, S: ks[2], E: ks[3], m: []key{ks[5], ks[6], ks[7], ks[8]}}
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, g.S, "sa", "ops", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, g.S, "ops", A, A, B))
	st = mustApply(t, st, memberAdd(st, g.E, "ea", "eng", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, g.E, "eng", A, A, B))
	for i, m := range g.m[:3] {
		st = mustApply(t, st, memberAdd(st, m, fmt.Sprintf("op%d", i), "ops", A, A, B))
	}
	st = mustApply(t, st, memberAdd(st, g.m[3], "en", "eng", A, A, B))
	g.st = st
	return g
}

func wantRuleText(t testing.TB, err error, text string) {
	t.Helper()
	wantRule(t, err)
	if !strings.Contains(err.Error(), text) {
		t.Fatalf("error %q does not say %q", err, text)
	}
}

// ---- tests ----

func TestGroupKinds(t *testing.T) {
	for _, c := range []struct {
		k    Kind
		n    uint8
		name string
	}{{KindGroupCreate, 13, "group-create"}, {KindGroupDelete, 14, "group-delete"}, {KindGroupMembers, 15, "group-members"}} {
		if uint8(c.k) != c.n || c.k.String() != c.name || c.k.Domain() != "teamlog/"+c.name {
			t.Fatalf("kind %d: %d %q", c.n, c.k, c.k)
		}
	}
	if MaxGroupBatch != 1024 {
		t.Fatal("MaxGroupBatch")
	}
}

func TestGroupCreate(t *testing.T) {
	g := newGroupWorld(t)
	st := g.st
	id := gid(1)

	// One signature.
	_, err := Apply(st, gCreate(st, id, "ops", "oncall", g.S, g.S))
	wantRule(t, err)
	// A scope admin of another scope.
	_, err = Apply(st, gCreate(st, id, "ops", "oncall", g.A, g.A, g.E))
	wantRule(t, err)
	// Unknown scope, bad names, zero id.
	_, err = Apply(st, gCreate(st, id, "nope", "oncall", g.A, g.A, g.B))
	wantRule(t, err)
	for _, bad := range []string{"", " oncall", "on​call", "on\ncall"} {
		_, err = Apply(st, gCreate(st, id, "ops", bad, g.S, g.S, g.A))
		wantRule(t, err)
	}
	_, err = Apply(st, gCreate(st, [16]byte{}, "ops", "oncall", g.S, g.S, g.A))
	wantRule(t, err)

	// A scope admin plus a team admin.
	st = mustApply(t, st, gCreate(st, id, "ops", "oncall", g.S, g.S, g.A))
	grp, ok := st.Group(id)
	if !ok || grp.ID != id || grp.Scope != "ops" || grp.Name != "oncall" || len(grp.Members) != 0 || grp.Rekey != 0 || grp.Deleted {
		t.Fatalf("group = %+v, %v", grp, ok)
	}
	if got, ok := st.GroupByName("ops", "ONCALL"); !ok || got.ID != id {
		t.Fatal("GroupByName is not case-insensitive")
	}

	// A name equal under fold, and the same id again.
	_, err = Apply(st, gCreate(st, gid(2), "ops", "OnCall", g.S, g.S, g.A))
	wantRuleText(t, err, "oncall")
	_, err = Apply(st, gCreate(st, id, "ops", "other", g.S, g.S, g.A))
	wantRule(t, err)
	_, err = Apply(st, gCreate(st, id, "eng", "other", g.E, g.E, g.A))
	wantRule(t, err)

	// The same name in another scope.
	st = mustApply(t, st, gCreate(st, gid(2), "eng", "oncall", g.E, g.E, g.A))
	if got := st.ScopeGroups("eng"); len(got) != 1 || got[0].ID != gid(2) {
		t.Fatalf("ScopeGroups(eng) = %+v", got)
	}
	if _, ok := st.GroupByName("eng", "oncall"); !ok {
		t.Fatal("eng/oncall")
	}
}

func TestGroupMembers(t *testing.T) {
	g := newGroupWorld(t)
	st := g.st
	id := gid(1)
	st = mustApply(t, st, gCreate(st, id, "ops", "oncall", g.S, g.S, g.A))
	m0, m1, m2, eng := g.m[0], g.m[1], g.m[2], g.m[3]

	// Adds apply, and do not re-key.
	st = mustApply(t, st, gMembers(st, id, kids(m0, m1), nil, g.S, g.S, g.A))
	if !st.InGroup(id, m0.kid()) || !st.InGroup(id, m1.kid()) || st.InGroup(id, m2.kid()) {
		t.Fatal("adds not applied")
	}
	if got := st.GroupMembers(id); !reflect.DeepEqual(got, kids(m0, m1)) {
		t.Fatalf("GroupMembers = %x", got)
	}
	if grp, _ := st.Group(id); grp.Rekey != 0 {
		t.Fatalf("an add re-keyed: %d", grp.Rekey)
	}
	if got := st.GroupsOf(m0.kid()); !reflect.DeepEqual(got, [][16]byte{id}) {
		t.Fatalf("GroupsOf = %x", got)
	}

	// Not a member of the scope: a member of another scope, and an admin
	// role alone (team admin A is in no scope).
	_, err := Apply(st, gMembers(st, id, kids(eng), nil, g.S, g.S, g.A))
	wantRule(t, err)
	_, err = Apply(st, gMembers(st, id, kids(g.A), nil, g.S, g.S, g.A))
	wantRule(t, err)
	// Adding a present key, removing an absent one.
	_, err = Apply(st, gMembers(st, id, kids(m0), nil, g.S, g.S, g.A))
	wantRule(t, err)
	_, err = Apply(st, gMembers(st, id, nil, kids(m2), g.S, g.S, g.A))
	wantRule(t, err)
	// Unsorted, duplicate, overlapping and empty lists.
	rev := kids(m0, m2)
	rev[0], rev[1] = rev[1], rev[0]
	for name, e := range map[string]Entry{
		"unsorted add":    gMembers(st, id, rev, nil, g.S, g.S, g.A),
		"unsorted remove": gMembers(st, id, nil, [][32]byte{kids(m0, m1)[1], kids(m0, m1)[0]}, g.S, g.S, g.A),
		"duplicate add":   gMembers(st, id, [][32]byte{m2.kid(), m2.kid()}, nil, g.S, g.S, g.A),
		"overlap":         gMembers(st, id, kids(m2), kids(m2), g.S, g.S, g.A),
		"empty":           gMembers(st, id, nil, nil, g.S, g.S, g.A),
		"no such group":   gMembers(st, gid(9), kids(m2), nil, g.S, g.S, g.A),
		"one signature":   gMembers(st, id, kids(m2), nil, g.S, g.S),
		"other scope's":   gMembers(st, id, kids(m2), nil, g.E, g.E, g.A),
	} {
		_, err := Apply(st, e)
		if !errors.Is(err, ErrRule) {
			t.Fatalf("%s: want ErrRule, got %v", name, err)
		}
	}

	// An entry with a removal re-keys by exactly 1, even with adds.
	st = mustApply(t, st, gMembers(st, id, kids(m2), kids(m0), g.S, g.S, g.A))
	if grp, _ := st.Group(id); grp.Rekey != 1 || st.InGroup(id, m0.kid()) || !st.InGroup(id, m2.kid()) {
		t.Fatalf("after add+remove: %+v", grp)
	}
	st = mustApply(t, st, gMembers(st, id, nil, kids(m1, m2), g.A, g.A, g.B))
	if grp, _ := st.Group(id); grp.Rekey != 2 || len(grp.Members) != 0 {
		t.Fatalf("after removing two: %+v", grp)
	}
	if st.GroupsOf(m1.kid()) != nil {
		t.Fatal("GroupsOf a removed member")
	}
}

// opsAddWorld: ops with sensitive k = 3 and 4 admins (A, B, S1, S2), a
// group in it, and two plain ops members ks[6], ks[7].
func opsAddWorld(t *testing.T) (w *world, st *State, A, B, S1, S2 key, m []key) {
	t.Helper()
	w, st, ks := opsWorld(t, 2)
	A, B, S1, S2 = w.founders[0], w.founders[1], ks[2], ks[3]
	st = w.setPolicy(t, st, "ops", TierSensitive, 3, 3600, true)
	m = []key{ks[5], ks[6]}
	st = mustApply(t, st, memberAdd(st, m[0], "m0", "ops", A, A, B))
	st = mustApply(t, st, memberAdd(st, m[1], "m1", "ops", A, A, B))
	st = mustApply(t, st, gCreate(st, gid(1), "ops", "oncall", A, A, B))
	return
}

func TestGroupAddNeedsK(t *testing.T) {
	_, st, A, B, S1, _, m := opsAddWorld(t)
	id := gid(1)

	// An add needs k = 3 signatures; 2 are refused with the count in the
	// text.
	add := gMembers(st, id, kids(m[0]), nil, A, A, B)
	_, err := Apply(st, add)
	wantRuleText(t, err, "needs 3")
	if err := CheckProposal(st, KindGroupMembers, add.Body); err != nil {
		t.Fatalf("CheckProposal of an add by an eligible proposer: %v", err)
	}
	st = mustApply(t, st, gMembers(st, id, kids(m[0]), nil, A, A, B, S1))

	// A removal-only entry needs 2.
	rm := gMembers(st, id, nil, kids(m[0]), A, A, B)
	if err := CheckProposal(st, KindGroupMembers, rm.Body); err != nil {
		t.Fatalf("CheckProposal of a removal: %v", err)
	}
	st = mustApply(t, st, rm)
	if grp, _ := st.Group(id); grp.Rekey != 1 || len(grp.Members) != 0 {
		t.Fatalf("after removal: %+v", grp)
	}

	// In a scope with default policies, 2 signatures suffice for an add.
	g := newGroupWorld(t)
	st2 := g.st
	st2 = mustApply(t, st2, gCreate(st2, gid(1), "ops", "oncall", g.S, g.S, g.A))
	st2 = mustApply(t, st2, gMembers(st2, gid(1), kids(g.m[0]), nil, g.S, g.S, g.A))
	if !st2.InGroup(gid(1), g.m[0].kid()) {
		t.Fatal("default-policy add")
	}
}

// TestGroupAddNeedsKStandard: the standard tier's k counts as well.
func TestGroupAddNeedsKStandard(t *testing.T) {
	w, st, ks := opsWorld(t, 2)
	A, B, S1 := w.founders[0], w.founders[1], ks[2]
	st = w.setPolicy(t, st, "ops", TierStandard, 3, 0, false)
	st = mustApply(t, st, memberAdd(st, ks[5], "m0", "ops", A, A, B))
	st = mustApply(t, st, gCreate(st, gid(1), "ops", "oncall", A, A, B))
	_, err := Apply(st, gMembers(st, gid(1), kids(ks[5]), nil, A, A, B))
	wantRuleText(t, err, "needs 3")
	mustApply(t, st, gMembers(st, gid(1), kids(ks[5]), nil, A, A, B, S1))
}

// TestGroupAddOverMaxSigs: a scope whose k is above MaxSigs refuses every
// add (fails closed: an entry cannot carry that many signatures), in
// CheckProposal as in Apply; removals still apply.
func TestGroupAddOverMaxSigs(t *testing.T) {
	_, st, A, B, S1, S2, m := opsAddWorld(t)
	id := gid(1)
	st = mustApply(t, st, gMembers(st, id, kids(m[0]), nil, A, A, B, S1))
	// Hand-built: no team has 18 admins here; groupMembers reads only the
	// policy's k.
	hb := st.Clone()
	hb.Policies[PolicyKey{"ops", TierSensitive}] = Policy{K: MaxSigs + 1, Ceiling: 3600, ReasonRequired: true}
	add := gMembers(hb, id, kids(m[1]), nil, A, A, B, S1, S2)
	_, err := Apply(hb, add)
	wantRuleText(t, err, fmt.Sprintf("needs %d signatures, more than %d", MaxSigs+1, MaxSigs))
	wantRuleText(t, CheckProposal(hb, KindGroupMembers, add.Body), "more than 16")
	mustApply(t, hb, gMembers(hb, id, nil, kids(m[0]), A, A, B))
}

func TestGroupBatchCap(t *testing.T) {
	g := newGroupWorld(t)
	st := mustApply(t, g.st, gCreate(g.st, gid(1), "ops", "big", g.S, g.S, g.A))
	st, ids := withFakeMembers(st, "ops", MaxGroupBatch+1)

	// 1024 keys apply.
	e := gMembers(st, gid(1), ids[:MaxGroupBatch], nil, g.S, g.S, g.A)
	ns := mustApply(t, st, e)
	if len(ns.GroupMembers(gid(1))) != MaxGroupBatch {
		t.Fatal("not all added")
	}

	// The decoder refuses 1025, in one list or across both (encoded by
	// hand: Marshal refuses them).
	var b GroupMembers
	over := rawGroupMembers(header(st, g.S), gid(1), ids, nil)
	if err := b.Unmarshal(over); err == nil {
		t.Fatal("decoder accepted 1025 adds")
	}
	if err := b.Unmarshal(rawGroupMembers(header(st, g.S), gid(1), ids[:1000], ids[1000:])); err == nil {
		t.Fatal("decoder accepted 1025 keys across both lists")
	}
	_, err := Apply(st, mkEntry(KindGroupMembers, over, g.S.id.Sign, g.A.id.Sign))
	wantRule(t, err)

	// Marshal refuses them too, rather than wrapping the U16 count.
	for _, m := range []GroupMembers{{Add: ids}, {Add: ids[:1000], Remove: ids[1000:]}, {Remove: make([][32]byte, 1<<16)}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("Marshal of %d+%d keys did not panic", len(m.Add), len(m.Remove))
				}
			}()
			m.Marshal()
		}()
	}

	// The 1024-key entry with MaxSigs signatures fits a pending entry
	// (proto.MaxPendingEntry = 64 KiB; teamlog does not import proto).
	big := Entry{Kind: KindGroupMembers, Body: e.Body}
	for i := range MaxSigs {
		big.Sigs = append(big.Sigs, wire.Signed{Alg: 1, Signer: [32]byte{byte(i)}, Sig: make([]byte, 64)})
	}
	if n := len(big.Marshal()); n >= 64<<10 {
		t.Fatalf("1024-key entry with %d signatures is %d bytes, not under 64 KiB", MaxSigs, n)
	}
}

func TestMemberRemoveLeavesGroups(t *testing.T) {
	g := newGroupWorld(t)
	st := g.st
	m0, m1 := g.m[0], g.m[1]
	// m0 is also in eng, and in an eng group.
	st = mustApply(t, st, memberAdd(st, m0, "op0", "eng", g.A, g.A, g.B))
	st = mustApply(t, st, gCreate(st, gid(1), "ops", "oncall", g.S, g.S, g.A))
	st = mustApply(t, st, gCreate(st, gid(2), "ops", "dba", g.S, g.S, g.A))
	st = mustApply(t, st, gCreate(st, gid(3), "ops", "other", g.S, g.S, g.A))
	st = mustApply(t, st, gCreate(st, gid(4), "eng", "oncall", g.E, g.E, g.A))
	st = mustApply(t, st, gMembers(st, gid(1), kids(m0, m1), nil, g.S, g.S, g.A))
	st = mustApply(t, st, gMembers(st, gid(2), kids(m0), nil, g.S, g.S, g.A))
	st = mustApply(t, st, gMembers(st, gid(3), kids(m1), nil, g.S, g.S, g.A))
	st = mustApply(t, st, gMembers(st, gid(4), kids(m0), nil, g.E, g.E, g.A))
	if got := st.GroupsOf(m0.kid()); len(got) != 3 {
		t.Fatalf("GroupsOf = %x", got)
	}

	ns := mustApply(t, st, memberRemove(st, m0, "ops", g.S, g.S, g.A))
	for _, c := range []struct {
		id    [16]byte
		in    bool
		rekey uint32
	}{{gid(1), false, 1}, {gid(2), false, 1}, {gid(3), false, 0}, {gid(4), true, 0}} {
		grp, _ := ns.Group(c.id)
		if ns.InGroup(c.id, m0.kid()) != c.in || grp.Rekey != c.rekey {
			t.Fatalf("group %x: in %v rekey %d", c.id, ns.InGroup(c.id, m0.kid()), grp.Rekey)
		}
	}
	if !ns.InGroup(gid(1), m1.kid()) || !ns.InGroup(gid(3), m1.kid()) {
		t.Fatal("another member was taken out")
	}
	// The old state is unchanged (copy on write).
	if !st.InGroup(gid(1), m0.kid()) || !st.InGroup(gid(2), m0.kid()) {
		t.Fatal("Apply changed the old state's groups")
	}
}

func TestGroupScopeRules(t *testing.T) {
	g := newGroupWorld(t)
	A, B := g.A, g.B
	st := g.st
	// "tmp" has no members and no scope admins, so only its group stops
	// its deletion.
	st = mustApply(t, st, scopeCreate(st, "tmp", A, A, B))
	st = mustApply(t, st, gCreate(st, gid(1), "tmp", "oncall", A, A, B))
	_, err := Apply(st, mkEntry(KindScopeDelete, ScopeChange{Header: header(st, A), Scope: "tmp"}.Marshal(), A.id.Sign, B.id.Sign))
	wantRuleText(t, err, "still has groups")

	st = mustApply(t, st, gDelete(st, gid(1), A, A, B))
	if _, ok := st.Group(gid(1)); ok {
		t.Fatal("Group of a deleted group")
	}
	if grp := st.Groups[gid(1)]; !grp.Deleted {
		t.Fatal("no tombstone")
	}
	_, err = Apply(st, gDelete(st, gid(1), A, A, B))
	wantRule(t, err)
	st = mustApply(t, st, mkEntry(KindScopeDelete, ScopeChange{Header: header(st, A), Scope: "tmp"}.Marshal(), A.id.Sign, B.id.Sign))
	st = mustApply(t, st, scopeCreate(st, "tmp", A, A, B))
	if len(st.ScopeGroups("tmp")) != 0 {
		t.Fatal("a re-created scope has groups")
	}
	if _, ok := st.GroupByName("tmp", "oncall"); ok {
		t.Fatal("GroupByName found a tombstone")
	}
	// The tombstoned id can never be used again; its name can.
	_, err = Apply(st, gCreate(st, gid(1), "tmp", "oncall", A, A, B))
	wantRule(t, err)
	st = mustApply(t, st, gCreate(st, gid(2), "tmp", "oncall", A, A, B))

	// A group with members can be deleted; its members are no longer in it.
	st = mustApply(t, st, gCreate(st, gid(3), "ops", "oncall", g.S, g.S, A))
	st = mustApply(t, st, gMembers(st, gid(3), kids(g.m[0]), nil, g.S, g.S, A))
	st = mustApply(t, st, gDelete(st, gid(3), g.S, g.S, A))
	if st.InGroup(gid(3), g.m[0].kid()) || st.GroupMembers(gid(3)) != nil || st.GroupsOf(g.m[0].kid()) != nil {
		t.Fatal("a deleted group still has members")
	}
	// Changing a deleted group's members is refused.
	_, err = Apply(st, gMembers(st, gid(3), kids(g.m[1]), nil, g.S, g.S, A))
	wantRule(t, err)
	// Deleting needs 2 admins of the group's scope.
	_, err = Apply(st, gDelete(st, gid(2), A, A))
	wantRule(t, err)
	_, err = Apply(st, gDelete(st, gid(2), g.S, g.S, A))
	wantRule(t, err)
}

func TestCloneGroupsCopyOnWrite(t *testing.T) {
	g := newGroupWorld(t)
	st := mustApply(t, g.st, gCreate(g.st, gid(1), "ops", "oncall", g.S, g.S, g.A))
	st = mustApply(t, st, gMembers(st, gid(1), kids(g.m[0]), nil, g.S, g.S, g.A))
	before := slices.Collect(maps.Keys(st.Groups[gid(1)].Members))
	old := st.Groups[gid(1)]

	ns := mustApply(t, st, gMembers(st, gid(1), kids(g.m[1]), kids(g.m[0]), g.S, g.S, g.A))
	after := slices.Collect(maps.Keys(st.Groups[gid(1)].Members))
	if !reflect.DeepEqual(before, after) || st.Groups[gid(1)].Rekey != 0 || !reflect.DeepEqual(st.Groups[gid(1)], old) {
		t.Fatal("Apply changed the old state's group")
	}
	if !ns.InGroup(gid(1), g.m[1].kid()) || ns.InGroup(gid(1), g.m[0].kid()) {
		t.Fatal("new state wrong")
	}

	// A clone changed by hand (entries replaced, never shared maps
	// written) leaves the original alone.
	c := st.Clone()
	grp := c.Groups[gid(1)]
	grp.Name = "renamed"
	grp.Members = maps.Clone(grp.Members)
	grp.Members[g.m[2].kid()] = true
	c.Groups[gid(1)] = grp
	c.Groups[gid(2)] = Group{ID: gid(2), Scope: "ops", Name: "x"}
	if st.Groups[gid(1)].Name != "oncall" || st.InGroup(gid(1), g.m[2].kid()) || len(st.Groups) != 1 {
		t.Fatal("changing a clone changed the original")
	}
	// A hand-built state with no map clones to an empty, usable map.
	if (&State{}).Clone().Groups == nil {
		t.Fatal("Clone of a nil Groups map must make one")
	}
}

// TestCloneSharesGroupMaps guards P3-17: Clone shares each group's member
// map, so its cost does not grow with group sizes.
func TestCloneSharesGroupMaps(t *testing.T) {
	g := newGroupWorld(t)
	base := g.st
	big := base.Clone()
	ms := make(map[[32]byte]bool, 10000)
	for i := range 10000 {
		ms[fakeID(i)] = true
	}
	big.Groups[gid(1)] = Group{ID: gid(1), Scope: "ops", Name: "big", Members: ms}

	c := big.Clone()
	if reflect.ValueOf(c.Groups[gid(1)].Members).UnsafePointer() != reflect.ValueOf(ms).UnsafePointer() {
		t.Fatal("Clone copied a group member map")
	}
	without := testing.AllocsPerRun(20, func() { _ = base.Clone() })
	with := testing.AllocsPerRun(20, func() { _ = big.Clone() })
	if with > without+16 {
		t.Fatalf("Clone with a 10 000-member group: %v allocations, %v without", with, without)
	}
}

func TestCheckProposalGroup(t *testing.T) {
	g := newGroupWorld(t)
	st := mustApply(t, g.st, gCreate(g.st, gid(1), "ops", "oncall", g.S, g.S, g.A))
	for _, c := range []struct {
		name string
		kind Kind
		body []byte
		ok   bool
	}{
		{"create by scope admin", KindGroupCreate, GroupCreate{Header: header(st, g.S), GroupID: gid(2), Scope: "ops", Name: "dba"}.Marshal(), true},
		{"create by team admin", KindGroupCreate, GroupCreate{Header: header(st, g.A), GroupID: gid(2), Scope: "ops", Name: "dba"}.Marshal(), true},
		{"create by other scope's admin", KindGroupCreate, GroupCreate{Header: header(st, g.E), GroupID: gid(2), Scope: "ops", Name: "dba"}.Marshal(), false},
		{"create by a plain member", KindGroupCreate, GroupCreate{Header: header(st, g.m[0]), GroupID: gid(2), Scope: "ops", Name: "dba"}.Marshal(), false},
		{"members by scope admin", KindGroupMembers, GroupMembers{Header: header(st, g.S), GroupID: gid(1), Add: kids(g.m[0])}.Marshal(), true},
		{"members by other scope's admin", KindGroupMembers, GroupMembers{Header: header(st, g.E), GroupID: gid(1), Add: kids(g.m[0])}.Marshal(), false},
		{"members by a plain member", KindGroupMembers, GroupMembers{Header: header(st, g.m[0]), GroupID: gid(1), Add: kids(g.m[0])}.Marshal(), false},
		{"delete by scope admin", KindGroupDelete, GroupDelete{Header: header(st, g.S), GroupID: gid(1)}.Marshal(), true},
		{"delete by other scope's admin", KindGroupDelete, GroupDelete{Header: header(st, g.E), GroupID: gid(1)}.Marshal(), false},
	} {
		err := CheckProposal(st, c.kind, c.body)
		if c.ok && err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrRule) {
			t.Fatalf("%s: want ErrRule, got %v", c.name, err)
		}
	}
}

func TestGroupLookups(t *testing.T) {
	g := newGroupWorld(t)
	st := g.st
	st = mustApply(t, st, gCreate(st, gid(3), "ops", "b-team", g.S, g.S, g.A))
	st = mustApply(t, st, gCreate(st, gid(1), "ops", "c-team", g.S, g.S, g.A))
	st = mustApply(t, st, gCreate(st, gid(2), "ops", "a-team", g.S, g.S, g.A))
	st = mustApply(t, st, gCreate(st, gid(4), "ops", "dead", g.S, g.S, g.A))
	for _, id := range [][16]byte{gid(3), gid(1), gid(4)} {
		st = mustApply(t, st, gMembers(st, id, kids(g.m[0]), nil, g.S, g.S, g.A))
	}
	st = mustApply(t, st, gDelete(st, gid(4), g.S, g.S, g.A))

	var names []string
	for _, grp := range st.ScopeGroups("ops") {
		names = append(names, grp.Name)
	}
	if !slices.Equal(names, []string{"a-team", "b-team", "c-team"}) {
		t.Fatalf("ScopeGroups = %v", names)
	}
	if got := st.GroupsOf(g.m[0].kid()); !reflect.DeepEqual(got, [][16]byte{gid(1), gid(3)}) {
		t.Fatalf("GroupsOf = %x", got)
	}
	if st.InGroup(gid(4), g.m[0].kid()) {
		t.Fatal("InGroup of a deleted group")
	}
	if _, ok := st.GroupByName("ops", "dead"); ok {
		t.Fatal("GroupByName of a deleted group")
	}
	if _, ok := st.Group(gid(9)); ok {
		t.Fatal("Group of an unknown id")
	}
}

func TestGroupBodiesRoundTrip(t *testing.T) {
	h := Header{TeamID: testTeam, Seq: 7, Prev: [32]byte{1}, Proposer: [32]byte{2}}
	c := GroupCreate{Header: h, GroupID: gid(1), Scope: "ops", Name: "oncall"}
	var c2 GroupCreate
	if err := c2.Unmarshal(c.Marshal()); err != nil || c2 != c {
		t.Fatalf("create: %v %+v", err, c2)
	}
	d := GroupDelete{Header: h, GroupID: gid(1)}
	var d2 GroupDelete
	if err := d2.Unmarshal(d.Marshal()); err != nil || d2 != d {
		t.Fatalf("delete: %v %+v", err, d2)
	}
	m := GroupMembers{Header: h, GroupID: gid(1), Add: [][32]byte{{1}, {2}}, Remove: [][32]byte{{3}}}
	var m2 GroupMembers
	if err := m2.Unmarshal(m.Marshal()); err != nil || !reflect.DeepEqual(m2, m) {
		t.Fatalf("members: %v %+v", err, m2)
	}
	// Each list strictly ascending in the encoding.
	for _, bad := range []GroupMembers{
		{Header: h, GroupID: gid(1), Add: [][32]byte{{2}, {1}}},
		{Header: h, GroupID: gid(1), Remove: [][32]byte{{1}, {1}}},
	} {
		var x GroupMembers
		if err := x.Unmarshal(bad.Marshal()); err == nil {
			t.Fatalf("decoder accepted %+v", bad)
		}
	}
}

// rawGroupMembers encodes a GroupMembers body without Marshal's length
// check, for decoder tests.
func rawGroupMembers(h Header, id [16]byte, add, remove [][32]byte) []byte {
	return encode(h, func(e *wire.Enc) {
		e.Fixed(id[:])
		encIDs(e, add)
		encIDs(e, remove)
	})
}

// TestGroupRekeyExhausted: a removal that would raise a Rekey to
// MaxUint32 (proto.LatestRekey and NoRekey, M-6) or past it is refused
// (fail closed), by GroupMembers and by MemberRemove; adds still apply.
func TestGroupRekeyExhausted(t *testing.T) {
	g := newGroupWorld(t)
	st := mustApply(t, g.st, gCreate(g.st, gid(1), "ops", "oncall", g.S, g.S, g.A))
	st = mustApply(t, st, gMembers(st, gid(1), kids(g.m[0]), nil, g.S, g.S, g.A))
	// Hand-built: 2^32 removals are not reachable in a test.
	hb := st.Clone()
	grp := hb.Groups[gid(1)]
	for _, top := range []uint32{math.MaxUint32, math.MaxUint32 - 1} {
		grp.Rekey = top
		hb.Groups[gid(1)] = grp
		_, err := Apply(hb, gMembers(hb, gid(1), nil, kids(g.m[0]), g.S, g.S, g.A))
		wantRuleText(t, err, "re-key count exhausted")
		_, err = Apply(hb, memberRemove(hb, g.m[0], "ops", g.S, g.S, g.A))
		wantRuleText(t, err, "re-key count exhausted")
		if !hb.InGroup(gid(1), g.m[0].kid()) {
			t.Fatal("a refused entry changed the state")
		}
	}
	// A member not in the exhausted group can still leave the scope, and
	// adds still apply.
	mustApply(t, hb, memberRemove(hb, g.m[1], "ops", g.S, g.S, g.A))
	mustApply(t, hb, gMembers(hb, gid(1), kids(g.m[1]), nil, g.S, g.S, g.A))
	// Two below the maximum still re-keys, to the last usable count.
	grp.Rekey = math.MaxUint32 - 2
	hb.Groups[gid(1)] = grp
	ns := mustApply(t, hb, gMembers(hb, gid(1), nil, kids(g.m[0]), g.S, g.S, g.A))
	if got, _ := ns.Group(gid(1)); got.Rekey != math.MaxUint32-1 {
		t.Fatalf("rekey %d", got.Rekey)
	}
}
