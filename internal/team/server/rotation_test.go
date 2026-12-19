package server

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
)

// Rotation lists (P6-16) and the emergency stop's seam (P6-1).

var (
	webItem = [16]byte{0x3e, 0xb0}
	k1Item  = [16]byte{0x4b, 0x01}
)

// rotateList is id's TypeRotateList answer to q.
func (f *fx) rotateList(id *identity.Identity, q proto.RotateListReq) proto.RotateList {
	f.t.Helper()
	l, err := proto.UnmarshalRotateList(f.ok(f.sess(id), proto.TypeRotateList, q.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

// putV writes version v of item in scope, by author, and returns it.
func (f *fx) putV(item [16]byte, scope string, v uint64, author *identity.Identity) items.Built {
	f.t.Helper()
	b := f.newVersion(item, scope, v, items.TierStandard, []byte("content"), author)
	f.ok(f.sess(author), proto.TypePutVersion, f.putReq(b, nil))
	return b
}

// leave takes id out of every scope it is in, which takes it out of the
// team with the last one (an admin role must be removed first).
func (f *fx) leave(id *identity.Identity) {
	f.t.Helper()
	for _, sc := range f.s.cur.Members[kid(id)].Scopes {
		f.removeMember(id, sc)
	}
	if _, ok := f.s.cur.Members[kid(id)]; ok {
		f.t.Fatal("still a member")
	}
}

// flagRecs is the KindFlag records from index from on, their bodies
// decoded.
func (f *fx) flagRecs(from uint64) [][]chain.Flag {
	f.t.Helper()
	var out [][]chain.Flag
	for _, r := range f.chainRecs(from) {
		if r.Kind != chain.KindFlag {
			continue
		}
		if r.Scope != "" || r.Actor != f.s.nodeID {
			f.t.Fatalf("flag record %+v: want the server's, for the team admins", r)
		}
		d := r.Body
		n := int(d[0])<<24 | int(d[1])<<16 | int(d[2])<<8 | int(d[3])
		d = d[4:]
		var fs []chain.Flag
		for range n {
			l := int(d[0])<<24 | int(d[1])<<16 | int(d[2])<<8 | int(d[3])
			fl, err := chain.UnmarshalFlag(d[4 : 4+l])
			if err != nil {
				f.t.Fatal(err)
			}
			fs, d = append(fs, fl), d[4+l:]
		}
		out = append(out, fs)
	}
	return out
}

// TestRemovalFlagsMember: m2 was released W of db v1 100 days ago and of
// web v2 now. Removing m2 from its only scope (so from the team) flags
// web v2 only (FlagReleased, at the release's time), in the store and in
// one KindFlag record written before the entry; an entry that removes no
// one flags nothing. A former admin removed is flagged
// FlagAdminReleased.
func TestRemovalFlagsMember(t *testing.T) {
	f := settingsFx(t)
	db := f.putItem(dbItem, "ops", items.TierStandard)
	f.putItem(webItem, "ops", items.TierStandard)
	web2 := f.putV(webItem, "ops", 2, f.f1)
	f.release(f.longGrant(db, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	f.clk.Add(100 * 24 * time.Hour)
	f.release(f.longGrant(web2, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	at := f.clk.Now().Unix()
	f.clk.Add(time.Minute)
	from := f.s.ChainLen()
	f.scope("dev") // removes no one
	if fs := f.s.st.Flags(); len(fs) != 0 {
		t.Fatalf("flags after a scope create: %+v", fs)
	}
	logBefore := f.s.st.LogLen()
	f.leave(f.m2)
	want := []chain.Flag{{Item: webItem, V: 2, Scope: "ops", Reason: chain.FlagReleased, Member: kid(f.m2), Time: at}}
	if got := f.s.st.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}
	recs := f.flagRecs(from)
	if len(recs) != 1 || !reflect.DeepEqual(recs[0], want) {
		t.Fatalf("flag records %+v", recs)
	}
	if f.s.st.LogLen() != logBefore+1 {
		t.Fatal("the removal was not appended")
	}
	// m1, an admin of ops, demoted then removed.
	f.s.mu.Lock()
	f.s.noteRot(kid(f.m1), dbItem, 1, "ops", f.clk.Now().Unix(), f.s.cur.Seq) // while an admin of ops
	f.s.mu.Unlock()
	f.scopeAdmin(f.m1, "ops", false)
	f.leave(f.m1)
	var adm []chain.Flag
	for _, fl := range f.s.st.Flags() {
		if fl.Member == kid(f.m1) && fl.Reason == chain.FlagAdminReleased && fl.Item == dbItem {
			adm = append(adm, fl)
		}
	}
	if len(adm) != 1 {
		t.Fatalf("the removed admin's release: %+v", f.s.st.Flags())
	}
}

// TestRemovalFlagsScope: a member removed from one scope (staying in the
// team) is flagged for its releases of that scope only.
func TestRemovalFlagsScope(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.mu.Lock()
	now := f.clk.Now().Unix()
	f.s.noteRot(kid(f.m2), dbItem, 1, "ops", now, 0)
	f.s.noteRot(kid(f.m2), webItem, 1, "eng", now, 0)
	f.s.mu.Unlock()
	f.addMember(f.m2, "m2", "eng")
	f.removeMember(f.m2, "ops")
	want := []chain.Flag{{Item: dbItem, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: kid(f.m2), Time: now}}
	if got := f.s.st.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}
}

// TestRemovalFlagsAdminK1: with k 1, admin m1 writes db (epoch-0 K 1).
// k is raised to 2 and db re-shared; web is written after the raise.
// Demoting and removing m1 flags db's version FlagAdminK1, not web's;
// so does a demotion alone (the key stays a member) of another K = 1
// version.
func TestRemovalFlagsAdminK1(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	db := f.putV(dbItem, "ops", 1, f.m1)
	f.setPolicy("ops", items.TierStandard, 2)
	f.runJob(db)
	f.putV(webItem, "ops", 1, f.f1)
	f.s.mu.Lock()
	if f.s.idx[dbItem].bornK != 1 || f.s.idx[webItem].bornK != 2 {
		f.s.mu.Unlock()
		t.Fatalf("bornK db %d web %d", f.s.idx[dbItem].bornK, f.s.idx[webItem].bornK)
	}
	f.s.mu.Unlock()
	f.scopeAdmin(f.m1, "ops", false)
	f.leave(f.m1)
	want := []chain.Flag{{Item: dbItem, V: 1, Scope: "ops", Reason: chain.FlagAdminK1, Member: kid(f.m1), Time: f.clk.Now().Unix()}}
	if got := f.s.st.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}

	// A demotion: m2 an admin of eng while k is 1 there, then demoted.
	g := newFx(t)
	g.team()
	g.addMember(g.m2, "m2", "eng")
	g.scopeAdmin(g.m2, "eng", true)
	g.putV(k1Item, "eng", 1, g.f1)
	g.scopeAdmin(g.m2, "eng", false)
	want = []chain.Flag{{Item: k1Item, V: 1, Scope: "eng", Reason: chain.FlagAdminK1, Member: kid(g.m2), Time: g.clk.Now().Unix()}}
	if got := g.s.st.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after a demotion: flags %+v, want %+v", got, want)
	}
}

// TestRemovalFlagsGroup: removing m2 from ops/oncall flags the version of
// a complete grant to the group whose window overlaps RotationWindow,
// though m2 never fetched it; a grant that ended 91 days before is not
// flagged; nor is m1, who stays.
func TestRemovalFlagsGroup(t *testing.T) {
	old := groupGrantLife
	defer func() { groupGrantLife = old }()
	f, ver, gk := groupFx(t, 1, true)
	f.groupGrant(ver, f.m1, gk, 0) // gItem v1: ends in an hour
	webV := f.putItem(webItem, "ops", items.TierStandard)
	groupGrantLife = 4 * 24 * time.Hour
	rid := f.postGroupRequest(f.m1, webItem, oncall)
	if perr, _ := f.postGroupApproval(webV, f.f1, f.m1, rid, gk, 0); perr != nil {
		t.Fatal(perr)
	}
	f.clk.Add(time.Hour + 91*24*time.Hour) // gItem's grant ended 91 days ago; web's 87
	f.groupMembers(oncall, nil, []*identity.Identity{f.m2})
	want := []chain.Flag{{Item: webItem, V: 1, Scope: "ops", Reason: chain.FlagGroupGrant, Member: kid(f.m2), Time: f.clk.Now().Unix()}}
	if got := f.s.st.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}
	// Deleting the group: m1 leaves it too.
	f.apply(mkEntry(teamlog.KindGroupDelete, teamlog.GroupDelete{Header: f.header(), GroupID: oncall}.Marshal(), f.f1, f.f2))
	n := 0
	for _, fl := range f.s.st.Flags() {
		if fl.Member == kid(f.m1) && fl.Item == webItem && fl.Reason == chain.FlagGroupGrant {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("after the group's deletion: %+v", f.s.st.Flags())
	}
}

// TestFlagsBeforeAppend: when the flags cannot be stored, the removal is
// refused (CodeInternal) and the log, the flags and the chain are
// unchanged; a refused entry (Apply) stores no flag either.
func TestFlagsBeforeAppend(t *testing.T) {
	f := settingsFx(t)
	db := f.putItem(dbItem, "ops", items.TierStandard)
	f.release(f.longGrant(db, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	logBefore, chainBefore, st := f.s.st.LogLen(), f.s.ChainLen(), f.st
	e := mkEntry(teamlog.KindMemberRemove, teamlog.MemberRemove{Header: f.header(), Key: kid(f.m2), Scope: "ops"}.Marshal(), f.f1, f.f2)
	storeFail = func(op string) bool { return op == "flags" }
	f.refused(f.sess(f.f1), proto.TypeAppendLog, e.Marshal(), proto.CodeInternal)
	storeFail = nil
	if f.s.st.LogLen() != logBefore || f.s.ChainLen() != chainBefore || len(f.s.st.Flags()) != 0 || f.s.cur.Seq != st.Seq {
		t.Fatalf("after a failed flag write: log %d→%d, chain %d→%d, %d flags", logBefore, f.s.st.LogLen(), chainBefore, f.s.ChainLen(),
			len(f.s.st.Flags()))
	}
	// A KindFlag record that fails refuses the entry too.
	storeFail = func(op string) bool { return op == "chain-flag" }
	f.refused(f.sess(f.f1), proto.TypeAppendLog, e.Marshal(), proto.CodeInternal)
	storeFail = nil
	if f.s.st.LogLen() != logBefore {
		t.Fatal("appended though its flag record failed")
	}
	// An entry Apply refuses (signed by f1 only) stores no flag.
	n := len(f.s.st.Flags())
	f.refused(f.sess(f.f1), proto.TypeAppendLog, mkEntry(teamlog.KindMemberRemove, teamlog.MemberRemove{Header: f.header(), Key: kid(f.m2), Scope: "ops"}.Marshal(), f.f1).Marshal(),
		proto.CodeRefused)
	if len(f.s.st.Flags()) != n {
		t.Fatal("a refused entry stored flags")
	}
	f.apply(e)
	if len(f.s.st.Flags()) != 1 {
		t.Fatalf("flags after the removal: %+v", f.s.st.Flags())
	}
}

// TestRotateListResolved: after a new version of db (team edit), its v1
// flag is gone from the default list and listed, Current 2, with All.
func TestRotateListResolved(t *testing.T) {
	f := settingsFx(t)
	db := f.putItem(dbItem, "ops", items.TierStandard)
	f.release(f.longGrant(db, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	f.leave(f.m2)
	l := f.rotateList(f.f1, proto.RotateListReq{})
	if len(l.Flags) != 1 || l.Flags[0].Item != dbItem || l.Flags[0].V != 1 || l.Flags[0].Current != 1 || l.Flags[0].Resolved() || l.More {
		t.Fatalf("before the edit: %+v", l)
	}
	if l := f.rotateList(f.m1, proto.RotateListReq{Scope: "ops"}); len(l.Flags) != 1 {
		t.Fatalf("ops admin: %+v", l)
	}
	f.putV(dbItem, "ops", 2, f.f1)
	if l := f.rotateList(f.f1, proto.RotateListReq{}); len(l.Flags) != 0 {
		t.Fatalf("after the edit: %+v", l)
	}
	l = f.rotateList(f.f1, proto.RotateListReq{All: true})
	if len(l.Flags) != 1 || l.Flags[0].Current != 2 || !l.Flags[0].Resolved() {
		t.Fatalf("with All: %+v", l)
	}
}

// TestRotateListReleased: Released lists the releases of the last
// RotationWindow of the caller's scopes only (a team admin: all), Reason
// 0; a plain member gets an empty list, whatever it asks; pages hold
// proto.MaxRotateList and After continues them.
func TestRotateListReleased(t *testing.T) {
	f := settingsFx(t) // m1 an admin of ops only
	now := f.clk.Now()
	f.s.mu.Lock()
	f.s.noteRot(kid(f.m2), dbItem, 1, "ops", now.Unix(), 0)
	f.s.noteRot(kid(f.m2), webItem, 3, "eng", now.Add(-time.Hour).Unix(), 0)
	f.s.noteRot(kid(f.m2), otherItem, 1, "ops", now.Add(-RotationWindow-time.Second).Unix(), 0) // too old
	f.s.mu.Unlock()
	ops := proto.FlagView{Flag: chain.Flag{Item: dbItem, V: 1, Scope: "ops", Member: kid(f.m2), Time: now.Unix()}}
	eng := proto.FlagView{Flag: chain.Flag{Item: webItem, V: 3, Scope: "eng", Member: kid(f.m2), Time: now.Add(-time.Hour).Unix()}}
	if l := f.rotateList(f.f1, proto.RotateListReq{Released: true}); !reflect.DeepEqual(l.Flags, []proto.FlagView{eng, ops}) || l.More {
		t.Fatalf("team admin: %+v", l)
	}
	if l := f.rotateList(f.m1, proto.RotateListReq{Released: true}); !reflect.DeepEqual(l.Flags, []proto.FlagView{ops}) {
		t.Fatalf("ops admin: %+v", l)
	}
	if l := f.rotateList(f.m1, proto.RotateListReq{Released: true, Scope: "eng"}); len(l.Flags) != 0 {
		t.Fatalf("ops admin asking for eng: %+v", l)
	}
	for _, q := range []proto.RotateListReq{{Released: true}, {Released: true, Scope: "ops"}, {All: true}, {}} {
		if l := f.rotateList(f.m2, q); len(l.Flags) != 0 || l.More {
			t.Fatalf("plain member, %+v: %+v", q, l)
		}
	}
	f.refused(f.sess(f.m1), proto.TypeRotateList, proto.RotateListReq{}.Marshal()[:3], proto.CodeMalformed)
	// Paging.
	f.s.mu.Lock()
	for i := range proto.MaxRotateList + 5 {
		f.s.noteRot(kid(f.m1), [16]byte{0xf0, byte(i >> 8), byte(i)}, 1, "ops", now.Unix(), 0)
	}
	f.s.mu.Unlock()
	p1 := f.rotateList(f.f1, proto.RotateListReq{Released: true})
	p2 := f.rotateList(f.f1, proto.RotateListReq{Released: true, After: &p1.Flags[len(p1.Flags)-1].Flag})
	if len(p1.Flags) != proto.MaxRotateList || !p1.More || len(p2.Flags) != 7 || p2.More {
		t.Fatalf("pages of %d (more %v) and %d (more %v)", len(p1.Flags), p1.More, len(p2.Flags), p2.More)
	}
	if chain.CompareFlags(p1.Flags[len(p1.Flags)-1].Flag, p2.Flags[0].Flag) >= 0 {
		t.Fatal("the second page does not follow the first")
	}
	if l := f.rotateList(f.f1, proto.RotateListReq{Released: true, After: &chain.Flag{Scope: "zz"}}); len(l.Flags) != 0 || l.More {
		t.Fatalf("past the end: %+v", l)
	}
}

// TestEmergencyStopRefusedServer (P6-1): the server refuses kinds 16 and
// 17 everywhere they could enter, leaving nothing behind: appended fully
// signed (the log unchanged), proposed (no pending entry), and in its own
// log at load (it does not start).
func TestEmergencyStopRefusedServer(t *testing.T) {
	f := newFx(t)
	f.team()
	for _, k := range []teamlog.Kind{teamlog.KindEmergencyStop, teamlog.KindEmergencyResume} {
		e := mkEntry(k, teamlog.EmergencyStop{Header: f.header()}.Marshal(), f.f1, f.f2)
		logLen, chainLen := f.s.st.LogLen(), f.s.ChainLen()
		perr := f.refused(f.sess(f.f1), proto.TypeAppendLog, e.Marshal(), proto.CodeRefused)
		if !strings.Contains(perr.Msg, "security keys") {
			t.Fatalf("%s append: %v", k, perr)
		}
		p := mkEntry(k, teamlog.EmergencyStop{Header: f.header()}.Marshal(), f.f1)
		if perr := f.refused(f.sess(f.f1), proto.TypePropose, proto.Blob{Data: p.Marshal()}.Marshal(), proto.CodeRefused); !strings.Contains(perr.Msg, "security keys") {
			t.Fatalf("%s propose: %v", k, perr)
		}
		if f.s.st.LogLen() != logLen || f.s.ChainLen() != chainLen || len(f.pendingList(f.f1).Entries) != 0 || len(f.s.st.Pending()) != 0 {
			t.Fatalf("%s: state left behind", k)
		}
	}
	// A log that holds one does not load.
	e := mkEntry(teamlog.KindEmergencyStop, teamlog.EmergencyStop{Header: f.header()}.Marshal(), f.f1, f.f2)
	f.s.Close()
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendLog(e); err != nil {
		t.Fatal(err)
	}
	st.Close()
	s, err := New(Config{Dir: f.dir, NodeKey: f.node.priv, StorageKey: f.skey, Now: f.clk.Now, Logf: func(string, ...any) {}})
	if err == nil {
		s.Close()
		t.Fatal("a log holding an emergency stop loaded")
	}
	if !strings.Contains(err.Error(), "security keys") {
		t.Fatalf("load: %v", err)
	}
	f.s = nil
}

// manyFlags stores n open flags of scope, items 0xf0‖i (no such item: open).
func (f *fx) manyFlags(scope string, n int) {
	f.t.Helper()
	var fs []chain.Flag
	for i := range n {
		fs = append(fs, chain.Flag{Item: [16]byte{0xf0, byte(i >> 8), byte(i)}, V: 1, Scope: scope, Reason: chain.FlagReleased,
			Member: kid(f.m2), Time: f.clk.Now().Unix()})
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if err := f.s.st.AddFlags(fs, 0); err != nil {
		f.t.Fatal(err)
	}
}

// TestRotateListCursor (review I1): pages resume strictly after the last
// flag's key. db's flag, first on page 1, resolved before page 2 skips
// nothing (page 2 starts at page 1's successor); a flag added before the
// cursor between pages is not served (so never out of order), one added
// after it is; the pages together hold every flag open throughout, each
// once, in order.
func TestRotateListCursor(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	f.s.mu.Lock()
	err := f.s.st.AddFlags([]chain.Flag{{Item: dbItem, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: kid(f.m2), Time: 1}}, 0)
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.manyFlags("ops", proto.MaxRotateList+6)
	p1 := f.rotateList(f.f1, proto.RotateListReq{})
	if len(p1.Flags) != proto.MaxRotateList || !p1.More || p1.Flags[0].Item != dbItem {
		t.Fatalf("page 1: %d flags, more %v", len(p1.Flags), p1.More)
	}
	f.putV(dbItem, "ops", 2, f.f1) // resolves db's flag, on page 1
	early := chain.Flag{Item: [16]byte{0x01}, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: kid(f.m2), Time: 1}
	late := chain.Flag{Item: [16]byte{0xff}, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: kid(f.m2), Time: 1}
	f.s.mu.Lock()
	err = f.s.st.AddFlags([]chain.Flag{early, late}, 0)
	f.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	cur := p1.Flags[len(p1.Flags)-1].Flag
	p2 := f.rotateList(f.f1, proto.RotateListReq{After: &cur})
	if len(p2.Flags) != 8 || p2.More || p2.Flags[len(p2.Flags)-1].Item != late.Item {
		t.Fatalf("page 2: %d flags (want the 7 after the cursor and the late one), more %v", len(p2.Flags), p2.More)
	}
	if chain.CompareFlags(cur, p2.Flags[0].Flag) >= 0 {
		t.Fatal("page 2 does not follow the cursor")
	}
	next := cur
	next.Item[1], next.Item[2] = byte((int(cur.Item[1])<<8|int(cur.Item[2])+1)>>8), byte(int(cur.Item[2])+1)
	if p2.Flags[0].Item != next.Item {
		t.Fatalf("page 2 starts at %x, want %x (nothing skipped)", p2.Flags[0].Item, next.Item)
	}
	seen := map[[16]byte]bool{}
	for _, l := range [][]proto.FlagView{p1.Flags, p2.Flags} {
		for _, v := range l {
			if seen[v.Item] || v.Item == early.Item {
				t.Fatalf("flag %x served twice, or the early one served", v.Item)
			}
			seen[v.Item] = true
		}
	}
	if len(seen) != 1+proto.MaxRotateList+6+1 {
		t.Fatalf("%d flags served", len(seen))
	}
}

// TestRotateListBounded (review I2): a member who administers no scope
// gets the empty page without any page being built, whatever it asks; a
// Released page visits at most the page and one more release, however
// many are held; the hourly prune deletes the resolved flags older than
// RotationWindow (not the open ones) and the releases past it.
func TestRotateListBounded(t *testing.T) {
	f := settingsFx(t) // m1 an admin of ops; m2 a plain member
	f.manyFlags("ops", 10)
	now := f.clk.Now().Unix()
	f.s.mu.Lock()
	for i := range 3 * proto.MaxRotateList {
		f.s.noteRot(kid(f.m2), [16]byte{0xe0, byte(i >> 8), byte(i)}, 1, "ops", now, 0)
	}
	pages := f.s.rotPages
	f.s.mu.Unlock()
	empty := proto.RotateList{}.Marshal()
	for _, q := range []proto.RotateListReq{{}, {All: true}, {Released: true}, {Released: true, Scope: "ops"}, {After: &chain.Flag{Scope: "ops"}}} {
		if b := f.ok(f.sess(f.m2), proto.TypeRotateList, q.Marshal()); string(b) != string(empty) {
			t.Fatalf("plain member %+v: %x", q, b)
		}
	}
	f.s.mu.Lock()
	if f.s.rotPages != pages {
		f.s.mu.Unlock()
		t.Fatal("a plain member's request built a page")
	}
	f.s.mu.Unlock()
	// An admin's page of ops costs the page, whichever page.
	var after *chain.Flag
	for range 3 {
		f.s.mu.Lock()
		before := f.s.rotSteps
		f.s.mu.Unlock()
		p := f.rotateList(f.m1, proto.RotateListReq{Released: true, After: after})
		f.s.mu.Lock()
		steps := f.s.rotSteps - before
		f.s.mu.Unlock()
		if len(p.Flags) != proto.MaxRotateList || steps > len(p.Flags)+1 {
			t.Fatalf("a page of %d visited %d releases", len(p.Flags), steps)
		}
		after = &p.Flags[len(p.Flags)-1].Flag
	}
	// The prune: db's flag resolved, then RotationWindow and an hour on.
	db := f.putItem(dbItem, "ops", items.TierStandard)
	f.release(f.longGrant(db, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	f.leave(f.m2)
	f.putV(dbItem, "ops", 2, f.f1)
	hasDB := func(fs []chain.Flag) bool {
		for _, fl := range fs {
			if fl.Item == dbItem {
				return true
			}
		}
		return false
	}
	f.s.mu.Lock()
	all := f.s.st.Flags()
	f.s.mu.Unlock()
	if !hasDB(all) {
		t.Fatal("db's flag missing before the prune")
	}
	f.clk.Add(RotationWindow + 2*time.Hour)
	f.s.tick(f.clk.Now())
	f.s.mu.Lock()
	after2 := f.s.st.Flags()
	f.s.mu.Unlock()
	if hasDB(after2) || len(after2) != len(all)-1 {
		t.Fatalf("after the prune: %d flags of %d, db's kept %v (want only the resolved one gone)", len(after2), len(all), hasDB(after2))
	}
	f.s.mu.Lock()
	n := len(f.s.rotIdx)
	f.s.mu.Unlock()
	if n != 0 {
		t.Fatalf("releases past the window still indexed in %d scopes", n)
	}
}

// TestRemovalFlagsAdminAtRelease (review minor 2): the admin label is
// judged at the release: m1, an admin of eng long ago (demoted), released
// db of ops later while an admin of nothing, is flagged FlagReleased; a
// release the history does not cover (Seq 0: read back at load) keeps
// the label from any admin role held.
func TestRemovalFlagsAdminAtRelease(t *testing.T) {
	f := newFx(t)
	f.team()
	f.addMember(f.m1, "m1", "eng")
	f.scopeAdmin(f.m1, "eng", true)
	f.scopeAdmin(f.m1, "eng", false)
	f.s.mu.Lock()
	now := f.clk.Now().Unix()
	f.s.noteRot(kid(f.m1), dbItem, 1, "ops", now, f.s.cur.Seq)
	f.s.noteRot(kid(f.m1), webItem, 1, "ops", now, 0)
	f.s.mu.Unlock()
	f.leave(f.m1)
	want := []chain.Flag{ // by item
		{Item: webItem, V: 1, Scope: "ops", Reason: chain.FlagAdminReleased, Member: kid(f.m1), Time: now},
		{Item: dbItem, V: 1, Scope: "ops", Reason: chain.FlagReleased, Member: kid(f.m1), Time: now},
	}
	if got := f.s.st.Flags(); !reflect.DeepEqual(got, want) {
		t.Fatalf("flags %+v, want %+v", got, want)
	}
}

// TestRotatePruneFromResolution (Task 10 review minor): a resolved flag
// is pruned a RotationWindow after its resolution (the time the version
// that resolved it was written), not after its release: released, then
// m2 removed and the item re-versioned 80 days later, the flag outlives
// the release's window and goes once the resolution's has passed.
func TestRotatePruneFromResolution(t *testing.T) {
	f := settingsFx(t)
	db := f.putItem(dbItem, "ops", items.TierStandard)
	f.release(f.longGrant(db, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	f.leave(f.m2)
	if len(f.s.st.Flags()) != 1 {
		t.Fatalf("flags %+v", f.s.st.Flags())
	}
	f.clk.Add(80 * 24 * time.Hour)
	f.putV(dbItem, "ops", 2, f.f1)
	f.clk.Add(20 * 24 * time.Hour) // 100 days after the release
	f.s.Tick()
	if l := f.rotateList(f.f1, proto.RotateListReq{All: true}); len(l.Flags) != 1 || !l.Flags[0].Resolved() {
		t.Fatalf("20 days after its resolution: %+v", l)
	}
	f.clk.Add(71 * 24 * time.Hour)
	f.s.Tick()
	if l := f.rotateList(f.f1, proto.RotateListReq{All: true}); len(l.Flags) != 0 {
		t.Fatalf("91 days after its resolution: %+v", l)
	}
}

// TestFlagPruneFilesOutsideLock (final review M1): pruneDetect, under
// s.mu, only plans the flags prune: the flag and its file are as they
// were until the work it queued runs, after s.mu is released.
func TestFlagPruneFilesOutsideLock(t *testing.T) {
	f := settingsFx(t)
	db := f.putItem(dbItem, "ops", items.TierStandard)
	f.release(f.longGrant(db, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour))
	f.leave(f.m2)
	f.putV(dbItem, "ops", 2, f.f1)
	f.s.Tick() // what is due now is done
	files := func() []string {
		t.Helper()
		ps, err := filepath.Glob(filepath.Join(f.dir, "*", "flags", "*"))
		if one, _ := filepath.Glob(filepath.Join(f.dir, "flags", "*")); err == nil {
			ps = append(ps, one...)
		}
		return ps
	}
	before := files()
	if len(f.s.st.Flags()) != 1 || len(before) != 1 {
		t.Fatalf("flags %+v in %q", f.s.st.Flags(), before)
	}
	f.s.mu.Lock()
	f.s.pruneDetect(f.clk.Add(91 * 24 * time.Hour))
	post := f.s.post
	f.s.post = nil
	flags, held := f.s.st.Flags(), files()
	f.s.mu.Unlock()
	if len(flags) != 1 || !slices.Equal(held, before) || len(post) != 1 {
		t.Fatalf("under s.mu: flags %+v, files %q, %d queued", flags, held, len(post))
	}
	runPost(post)
	if l := f.s.st.Flags(); len(l) != 0 || len(files()) != 0 {
		t.Fatalf("after the queued prune: %+v, files %q", l, files())
	}
}

// TestIdxScope (final review M2): idxScope holds exactly idx's items by
// scope, after versions, an item dropped from the index and a reload.
func TestIdxScope(t *testing.T) {
	f := settingsFx(t)
	check := func(when string) {
		t.Helper()
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		want := make(map[string]map[[16]byte]struct{})
		for item, j := range f.s.idx {
			if want[j.ver.Scope] == nil {
				want[j.ver.Scope] = make(map[[16]byte]struct{})
			}
			want[j.ver.Scope][item] = struct{}{}
		}
		if !reflect.DeepEqual(f.s.idxScope, want) {
			t.Fatalf("%s: idxScope %v, want %v", when, f.s.idxScope, want)
		}
	}
	f.putItem(dbItem, "ops", items.TierStandard)
	f.putItem(webItem, "ops", items.TierStandard)
	f.putItem(k1Item, "eng", items.TierStandard)
	f.putV(dbItem, "ops", 2, f.f1)
	if len(f.s.idxScope["ops"]) != 2 || len(f.s.idxScope["eng"]) != 1 {
		t.Fatalf("idxScope %v", f.s.idxScope)
	}
	check("after the versions")
	f.s.mu.Lock()
	f.s.unindexItem(k1Item)
	f.s.unindexItem(webItem)
	f.s.mu.Unlock()
	check("after two items were dropped")
	f.reopen()
	if len(f.s.idxScope["ops"]) != 2 || len(f.s.idxScope["eng"]) != 1 {
		t.Fatalf("after a reload: idxScope %v", f.s.idxScope)
	}
	check("after a reload")
}
