package proto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/chain"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

func head(t *testing.T, nWit int) teamlog.CoSigned {
	t.Helper()
	h := teamlog.TreeHead{TeamID: [16]byte{1}, Size: 7, Root: [32]byte{2}, Time: 99,
		Chains: []chain.Ref{{Shard: [32]byte{3}, Size: 4, Root: [32]byte{5}}}}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	ch := teamlog.CoSigned{Head: h, Server: wire.Sign(sk, teamlog.HeadDomain, h.Marshal())}
	for i := 0; i < nWit; i++ {
		ch.Witnesses = append(ch.Witnesses, wire.Sign(sk, teamlog.HeadDomain, h.Marshal()))
	}
	return ch
}

func TestRoundTrips(t *testing.T) {
	ch := head(t, 2)
	cases := []struct {
		in  interface{ Marshal() []byte }
		dec func([]byte) (any, error)
	}{
		{GetLog{From: 3, To: 9}, func(b []byte) (any, error) { return UnmarshalGetLog(b) }},
		{Sync{SinceSize: 4, Cursor: 5}, func(b []byte) (any, error) { return UnmarshalSync(b) }},
		{GetProofs{Size: 9, OldSize: 3, Indices: []uint64{1, 2}}, func(b []byte) (any, error) { return UnmarshalGetProofs(b) }},
		{Proofs{Inclusion: [][][32]byte{{{1}}, {}}, Consistency: [][32]byte{{3}}}, func(b []byte) (any, error) { return UnmarshalProofs(b) }},
		{Heads{Published: &ch}, func(b []byte) (any, error) { return UnmarshalHeads(b) }},
		{SyncResp{LogSize: 3, Head: &ch, Handovers: []teamlog.CoSigned{ch}, Mail: []Mail{{Seq: 1, Kind: MailRequest, Body: []byte("x")}}, Next: 2, More: true},
			func(b []byte) (any, error) { return UnmarshalSyncResp(b) }},
		{PutVersion{Version: []byte("v"), Def: []byte("d"), Shares: [][]byte{[]byte("s1"), []byte("s2")}, W: []byte("w"), EditGrant: [16]byte{3}},
			func(b []byte) (any, error) { return UnmarshalPutVersion(b) }},
		{MyShare{Epoch: 2, Def: []byte("d"), Share: []byte("s")}, func(b []byte) (any, error) { return UnmarshalMyShare(b) }},
		{JoinRequest{Token: [32]byte{1}, Public: []byte("p"), Name: "Dana", Sig: make([]byte, 64)}, func(b []byte) (any, error) { return UnmarshalJoinRequest(b) }},
		{Invite{Approval: []byte("a"), Knock: make([]byte, InviteKnockSize)}, func(b []byte) (any, error) { return UnmarshalInvite(b) }},
		{InviteApproval{TeamID: [16]byte{1}, TokenHash: [32]byte{2}, NotAfter: 5, Scope: "ops"}, func(b []byte) (any, error) { return UnmarshalInviteApproval(b) }},
		{InviteCancel{TeamID: [16]byte{1}, TokenHash: [32]byte{2}}, func(b []byte) (any, error) { return UnmarshalInviteCancel(b) }},
		{Join{Public: []byte("p"), Name: "Dana", Time: 3, Invite: []byte("i"), Sig: []byte("s")}, func(b []byte) (any, error) { return UnmarshalJoin(b) }},
		{Sealed{N: 3, Sealed: []byte("s")}, func(b []byte) (any, error) { return UnmarshalSealed(b) }},
		{LogEntries{Entries: [][]byte{[]byte("a"), []byte("bc")}}, func(b []byte) (any, error) { return UnmarshalLogEntries(b) }},
		{WitnessKnock{Created: 5, Key: make([]byte, 32)}, func(b []byte) (any, error) { return UnmarshalWitnessKnock(b) }},
		{Alarm{TeamID: [16]byte{1}, Size: 3, Time: 4, Reason: "fork", Signed: MarshalCoSigned(ch), Seen: []byte("s"),
			HasEntry: true, EntryIndex: 7, EntryHash: [32]byte{5}},
			func(b []byte) (any, error) { return UnmarshalAlarm(b) }},
		{Hash{H: [32]byte{9}}, func(b []byte) (any, error) { return UnmarshalHash(b) }},
		{PendingList{Entries: []Pending{{Entry: []byte("e"), Created: 1, Expires: 2}}}, func(b []byte) (any, error) { return UnmarshalPendingList(b) }},
		{CoSignEntry{ID: [32]byte{3}, Sig: []byte("sig")}, func(b []byte) (any, error) { return UnmarshalCoSignEntry(b) }},
		{CoSignResult{Have: 2, Need: 3}, func(b []byte) (any, error) { return UnmarshalCoSignResult(b) }},
		{CoSignResult{Index: 9, Have: 3, Need: 3}, func(b []byte) (any, error) { return UnmarshalCoSignResult(b) }},
		{ListItems{After: [16]byte{4}}, func(b []byte) (any, error) { return UnmarshalListItems(b) }},
		{ItemList{Items: []ItemInfo{{ItemID: [16]byte{1}, Scope: "ops", V: 2, Tier: 1, Author: [32]byte{7}, BornK: 2}, {ItemID: [16]byte{2}, Scope: "ops", V: 1, Tier: 1, Decoy: true}}, More: true},
			func(b []byte) (any, error) { return UnmarshalItemList(b) }},
		{jobListSeed(), func(b []byte) (any, error) { return UnmarshalJobList(b) }},
		{SubShareList{Signed: [][]byte{[]byte("s1"), []byte("s2")}}, func(b []byte) (any, error) { return UnmarshalSubShareList(b) }},
		{GetSubShares{ItemID: [16]byte{1}, V: 2, Epoch: 3}, func(b []byte) (any, error) { return UnmarshalGetSubShares(b) }},
		{func() GrantView { v := grantViewSeed(); v.RewrapRekey = 2; v.Rewraps = [][]byte{[]byte("r")}; return v }(),
			func(b []byte) (any, error) { return UnmarshalGrantView(b) }},
		{PendingGrantList{Grants: []PendingGrant{{ID: [16]byte{1}, Group: [16]byte{7}, Approvals: 1}}}, func(b []byte) (any, error) { return UnmarshalPendingGrants(b) }},
		{ChainProofsReq{Shard: [32]byte{1}, Size: 9, OldSize: 3, Indices: []uint64{1, 2}}, func(b []byte) (any, error) { return UnmarshalChainProofsReq(b) }},
		{VersionResp{Signed: []byte("signed version"), Chain: 7}, func(b []byte) (any, error) { return UnmarshalVersionResp(b) }},
		{ChainProofs{Consistency: [][32]byte{{3}}, Records: []ChainLeaf{{Index: 1, Leaf: []byte("rec"), Proof: [][32]byte{{4}, {5}}}, {Index: 2, Leaf: []byte("r2"), Proof: [][32]byte{}}}},
			func(b []byte) (any, error) { return UnmarshalChainProofs(b) }},
	}
	for _, c := range cases {
		b := c.in.Marshal()
		got, err := c.dec(b)
		if err != nil {
			t.Fatalf("%T: %v", c.in, err)
		}
		if !reflect.DeepEqual(got, c.in) {
			t.Fatalf("%T: round trip\n got %+v\nwant %+v", c.in, got, c.in)
		}
		// Strict: a trailing byte and every truncation are refused.
		if _, err := c.dec(append(b, 0)); err == nil {
			t.Fatalf("%T: trailing byte accepted", c.in)
		}
		for i := 0; i < len(b); i++ {
			if _, err := c.dec(b[:i]); err == nil {
				t.Fatalf("%T: truncation to %d accepted", c.in, i)
			}
		}
	}
}

// TestCoSignResultStrict (PF3-1): the co-sign answer is refused above the
// log's signature limit, and as "pending" with the signatures it needs.
func TestCoSignResultStrict(t *testing.T) {
	for _, r := range []CoSignResult{
		{Have: teamlog.MaxSigs + 1, Need: teamlog.MaxSigs + 2},
		{Index: 3, Have: 2, Need: teamlog.MaxSigs + 1},
		{Index: 3, Have: teamlog.MaxSigs + 1, Need: 2},
		{Have: 3, Need: 3},
		{Have: 4, Need: 3},
	} {
		if _, err := UnmarshalCoSignResult(r.Marshal()); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
	if len(CoSignResult{}.Marshal()) != 10 {
		t.Fatal("not a 10-byte body")
	}
}

func TestCaps(t *testing.T) {
	if _, ok := MaxBody(0); ok {
		t.Fatal("frame type 0 (the bind) is a request")
	}
	if _, ok := MaxBody(TypeError); ok {
		t.Fatal("TypeError is a request")
	}
	for typ := TypeBootstrap; typ <= TypeChainProofs; typ++ {
		if n, ok := MaxBody(typ); !ok || n > MaxFrame {
			t.Fatalf("type %d: cap %d %v", typ, n, ok)
		}
	}
	// Counts over their caps are refused before allocation.
	var e wire.Enc
	e.U64(1)
	e.U64(0)
	e.U32(MaxProofIndices + 1)
	if _, err := UnmarshalGetProofs(e.Out()); err == nil {
		t.Fatal("too many indices accepted")
	}
	ch := head(t, MaxWitnessSigs+1)
	if _, err := UnmarshalCoSigned(MarshalCoSigned(ch)); err == nil {
		t.Fatal("too many witness signatures accepted")
	}
	if _, err := UnmarshalJoinRequest(JoinRequest{Name: "a\x00b"}.Marshal()); err == nil {
		t.Fatal("control character in a name accepted")
	}
	if e := (&Error{Code: CodeConflict}); !e.Retryable() {
		t.Fatal("conflict not retryable")
	}
}

// TestHostileCounts: a body claiming a huge count is refused with
// ErrTooLong before any loop runs, in bounded time and allocation (a
// count over its cap used to fail the decoder but still run the loop up
// to 2^32 times).
func TestHostileCounts(t *testing.T) {
	u32 := func(prefix []byte, n uint32) []byte {
		var e wire.Enc
		e.Fixed(prefix)
		e.U32(n)
		return e.Out()
	}
	u16 := func(prefix []byte, n uint16) []byte {
		var e wire.Enc
		e.Fixed(prefix)
		e.U16(n)
		return e.Out()
	}
	var z16 [16]byte
	ch := head(t, 0)
	cs := MarshalCoSigned(ch)
	csPrefix := cs[:len(cs)-2]                                    // up to the witness count
	syncPrefix := append(append([]byte{}, make([]byte, 8)...), 0) // LogSize, no head
	var mailPrefix wire.Enc
	mailPrefix.Fixed(syncPrefix)
	mailPrefix.U16(0) // no handovers
	cases := map[string]func() error{
		"LogEntries": func() error { _, err := UnmarshalLogEntries(u32(nil, ^uint32(0))); return err },
		"GetProofs":  func() error { _, err := UnmarshalGetProofs(u32(z16[:], ^uint32(0))); return err },
		"Proofs":     func() error { _, err := UnmarshalProofs(u32(nil, ^uint32(0))); return err },
		"Proofs path": func() error {
			_, err := UnmarshalProofs(u16(u32(nil, 1), 0xffff)) // one path claiming 65535 hashes
			return err
		},
		"SyncResp handovers": func() error { _, err := UnmarshalSyncResp(u16(syncPrefix, 0xffff)); return err },
		"SyncResp mail":      func() error { _, err := UnmarshalSyncResp(u16(mailPrefix.Out(), 0xffff)); return err },
		"CoSigned":           func() error { _, err := UnmarshalCoSigned(u16(csPrefix, 0xffff)); return err },
		"PendingList":        func() error { _, err := UnmarshalPendingList(u32(nil, ^uint32(0))); return err },
		"ItemList":           func() error { _, err := UnmarshalItemList(u32(nil, ^uint32(0))); return err },
		"PutVersion shares": func() error {
			var e wire.Enc
			e.Bytes([]byte("v"))
			e.Bytes([]byte("d"))
			_, err := UnmarshalPutVersion(u32(e.Out(), ^uint32(0)))
			return err
		},
	}
	for name, dec := range cases {
		if err := dec(); !errors.Is(err, wire.ErrTooLong) {
			t.Errorf("%s: %v, want ErrTooLong", name, err)
		}
		if a := testing.AllocsPerRun(5, func() { dec() }); a > 64 {
			t.Errorf("%s: %.0f allocations for a refused count", name, a)
		}
	}
}

// TestPutVersionTooLarge (R26): a version over items.MaxSignedVersion is
// refused by the decoder with ErrItemTooLarge; one at the limit decodes,
// with a def, MaxShares records and W at their caps, in one frame with
// 32 KiB to spare. A def, record or record count over its cap is refused.
func TestPutVersionTooLarge(t *testing.T) {
	shares := make([][]byte, items.MaxShares)
	for i := range shares {
		shares[i] = make([]byte, items.MaxSignedShare)
	}
	max := PutVersion{Version: make([]byte, items.MaxSignedVersion), Def: make([]byte, items.MaxShareDef), Shares: shares, W: make([]byte, MaxW)}
	ok := max.Marshal()
	if len(ok) > MaxFrame-32<<10 {
		t.Fatalf("a maximal PutVersion is %d bytes", len(ok))
	}
	if _, err := UnmarshalPutVersion(ok); err != nil {
		t.Fatal(err)
	}
	big := PutVersion{Version: make([]byte, items.MaxSignedVersion+1), W: []byte("w")}.Marshal()
	if _, err := UnmarshalPutVersion(big); !errors.Is(err, ErrItemTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	over := []func(*PutVersion){
		func(p *PutVersion) { p.Def = make([]byte, items.MaxShareDef+1) },
		func(p *PutVersion) { p.Shares = append(slices.Clone(p.Shares), []byte("s")) },
		func(p *PutVersion) { p.Shares = [][]byte{make([]byte, items.MaxSignedShare+1)} },
	}
	for i, f := range over {
		p := max
		f(&p)
		if _, err := UnmarshalPutVersion(p.Marshal()); err == nil {
			t.Errorf("case %d over its cap accepted", i)
		}
	}
	if n, ok := MaxBody(TypeGetShare); !ok || n != 24 {
		t.Fatal("GetShare cap")
	}
}

// TestRealPutVersionFitsAFrame (R26): the largest PutVersion that
// items.NewVersion actually builds (MaxContent, MaxShares admins, the
// longest scope) encodes within one frame with 32 KiB to spare, and
// decodes.
func TestRealPutVersionFitsAFrame(t *testing.T) {
	team := [16]byte{1}
	admins := make([]identity.Public, items.MaxShares)
	var author *identity.Identity
	for i := range admins {
		id, err := identity.New(team)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(id.Wipe)
		admins[i] = id.Public()
		author = id
	}
	b, err := items.NewVersion(team, [16]byte{2}, strings.Repeat("s", 256), 1, items.TierStandard,
		make([]byte, items.MaxContent), items.MaxShares-1, admins, author)
	if err != nil {
		t.Fatal(err)
	}
	pv := PutVersion{Version: b.Signed.Marshal(), Def: b.Def.Marshal(), W: b.Version.W, EditGrant: [16]byte{9}}
	for _, s := range b.Shares {
		pv.Shares = append(pv.Shares, s.Marshal())
	}
	enc := pv.Marshal()
	if len(enc) > MaxFrame-32<<10 {
		t.Fatalf("largest real PutVersion is %d bytes", len(enc))
	}
	if n, _ := MaxBody(TypePutVersion); len(enc) > n {
		t.Fatalf("largest real PutVersion %d over its request cap %d", len(enc), n)
	}
	if _, err := UnmarshalPutVersion(enc); err != nil {
		t.Fatal(err)
	}
}

func TestMailAck(t *testing.T) {
	b := MailAck{UpTo: 7}.Marshal()
	r, err := UnmarshalMailAck(b)
	if err != nil || r.UpTo != 7 {
		t.Fatal(err)
	}
	if n, ok := MaxBody(TypeMailAck); !ok || n != 8 {
		t.Fatal("MailAck cap")
	}
	if !(&Error{Code: CodeUnavailable}).Retryable() {
		t.Fatal("unavailable not retryable")
	}
}

// TestAlarmCaps: the largest alarm a witness builds (reason and both heads
// at their caps, signed) fits the Alarm request and a mailbox item; a
// longer reason is refused; only 32-byte witness knock keys decode.
func TestAlarmCaps(t *testing.T) {
	big := make([]byte, MaxAlarmHead)
	a := Alarm{Reason: string(make([]byte, MaxAlarmReason)), Signed: big, Seen: big}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	s := wire.Sign(sk, DomainAlarm, a.Marshal()).Marshal()
	if len(s) > MaxBodyAlarm || len(s) > MaxMailBody {
		t.Fatalf("largest signed alarm is %d bytes", len(s))
	}
	if _, err := UnmarshalBlob(Blob{Data: s}.Marshal(), MaxBodyAlarm); err != nil {
		t.Fatal(err)
	}
	if n, _ := MaxBody(TypeAlarm); n < len(Blob{Data: s}.Marshal()) {
		t.Fatal("alarm request cap too small")
	}
	a.Reason += "x"
	if _, err := UnmarshalAlarm(a.Marshal()); err == nil {
		t.Fatal("over-long reason accepted")
	}
	if _, err := UnmarshalWitnessKnock(WitnessKnock{Key: make([]byte, 31)}.Marshal()); err == nil {
		t.Fatal("31-byte knock key accepted")
	}
	if !CriticalMail(MailAlarm) {
		t.Fatal("alarms are not critical mail")
	}
}

// TestValidNameMatchesLog (final review m-4): a join name is held to the
// team log's name rules (teamlog.ValidText: no Cc, Cf, Zl or Zp, no
// leading or trailing space), plus MaxName, so a name an admission would
// refuse never reaches an admin's inbox.
func TestValidNameMatchesLog(t *testing.T) {
	for _, n := range []string{"dana", "Ana María", "李雷", strings.Repeat("a", MaxName)} {
		if !ValidName(n) {
			t.Fatalf("%q refused", n)
		}
	}
	for _, n := range []string{"", "a\x00b", "a\x7fb", "a\u0085b", "da\u200bna", "\u202eanad", "a\u2028b", "a\u2029b", "\ufeffdana", " dana", "dana ", "\xff", strings.Repeat("a", MaxName+1)} {
		if ValidName(n) {
			t.Fatalf("%q accepted", n)
		}
	}
}

// TestGroupListsFitFrame (P3-13): every group list at its cap fits one
// frame with 32 KiB to spare, and decodes.
func TestGroupListsFitFrame(t *testing.T) {
	room := MaxFrame - 32<<10
	fill := func(n, size int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = make([]byte, size)
		}
		return out
	}
	wl := WrapList{Wraps: fill(MaxWrapBatch, groupkey.MaxSignedWrap)}.Marshal()
	rl := RewrapList{Rewraps: fill(items.MaxShares, items.MaxSignedRewrap)}.Marshal()
	var gl GroupGrantList
	for i := range MaxGroupGrants {
		gl.IDs = append(gl.IDs, [16]byte{byte(i >> 8), byte(i)})
	}
	gb := gl.Marshal()
	var jl GroupJobList
	for range MaxGroupJobs {
		jl.Jobs = append(jl.Jobs, GroupJob{Kind: GroupJobWrap, Missing: ascending(MaxWrapBatch)})
	}
	jb := jl.Marshal()
	env := []items.Envelope{{To: [32]byte{7}, Box: make([]byte, items.EnvelopeBoxSize)}}
	big := GrantView{Need: items.MaxShares, Request: Reasoned{Signed: make([]byte, MaxBodyPostRequest), Envelopes: env},
		RewrapRekey: 1, Rewraps: fill(items.MaxShares, items.MaxSignedRewrap)}
	for i := range items.MaxShares {
		big.Senders = append(big.Senders, [32]byte{byte(i)})
		big.Approvals = append(big.Approvals, Reasoned{Signed: make([]byte, MaxBodyPostApproval), Envelopes: env})
	}
	vb := big.Marshal()
	kv := GroupKeyView{Key: make([]byte, groupkey.MaxSignedKey), Complete: true, Wrap: make([]byte, groupkey.MaxSignedWrap)}.Marshal()
	for name, enc := range map[string][]byte{"WrapList": wl, "RewrapList": rl, "GroupGrantList": gb, "GroupJobList": jb, "GrantView": vb, "GroupKeyView": kv} {
		if len(enc) > room {
			t.Errorf("%s at its cap is %d bytes, over %d", name, len(enc), room)
		}
	}
	if _, err := UnmarshalWrapList(wl); err != nil {
		t.Errorf("WrapList: %v", err)
	}
	if _, err := UnmarshalRewrapList(rl); err != nil {
		t.Errorf("RewrapList: %v", err)
	}
	if _, err := UnmarshalGroupGrantList(gb); err != nil {
		t.Errorf("GroupGrantList: %v", err)
	}
	if _, err := UnmarshalGroupJobList(jb); err != nil {
		t.Errorf("GroupJobList: %v", err)
	}
	if _, err := UnmarshalGrantView(vb); err != nil {
		t.Errorf("GrantView: %v", err)
	}
	if _, err := UnmarshalGroupKeyView(kv); err != nil {
		t.Errorf("GroupKeyView: %v", err)
	}
	if n, _ := MaxBody(TypePutGroupWraps); len(wl) > n {
		t.Errorf("WrapList %d over its request cap %d", len(wl), n)
	}
	if n, _ := MaxBody(TypePutRewraps); len(rl) > n {
		t.Errorf("RewrapList %d over its request cap %d", len(rl), n)
	}
	if MaxGrantView > room {
		t.Errorf("MaxGrantView %d over %d", MaxGrantView, room)
	}
}

// TestAlarmHeadFits: a real co-signed head with one chain reference and
// three witness signatures (MaxAlarmHead's sizing) fits MaxAlarmHead
// exactly; one more witness does not.
func TestAlarmHeadFits(t *testing.T) {
	ch := head(t, 3)
	if len(ch.Head.Chains) != 1 {
		t.Fatal("the head needs one chain reference")
	}
	if n := len(MarshalCoSigned(ch)); n != MaxAlarmHead {
		t.Fatalf("1 ref, 3 witnesses: %d bytes, MaxAlarmHead %d", n, MaxAlarmHead)
	}
	if n := len(MarshalCoSigned(head(t, 4))); n <= MaxAlarmHead {
		t.Fatalf("1 ref, 4 witnesses: %d bytes fit MaxAlarmHead %d", n, MaxAlarmHead)
	}
}

// TestChainProofsCaps: the chain proof messages refuse counts and leaves
// over their caps; the request cap fits the largest request; a co-signed
// head with chain.MaxRefs references and MaxWitnessSigs witnesses decodes.
func TestChainProofsCaps(t *testing.T) {
	big := ChainProofsReq{Size: 9, Indices: make([]uint64, MaxProofIndices)}
	if n, ok := MaxBody(TypeChainProofs); !ok || n != 32+8+8+4+MaxProofIndices*8 || len(big.Marshal()) != n {
		t.Fatalf("chain proofs cap %d %v, largest request %d", n, ok, len(big.Marshal()))
	}
	if _, err := UnmarshalChainProofsReq(big.Marshal()); err != nil {
		t.Fatal(err)
	}
	big.Indices = append(big.Indices, 1)
	if _, err := UnmarshalChainProofsReq(big.Marshal()); err == nil {
		t.Fatal("too many indices accepted")
	}
	many := ChainProofs{Records: make([]ChainLeaf, MaxProofIndices+1)}
	if _, err := UnmarshalChainProofs(many.Marshal()); !errors.Is(err, wire.ErrTooLong) {
		t.Fatalf("too many records: %v", err)
	}
	leaf := ChainProofs{Records: []ChainLeaf{{Leaf: make([]byte, chain.MaxRecord)}}}
	if _, err := UnmarshalChainProofs(leaf.Marshal()); err != nil {
		t.Fatal(err)
	}
	leaf.Records[0].Leaf = append(leaf.Records[0].Leaf, 0)
	if _, err := UnmarshalChainProofs(leaf.Marshal()); err == nil {
		t.Fatal("leaf over chain.MaxRecord accepted")
	}
	h := teamlog.TreeHead{TeamID: [16]byte{1}, Size: 7, Time: 99}
	for i := range chain.MaxRefs {
		h.Chains = append(h.Chains, chain.Ref{Shard: [32]byte{byte(i >> 8), byte(i)}, Size: uint64(i)})
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	ch := teamlog.CoSigned{Head: h, Server: wire.Sign(sk, teamlog.HeadDomain, h.Marshal())}
	for range MaxWitnessSigs {
		ch.Witnesses = append(ch.Witnesses, wire.Sign(sk, teamlog.HeadDomain, h.Marshal()))
	}
	b := MarshalCoSigned(ch)
	if len(b) > MaxCoSigned || len(b) > MaxFrame {
		t.Fatalf("largest co-signed head is %d bytes", len(b))
	}
	got, err := UnmarshalCoSigned(b)
	if err != nil || !got.Head.Equal(h) {
		t.Fatalf("largest co-signed head: %v", err)
	}
	if n, _ := MaxBody(TypeCoSign); n < len(Blob{Data: ch.Server.Marshal()}.Marshal()) {
		t.Fatal("co-sign request cap too small for the largest head")
	}
}

// TestVersionRespStrict: VersionResp refuses an empty version, one over
// items.MaxSignedVersion, a missing index and trailing bytes.
func TestVersionRespStrict(t *testing.T) {
	b := VersionResp{Signed: []byte("v"), Chain: 3}.Marshal()
	for name, in := range map[string][]byte{
		"empty version": VersionResp{Chain: 3}.Marshal(),
		"too large":     VersionResp{Signed: make([]byte, items.MaxSignedVersion+1)}.Marshal(),
		"no index":      b[:len(b)-1],
		"trailing":      append(b, 0),
	} {
		if _, err := UnmarshalVersionResp(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r, err := UnmarshalVersionResp(VersionResp{Signed: make([]byte, items.MaxSignedVersion), Chain: 1}.Marshal()); err != nil || r.Chain != 1 {
		t.Fatalf("largest version: %v", err)
	}
}

func FuzzUnmarshalVersionResp(f *testing.F) {
	fuzzRoundTrip(f, [][]byte{VersionResp{Signed: []byte("signed version"), Chain: 7}.Marshal(), nil}, UnmarshalVersionResp)
}

// TestItemInfoDecoy: an ItemInfo's Decoy flag round-trips, and a flag
// other than 0 or 1 is refused.
func TestItemInfoDecoy(t *testing.T) {
	l := ItemList{Items: []ItemInfo{{ItemID: [16]byte{1}, Scope: "ops", V: 1, Tier: 1, Decoy: true}}}
	b := l.Marshal()
	got, err := UnmarshalItemList(b)
	if err != nil || len(got.Items) != 1 || !got.Items[0].Decoy {
		t.Fatalf("%+v %v", got, err)
	}
	b[len(b)-2] = 2 // the item's flag, before More
	if _, err := UnmarshalItemList(b); err == nil {
		t.Fatal("decoy flag 2 accepted")
	}
}
