//go:build testhooks

package server

import (
	"testing"
	"time"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/wire"
)

// TestChainNoRecordPendingFull: the first approval of a new grant while
// the store holds as many pending grants as it takes is refused with
// CodeFull before it is recorded.
func TestChainNoRecordPendingFull(t *testing.T) {
	f := newFx(t)
	f.team()
	ver := f.putItem([16]byte{0x83}, "ops", items.TierSensitive)
	defer store.SetPendingCapForTest(2)()
	signed := wire.Sign(f.f2.Sign, proto.DomainAudit, []byte("filler")).Marshal()
	for i := 0; !f.s.st.PendingFull(); i++ {
		id := [16]byte{0xf0, byte(i >> 8), byte(i)}
		meta := store.Grant{ItemID: [16]byte{0x83}, Grantee: kid(f.m2), V: 1, Scope: "ops",
			NotAfter: f.clk.Now().Add(time.Hour).Unix(), Created: f.clk.Now().Unix()}
		if _, err := f.s.st.AddApproval(id, meta, store.StoredApproval{Signed: signed}); err != nil {
			t.Fatal(err)
		}
	}
	app, envs, g := f.mkApprovalEnv(ver, f.f2, f.m1, 0, items.RightsUse, time.Hour)
	n := f.s.ChainLen()
	f.refused(f.sess(f.f2), proto.TypePostApproval, postBody(app, envs), proto.CodeFull)
	if f.s.ChainLen() != n {
		t.Fatal("an approval refused at the pending cap was recorded")
	}
	if _, err := f.s.st.Grant(g); err == nil {
		t.Fatal("an approval refused at the pending cap was stored")
	}
}
