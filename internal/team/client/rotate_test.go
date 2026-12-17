package client

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"

	"coffer/internal/team/chain"
	"coffer/internal/team/proto"
)

// rotateScript answers each RotateList request with the next scripted
// page (in place of the server's), keeping the requests.
type rotateScript struct {
	mu    sync.Mutex
	pages []proto.RotateList
	reqs  []proto.RotateListReq
}

type rotateConn struct {
	Conn
	rs *rotateScript
}

func (c *rotateConn) WriteFrame(typ uint16, b []byte) error {
	if typ == proto.TypeRotateList {
		q, err := proto.UnmarshalRotateListReq(b)
		if err != nil {
			return err
		}
		c.rs.mu.Lock()
		c.rs.reqs = append(c.rs.reqs, q)
		c.rs.mu.Unlock()
	}
	return c.Conn.WriteFrame(typ, b)
}

func (c *rotateConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	if err == nil && typ == proto.Resp(proto.TypeRotateList) {
		c.rs.mu.Lock()
		if len(c.rs.pages) > 0 {
			b, c.rs.pages = c.rs.pages[0].Marshal(), c.rs.pages[1:]
		}
		c.rs.mu.Unlock()
	}
	return typ, b, err
}

func rflag(item byte, reason uint8) proto.FlagView {
	return proto.FlagView{Flag: chain.Flag{Item: [16]byte{item}, V: 1, Scope: "ops", Reason: reason, Member: [32]byte{7}, Time: 5}, Current: 1}
}

// TestRotateListClientPages (review minor 1): RotateList reads every
// page, asking each strictly after the last flag read (the key cursor,
// its Time not sent), and returns them in order; it refuses (ErrRefused)
// a page out of order (within a page or across pages, a repeat
// included), a page mixing releases and flags, an empty page that says
// more follow, and a listing past the page cap.
func TestRotateListClientPages(t *testing.T) {
	rs := &rotateScript{}
	tm := newTeam(t)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &rotateConn{Conn: c, rs: rs}, nil
	}
	c := tm.extra("alice", Anchor{})
	if _, err := c.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	run := func(q proto.RotateListReq, pages ...proto.RotateList) ([]proto.FlagView, error) {
		rs.mu.Lock()
		rs.pages, rs.reqs = pages, nil
		rs.mu.Unlock()
		return c.RotateList(ctx(t), q)
	}
	a, b, d := rflag(1, chain.FlagReleased), rflag(2, chain.FlagAdminK1), rflag(3, chain.FlagGroupGrant)
	got, err := run(proto.RotateListReq{Scope: "ops", After: &a.Flag},
		proto.RotateList{Flags: []proto.FlagView{a, b}, More: true}, proto.RotateList{Flags: []proto.FlagView{d}})
	if err != nil || len(got) != 3 || got[0] != a || got[1] != b || got[2] != d {
		t.Fatalf("two pages: %+v %v", got, err)
	}
	rs.mu.Lock()
	reqs := rs.reqs
	rs.mu.Unlock()
	wantCur := b.Flag
	wantCur.Time = 0
	if len(reqs) != 2 || reqs[0].After != nil || reqs[0].Scope != "ops" || reqs[1].After == nil || *reqs[1].After != wantCur {
		t.Fatalf("requests %+v", reqs)
	}
	r0 := rflag(4, 0)
	for name, k := range map[string]struct {
		q     proto.RotateListReq
		pages []proto.RotateList
		want  string
	}{
		"out of order in a page":   {proto.RotateListReq{}, []proto.RotateList{{Flags: []proto.FlagView{b, a}}}, "out of order"},
		"out of order across":      {proto.RotateListReq{}, []proto.RotateList{{Flags: []proto.FlagView{b}, More: true}, {Flags: []proto.FlagView{a}}}, "out of order"},
		"a repeat across pages":    {proto.RotateListReq{}, []proto.RotateList{{Flags: []proto.FlagView{b}, More: true}, {Flags: []proto.FlagView{b}}}, "out of order"},
		"a release among flags":    {proto.RotateListReq{}, []proto.RotateList{{Flags: []proto.FlagView{a, r0}}}, "mixes"},
		"a flag among releases":    {proto.RotateListReq{Released: true}, []proto.RotateList{{Flags: []proto.FlagView{r0, rflag(5, chain.FlagReleased)}}}, "mixes"},
		"empty page, more follows": {proto.RotateListReq{}, []proto.RotateList{{More: true}}, "empty"},
	} {
		if l, err := run(k.q, k.pages...); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), k.want) || l != nil {
			t.Fatalf("%s: %+v %v", name, l, err)
		}
	}
	old := maxRotatePages
	maxRotatePages = 3
	defer func() { maxRotatePages = old }()
	var pages []proto.RotateList
	for i := range 4 {
		pages = append(pages, proto.RotateList{Flags: []proto.FlagView{rflag(byte(10+i), chain.FlagReleased)}, More: true})
	}
	if _, err := run(proto.RotateListReq{}, pages...); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "past 3 pages") {
		t.Fatalf("past the page cap: %v", err)
	}
	if l, err := run(proto.RotateListReq{}, pages[0], pages[1], proto.RotateList{Flags: pages[2].Flags}); err != nil || len(l) != 3 {
		t.Fatalf("three pages, at the cap: %d %v", len(l), err)
	}
}
