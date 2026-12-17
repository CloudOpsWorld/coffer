package client

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// TestEmergencyStopClientRefused (P6-1): a client refuses the emergency
// stop and its undoing where they could enter it: Propose refuses before
// it signs or sends (no server error, nothing pending for the other
// admin), and a log entry of either kind, signed by both team admins, is
// refused by the log walk (ErrHead), the verified state unchanged.
func TestEmergencyStopClientRefused(t *testing.T) {
	tm := newTeam(t)
	c := tm.cl["alice"]
	for _, k := range []teamlog.Kind{teamlog.KindEmergencyStop, teamlog.KindEmergencyResume} {
		_, err := c.Propose(ctx(t), k, func(h teamlog.Header) []byte { return teamlog.EmergencyStop{Header: h}.Marshal() })
		var se *ServerError
		if !errors.Is(err, ErrRefused) || !errors.Is(err, teamlog.ErrNeedsKeyCheck) || errors.As(err, &se) {
			t.Fatalf("%s: Propose: %v, want refused here, before the server", k, err)
		}
		tm.sync("bob")
		if ps, err := tm.cl["bob"].Pending(ctx(t)); err != nil || len(ps) != 0 {
			t.Fatalf("%s: pending %+v %v", k, ps, err)
		}

		st := c.State()
		body := teamlog.EmergencyStop{Header: teamlog.Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash, Proposer: tm.kid("alice")}}.Marshal()
		e := teamlog.Entry{Kind: k, Body: body}
		for _, n := range []string{"alice", "bob"} {
			e.Sigs = append(e.Sigs, wire.Sign(tm.ids[n].Sign, k.Domain(), body))
		}
		slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
		w := c.newWalker(c.snap(), nil, tm.f.Clock.Now())
		if _, err := w.add(e.Marshal()); !errors.Is(err, ErrHead) || !strings.Contains(err.Error(), "security keys") {
			t.Fatalf("%s: the walk: %v, want ErrHead", k, err)
		}
		if c.State().Seq != st.Seq || c.State().LastHash != st.LastHash {
			t.Fatalf("%s: the verified state moved", k)
		}
	}
	// The description a prompt would show names what it is.
	if d := c.Describe(c.State(), teamlog.Entry{Kind: teamlog.KindEmergencyStop}); !strings.Contains(d, "emergency stop") {
		t.Fatalf("describe: %q", d)
	}
}

// TestRotateListClient: RotateList reads every page and returns the
// flags in order; a team admin of a team with no removal gets none, and
// so does a plain member; Released and All together are refused before
// anything is sent.
func TestRotateListClient(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	for _, q := range []proto.RotateListReq{{}, {All: true}, {Released: true}, {Scope: "ops", Released: true}} {
		for _, n := range []string{"alice", "carol"} {
			if l, err := tm.cl[n].RotateList(ctx(t), q); err != nil || len(l) != 0 {
				t.Fatalf("%s %+v: %+v %v", n, q, l, err)
			}
		}
	}
	if _, err := tm.cl["alice"].RotateList(ctx(t), proto.RotateListReq{Released: true, All: true}); err == nil {
		t.Fatal("released and all together")
	}
}
