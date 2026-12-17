package client

import (
	"errors"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// cutRekey cuts m1's re-key of the group (rekey 1, m3 removed, a grant at
// rekey 0) right after the key and m1's own wrap, as a lock would, and
// gives m1 a fresh client: the server then lists m1 a wrap job resuming
// its own attempt from rekey 0. extra members are added to the group with
// m3's removal.
func cutRekey(t *testing.T, extra ...string) (*team, [16]byte) {
	t.Helper()
	tm, item := groupTeam(t, "m1", "m2", "m3")
	for _, n := range extra {
		tm.admit(n, "ops")
	}
	tm.groupJobs("m1")
	tm.groupGrant("m2", item, 0)
	tm.groupChange(true, extra, []string{"m3"})
	tm.sync("m1")
	tp := tm.tap("m1")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypePutGroupWraps {
			tm.cl["m1"].Wipe()
		}
		return typ, body
	})
	if _, err := tm.cl["m1"].GroupJobs(ctx(t)); !errors.Is(err, ErrLocked) {
		t.Fatalf("the cut job: %v", err)
	}
	tm.client("m1")
	return tm, item
}

// keyRekeyOf is the rekey of the key in a GetGroupKey response body (-1 if
// it does not parse).
func keyRekeyOf(body []byte) int64 {
	v, err := proto.UnmarshalGroupKeyView(body)
	if err != nil {
		return -1
	}
	sk, err := wire.UnmarshalSigned(v.Key)
	if err != nil {
		return -1
	}
	k, err := groupkey.UnmarshalKey(sk.Body)
	if err != nil {
		return -1
	}
	return int64(k.Rekey)
}

// TestResumeNoWrapAtFrom (follow-up B2): the resume of a key job cut
// short needs this member's wrap of the key at From. When the server
// serves none (or no key at all there), the job is skipped with a named
// reason, audited, and nothing is uploaded; with the honest answer it
// resumes.
func TestResumeNoWrapAtFrom(t *testing.T) {
	cases := []struct {
		name string
		edit func(body []byte) (uint16, []byte)
		want string
	}{
		{"no wrap at From", func(body []byte) (uint16, []byte) {
			v, _ := proto.UnmarshalGroupKeyView(body)
			v.Wrap = nil
			return proto.Resp(proto.TypeGetGroupKey), v.Marshal()
		}, "no complete key with a wrap for this member at rekey 0"},
		{"no key at From", func([]byte) (uint16, []byte) {
			return proto.TypeError, proto.Error{Code: proto.CodeNotFound, Msg: "no key"}.Marshal()
		}, "the server holds no key of group"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tm, item := cutRekey(t)
			tp := tm.tap("m1")
			tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
				if req == proto.TypeGetGroupKey && typ == proto.Resp(proto.TypeGetGroupKey) && keyRekeyOf(body) == 0 {
					return c.edit(body)
				}
				return typ, body
			})
			r := tm.groupJobs("m1")
			if len(r.Wraps)+len(r.Keys) != 0 {
				t.Fatalf("a resume with %s did a job: %+v", c.name, r)
			}
			if n, m := tp.count(proto.TypePutRewraps), tp.count(proto.TypePutGroupWraps); n+m != 0 {
				t.Fatalf("a resume with %s uploaded %d re-wraps, %d wrap batches", c.name, n, m)
			}
			if !anyContains(tm.auditDetails("team-group-key", "refused"), c.want) {
				t.Fatalf("no refusal naming %q: %q", c.want, tm.auditDetails("team-group-key", "refused"))
			}
			tp.setEdit(nil)
			if r := tm.groupJobs("m1"); len(r.Wraps) != 1 || r.Wraps[0].Rewrapped != 1 {
				t.Fatalf("the honest resume: %+v", r)
			}
			tm.sync("m2")
			tm.use("m2", item, "s3cret")
		})
	}
}

// TestResumePlansOnce (follow-up B4): a resumed key job whose missing
// members come over two rounds of one GroupJobs lists and plans the
// re-wraps once: the second round's wrap job of the same attempt does
// not fetch the group's grants again.
func TestResumePlansOnce(t *testing.T) {
	tm, item := cutRekey(t, "m4")
	tp := tm.tap("m1")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req != proto.TypeGroupJobs || typ != proto.Resp(proto.TypeGroupJobs) {
			return typ, body
		}
		l, err := proto.UnmarshalGroupJobList(body)
		if err != nil {
			return typ, body
		}
		for i := range l.Jobs {
			l.Jobs[i].Missing = l.Jobs[i].Missing[:min(len(l.Jobs[i].Missing), 1)] // one member a round
		}
		return typ, l.Marshal()
	})
	tm.sync("m1")
	listed := tp.count(proto.TypeGroupGrants) // the sync's own listing
	r, err := tm.cl["m1"].GroupJobs(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Wraps) != 2 || r.Wraps[0].Rewrapped != 1 || r.Wraps[1].Rewrapped != 0 || r.Wraps[0].Wrapped+r.Wraps[1].Wrapped != 2 {
		t.Fatalf("the resume over two rounds: %+v (%q)", r, tm.auditDetails("team-group-key", "refused"))
	}
	if n := tp.count(proto.TypeGroupGrants) - listed; n != 1 {
		t.Fatalf("the re-wraps were planned %d times, want once", n)
	}
	if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 1 {
		t.Fatalf("the key after the resume: %+v %v", k, err)
	}
	tm.sync("m4")
	tm.use("m4", item, "s3cret")
}
