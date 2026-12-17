package client

// Group key jobs (P3-4, P3-9, P3-14): the background work of the members
// of a group, making its keys, wrapping them to newcomers and moving the
// shares of its grants to newer keys. The rules of trust and of secrets
// are groups.go's.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// wrapBatch is the most wraps one PutGroupWraps frame carries
// (proto.MaxWrapBatch; a var so tests can split a job into batches).
var wrapBatch = proto.MaxWrapBatch

// maxGroupJobRounds bounds the job listings of one GroupJobs, as
// maxReshareRounds does for Reshare.
const maxGroupJobRounds = 16

// errGroupSkip marks a group job left until the next sync: it does not
// match the verified state, or a step of it cannot be done.
var errGroupSkip = errors.New("team: group key job skipped")

// newRewraps is items.NewRewraps (a var so tests can make a member send
// re-wraps of wrong shares). It checks the shares it moves against the
// version's commitment (P6-15) before it seals any: bad shares are
// refused (*items.RewrapCorruptError), with or without W cached.
var newRewraps = items.NewRewraps

// ---- background jobs (P3-4, P3-9, P3-14) ----

// GroupJobDone is one group job this member did, for the audit: the
// group, the re-key count, and how many wraps and grants' re-wraps it
// made.
type GroupJobDone struct {
	Group              [16]byte
	Rekey              uint32
	Wrapped, Rewrapped int
}

// GroupJobResult is what one GroupJobs did: the keys it made (key jobs)
// and the keys it wrapped to newcomers (wrap jobs).
type GroupJobResult struct{ Keys, Wraps []GroupJobDone }

// GroupJobs runs this member's group key jobs (TypeGroupJobs), in rounds
// on one connection: each round lists the jobs and runs them, until a
// round does none or after maxGroupJobRounds. Each job is checked against
// the verified state first (runGroupJob): a group that is not live there,
// that does not hold this member, whose re-key count is not the job's, or
// a wrap job naming a member who is not in the group, is skipped
// (audited), as is a key job from a re-key count not below its own.
//
// A key job (keyJob) fetches its From key and this member's wrap of it,
// lists the group's grants (GroupGrants and GetGrant) and keeps exactly
// those the server would still release (ValidGrant on the verified state,
// no approver in the group, openable at From); then, in one Keys.With,
// opens From, makes the new key (groupkey.New), wraps it to every member
// of the verified state, checks that its own wrap opens and re-wraps the
// kept grants (items.NewRewraps), wiping both seeds. A grant whose shares
// do not match its version's commitment is not re-wrapped: it is reported
// to the server (P6-15), and the job is refused, audited, uploading
// nothing (reportSkipped, review C1), so the key job falls back to a
// fresh key after GroupKeyLife (I-1). Otherwise it uploads the
// key, a first wrap batch led by this member's own wrap, the middle
// batches, the re-wraps, and the last batch (the key completes with it).
//
// A wrap job (wrapJob) opens this member's wrap of the key at the job's
// re-key count and wraps the key to the missing members. When the key is
// this member's own attempt, not complete, and the job names a From key
// (a key job cut short), it first resumes the re-wraps from From, planned
// as keyJob plans them; an attempt whose re-wraps this GroupJobs uploaded
// already is not planned again (rewrapsDone).
//
// A replayed wrap or re-wrap upload (CodeConflict) counts as stored.
// c.life is checked between uploads: a lock ends it with ErrLocked.
//
// A refusal a lagging verified state could explain (stateLag: a job at a
// newer re-key count, or naming a member or group the state does not
// have, or a key by someone not in it) is not audited at first: after the
// rounds the state is refreshed once and the rounds run again on the new
// state, where what persists is audited as refused (follow-up D2). If the
// refresh fails, or the final pass ends with an error before it reaches a
// held job, that refusal is audited with the error noted (plainly after a
// lock). A job's refusal is audited at most once per GroupJobs.
//
// Only a connection failure or a lock ends it with an error; what it did
// before is returned either way.
func (c *Client) GroupJobs(ctx context.Context) (GroupJobResult, error) {
	var res GroupJobResult
	st := c.State()
	if st == nil {
		return res, ErrNoHead
	}
	p := &jobPass{moved: rewrapsDone{}, audited: map[jobKey]bool{}, lagKeys: map[jobKey]bool{}}
	err := c.groupJobRounds(ctx, st, p, &res)
	if len(p.lagged) > 0 {
		var rerr error
		if err == nil && c.life.Err() == nil {
			rerr = c.refresh(ctx)
		}
		if err == nil && rerr == nil {
			p.final, p.reached = true, map[jobKey]bool{}
			err = c.groupJobRounds(ctx, c.State(), p, &res)
			rerr = err // a final pass cut short: the held refusals it did not reach are audited (review I1)
		}
		for i, l := range p.lagged {
			if p.reached[p.lagOrder[i]] || p.final && err == nil {
				// The final pass ran it again (done or audited), or ran to
				// its end without it: the server no longer lists it.
				continue
			}
			if rerr != nil && !errors.Is(rerr, ErrLocked) {
				l = lagNote(l, rerr)
			}
			c.audit(Event{Kind: "team-group-key", Decision: "refused", Detail: l.Error()})
		}
	}
	if c.life.Err() != nil {
		return res, ErrLocked
	}
	return res, err
}

// jobKey names a listed job for GroupJobs' audit: its kind, group and
// re-key count.
type jobKey struct {
	kind  uint8
	group [16]byte
	rekey uint32
}

// jobPass is the state of GroupJobs' passes: the attempts whose re-wraps
// were uploaded (moved, B4); the refusals a lagging state could explain,
// held back by the first pass, each job once (lagged, in the order of
// lagOrder; review M4); the jobs whose refusal was audited (audited:
// not audited again in the final pass, M4); and, in the final pass, the
// jobs it ran (reached).
type jobPass struct {
	moved    rewrapsDone
	final    bool
	lagged   []error
	lagOrder []jobKey
	lagKeys  map[jobKey]bool
	audited  map[jobKey]bool
	reached  map[jobKey]bool
}

// groupJobRounds is GroupJobs' rounds on st, adding what it did to res.
// Unless p.final, a refusal a lagging state could explain is held in
// p.lagged, not audited; in the final pass its after error is audited.
//
// Each round first sends the bad-wrap reports waiting (sendReports: a
// report that failed to send is retried here), and the rounds end by
// sending those their jobs queued.
func (c *Client) groupJobRounds(ctx context.Context, st *teamlog.State, p *jobPass, res *GroupJobResult) error {
	return c.do(ctx, func(s *session) error {
		for range maxGroupJobRounds {
			if err := s.trySendReports(); err != nil {
				return err
			}
			b, err := s.callIO(proto.TypeGroupJobs, nil)
			if err != nil {
				return err
			}
			l, err := proto.UnmarshalGroupJobList(b)
			if err != nil {
				return fmt.Errorf("%w: malformed group job list: %v", ErrRefused, err)
			}
			did := false
			for _, j := range l.Jobs {
				if c.life.Err() != nil {
					return ErrLocked
				}
				key := jobKey{kind: j.Kind, group: j.Group, rekey: j.Rekey}
				done, err := s.runGroupJob(st, j, p.moved)
				if p.final {
					p.reached[key] = true
				}
				if after, lag := stateLag(err); lag && !fatalIO(err) {
					if !p.final {
						if !p.lagKeys[key] {
							p.lagKeys[key] = true
							p.lagged, p.lagOrder = append(p.lagged, err), append(p.lagOrder, key)
						}
						continue
					}
					err = after
				}
				switch {
				case fatalIO(err):
					return err
				case err != nil:
					if !p.audited[key] {
						p.audited[key] = true
						c.audit(Event{Kind: "team-group-key", Decision: "refused", Detail: err.Error()})
					}
				case j.Kind == proto.GroupJobKey:
					res.Keys, did = append(res.Keys, done), true
				default:
					res.Wraps, did = append(res.Wraps, done), true
				}
			}
			if !did {
				return s.trySendReports()
			}
		}
		return s.trySendReports()
	})
}

// trySendReports is sendReports for the job rounds: a report that fails
// to send waits for the next round, audited (review m7), and does not
// hold back the jobs or fail GroupJobs; only ErrLocked is returned.
func (s *session) trySendReports() error {
	err := s.sendReports()
	if err != nil && !errors.Is(err, ErrLocked) {
		s.c.audit(Event{Kind: "team-group-key", Decision: "report-unsent",
			Detail: fmt.Sprintf("a bad-wrap report was not sent (%v); it waits for the next job round", err)})
		return nil
	}
	return err
}

// attemptRef names one attempt at a group's key: the group, the re-key
// count and the key's hash.
type attemptRef struct {
	group [16]byte
	rekey uint32
	key   [32]byte
}

// rewrapsDone holds the attempts whose re-wraps one GroupJobs uploaded
// in full (follow-up B4): a later round's wrap job of the same attempt
// does not plan them again. Only grants approved at the From key can
// need them, and no approval is taken while the group re-keys, so the
// plan does not change within one GroupJobs, across its lag refresh
// too: a removal the refresh brings raises the re-key count, and so
// names a new attempt (another attemptRef), planned afresh; a re-wrap that is not
// stored after all keeps the key from completing, and the attempt
// lapses (GroupKeyLife) as any stalled one does.
type rewrapsDone map[attemptRef]bool

// runGroupJob checks j against st and does it; moved records the
// attempts whose re-wraps this GroupJobs uploaded.
func (s *session) runGroupJob(st *teamlog.State, j proto.GroupJob, moved rewrapsDone) (GroupJobDone, error) {
	me := s.c.cfg.Keys.KeyID()
	done := GroupJobDone{Group: j.Group, Rekey: j.Rekey}
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, j.Group[:4], j.Rekey, fmt.Sprintf(format, a...))
	}
	// A mismatch a state older than the server's could explain: GroupJobs
	// refreshes the state and looks again (D2); what persists is skipped.
	lag := func(format string, a ...any) error {
		e := skip(format, a...)
		return &lagErr{err: e, after: e}
	}
	g, ok := st.Group(j.Group)
	switch {
	case !ok:
		return done, lag("not a live group in the verified state")
	case !g.Members[me]:
		return done, lag("this member is not in the group")
	case j.Rekey > g.Rekey:
		return done, lag("the verified state's re-key count is %d", g.Rekey)
	case j.Rekey != g.Rekey:
		return done, skip("the verified state's re-key count is %d", g.Rekey)
	}
	if j.Kind == proto.GroupJobWrap {
		if len(j.Missing) == 0 {
			return done, skip("a wrap job with nobody to wrap to")
		}
		for _, m := range j.Missing {
			if _, ok := st.Members[m]; !ok || !g.Members[m] {
				return done, lag("the job names %x, who is not in the group", m[:8])
			}
		}
		return s.wrapJob(st, g, j, done, moved)
	}
	if j.From != proto.NoRekey && j.From >= j.Rekey {
		return done, skip("from rekey %d", j.From)
	}
	return s.keyJob(st, g, j, done, moved)
}

// putWraps uploads wraps in batches of wrapBatch, the lock checked
// between them; a batch the server holds already (CodeConflict) counts as
// stored.
func (s *session) putWraps(group [16]byte, rekey uint32, wraps [][]byte) error {
	for len(wraps) > 0 {
		if s.c.life.Err() != nil {
			return ErrLocked
		}
		n := min(len(wraps), max(wrapBatch, 1), proto.MaxWrapBatch)
		_, err := s.callIO(proto.TypePutGroupWraps, proto.WrapList{Group: group, Rekey: rekey, Wraps: wraps[:n]}.Marshal())
		if err != nil && !isCode(err, proto.CodeConflict) {
			return err
		}
		wraps = wraps[n:]
	}
	return nil
}

// wrapJob wraps the group's key at its current re-key count to missing
// (members of the verified state): the key and this member's wrap of it,
// verified, opened inside Keys.With, the seed wiped before it returns.
//
// When the key is this member's own attempt, not complete, and the job
// names a From key (a key job cut short after its own wrap was stored),
// it also resumes the re-wraps of the grants openable at From (the same
// plan and checks as keyJob), sent before the wraps (the key's completion
// comes with the last wrap); a re-wrap stored already counts as done.
// An attempt whose re-wraps this GroupJobs uploaded already (moved) is
// not planned again.
func (s *session) wrapJob(st *teamlog.State, g teamlog.Group, j proto.GroupJob, done GroupJobDone, moved rewrapsDone) (GroupJobDone, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	sk, err := s.groupKey(st, g.ID, g.Rekey, nil)
	if err != nil {
		return done, err
	}
	if !sk.Complete && sk.Key.Generator != me {
		return done, fmt.Errorf("%w: group %x rekey %d: the key is another member's attempt", errGroupSkip, g.ID[:4], g.Rekey)
	}
	if !sk.HasWrap {
		return done, fmt.Errorf("%w: group %x rekey %d: no wrap of the key for this member", errGroupSkip, g.ID[:4], g.Rekey)
	}
	attempt := attemptRef{group: g.ID, rekey: g.Rekey, key: sk.Key.Hash()}
	var plan rewrapPlan
	if !sk.Complete && j.From != proto.NoRekey && j.From < g.Rekey && !moved[attempt] {
		if plan, err = s.planRewraps(st, g, j.From); err != nil {
			return done, err
		}
	}
	var wraps [][]byte
	var rewraps [][][]byte
	var openErr error
	err = c.cfg.Keys.With(func(id *identity.Identity) error {
		p, err := openWrap(sk.Key, sk.Wrap, id)
		if err != nil {
			openErr = err
			return err
		}
		defer p.WipeWith(wipeSeed)
		for _, m := range j.Missing {
			w, err := newWrap(p, id, st.Members[m].Public)
			if err != nil {
				return err
			}
			wraps = append(wraps, w.Marshal())
		}
		rewraps, err = plan.make(sk.Key, id)
		return err
	})
	switch {
	case errors.Is(err, ErrLocked):
		return done, err
	case openErr != nil:
		return done, fmt.Errorf("%w: %w", errGroupSkip, c.wrapErr(st, sk.Key, sk.Wrap, openErr))
	case plan.failed(err):
		return done, plan.failure(c, st, g, err)
	case err != nil:
		return done, fmt.Errorf("%w: wraps: %v", errGroupSkip, err)
	}
	if err := plan.reportSkipped(c, st, g); err != nil {
		return done, err
	}
	// The re-wraps first: the key's completion comes with the last wrap.
	if done.Rewrapped, err = s.putRewraps(g, plan.todo, rewraps); err != nil {
		return done, err
	}
	if !sk.Complete {
		moved[attempt] = true
	}
	if err := s.putWraps(g.ID, g.Rekey, wraps); err != nil {
		return done, err
	}
	done.Wrapped = len(wraps)
	return done, nil
}

// rewrapTodo is one grant a key job re-wraps: the version and the grant
// validated on the verified state, and its verified re-wraps at From (nil
// when it was approved at From).
type rewrapTodo struct {
	ver     items.Version
	g       items.Grant
	rewraps []items.Rewrap
	view    proto.GrantView
	// grace: valid only within rewrapGrace of the client's clock (T8-2);
	// the server may hold it expired already, so its refusal is no error.
	grace bool
}

// rewrapGrace is how long past its expiry by this computer's clock a key
// job still re-wraps a grant (T8-2): the server, whose clock may be
// behind, may still wait for its re-wraps before the key completes.
const rewrapGrace = 10 * time.Minute

// rewrapPlan is what a key job (or a resumed one) moves from the key at
// From: the From key served (with this member's wrap) and the grants to
// re-wrap.
type rewrapPlan struct {
	from uint32
	key  servedKey
	todo []rewrapTodo
	// set by make on a failure: the grant whose shares did not open, or
	// openErr when the From key itself did not.
	bad     rewrapTodo
	openErr bool
	// set by make: the grants whose shares do not match the version's
	// commitment (P6-15), each with the signers of its bytes: the job
	// uploads nothing (reportSkipped).
	skipped []skippedRewrap
}

// skippedRewrap is a grant a key job cannot re-wrap: its shares at From
// do not match the version's commitment (NewRewraps'
// *items.RewrapCorruptError, whose Signers it keeps).
type skippedRewrap struct {
	t       rewrapTodo
	signers [][32]byte
	err     error
}

// planRewraps lists the grants of g openable at from (rewrapCandidates)
// and, if there are any, fetches the key at from (pinned by them,
// T8-1/T8-3) and checks the grants against it (classifyRewraps).
func (s *session) planRewraps(st *teamlog.State, g teamlog.Group, from uint32) (rewrapPlan, error) {
	plan := rewrapPlan{from: from}
	cands, err := s.rewrapCandidates(st, g, from)
	if err != nil || len(cands) == 0 {
		return plan, err
	}
	// The grants approved at From pin its hash (T8-1), and so do the
	// grants re-wrapped to it (T8-3: checked by the open where W is
	// cached, else at the next use).
	pins := map[[32]byte]bool{}
	for _, t := range cands {
		if t.g.GroupRekey == from {
			pins[t.g.GroupKeyHash] = true
			continue
		}
		for h := range rewrapKeyHashes(t.view.Rewraps) {
			pins[h] = true
		}
	}
	if plan.key, err = s.groupKey(st, g.ID, from, func(h [32]byte) bool { return pins[h] }); err != nil {
		return plan, err
	}
	if !plan.key.Complete || !plan.key.HasWrap {
		return plan, fmt.Errorf("%w: group %x rekey %d: no complete key with a wrap for this member at rekey %d",
			errGroupSkip, g.ID[:4], g.Rekey, from)
	}
	if plan.todo, err = s.classifyRewraps(st, g, from, plan.key.Key, cands); err != nil {
		return plan, err
	}
	return plan, nil
}

// make, inside Keys.With: opens the From key and re-wraps every grant to
// to (newRewraps), the From seed wiped before it returns. A grant whose
// shares do not match its version's commitment is collected in p.skipped
// (its entry nil), the others still re-wrapped so that every bad grant
// is reported at once: nothing of it travels to the new key (P6-15), and
// the caller uploads nothing (reportSkipped).
func (p *rewrapPlan) make(to groupkey.Key, id *identity.Identity) ([][][]byte, error) {
	if len(p.todo) == 0 {
		return nil, nil
	}
	fp, err := openWrap(p.key.Key, p.key.Wrap, id)
	if err != nil {
		p.openErr = true
		return nil, err
	}
	defer fp.WipeWith(wipeSeed)
	out := make([][][]byte, len(p.todo))
	for i, t := range p.todo {
		rs, err := newRewraps(t.ver, t.g, fp, t.rewraps, to, id)
		if rc := (*items.RewrapCorruptError)(nil); errors.As(err, &rc) {
			p.skipped = append(p.skipped, skippedRewrap{t: t, signers: rc.Signers, err: err})
			continue
		}
		if err != nil {
			p.bad = t
			return nil, err
		}
		for _, r := range rs {
			out[i] = append(out[i], r.Marshal())
		}
	}
	return out, nil
}

// failed reports whether err came from make.
func (p *rewrapPlan) failed(err error) bool {
	return err != nil && (p.openErr || p.bad.g.ID != ([16]byte{}))
}

// failure is make's error for the audit, naming who made the bytes that
// did not open (T7-3, T8-3).
func (p *rewrapPlan) failure(c *Client, st *teamlog.State, g teamlog.Group, err error) error {
	if p.openErr {
		return fmt.Errorf("%w: %w", errGroupSkip, c.wrapErr(st, p.key.Key, p.key.Wrap, err))
	}
	var by [][32]byte
	for _, r := range p.bad.rewraps {
		by = append(by, r.Rewrapper)
	}
	src := "the approvals by " + c.namesText(approversOf(p.bad.g))
	if len(by) > 0 {
		src = "the re-wraps by " + c.namesIn(st, by)
	}
	return fmt.Errorf("%w: group %x rekey %d: the shares of grant %x do not open with the key at rekey %d (%v); possible sources: %s",
		errGroupSkip, g.ID[:4], g.Rekey, p.bad.g.ID[:8], p.from, err, src)
}

// reportSkipped is the job's refusal when make found grants whose shares
// do not match the version's commitment (nil when it found none): each
// is queued as a BadRewrap report (queueReport, sent by the job rounds)
// with NewRewraps' signers (the approvers first, the version's author,
// then the re-wrappers, at most proto.MaxBadSigners), and the error
// (errGroupSkip, audited once by the rounds) names who made the bytes.
//
// The job then uploads nothing, no key and no wraps (review C1): an
// attempt that leaves a live grant behind never completes, and a stored
// one would restart the wait of the fallback (I-1) at every holder's
// try. With no attempt stored, the job falls back to a fresh key after
// GroupKeyLife, whose completion revokes the grants it cannot carry.
func (p *rewrapPlan) reportSkipped(c *Client, st *teamlog.State, g teamlog.Group) error {
	if len(p.skipped) == 0 {
		return nil
	}
	var each []string
	for _, sk := range p.skipped {
		var by [][32]byte
		for _, r := range sk.t.rewraps {
			by = append(by, r.Rewrapper)
		}
		made := fmt.Sprintf("sealed to the group key at rekey %d by the approvals of %s", p.from, c.namesText(approversOf(sk.t.g)))
		if len(by) > 0 {
			made = fmt.Sprintf("re-wrapped to the group key at rekey %d by %s", p.from, c.namesIn(st, by))
		}
		each = append(each, fmt.Sprintf("%v: the shares of grant %x %s (the key made by %s) do not open the version", sk.err,
			sk.t.g.ID[:8], made, c.namesIn(st, [][32]byte{p.key.Key.Generator})))
		c.queueReport(proto.BadReport{What: proto.BadRewrap, Group: g.ID, Rekey: p.from, Grant: sk.t.g.ID, Signers: sk.signers})
	}
	return fmt.Errorf("%w: group %x rekey %d: %s; nothing is uploaded at this re-key count (a key that leaves that grant behind "+
		"never completes): the key job falls back to a fresh key once no member stored one for an hour, and the grants it cannot carry are revoked; the "+
		"scope's admins are told (remove the member who sent bad data from the group, then request access again)",
		errGroupSkip, g.ID[:4], g.Rekey, strings.Join(each, "; "))
}

// putRewraps uploads each grant's re-wraps to g's current re-key count,
// the lock checked between them: a stored one (CodeConflict) counts as
// moved, and a grace grant the server refuses (expired there too, T8-2)
// is skipped.
func (s *session) putRewraps(g teamlog.Group, todo []rewrapTodo, rewraps [][][]byte) (int, error) {
	moved := 0
	for i, t := range todo {
		if s.c.life.Err() != nil {
			return moved, ErrLocked
		}
		_, err := s.callIO(proto.TypePutRewraps, proto.RewrapList{Grant: t.g.ID, Rekey: g.Rekey, Rewraps: rewraps[i]}.Marshal())
		switch {
		case err == nil || isCode(err, proto.CodeConflict):
			moved++
		case t.grace && !fatalIO(err):
		default:
			return moved, err
		}
	}
	return moved, nil
}

// keyJob makes the group's key at its current re-key count (see
// GroupJobs). The uploads: the key, a first batch led by this member's
// own wrap (so a job cut short leaves a stored wrap, and the server lists
// a wrap job that resumes it, wrapJob), the other wraps but the final
// batch, the re-wraps, and the final batch (the key's completion comes
// with it): ceil(members / batch) wrap frames in all, plus one when the
// final batch alone holds every other wrap.
// A group of one member has no final batch: its completion comes with
// the re-wraps, and a job cut short among them waits for the attempt to
// lapse (GroupKeyLife), as the server lists no wrap job with nobody
// missing.
func (s *session) keyJob(st *teamlog.State, g teamlog.Group, j proto.GroupJob, done GroupJobDone, moved rewrapsDone) (GroupJobDone, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, g.ID[:4], g.Rekey, fmt.Sprintf(format, a...))
	}
	var plan rewrapPlan
	if j.From != proto.NoRekey {
		var err error
		if plan, err = s.planRewraps(st, g, j.From); err != nil {
			return done, err
		}
	}
	members := st.GroupMembers(g.ID)
	var key wire.Signed
	var keyHash [32]byte
	var own []byte
	var wraps [][]byte
	var rewraps [][][]byte
	err := c.cfg.Keys.With(func(id *identity.Identity) error {
		sk, np, err := newGroupKey(st, g.ID, id, rand.Reader)
		if err != nil {
			return err
		}
		defer np.WipeWith(wipeSeed)
		k := np.Key()
		var mine wire.Signed
		for _, m := range members {
			w, err := newWrap(np, id, st.Members[m].Public)
			if err != nil {
				return err
			}
			if m == me {
				mine, own = w, w.Marshal()
				continue
			}
			wraps = append(wraps, w.Marshal())
		}
		// The generator's own wrap must open to the key it made.
		mw, err := groupkey.UnmarshalWrap(mine.Body)
		if err != nil {
			return err
		}
		check, err := openWrap(k, mw, id)
		if err != nil {
			return fmt.Errorf("its own wrap does not open: %w", err)
		}
		check.WipeWith(wipeSeed)
		if rewraps, err = plan.make(k, id); err != nil {
			return err
		}
		key, keyHash = sk, k.Hash()
		return nil
	})
	switch {
	case errors.Is(err, ErrLocked):
		return done, err
	case plan.failed(err):
		return done, plan.failure(c, st, g, err)
	case err != nil:
		return done, skip("%v", err)
	}
	if err := plan.reportSkipped(c, st, g); err != nil {
		return done, err
	}
	// The uploads: no secret is held from here on.
	if _, err := s.callIO(proto.TypePutGroupKey, proto.Blob{Data: key.Marshal()}.Marshal()); err != nil {
		if isCode(err, proto.CodeConflict) {
			return done, skip("another member's key is frozen at this re-key count")
		}
		return done, err
	}
	b := min(max(wrapBatch, 1), proto.MaxWrapBatch)
	last := wraps[len(wraps)-min(len(wraps), b):]
	mid := wraps[:len(wraps)-len(last)]
	lead := min(len(mid), b-1) // wraps that share the first frame with this member's own
	if err := s.putWraps(g.ID, g.Rekey, append([][]byte{own}, mid[:lead]...)); err != nil {
		return done, err
	}
	if err := s.putWraps(g.ID, g.Rekey, mid[lead:]); err != nil {
		return done, err
	}
	rewrapped, err := s.putRewraps(g, plan.todo, rewraps)
	if err != nil {
		return done, err
	}
	moved[attemptRef{group: g.ID, rekey: g.Rekey, key: keyHash}] = true
	if err := s.putWraps(g.ID, g.Rekey, last); err != nil {
		return done, err
	}
	done.Wrapped, done.Rewrapped = len(wraps)+1, rewrapped
	return done, nil
}

// rewrapCandidates lists the grants of group g that a key job at g's
// re-key count may have to re-wrap, as the server decides it (T7-1):
// listed live (GroupGrants), valid on the verified state (ValidGrant: no
// approver in the group, this member in it) at this computer's clock or
// up to rewrapGrace before it (T8-2), approved below the new re-key
// count, and approved at from or re-wrapped at from (openable there,
// checked by classifyRewraps). A listing cut short, or a grant of the
// group that cannot be fetched, skips the job: a key that leaves a grant
// behind would never complete.
func (s *session) rewrapCandidates(st *teamlog.State, g teamlog.Group, from uint32) ([]rewrapTodo, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, g.ID[:4], g.Rekey, fmt.Sprintf(format, a...))
	}
	ids, full, err := s.groupGrantIDs()
	if fatalIO(err) {
		return nil, err
	}
	if err != nil || !full {
		return nil, skip("the group's grants could not be listed: %v", err)
	}
	if len(ids) > maxRewrapFetch {
		return nil, skip("the server lists %d grants of your groups, more than %d grants a key job fetches; it is not run "+
			"(if no member can run it, the server falls back to a fresh key after an hour and revokes the grants it cannot carry)", len(ids), maxRewrapFetch)
	}
	now := c.Now()
	versions := map[[24]byte][]byte{}
	var out []rewrapTodo
	for _, id := range ids {
		if c.life.Err() != nil {
			return nil, ErrLocked
		}
		view, err := s.getGrant(id)
		if fatalIO(err) {
			return nil, err
		}
		if errors.Is(err, ErrNotFound) {
			continue // revoked or ended meanwhile
		}
		if err != nil {
			return nil, skip("grant %x: %v", id[:8], err)
		}
		cg, ok := grantOfView(view, me, versions)
		if !ok || cg.Group != g.ID {
			continue // another group's, or a personal grant
		}
		vk := verKey(cg.ItemID, cg.V)
		if _, ok := versions[vk]; !ok {
			_, raw, err := s.getVersion(cg.ItemID, cg.V)
			if fatalIO(err) {
				return nil, err
			}
			if err != nil {
				return nil, skip("grant %x: its version: %v", id[:8], err)
			}
			versions[vk] = raw
			if cg, ok = grantOfView(view, me, versions); !ok {
				continue
			}
		}
		grace := false
		ver, ig, err := c.validGrant(st, cg, now)
		if err != nil {
			if ver, ig, err = c.validGrant(st, cg, now.Add(-rewrapGrace)); err != nil {
				continue // the server releases nothing for it: no re-wrap needed
			}
			grace = true
		}
		if ig.GroupRekey >= g.Rekey {
			continue
		}
		if ig.GroupRekey != from && (len(view.Rewraps) == 0 || view.RewrapRekey != from) {
			continue // not openable at from: revoked when the key completes (T7-1)
		}
		out = append(out, rewrapTodo{ver: ver, g: ig, view: view, grace: grace})
	}
	return out, nil
}

// classifyRewraps checks the candidates against fromKey, the key at from:
// one approved at from must name it; one re-wrapped at from carries
// re-wraps verified to it (items.VerifyRewrap). A mismatch skips the job.
func (s *session) classifyRewraps(st *teamlog.State, g teamlog.Group, from uint32, fromKey groupkey.Key, cands []rewrapTodo) ([]rewrapTodo, error) {
	c := s.c
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: group %x rekey %d: %s", errGroupSkip, g.ID[:4], g.Rekey, fmt.Sprintf(format, a...))
	}
	out := make([]rewrapTodo, 0, len(cands))
	for _, t := range cands {
		id, ig := t.g.ID, t.g
		if ig.GroupRekey == from {
			if ig.GroupKeyHash != fromKey.Hash() {
				return nil, skip("grant %x names another key at rekey %d", id[:8], from)
			}
		} else {
			for _, b := range t.view.Rewraps {
				sr, err := wire.UnmarshalSigned(b)
				if err != nil {
					return nil, skip("grant %x: malformed re-wrap: %v", id[:8], err)
				}
				r, err := c.verifyRewrapAt(st, ig, fromKey, sr)
				if err != nil {
					return nil, skip("grant %x: a re-wrap (by %s): %v", id[:8], c.unverified(sr.Signer), err)
				}
				t.rewraps = append(t.rewraps, r)
			}
		}
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b rewrapTodo) int { return bytes.Compare(a.g.ID[:], b.g.ID[:]) })
	return out, nil
}

// ---- bad-wrap reports (P6-15) ----

// maxBadReports is the most bad-wrap reports waiting to be sent; past it
// a new one is dropped (it is retried when found again).
const maxBadReports = 16

// maxReportsSent bounds the memory of reports sent (reportKey): past it
// the memory starts afresh, so a report may at worst be sent again.
const maxReportsSent = 1024

// reportKey is what a report is sent once for: a bad wrap per (group,
// re-key count), a bad re-wrap per (grant, re-key count).
type reportKey struct {
	what  uint8
	group [16]byte
	rekey uint32
	grant [16]byte
}

func keyOfReport(r proto.BadReport) reportKey {
	return reportKey{r.What, r.Group, r.Rekey, r.Grant}
}

// badReports is the client's reports waiting to be sent, oldest first,
// those one sendReports is sending now (inflight, still in pending: no
// other sendReports takes them, review m6), and those sent (or refused
// by the server) since the unlock. Use and GroupJobs reach it from
// their own goroutines: mu guards it.
type badReports struct {
	mu       sync.Mutex
	pending  []proto.BadReport
	inflight map[reportKey]bool
	sent     map[reportKey]bool
}

// queueReport queues r (its signers made distinct, non-zero and at most
// proto.MaxBadSigners) unless one of its key was sent or is waiting, or
// maxBadReports wait already. No I/O: the job rounds send it
// (sendReports), and Use right after the refusal that queued it.
func (c *Client) queueReport(r proto.BadReport) {
	var signers [][32]byte
	for _, s := range r.Signers {
		if s != ([32]byte{}) && !slices.Contains(signers, s) && len(signers) < proto.MaxBadSigners {
			signers = append(signers, s)
		}
	}
	if len(signers) == 0 {
		return
	}
	r.Signers = signers
	k := keyOfReport(r)
	q := &c.reports
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.sent[k] || len(q.pending) >= maxBadReports ||
		slices.ContainsFunc(q.pending, func(p proto.BadReport) bool { return keyOfReport(p) == k }) {
		return
	}
	q.pending = append(q.pending, r)
}

// reportsWaiting reports whether a report waits to be sent.
func (c *Client) reportsWaiting() bool {
	c.reports.mu.Lock()
	defer c.reports.mu.Unlock()
	return len(c.reports.pending) > 0
}

// reportDone takes r out of the waiting reports and remembers it sent.
func (c *Client) reportDone(r proto.BadReport) {
	k := keyOfReport(r)
	q := &c.reports
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending = slices.DeleteFunc(q.pending, func(p proto.BadReport) bool { return keyOfReport(p) == k })
	delete(q.inflight, k)
	if q.sent == nil || len(q.sent) >= maxReportsSent {
		q.sent = make(map[reportKey]bool)
	}
	q.sent[k] = true
}

// takeReports marks the waiting reports no other sendReports is sending
// as in flight and returns them.
func (c *Client) takeReports() []proto.BadReport {
	q := &c.reports
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []proto.BadReport
	for _, r := range q.pending {
		if k := keyOfReport(r); !q.inflight[k] {
			if q.inflight == nil {
				q.inflight = make(map[reportKey]bool)
			}
			q.inflight[k] = true
			out = append(out, r)
		}
	}
	return out
}

// untakeReports puts rs, taken but not sent, back to waiting.
func (c *Client) untakeReports(rs []proto.BadReport) {
	q := &c.reports
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, r := range rs {
		delete(q.inflight, keyOfReport(r))
	}
}

// reportSendHook, when set, runs before each report is sent (tests); an
// error it returns is taken as a failed send.
var reportSendHook func(proto.BadReport) error

// sendReports sends the waiting reports (TypeReportBad), each signed
// now, but those another sendReports is sending (takeReports: Use and
// GroupJobs never both send one). One the server refuses is dropped,
// audited; on a connection failure the rest wait for the next job round
// (the error is returned).
func (s *session) sendReports() error {
	c := s.c
	todo := c.takeReports()
	for i, r := range todo {
		if c.life.Err() != nil {
			c.untakeReports(todo[i:])
			return ErrLocked
		}
		if reportSendHook != nil {
			if err := reportSendHook(r); err != nil {
				c.untakeReports(todo[i:])
				return err
			}
		}
		r.TeamID = c.cfg.TeamID
		sig, err := c.cfg.Keys.Sign(proto.DomainBadReport, r.Marshal())
		if err != nil {
			c.untakeReports(todo[i:])
			return err
		}
		_, err = s.callIO(proto.TypeReportBad, proto.Blob{Data: sig.Marshal()}.Marshal())
		if se := (*ServerError)(nil); err != nil && !errors.As(err, &se) {
			c.untakeReports(todo[i:])
			return err
		}
		if err != nil {
			c.audit(Event{Kind: "team-group-key", Decision: "refused", Detail: fmt.Sprintf("the server refused a report of a bad wrap of group %x at rekey %d: %v", r.Group[:4], r.Rekey, err)})
		}
		c.reportDone(r)
	}
	return nil
}

// sendReportsNow sends the reports waiting, if any, on a connection of
// its own (Use, after a refusal that queued one); a failure leaves them
// for the next job round.
func (c *Client) sendReportsNow(ctx context.Context) {
	if c.reportsWaiting() && c.life.Err() == nil {
		_ = c.do(ctx, func(s *session) error { return s.sendReports() })
	}
}
