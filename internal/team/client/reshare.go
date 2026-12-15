package client

// Re-share jobs (P2-6, P2-13, P2-14, P2-16): when a scope's admins or its
// policy k change, the server opens a job per current version, moving its
// sharing from the current complete epoch (from) to a new one (to). This
// member's part: as a holder of from, send its sub-shares, sealed to each
// holder of to (items.NewSubShares); as a holder of to, once the senders
// are frozen, derive its new share from theirs (items.DeriveShare) and post
// its record. Nothing here combines shares into a_v: shamir.Combine is
// only in items.GrantKey.
//
// Trust: every job is checked against the verified state first
// (items.CheckJob): to must be exactly the def the state gives (the
// scope's current admins as holders, the policy k as K), so a server
// cannot slip in a holder who is not an admin. A sender takes from only
// if it is, byte for byte, the def of its own verified share record
// (GetShare). A new holder that held no share of from cannot check from
// that way; its anchors are the senders' signatures over the from def's
// hash (items.VerifySubShare) and that the senders are from.K distinct
// holders of from who are admins of the scope now. A wrong from there
// gives a share that does not combine (a corrupt epoch, P2-17), and
// discloses nothing: the derived share is sealed to its holder.
//
// Locking: the crypto runs inside Keys.With and every network call
// outside it, as putOnce does; c.life is checked between jobs.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// newSubShares is items.NewSubShares; a var so a test can stand in a
// sender whose sub-shares are wrong (P2-17).
var newSubShares = items.NewSubShares

// maxReshareRounds bounds the job listings of one Reshare: a round that
// did something lists again (a send may have frozen the senders, so a
// derive follows; More leaves jobs for later rounds), a round that did
// nothing ends it.
const maxReshareRounds = 16

// ReshareDone is one re-share job this member did, for the audit (P2-16,
// P2-17): the item version and the epoch built. For a sent job, Senders is
// this member and SubShareHashes the SHA-256 of each signed sub-share it
// sent, in the new def's holder order. For a derived job, Senders is the
// frozen senders, ascending, and SubShareHashes the SHA-256 of the signed
// sub-share of each that the new share was derived from, in that order.
type ReshareDone struct {
	ItemID         [16]byte
	V              uint64
	Epoch          uint32
	Senders        [][32]byte
	SubShareHashes [][32]byte
}

// ReshareResult is what one Reshare did.
type ReshareResult struct{ Sent, Derived []ReshareDone }

// errSkip marks a job left until the next sync: it does not match the
// verified state, or the server refused a step of it.
var errSkip = errors.New("team: re-share job skipped")

// Reshare runs this member's re-share jobs (ReshareJobs), each checked
// against the verified state; a job that does not match it, or that the
// server refuses, is skipped until the next sync (a refused job is
// audited). Only a connection failure or a lock (ErrLocked) ends it with
// an error; what it did before is returned either way.
func (c *Client) Reshare(ctx context.Context) (ReshareResult, error) {
	var res ReshareResult
	st := c.State()
	if st == nil {
		return res, ErrNoHead
	}
	err := c.do(ctx, func(s *session) error {
		for range maxReshareRounds {
			b, err := s.call(proto.TypeReshareJobs, nil)
			if err != nil {
				return err
			}
			l, err := proto.UnmarshalJobList(b)
			if err != nil {
				return fmt.Errorf("%w: malformed job list: %v", ErrRefused, err)
			}
			did := false
			for _, j := range l.Jobs {
				if c.life.Err() != nil {
					return ErrLocked
				}
				done, sent, err := s.runJob(st, j)
				switch {
				case fatalIO(err):
					return err
				case err != nil:
					c.audit(Event{Kind: "team-reshare", Decision: "refused", Detail: err.Error()})
				case sent:
					res.Sent, did = append(res.Sent, done), true
				default:
					res.Derived, did = append(res.Derived, done), true
				}
			}
			if !did {
				return nil
			}
		}
		return nil
	})
	if c.life.Err() != nil {
		return res, ErrLocked
	}
	return res, err
}

// callIO is s.call with a connection failure marked errTransient.
func (s *session) callIO(typ uint16, body []byte) ([]byte, error) {
	b, err := s.call(typ, body)
	if err != nil {
		if se := (*ServerError)(nil); !errors.As(err, &se) && !errors.Is(err, ErrLocked) {
			err = fmt.Errorf("%w: %w", errTransient, err)
		}
	}
	return b, err
}

// holds reports whether id holds a share of def.
func holds(def items.ShareDef, id [32]byte) bool {
	return slices.ContainsFunc(def.Holders, func(h items.Holder) bool { return h.Key == id })
}

// runJob does one job on st: it sends (sent true) or derives. A job that
// does not check out is errSkip (wrapped with why); a server refusal is
// returned as it is.
func (s *session) runJob(st *teamlog.State, j proto.Job) (done ReshareDone, sent bool, err error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	skip := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", errSkip, fmt.Sprintf(format, a...))
	}
	from, err := items.UnmarshalShareDef(j.From)
	if err != nil {
		return done, false, skip("from def: %v", err)
	}
	to, err := items.UnmarshalShareDef(j.To)
	if err != nil {
		return done, false, skip("to def: %v", err)
	}
	ver, signed, err := s.getVersion(from.ItemID, from.V)
	if err != nil {
		return done, false, err
	}
	sv, err := wire.UnmarshalSigned(signed)
	if err != nil {
		return done, false, skip("version: %v", err)
	}
	if err := items.CheckJob(st, ver, items.VersionHash(sv), from, to); err != nil {
		return done, false, skip("item %x version %d epoch %d: %v", ver.ItemID[:8], ver.V, to.Epoch, err)
	}
	done = ReshareDone{ItemID: ver.ItemID, V: ver.V, Epoch: to.Epoch}
	var rec items.ShareRecord
	if holds(from, me) {
		// from must be the def of this member's own verified record.
		ms, err := s.getShare(ver, signed)
		if err != nil {
			return done, false, err
		}
		if ms.Epoch != from.Epoch || !bytes.Equal(ms.Def, j.From) {
			return done, false, skip("item %x version %d: the job's from def is not the current epoch's", ver.ItemID[:8], ver.V)
		}
		if _, rec, err = c.verifyShare(ver, signed, ms); err != nil {
			return done, false, skip("share record: %v", err)
		}
	}
	switch {
	case j.MustSend && !j.MustDerive:
		done.Senders = [][32]byte{me}
		done.SubShareHashes, err = s.send(st, ver, from, rec, to)
		return done, true, err
	case j.MustDerive && !j.MustSend:
		done.Senders = slices.Clone(j.Senders)
		done.SubShareHashes, err = s.derive(st, ver, from, to, j.Senders)
		return done, false, err
	}
	return done, false, skip("a job neither to send nor to derive")
}

// send makes and posts this member's sub-shares of the job from → to
// (rec: its own verified record of from). The recipients' keys come from
// the verified state only (to's holders are its admins: CheckJob).
func (s *session) send(st *teamlog.State, ver items.Version, from items.ShareDef, rec items.ShareRecord, to items.ShareDef) ([][32]byte, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	if rec.Holder != me || !IsAdminOf(st, me, ver.Scope) {
		return nil, fmt.Errorf("%w: not a holder of epoch %d who is an admin of the scope now", errSkip, from.Epoch)
	}
	recipients := make(map[[32]byte]identity.Public, len(to.Holders))
	for _, h := range to.Holders {
		m, ok := st.Members[h.Key]
		if !ok {
			return nil, fmt.Errorf("%w: a holder of epoch %d is not a member", errSkip, to.Epoch)
		}
		recipients[h.Key] = m.Public
	}
	var subs []wire.Signed
	err := c.cfg.Keys.With(func(id *identity.Identity) error {
		var err error
		subs, err = newSubShares(ver, from, rec, to, id, recipients)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: sub-shares: %v", errSkip, err)
	}
	var l proto.SubShareList
	hashes := make([][32]byte, len(subs))
	for i, sg := range subs {
		b := sg.Marshal()
		l.Signed = append(l.Signed, b)
		hashes[i] = sha256.Sum256(b)
	}
	if _, err := s.callIO(proto.TypePostSubShares, l.Marshal()); err != nil {
		return nil, err
	}
	return hashes, nil
}

// derive fetches the frozen senders' sub-shares addressed to this member,
// checks each (items.VerifySubShare with the sender's key on the verified
// state), derives its share of to from exactly them and posts its record.
// The senders must be from.K distinct holders of from who are admins of
// the scope now (P2-14).
func (s *session) derive(st *teamlog.State, ver items.Version, from, to items.ShareDef, senders [][32]byte) ([][32]byte, error) {
	c, me := s.c, s.c.cfg.Keys.KeyID()
	if !holds(to, me) {
		return nil, fmt.Errorf("%w: not a holder of epoch %d", errSkip, to.Epoch)
	}
	if len(senders) != int(from.K) {
		return nil, fmt.Errorf("%w: %d senders, epoch %d needs %d", errSkip, len(senders), from.Epoch, from.K)
	}
	for i, id := range senders {
		if !holds(from, id) || !IsAdminOf(st, id, ver.Scope) || i > 0 && bytes.Compare(senders[i-1][:], id[:]) >= 0 {
			return nil, fmt.Errorf("%w: a sender is not a holder of epoch %d who is an admin of the scope now", errSkip, from.Epoch)
		}
	}
	b, err := s.callIO(proto.TypeGetSubShares, proto.GetSubShares{ItemID: ver.ItemID, V: ver.V, Epoch: to.Epoch}.Marshal())
	if err != nil {
		return nil, err
	}
	l, err := proto.UnmarshalSubShareList(b)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed sub-shares: %v", errSkip, err)
	}
	type got struct {
		sub  items.SubShare
		hash [32]byte
	}
	by := make(map[[32]byte]got, len(senders))
	for _, raw := range l.Signed {
		sg, err := wire.UnmarshalSigned(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: a sub-share: %v", errSkip, err)
		}
		if !slices.Contains(senders, sg.Signer) {
			return nil, fmt.Errorf("%w: a sub-share from a sender not frozen", errSkip)
		}
		if _, dup := by[sg.Signer]; dup {
			return nil, fmt.Errorf("%w: two sub-shares from one sender", errSkip)
		}
		sub, err := items.VerifySubShare(c.cfg.TeamID, sg, from, to, st.Members[sg.Signer].Public.Sign)
		if err != nil {
			return nil, fmt.Errorf("%w: a sub-share: %v", errSkip, err)
		}
		if sub.Recipient != me {
			return nil, fmt.Errorf("%w: a sub-share for another holder", errSkip)
		}
		by[sg.Signer] = got{sub, sha256.Sum256(raw)}
	}
	if len(by) != len(senders) {
		return nil, fmt.Errorf("%w: %d of the %d senders' sub-shares", errSkip, len(by), len(senders))
	}
	subs := make([]items.SubShare, len(senders))
	hashes := make([][32]byte, len(senders))
	for i, id := range senders {
		subs[i], hashes[i] = by[id].sub, by[id].hash
	}
	var rec wire.Signed
	err = c.cfg.Keys.With(func(id *identity.Identity) error {
		var err error
		rec, err = items.DeriveShare(ver, from, to, subs, id)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: derive: %v", errSkip, err)
	}
	if _, err := s.callIO(proto.TypePostShare, proto.Blob{Data: rec.Marshal()}.Marshal()); err != nil {
		return nil, err
	}
	return hashes, nil
}
