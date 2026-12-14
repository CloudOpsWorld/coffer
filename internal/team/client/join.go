package client

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"coffer/internal/team/identity"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Invites, join requests, the knock key of a newcomer, and the clock
// (spec §9.2, §10.2).

// Invite registers a one-time invite token until notAfter under this
// admin's signed approval naming scope ("" for none), with the invite's
// own knock key (the code carries it instead of the team's; the server
// accepts it at the knock for the invite and the admission that follows).
func (c *Client) Invite(ctx context.Context, token [32]byte, knock []byte, notAfter time.Time, scope string) error {
	a := proto.InviteApproval{TeamID: c.cfg.TeamID, TokenHash: sha256.Sum256(token[:]), NotAfter: notAfter.Unix(), Scope: scope}
	sa, err := c.cfg.Keys.Sign(proto.DomainInvite, a.Marshal())
	if err != nil {
		return err
	}
	return c.do(ctx, func(s *session) error {
		_, err := s.call(proto.TypeInvite, proto.Invite{Approval: sa.Marshal(), Knock: knock}.Marshal())
		return err
	})
}

// CancelInvite deletes the invite of tokenHash, with its knock key (the
// inviting admin, a team admin, or an admin of its scope; unused, or used
// but not yet admitted).
func (c *Client) CancelInvite(ctx context.Context, tokenHash [32]byte) error {
	sc, err := c.cfg.Keys.Sign(proto.DomainInviteCancel, proto.InviteCancel{TeamID: c.cfg.TeamID, TokenHash: tokenHash}.Marshal())
	if err != nil {
		return err
	}
	return c.do(ctx, func(s *session) error {
		_, err := s.call(proto.TypeInviteCancel, sc.Marshal())
		return err
	})
}

// JoinRequestInfo is a join request from the inbox, decoded and checked.
type JoinRequestInfo struct {
	Public identity.Public
	Name   string // self-asserted: the fingerprint identifies the newcomer
	Time   time.Time
	// The invite it used, from the inviting admin's signed approval.
	Inviter     [32]byte
	InviterName string
	Scope       string
	InviteEnds  time.Time
}

// ErrInvite: a join request whose invite approval does not verify.
var ErrInvite = errors.New("team: the join request's invite is not signed by an admin of this team")

// DescribeJoin decodes a join request from the inbox and checks the
// invite approval it carries against the verified state (the server
// attaches it, so none of this is taken on its word):
//   - our domain (N1), this team, a valid signature;
//   - by a current team admin, or by a current admin of the scope the
//     approval names (the server enforces the same at registration);
//   - the request arrived (the server's recorded time) before the
//     approval's NotAfter, and that time is not ahead of this computer's
//     clock by more than teamlog.MaxHeadSkew;
//   - the newcomer signed its JoinClaim over this approval's token hash,
//     so the approval is the one of the invite the newcomer answered.
func (c *Client) DescribeJoin(b []byte) (JoinRequestInfo, error) {
	j, err := proto.UnmarshalJoin(b)
	if err != nil {
		return JoinRequestInfo{}, err
	}
	p, err := identity.UnmarshalPublic(j.Public)
	if err != nil {
		return JoinRequestInfo{}, err
	}
	out := JoinRequestInfo{Public: p, Name: j.Name, Time: time.Unix(j.Time, 0)}
	bad := func(why string) (JoinRequestInfo, error) { return out, fmt.Errorf("%w: %s", ErrInvite, why) }
	st := c.State()
	if st == nil {
		return out, ErrNoHead
	}
	sa, err := wire.UnmarshalSigned(j.Invite)
	if err != nil || sa.Domain != proto.DomainInvite {
		return bad("no invite approval")
	}
	a, err := proto.UnmarshalInviteApproval(sa.Body)
	if err != nil || a.TeamID != c.cfg.TeamID {
		return bad("the approval is not for this team")
	}
	m, ok := st.Members[sa.Signer]
	if !ok || sa.Verify(m.Public.Sign) != nil {
		return bad("the approval is not signed by a current member")
	}
	if !st.TeamAdmins[sa.Signer] && (a.Scope == "" || !st.Scopes[a.Scope][sa.Signer]) {
		return bad("the approval is not signed by a team admin or an admin of its scope")
	}
	if j.Time >= a.NotAfter {
		return bad("the request came after the invite expired")
	}
	if time.Unix(j.Time, 0).After(c.Now().Add(teamlog.MaxHeadSkew)) {
		return bad("the request's time is in the future")
	}
	claim := proto.JoinClaim{TeamID: c.cfg.TeamID, TokenHash: a.TokenHash, Public: j.Public, Name: j.Name}.Marshal()
	if (wire.Signed{Alg: wire.AlgEd25519, Signer: wire.KeyID(p.Sign), Domain: proto.DomainJoin, Body: claim, Sig: j.Sig}).Verify(p.Sign) != nil {
		return bad("the newcomer did not sign for this invite")
	}
	out.Inviter, out.InviterName, out.Scope, out.InviteEnds = sa.Signer, m.Name, a.Scope, time.Unix(a.NotAfter, 0)
	return out, nil
}

// pruneJoins drops the join requests whose newcomer the verified log
// already lists as a member (both admins signed).
func (c *Client) pruneJoins(res *SyncResult) {
	st := c.State()
	if st == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var keep [][]byte
	for _, b := range c.inbox.Joins {
		if j, err := proto.UnmarshalJoin(b); err == nil {
			if p, err := identity.UnmarshalPublic(j.Public); err == nil && isMember(st, wire.KeyID(p.Sign)) {
				res.InboxDirty = true
				continue
			}
		}
		keep = append(keep, b)
	}
	c.inbox.Joins = keep
}

func isMember(st *teamlog.State, id [32]byte) bool {
	if st == nil {
		return false
	}
	_, ok := st.Members[id]
	return ok
}

// fetchKnock asks for the team's current knock key (sealed to this
// member) on s and installs it if newer (res.Knock).
func (c *Client) fetchKnock(s *session, res *SyncResult) error {
	b, err := s.call(proto.TypeKnockKey, nil)
	if err != nil {
		return err
	}
	sl, err := proto.UnmarshalSealed(b)
	if err != nil {
		return fmt.Errorf("%w: malformed knock key", ErrRefused)
	}
	k, err := c.cfg.Keys.Open(proto.InfoKnock, sl.Sealed)
	if err != nil {
		return fmt.Errorf("%w: the knock key does not open", ErrRefused)
	}
	if c.cfg.Keys.SetKnock(k, int64(sl.N)) {
		res.Knock = true
	}
	return nil
}

// headSlack is how old a head the server serves may honestly be: it
// makes a new one RepublishAfter (4 min) after the last, plus co-signing.
const headSlack = teamlog.MaxHeadSkew

// noteHeadTime records the newest head's time as served, with this
// computer's clock at its arrival.
func (c *Client) noteHeadTime(t int64) {
	now := c.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seenHead, c.seenAt = time.Unix(t, 0), now
}

// ClockOffset compares this computer's clock with the newest head the
// server served (at the moment it arrived), accepted or not. It reports
// the least the clock is off by (positive: this computer is ahead), and
// ok only when the head tells: a head from the future means this clock
// is behind by at least that much; a head older than a server serves
// (headSlack) means it is ahead by at least the excess. A head a few
// minutes old is normal and tells nothing.
func (c *Client) ClockOffset() (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenAt.IsZero() {
		return 0, false
	}
	d := c.seenAt.Sub(c.seenHead).Truncate(time.Second)
	switch {
	case d <= -2*time.Second: // a second of rounding (head times are whole seconds)
		return d, true
	case d > headSlack:
		return d - headSlack, true
	}
	return 0, false
}
