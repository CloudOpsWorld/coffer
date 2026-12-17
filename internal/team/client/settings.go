package client

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
)

// Settings (P6-14): decoy marks and alert thresholds, signed by two
// admins and held by the server outside the log. The client signs a
// setting it was given, and checks every setting the server serves
// against its verified state.

// VerifiedSetting is a setting the server holds, as checked here: its
// decoded body, the signers whose signatures count, and whether it waits
// for more. Unverified marks one that failed a check, with Reason; its
// Setting is then only what the server claims (zero if the body does not
// decode). NoHistory marks one Unverified only because the roles at its
// LogSize are not known here (teamlog.RoleHistory does not cover it):
// every other check passed.
type VerifiedSetting struct {
	Setting    proto.Setting
	Body       []byte
	Signers    [][32]byte
	Pending    bool
	Unverified bool
	NoHistory  bool
	BelowFloor bool // Unverified: thresholds looser than the defaults (never legitimate before plan 4)
	Reason     string
}

// SignSetting signs st (its TeamID set to this team's; a LogSize of 0
// set to the verified log's size, as the first signer does) and posts it
// (TypePostSetting). A LogSize past the verified log is refused: this
// member never vouches for roles it has not verified. It sends exactly the setting given, once: the user
// confirmed those bytes, so a refusal (CodeRefused for another change
// waiting at that sequence, F21) is returned, never retried or rebuilt.
// The answer must count this signature and need proto.SettingSigners.
func (c *Client) SignSetting(ctx context.Context, st proto.Setting) (proto.SettingResult, error) {
	st.TeamID = c.cfg.TeamID
	cur := c.State()
	if cur == nil {
		return proto.SettingResult{}, ErrNoHead
	}
	if st.LogSize == 0 {
		st.LogSize = cur.Seq
	}
	if st.LogSize > cur.Seq {
		return proto.SettingResult{}, fmt.Errorf("%w: log size %d is past this computer's verified log (%d)", ErrRefused, st.LogSize, cur.Seq)
	}
	body := st.Marshal()
	if _, err := proto.UnmarshalSetting(body); err != nil {
		return proto.SettingResult{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	sig, err := c.cfg.Keys.Sign(proto.DomainSetting, body)
	if err != nil {
		return proto.SettingResult{}, err
	}
	var r proto.SettingResult
	err = c.do(ctx, func(s *session) error {
		b, err := s.call(proto.TypePostSetting, proto.Blob{Data: sig.Marshal()}.Marshal())
		if err != nil {
			return err
		}
		r, err = proto.UnmarshalSettingResult(b)
		return err
	})
	if err != nil {
		return proto.SettingResult{}, err
	}
	if r.Need != proto.SettingSigners || r.Have == 0 || r.Applied != (r.Have >= r.Need) {
		return r, fmt.Errorf("%w: the server answered %d of %d signatures (applied %v); a setting needs %d (your signature was sent)",
			ErrRefused, r.Have, r.Need, r.Applied, proto.SettingSigners)
	}
	return r, nil
}

// maxSettingPages caps the pages of one Settings listing: a scope's
// decoy marks, MaxSettingList entries a page (at least MaxSettingList/2
// items), so about 2^17 items.
const maxSettingPages = 1024

// Settings lists the settings of kind the server holds (the decoy marks
// of scope, page by page, or the thresholds with scope ""), each checked
// against the verified state (verifySetting). The server answers an empty
// list to anyone not entitled to read them.
func (c *Client) Settings(ctx context.Context, kind uint8, scope string) ([]VerifiedSetting, error) {
	q := proto.SettingsReq{Kind: kind, Scope: scope}
	if _, err := proto.UnmarshalSettingsReq(q.Marshal()); err != nil {
		return nil, err
	}
	if c.State() == nil {
		return nil, ErrNoHead
	}
	var entries []proto.SettingEntry
	err := c.do(ctx, func(s *session) error {
		entries = nil
		var err error
		entries, err = settingPages(s, q)
		return err
	})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	st, roles := c.st, c.roles.Clip()
	c.mu.Unlock()
	out := make([]VerifiedSetting, 0, len(entries))
	for _, e := range entries {
		out = append(out, c.verifySetting(st, &roles, q, e))
	}
	return out, nil
}

// Decoys lists the decoy marks of scope the server holds, applied and
// waiting, each verified (Settings): to an admin of scope; anyone else
// gets none.
func (c *Client) Decoys(ctx context.Context, scope string) ([]VerifiedSetting, error) {
	return c.Settings(ctx, proto.SettingDecoy, scope)
}

// settingPages reads every page of q's settings. The thresholds have one
// page. A decoy page's entries name items in ascending order (an item's
// applied entry, then its waiting one), all above the page's cursor, and
// the next page starts after its last item; a server that breaks this,
// or pages past maxSettingPages, is refused (it could make the listing
// loop or repeat).
func settingPages(s *session, q proto.SettingsReq) ([]proto.SettingEntry, error) {
	var out []proto.SettingEntry
	for range maxSettingPages {
		b, err := s.call(proto.TypeSettings, q.Marshal())
		if err != nil {
			return nil, err
		}
		l, err := proto.UnmarshalSettingList(b)
		if err != nil {
			return nil, err
		}
		if q.Kind != proto.SettingDecoy {
			if l.More {
				return nil, fmt.Errorf("%w: the server pages the alert thresholds", ErrRefused)
			}
			return l.Entries, nil
		}
		last, lastPending := q.After, true
		for i, e := range l.Entries {
			set, err := proto.UnmarshalSetting(e.Body)
			if err != nil {
				return nil, fmt.Errorf("%w: a decoy setting that does not decode: %v", ErrRefused, err)
			}
			// Ascending; the same item twice only as its applied entry,
			// then its waiting one.
			if c := bytes.Compare(set.Item[:], last[:]); c < 0 || c == 0 && (i == 0 || lastPending || !e.Pending) {
				return nil, fmt.Errorf("%w: the server's decoy settings are out of order", ErrRefused)
			}
			last, lastPending = set.Item, e.Pending
		}
		out = append(out, l.Entries...)
		if !l.More {
			return out, nil
		}
		if len(l.Entries) == 0 {
			return nil, fmt.Errorf("%w: the server's decoy settings page is empty but says more follow", ErrRefused)
		}
		q.After = last
	}
	return nil, fmt.Errorf("%w: the server's decoy settings run past %d pages", ErrRefused, maxSettingPages)
}

// verifySetting checks a served entry on st, the verified state, and
// roles, its role history: its body is a setting of this team, of q's
// kind (and scope), signed at a log size no later than st's; each
// signature (distinct, sorted: the decoder's) is by a key the log ever
// admitted (a member since removed included), verifies over the body
// under proto.DomainSetting, and is by a signer eligible at the
// setting's LogSize (a team admin for the thresholds, an admin of the
// scope for a decoy mark), and, for a waiting one, still eligible on st;
// an applied entry has proto.SettingSigners of them, a pending one
// fewer. An applied setting stays verified when a signer is demoted or
// removed later. A LogSize roles does not cover: NoHistory. Thresholds
// with any rule looser than its default: BelowFloor.
func (c *Client) verifySetting(st *teamlog.State, roles *teamlog.RoleHistory, q proto.SettingsReq, e proto.SettingEntry) VerifiedSetting {
	v := VerifiedSetting{Body: e.Body, Pending: e.Pending}
	bad := func(format string, a ...any) VerifiedSetting {
		v.Unverified, v.Reason, v.Signers = true, fmt.Sprintf(format, a...), nil
		return v
	}
	set, err := proto.UnmarshalSetting(e.Body)
	if err != nil {
		return bad("malformed setting: %v", err)
	}
	v.Setting = set
	switch {
	case set.TeamID != c.cfg.TeamID:
		return bad("a setting of another team")
	case set.Kind != q.Kind || set.Scope != q.Scope:
		return bad("a setting of another kind or scope than asked for")
	case set.LogSize > st.Seq:
		return bad("signed at log size %d, past this computer's verified log (%d): sync and look again", set.LogSize, st.Seq)
	}
	if set.Kind == proto.SettingAlertRules {
		// The floor (P6-9): until plan 4 thresholds only tighten from the
		// defaults, so a looser one is never genuine, whoever signed it
		// (two keys once admins, signing with an old LogSize).
		for i, r := range set.Rules {
			if d := proto.DefaultRules()[i]; !proto.MoreSensitive(d, r) {
				v = bad("%s is looser than its default (thresholds only tighten until plan 4)", proto.RuleName(r.Rule))
				v.BelowFloor = true
				return v
			}
		}
	}
	known := roles.Covers(set.LogSize)
	for _, sg := range e.Sigs {
		pub, _, ok := c.Member(sg.Signer)
		if !ok {
			return bad("signed by key %x, never a member", sg.Signer[:8])
		}
		if sg.Domain != proto.DomainSetting || sg.Verify(pub.Sign) != nil {
			return bad("the signature of %s does not verify", c.MemberName(sg.Signer))
		}
		switch {
		case !known:
		case set.Kind == proto.SettingAlertRules && !roles.TeamAdminAt(sg.Signer, set.LogSize):
			return bad("signed by %s, not a team admin at log size %d", c.MemberName(sg.Signer), set.LogSize)
		case set.Kind == proto.SettingDecoy && !roles.ScopeAdminAt(set.Scope, sg.Signer, set.LogSize):
			return bad("signed by %s, not an admin of %q at log size %d", c.MemberName(sg.Signer), set.Scope, set.LogSize)
		case e.Pending && set.Kind == proto.SettingAlertRules && !st.TeamAdmins[sg.Signer]:
			return bad("waiting with the signature of %s, no longer a team admin", c.MemberName(sg.Signer))
		case e.Pending && set.Kind == proto.SettingDecoy && !slices.Contains(st.ScopeAdmins(set.Scope), sg.Signer):
			return bad("waiting with the signature of %s, no longer an admin of %q", c.MemberName(sg.Signer), set.Scope)
		}
		v.Signers = append(v.Signers, sg.Signer)
	}
	// The decoder gives at least one signer, and each counted one is here.
	switch n := len(v.Signers); {
	case e.Pending && n >= proto.SettingSigners:
		return bad("waiting with %d signatures, which is already enough", n)
	case !e.Pending && n < proto.SettingSigners:
		return bad("applied with %d of %d signatures", n, proto.SettingSigners)
	}
	if !known {
		v = bad("the admin roles at log size %d are not known on this computer (it knows %d to %d)", set.LogSize, roles.From(), roles.At())
		v.NoHistory = true
	}
	return v
}
