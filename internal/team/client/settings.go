package client

import (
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
// decode).
type VerifiedSetting struct {
	Setting    proto.Setting
	Body       []byte
	Signers    [][32]byte
	Pending    bool
	Unverified bool
	Reason     string
}

// SignSetting signs st (its TeamID set to this team's) and posts it
// (TypePostSetting). It sends exactly the setting given, once: the user
// confirmed those bytes, so a refusal (CodeRefused for another change
// waiting at that sequence, F21) is returned, never retried or rebuilt.
// The answer must count this signature and need proto.SettingSigners.
func (c *Client) SignSetting(ctx context.Context, st proto.Setting) (proto.SettingResult, error) {
	st.TeamID = c.cfg.TeamID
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

// Settings lists the settings of kind the server holds (the decoy marks
// of scope, or the thresholds with scope ""), each checked against the
// verified state (verifySetting). The server answers an empty list to
// anyone not entitled to read them.
func (c *Client) Settings(ctx context.Context, kind uint8, scope string) ([]VerifiedSetting, error) {
	q := proto.SettingsReq{Kind: kind, Scope: scope}
	if _, err := proto.UnmarshalSettingsReq(q.Marshal()); err != nil {
		return nil, err
	}
	if c.State() == nil {
		return nil, ErrNoHead
	}
	var l proto.SettingList
	err := c.do(ctx, func(s *session) error {
		b, err := s.call(proto.TypeSettings, q.Marshal())
		if err != nil {
			return err
		}
		l, err = proto.UnmarshalSettingList(b)
		return err
	})
	if err != nil {
		return nil, err
	}
	st := c.State()
	out := make([]VerifiedSetting, 0, len(l.Entries))
	for _, e := range l.Entries {
		out = append(out, c.verifySetting(st, q, e))
	}
	return out, nil
}

// verifySetting checks a served entry on st: its body is a setting of
// this team, of q's kind (and scope); each signature (distinct, sorted:
// the decoder's) is by a member of st, verifies over the body under
// proto.DomainSetting, and is by an eligible signer (a team admin for the
// thresholds, an admin of the scope for a decoy mark); an applied entry
// has proto.SettingSigners of them, a pending one fewer.
func (c *Client) verifySetting(st *teamlog.State, q proto.SettingsReq, e proto.SettingEntry) VerifiedSetting {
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
	}
	for _, sg := range e.Sigs {
		m, ok := st.Members[sg.Signer]
		if !ok {
			return bad("signed by key %x, not a member", sg.Signer[:8])
		}
		if sg.Domain != proto.DomainSetting || sg.Verify(m.Public.Sign) != nil {
			return bad("the signature of %s does not verify", c.MemberName(sg.Signer))
		}
		switch {
		case set.Kind == proto.SettingAlertRules && !st.TeamAdmins[sg.Signer]:
			return bad("signed by %s, not a team admin", c.MemberName(sg.Signer))
		case set.Kind == proto.SettingDecoy && !slices.Contains(st.ScopeAdmins(set.Scope), sg.Signer):
			return bad("signed by %s, not an admin of %q", c.MemberName(sg.Signer), set.Scope)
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
	return v
}
