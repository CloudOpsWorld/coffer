package client

import (
	"errors"
	"fmt"

	"coffer/internal/team/identity"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Alert is a verified server alert (P6-8), with what this client knows
// of its subject and item: the subject's directory name and fingerprint
// (empty for none, or a member this client never saw) and the item's
// name (empty when not known here; the server never names items).
type Alert struct {
	proto.Alert
	SubjectName        string
	SubjectFingerprint string
	ItemName           string
}

// VerifyAlert checks a MailAlert body: a wire.Signed under
// proto.DomainAlert by the key of a node of the verified state whose role
// is RoleLog or RoleShard, holding a strict proto.Alert of this team.
func (c *Client) VerifyAlert(body []byte) (Alert, error) {
	s, err := wire.UnmarshalSigned(body)
	if err != nil {
		return Alert{}, fmt.Errorf("team: malformed alert: %w", err)
	}
	if s.Domain != proto.DomainAlert {
		return Alert{}, errors.New("team: not an alert")
	}
	st := c.State()
	if st == nil {
		return Alert{}, errors.New("team: no verified state to check an alert against")
	}
	var signer *teamlog.Node
	for i, n := range st.Nodes {
		if (n.Role == teamlog.RoleLog || n.Role == teamlog.RoleShard) && wire.KeyID(n.Key) == s.Signer {
			signer = &st.Nodes[i]
			break
		}
	}
	if signer == nil {
		return Alert{}, errors.New("team: alert not signed by a server of this team")
	}
	if err := s.Verify(signer.Key); err != nil {
		return Alert{}, fmt.Errorf("team: alert signature: %w", err)
	}
	a, err := proto.UnmarshalAlert(s.Body)
	if err != nil {
		return Alert{}, fmt.Errorf("team: malformed alert: %w", err)
	}
	if a.TeamID != c.cfg.TeamID {
		return Alert{}, errors.New("team: alert for another team")
	}
	out := Alert{Alert: a}
	if a.Subject != ([32]byte{}) {
		if p, name, ok := c.Member(a.Subject); ok {
			out.SubjectName, out.SubjectFingerprint = name, identity.Fingerprint(c.cfg.TeamID, p)
		}
	}
	if a.Item != ([16]byte{}) {
		c.mu.Lock()
		out.ItemName = c.names[a.Item]
		c.mu.Unlock()
	}
	return out, nil
}

// DropAlert removes an alert from the inbox (seen by the user).
func (c *Client) DropAlert(b []byte) bool {
	return c.dropInbox(func(in *Inbox) *[][]byte { return &in.Alerts }, b)
}
