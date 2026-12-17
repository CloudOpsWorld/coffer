package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"coffer/internal/team/identity"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// TestVerifyAlert: an alert signed by the node is accepted, with its
// subject's name and fingerprint and its item's name resolved; one signed
// by a member, by a key not in the node set, for another team or with a
// bad signature is refused, and in the mail it is audited refused and
// kept out of the inbox. A real one (an admin removal that makes a tier
// stuck) reaches the admins' inbox.
func TestVerifyAlert(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	carol := tm.kid("carol")
	tm.govern("alice", "bob", teamlog.KindScopeAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: carol}.Marshal()
	})
	tm.govern("alice", "bob", teamlog.KindPolicySet, func(h teamlog.Header) []byte {
		return teamlog.PolicySet{Header: h, Scope: "ops", Tier: teamlog.TierSensitive, K: 2, Ceiling: 3600, ReasonRequired: true}.Marshal()
	})
	tm.govern("alice", "bob", teamlog.KindScopeAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.ScopeAdminChange{Header: h, Scope: "ops", Key: carol}.Marshal()
	})
	c := tm.cl["alice"]
	in := c.Inbox().Alerts
	if len(in) != 1 {
		t.Fatalf("%d alerts in alice's inbox after a stuck tier, want 1", len(in))
	}
	got, err := c.VerifyAlert(in[0])
	if err != nil || got.Rule != proto.RuleStuckTier || got.Scope != "ops" || got.Note != "tier sensitive: 2 admins, needs 3" {
		t.Fatalf("stuck-tier alert %+v %v", got, err)
	}

	item := [16]byte{0x5e}
	c.mu.Lock()
	c.noteNameLocked(item, "db-root")
	c.mu.Unlock()
	a := proto.Alert{TeamID: tm.teamID, Rule: proto.RuleRequestBurst, Time: tm.f.Clock.Now().Unix(), Scope: "ops",
		Subject: tm.kid("bob"), Item: item, Count: 12, Suppressed: 3, Chain: 7}
	got, err = c.VerifyAlert(tm.f.SignAlert(a))
	if err != nil || got.Alert != a || got.SubjectName != "bob" || got.ItemName != "db-root" ||
		got.SubjectFingerprint != identity.Fingerprint(tm.teamID, tm.pubs["bob"]) {
		t.Fatalf("accepted alert %+v %v", got, err)
	}

	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	other := a
	other.TeamID[0] ^= 1
	bad := wire.Sign(stranger, proto.DomainAlert, a.Marshal())
	sg, _ := wire.UnmarshalSigned(tm.f.SignAlert(a))
	sg.Sig[0] ^= 1
	wrongDomain, _ := wire.UnmarshalSigned(tm.f.SignAlert(a))
	wrongDomain.Domain = proto.DomainAlarm
	for name, b := range map[string][]byte{
		"signed by a member":       wire.Sign(tm.ids["bob"].Sign, proto.DomainAlert, a.Marshal()).Marshal(),
		"signed by a stranger key": bad.Marshal(),
		"for another team":         tm.f.SignAlert(other),
		"bad signature":            sg.Marshal(),
		"another domain":           wrongDomain.Marshal(),
		"malformed":                []byte("x"),
	} {
		if _, err := c.VerifyAlert(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
		before := len(c.Inbox().Alerts)
		res := &SyncResult{}
		c.processMail([]proto.Mail{{Kind: proto.MailAlert, Body: b}}, nil, nil, res, tm.f.Clock.Now())
		if len(res.Alerts) != 0 || len(c.Inbox().Alerts) != before {
			t.Errorf("%s: taken from the mail", name)
		}
	}
	if !tm.audited("team-alert", "refused") {
		t.Fatal("a refused alert was not audited")
	}
	res := &SyncResult{}
	c.processMail([]proto.Mail{{Kind: proto.MailAlert, Body: tm.f.SignAlert(a)}}, nil, nil, res, tm.f.Clock.Now())
	if len(res.Alerts) != 1 || !res.InboxDirty || len(c.Inbox().Alerts) != 2 {
		t.Fatalf("a good alert in the mail: %+v, inbox %d", res.Alerts, len(c.Inbox().Alerts))
	}
	// Dropped from the inbox one by one (the agent's team-alerts clear).
	if !c.DropAlert(in[0]) || len(c.Inbox().Alerts) != 1 {
		t.Fatal("DropAlert")
	}
}

// TestInboxAlertsCodec: the alerts are saved apart from the inbox
// (MarshalAlerts), capped at MaxInboxAlerts; an inbox saved before alerts
// existed still decodes.
func TestInboxAlertsCodec(t *testing.T) {
	l := [][]byte{[]byte("a"), []byte("b")}
	got, err := UnmarshalAlerts(MarshalAlerts(l))
	if err != nil || len(got) != 2 || string(got[1]) != "b" {
		t.Fatalf("round trip %q %v", got, err)
	}
	if got, err := UnmarshalAlerts(nil); err != nil || got != nil {
		t.Fatalf("empty: %q %v", got, err)
	}
	if _, err := UnmarshalAlerts(MarshalAlerts(make([][]byte, MaxInboxAlerts+1))); err == nil {
		t.Fatal("over the cap accepted")
	}
	in := Inbox{Requests: [][]byte{[]byte("r")}, Alerts: l}
	back, err := UnmarshalInbox(in.Marshal())
	if err != nil || len(back.Requests) != 1 || back.Alerts != nil {
		t.Fatalf("the inbox field carries no alerts: %+v %v", back, err)
	}
}
