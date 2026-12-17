package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

const (
	// AlertCooldown is how long after an alert of a rate rule (rules 1-5)
	// another with the same key is only counted (P6-8).
	AlertCooldown = time.Hour
	// MaxHeldAlerts caps the alerts from this server waiting in one
	// admin's mailbox: past it the oldest waiting alert is evicted for
	// the new one (Review Focus 2).
	MaxHeldAlerts = 256
	// alertKeyPrune: past this many cooldown keys, raise forgets the
	// expired keys that hold no suppressed count.
	alertKeyPrune = 4096
)

// alertKey is a rate-rule alert's cooldown key. Source is part of it
// (F5), so each refusing source gets its own alert.
type alertKey struct {
	rule    uint8
	scope   string
	subject [32]byte
	item    [16]byte
	source  string
}

// alertCool is one key's cooldown: when its last alert was raised and
// how many raises were held back since, which the next alert carries.
type alertCool struct {
	last       time.Time
	suppressed uint32
}

// raise signs alert a and mails it to its recipients (alertRecipients),
// stamped with the team and the time now. Call with s.mu held: it signs
// (one Ed25519 signature for the chain and one per recipient) and writes
// to the store, never network I/O.
//
// With cooldown (the rate rules 1-5) an alert whose key (alertKey) had an
// alert within AlertCooldown is only counted; the next alert of that key
// carries the count in Suppressed. The event rules (7, 9, 10, 11) pass
// false and are raised each time.
//
// The alert is recorded first (a KindAlert record whose Body is the alert
// signed with Dropped 0, Chain naming the record itself). The action that
// raised it is already recorded, so a failed record is logged and the
// alert still delivered, with Chain proto.NoChain (F22).
//
// Each recipient gets a body signed for it (F6), whose Dropped is the
// number of alerts to it evicted or not delivered since the server
// started (memory only, P6-23). One already holding MaxHeldAlerts alerts
// from this server first loses the oldest of them (EvictOldestFrom), and
// at a full mailbox (maxMailbox) an alert evicts only an older alert, or
// is not delivered (F7): it never takes a request's or an approval's
// place. A delivery failure is logged and counted, not retried; the
// chain keeps every alert (team report shows the dropped ones).
func (s *Server) raise(a proto.Alert, cooldown bool) {
	if s.cur == nil {
		return
	}
	now := s.now()
	a.TeamID, a.Time, a.Suppressed, a.Dropped = s.cur.TeamID, now.Unix(), 0, 0
	if cooldown {
		k := alertKey{a.Rule, a.Scope, a.Subject, a.Item, a.Source}
		c, ok := s.alertCools[k]
		if ok && now.Sub(c.last) < AlertCooldown {
			c.suppressed = satAdd(c.suppressed, 1)
			return
		}
		if ok {
			a.Suppressed = c.suppressed
		} else if len(s.alertCools) >= alertKeyPrune {
			maps.DeleteFunc(s.alertCools, func(_ alertKey, c *alertCool) bool {
				return c.suppressed == 0 && now.Sub(c.last) >= AlertCooldown
			})
		}
		s.alertCools[k] = &alertCool{last: now}
	}
	a.Chain = uint64(len(s.chainLeaves))
	body := a.Marshal()
	if _, err := proto.UnmarshalAlert(body); err != nil {
		s.logf("alert %s: not raised, it does not encode: %v", proto.RuleName(a.Rule), err)
		return
	}
	signed := s.signAlert(a)
	if _, perr := s.record(chain.Record{Kind: chain.KindAlert, Actor: s.nodeID, Subject: a.Subject, Scope: a.Scope,
		Item: a.Item, Grant: a.Grant, Group: a.Group, Digest: sha256.Sum256(signed), Body: signed}); perr != nil {
		s.logf("alert %s (scope %q): its chain record failed, delivered without one: %v", proto.RuleName(a.Rule), a.Scope, perr)
		if uint64(len(s.chainLeaves)) == a.Chain { // not written
			a.Chain = proto.NoChain
		}
	}
	for _, admin := range s.alertRecipients(a.Scope) {
		s.deliverAlert(admin, a)
	}
}

// deliverAlert makes room for a in admin's mailbox if it can (see raise),
// then signs a for admin, carrying its dropped count, and delivers it.
// Call with s.mu held.
func (s *Server) deliverAlert(admin [32]byte, a proto.Alert) {
	full := s.maxMailbox > 0 && s.st.MailCount(admin) >= s.maxMailbox
	if full || s.st.HeldFrom(admin, s.nodeID) >= MaxHeldAlerts {
		evicted, err := s.st.EvictOldestFrom(admin, s.nodeID, proto.MailAlert)
		switch {
		case err != nil:
			s.logf("alert %s to %x: evicting an older alert: %v", proto.RuleName(a.Rule), admin[:4], err)
		case evicted:
			s.alertDropped[admin] = satAdd(s.alertDropped[admin], 1)
		}
		if full && !evicted { // the store refuses it too (F7)
			s.alertDropped[admin] = satAdd(s.alertDropped[admin], 1)
			return
		}
	}
	a.Dropped = s.alertDropped[admin]
	_, err := s.st.DeliverFrom(admin, s.nodeID, proto.MailAlert, s.signAlert(a), s.maxMailbox, true)
	if err != nil {
		s.alertDropped[admin] = satAdd(s.alertDropped[admin], 1)
		if !errors.Is(err, store.ErrFull) {
			s.logf("alert %s to %x: not delivered: %v", proto.RuleName(a.Rule), admin[:4], err)
		}
	}
}

// signAlert is a signed with the node key under proto.DomainAlert.
func (s *Server) signAlert(a proto.Alert) []byte {
	return wire.Sign(s.cfg.NodeKey, proto.DomainAlert, a.Marshal()).Marshal()
}

// alertRecipients is who gets an alert of scope: the scope's admins and
// the team admins, or the team admins alone for scope "" (and for a scope
// that no longer exists), each a member, sorted by key id. Call with s.mu
// held.
func (s *Server) alertRecipients(scope string) [][32]byte {
	set := make(map[[32]byte]bool)
	for id := range s.cur.TeamAdmins {
		if _, ok := s.cur.Members[id]; ok {
			set[id] = true
		}
	}
	if scope != "" {
		for _, id := range s.cur.ScopeAdmins(scope) {
			set[id] = true
		}
	}
	return slices.SortedFunc(maps.Keys(set), func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
}

// alertStuck raises one stuck-tier alert for each (scope, tier) stuck in
// ns but not in old (P2-7: fewer than k+1 admins, no new grants). Called
// by appendEntry after the entry is appended (F22). Call with s.mu held.
func (s *Server) alertStuck(old, ns *teamlog.State) {
	was := make(map[teamlog.PolicyKey]bool)
	for _, t := range old.Stuck() {
		was[teamlog.PolicyKey{Scope: t.Scope, Tier: t.Tier}] = true
	}
	for _, t := range ns.Stuck() {
		if was[teamlog.PolicyKey{Scope: t.Scope, Tier: t.Tier}] {
			continue
		}
		admins := fmt.Sprintf("%d admins", t.Admins)
		if t.Admins == 1 {
			admins = "1 admin"
		}
		s.raise(proto.Alert{Rule: proto.RuleStuckTier, Scope: t.Scope,
			Note: fmt.Sprintf("tier %s: %s, needs %d", stuckTierName(t.Tier), admins, t.K+1)}, false)
	}
}

func stuckTierName(tier uint8) string {
	switch tier {
	case teamlog.TierStandard:
		return "standard"
	case teamlog.TierSensitive:
		return "sensitive"
	case teamlog.TierTop:
		return "top"
	}
	return fmt.Sprintf("%d", tier)
}

// satAdd is a+b, saturating at the largest uint32.
func satAdd(a, b uint32) uint32 {
	if a+b < a {
		return ^uint32(0)
	}
	return a + b
}
