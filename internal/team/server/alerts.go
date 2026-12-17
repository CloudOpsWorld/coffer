package server

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	// admin's mailbox: past it a waiting alert is evicted for the new one
	// (the oldest of the rule with the most waiting, Review Focus 2).
	MaxHeldAlerts = 256
	// MaxAlertKeys caps the rate rules' cooldown keys (alertCools)
	// overall; each rate rule holds at most its share (alertKeyShare), so
	// a rule that floods fills only its own. At a rule's share its
	// expired keys are dropped, and while it stays full a raise under a
	// new key of that rule is only counted (alertOverflow).
	MaxAlertKeys = 4096
	// numRules is how many rules there are (1 to RuleSettingChanged).
	numRules = int(proto.RuleSettingChanged)
)

// alertKeyShare is one rule's share of total cooldown keys: max(64,
// total / the number of rules). The shares sum to at most total once it
// is 64 rules' worth or more, as MaxAlertKeys is; the overall cap holds
// in any case (alertCooldown).
func alertKeyShare(total int) int { return max(64, total/numRules) }

// alertKey is an alert's cooldown key. Source is part of it (F5), so
// each refusing source gets its own alert; group and ver are a bad-wrap
// report's (P6-15): one key per (reporter, item, version), or per
// (reporter, group, re-key count) for a group key's wrap.
type alertKey struct {
	rule    uint8
	scope   string
	subject [32]byte
	item    [16]byte
	source  string
	group   [16]byte
	ver     uint64
}

// keyOf is a's cooldown key, with ver (0 but for a bad-wrap report).
func keyOf(a proto.Alert, ver uint64) alertKey {
	return alertKey{a.Rule, a.Scope, a.Subject, a.Item, a.Source, a.Group, ver}
}

// alertCool is one key's cooldown: when its last alert was raised and
// how many raises were held back since, which the next alert carries.
type alertCool struct {
	last       time.Time
	suppressed uint32
}

// raise signs alert a and mails it to its recipients (alertRecipients),
// stamped with the team and, unless a.Time is set (the time of the action
// it is about), the time now; its texts are first made valid
// (cleanAlertText). Call with s.mu held.
//
// An alert with a Subject (rules 1-4, a decoy, a bad wrap, a refused
// setting: an action of a member) is not sent at once: it is queued
// (queueAlert) and sent with the next alert batch, which the server
// writes once per AlertBatchInterval whatever happened (alertBatch). So
// neither the chain's growth nor the server's work at the action tells
// the member an alert was raised about it (P6-8, P6-13 as amended). Any
// other alert (a stuck tier, refused connections, a setting change: no
// member's own action) is sent at once, as below.
//
// Hold time: raise signs (one Ed25519 signature for the chain and one per
// recipient) and writes to the store (one chain record, one mail file per
// recipient) under s.mu: disk only, never network I/O. A queued alert
// costs one append in memory; its batch costs one file and one record
// under s.mu per AlertBatchInterval, its recipients' signatures and mail
// writes after s.mu is released (every waiting decoy alert, at most
// proto.AlertBatchSlots others). Rule 5 (refused connections) is
// driven by outside peers, and is kept off s.mu but for a bounded batch
// (Task 7): NoteRefusal counts under its own mutex (refMu) in O(1), into
// a table of at most MaxRefusalSources; tick takes the sources due under
// refMu before it takes s.mu; under s.mu each due source costs one
// cooldown check (alertFateOf, O(1)) and, if only counted, nothing more;
// at most MaxRefusalAlertsPerTick rule-5 alerts a tick are signed and
// delivered, the rest wait in the table for the next tick; once the
// rule's key share is full, the sources with no key are summed into one
// alert a tick (flushRefusals, detect.go). The chain record stays under
// s.mu (its index is the alert's Chain); so do the per-recipient
// signatures and mail writes, which the per-tick budget bounds: about one
// write per admin, plus one, per budgeted alert every TickInterval.
//
// With cooldown (the rate rules 1-5) an alert whose key (alertKey) had an
// alert within AlertCooldown is only counted; the next alert of that key
// carries the count in Suppressed (alertCooldown, which also bounds the
// keys). The cooldown is applied when the alert is raised, not when it is
// sent. The event rules (7, 9, 11) pass false and are raised each time.
// Rule 10 (bad-wrap) passes true, keyed per (reporter, item, version) or
// (reporter, group, re-key count) (raiseKeyed): a member cannot flood its
// reports into alerts (P6-15); within its rule's key share, and each
// waits in the batch's queue like any non-decoy alert (at most
// proto.AlertBatchSlots a batch, the rest carried or counted). Counts a rule could not carry (alertOverflow) go in the note of
// its next alert raised.
//
// An alert sent at once is recorded first (a KindAlert record whose Body
// is the alert signed with Dropped 0, Chain naming the record itself);
// a queued one is recorded in its batch's record (Chain naming it), then
// sent (F22's order: queue, batch record, delivery). The action that
// raised it is already recorded, so a failed record is logged and the
// alert still delivered, with Chain proto.NoChain (F22).
//
// Each recipient gets a body signed for it (F6), whose Dropped is the
// number of alerts to it evicted or not delivered since the server
// started (memory only, P6-23), counted when it is sent; see
// deliverAlert. An alert with no recipient (its subject is the only
// admin) is recorded only, and counted in alertUnsent. A delivery failure
// is logged and counted, not retried; the chain keeps every alert (team
// report shows the dropped ones).
func (s *Server) raise(a proto.Alert, cooldown bool) {
	s.raiseAt(a, cooldown, uint64(len(s.chainLeaves)))
}

// raiseAt is raise for an alert about the action whose chain record is at
// src or later (the chain's size when the action was taken): a batch's
// High stays at or below the src of every alert it carries over, so a
// restart re-derives a carried decoy alert from its record.
func (s *Server) raiseAt(a proto.Alert, cooldown bool, src uint64) {
	s.raiseKeyed(a, cooldown, src, 0, nil)
}

// raiseKeyed is raiseAt with ver in a's cooldown key (keyOf), and ex
// kept from its recipients as its subject is (alertExclude: a bad-wrap
// report's named signers, review I1).
func (s *Server) raiseKeyed(a proto.Alert, cooldown bool, src, ver uint64, ex [][32]byte) {
	if s.cur == nil {
		return
	}
	now := s.now()
	if a.Time == 0 {
		a.Time = now.Unix()
	}
	a.TeamID, a.Suppressed, a.Dropped = s.cur.TeamID, 0, 0
	a.Scope = cleanAlertText(a.Scope, chain.MaxScope)
	a.Source = cleanAlertText(a.Source, proto.MaxAlertSource)
	a.Note = cleanAlertText(a.Note, proto.MaxAlertNote)
	a.Chain = uint64(len(s.chainLeaves))
	// Checked before the cooldown is stamped: an alert that cannot be
	// raised (an unknown rule) holds back none after it. The overflow
	// note is at most MaxAlertNote too, so it cannot make it fail later.
	if _, err := proto.UnmarshalAlert(a.Marshal()); err != nil {
		s.logf("alert %s: not raised, it does not encode: %v", proto.RuleName(a.Rule), err)
		return
	}
	if cooldown && !s.alertCooldown(&a, now, ver) {
		return
	}
	if a.Subject != ([32]byte{}) {
		s.queueAlert(a, src, alertExclude{ids: ex})
		return
	}
	s.addOverflow(&a)
	signed := s.signAlert(a)
	if _, perr := s.record(chain.Record{Kind: chain.KindAlert, Actor: s.nodeID, Subject: a.Subject, Scope: a.Scope,
		Item: a.Item, Grant: a.Grant, Group: a.Group, Digest: sha256.Sum256(signed), Body: signed}); perr != nil {
		s.logf("alert %s (scope %q): its chain record failed, delivered without one: %v", proto.RuleName(a.Rule), a.Scope, perr)
		if uint64(len(s.chainLeaves)) == a.Chain { // not written
			a.Chain = proto.NoChain
		}
	}
	s.sendAlert(a, alertExclude{ids: ex})
}

// sendAlert delivers a, recorded, to each of its recipients
// (alertRecipients) but those ex names, or counts it in alertUnsent when
// it has none. Call with s.mu held.
func (s *Server) sendAlert(a proto.Alert, ex alertExclude) {
	to := ex.filter(s.alertRecipients(a.Scope, a.Subject))
	if len(to) == 0 {
		s.alertUnsent = satAdd(s.alertUnsent, 1)
		s.logf("alert %s (scope %q): no admin but its subject; recorded only", proto.RuleName(a.Rule), a.Scope)
		return
	}
	for _, admin := range to {
		s.deliverAlert(admin, a)
	}
}

// addOverflow puts the count of a's rule that no alert carried
// (alertOverflow) in a's note, and clears it. Call with s.mu held.
func (s *Server) addOverflow(a *proto.Alert) {
	if n := s.alertOverflow[a.Rule]; n > 0 {
		a.Note = overflowNote(a.Note, n)
		delete(s.alertOverflow, a.Rule)
	}
}

// alertCooldown applies a rate rule's cooldown to a and reports whether
// it is raised. A raise within AlertCooldown of its key's last alert is
// only counted, in its key's Suppressed. Each rule holds at most
// s.alertKeysPerRule keys and the table at most s.maxAlertKeys: a new key
// at either cap first drops the expired keys (sweepAlertKeys) and, if it
// is still full, is only counted in its rule's overflow. One rule's
// flood fills only its own share, so another rule's new key is still
// raised (the shares sum to at most the overall cap). A
// raised alert carries its own key's count in Suppressed and its rule's
// overflow (the counts under other keys: refused, or left by expired
// keys) in its Note, so no count is lost.
func (s *Server) alertCooldown(a *proto.Alert, now time.Time, ver uint64) bool {
	k := keyOf(*a, ver)
	if c, ok := s.alertCools[k]; ok {
		if now.Sub(c.last) < AlertCooldown {
			c.suppressed = satAdd(c.suppressed, 1)
			return false
		}
		a.Suppressed = c.suppressed
		c.last, c.suppressed = now, 0
	} else {
		if !s.alertKeyRoom(a.Rule, now) {
			s.alertOverflow[a.Rule] = satAdd(s.alertOverflow[a.Rule], 1)
			return false
		}
		s.alertCools[k] = &alertCool{last: now}
		s.alertKeys[a.Rule]++
	}
	return true
}

// alertKeyRoom reports whether a new cooldown key of rule fits: the rule
// holds fewer than its share (alertKeysPerRule) and the table fewer than
// maxAlertKeys, after one sweep of the expired keys when either is full.
// alertCooldown and alertFateOf share it. Call with s.mu held.
func (s *Server) alertKeyRoom(rule uint8, now time.Time) bool {
	full := func() bool {
		return s.alertKeys[rule] >= s.alertKeysPerRule || len(s.alertCools) >= s.maxAlertKeys
	}
	if full() {
		s.sweepAlertKeys(now)
	}
	return !full()
}

// alertFate is what raising an alert with cooldown would do.
type alertFate uint8

const (
	alertSigns   alertFate = iota // signed and delivered
	alertCounted                  // only counted: its key's cooldown runs
	alertNoKey                    // only counted: no room for its new key
)

// alertFateOf is what raising a, with cooldown and ver in its key
// (raiseKeyed), at now would do (alertCooldown), without doing it. Call
// with s.mu held.
func (s *Server) alertFateOf(a proto.Alert, now time.Time, ver uint64) alertFate {
	a.Scope = cleanAlertText(a.Scope, chain.MaxScope)
	a.Source = cleanAlertText(a.Source, proto.MaxAlertSource)
	if c, ok := s.alertCools[keyOf(a, ver)]; ok {
		if now.Sub(c.last) < AlertCooldown {
			return alertCounted
		}
		return alertSigns
	}
	if !s.alertKeyRoom(a.Rule, now) {
		return alertNoKey
	}
	return alertSigns
}

// overflowNote is note with "N more alerts of this rule were counted,
// not sent" after it, the note cut to fit proto.MaxAlertNote.
func overflowNote(note string, n uint32) string {
	add := fmt.Sprintf("%d more alerts of this rule were counted, not sent", n)
	if note == "" {
		return add
	}
	return cleanAlertText(note, proto.MaxAlertNote-len(add)-2) + "; " + add
}

// sweepAlertKeys drops every expired cooldown key, moving its count to
// its rule's overflow. It scans the table at most once per expiry: until
// the earliest remaining key expires (alertSweepAt) there is nothing to
// drop.
func (s *Server) sweepAlertKeys(now time.Time) {
	if now.Before(s.alertSweepAt) {
		return
	}
	var earliest time.Time
	for k, c := range s.alertCools {
		if now.Sub(c.last) >= AlertCooldown {
			if c.suppressed > 0 {
				s.alertOverflow[k.rule] = satAdd(s.alertOverflow[k.rule], c.suppressed)
			}
			delete(s.alertCools, k)
			if s.alertKeys[k.rule]--; s.alertKeys[k.rule] <= 0 {
				delete(s.alertKeys, k.rule)
			}
			continue
		}
		if earliest.IsZero() || c.last.Before(earliest) {
			earliest = c.last
		}
	}
	s.alertSweepAt = time.Time{}
	if !earliest.IsZero() {
		s.alertSweepAt = earliest.Add(AlertCooldown)
	}
}

// deliverAlert signs a for admin, carrying its dropped count, and
// delivers it. An admin holding s.maxHeldAlerts alerts from this server,
// or whose mailbox is full (maxMailbox), first loses one waiting alert
// (EvictOldestFrom: the oldest of the rule with the most waiting, so a
// rule that floods evicts its own); with none to evict, or if the
// eviction fails, the alert is not delivered, so the cap holds (F7: it
// never takes a request's or an approval's place).
//
// Call with or without s.mu: a batch delivers after s.mu is released
// (alertBatch's post), an inline alert under it. alertMu serializes the
// alert deliveries and guards alertDropped. The MailCount and HeldFrom
// checks and the eviction are not atomic with mail other requests
// deliver meanwhile (under s.mu, not alertMu); DeliverTagged's own limit
// check, under the store's lock, still holds the mailbox cap, so a race
// can only refuse this alert (counted dropped), never pass the cap (R8).
func (s *Server) deliverAlert(admin [32]byte, a proto.Alert) {
	s.alertMu.Lock()
	defer s.alertMu.Unlock()
	full := s.maxMailbox > 0 && s.st.MailCount(admin) >= s.maxMailbox
	if full || s.st.HeldFrom(admin, s.nodeID) >= s.maxHeldAlerts {
		var evicted bool
		var err error
		if storeFail != nil && storeFail("evict-alert") {
			err = errors.New("injected")
		} else {
			evicted, err = s.st.EvictOldestFrom(admin, s.nodeID, proto.MailAlert)
		}
		if err != nil {
			s.logf("alert %s to %x: evicting an older alert: %v", proto.RuleName(a.Rule), admin[:4], err)
		}
		// Evicted: one dropped to make room. Not: this one is dropped.
		s.alertDropped[admin] = satAdd(s.alertDropped[admin], 1)
		if !evicted {
			return
		}
	}
	a.Dropped = s.alertDropped[admin]
	_, evicted, err := s.st.DeliverTagged(admin, s.nodeID, proto.MailAlert, a.Rule, s.signAlert(a), s.maxMailbox, true)
	// An alert DeliverTagged evicted at the mailbox cap (a race with
	// other mail since the check above) is dropped too (S1).
	s.alertDropped[admin] = satAdd(s.alertDropped[admin], uint32(evicted))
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

// alertExclude is who an alert must not reach besides its subject: the
// signers a bad-wrap report names (review I1), whom the report's record
// is hidden from as well (canRead), so the alert does not tip them off
// either. When the exclusions leave no recipient (no admin of the scope
// or the team but those named), the alert is recorded only and counted
// in alertUnsent.
//
// ids is the exact set. A batch re-mailed at load (checkLastBatch) has
// only the alerts as sent, so excludeOfNote reads a bad-wrap alert's
// signers back from its note: by their short ids (prefixes, which can
// only exclude more admins than named), and all when the note was cut
// short ("and N more": who the rest are is not known).
type alertExclude struct {
	ids      [][32]byte
	prefixes []string
	all      bool
}

// has reports whether ex keeps id from an alert.
func (ex alertExclude) has(id [32]byte) bool {
	return ex.all || slices.Contains(ex.ids, id) || slices.Contains(ex.prefixes, fmt.Sprintf("%x", id[:4]))
}

// filter is to without the ids ex keeps an alert from.
func (ex alertExclude) filter(to [][32]byte) [][32]byte {
	if !ex.all && len(ex.ids) == 0 && len(ex.prefixes) == 0 {
		return to
	}
	return slices.DeleteFunc(slices.Clone(to), ex.has)
}

// union is the ids either keeps an alert from (a repeat merged into a
// waiting alert, queueAlert).
func (ex alertExclude) union(o alertExclude) alertExclude {
	out := alertExclude{ids: slices.Clone(ex.ids), prefixes: slices.Clone(ex.prefixes), all: ex.all || o.all}
	for _, id := range o.ids {
		if !slices.Contains(out.ids, id) {
			out.ids = append(out.ids, id)
		}
	}
	for _, p := range o.prefixes {
		if !slices.Contains(out.prefixes, p) {
			out.prefixes = append(out.prefixes, p)
		}
	}
	return out
}

// excludeOfNote is the exclusions of a bad-wrap alert as read back from
// its note (badReportNote: "reported by R; signers A, B[, and N more];
// blame not established"); none for another rule. A note that does not
// parse keeps the alert from every recipient.
func excludeOfNote(a proto.Alert) alertExclude {
	if a.Rule != proto.RuleBadWrap {
		return alertExclude{}
	}
	_, rest, ok := strings.Cut(a.Note, "; signers ")
	list, _, ok2 := strings.Cut(rest, "; blame not established")
	if !ok || !ok2 {
		return alertExclude{all: true}
	}
	var ex alertExclude
	for _, p := range strings.Split(list, ", ") {
		if strings.HasPrefix(p, "and ") && strings.HasSuffix(p, " more") {
			ex.all = true
			continue
		}
		ex.prefixes = append(ex.prefixes, p)
	}
	return ex
}

// alertRecipients is who gets an alert of scope about subject: the
// scope's admins and the team admins (the team admins alone for scope ""
// or a scope that no longer exists), each a member, never subject (an
// alert never tips off its subject, P6-13), sorted by key id; none when
// the subject is the only admin. Call with s.mu held.
//
// They are judged at s.cur, the state just appended, not at s.pub, the
// co-signed one canRead uses for the chain copies: an admin added by an
// entry not yet co-signed gets alerts minutes before it may read their
// records, and one removed gets none from then on (dropDemotedAlerts
// takes back what waits). Both only narrow who learns of an alert.
func (s *Server) alertRecipients(scope string, subject [32]byte) [][32]byte {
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
	delete(set, subject)
	return slices.SortedFunc(maps.Keys(set), func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
}

// dropsAdmins reports whether a log entry of kind k can take an admin
// role away (a member removed, a scope or team admin removed, a scope
// deleted): appendEntry runs dropDemotedAlerts only for these, so no
// other entry pays its scan of the members and scopes.
func dropsAdmins(k teamlog.Kind) bool {
	switch k {
	case teamlog.KindMemberRemove, teamlog.KindScopeAdminRemove, teamlog.KindTeamAdminRemove, teamlog.KindScopeDelete:
		return true
	}
	return false
}

// dropDemotedAlerts deletes the waiting alerts of every member of old who
// is no longer an admin of some scope (or of the team) in ns, a removed
// member included: they were mailed to an admin role it lost (P6-13).
// Every waiting alert of that member goes, also those of scopes it still
// administers (the store does not know an alert's scope); the chain keeps
// them all. Called by appendEntry once the entry is appended. Call with
// s.mu held.
func (s *Server) dropDemotedAlerts(old, ns *teamlog.State) {
	admin := func(st *teamlog.State, sc string, id [32]byte) bool {
		if _, ok := st.Members[id]; !ok {
			return false
		}
		return st.TeamAdmins[id] || st.Scopes[sc][id]
	}
	for id := range old.Members {
		lost := old.TeamAdmins[id] && !admin(ns, "", id)
		for sc := range old.Scopes {
			lost = lost || admin(old, sc, id) && !admin(ns, sc, id)
		}
		if !lost {
			continue
		}
		if _, err := s.st.DropFrom(id, s.nodeID, proto.MailAlert); err != nil {
			s.logf("alerts of demoted admin %x: %v", id[:4], err)
		}
	}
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
		s.raise(proto.Alert{Rule: proto.RuleStuckTier, Scope: t.Scope, Note: stuckNote(t)}, false)
	}
}

// stuckNote is a stuck-tier alert's note: "tier sensitive: 1 admin,
// needs 2".
func stuckNote(t teamlog.StuckTier) string {
	admins := fmt.Sprintf("%d admins", t.Admins)
	if t.Admins == 1 {
		admins = "1 admin"
	}
	return fmt.Sprintf("tier %s: %s, needs %d", stuckTierName(t.Tier), admins, t.K+1)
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

// cleanAlertText makes s valid alert text of at most max bytes
// (teamlog.ValidText, or empty): control and format characters and line
// or paragraph separators become '?', invalid UTF-8 is replaced, and the
// result is cut at a rune boundary and trimmed.
func cleanAlertText(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return r
	}, s)
	for len(s) > max {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return strings.TrimSpace(s)
}

// satAdd is a+b, saturating at the largest uint32.
func satAdd(a, b uint32) uint32 {
	if a+b < a {
		return ^uint32(0)
	}
	return a + b
}
