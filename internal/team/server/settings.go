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

	"coffer/internal/team/chain"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Settings (P6-14): decoy marks (P6-13) and alert thresholds (P6-9) are
// held by the server, outside the team log. Each is a proto.Setting that
// two distinct eligible admins sign (proto.DomainSetting): two admins of
// the item's scope for a decoy mark (a team admin is one), two team
// admins for the thresholds. Its Seq is one above the current one of its
// target (per item for decoys, one sequence for the thresholds), so a
// signature binds the team, the target's next sequence and the exact
// bytes; a replay into another team or sequence is refused. Each signer
// must be eligible at the setting's LogSize (on s.roles; at most the
// published head's size) and still now (settingAdmin).
//
// A setting with one signature waits in memory for PendingLife (P6-22: a
// restart drops it, the admins sign again). Once two eligible admins
// signed the same body it is recorded (KindSetting, before anything
// changes), stored with its signatures (store.PutSetting), applied, and,
// for the thresholds, alerted to every team admin (setting-changed).
//
// Until plan 4 the thresholds only tighten (P6-9): a setting with any
// rule less sensitive than the current one is refused whatever its
// signatures (CodeNotImplemented), on its first signature, so it never
// waits.
//
// An eligible admin's setting that is refused, for any reason but a
// storage error or a decoy item that does not exist in the scope (a name
// the signer chooses, so never alerted), is alerted to the other team
// admins (setting-changed, its subject the signer: never alerted to, nor
// read by, the signer; no item, the item's id in the note), with the
// alert's chain record, at most one per signer per AlertCooldown (the
// cooldown is keyed on the signer alone). An applied decoy mark or unmark
// is alerted to the admins of the item's scope and the team admins
// (setting-changed; unmarking weakens detection, T6-3), never to a member.
//
// A setting's LogSize is at least the one of the last setting applied to
// its target: a signature cannot be backdated past it.
const (
	// MaxPendingSettings caps the decoy marks waiting for a signature in
	// the team, MaxPendingSettingsPerScope those of one scope, and
	// MaxPendingSettingsPerSigner those one admin started. Each target
	// has at most one waiting, so the thresholds (one target) have at
	// most one, outside these caps: decoy marks never crowd them out. A
	// setting none of whose signers is still eligible counts for nothing
	// (a demotion drops it at once).
	MaxPendingSettings          = 1024
	MaxPendingSettingsPerScope  = 64
	MaxPendingSettingsPerSigner = 8
)

// The caps in force (tests lower them).
var (
	maxPendingSettings          = MaxPendingSettings
	maxPendingSettingsPerScope  = MaxPendingSettingsPerScope
	maxPendingSettingsPerSigner = MaxPendingSettingsPerSigner
)

// settingTarget is what a setting changes: an item's decoy mark, or the
// thresholds (kind SettingAlertRules, zero target).
type settingTarget struct {
	kind   uint8
	target [16]byte
}

// pendingSetting is a setting waiting for its second signature: its
// signed body, decoded, the signatures so far by signer, who started it
// and when.
type pendingSetting struct {
	body    []byte
	set     proto.Setting
	sigs    map[[32]byte]wire.Signed
	starter [32]byte
	created time.Time
}

func targetOf(set proto.Setting) settingTarget {
	if set.Kind == proto.SettingDecoy {
		return settingTarget{set.Kind, set.Item}
	}
	return settingTarget{kind: set.Kind}
}

// loadSettings rebuilds the thresholds and every target's sequence from
// the stored settings (P6-23). A stored setting that does not decode is
// corrupt: the server refuses to start rather than run on the defaults.
// Call before the server is shared.
func (s *Server) loadSettings() error {
	s.rules = make(map[uint8]proto.RuleSetting)
	for _, r := range proto.DefaultRules() {
		s.rules[r.Rule] = r
	}
	s.settingSeq = make(map[settingTarget]uint64)
	s.settingLogSize = make(map[settingTarget]uint64)
	s.settingPend = make(map[settingTarget]*pendingSetting)
	s.decoys = make(map[[16]byte]bool)
	s.decoyScope = make(map[[16]byte]string)
	s.decoyIdx = make(map[string][][16]byte)
	for _, kind := range []uint8{proto.SettingDecoy, proto.SettingAlertRules} {
		for _, ss := range s.st.Settings(kind) {
			set, err := decodeStored(ss)
			if err != nil {
				return err
			}
			s.settingSeq[targetOf(set)] = set.Seq
			s.settingLogSize[targetOf(set)] = set.LogSize
			if kind == proto.SettingDecoy {
				s.indexDecoy(set)
			}
			if kind == proto.SettingAlertRules {
				for _, r := range set.Rules {
					s.rules[r.Rule] = r
				}
			}
		}
	}
	return nil
}

// decodeStored decodes a stored setting's body and checks it is of the
// kind and target it is stored under.
func decodeStored(ss store.StoredSetting) (proto.Setting, error) {
	sg, err := wire.UnmarshalSigned(ss.Sigs[0])
	if err != nil {
		return proto.Setting{}, fmt.Errorf("%w: setting signature: %v", store.ErrCorrupt, err)
	}
	set, err := proto.UnmarshalSetting(ss.Body)
	if err != nil || !bytes.Equal(sg.Body, ss.Body) || set.Kind != ss.Kind || targetOf(set).target != ss.Target {
		return proto.Setting{}, fmt.Errorf("%w: stored setting of kind %d: %v", store.ErrCorrupt, ss.Kind, err)
	}
	return set, nil
}

// settingAdmin reports whether id may sign (and read) settings of kind
// for scope: a member who is a team admin (thresholds) or an admin of the
// scope (decoys), both at the state of the latest co-signed head (s.pub)
// and at the current one (s.cur), so a demotion counts at once and a
// promotion only once co-signed, as clients verify settings against their
// co-signed state. No head published: nobody. Call with s.mu held.
func (s *Server) settingAdmin(kind uint8, scope string, id [32]byte) bool {
	if s.pub == nil || s.cur == nil {
		return false
	}
	for _, st := range []*teamlog.State{s.pub, s.cur} {
		if _, ok := st.Members[id]; !ok {
			return false
		}
		switch kind {
		case proto.SettingAlertRules:
			if !st.TeamAdmins[id] {
				return false
			}
		case proto.SettingDecoy:
			if !slices.Contains(st.ScopeAdmins(scope), id) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// eligibleAt reports whether id was eligible to sign set at its LogSize
// (s.roles): a team admin for the thresholds, an admin of the scope for a
// decoy mark. A size s.roles does not cover: no one. Call with s.mu held.
func (s *Server) eligibleAt(set proto.Setting, id [32]byte) bool {
	switch set.Kind {
	case proto.SettingAlertRules:
		return s.roles.TeamAdminAt(id, set.LogSize)
	case proto.SettingDecoy:
		return s.roles.ScopeAdminAt(set.Scope, id, set.LogSize)
	}
	return false
}

// canSign reports whether id's signature of set counts: eligible at its
// LogSize and now. Call with s.mu held.
func (s *Server) canSign(set proto.Setting, id [32]byte) bool {
	return s.settingAdmin(set.Kind, set.Scope, id) && s.eligibleAt(set, id)
}

// dropIneligibleSettings drops every waiting setting none of whose
// signers can still sign it (appendEntry, after an entry that can take
// an admin role away): a demoted admin's waiting settings go at once.
// Call with s.mu held.
func (s *Server) dropIneligibleSettings() {
	for t, p := range s.settingPend {
		if len(s.eligibleSigs(p)) == 0 {
			delete(s.settingPend, t)
		}
	}
}

// prunePendingSettings drops the settings that waited PendingLife. Call
// with s.mu held.
func (s *Server) prunePendingSettings(now time.Time) {
	for t, p := range s.settingPend {
		if !now.Before(p.created.Add(PendingLife)) {
			delete(s.settingPend, t)
		}
	}
}

// eligibleSigs is the signatures of p that count now: their signers were
// eligible at its LogSize and still are (canSign). Call with s.mu held.
func (s *Server) eligibleSigs(p *pendingSetting) map[[32]byte]wire.Signed {
	out := make(map[[32]byte]wire.Signed, len(p.sigs))
	for id, sg := range p.sigs {
		if s.canSign(p.set, id) {
			out[id] = sg
		}
	}
	return out
}

// sortedSigs is m's signatures sorted by signer.
func sortedSigs(m map[[32]byte]wire.Signed) []wire.Signed {
	ids := slices.SortedFunc(maps.Keys(m), func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	out := make([]wire.Signed, len(ids))
	for i, id := range ids {
		out[i] = m[id]
	}
	return out
}

// waitingMsg is the refusal of a different body at a sequence that has
// one waiting (F21: CodeRefused, not the retryable CodeConflict).
func waitingMsg(kind uint8) string {
	if kind == proto.SettingDecoy {
		return "setting: another change is waiting: see coffer team decoys"
	}
	return "setting: another change is waiting: see coffer team alerts rules"
}

// postSetting takes an admin's signature of a setting (TypePostSetting):
// every check first (a refused one changes nothing; once the signer is
// known to be an eligible admin, it is alerted: settingRefused), then,
// with two eligible signers, the record, the store and the change; with
// one, the setting waits in memory. The same admin signing again changes
// nothing.
func (s *Server) postSetting(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	b, err := proto.UnmarshalBlob(body, proto.MaxBodySetting)
	if err != nil {
		return nil, malformed("setting", err)
	}
	sg, err := wire.UnmarshalSigned(b.Data)
	if err != nil {
		return nil, malformed("setting", err)
	}
	if sg.Domain != proto.DomainSetting || sg.Signer != ss.id || sg.Verify(ss.pub) != nil {
		return nil, proto.Errf(proto.CodeRefused, "setting: not a setting signed by this member")
	}
	set, err := proto.UnmarshalSetting(sg.Body)
	if err != nil {
		return nil, malformed("setting", err)
	}
	if set.TeamID != s.cur.TeamID {
		return nil, proto.Errf(proto.CodeRefused, "setting: for another team")
	}
	if s.pub == nil {
		return nil, proto.Errf(proto.CodeHeadPending, "setting: wait for the first co-signed head")
	}
	if !s.settingAdmin(set.Kind, set.Scope, ss.id) {
		if set.Kind == proto.SettingDecoy {
			return nil, proto.Errf(proto.CodeNotAdmin, "setting: a decoy mark needs admins of its scope")
		}
		return nil, proto.Errf(proto.CodeNotAdmin, "setting: alert thresholds need team admins")
	}
	if set.Kind == proto.SettingDecoy {
		// Its admins are the scope's: the scope must be the item's own.
		// Not alerted: the item is the signer's choice.
		if ver, ok := s.currentVersion(set.Item); !ok || ver.Scope != set.Scope {
			return nil, proto.Errf(proto.CodeNotFound, "setting: no such item in scope %q", set.Scope)
		}
	}
	out, perr := s.postAdminSetting(ss, sg, set, now)
	if perr != nil && perr.Code != proto.CodeInternal {
		s.settingRefused(ss.id, set, perr)
	}
	return out, perr
}

// postAdminSetting is postSetting's part once the signer is an eligible
// admin now. Call with s.mu held.
func (s *Server) postAdminSetting(ss *session, sg wire.Signed, set proto.Setting, now time.Time) ([]byte, *proto.Error) {
	if set.LogSize > s.pub.Seq {
		return nil, proto.Errf(proto.CodeRefused, "setting: signed at log size %d, past the published head (%d)", set.LogSize, s.pub.Seq)
	}
	if !s.eligibleAt(set, ss.id) {
		if !s.roles.Covers(set.LogSize) {
			return nil, proto.Errf(proto.CodeRefused, "setting: no roles known at log size %d; sign it again at the current head", set.LogSize)
		}
		return nil, proto.Errf(proto.CodeNotAdmin, "setting: not an eligible admin at log size %d", set.LogSize)
	}
	t := targetOf(set)
	if last := s.settingLogSize[t]; set.LogSize < last {
		return nil, proto.Errf(proto.CodeRefused, "setting: signed at log size %d, before the last applied one (%d); sign it again at the current head", set.LogSize, last)
	}
	if next := s.settingSeq[t] + 1; set.Seq != next {
		return nil, proto.Errf(proto.CodeRefused, "setting: sequence %d, the next one is %d (an applied or skipped sequence is refused)", set.Seq, next)
	}
	if perr := s.checkChange(set); perr != nil {
		return nil, perr
	}
	s.prunePendingSettings(now)
	p := s.settingPend[t]
	if p != nil && len(s.eligibleSigs(p)) == 0 {
		delete(s.settingPend, t) // every signer lost the right to sign it
		p = nil
	}
	if p != nil && !bytes.Equal(p.body, sg.Body) {
		return nil, proto.Errf(proto.CodeRefused, "%s", waitingMsg(set.Kind))
	}
	if p == nil && set.Kind == proto.SettingDecoy {
		if perr := s.decoyRoom(set.Scope, ss.id); perr != nil {
			return nil, perr
		}
	}
	if p == nil {
		p = &pendingSetting{body: bytes.Clone(sg.Body), set: set, sigs: map[[32]byte]wire.Signed{}, starter: ss.id, created: now}
	}
	sigs := s.eligibleSigs(p)
	sigs[ss.id] = sg
	if len(sigs) < proto.SettingSigners {
		p.sigs = sigs
		s.settingPend[t] = p
		return proto.SettingResult{Have: uint8(len(sigs)), Need: proto.SettingSigners}.Marshal(), nil
	}
	if perr := s.applySetting(ss.id, set, p.body, sortedSigs(sigs)); perr != nil {
		return nil, perr
	}
	delete(s.settingPend, t)
	return proto.SettingResult{Applied: true, Have: uint8(len(sigs)), Need: proto.SettingSigners}.Marshal(), nil
}

// decoyRoom refuses a new waiting decoy mark past a cap: in the team, in
// scope, or of those signer started. A waiting setting none of whose
// signers can still sign it counts for nothing, and is dropped. Call
// with s.mu held.
func (s *Server) decoyRoom(scope string, signer [32]byte) *proto.Error {
	all, inScope, mine := 0, 0, 0
	for t, q := range s.settingPend {
		if q.set.Kind != proto.SettingDecoy {
			continue
		}
		if len(s.eligibleSigs(q)) == 0 {
			delete(s.settingPend, t)
			continue
		}
		all++
		if q.set.Scope == scope {
			inScope++
		}
		if q.starter == signer {
			mine++
		}
	}
	switch {
	case all >= maxPendingSettings:
		return proto.Errf(proto.CodeFull, "setting: too many decoy marks waiting for a second admin in the team")
	case inScope >= maxPendingSettingsPerScope:
		return proto.Errf(proto.CodeFull, "setting: too many decoy marks waiting for a second admin in scope %q", scope)
	case mine >= maxPendingSettingsPerSigner:
		return proto.Errf(proto.CodeFull, "setting: too many decoy marks you started wait for a second admin")
	}
	return nil
}

// settingRefused alerts the other team admins that an eligible admin's
// setting was refused (perr): setting-changed with the signer as its
// subject (so the signer is not alerted), scope
// "" (team admins only, a decoy mark's too), no item (the item's id is
// in the note), so the cooldown is keyed on the signer alone: one per
// signer per AlertCooldown, the rest counted. The alert batch it is sent
// in (a KindAlertBatch record, read by no one) is the record of the
// refusal. Call with s.mu held.
func (s *Server) settingRefused(signer [32]byte, set proto.Setting, perr *proto.Error) {
	what := "alert thresholds"
	if set.Kind == proto.SettingDecoy {
		verb := "mark"
		if !set.Decoy {
			verb = "unmark"
		}
		what = fmt.Sprintf("decoy %s of item %x in scope %q", verb, set.Item, set.Scope)
	}
	s.raise(proto.Alert{Rule: proto.RuleSettingChanged, Subject: signer,
		Note: fmt.Sprintf("refused seq %d %s (may be a race): %s", set.Seq, what, perr.Msg)}, true)
}

// checkChange refuses a setting that changes nothing, and (P6-9) a rules
// setting with any rule less sensitive than the current one. Call with
// s.mu held.
func (s *Server) checkChange(set proto.Setting) *proto.Error {
	nothing := proto.Errf(proto.CodeRefused, "setting: it changes nothing")
	if set.Kind == proto.SettingDecoy {
		if set.Decoy == s.isDecoy(set.Item) {
			return nothing
		}
		return nil
	}
	same := true
	for _, r := range set.Rules {
		if !proto.MoreSensitive(s.rules[r.Rule], r) {
			return proto.Errf(proto.CodeNotImplemented, "setting: loosening an alert threshold needs security keys (plan 4)")
		}
		same = same && r == s.rules[r.Rule]
	}
	if same {
		return nothing
	}
	return nil
}

// isDecoy reports whether item's latest applied decoy setting marks it
// (s.decoys). Call with s.mu held.
func (s *Server) isDecoy(item [16]byte) bool { return s.decoys[item] }

// applySetting records, stores and applies set (signed body, sigs sorted
// by signer), completed by actor. The record comes first: a failed one
// changes nothing; a store write that fails after it leaves the record
// and refuses the request, and the next signature records again (as
// record's other callers). Call with s.mu held.
func (s *Server) applySetting(actor [32]byte, set proto.Setting, body []byte, sigs []wire.Signed) *proto.Error {
	entry := proto.SettingEntry{Body: body, Sigs: sigs}.Marshal()
	if _, perr := s.record(chain.Record{Kind: chain.KindSetting, Actor: actor, Scope: set.Scope, Item: set.Item, V: set.Seq,
		Digest: sha256.Sum256(body), Body: recordBody(entry)}); perr != nil {
		return perr
	}
	stored := make([][]byte, len(sigs))
	for i, sg := range sigs {
		stored[i] = sg.Marshal()
	}
	t := targetOf(set)
	if storeFail != nil && storeFail("put-setting") {
		return internal("setting", errors.New("injected before the setting was stored"))
	}
	if err := s.st.PutSetting(t.kind, t.target, body, stored); err != nil {
		return internal("setting", err)
	}
	s.settingSeq[t] = set.Seq
	s.settingLogSize[t] = set.LogSize
	if set.Kind != proto.SettingAlertRules {
		// A decoy mark takes effect at once (decoy.go). Marking and
		// unmarking (which weakens detection, T6-3) are told to the
		// admins of the item's current scope and the team admins
		// (alertRecipients), never to a member; no subject, so a signer
		// who is an admin gets it too.
		scope := s.indexDecoy(set)
		verb := "marked"
		if !set.Decoy {
			verb = "unmarked"
		}
		s.raise(proto.Alert{Rule: proto.RuleSettingChanged, Scope: scope, Item: set.Item,
			Note: fmt.Sprintf("seq %d: decoy %s in scope %q", set.Seq, verb, scope)}, false)
		return nil
	}
	old := maps.Clone(s.rules)
	var before []proto.RuleSetting
	for _, r := range set.Rules {
		before = append(before, old[r.Rule])
		s.rules[r.Rule] = r
	}
	s.setRefusalRule()
	s.raise(proto.Alert{Rule: proto.RuleSettingChanged, Note: rulesNote(set.Seq, before, set.Rules)}, false)
	return nil
}

// rulesNote is a setting-changed alert's note: the sequence, then each
// changed field of each rule, old→new ("seq 2: request-burst n 20→10
// window 3600→7200; late-use share 80→70"). cur and next are parallel
// (CheckRules order). Its largest form fits proto.MaxAlertNote.
func rulesNote(seq uint64, cur, next []proto.RuleSetting) string {
	var parts []string
	for i, n := range next {
		c := cur[i]
		var ch []string
		for _, f := range []struct {
			name string
			a, b uint32
		}{{"n", c.N, n.N}, {"window", c.Window, n.Window}, {"share", uint32(c.Share), uint32(n.Share)}, {"part", uint32(c.Part), uint32(n.Part)}} {
			if f.a != f.b {
				ch = append(ch, fmt.Sprintf("%s %d→%d", f.name, f.a, f.b))
			}
		}
		if len(ch) > 0 {
			parts = append(parts, proto.RuleName(n.Rule)+" "+strings.Join(ch, " "))
		}
	}
	return fmt.Sprintf("seq %d: %s", seq, strings.Join(parts, "; "))
}

// settings answers TypeSettings: to an eligible admin (settingAdmin), the
// applied settings of the kind, then the waiting ones with their
// signatures that still count; to anyone else an empty list, never
// CodeNotAdmin (which would tell that settings exist). At most
// proto.MaxSettingList entries. The decoy marks are those of the items
// whose current scope is the one asked for (T6-5: a mark follows its
// item), paged by item id (decoySettings).
func (s *Server) settings(ss *session, body []byte, now time.Time) ([]byte, *proto.Error) {
	q, err := proto.UnmarshalSettingsReq(body)
	if err != nil {
		return nil, malformed("settings", err)
	}
	var l proto.SettingList
	if !s.settingAdmin(q.Kind, q.Scope, ss.id) {
		return l.Marshal(), nil
	}
	s.prunePendingSettings(now)
	if q.Kind == proto.SettingDecoy {
		return s.decoySettings(q)
	}
	for _, st := range s.st.Settings(q.Kind) {
		set, err := decodeStored(st)
		if err != nil {
			return nil, internal("settings", err)
		}
		if set.Scope != q.Scope {
			continue
		}
		e := proto.SettingEntry{Body: st.Body}
		for _, b := range st.Sigs {
			sg, err := wire.UnmarshalSigned(b)
			if err != nil {
				return nil, internal("settings", err)
			}
			e.Sigs = append(e.Sigs, sg)
		}
		l.Entries = append(l.Entries, e)
	}
	ts := slices.SortedFunc(maps.Keys(s.settingPend), func(a, b settingTarget) int { return bytes.Compare(a.target[:], b.target[:]) })
	for _, t := range ts {
		p := s.settingPend[t]
		if p.set.Kind != q.Kind || p.set.Scope != q.Scope {
			continue
		}
		if sigs := s.eligibleSigs(p); len(sigs) > 0 {
			l.Entries = append(l.Entries, proto.SettingEntry{Body: p.body, Sigs: sortedSigs(sigs), Pending: true})
		}
	}
	if len(l.Entries) > proto.MaxSettingList {
		l.Entries = l.Entries[:proto.MaxSettingList]
	}
	return l.Marshal(), nil
}
