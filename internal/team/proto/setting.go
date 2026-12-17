package proto

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"

	"coffer/internal/team/chain"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Settings (P6-14): decoy marks (P6-13) and alert thresholds (P6-9),
// each signed by two admins under DomainSetting and held by the server,
// outside the team log. A setting carries a sequence number one above
// the current one of its target (an item's decoy mark, or the one set of
// thresholds); the server applies it once two eligible admins signed the
// same body.

// DomainSetting is the signature domain of a Setting.
const DomainSetting = "team/setting"

// Setting kinds.
const (
	SettingDecoy      uint8 = 1
	SettingAlertRules uint8 = 2
)

// Caps of settings.
const (
	// MaxBodySetting caps a signed Setting (TypePostSetting's Blob) and a
	// SettingEntry's body.
	MaxBodySetting = 2 << 10
	// MaxSettingSigs caps the signatures of a SettingEntry.
	MaxSettingSigs = 8
	// MaxSettingList caps a SettingList's entries, so a full list of the
	// largest entries fits MaxFrame.
	MaxSettingList = 256
	// SettingSigners is how many distinct eligible admins sign a setting
	// before the server applies it.
	SettingSigners = 2
)

// RuleSetting is the thresholds of one tunable alert rule (rules 1-5).
// Window is in seconds; Share and Part in percent. A field the rule does
// not use is 0 (CheckRules).
type RuleSetting struct {
	Rule   uint8
	N      uint32
	Window uint32
	Share  uint8
	Part   uint8
}

// ruleBounds are a tunable rule's default and its bounds (P6-9); a zero
// max marks a field the rule does not use.
type ruleBounds struct {
	def                    RuleSetting
	nMin, nMax             uint32
	winMin, winMax         uint32
	shareMin, shareMax     uint8
	partMin, partMax       uint8
	shareHigherIsSensitive bool
}

const (
	minute = 60
	hour   = 60 * minute
	day    = 24 * hour
)

// tunable are the tunable rules, in rule order (P6-9; the plan's Task 6
// table). Rules 6-11 have no thresholds.
var tunable = []ruleBounds{
	{def: RuleSetting{Rule: RuleRequestBurst, N: 20, Window: hour}, nMin: 3, nMax: 500, winMin: 10 * minute, winMax: day},
	{def: RuleSetting{Rule: RuleOffHours, N: 20, Share: 2}, nMin: 10, nMax: 1000, shareMin: 1, shareMax: 20, shareHigherIsSensitive: true},
	{def: RuleSetting{Rule: RuleLateUse, N: 5, Share: 80, Part: 10}, nMin: 2, nMax: 100, shareMin: 50, shareMax: 100, partMin: 5, partMax: 50},
	{def: RuleSetting{Rule: RuleAfterDenial, N: 2, Window: 7 * day}, nMin: 1, nMax: 10, winMin: hour, winMax: 30 * day},
	{def: RuleSetting{Rule: RuleRefusedConnections, N: 50, Window: 10 * minute}, nMin: 10, nMax: 100_000, winMin: minute, winMax: day},
}

func boundsOf(r uint8) (ruleBounds, bool) {
	for _, b := range tunable {
		if b.def.Rule == r {
			return b, true
		}
	}
	return ruleBounds{}, false
}

// Tunable reports whether rule r has thresholds (rules 1-5).
func Tunable(r uint8) bool { _, ok := boundsOf(r); return ok }

// RuleFields names the fields rule r uses, in order ("n", "window",
// "share", "part"); none for a rule without thresholds.
func RuleFields(r uint8) []string {
	b, ok := boundsOf(r)
	if !ok {
		return nil
	}
	out := []string{"n"}
	if b.winMax > 0 {
		out = append(out, "window")
	}
	if b.shareMax > 0 {
		out = append(out, "share")
	}
	if b.partMax > 0 {
		out = append(out, "part")
	}
	return out
}

// DefaultRules is the default thresholds of every tunable rule, sorted by
// rule (P6-9): the server's until a rules setting applies.
func DefaultRules() []RuleSetting {
	out := make([]RuleSetting, len(tunable))
	for i, b := range tunable {
		out[i] = b.def
	}
	return out
}

// CheckRules checks an alert-rules setting's rules: every tunable rule
// exactly once, sorted by rule, each field within its bounds and each
// field the rule does not use 0. There is no way to turn a rule off.
func CheckRules(rs []RuleSetting) error {
	if len(rs) != len(tunable) {
		return fmt.Errorf("setting: %d rules, want every tunable rule (%d) once", len(rs), len(tunable))
	}
	for i, r := range rs {
		b := tunable[i]
		if r.Rule != b.def.Rule {
			return fmt.Errorf("setting: rule %d at place %d, want %s (each tunable rule once, sorted)", r.Rule, i, RuleName(b.def.Rule))
		}
		name := RuleName(r.Rule)
		in := func(field string, v, lo, hi uint32) error {
			if hi == 0 && v != 0 {
				return fmt.Errorf("setting: %s has no %s", name, field)
			}
			if hi != 0 && (v < lo || v > hi) {
				return fmt.Errorf("setting: %s %s %d outside %d to %d", name, field, v, lo, hi)
			}
			return nil
		}
		for _, err := range []error{
			in("n", r.N, b.nMin, b.nMax),
			in("window", r.Window, b.winMin, b.winMax),
			in("share", uint32(r.Share), uint32(b.shareMin), uint32(b.shareMax)),
			in("part", uint32(r.Part), uint32(b.partMin), uint32(b.partMax)),
		} {
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// MoreSensitive reports whether no field of next is less sensitive than
// in cur, for the same rule (P6-9: thresholds can only tighten until plan
// 4): N lower or equal; Window longer or equal (rules 1, 4, 5); Share
// higher or equal for rule 2, lower or equal for rule 3; Part higher or
// equal (rule 3). A rule without thresholds, or another rule, is false.
func MoreSensitive(cur, next RuleSetting) bool {
	b, ok := boundsOf(cur.Rule)
	if !ok || next.Rule != cur.Rule || next.N > cur.N || next.Window < cur.Window || next.Part < cur.Part {
		return false
	}
	if b.shareHigherIsSensitive {
		return next.Share >= cur.Share
	}
	return next.Share <= cur.Share
}

// Stricter is, field by field, the more sensitive of a and b, rules of
// the same tunable rule (MoreSensitive's directions): it is MoreSensitive
// than both. Another rule, or one without thresholds: a.
func Stricter(a, b RuleSetting) RuleSetting {
	bd, ok := boundsOf(a.Rule)
	if !ok || b.Rule != a.Rule {
		return a
	}
	out := RuleSetting{Rule: a.Rule, N: min(a.N, b.N), Window: max(a.Window, b.Window), Part: max(a.Part, b.Part)}
	if bd.shareHigherIsSensitive {
		out.Share = max(a.Share, b.Share)
	} else {
		out.Share = min(a.Share, b.Share)
	}
	return out
}

// Setting is a decoy mark or the alert thresholds, as admins sign it
// (DomainSetting). Seq is one above the current sequence of its target:
// per item for a decoy, one sequence for the thresholds. LogSize is the
// size of the co-signed log its signers are judged at: each must be
// eligible at that size (and, for the server, still now), so a signer
// demoted later does not undo an applied setting. The first signer sets
// it to its verified head's size; a second one copies it from the
// verified waiting body, so both sign the same bytes. A decoy setting
// names its item's scope and item, and has no rules; an alert-rules
// setting has no scope, no item and every tunable rule exactly once,
// sorted (CheckRules).
type Setting struct {
	TeamID  [16]byte
	Kind    uint8
	Seq     uint64
	LogSize uint64
	Scope   string
	Item    [16]byte
	Decoy   bool
	Rules   []RuleSetting
}

// Marshal is team[16] ‖ U8 kind ‖ U64 seq ‖ U64 log size ‖ Bytes(scope) ‖
// item[16] ‖ U8 decoy ‖ U16 n ‖ n × (U8 rule ‖ U32 n ‖ U32 window ‖ U8 share ‖ U8 part).
func (s Setting) Marshal() []byte {
	var e wire.Enc
	e.Fixed(s.TeamID[:])
	e.U8(s.Kind)
	e.U64(s.Seq)
	e.U64(s.LogSize)
	e.String(s.Scope)
	e.Fixed(s.Item[:])
	e.U8(boolByte(s.Decoy))
	e.U16(uint16(len(s.Rules)))
	for _, r := range s.Rules {
		e.U8(r.Rule)
		e.U32(r.N)
		e.U32(r.Window)
		e.U8(r.Share)
		e.U8(r.Part)
	}
	return e.Out()
}

func boolByte(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// readBool decodes a U8 that must be 0 or 1.
func readBool(d *wire.Dec, what string) bool {
	switch d.U8() {
	case 0:
		return false
	case 1:
		return true
	}
	d.Fail(fmt.Errorf("%s: not 0 or 1", what))
	return false
}

var errSetting = errors.New("setting: malformed")

// UnmarshalSetting strictly decodes a Setting of at most MaxBodySetting
// bytes. It is canonical (one encoding per setting): a known kind; Seq and
// LogSize at least 1 (a log holds its genesis); the decoy flag 0 or 1; a decoy setting with a scope (at most
// chain.MaxScope bytes, teamlog.ValidText), a non-zero item and no rules;
// an alert-rules setting with no scope, a zero item, the flag 0 and rules
// that pass CheckRules; no trailing bytes.
func UnmarshalSetting(b []byte) (Setting, error) {
	d := wire.NewDec(b, MaxBodySetting)
	var s Setting
	copy(s.TeamID[:], d.Fixed(16))
	s.Kind = d.U8()
	s.Seq = d.U64()
	s.LogSize = d.U64()
	s.Scope = d.String(chain.MaxScope)
	copy(s.Item[:], d.Fixed(16))
	s.Decoy = readBool(d, "setting decoy flag")
	n := d.U16()
	if int(n) > len(tunable) {
		return Setting{}, fmt.Errorf("%w: %d rules", errSetting, n)
	}
	for range n {
		s.Rules = append(s.Rules, RuleSetting{Rule: d.U8(), N: d.U32(), Window: d.U32(), Share: d.U8(), Part: d.U8()})
	}
	if err := d.Done(); err != nil {
		return Setting{}, err
	}
	if s.Seq == 0 || s.LogSize == 0 {
		return Setting{}, fmt.Errorf("%w: sequence or log size 0", errSetting)
	}
	switch s.Kind {
	case SettingDecoy:
		if s.Scope == "" || !teamlog.ValidText(s.Scope) || s.Item == ([16]byte{}) || len(s.Rules) != 0 {
			return Setting{}, fmt.Errorf("%w: a decoy setting names a scope and an item, and has no rules", errSetting)
		}
	case SettingAlertRules:
		if s.Scope != "" || s.Item != ([16]byte{}) || s.Decoy {
			return Setting{}, fmt.Errorf("%w: an alert-rules setting has no scope, item or decoy flag", errSetting)
		}
		if err := CheckRules(s.Rules); err != nil {
			return Setting{}, err
		}
	default:
		return Setting{}, fmt.Errorf("%w: unknown kind %d", errSetting, s.Kind)
	}
	return s, nil
}

// SettingResult answers TypePostSetting: whether the setting applied, and
// how many distinct eligible signatures it has of the Need it needs.
type SettingResult struct {
	Applied    bool
	Have, Need uint8
}

// Marshal is U8 applied ‖ U8 have ‖ U8 need.
func (r SettingResult) Marshal() []byte {
	return []byte{boolByte(r.Applied), r.Have, r.Need}
}

// UnmarshalSettingResult strictly decodes a SettingResult.
func UnmarshalSettingResult(b []byte) (SettingResult, error) {
	d := wire.NewDec(b, 3)
	r := SettingResult{Applied: readBool(d, "setting result"), Have: d.U8(), Need: d.U8()}
	if err := d.Done(); err != nil {
		return SettingResult{}, err
	}
	return r, nil
}

// SettingsReq is TypeSettings: the settings of Kind, the decoys of Scope
// (Scope is "" for the alert rules). After pages the decoys: only the
// settings of items above it (by id) are listed; zero for the first page,
// and always zero for the alert rules (one target).
type SettingsReq struct {
	Kind  uint8
	Scope string
	After [16]byte
}

// settingsReqSize is the largest encoded SettingsReq.
const settingsReqSize = 1 + 4 + chain.MaxScope + 16

// Marshal is U8 kind ‖ Bytes(scope) ‖ after[16].
func (r SettingsReq) Marshal() []byte {
	var e wire.Enc
	e.U8(r.Kind)
	e.String(r.Scope)
	e.Fixed(r.After[:])
	return e.Out()
}

// UnmarshalSettingsReq strictly decodes a SettingsReq: a known kind, a
// scope of at most chain.MaxScope bytes, empty for the alert rules and not
// for decoys, and a zero After for the alert rules.
func UnmarshalSettingsReq(b []byte) (SettingsReq, error) {
	d := wire.NewDec(b, settingsReqSize)
	r := SettingsReq{Kind: d.U8(), Scope: d.String(chain.MaxScope)}
	copy(r.After[:], d.Fixed(16))
	if err := d.Done(); err != nil {
		return SettingsReq{}, err
	}
	switch {
	case r.Kind == SettingAlertRules && r.Scope == "" && r.After == [16]byte{}, r.Kind == SettingDecoy && r.Scope != "":
		return r, nil
	}
	return SettingsReq{}, fmt.Errorf("%w: settings request of kind %d for scope %q", errSetting, r.Kind, r.Scope)
}

// SettingEntry is one setting the server holds: its body (a Setting) and
// the signatures it has, sorted by signer; Pending when it waits for
// more. Each signature's Domain and Body are implied (DomainSetting, the
// entry's Body) and set on decode, as teamlog entries carry theirs.
type SettingEntry struct {
	Body    []byte
	Sigs    []wire.Signed
	Pending bool
}

// maxSettingEntry is the largest encoded SettingEntry.
const maxSettingEntry = 4 + MaxBodySetting + 2 + MaxSettingSigs*(1+32+ed25519.SignatureSize) + 1

// Marshal is Bytes(body) ‖ U16 n ‖ n × (U8 alg ‖ signer[32] ‖ sig[64]) ‖
// U8 pending.
func (e SettingEntry) Marshal() []byte {
	var w wire.Enc
	e.encode(&w)
	return w.Out()
}

func (e SettingEntry) encode(w *wire.Enc) {
	w.Bytes(e.Body)
	w.U16(uint16(len(e.Sigs)))
	for _, s := range e.Sigs {
		w.U8(s.Alg)
		w.Fixed(s.Signer[:])
		w.Fixed(s.Sig)
	}
	w.U8(boolByte(e.Pending))
}

func decodeSettingEntry(d *wire.Dec) SettingEntry {
	var e SettingEntry
	e.Body = d.Bytes(MaxBodySetting)
	n := d.U16()
	if n == 0 || n > MaxSettingSigs {
		d.Fail(fmt.Errorf("%w: %d signatures", errSetting, n))
		return SettingEntry{}
	}
	for range n {
		s := wire.Signed{Alg: d.U8(), Domain: DomainSetting, Body: e.Body}
		copy(s.Signer[:], d.Fixed(32))
		s.Sig = d.Fixed(ed25519.SignatureSize)
		if k := len(e.Sigs); k > 0 && bytes.Compare(e.Sigs[k-1].Signer[:], s.Signer[:]) >= 0 {
			d.Fail(fmt.Errorf("%w: signers not distinct and sorted", errSetting))
			return SettingEntry{}
		}
		e.Sigs = append(e.Sigs, s)
	}
	e.Pending = readBool(d, "setting pending flag")
	if d.Err() == nil && len(e.Body) == 0 {
		d.Fail(fmt.Errorf("%w: empty body", errSetting))
	}
	return e
}

// UnmarshalSettingEntry strictly decodes one SettingEntry: a non-empty
// body of at most MaxBodySetting bytes, 1 to MaxSettingSigs signatures
// with strictly ascending signers, the pending flag 0 or 1. It does not
// decode the body or verify the signatures.
func UnmarshalSettingEntry(b []byte) (SettingEntry, error) {
	d := wire.NewDec(b, maxSettingEntry)
	e := decodeSettingEntry(d)
	if err := d.Done(); err != nil {
		return SettingEntry{}, err
	}
	return e, nil
}

// SettingList answers TypeSettings. More means settings of items above
// the last entry's remain (the next page's SettingsReq.After).
type SettingList struct {
	Entries []SettingEntry
	More    bool
}

// Marshal is U16 n ‖ n × SettingEntry ‖ U8 more.
func (l SettingList) Marshal() []byte {
	var w wire.Enc
	w.U16(uint16(len(l.Entries)))
	for _, e := range l.Entries {
		e.encode(&w)
	}
	w.U8(boolByte(l.More))
	return w.Out()
}

// UnmarshalSettingList strictly decodes a SettingList of at most
// MaxSettingList entries (UnmarshalSettingEntry's rules for each) and its
// More flag (0 or 1).
func UnmarshalSettingList(b []byte) (SettingList, error) {
	d := wire.NewDec(b, 2+MaxSettingList*maxSettingEntry+1)
	n := d.U16()
	if n > MaxSettingList {
		return SettingList{}, fmt.Errorf("%w: %d entries", errSetting, n)
	}
	var l SettingList
	for range n {
		e := decodeSettingEntry(d)
		if d.Err() != nil {
			break
		}
		l.Entries = append(l.Entries, e)
	}
	l.More = readBool(d, "setting list more flag")
	if err := d.Done(); err != nil {
		return SettingList{}, err
	}
	return l, nil
}
