package proto

import (
	"fmt"

	"coffer/internal/team/chain"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// MailAlert is a server's signed Alert (wire.Signed, DomainAlert), mailed
// to the admins of the alert's scope (P6-8). It is critical mail, under
// its own rule at a full mailbox: it evicts only an older alert from the
// same node, never a request, an approval or other mail (F7).
const MailAlert uint8 = 8

// DomainAlert is the signature domain of an alert, signed with the node
// key of the server that raised it.
const DomainAlert = "team/alert"

// Caps of an Alert.
const (
	// MaxBodyAlert caps an encoded Alert (the signed body).
	MaxBodyAlert = 2 << 10
	// MaxAlertSource caps Source, a source address.
	MaxAlertSource = 64
	// MaxAlertNote caps Note.
	MaxAlertNote = 256
)

// NoChain is Alert.Chain for an alert whose KindAlert record could not
// be written (F22: it is delivered all the same).
const NoChain = ^uint64(0)

// Alert rule ids (spec §11.2, then this plan's own rules; P6-21).
const (
	RuleRequestBurst       uint8 = 1
	RuleOffHours           uint8 = 2
	RuleLateUse            uint8 = 3
	RuleAfterDenial        uint8 = 4
	RuleRefusedConnections uint8 = 5
	RuleTopUse             uint8 = 6 // reserved (P6-17): never raised in this version
	RuleStuckTier          uint8 = 7
	RuleWitnessAlarm       uint8 = 8 // reserved: MailAlarm carries witness alarms (P6-8)
	RuleDecoy              uint8 = 9
	RuleBadWrap            uint8 = 10
	RuleSettingChanged     uint8 = 11
)

var ruleNames = [...]string{
	RuleRequestBurst:       "request-burst",
	RuleOffHours:           "off-hours",
	RuleLateUse:            "late-use",
	RuleAfterDenial:        "after-denial",
	RuleRefusedConnections: "refused-connections",
	RuleTopUse:             "top-use",
	RuleStuckTier:          "stuck-tier",
	RuleWitnessAlarm:       "witness-alarm",
	RuleDecoy:              "decoy",
	RuleBadWrap:            "bad-wrap",
	RuleSettingChanged:     "setting-changed",
}

// RuleName is the name of rule r, or "rule N" for an unknown one.
func RuleName(r uint8) string {
	if int(r) < len(ruleNames) && ruleNames[r] != "" {
		return ruleNames[r]
	}
	return fmt.Sprintf("rule %d", r)
}

func knownRule(r uint8) bool { return r >= RuleRequestBurst && r <= RuleSettingChanged }

// Alert is what a server signs (under DomainAlert, with its node key) and
// mails to the admins of Scope and the team admins (team admins only for
// Scope ""). Its text is facts the server knows: ids, key ids, a scope
// name, counts and times, never an item name.
//
// Subject is the member the alert is about, Item, Grant and Group what it
// concerns (each zero when none), Source a source address (rule 5), Count
// how many events triggered it. Suppressed is how many alerts with the
// same key the cooldown held back since the last one delivered (rate
// rules), and Dropped how many alerts to this recipient were evicted or
// not delivered since the server started (0 in the chain's copy). Note is
// a short line of facts. Chain is the index of the alert's own KindAlert
// record in the server's chain, or NoChain.
type Alert struct {
	TeamID     [16]byte
	Rule       uint8
	Time       int64
	Scope      string
	Subject    [32]byte
	Item       [16]byte
	Grant      [16]byte
	Group      [16]byte
	Source     string
	Count      uint32
	Suppressed uint32
	Dropped    uint32
	Note       string
	Chain      uint64
}

// Marshal is team[16] ‖ U8 rule ‖ U64 time ‖ Bytes(scope) ‖ subject[32] ‖
// item[16] ‖ grant[16] ‖ group[16] ‖ Bytes(source) ‖ U32 count ‖ U32
// suppressed ‖ U32 dropped ‖ Bytes(note) ‖ U64 chain.
func (a Alert) Marshal() []byte {
	var e wire.Enc
	e.Fixed(a.TeamID[:])
	e.U8(a.Rule)
	e.U64(uint64(a.Time))
	e.String(a.Scope)
	e.Fixed(a.Subject[:])
	e.Fixed(a.Item[:])
	e.Fixed(a.Grant[:])
	e.Fixed(a.Group[:])
	e.String(a.Source)
	e.U32(a.Count)
	e.U32(a.Suppressed)
	e.U32(a.Dropped)
	e.String(a.Note)
	e.U64(a.Chain)
	return e.Out()
}

// UnmarshalAlert strictly decodes an Alert of at most MaxBodyAlert bytes:
// a known rule; a scope of at most chain.MaxScope, a source of at most
// MaxAlertSource and a note of at most MaxAlertNote bytes, each empty or
// passing teamlog.ValidText (UTF-8, no control or format characters, no
// surrounding space); no trailing bytes.
func UnmarshalAlert(b []byte) (Alert, error) {
	d := wire.NewDec(b, MaxBodyAlert)
	var a Alert
	copy(a.TeamID[:], d.Fixed(16))
	a.Rule = d.U8()
	a.Time = int64(d.U64())
	a.Scope = d.String(chain.MaxScope)
	copy(a.Subject[:], d.Fixed(32))
	copy(a.Item[:], d.Fixed(16))
	copy(a.Grant[:], d.Fixed(16))
	copy(a.Group[:], d.Fixed(16))
	a.Source = d.String(MaxAlertSource)
	a.Count, a.Suppressed, a.Dropped = d.U32(), d.U32(), d.U32()
	a.Note = d.String(MaxAlertNote)
	a.Chain = d.U64()
	if err := d.Done(); err != nil {
		return Alert{}, err
	}
	if !knownRule(a.Rule) {
		return Alert{}, fmt.Errorf("alert: unknown rule %d", a.Rule)
	}
	for _, s := range []string{a.Scope, a.Source, a.Note} {
		if s != "" && !teamlog.ValidText(s) {
			return Alert{}, fmt.Errorf("alert: text %q not allowed", s)
		}
	}
	return a, nil
}
