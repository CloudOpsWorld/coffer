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

// NoChain is Alert.Chain for an alert whose chain record (its own
// KindAlert, or the KindAlertBatch it was sent in) could not be written
// (F22: it is delivered all the same).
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
// a short line of facts. Time is when the action it is about happened.
// Chain is the index of the chain record that holds it, or NoChain: for
// an alert with a Subject, the KindAlertBatch it was sent in (an
// AlertBatch, one per batch interval, P6-8 as amended); for any other,
// its own KindAlert record.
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

// MaxAlertSize is the largest encoded Alert: every text at its cap.
const MaxAlertSize = 16 + 1 + 8 + 4 + chain.MaxScope + 32 + 3*16 + 4 + MaxAlertSource + 3*4 + 4 + MaxAlertNote + 8

// AlertBatchSlots is how many alerts one AlertBatch holds; the rest wait
// for the next batch (Carried).
const AlertBatchSlots = 8

// AlertBatchSize is the size of every encoded AlertBatch, empty or full.
const AlertBatchSize = 8 + 4 + 1 + AlertBatchSlots*(2+MaxAlertSize)

// AlertBatch is the body of a KindAlertBatch chain record (P6-8 as
// amended): the alerts about members the server sends in one batch
// interval, each as raised (Dropped 0, Chain the batch record's own
// index, or NoChain when its write failed). Every batch has the same
// size, so its record tells nothing of how many alerts it holds; no one
// reads it through ChainProofs (canRead).
//
// High is the chain index below which every record's decoy alerts are in
// this or an earlier batch: a server re-derives the decoy alerts of the
// records from High on at load (a crash loses none). Carried is how many
// alerts waited for the next batch when this one was full.
type AlertBatch struct {
	High    uint64
	Carried uint32
	Alerts  []Alert
}

// Marshal is U64 high ‖ U32 carried ‖ U8 n ‖ AlertBatchSlots slots, each
// U16 length ‖ an encoded alert ‖ zeros to MaxAlertSize (an unused slot
// is all zeros): AlertBatchSize bytes. It panics past AlertBatchSlots
// alerts or for an alert above MaxAlertSize (the server raises only
// alerts that decode).
func (b AlertBatch) Marshal() []byte {
	if len(b.Alerts) > AlertBatchSlots {
		panic("proto: alert batch over its slots")
	}
	var e wire.Enc
	e.U64(b.High)
	e.U32(b.Carried)
	e.U8(uint8(len(b.Alerts)))
	slot := make([]byte, MaxAlertSize)
	for i := range AlertBatchSlots {
		clear(slot)
		var n int
		if i < len(b.Alerts) {
			a := b.Alerts[i].Marshal()
			if len(a) > MaxAlertSize {
				panic("proto: alert over MaxAlertSize")
			}
			n = copy(slot, a)
		}
		e.U16(uint16(n))
		e.Fixed(slot)
	}
	return e.Out()
}

// UnmarshalAlertBatch strictly decodes an AlertBatch: exactly
// AlertBatchSize bytes, at most AlertBatchSlots alerts each decoding
// (UnmarshalAlert), zero padding and unused slots.
func UnmarshalAlertBatch(b []byte) (AlertBatch, error) {
	if len(b) != AlertBatchSize {
		return AlertBatch{}, fmt.Errorf("alert batch: %d bytes, want %d", len(b), AlertBatchSize)
	}
	d := wire.NewDec(b, AlertBatchSize)
	var out AlertBatch
	out.High = d.U64()
	out.Carried = d.U32()
	n := int(d.U8())
	if n > AlertBatchSlots {
		return AlertBatch{}, fmt.Errorf("alert batch: %d alerts", n)
	}
	for i := range AlertBatchSlots {
		l := int(d.U16())
		slot := d.Fixed(MaxAlertSize)
		if d.Err() != nil {
			break
		}
		if l > MaxAlertSize || (i >= n) != (l == 0) {
			return AlertBatch{}, fmt.Errorf("alert batch: slot %d of length %d", i, l)
		}
		for _, c := range slot[l:] {
			if c != 0 {
				return AlertBatch{}, fmt.Errorf("alert batch: slot %d padding", i)
			}
		}
		if i < n {
			a, err := UnmarshalAlert(slot[:l])
			if err != nil {
				return AlertBatch{}, fmt.Errorf("alert batch: slot %d: %w", i, err)
			}
			out.Alerts = append(out.Alerts, a)
		}
	}
	if err := d.Done(); err != nil {
		return AlertBatch{}, err
	}
	return out, nil
}
