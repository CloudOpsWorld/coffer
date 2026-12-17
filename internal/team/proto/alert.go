package proto

import (
	"fmt"
	"slices"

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
	// RuleAlertBatchLost: at load the latest alert batch's file was lost
	// or no longer matches its chain record (no subject; T8-12).
	RuleAlertBatchLost uint8 = 12
	// RuleLast is the highest rule id.
	RuleLast = RuleAlertBatchLost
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
	RuleAlertBatchLost:     "alert-batch-lost",
}

// RuleName is the name of rule r, or "rule N" for an unknown one.
func RuleName(r uint8) string {
	if int(r) < len(ruleNames) && ruleNames[r] != "" {
		return ruleNames[r]
	}
	return fmt.Sprintf("rule %d", r)
}

func knownRule(r uint8) bool { return r >= RuleRequestBurst && r <= RuleLast }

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

// AlertBatchSlots is how many alerts other than decoy alerts one
// AlertBatch holds; the rest wait for the next batch (Carried).
const AlertBatchSlots = 8

// MaxBatchDecoys is how many decoy alerts one AlertBatch holds. Every
// waiting decoy alert goes in the next batch (T8-12, R4): they are at
// most one per (member, decoy), and the batch is server-only, so its size
// tells no member anything. The cap only bounds a batch file; past it the
// rest wait for the next batch, still first.
const MaxBatchDecoys = 4096

// MaxBatchAlerts is how many alerts one AlertBatch holds in all.
const MaxBatchAlerts = AlertBatchSlots + MaxBatchDecoys

// MaxBodyAlertBatch caps an encoded AlertBatch (about 2.4 MB).
const MaxBodyAlertBatch = 8 + 4 + 8 + 2 + MaxBatchAlerts*(4+MaxAlertSize) + 1 + int(RuleLast)*(1+4) +
	1 + AlertBatchSlots*(2+1+MaxBadSigners*32) + 32

// AlertBatch is the alerts about members the server sends in one batch
// interval (P6-8 as amended), each as raised (Dropped 0, Chain the
// batch's record index, or NoChain when its write failed): the body of a
// KindAlertBatch record, kept by the server apart from the chain, which
// holds only its digest (AlertBatchRecord). No one reads it through the
// chain.
//
// High is the chain index below which every record's decoy alerts are in
// this or an earlier batch: a server re-derives the decoy alerts of the
// records from High on at load (a crash loses none). Log is a log size at
// or below that of every action High's re-derived alerts can be about:
// the re-derivation judges a member's admin roles from it (N4). Carried
// is how many
// alerts waited for the next batch when this one was full. Overflow is,
// by rule, the alerts only counted so far (a full queue, or no cooldown
// key left) and not yet named in a sent alert's note.
//
// Exclude is, by alert (nil, or one entry per alert), the members the
// alert must not reach besides its subject: a bad-wrap report's named
// signers (review I1), in full, so that a batch mailed again at load
// keeps them from it exactly. At most AlertBatchSlots alerts have any,
// each at most MaxBadSigners, distinct and non-zero. The batch body is
// the server's own: it is never served.
//
// Seed is the batch's secret: its commitment's slots, salts and pads
// derive from it (batchtree.go, T11-5). The chain record holds Root(), so
// one alert, or the overflow counts, can be proven to a reader
// (BatchProof) without the rest.
type AlertBatch struct {
	High     uint64
	Carried  uint32
	Log      uint64
	Alerts   []Alert
	Overflow map[uint8]uint32
	Exclude  [][][32]byte
	Seed     [32]byte
}

// Marshal is U64 high ‖ U32 carried ‖ U64 log ‖ U16 n ‖ n × Bytes(alert) ‖ U8 m ‖
// m × (U8 rule ‖ U32 count), the rules ascending and each count non-zero ‖
// U8 x ‖ x × (U16 alert index ‖ U8 k ‖ k × 32-byte id), the indexes
// ascending, each with a non-empty Exclude ‖ seed[32]. It panics past MaxBatchAlerts
// alerts, or past AlertBatchSlots alerts with exclusions or
// MaxBadSigners in one (the server never builds one).
func (b AlertBatch) Marshal() []byte {
	if len(b.Alerts) > MaxBatchAlerts || (b.Exclude != nil && len(b.Exclude) != len(b.Alerts)) {
		panic("proto: alert batch over its slots")
	}
	var e wire.Enc
	e.U64(b.High)
	e.U32(b.Carried)
	e.U64(b.Log)
	e.U16(uint16(len(b.Alerts)))
	for _, a := range b.Alerts {
		e.Bytes(a.Marshal())
	}
	encodeOverflow(&e, b.Overflow)
	b.encodeExclude(&e)
	e.Fixed(b.Seed[:])
	return e.Out()
}

// encodeExclude is U8 x ‖ x × (U16 alert index ‖ U8 k ‖ k × 32-byte id).
func (b AlertBatch) encodeExclude(e *wire.Enc) {
	var with []int
	for i, ex := range b.Exclude {
		if len(ex) > MaxBadSigners {
			panic("proto: alert batch exclusions over their cap")
		}
		if len(ex) > 0 {
			with = append(with, i)
		}
	}
	if len(with) > AlertBatchSlots {
		panic("proto: alert batch exclusions over their slots")
	}
	e.U8(uint8(len(with)))
	for _, i := range with {
		e.U16(uint16(i))
		e.U8(uint8(len(b.Exclude[i])))
		for _, id := range b.Exclude[i] {
			e.Fixed(id[:])
		}
	}
}

// UnmarshalAlertBatch strictly decodes an AlertBatch of at most
// MaxBodyAlertBatch bytes: at most MaxBatchAlerts alerts each decoding
// (UnmarshalAlert, at most MaxAlertSize), overflow rules known, strictly
// ascending, each count non-zero; no trailing bytes.
func UnmarshalAlertBatch(b []byte) (AlertBatch, error) {
	d := wire.NewDec(b, MaxBodyAlertBatch)
	var out AlertBatch
	out.High = d.U64()
	out.Carried = d.U32()
	out.Log = d.U64()
	n := int(d.U16())
	if n > MaxBatchAlerts {
		return AlertBatch{}, fmt.Errorf("alert batch: %d alerts", n)
	}
	for range n {
		ab := d.Bytes(MaxAlertSize)
		if d.Err() != nil {
			return AlertBatch{}, d.Err()
		}
		a, err := UnmarshalAlert(ab)
		if err != nil {
			return AlertBatch{}, fmt.Errorf("alert batch: %w", err)
		}
		out.Alerts = append(out.Alerts, a)
	}
	m := int(d.U8())
	var last uint8
	for i := range m {
		r, c := d.U8(), d.U32()
		if d.Err() != nil {
			return AlertBatch{}, d.Err()
		}
		if !knownRule(r) || (i > 0 && r <= last) || c == 0 {
			return AlertBatch{}, fmt.Errorf("alert batch: overflow entry %d (rule %d, count %d)", i, r, c)
		}
		if out.Overflow == nil {
			out.Overflow = make(map[uint8]uint32)
		}
		out.Overflow[r], last = c, r
	}
	x := int(d.U8())
	if x > AlertBatchSlots {
		return AlertBatch{}, fmt.Errorf("alert batch: %d alerts with exclusions", x)
	}
	prev := -1
	for range x {
		i, k := int(d.U16()), int(d.U8())
		if d.Err() != nil {
			return AlertBatch{}, d.Err()
		}
		if i <= prev || i >= n || k == 0 || k > MaxBadSigners {
			return AlertBatch{}, fmt.Errorf("alert batch: exclusions of alert %d (%d ids)", i, k)
		}
		if out.Exclude == nil {
			out.Exclude = make([][][32]byte, n)
		}
		for range k {
			var id [32]byte
			copy(id[:], d.Fixed(32))
			if d.Err() != nil {
				return AlertBatch{}, d.Err()
			}
			if id == ([32]byte{}) || slices.Contains(out.Exclude[i], id) {
				return AlertBatch{}, fmt.Errorf("alert batch: exclusions of alert %d", i)
			}
			out.Exclude[i] = append(out.Exclude[i], id)
		}
		prev = i
	}
	copy(out.Seed[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return AlertBatch{}, err
	}
	return out, nil
}

// AlertBatchRecordSize is the size of every encoded AlertBatchRecord.
const AlertBatchRecordSize = 8 + 32

// AlertBatchRecord is the Body of a KindAlertBatch chain record: the
// batch's High and its commitment (AlertBatch.Root, T11-5), the batch
// kept by the server apart from the chain (written and synced before the
// record). Every record is the same size, empty batch or full. A report
// serves the record to a reader of one of its alerts (to prove them), so
// it holds nothing else: Carried, an unscoped count, is in the batch's
// salted rest.
type AlertBatchRecord struct {
	High   uint64
	Digest [32]byte
}

// Marshal is U64 high ‖ digest[32].
func (r AlertBatchRecord) Marshal() []byte {
	var e wire.Enc
	e.U64(r.High)
	e.Fixed(r.Digest[:])
	return e.Out()
}

// UnmarshalAlertBatchRecord strictly decodes an AlertBatchRecord.
func UnmarshalAlertBatchRecord(b []byte) (AlertBatchRecord, error) {
	d := wire.NewDec(b, AlertBatchRecordSize)
	var r AlertBatchRecord
	r.High = d.U64()
	copy(r.Digest[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return AlertBatchRecord{}, err
	}
	return r, nil
}
