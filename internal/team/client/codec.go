package client

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"coffer/internal/team/chain"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// B64 is the one encoding of binary values kept in text fields of the
// local vault (carry-forward N4): standard base64 with padding.
var B64 = base64.StdEncoding

// MaxItemName caps a team item's name (it travels encrypted, inside the
// content).
const MaxItemName = 256

// ErrContent: a decrypted team item is not in the content format.
var ErrContent = errors.New("team: malformed item content")

// EncodeContent is the plaintext of a team item version: its name and its
// secret. Names stay encrypted with the content (spec §13): the server
// sees only ids, scopes and tiers.
func EncodeContent(name string, secret []byte) []byte {
	var e wire.Enc
	e.U8(1)
	e.String(name)
	e.Bytes(secret)
	return e.Out()
}

// DecodeContent splits a decrypted item into its name and secret; secret
// aliases b.
func DecodeContent(b []byte) (name string, secret []byte, err error) {
	d := wire.NewDec(b, items.MaxContent+64)
	if d.U8() != 1 {
		return "", nil, ErrContent
	}
	name = d.String(MaxItemName)
	secret = d.Bytes(items.MaxContent)
	if d.Done() != nil || !validName(name) {
		return "", nil, ErrContent
	}
	return name, secret, nil
}

func validName(s string) bool {
	if s == "" || len(s) > MaxItemName || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Anchor is the last head this member accepted, kept across restarts (in
// the identity item): a later head must be at least as large, and the log
// it covers must extend this one (same root at Size).
type Anchor struct {
	Size uint64
	Root [32]byte
}

func (a Anchor) Marshal() []byte {
	var e wire.Enc
	e.U64(a.Size)
	e.Fixed(a.Root[:])
	return e.Out()
}

func UnmarshalAnchor(b []byte) (Anchor, error) {
	d := wire.NewDec(b, 40)
	var a Anchor
	a.Size = d.U64()
	copy(a.Root[:], d.Fixed(32))
	return a, d.Done()
}

// Inbox is what an admin's mailbox delivered and is still to be decided:
// access requests and join requests, witness alarms (kept until
// acknowledged by the user) and server alerts (kept until cleared). It is
// persisted before the mail is acknowledged on the server (R27). Marshal
// covers the requests, joins and alarms; the alerts are saved apart
// (MarshalAlerts), so each fits its vault field.
type Inbox struct {
	Requests [][]byte // signed items.Request
	Joins    [][]byte // proto.Join
	Alarms   [][]byte // signed proto.Alarm
	Alerts   [][]byte // signed proto.Alert, oldest first
}

// Inbox caps: what does not fit is dropped oldest first (and reported).
const (
	MaxInboxRequests = 256
	MaxInboxJoins    = 64
	MaxInboxAlarms   = 32
	MaxInboxAlerts   = 256
)

// maxAlertMail caps one signed alert: proto.MaxBodyAlert and the
// envelope.
const maxAlertMail = proto.MaxBodyAlert + 1024

// MarshalAlerts encodes the inbox's alerts (U8 version ‖ U32 n ‖ n ×
// Bytes(alert)); none encodes to nothing.
func MarshalAlerts(l [][]byte) []byte {
	if len(l) == 0 {
		return nil
	}
	var e wire.Enc
	e.U8(1)
	e.U32(uint32(len(l)))
	for _, x := range l {
		e.Bytes(x)
	}
	return e.Out()
}

// UnmarshalAlerts strictly decodes MarshalAlerts: at most MaxInboxAlerts
// alerts of at most maxAlertMail bytes each.
func UnmarshalAlerts(b []byte) ([][]byte, error) {
	if len(b) == 0 {
		return nil, nil
	}
	d := wire.NewDec(b, 1+4+MaxInboxAlerts*(4+maxAlertMail))
	if d.U8() != 1 {
		return nil, ErrContent
	}
	n := d.U32()
	if n > MaxInboxAlerts {
		return nil, wire.ErrTooLong
	}
	var out [][]byte
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		out = append(out, d.Bytes(maxAlertMail))
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return out, nil
}

func (in Inbox) Marshal() []byte {
	var e wire.Enc
	e.U8(1)
	for _, l := range [][][]byte{in.Requests, in.Joins, in.Alarms} {
		e.U32(uint32(len(l)))
		for _, x := range l {
			e.Bytes(x)
		}
	}
	return e.Out()
}

func UnmarshalInbox(b []byte) (Inbox, error) {
	var in Inbox
	if len(b) == 0 {
		return in, nil
	}
	d := wire.NewDec(b, 4<<20)
	if d.U8() != 1 {
		return Inbox{}, ErrContent
	}
	lists := []*[][]byte{&in.Requests, &in.Joins, &in.Alarms}
	caps := []int{MaxInboxRequests, MaxInboxJoins, MaxInboxAlarms}
	for i, l := range lists {
		n := d.U32()
		if n > uint32(caps[i]) {
			return Inbox{}, wire.ErrTooLong
		}
		for j := uint32(0); j < n && d.Err() == nil; j++ {
			*l = append(*l, d.Bytes(proto.MaxMailBody))
		}
	}
	return in, d.Done()
}

// AuditEvent is a member's signed audit event sent to the server with
// PostAudit (spec §11.1: each use is on record on both sides).
type AuditEvent struct {
	Kind    string
	ItemID  [16]byte
	GrantID [16]byte
	V       uint64
	Time    int64
	Detail  string
}

func (a AuditEvent) Marshal() []byte {
	var e wire.Enc
	e.U8(1)
	e.String(a.Kind)
	e.Fixed(a.ItemID[:])
	e.Fixed(a.GrantID[:])
	e.U64(a.V)
	e.U64(uint64(a.Time))
	e.String(a.Detail)
	return e.Out()
}

func UnmarshalAuditEvent(b []byte) (AuditEvent, error) {
	d := wire.NewDec(b, proto.MaxAuditEvent)
	var a AuditEvent
	if d.U8() != 1 {
		return a, ErrContent
	}
	a.Kind = d.String(64)
	copy(a.ItemID[:], d.Fixed(16))
	copy(a.GrantID[:], d.Fixed(16))
	a.V = d.U64()
	a.Time = int64(d.U64())
	a.Detail = d.String(1024)
	return a, d.Done()
}

// MaxNames caps the item names a member keeps (MaxNames full-length names
// fit UnmarshalNames' 4 MiB limit).
const MaxNames = 8192

// EncodeNames encodes the item names this member learnt (kept in the
// identity item: names stay encrypted on the server, spec §13).
//
// At most MaxNames are kept (UnmarshalNames refuses more); past that the
// encoding keeps the first MaxNames by id.
func EncodeNames(m map[[16]byte]string) []byte {
	ids := make([][16]byte, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, compare16)
	if len(ids) > MaxNames {
		ids = ids[:MaxNames]
	}
	var e wire.Enc
	e.U32(uint32(len(ids)))
	for _, id := range ids {
		e.Fixed(id[:])
		e.String(m[id])
	}
	return e.Out()
}

// UnmarshalNames decodes EncodeNames.
func UnmarshalNames(b []byte) (map[[16]byte]string, error) {
	d := wire.NewDec(b, 4<<20)
	n := d.U32()
	if n > MaxNames {
		return nil, wire.ErrTooLong
	}
	out := make(map[[16]byte]string, n)
	for range n {
		var id [16]byte
		copy(id[:], d.Fixed(16))
		out[id] = d.String(MaxItemName)
		if d.Err() != nil {
			break
		}
	}
	return out, d.Done()
}

// receiptsVersion starts an encoded receipt list.
const receiptsVersion = 1

// receiptSize is the largest encoded receipt; a scope is at most
// proto.MaxScope, an item scope's cap.
const receiptSize = 8 + 1 + 32 + 16 + 8 + 8 + 4 + proto.MaxScope + 1

// EncodeReceipts is U8 1 ‖ U32 n ‖ n × (U64 index ‖ U8 kind ‖ digest[32] ‖
// item[16] ‖ U64 v ‖ U64 made ‖ Bytes(scope) ‖ U8 fails), as kept in the
// vault.
func EncodeReceipts(rs []Receipt) []byte {
	var e wire.Enc
	e.U8(receiptsVersion)
	e.U32(uint32(len(rs)))
	for _, r := range rs {
		e.U64(r.Index)
		e.U8(uint8(r.Kind))
		e.Fixed(r.Digest[:])
		e.Fixed(r.Item[:])
		e.U64(r.V)
		e.U64(uint64(r.Made))
		e.String(r.Scope)
		e.U8(r.Fails)
	}
	return e.Out()
}

// DecodeReceipts strictly decodes EncodeReceipts (none from no bytes): it
// refuses another version, more than MaxReceipts, a kind other than an
// event or a version, a scope above proto.MaxScope, and trailing bytes.
func DecodeReceipts(b []byte) ([]Receipt, error) {
	if len(b) == 0 {
		return nil, nil
	}
	d := wire.NewDec(b, 5+MaxReceipts*receiptSize)
	if d.U8() != receiptsVersion {
		return nil, ErrContent
	}
	n := d.U32()
	if n > MaxReceipts {
		return nil, wire.ErrTooLong
	}
	var rs []Receipt
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		r := Receipt{Index: d.U64(), Kind: chain.Kind(d.U8())}
		copy(r.Digest[:], d.Fixed(32))
		copy(r.Item[:], d.Fixed(16))
		r.V, r.Made = d.U64(), int64(d.U64())
		r.Scope = d.String(proto.MaxScope)
		r.Fails = d.U8()
		if d.Err() == nil && r.Kind != chain.KindEvent && r.Kind != chain.KindVersion {
			return nil, fmt.Errorf("%w: a receipt of kind %v", ErrContent, r.Kind)
		}
		rs = append(rs, r)
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return rs, nil
}
