package proto

import (
	"errors"

	"coffer/internal/team/wire"
)

// AuditEvent is a member's signed audit event (the body of a wire.Signed
// under DomainAudit) sent to the server with PostAudit (spec §11.1: each
// use is on record on both sides). The server records it whole in its
// chain (KindEvent), under the item, grant and version it names (Task 11:
// a report by item lists the events about the item).
type AuditEvent struct {
	Kind    string
	ItemID  [16]byte
	GrantID [16]byte
	V       uint64
	Time    int64
	Detail  string
}

// errAuditEvent: an audit event of an unknown format version.
var errAuditEvent = errors.New("proto: unknown audit event format")

// Marshal is U8 1 ‖ Bytes(kind) ‖ item[16] ‖ grant[16] ‖ U64 v ‖ U64
// time ‖ Bytes(detail).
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

// UnmarshalAuditEvent strictly decodes an AuditEvent of at most
// MaxAuditEvent bytes: format 1, a kind of at most 64 bytes and a detail
// of at most 1024.
func UnmarshalAuditEvent(b []byte) (AuditEvent, error) {
	d := wire.NewDec(b, MaxAuditEvent)
	var a AuditEvent
	if d.U8() != 1 {
		if err := d.Err(); err != nil {
			return AuditEvent{}, err
		}
		return AuditEvent{}, errAuditEvent
	}
	a.Kind = d.String(64)
	copy(a.ItemID[:], d.Fixed(16))
	copy(a.GrantID[:], d.Fixed(16))
	a.V = d.U64()
	a.Time = int64(d.U64())
	a.Detail = d.String(1024)
	if err := d.Done(); err != nil {
		return AuditEvent{}, err
	}
	return a, nil
}
