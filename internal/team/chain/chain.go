// Package chain is the record format of a shard's action chain (spec §21,
// P6-2): one record for each action a shard took or was shown, appended in
// order and committed to by a Merkle tree. The leaf of a record is
// merkle.LeafHash of its encoding, and the encoding starts with a label no
// log entry encoding starts with, so no chain leaf can equal a log leaf.
//
// The decoders are strict and bounded: one value has one encoding, every
// length is capped before it is allocated, and trailing bytes are refused.
package chain

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"

	"coffer/internal/team/merkle"
	"coffer/internal/team/wire"
)

// Label starts every encoded Record. A teamlog entry encoding starts with
// its kind (1 to 17), never 'c', so no chain leaf equals a log leaf.
const Label = "coffer-chain-v1"

// Encoding caps.
const (
	MaxBody   = 16 << 10
	MaxRecord = MaxBody + 1024
	MaxRefs   = 256
	// MaxScope is teamlog's scope cap.
	MaxScope = 128
)

var (
	ErrLabel  = errors.New("chain: bad label")
	ErrKind   = errors.New("chain: unknown record kind")
	ErrReason = errors.New("chain: unknown flag reason")
	ErrFilter = errors.New("chain: unknown filter")
)

// Kind is the type of a chain record.
type Kind uint8

const (
	KindVersion    Kind = 1 + iota // a version was stored
	KindRequest                    // a grant was requested
	KindApproval                   // a grant was approved
	KindGrant                      // a grant was completed
	KindRelease                    // a grant's item was released
	KindRevoke                     // a grant was revoked
	KindDeny                       // a request was denied
	KindEvent                      // a member's signed audit event
	KindGroupKey                   // a group key was stored
	KindWraps                      // wraps were stored
	KindRewraps                    // re-wraps were stored
	KindSetting                    // a setting changed
	KindAlert                      // the server's own alert
	KindFlag                       // the server's own flag
	KindBadReport                  // a member's report of a bad wrap or re-wrap (P6-15)
	KindAlertBatch                 // the server's alerts about members, one batch per interval
	KindFetch                      // a member's first fetch of a version
)

var kindNames = map[Kind]string{
	KindVersion:    "version",
	KindRequest:    "request",
	KindApproval:   "approval",
	KindGrant:      "grant",
	KindRelease:    "release",
	KindRevoke:     "revoke",
	KindDeny:       "deny",
	KindEvent:      "event",
	KindGroupKey:   "group-key",
	KindWraps:      "wraps",
	KindRewraps:    "rewraps",
	KindSetting:    "setting",
	KindAlert:      "alert",
	KindFlag:       "flag",
	KindBadReport:  "bad-report",
	KindAlertBatch: "alert-batch",
	KindFetch:      "fetch",
}

// Known reports whether k is a kind this version understands.
func (k Kind) Known() bool { _, ok := kindNames[k]; return ok }

func (k Kind) String() string {
	if n, ok := kindNames[k]; ok {
		return n
	}
	return "unknown"
}

// Record is one action in a shard's chain.
type Record struct {
	Kind Kind
	Time int64 // Unix seconds
	// Actor is the member who acted, or the server's node key id for the
	// server's own records (alerts, flags).
	Actor [32]byte
	// Subject is the member the action was about (the requester or the
	// grantee), or zero.
	Subject [32]byte
	Scope   string
	Item    [16]byte
	V       uint64
	Grant   [16]byte
	Group   [16]byte
	// Digest is the SHA-256 of the signed object the action carried.
	Digest [32]byte
	// Body is that object itself when it is at most MaxBody, and empty
	// otherwise.
	Body []byte
}

// Marshal is Label ‖ U8 kind ‖ U64 time ‖ actor[32] ‖ subject[32] ‖
// Bytes(scope) ‖ item[16] ‖ U64 v ‖ grant[16] ‖ group[16] ‖ digest[32] ‖
// Bytes(body).
func (r Record) Marshal() []byte {
	var e wire.Enc
	e.Fixed([]byte(Label))
	e.U8(uint8(r.Kind))
	e.U64(uint64(r.Time))
	e.Fixed(r.Actor[:])
	e.Fixed(r.Subject[:])
	e.String(r.Scope)
	e.Fixed(r.Item[:])
	e.U64(r.V)
	e.Fixed(r.Grant[:])
	e.Fixed(r.Group[:])
	e.Fixed(r.Digest[:])
	e.Bytes(r.Body)
	return e.Out()
}

// Unmarshal strictly decodes a record: it refuses a wrong label, an unknown
// kind, a scope above MaxScope, a body above MaxBody and trailing bytes.
func Unmarshal(b []byte) (Record, error) {
	d := wire.NewDec(b, MaxRecord)
	if string(d.Fixed(len(Label))) != Label {
		if err := d.Err(); err != nil {
			return Record{}, err
		}
		return Record{}, ErrLabel
	}
	var r Record
	r.Kind = Kind(d.U8())
	r.Time = int64(d.U64())
	copy(r.Actor[:], d.Fixed(32))
	copy(r.Subject[:], d.Fixed(32))
	r.Scope = d.String(MaxScope)
	copy(r.Item[:], d.Fixed(16))
	r.V = d.U64()
	copy(r.Grant[:], d.Fixed(16))
	copy(r.Group[:], d.Fixed(16))
	copy(r.Digest[:], d.Fixed(32))
	r.Body = d.Bytes(MaxBody)
	if err := d.Done(); err != nil {
		return Record{}, err
	}
	if !r.Kind.Known() {
		return Record{}, fmt.Errorf("%w: %d", ErrKind, uint8(r.Kind))
	}
	return r, nil
}

// LeafHash is the Merkle leaf of an encoded record.
func LeafHash(rec []byte) [32]byte { return merkle.LeafHash(rec) }

// logChainLabel separates LogChainID from every other hash of a team id.
const logChainLabel = "coffer chain log\x00"

// LogChainID is the id of the single server's chain of team (P6-2):
// SHA-256(logChainLabel ‖ team). It depends on the team only, never on the
// log node's key, so a node set that replaces that key keeps the chain
// (its references never disappear from the heads).
func LogChainID(team [16]byte) [32]byte {
	return sha256.Sum256(append([]byte(logChainLabel), team[:]...))
}

// RefLen is the size of an encoded Ref.
const RefLen = 72

// Ref names a chain at a size: its chain id (Shard; LogChainID for the
// single server's chain), the number of records and the Merkle root over
// them.
type Ref struct {
	Shard [32]byte
	Size  uint64
	Root  [32]byte
}

// Marshal is shard[32] ‖ U64 size ‖ root[32] (72 bytes).
func (r Ref) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.Shard[:])
	e.U64(r.Size)
	e.Fixed(r.Root[:])
	return e.Out()
}

// UnmarshalRef strictly decodes a Ref.
func UnmarshalRef(b []byte) (Ref, error) {
	d := wire.NewDec(b, RefLen)
	var r Ref
	copy(r.Shard[:], d.Fixed(32))
	r.Size = d.U64()
	copy(r.Root[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return Ref{}, err
	}
	return r, nil
}

// Reasons for a Flag.
const (
	FlagReleased      uint8 = 1
	FlagAdminReleased uint8 = 2
	FlagAdminK1       uint8 = 3
	FlagGroupGrant    uint8 = 4
)

// Flag is a server's note that an item version was handled in a way a member
// should look at. It lives here, not in store or proto: store imports proto,
// so proto cannot name a store type.
type Flag struct {
	Item   [16]byte
	V      uint64
	Scope  string
	Reason uint8
	Member [32]byte
	Time   int64
}

// Marshal is item[16] ‖ U64 v ‖ Bytes(scope) ‖ U8 reason ‖ member[32] ‖
// U64 time.
func (f Flag) Marshal() []byte {
	var e wire.Enc
	e.Fixed(f.Item[:])
	e.U64(f.V)
	e.String(f.Scope)
	e.U8(f.Reason)
	e.Fixed(f.Member[:])
	e.U64(uint64(f.Time))
	return e.Out()
}

// MaxFlag bounds an encoded Flag.
const MaxFlag = 16 + 8 + 4 + MaxScope + 1 + 32 + 8

// UnmarshalFlag strictly decodes a Flag; a reason other than the four above
// is refused.
func UnmarshalFlag(b []byte) (Flag, error) {
	d := wire.NewDec(b, MaxFlag)
	var f Flag
	copy(f.Item[:], d.Fixed(16))
	f.V = d.U64()
	f.Scope = d.String(MaxScope)
	f.Reason = d.U8()
	copy(f.Member[:], d.Fixed(32))
	f.Time = int64(d.U64())
	if err := d.Done(); err != nil {
		return Flag{}, err
	}
	if f.Reason < FlagReleased || f.Reason > FlagGroupGrant {
		return Flag{}, fmt.Errorf("%w: %d", ErrReason, f.Reason)
	}
	return f, nil
}

// CompareFlags orders flags by scope, item, version, member and reason
// (the order rotation lists are stored, sent and checked in).
func CompareFlags(a, b Flag) int {
	return cmp.Or(cmp.Compare(a.Scope, b.Scope), bytes.Compare(a.Item[:], b.Item[:]), cmp.Compare(a.V, b.V),
		bytes.Compare(a.Member[:], b.Member[:]), cmp.Compare(a.Reason, b.Reason))
}

// What a Filter selects by.
const (
	ByItem   uint8 = 1
	ByMember uint8 = 2
	ByScope  uint8 = 3
)

// Filter selects chain records: those about one item, one member or one
// scope, at or after Since.
type Filter struct {
	By     uint8
	Item   [16]byte
	Member [32]byte
	Scope  string
	Since  int64
}

// Match reports whether r is selected. ByMember matches the record's Actor
// or its Subject, so a person's report holds the approvals and revocations
// done to them as well as what they did.
func (f Filter) Match(r Record) bool {
	if r.Time < f.Since {
		return false
	}
	switch f.By {
	case ByItem:
		return r.Item == f.Item
	case ByMember:
		return r.Actor == f.Member || r.Subject == f.Member
	case ByScope:
		return r.Scope == f.Scope
	}
	return false
}

// MaxFilter bounds an encoded Filter.
const MaxFilter = 1 + 16 + 32 + 4 + MaxScope + 8

// Marshal is U8 by ‖ item[16] ‖ member[32] ‖ Bytes(scope) ‖ U64 since.
func (f Filter) Marshal() []byte {
	var e wire.Enc
	f.Encode(&e)
	return e.Out()
}

// Encode appends f's encoding (Marshal) to e, for a message that
// carries a filter among other fields.
func (f Filter) Encode(e *wire.Enc) {
	e.U8(f.By)
	e.Fixed(f.Item[:])
	e.Fixed(f.Member[:])
	e.String(f.Scope)
	e.U64(uint64(f.Since))
}

// DecodeFilter reads a filter from d as UnmarshalFilter does, failing d
// on a filter UnmarshalFilter refuses.
func DecodeFilter(d *wire.Dec) Filter {
	var f Filter
	f.By = d.U8()
	copy(f.Item[:], d.Fixed(16))
	copy(f.Member[:], d.Fixed(32))
	f.Scope = d.String(MaxScope)
	f.Since = int64(d.U64())
	if d.Err() != nil {
		return Filter{}
	}
	switch {
	case f.By < ByItem || f.By > ByScope:
		d.Fail(fmt.Errorf("%w: by %d", ErrFilter, f.By))
	case f.By == ByMember && f.Member == ([32]byte{}):
		d.Fail(fmt.Errorf("%w: no member", ErrFilter))
	}
	return f
}

// UnmarshalFilter strictly decodes a Filter; a By other than the three
// above is refused, and so is ByMember with a zero Member, which would
// match every record with no subject.
func UnmarshalFilter(b []byte) (Filter, error) {
	d := wire.NewDec(b, MaxFilter)
	f := DecodeFilter(d)
	if err := d.Done(); err != nil {
		return Filter{}, err
	}
	return f, nil
}
