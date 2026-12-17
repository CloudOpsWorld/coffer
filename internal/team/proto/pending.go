package proto

import (
	"crypto/ed25519"
	"errors"

	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Caps of the pending-entry and item-list messages.
const (
	// MaxPendingEntry caps a proposed log entry. Governance entries are
	// small (a member add carries one public identity of about 1.3 KiB);
	// a node set of many nodes is the largest.
	MaxPendingEntry = 64 << 10
	// MaxPendingList is the most pending entries one Pending response
	// carries (the server holds at most this many).
	MaxPendingList = 64
	// MaxItemList is the most items one ListItems response carries.
	MaxItemList = 4096
	// MaxScope caps a scope name in an item list.
	MaxScope = 256
)

// Hash is the Propose response: the pending entry's id, its
// teamlog.EntryHash.
type Hash struct{ H [32]byte }

func (r Hash) Marshal() []byte { var e wire.Enc; e.Fixed(r.H[:]); return e.Out() }

func UnmarshalHash(b []byte) (Hash, error) {
	d := wire.NewDec(b, 32)
	var r Hash
	copy(r.H[:], d.Fixed(32))
	return r, d.Done()
}

// Pending is one pending (partially signed) log entry as the server holds
// it: the proposed entry bytes (teamlog.Entry.Marshal, with the proposer's
// signature), when it was proposed and when it expires (Unix seconds).
type Pending struct {
	Entry   []byte
	Created int64
	Expires int64
}

// PendingList is the Pending response, oldest first.
type PendingList struct{ Entries []Pending }

func (r PendingList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Entries)))
	for _, p := range r.Entries {
		e.Bytes(p.Entry)
		e.U64(uint64(p.Created))
		e.U64(uint64(p.Expires))
	}
	return e.Out()
}

func UnmarshalPendingList(b []byte) (PendingList, error) {
	d := wire.NewDec(b, MaxFrame)
	n := d.U32()
	if n > MaxPendingList {
		return PendingList{}, wire.ErrTooLong
	}
	var r PendingList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		p := Pending{Entry: d.Bytes(MaxPendingEntry)}
		p.Created, p.Expires = int64(d.U64()), int64(d.U64())
		r.Entries = append(r.Entries, p)
	}
	return r, d.Done()
}

// CoSignEntry adds the caller's signature to the pending entry ID: Sig is
// the caller's Ed25519 signature (wire.AlgEd25519) over the entry's body
// under its kind's domain, as in the entry's compact form (R14); the
// server rebuilds the wire.Signed from the entry.
type CoSignEntry struct {
	ID  [32]byte
	Sig []byte
}

func (r CoSignEntry) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.ID[:])
	e.Bytes(r.Sig)
	return e.Out()
}

func UnmarshalCoSignEntry(b []byte) (CoSignEntry, error) {
	d := wire.NewDec(b, 32+4+ed25519.SignatureSize)
	var r CoSignEntry
	copy(r.ID[:], d.Fixed(32))
	r.Sig = d.Bytes(ed25519.SignatureSize)
	return r, d.Done()
}

// CoSignResult is the CoSignEntry response (PF3-1). Index 0: the entry is
// still pending, with Have of the Need distinct signatures its rule
// demands; non-zero: the log index it was appended at (the genesis, index
// 0, is never co-signed). The decoder refuses Have or Need above the log's
// signature limit, and "pending" with Have >= Need.
type CoSignResult struct {
	Index      uint64
	Have, Need uint8
}

func (r CoSignResult) Marshal() []byte {
	var e wire.Enc
	e.U64(r.Index)
	e.U8(r.Have)
	e.U8(r.Need)
	return e.Out()
}

func UnmarshalCoSignResult(b []byte) (CoSignResult, error) {
	d := wire.NewDec(b, 10)
	r := CoSignResult{Index: d.U64(), Have: d.U8(), Need: d.U8()}
	if err := d.Done(); err != nil {
		return CoSignResult{}, err
	}
	switch {
	case r.Have > teamlog.MaxSigs || r.Need > teamlog.MaxSigs:
		return CoSignResult{}, wire.ErrTooLong
	case r.Index == 0 && r.Have >= r.Need:
		return CoSignResult{}, errors.New("proto: co-sign result: pending with the signatures it needs")
	}
	return r, nil
}

// ListItems asks for the current versions of the items in the caller's
// scopes whose id is above After, in ascending id order.
type ListItems struct{ After [16]byte }

func (r ListItems) Marshal() []byte { var e wire.Enc; e.Fixed(r.After[:]); return e.Out() }

func UnmarshalListItems(b []byte) (ListItems, error) {
	d := wire.NewDec(b, 16)
	var r ListItems
	copy(r.After[:], d.Fixed(16))
	return r, d.Done()
}

// ItemInfo is the public metadata of an item's current version: what the
// server sees anyway (spec §13: ids, tiers and scopes; names and contents
// stay encrypted). BornK is the K of the version's epoch 0, the policy k
// when it was written: 1 means every admin of that time held a_v, and a
// later re-share does not take that away (known limitations §57). 0 means
// unknown (the server could not read it), never "safe". It is the server's
// claim: the client does not verify it. Decoy marks a decoy item (P6-13):
// the server lists a decoy only to the admins of its scope, always with
// Decoy set; anyone else never receives the item at all.
type ItemInfo struct {
	ItemID [16]byte
	Scope  string
	V      uint64
	Tier   uint8
	Author [32]byte
	BornK  uint8
	Decoy  bool
}

// ItemList is the ListItems response; More means items above the last one
// remain.
type ItemList struct {
	Items []ItemInfo
	More  bool
}

func (r ItemList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Items)))
	for _, it := range r.Items {
		e.Fixed(it.ItemID[:])
		e.String(it.Scope)
		e.U64(it.V)
		e.U8(it.Tier)
		e.Fixed(it.Author[:])
		e.U8(it.BornK)
		e.U8(boolByte(it.Decoy))
	}
	if r.More {
		e.U8(1)
	} else {
		e.U8(0)
	}
	return e.Out()
}

func UnmarshalItemList(b []byte) (ItemList, error) {
	d := wire.NewDec(b, MaxFrame)
	n := d.U32()
	if n > MaxItemList {
		return ItemList{}, wire.ErrTooLong
	}
	var r ItemList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var it ItemInfo
		copy(it.ItemID[:], d.Fixed(16))
		it.Scope = d.String(MaxScope)
		it.V = d.U64()
		it.Tier = d.U8()
		copy(it.Author[:], d.Fixed(32))
		it.BornK = d.U8()
		it.Decoy = readBool(d, "item decoy flag")
		r.Items = append(r.Items, it)
	}
	switch d.U8() {
	case 0:
	case 1:
		r.More = true
	default:
		d.Fail(wire.ErrTrailing)
	}
	return r, d.Done()
}
