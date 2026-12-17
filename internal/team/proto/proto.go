// Package proto is the team client–server protocol: frame types and the
// wire-encoded request and response bodies carried in transport frames
// (spec §10.3).
//
// Every body is hostile input on both sides. Each request type has a size
// cap (MaxBody) that the server checks before decoding, every decoder is
// strict (bounded lengths and counts, no trailing bytes), and decoding
// never verifies anything: signatures and rules are the caller's job.
//
// Frame type 0 is the transport's bind and is never a request. A response
// to request type T has type Resp(T); a refusal has type TypeError and an
// Error body.
package proto

import (
	"bytes"
	"errors"
	"fmt"

	"coffer/internal/team/chain"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Request frame types.
const (
	TypeBootstrap    uint16 = 1
	TypeAppendLog    uint16 = 2
	TypeGetLog       uint16 = 3
	TypeGetHead      uint16 = 4
	TypeGetProofs    uint16 = 5
	TypeSync         uint16 = 6
	TypePutVersion   uint16 = 7
	TypeGetVersion   uint16 = 8
	TypePostRequest  uint16 = 9
	TypePostApproval uint16 = 10
	TypeRevoke       uint16 = 11
	TypeFetchW       uint16 = 12
	TypePostAudit    uint16 = 13
	TypeInvite       uint16 = 14
	TypeJoinRequest  uint16 = 15
	TypeCoSign       uint16 = 16
	TypeKnockKey     uint16 = 17
	TypeMailAck      uint16 = 18
	TypeAlarm        uint16 = 19
	// Pending log entries (R1, spec §9.1): an admin proposes a partially
	// signed entry, other admins list it, and a second admin co-signs it;
	// the server appends it once teamlog.Apply accepts it.
	TypePropose     uint16 = 20
	TypePending     uint16 = 21
	TypeCoSignEntry uint16 = 22
	// TypeListItems lists the current versions in the caller's scopes.
	TypeListItems uint16 = 23
	// TypeInviteCancel deletes an invite and its knock key (R37).
	TypeInviteCancel uint16 = 24
	// TypeGetShare fetches the caller's own share record of a version
	// (body: GetVersion; response: MyShare).
	TypeGetShare uint16 = 25
	// TypeGetGrant fetches a grant, pending or complete (body: GrantID;
	// response: GrantView).
	TypeGetGrant uint16 = 26
	// TypePendingGrants lists the pending grants of the scopes the caller
	// administers (empty body; response: PendingGrantList).
	TypePendingGrants uint16 = 27
	// Re-share jobs (P2-6, P2-14). TypeReshareJobs lists the caller's jobs
	// (empty body; response: JobList). TypePostSubShares posts the
	// caller's signed sub-shares of one job (SubShareList). TypeGetSubShares
	// fetches the frozen senders' sub-shares addressed to the caller
	// (GetSubShares; response: SubShareList). TypePostShare posts the
	// caller's derived share record (Blob of a signed items.ShareRecord).
	TypeReshareJobs   uint16 = 28
	TypePostSubShares uint16 = 29
	TypeGetSubShares  uint16 = 30
	TypePostShare     uint16 = 31

	// Groups (plan 3). TypeGroupGrants lists the ids of the complete grants
	// to the caller's groups (GroupGrantsReq; response: GroupGrantList).
	// TypeGetGroupKey fetches a group's key and the caller's wrap of it
	// (GroupKeyReq; response: GroupKeyView). TypeGroupJobs lists the
	// caller's key and wrap jobs (empty body; response: GroupJobList).
	// TypePutGroupKey posts a signed groupkey.Key (Blob), TypePutGroupWraps
	// a batch of signed wraps (WrapList), TypePutRewraps one grant's signed
	// re-wraps (RewrapList).
	TypeGroupGrants   uint16 = 32
	TypeGetGroupKey   uint16 = 33
	TypeGroupJobs     uint16 = 34
	TypePutGroupKey   uint16 = 35
	TypePutGroupWraps uint16 = 36
	TypePutRewraps    uint16 = 37

	// TypeChainProofs asks for proofs about a shard's chain (P6-3):
	// consistency between two sizes, and records with their inclusion
	// proofs (ChainProofsReq; response: ChainProofs).
	TypeChainProofs uint16 = 38

	// Settings held by the server (P6-14, setting.go). TypePostSetting posts
	// an admin's signed Setting (Blob; response: SettingResult);
	// TypeSettings lists the settings of a kind (SettingsReq; response:
	// SettingList). Type 39 is Task 11's.
	TypePostSetting uint16 = 41
	TypeSettings    uint16 = 42

	// TypeDeny tells the server an admin denied an access request (P6-11):
	// a Blob of a signed items.Deny (empty response). The server records
	// it and counts it for the after-denial rule; the requester is never
	// told, and the request stays for the other admins.
	TypeDeny uint16 = 40

	// TypeReportBad sends a member's report of a group key wrap or a
	// grant's re-wraps that did not open for it (P6-15, report.go): a Blob
	// of a signed BadReport (empty response). The server records it and
	// alerts the scope's admins; it changes no access.
	TypeReportBad uint16 = 43

	// TypeError is the type of every refusal (body: Error).
	TypeError uint16 = 0xffff
	respBit   uint16 = 0x8000
)

// Resp is the response frame type of request type t.
func Resp(t uint16) uint16 { return t | respBit }

// MaxFrame mirrors transport.MaxFrame (this package links no network
// code).
const MaxFrame = 1 << 20

// Caps on bodies and batches.
const (
	// MaxLogEntry is the largest log entry the server appends, so that one
	// entry always fits a GetLog response frame.
	MaxLogEntry = MaxFrame - 1024
	// MaxLogBatch is the most entries one GetLog request may ask for.
	MaxLogBatch = 256
	// MaxProofIndices is the most inclusion proofs one GetProofs asks for.
	MaxProofIndices = 64
	// MaxHandovers is the most handover heads one Sync response carries.
	MaxHandovers = 64
	// MaxMail is the most mailbox items one Sync response carries.
	MaxMail = 128
	// MaxMailBody caps one mailbox item.
	MaxMailBody = 16 << 10
	// MaxWitnessSigs caps the witness signatures of an encoded head.
	MaxWitnessSigs = 32
	// MaxW caps the W part of a version (GCM of a 32-byte key).
	MaxW = 256
	// MaxSealed caps a sealed W or knock key (X-Wing ciphertext, nonce, tag
	// and a short payload).
	MaxSealed = 2048
	// MaxName caps a joiner's name.
	MaxName = 128
	// MaxAuditEvent caps a signed audit event.
	MaxAuditEvent = 4 << 10
	// MaxBodyPostRequest, MaxBodyPostApproval and MaxBodyCoSignSig cap the
	// signed object inside those requests' Blob (Reasoned for requests and
	// approvals, whose reason envelopes have their own cap,
	// items.MaxEnvelopesSize).
	MaxBodyPostRequest  = 4<<10 - 4
	MaxBodyPostApproval = 8<<10 - 4
	MaxBodyCoSignSig    = maxSig
	// MaxBodyAlarm caps the signed alarm inside an Alarm request's Blob.
	MaxBodyAlarm = 4<<10 - 4
	// MaxBodyDeny caps the signed deny inside a Deny request's Blob.
	MaxBodyDeny = 1 << 10
	maxMsg      = 256
	// maxSig caps a wire.Signed head signature: the largest head
	// (teamlog.MaxTreeHead) and the signature's own fields, generously.
	maxSig = 1024 + teamlog.MaxTreeHead
)

// maxBody is the cap of each request body; a type not in it is unknown.
var maxBody = map[uint16]int{
	TypeBootstrap:     32,
	TypeAppendLog:     MaxFrame,
	TypeGetLog:        16,
	TypeGetHead:       0,
	TypeGetProofs:     8 + 8 + 4 + MaxProofIndices*8,
	TypeSync:          16,
	TypePutVersion:    MaxFrame,
	TypeGetVersion:    16 + 8,
	TypePostRequest:   4 + MaxBodyPostRequest + items.MaxEnvelopesSize,
	TypePostApproval:  4 + MaxBodyPostApproval + items.MaxEnvelopesSize,
	TypeRevoke:        16,
	TypeFetchW:        16,
	TypePostAudit:     4 + MaxAuditEvent,
	TypeInvite:        4 + MaxInviteApproval + 4 + InviteKnockSize,
	TypeJoinRequest:   32 + 4 + 2048 + 4 + MaxName + 4 + 64,
	TypeCoSign:        4 + maxSig,
	TypeKnockKey:      0,
	TypeMailAck:       8,
	TypeAlarm:         4 + MaxBodyAlarm,
	TypePropose:       4 + MaxPendingEntry,
	TypePending:       0,
	TypeCoSignEntry:   32 + 4 + 64,
	TypeListItems:     16,
	TypeInviteCancel:  MaxInviteApproval,
	TypeGetShare:      16 + 8,
	TypeGetGrant:      16,
	TypePendingGrants: 0,
	TypeReshareJobs:   0,
	TypePostSubShares: maxSubShareList,
	TypeGetSubShares:  getSubSharesSize,
	TypePostShare:     4 + items.MaxSignedShare,
	TypeGroupGrants:   groupGrantsReqSize,
	TypeGetGroupKey:   groupKeyReqSize,
	TypeGroupJobs:     0,
	TypePutGroupKey:   4 + groupkey.MaxSignedKey,
	TypePutGroupWraps: maxWrapList,
	TypePutRewraps:    maxRewrapList,
	TypeChainProofs:   chainProofsReqSize,
	TypePostSetting:   4 + MaxBodySetting,
	TypeSettings:      settingsReqSize,
	TypeDeny:          4 + MaxBodyDeny,
	TypeReportBad:     4 + MaxBodyBadReport,
	TypeRotateList:    rotateListReqSize,
	TypeChainRecords:  chainRecordsReqSize,
}

// MaxBody returns the size cap of request type t, and false for a type that
// is not a request.
func MaxBody(t uint16) (int, bool) {
	n, ok := maxBody[t]
	return n, ok
}

// Error codes. The retryable ones mean "the state moved; rebuild and try
// again".
const (
	CodeMalformed       uint16 = 1
	CodeRefused         uint16 = 2 // a rule refused it
	CodeNotFound        uint16 = 3
	CodeConflict        uint16 = 4 // retryable: the current version moved (compare-and-swap lost)
	CodeAdminSetChanged uint16 = 5 // retryable: the scope's admin set changed (N10)
	CodeHeadPending     uint16 = 6 // retryable: wait for the next co-signed head
	CodeNoGrant         uint16 = 7
	CodeExpired         uint16 = 8
	CodeRevoked         uint16 = 9
	CodeExhausted       uint16 = 10
	CodeFull            uint16 = 11
	CodeInternal        uint16 = 12
	CodeSelfApproval    uint16 = 13
	CodeStale           uint16 = 14 // retryable: the head candidate changed
	CodeNotAdmin        uint16 = 15
	CodeCeiling         uint16 = 16
	CodeReason          uint16 = 17
	CodeNotMember       uint16 = 18
	CodeNotImplemented  uint16 = 19
	CodeUnavailable     uint16 = 20 // retryable: the server could not complete it now
	CodeEntryStale      uint16 = 21 // the log moved since the entry was built: rebuild and propose it again
	CodeSameSigner      uint16 = 22 // the proposer cannot also co-sign its own entry
	CodeSuperseded      uint16 = 23 // the grant's version is no longer the item's current version (R41)
	CodeStuck           uint16 = 24 // the (scope, tier) has too few admins to approve (P2-7)
	CodePendingGrant    uint16 = 25 // the grant has fewer approvals than it needs yet
	CodeEpochChanged    uint16 = 26 // retryable: the share epoch moved; rebuild the approval on the current one
	CodeReshareFirst    uint16 = 27 // a current version's share epoch would lose its holders: re-share first (P2-9)
	CodeGroupKeyPending uint16 = 28 // the group's key is not complete yet (P3-4)
	CodeGroupChanged    uint16 = 29 // retryable: the group's membership or re-key count moved (P3-6)
)

// Error is the one refusal type.
type Error struct {
	Code uint16
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("server refused (%d): %s", e.Code, e.Msg) }

// Retryable reports whether the client should rebuild its request against
// fresh state and try again.
func (e *Error) Retryable() bool {
	switch e.Code {
	case CodeConflict, CodeAdminSetChanged, CodeHeadPending, CodeStale, CodeUnavailable, CodeEntryStale, CodeEpochChanged, CodeGroupChanged:
		return true
	}
	return false
}

func (e Error) Marshal() []byte {
	var w wire.Enc
	w.U16(e.Code)
	msg := e.Msg
	if len(msg) > maxMsg {
		msg = msg[:maxMsg]
	}
	w.String(msg)
	return w.Out()
}

func UnmarshalError(b []byte) (*Error, error) {
	d := wire.NewDec(b, 2+4+maxMsg)
	e := &Error{Code: d.U16(), Msg: d.String(maxMsg)}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return e, nil
}

// Errf builds an Error.
func Errf(code uint16, format string, a ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// ---- requests ----

// Bootstrap presents the bootstrap token (before genesis only).
type Bootstrap struct{ Token [32]byte }

func (r Bootstrap) Marshal() []byte { return r.Token[:] }

func UnmarshalBootstrap(b []byte) (Bootstrap, error) {
	var r Bootstrap
	d := wire.NewDec(b, 32)
	copy(r.Token[:], d.Fixed(32))
	return r, d.Done()
}

// AppendLog submits a fully signed log entry (teamlog.Entry.Marshal).
type AppendLog struct{ Entry []byte }

func (r AppendLog) Marshal() []byte { return r.Entry }

func UnmarshalAppendLog(b []byte) (AppendLog, error) {
	if len(b) == 0 || len(b) > MaxLogEntry {
		return AppendLog{}, wire.ErrTooLong
	}
	return AppendLog{Entry: b}, nil
}

// Index is the AppendLog response (the entry's position) and the PutVersion
// and PostAudit response (the chain index of the action's record, P6-6).
type Index struct{ Index uint64 }

func (r Index) Marshal() []byte { var e wire.Enc; e.U64(r.Index); return e.Out() }

func UnmarshalIndex(b []byte) (Index, error) {
	d := wire.NewDec(b, 8)
	r := Index{Index: d.U64()}
	return r, d.Done()
}

// GetLog asks for entries [From, To).
type GetLog struct{ From, To uint64 }

func (r GetLog) Marshal() []byte { var e wire.Enc; e.U64(r.From); e.U64(r.To); return e.Out() }

func UnmarshalGetLog(b []byte) (GetLog, error) {
	d := wire.NewDec(b, 16)
	r := GetLog{From: d.U64(), To: d.U64()}
	return r, d.Done()
}

// LogEntries is the GetLog response: entries From, From+1, … exactly as
// stored (N5: a client computes leaves from these bytes). It may hold fewer
// than asked (the frame budget), but at least one when any was asked.
type LogEntries struct{ Entries [][]byte }

func (r LogEntries) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Entries)))
	for _, x := range r.Entries {
		e.Bytes(x)
	}
	return e.Out()
}

func UnmarshalLogEntries(b []byte) (LogEntries, error) {
	d := wire.NewDec(b, MaxFrame)
	n := d.U32()
	if n > MaxLogBatch {
		return LogEntries{}, wire.ErrTooLong
	}
	var r LogEntries
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		x := d.Bytes(MaxLogEntry)
		if x == nil {
			break
		}
		r.Entries = append(r.Entries, x)
	}
	return r, d.Done()
}

// Heads is the GetHead response: the newest published (quorum co-signed)
// head, and the candidate the server asks witnesses to co-sign.
type Heads struct {
	Published *teamlog.CoSigned
	Candidate *teamlog.CoSigned
}

func (r Heads) Marshal() []byte {
	var e wire.Enc
	putOptHead(&e, r.Published)
	putOptHead(&e, r.Candidate)
	return e.Out()
}

func UnmarshalHeads(b []byte) (Heads, error) {
	d := wire.NewDec(b, MaxFrame)
	r := Heads{Published: getOptHead(d), Candidate: getOptHead(d)}
	return r, d.Done()
}

// GetProofs asks for inclusion proofs of Indices in the tree of size Size,
// and (if OldSize > 0) a consistency proof from OldSize to Size.
type GetProofs struct {
	Size, OldSize uint64
	Indices       []uint64
}

func (r GetProofs) Marshal() []byte {
	var e wire.Enc
	e.U64(r.Size)
	e.U64(r.OldSize)
	e.U32(uint32(len(r.Indices)))
	for _, i := range r.Indices {
		e.U64(i)
	}
	return e.Out()
}

func UnmarshalGetProofs(b []byte) (GetProofs, error) {
	d := wire.NewDec(b, maxBody[TypeGetProofs])
	r := GetProofs{Size: d.U64(), OldSize: d.U64()}
	n := d.U32()
	if n > MaxProofIndices {
		return GetProofs{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		r.Indices = append(r.Indices, d.U64())
	}
	return r, d.Done()
}

// Proofs is the GetProofs response.
type Proofs struct {
	Inclusion   [][][32]byte // one per index, in order
	Consistency [][32]byte
}

func putPath(e *wire.Enc, p [][32]byte) {
	e.U16(uint16(len(p)))
	for _, h := range p {
		e.Fixed(h[:])
	}
}

func getPath(d *wire.Dec) [][32]byte {
	n := d.U16()
	if n > 64 {
		d.Fail(wire.ErrTooLong)
		return nil
	}
	p := make([][32]byte, 0, n)
	for i := uint16(0); i < n && d.Err() == nil; i++ {
		var h [32]byte
		copy(h[:], d.Fixed(32))
		p = append(p, h)
	}
	return p
}

func (r Proofs) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Inclusion)))
	for _, p := range r.Inclusion {
		putPath(&e, p)
	}
	putPath(&e, r.Consistency)
	return e.Out()
}

func UnmarshalProofs(b []byte) (Proofs, error) {
	d := wire.NewDec(b, MaxFrame)
	n := d.U32()
	if n > MaxProofIndices {
		return Proofs{}, wire.ErrTooLong
	}
	var r Proofs
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		r.Inclusion = append(r.Inclusion, getPath(d))
	}
	r.Consistency = getPath(d)
	return r, d.Done()
}

// Sync asks what changed since the client's last head (its size) and its
// mailbox cursor.
type Sync struct{ SinceSize, Cursor uint64 }

func (r Sync) Marshal() []byte { var e wire.Enc; e.U64(r.SinceSize); e.U64(r.Cursor); return e.Out() }

func UnmarshalSync(b []byte) (Sync, error) {
	d := wire.NewDec(b, 16)
	r := Sync{SinceSize: d.U64(), Cursor: d.U64()}
	return r, d.Done()
}

// Mail kinds.
const (
	MailRequest uint8 = 1 // a signed items.Request
	// 2 was MailApproval (one signed approval); it is retired and stays
	// reserved: a grant's approvals are fetched with GetGrant (P2-11).
	MailKnockKey uint8 = 3 // a KnockKeyResp: the key sealed to the member
	MailJoin     uint8 = 4 // a Join: a newcomer's join request
	MailRevoked  uint8 = 5 // a grant id (16 bytes)
	MailAlarm    uint8 = 6 // a witness's signed Alarm (wire.Signed, DomainAlarm)
	MailGrant    uint8 = 7 // a grant id (16 bytes): the grant is complete; fetch it with GetGrant
	// 8 is MailAlert (alert.go).
)

// CriticalMail reports whether mail of this kind is never refused for a
// non-critical reason at the mailbox cap: knock keys, revocation notices,
// join requests (R27), witness alarms and server alerts.
// Delivering one to a full mailbox evicts the oldest non-critical item,
// except an alert (MailAlert), which evicts only the oldest alert from
// the same node and is otherwise not delivered (F7).
func CriticalMail(kind uint8) bool {
	return kind == MailKnockKey || kind == MailRevoked || kind == MailJoin || kind == MailAlarm || kind == MailAlert
}

// Mail is one mailbox item.
type Mail struct {
	Seq  uint64
	Kind uint8
	Body []byte
}

// SyncResp is the Sync response. Handovers are the handover heads (R20)
// whose Size is above SinceSize, oldest first. Next is the cursor for the
// next Sync; More means the mailbox has more after Next.
type SyncResp struct {
	LogSize   uint64
	Head      *teamlog.CoSigned
	Handovers []teamlog.CoSigned
	Mail      []Mail
	Next      uint64
	More      bool
}

func (r SyncResp) Marshal() []byte {
	var e wire.Enc
	e.U64(r.LogSize)
	putOptHead(&e, r.Head)
	e.U16(uint16(len(r.Handovers)))
	for i := range r.Handovers {
		e.Bytes(MarshalCoSigned(r.Handovers[i]))
	}
	e.U16(uint16(len(r.Mail)))
	for _, m := range r.Mail {
		e.U64(m.Seq)
		e.U8(m.Kind)
		e.Bytes(m.Body)
	}
	e.U64(r.Next)
	if r.More {
		e.U8(1)
	} else {
		e.U8(0)
	}
	return e.Out()
}

func UnmarshalSyncResp(b []byte) (SyncResp, error) {
	d := wire.NewDec(b, MaxFrame)
	r := SyncResp{LogSize: d.U64(), Head: getOptHead(d)}
	n := d.U16()
	if n > MaxHandovers {
		return SyncResp{}, wire.ErrTooLong
	}
	for i := uint16(0); i < n && d.Err() == nil; i++ {
		ch, err := UnmarshalCoSigned(d.Bytes(MaxCoSigned))
		if err != nil {
			d.Fail(err)
			break
		}
		r.Handovers = append(r.Handovers, ch)
	}
	m := d.U16()
	if m > MaxMail {
		return SyncResp{}, wire.ErrTooLong
	}
	for i := uint16(0); i < m && d.Err() == nil; i++ {
		r.Mail = append(r.Mail, Mail{Seq: d.U64(), Kind: d.U8(), Body: d.Bytes(MaxMailBody)})
	}
	r.Next = d.U64()
	switch d.U8() {
	case 0:
	case 1:
		r.More = true
	default:
		d.Fail(wire.ErrTrailing)
	}
	return r, d.Done()
}

// PutVersion uploads a new version: the author's signed version body, its
// epoch-0 share def (items.ShareDef) and author-signed share records (at
// most items.MaxShares), W (checked against the body's WSum), and for a
// non-admin editor the id of the use+edit grant it edits under (zero:
// none; the server loads that grant's stored approvals).
type PutVersion struct {
	Version   []byte // wire.Signed
	Def       []byte // items.ShareDef
	Shares    [][]byte
	W         []byte
	EditGrant [16]byte
}

func (r PutVersion) Marshal() []byte {
	var e wire.Enc
	e.Bytes(r.Version)
	e.Bytes(r.Def)
	e.U32(uint32(len(r.Shares)))
	for _, s := range r.Shares {
		e.Bytes(s)
	}
	e.Bytes(r.W)
	e.Fixed(r.EditGrant[:])
	return e.Out()
}

// ErrItemTooLarge: a PutVersion whose signed version is over
// items.MaxSignedVersion (R26).
var ErrItemTooLarge = errors.New("proto: item too large (the signed version is over items.MaxSignedVersion)")

func UnmarshalPutVersion(b []byte) (PutVersion, error) {
	d := wire.NewDec(b, MaxFrame)
	r := PutVersion{Version: d.Bytes(MaxFrame)}
	if len(r.Version) > items.MaxSignedVersion {
		return PutVersion{}, ErrItemTooLarge
	}
	r.Def = d.Bytes(items.MaxShareDef)
	n := d.U32()
	if n > items.MaxShares {
		return PutVersion{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		r.Shares = append(r.Shares, d.Bytes(items.MaxSignedShare))
	}
	r.W = d.Bytes(MaxW)
	copy(r.EditGrant[:], d.Fixed(16))
	return r, d.Done()
}

// MyShare is the response to GetShare: the caller's share record (a
// wire.Signed items.ShareRecord) of the version's current complete epoch,
// with that epoch's def (items.ShareDef).
type MyShare struct {
	Epoch uint32
	Def   []byte
	Share []byte
}

func (r MyShare) Marshal() []byte {
	var e wire.Enc
	e.U32(r.Epoch)
	e.Bytes(r.Def)
	e.Bytes(r.Share)
	return e.Out()
}

// UnmarshalMyShare strictly decodes a MyShare: a non-empty def and record
// within items.MaxShareDef and items.MaxSignedShare.
func UnmarshalMyShare(b []byte) (MyShare, error) {
	d := wire.NewDec(b, 4+4+items.MaxShareDef+4+items.MaxSignedShare)
	r := MyShare{Epoch: d.U32(), Def: d.Bytes(items.MaxShareDef), Share: d.Bytes(items.MaxSignedShare)}
	if err := d.Done(); err != nil {
		return MyShare{}, err
	}
	if len(r.Def) == 0 || len(r.Share) == 0 {
		return MyShare{}, wire.ErrTruncated
	}
	return r, nil
}

// MailAck deletes the caller's mailbox items below UpTo (R27).
type MailAck struct{ UpTo uint64 }

func (r MailAck) Marshal() []byte { var e wire.Enc; e.U64(r.UpTo); return e.Out() }

func UnmarshalMailAck(b []byte) (MailAck, error) {
	d := wire.NewDec(b, 8)
	r := MailAck{UpTo: d.U64()}
	return r, d.Done()
}

// GetVersion asks for version V of an item (0: the current one).
type GetVersion struct {
	ItemID [16]byte
	V      uint64
}

func (r GetVersion) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.ItemID[:])
	e.U64(r.V)
	return e.Out()
}

func UnmarshalGetVersion(b []byte) (GetVersion, error) {
	d := wire.NewDec(b, 24)
	var r GetVersion
	copy(r.ItemID[:], d.Fixed(16))
	r.V = d.U64()
	return r, d.Done()
}

// VersionResp is the GetVersion response: the signed version and the chain
// index of its KindVersion record (P6-6), a receipt the client checks
// once a head covers it.
type VersionResp struct {
	Signed []byte
	Chain  uint64
}

// Marshal is Bytes(signed) ‖ U64 chain.
func (r VersionResp) Marshal() []byte {
	var e wire.Enc
	e.Bytes(r.Signed)
	e.U64(r.Chain)
	return e.Out()
}

// UnmarshalVersionResp strictly decodes a VersionResp: a non-empty signed
// version of at most items.MaxSignedVersion bytes, then the index.
func UnmarshalVersionResp(b []byte) (VersionResp, error) {
	d := wire.NewDec(b, 4+items.MaxSignedVersion+8)
	r := VersionResp{Signed: d.Bytes(items.MaxSignedVersion), Chain: d.U64()}
	if err := d.Done(); err != nil {
		return VersionResp{}, err
	}
	if len(r.Signed) == 0 {
		return VersionResp{}, wire.ErrTruncated
	}
	return r, nil
}

// Blob is a response carrying one signed object, or a request carrying one
// (PostRequest, PostApproval, PostAudit, CoSign).
type Blob struct{ Data []byte }

func (r Blob) Marshal() []byte { var e wire.Enc; e.Bytes(r.Data); return e.Out() }

// UnmarshalBlob decodes a Blob of at most max data bytes.
func UnmarshalBlob(b []byte, max int) (Blob, error) {
	d := wire.NewDec(b, 4+max)
	r := Blob{Data: d.Bytes(max)}
	if err := d.Done(); err != nil {
		return Blob{}, err
	}
	if len(r.Data) == 0 {
		return Blob{}, wire.ErrTruncated
	}
	return r, nil
}

// Reasoned is a signed request or approval with the envelopes of its
// reason key (items.Envelope; ruling R40a). It is the body of PostRequest
// and PostApproval, with every recipient's envelope, and of a MailRequest
// and a GrantView's request and approvals, with only the receiving
// member's envelope. The
// envelopes are outside the signature: a changed envelope can only make
// the reason unreadable (items/reason.go).
type Reasoned struct {
	Signed    []byte
	Envelopes []items.Envelope
}

func (r Reasoned) Marshal() []byte {
	var e wire.Enc
	e.Bytes(r.Signed)
	items.EncodeEnvelopes(&e, r.Envelopes)
	return e.Out()
}

// UnmarshalReasoned decodes a Reasoned of at most maxSigned signed bytes
// and maxEnvelopes envelopes (items.DecodeEnvelopes checks their size and
// unique recipients).
func UnmarshalReasoned(b []byte, maxSigned, maxEnvelopes int) (Reasoned, error) {
	d := wire.NewDec(b, 4+maxSigned+items.MaxEnvelopesSize)
	r := Reasoned{Signed: d.Bytes(maxSigned)}
	r.Envelopes = items.DecodeEnvelopes(d, maxEnvelopes)
	if err := d.Done(); err != nil {
		return Reasoned{}, err
	}
	if len(r.Signed) == 0 {
		return Reasoned{}, wire.ErrTruncated
	}
	return r, nil
}

// GrantID is the body of Revoke and FetchW.
type GrantID struct{ ID [16]byte }

func (r GrantID) Marshal() []byte { return r.ID[:] }

func UnmarshalGrantID(b []byte) (GrantID, error) {
	var r GrantID
	d := wire.NewDec(b, 16)
	copy(r.ID[:], d.Fixed(16))
	return r, d.Done()
}

// Sealed is the FetchW and KnockKey response: a secret sealed to the
// caller's encryption key (identity.SealTo with InfoW or InfoKnock). For
// FetchW, N is the version; for KnockKey, the key's creation time.
type Sealed struct {
	N      uint64
	Sealed []byte
}

func (r Sealed) Marshal() []byte { var e wire.Enc; e.U64(r.N); e.Bytes(r.Sealed); return e.Out() }

func UnmarshalSealed(b []byte) (Sealed, error) {
	d := wire.NewDec(b, 8+4+MaxSealed)
	r := Sealed{N: d.U64(), Sealed: d.Bytes(MaxSealed)}
	return r, d.Done()
}

// SealTo info strings.
const (
	InfoW     = "coffer team W release"
	InfoKnock = "coffer team knock key"
)

// DomainAudit is the signature domain of member audit events (PostAudit).
const DomainAudit = "team/audit"

// DomainInvite is the signature domain of an InviteApproval.
const DomainInvite = "team/invite"

// MaxInviteApproval caps a signed InviteApproval.
const MaxInviteApproval = 1 << 10

// InviteApproval is the inviting admin's signed approval of one invite
// token (spec §9.2): the team, the token's SHA-256, its expiry (Unix
// seconds) and the scope the newcomer is invited to ("" for none named).
// The server registers the token only under it and hands it, unchanged,
// to the admins with the join request, so they see who invited the
// newcomer, and to which scope, from a signed object.
type InviteApproval struct {
	TeamID    [16]byte
	TokenHash [32]byte
	NotAfter  int64
	Scope     string
}

func (r InviteApproval) Marshal() []byte {
	var e wire.Enc
	e.U8(1)
	e.Fixed(r.TeamID[:])
	e.Fixed(r.TokenHash[:])
	e.U64(uint64(r.NotAfter))
	e.String(r.Scope)
	return e.Out()
}

func UnmarshalInviteApproval(b []byte) (InviteApproval, error) {
	var r InviteApproval
	d := wire.NewDec(b, MaxInviteApproval)
	if d.U8() != 1 {
		d.Fail(wire.ErrTrailing)
	}
	copy(r.TeamID[:], d.Fixed(16))
	copy(r.TokenHash[:], d.Fixed(32))
	r.NotAfter = int64(d.U64())
	r.Scope = d.String(MaxName)
	return r, d.Done()
}

// DomainInviteCancel is the signature domain of an InviteCancel.
const DomainInviteCancel = "team/invite-cancel"

// InviteCancel is an admin's signed request (a wire.Signed,
// DomainInviteCancel, by the session's key; the TypeInviteCancel body) to
// delete the invite of this token hash, with its knock key: unused, or
// used but not yet admitted.
type InviteCancel struct {
	TeamID    [16]byte
	TokenHash [32]byte
}

func (r InviteCancel) Marshal() []byte {
	var e wire.Enc
	e.U8(1)
	e.Fixed(r.TeamID[:])
	e.Fixed(r.TokenHash[:])
	return e.Out()
}

func UnmarshalInviteCancel(b []byte) (InviteCancel, error) {
	var r InviteCancel
	d := wire.NewDec(b, MaxInviteApproval)
	if d.U8() != 1 {
		d.Fail(wire.ErrTrailing)
	}
	copy(r.TeamID[:], d.Fixed(16))
	copy(r.TokenHash[:], d.Fixed(32))
	return r, d.Done()
}

// InviteKnockSize is the size of an invite's own knock key.
const InviteKnockSize = 32

// Invite registers a one-time invite token (team admins): the signed
// InviteApproval (a wire.Signed, DomainInvite, by the session's key) and
// the invite's own knock key, which the server accepts at the knock for
// the invite's life and, once the token is used, until the newcomer has
// had time to be admitted (carry-forward N13). The invite code carries
// this key, never the team's.
type Invite struct {
	Approval []byte
	Knock    []byte
}

func (r Invite) Marshal() []byte {
	var e wire.Enc
	e.Bytes(r.Approval)
	e.Bytes(r.Knock)
	return e.Out()
}

func UnmarshalInvite(b []byte) (Invite, error) {
	var r Invite
	d := wire.NewDec(b, maxBody[TypeInvite])
	r.Approval = d.Bytes(MaxInviteApproval)
	r.Knock = d.Bytes(InviteKnockSize)
	if err := d.Done(); err != nil {
		return Invite{}, err
	}
	if len(r.Knock) != InviteKnockSize {
		return Invite{}, wire.ErrTruncated
	}
	return r, nil
}

// JoinRequest is a newcomer's request (restricted session): the invite
// token, its public identity (whose signing key must be the TLS key) and
// its name.
type JoinRequest struct {
	Token  [32]byte
	Public []byte // identity.Public.Marshal
	Name   string
	Sig    []byte // the newcomer's signature of its JoinClaim (DomainJoin)
}

// DomainJoin is the signature domain of a newcomer's JoinClaim.
const DomainJoin = "team/join"

// JoinClaim is what a newcomer signs with its identity key: this team,
// the invite it answers (its token's SHA-256), its identity and its name.
// It binds the join request to one invite approval: the admins check the
// signature against the approval's token hash, so a server cannot attach
// another invite's approval to the request.
type JoinClaim struct {
	TeamID    [16]byte
	TokenHash [32]byte
	Public    []byte
	Name      string
}

func (c JoinClaim) Marshal() []byte {
	var e wire.Enc
	e.U8(1)
	e.Fixed(c.TeamID[:])
	e.Fixed(c.TokenHash[:])
	e.Bytes(c.Public)
	e.String(c.Name)
	return e.Out()
}

func (r JoinRequest) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.Token[:])
	e.Bytes(r.Public)
	e.String(r.Name)
	e.Bytes(r.Sig)
	return e.Out()
}

func UnmarshalJoinRequest(b []byte) (JoinRequest, error) {
	var r JoinRequest
	d := wire.NewDec(b, maxBody[TypeJoinRequest])
	copy(r.Token[:], d.Fixed(32))
	r.Public = d.Bytes(2048)
	r.Name = d.String(MaxName)
	r.Sig = d.Bytes(64)
	if err := d.Done(); err != nil {
		return JoinRequest{}, err
	}
	if !ValidName(r.Name) || len(r.Sig) != 64 {
		return JoinRequest{}, wire.ErrTruncated
	}
	return r, nil
}

// ValidName: 1 to MaxName bytes that the team log accepts as a name
// (teamlog.ValidText: valid UTF-8, no Cc, Cf, Zl or Zp characters, no
// leading or trailing space; final review m-4), so a join name an
// admission would refuse never reaches an admin's inbox.
func ValidName(s string) bool {
	return len(s) <= MaxName && teamlog.ValidText(s)
}

// Join is the mailbox body of a join request delivered to team admins.
type Join struct {
	Public []byte
	Name   string
	Time   int64
	Invite []byte // the inviting admin's signed InviteApproval
	Sig    []byte // the newcomer's JoinClaim signature (JoinRequest.Sig)
}

func (r Join) Marshal() []byte {
	var e wire.Enc
	e.Bytes(r.Public)
	e.String(r.Name)
	e.U64(uint64(r.Time))
	e.Bytes(r.Invite)
	e.Bytes(r.Sig)
	return e.Out()
}

func UnmarshalJoin(b []byte) (Join, error) {
	d := wire.NewDec(b, MaxMailBody)
	r := Join{Public: d.Bytes(2048), Name: d.String(MaxName), Time: int64(d.U64()), Invite: d.Bytes(MaxInviteApproval), Sig: d.Bytes(64)}
	return r, d.Done()
}

// Published is the CoSign response: whether the head reached its quorum
// and was published.
type Published struct{ Published bool }

func (r Published) Marshal() []byte {
	if r.Published {
		return []byte{1}
	}
	return []byte{0}
}

func UnmarshalPublished(b []byte) (Published, error) {
	if len(b) != 1 || b[0] > 1 {
		return Published{}, wire.ErrTruncated
	}
	return Published{b[0] == 1}, nil
}

// WitnessKnock is the KnockKey response to a witness: the current knock
// key and its creation time (Unix seconds). A witness has no encryption
// key in the team log, so the key is not sealed: it travels only inside
// the TLS 1.3 session (X25519MLKEM768, both ends authenticated) and is
// never stored in a mailbox.
type WitnessKnock struct {
	Created int64
	Key     []byte
}

func (r WitnessKnock) Marshal() []byte {
	var e wire.Enc
	e.U64(uint64(r.Created))
	e.Bytes(r.Key)
	return e.Out()
}

func UnmarshalWitnessKnock(b []byte) (WitnessKnock, error) {
	d := wire.NewDec(b, 8+4+64)
	r := WitnessKnock{Created: int64(d.U64()), Key: d.Bytes(64)}
	if err := d.Done(); err != nil {
		return WitnessKnock{}, err
	}
	if len(r.Key) != 32 {
		return WitnessKnock{}, wire.ErrTruncated
	}
	return r, nil
}

// DomainAlarm is the signature domain of a witness alarm.
const DomainAlarm = "team/witness-alarm"

// Caps of an Alarm body.
const (
	MaxAlarmReason = 512
	// MaxAlarmHead caps one encoded co-signed head (MarshalCoSigned): a
	// head with alarmRefs chain references, the server's signature and
	// alarmWits witness signatures. A larger one is left out of the alarm
	// (the witness keeps it in its log).
	MaxAlarmHead = 4 + alarmTreeHead + 4 + alarmSig + 2 + alarmWits*(4+alarmSig)

	alarmRefs     = 1
	alarmWits     = 3
	alarmTreeHead = teamlog.MaxTreeHead - (chain.MaxRefs-alarmRefs)*chain.RefLen
	// alarmSig is a wire.Signed head signature over such a head: alg,
	// signer, Bytes(domain), Bytes(head), Bytes(Ed25519 signature).
	alarmSig = 1 + 32 + 4 + len(teamlog.HeadDomain) + 4 + alarmTreeHead + 4 + 64
)

// Alarm is what a witness signs (under DomainAlarm) and sends in an Alarm
// request's Blob when it sees a rule broken or two inconsistent heads
// (spec §9.3). The server delivers it as is to every team admin
// (MailAlarm). TeamID is the team the witness is pinned to. Signed is the
// witness's last co-signed head and Seen the server-signed head that
// contradicts it or covers the offending entry (either may be empty), each
// a MarshalCoSigned encoding; Size is the witness's verified log size. For
// an entry the witness refused, HasEntry is set and EntryIndex and
// EntryHash (teamlog.EntryHash) identify it; the witness keeps its bytes.
type Alarm struct {
	TeamID     [16]byte
	Size       uint64
	Time       int64
	Reason     string
	Signed     []byte
	Seen       []byte
	HasEntry   bool
	EntryIndex uint64
	EntryHash  [32]byte
}

func (a Alarm) Marshal() []byte {
	var e wire.Enc
	e.Fixed(a.TeamID[:])
	e.U64(a.Size)
	e.U64(uint64(a.Time))
	e.String(a.Reason)
	e.Bytes(a.Signed)
	e.Bytes(a.Seen)
	if a.HasEntry {
		e.U8(1)
	} else {
		e.U8(0)
	}
	e.U64(a.EntryIndex)
	e.Fixed(a.EntryHash[:])
	return e.Out()
}

func UnmarshalAlarm(b []byte) (Alarm, error) {
	d := wire.NewDec(b, 16+8+8+4+MaxAlarmReason+2*(4+MaxAlarmHead)+1+8+32)
	var a Alarm
	copy(a.TeamID[:], d.Fixed(16))
	a.Size = d.U64()
	a.Time = int64(d.U64())
	a.Reason = d.String(MaxAlarmReason)
	a.Signed = d.Bytes(MaxAlarmHead)
	a.Seen = d.Bytes(MaxAlarmHead)
	switch d.U8() {
	case 0:
	case 1:
		a.HasEntry = true
	default:
		d.Fail(wire.ErrTrailing)
	}
	a.EntryIndex = d.U64()
	copy(a.EntryHash[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return Alarm{}, err
	}
	return a, nil
}

// ---- co-signed heads ----

// MaxCoSigned caps an encoded co-signed head (MarshalCoSigned).
const MaxCoSigned = 4 + teamlog.MaxTreeHead + 4 + maxSig + 2 + MaxWitnessSigs*(4+maxSig)

// MarshalCoSigned encodes a co-signed head: Bytes(head) ‖ Bytes(server
// signature) ‖ U16 n ‖ n × Bytes(witness signature).
func MarshalCoSigned(ch teamlog.CoSigned) []byte {
	var e wire.Enc
	e.Bytes(ch.Head.Marshal())
	e.Bytes(ch.Server.Marshal())
	e.U16(uint16(len(ch.Witnesses)))
	for _, s := range ch.Witnesses {
		e.Bytes(s.Marshal())
	}
	return e.Out()
}

// UnmarshalCoSigned strictly decodes a co-signed head. It verifies nothing
// (teamlog.CheckHead does).
func UnmarshalCoSigned(b []byte) (teamlog.CoSigned, error) {
	d := wire.NewDec(b, MaxCoSigned)
	var ch teamlog.CoSigned
	h, err := teamlog.UnmarshalTreeHead(d.Bytes(teamlog.MaxTreeHead))
	if err != nil {
		d.Fail(err)
	}
	ch.Head = h
	ch.Server = getSig(d)
	n := d.U16()
	if n > MaxWitnessSigs {
		return teamlog.CoSigned{}, wire.ErrTooLong
	}
	for i := uint16(0); i < n && d.Err() == nil; i++ {
		ch.Witnesses = append(ch.Witnesses, getSig(d))
	}
	if err := d.Done(); err != nil {
		return teamlog.CoSigned{}, err
	}
	return ch, nil
}

func getSig(d *wire.Dec) wire.Signed {
	s, err := wire.UnmarshalSigned(d.Bytes(maxSig))
	if err != nil {
		d.Fail(err)
	}
	return s
}

func putOptHead(e *wire.Enc, ch *teamlog.CoSigned) {
	if ch == nil {
		e.U8(0)
		return
	}
	e.U8(1)
	e.Bytes(MarshalCoSigned(*ch))
}

func getOptHead(d *wire.Dec) *teamlog.CoSigned {
	switch d.U8() {
	case 0:
		return nil
	case 1:
		ch, err := UnmarshalCoSigned(d.Bytes(MaxCoSigned))
		if err != nil {
			d.Fail(err)
			return nil
		}
		return &ch
	default:
		d.Fail(wire.ErrTrailing)
		return nil
	}
}

// ---- grants (P2-10, P2-11) ----

// Caps of the grant messages.
const (
	// MaxPendingGrants is the most pending grants one PendingGrants
	// response carries.
	MaxPendingGrants = 256
	// maxOneEnvelope is one encoded envelope list of a single envelope.
	maxOneEnvelope = 4 + 32 + 4 + items.EnvelopeBoxSize
	// maxViewRequest and maxViewApproval cap a GrantView's encoded request
	// and each encoded approval: the signed object and the caller's one
	// envelope.
	maxViewRequest  = 4 + MaxBodyPostRequest + maxOneEnvelope
	maxViewApproval = 4 + MaxBodyPostApproval + maxOneEnvelope
	// MaxGrantView is the largest encoded GrantView: MaxShares senders,
	// a request and MaxShares approvals. It fits one frame.
	// It ends with the re-wraps of a group grant (RewrapRekey and up to
	// MaxShares).
	MaxGrantView = 16 + 1 + 1 + 4 + items.MaxShares*32 + 1 + 4 + maxViewRequest + 4 + items.MaxShares*(4+maxViewApproval) +
		4 + 4 + items.MaxShares*(4+items.MaxSignedRewrap)
)

// GrantView is the GetGrant response: a grant as the server holds it, for
// the caller. Complete means the grant has the approvals it needs; Need is
// how many it needs now (max(policy k, the epoch's K)). Senders is the
// epoch's frozen sender metadata, ascending (P2-17; empty for epoch 0
// and an epoch no longer kept). Request is
// the member's signed request (Signed empty: the server no longer holds
// it), and Approvals the signed approvals, each with only the caller's
// envelope. Rewraps are the signed items.Rewrap objects of a group grant
// at the group key of RewrapRekey (empty for a personal grant, and for a
// group grant the group's latest key has not moved past).
type GrantView struct {
	ID          [16]byte
	Complete    bool
	Need        uint8
	Senders     [][32]byte
	Request     Reasoned
	Approvals   []Reasoned
	RewrapRekey uint32
	Rewraps     [][]byte
}

func (r GrantView) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.ID[:])
	putBool(&e, r.Complete)
	e.U8(r.Need)
	e.U32(uint32(len(r.Senders)))
	for _, s := range r.Senders {
		e.Fixed(s[:])
	}
	if len(r.Request.Signed) == 0 {
		e.U8(0)
	} else {
		e.U8(1)
		e.Bytes(r.Request.Marshal())
	}
	e.U32(uint32(len(r.Approvals)))
	for _, a := range r.Approvals {
		e.Bytes(a.Marshal())
	}
	e.U32(r.RewrapRekey)
	e.U32(uint32(len(r.Rewraps)))
	for _, w := range r.Rewraps {
		e.Bytes(w)
	}
	return e.Out()
}

// UnmarshalGrantView strictly decodes a GrantView: at most MaxShares
// senders in strictly ascending order and 1 to MaxShares approvals, each Reasoned with at most one
// envelope, no trailing bytes.
func UnmarshalGrantView(b []byte) (GrantView, error) {
	d := wire.NewDec(b, MaxGrantView)
	var r GrantView
	copy(r.ID[:], d.Fixed(16))
	r.Complete = getBool(d)
	r.Need = d.U8()
	n := d.U32()
	if n > items.MaxShares {
		return GrantView{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var s [32]byte
		copy(s[:], d.Fixed(32))
		if i > 0 && bytes.Compare(r.Senders[i-1][:], s[:]) >= 0 {
			d.Fail(errSendersOrder)
			break
		}
		r.Senders = append(r.Senders, s)
	}
	switch d.U8() {
	case 0:
	case 1:
		req, err := UnmarshalReasoned(d.Bytes(maxViewRequest), MaxBodyPostRequest, 1)
		if err != nil {
			d.Fail(err)
		}
		r.Request = req
	default:
		d.Fail(wire.ErrTrailing)
	}
	n = d.U32()
	if d.Err() == nil && (n == 0 || n > items.MaxShares) {
		return GrantView{}, wire.ErrTooLong
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		a, err := UnmarshalReasoned(d.Bytes(maxViewApproval), MaxBodyPostApproval, 1)
		if err != nil {
			d.Fail(err)
			break
		}
		r.Approvals = append(r.Approvals, a)
	}
	r.RewrapRekey = d.U32()
	n = d.U32()
	if d.Err() == nil && n > items.MaxShares {
		return GrantView{}, wire.ErrTooLong
	}
	if d.Err() == nil && n == 0 && r.RewrapRekey != 0 {
		return GrantView{}, errRewrapRekey // a rekey with no re-wraps
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		w := d.Bytes(items.MaxSignedRewrap)
		if d.Err() == nil && len(w) == 0 {
			d.Fail(wire.ErrTruncated)
		}
		r.Rewraps = append(r.Rewraps, w)
	}
	if err := d.Done(); err != nil {
		return GrantView{}, err
	}
	return r, nil
}

// PendingGrant is the summary of one pending grant in a PendingGrants
// response (PF-5): its id, the request it answers, item version and
// epoch, grantee, how many approvals it holds, and its earliest NotAfter
// (Unix seconds). The approvals themselves, and the request, come with
// GetGrant.
type PendingGrant struct {
	ID, RequestID, ItemID [16]byte
	V                     uint64
	Epoch                 uint32
	Grantee               [32]byte
	Approvals             uint8
	NotAfter              int64
	Group                 [16]byte // zero for a grant to a person
}

// PendingGrantList is the PendingGrants response: at most
// MaxPendingGrants (the oldest), in ascending order of grant id, each id
// once (canonical: the decoder refuses any other order).
type PendingGrantList struct{ Grants []PendingGrant }

const pendingGrantSize = 16 + 16 + 16 + 8 + 4 + 32 + 1 + 8 + 16

func (r PendingGrantList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Grants)))
	for _, g := range r.Grants {
		e.Fixed(g.ID[:])
		e.Fixed(g.RequestID[:])
		e.Fixed(g.ItemID[:])
		e.U64(g.V)
		e.U32(g.Epoch)
		e.Fixed(g.Grantee[:])
		e.U8(g.Approvals)
		e.U64(uint64(g.NotAfter))
		e.Fixed(g.Group[:])
	}
	return e.Out()
}

var errPendingOrder = errors.New("proto: pending grant ids not in strictly ascending order")

// UnmarshalPendingGrants strictly decodes a PendingGrantList: grant ids
// strictly ascending.
func UnmarshalPendingGrants(b []byte) (PendingGrantList, error) {
	d := wire.NewDec(b, 4+MaxPendingGrants*pendingGrantSize)
	n := d.U32()
	if n > MaxPendingGrants {
		return PendingGrantList{}, wire.ErrTooLong
	}
	var r PendingGrantList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var g PendingGrant
		copy(g.ID[:], d.Fixed(16))
		copy(g.RequestID[:], d.Fixed(16))
		copy(g.ItemID[:], d.Fixed(16))
		g.V = d.U64()
		g.Epoch = d.U32()
		copy(g.Grantee[:], d.Fixed(32))
		g.Approvals = d.U8()
		g.NotAfter = int64(d.U64())
		copy(g.Group[:], d.Fixed(16))
		if d.Err() == nil && i > 0 && bytes.Compare(r.Grants[i-1].ID[:], g.ID[:]) >= 0 {
			return PendingGrantList{}, errPendingOrder
		}
		r.Grants = append(r.Grants, g)
	}
	if err := d.Done(); err != nil {
		return PendingGrantList{}, err
	}
	return r, nil
}

// ---- re-share (P2-6, P2-14) ----

// Caps of the re-share messages.
const (
	// MaxJobs is the most jobs one JobList carries. A job of two maximal
	// defs and MaxShares senders is about 6.3 KiB, so a list of MaxJobs
	// such jobs would not fit one frame: the server stops adding jobs
	// before the frame is full and sets More, and the agent asks again
	// once it has done the jobs it got (a done job is no longer listed).
	MaxJobs = 256
	// JobListOverhead is the encoded size of a JobList without its jobs:
	// the count and More.
	JobListOverhead = 4 + 1
	// maxJob is the largest encoded Job.
	maxJob = 4 + items.MaxShareDef + 4 + items.MaxShareDef + 4 + items.MaxShares*32 + 1 + 1
	// maxSubShareList is the largest encoded SubShareList: MaxShares
	// signed sub-shares at their cap.
	maxSubShareList  = 4 + items.MaxShares*(4+items.MaxSignedSubShare)
	getSubSharesSize = 16 + 8 + 4
)

// errRewrapRekey: a GrantView names a re-wrap rekey but carries no re-wraps.
var errRewrapRekey = errors.New("proto: re-wrap rekey without re-wraps")

// errSendersOrder: a Job's senders are not in strictly ascending order.
var errSendersOrder = errors.New("proto: senders not in strictly ascending order")

// Job is one re-share job of the caller (JobList): the def of the
// version's current complete epoch (From) and of the epoch being built
// (To), both items.ShareDef; Senders, the frozen senders in ascending key
// id order (empty until K_old senders have posted); MustSend when the
// caller is still to send its sub-shares, MustDerive when it is to derive
// and post its share.
type Job struct {
	From, To   []byte
	Senders    [][32]byte
	MustSend   bool
	MustDerive bool
}

// Size is j's encoded size in a JobList.
func (j Job) Size() int { return 4 + len(j.From) + 4 + len(j.To) + 4 + 32*len(j.Senders) + 1 + 1 }

// JobList is the ReshareJobs response, at most MaxJobs jobs. More means
// the server left jobs out to stay within one frame (or MaxJobs).
type JobList struct {
	Jobs []Job
	More bool
}

func (r JobList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Jobs)))
	for _, j := range r.Jobs {
		e.Bytes(j.From)
		e.Bytes(j.To)
		e.U32(uint32(len(j.Senders)))
		for _, s := range j.Senders {
			e.Fixed(s[:])
		}
		putBool(&e, j.MustSend)
		putBool(&e, j.MustDerive)
	}
	putBool(&e, r.More)
	return e.Out()
}

// UnmarshalJobList strictly decodes a JobList: at most MaxJobs jobs within
// one frame, each with non-empty defs within items.MaxShareDef and at most
// items.MaxShares senders in strictly ascending order, a 0/1 More, no
// trailing bytes.
func UnmarshalJobList(b []byte) (JobList, error) {
	d := wire.NewDec(b, min(MaxFrame, JobListOverhead+MaxJobs*maxJob))
	n := d.U32()
	if n > MaxJobs {
		return JobList{}, wire.ErrTooLong
	}
	var r JobList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		j := Job{From: d.Bytes(items.MaxShareDef), To: d.Bytes(items.MaxShareDef)}
		m := d.U32()
		if m > items.MaxShares {
			return JobList{}, wire.ErrTooLong
		}
		for k := uint32(0); k < m && d.Err() == nil; k++ {
			var s [32]byte
			copy(s[:], d.Fixed(32))
			if k > 0 && bytes.Compare(j.Senders[k-1][:], s[:]) >= 0 {
				d.Fail(errSendersOrder)
				break
			}
			j.Senders = append(j.Senders, s)
		}
		j.MustSend = getBool(d)
		j.MustDerive = getBool(d)
		if d.Err() == nil && (len(j.From) == 0 || len(j.To) == 0) {
			d.Fail(wire.ErrTruncated)
		}
		r.Jobs = append(r.Jobs, j)
	}
	r.More = getBool(d)
	if err := d.Done(); err != nil {
		return JobList{}, err
	}
	return r, nil
}

// SubShareList is the body of PostSubShares and the GetSubShares
// response: signed items.SubShare objects (wire.Signed), at most
// items.MaxShares.
type SubShareList struct{ Signed [][]byte }

func (r SubShareList) Marshal() []byte {
	var e wire.Enc
	e.U32(uint32(len(r.Signed)))
	for _, s := range r.Signed {
		e.Bytes(s)
	}
	return e.Out()
}

// UnmarshalSubShareList strictly decodes a SubShareList: at most
// items.MaxShares non-empty entries within items.MaxSignedSubShare, no
// trailing bytes.
func UnmarshalSubShareList(b []byte) (SubShareList, error) {
	d := wire.NewDec(b, maxSubShareList)
	n := d.U32()
	if n > items.MaxShares {
		return SubShareList{}, wire.ErrTooLong
	}
	var r SubShareList
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		s := d.Bytes(items.MaxSignedSubShare)
		if d.Err() == nil && len(s) == 0 {
			d.Fail(wire.ErrTruncated)
		}
		r.Signed = append(r.Signed, s)
	}
	if err := d.Done(); err != nil {
		return SubShareList{}, err
	}
	return r, nil
}

// GetSubShares asks for the sub-shares addressed to the caller in the job
// building epoch Epoch of version V of an item.
type GetSubShares struct {
	ItemID [16]byte
	V      uint64
	Epoch  uint32
}

func (r GetSubShares) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.ItemID[:])
	e.U64(r.V)
	e.U32(r.Epoch)
	return e.Out()
}

func UnmarshalGetSubShares(b []byte) (GetSubShares, error) {
	d := wire.NewDec(b, getSubSharesSize)
	var r GetSubShares
	copy(r.ItemID[:], d.Fixed(16))
	r.V = d.U64()
	r.Epoch = d.U32()
	return r, d.Done()
}

func putBool(e *wire.Enc, b bool) {
	if b {
		e.U8(1)
	} else {
		e.U8(0)
	}
}

func getBool(d *wire.Dec) bool {
	switch d.U8() {
	case 0:
		return false
	case 1:
		return true
	}
	d.Fail(wire.ErrTrailing)
	return false
}
