package proto

import (
	"errors"
	"fmt"
	"slices"

	"coffer/internal/team/chain"
	"coffer/internal/team/wire"
)

// Audit reports from the chain (P6-7, spec §21). TypeChainRecords pages
// through the records of the server's chain that one filter selects (an
// item, a member or a scope; chain.Filter) and the caller may read, each
// with its inclusion proof against the chain's reference in the published
// co-signed head. An admin also gets the alerts about members it may see,
// read by the server from the alert batches (which no one reads through
// the chain), the batches whose file was lost or changed (gaps) and, a
// team admin, each batch's overflow counts. A member's client signs what
// it read as a ReportBody (DomainReport): a report anyone in the team can
// check offline against the log it verified.

// TypeChainRecords asks for a page of chain records (ChainRecordsReq;
// response: ChainRecordList). Members only; what a member may not read
// is left out, never refused.
const TypeChainRecords uint16 = 39

// Page caps: at most MaxChainPage records and alerts, and at most
// MaxChainPageBytes of them (each record with its proof).
const (
	MaxChainPage      = 256
	MaxChainPageBytes = 512 << 10
)

// DomainReport is the signature domain of a report (a ReportBody signed by
// the member who made it).
const DomainReport = "team/report"

// Report caps: the records and alerts of one report, and its encoded body.
const (
	MaxReportRecords = 65536
	MaxReportBytes   = 8 << 20
)

// errRecords is every chain records decoding failure.
var errRecords = errors.New("proto: malformed chain records")

// ChainRecordsReq asks for the records Filter selects from chain index
// After on (0: the start). Skip, when After is an alert batch's index, is
// how many of that batch's alerts the caller already read (a batch's
// alerts may run over pages): the page starts after them.
type ChainRecordsReq struct {
	Filter chain.Filter
	After  uint64
	Skip   uint32
}

// chainRecordsReqSize is the largest encoded ChainRecordsReq.
const chainRecordsReqSize = chain.MaxFilter + 8 + 4

// Marshal is filter ‖ U64 after ‖ U32 skip.
func (r ChainRecordsReq) Marshal() []byte {
	var e wire.Enc
	r.Filter.Encode(&e)
	e.U64(r.After)
	e.U32(r.Skip)
	return e.Out()
}

// UnmarshalChainRecordsReq strictly decodes a ChainRecordsReq: a filter
// chain.UnmarshalFilter accepts, and no trailing bytes.
func UnmarshalChainRecordsReq(b []byte) (ChainRecordsReq, error) {
	d := wire.NewDec(b, chainRecordsReqSize)
	r := ChainRecordsReq{Filter: chain.DecodeFilter(d)}
	r.After = d.U64()
	r.Skip = d.U32()
	if err := d.Done(); err != nil {
		return ChainRecordsReq{}, err
	}
	return r, nil
}

// Gap reasons of a ReportBatch: its file is gone, or no longer matches
// its chain record (or does not decode).
const (
	GapLost    uint8 = 1
	GapChanged uint8 = 2
)

// ReportBatch is what a report holds of one alert batch (the
// KindAlertBatch record at Index): the alerts about members the caller
// may see that the filter selects, the batch's overflow counts (rules'
// alerts counted, not sent; team admins only) or, when its file could not
// be used, Gap (then nothing else). These are the server's word: the
// record's digest covers the whole batch, which the caller does not get,
// so nothing here is proven against the chain.
type ReportBatch struct {
	Index    uint64
	Gap      uint8
	Alerts   []Alert
	Overflow map[uint8]uint32
}

// Size is the encoded size of b.
func (b ReportBatch) Size() int {
	n := 8 + 1 + 4 + 1 + 5*len(b.Overflow)
	for _, a := range b.Alerts {
		n += 4 + len(a.Marshal())
	}
	return n
}

// encode is U64 index ‖ U8 gap ‖ U32 n ‖ n × Bytes(alert) ‖ U8 m ‖ m ×
// (U8 rule ‖ U32 count), the rules ascending and each count non-zero.
func (b ReportBatch) encode(e *wire.Enc) {
	e.U64(b.Index)
	e.U8(b.Gap)
	e.U32(uint32(len(b.Alerts)))
	for _, a := range b.Alerts {
		e.Bytes(a.Marshal())
	}
	var rules []uint8
	for r, n := range b.Overflow {
		if n > 0 {
			rules = append(rules, r)
		}
	}
	slices.Sort(rules)
	e.U8(uint8(len(rules)))
	for _, r := range rules {
		e.U8(r)
		e.U32(b.Overflow[r])
	}
}

// decodeReportBatch reads a ReportBatch of at most maxAlerts alerts: a
// gap reason known (and then no alerts and no counts; without one, an
// alert or a count at least), each alert
// decoding (UnmarshalAlert), the counts' rules known, strictly ascending,
// each count non-zero.
func decodeReportBatch(d *wire.Dec, maxAlerts int) ReportBatch {
	b := ReportBatch{Index: d.U64(), Gap: d.U8()}
	n := d.U32()
	if d.Err() != nil {
		return b
	}
	if b.Gap > GapChanged || int64(n) > int64(maxAlerts) {
		d.Fail(fmt.Errorf("%w: batch %d: gap %d, %d alerts", errRecords, b.Index, b.Gap, n))
		return b
	}
	for range n {
		ab := d.Bytes(MaxAlertSize)
		if d.Err() != nil {
			return b
		}
		a, err := UnmarshalAlert(ab)
		if err != nil {
			d.Fail(err)
			return b
		}
		b.Alerts = append(b.Alerts, a)
	}
	m := int(d.U8())
	var last uint8
	for i := range m {
		r, c := d.U8(), d.U32()
		if d.Err() != nil {
			return b
		}
		if !knownRule(r) || (i > 0 && r <= last) || c == 0 {
			d.Fail(fmt.Errorf("%w: batch %d: overflow entry %d (rule %d, count %d)", errRecords, b.Index, i, r, c))
			return b
		}
		if b.Overflow == nil {
			b.Overflow = make(map[uint8]uint32)
		}
		b.Overflow[r], last = c, r
	}
	if b.Gap != 0 && (len(b.Alerts) > 0 || len(b.Overflow) > 0) {
		d.Fail(fmt.Errorf("%w: batch %d: a gap with alerts or counts", errRecords, b.Index))
	}
	if b.Gap == 0 && len(b.Alerts) == 0 && len(b.Overflow) == 0 {
		d.Fail(fmt.Errorf("%w: batch %d holds nothing", errRecords, b.Index))
	}
	return b
}

// AlertMatches reports whether f selects alert a: at or after Since (the
// alert's own time), and about f's item, member (its Subject) or scope.
func AlertMatches(f chain.Filter, a Alert) bool {
	if a.Time < f.Since {
		return false
	}
	switch f.By {
	case chain.ByItem:
		return a.Item == f.Item
	case chain.ByMember:
		return a.Subject == f.Member
	case chain.ByScope:
		return a.Scope == f.Scope
	}
	return false
}

// putLeaves encodes U32 n ‖ n × (U64 index ‖ Bytes(leaf) ‖ path(proof)).
func putLeaves(e *wire.Enc, ls []ChainLeaf) {
	e.U32(uint32(len(ls)))
	for _, l := range ls {
		e.U64(l.Index)
		e.Bytes(l.Leaf)
		putPath(e, l.Proof)
	}
}

// getLeaves decodes at most max leaves of at most chain.MaxRecord bytes,
// their indices strictly ascending.
func getLeaves(d *wire.Dec, max int) []ChainLeaf {
	n := d.U32()
	if d.Err() != nil {
		return nil
	}
	if int64(n) > int64(max) {
		d.Fail(fmt.Errorf("%w: %d records", errRecords, n))
		return nil
	}
	var out []ChainLeaf
	for range n {
		l := ChainLeaf{Index: d.U64(), Leaf: d.Bytes(chain.MaxRecord)}
		l.Proof = getPath(d)
		if d.Err() != nil {
			return nil
		}
		if len(out) > 0 && l.Index <= out[len(out)-1].Index {
			d.Fail(fmt.Errorf("%w: record indices not ascending", errRecords))
			return nil
		}
		out = append(out, l)
	}
	return out
}

// putBatches encodes U32 n ‖ n × batch.
func putBatches(e *wire.Enc, bs []ReportBatch) {
	e.U32(uint32(len(bs)))
	for _, b := range bs {
		b.encode(e)
	}
}

// getBatches decodes at most max batches holding at most max alerts in
// all, their indices strictly ascending.
func getBatches(d *wire.Dec, max int) []ReportBatch {
	n := d.U32()
	if d.Err() != nil {
		return nil
	}
	if int64(n) > int64(max) {
		d.Fail(fmt.Errorf("%w: %d batches", errRecords, n))
		return nil
	}
	var out []ReportBatch
	alerts := 0
	for range n {
		b := decodeReportBatch(d, max-alerts)
		if d.Err() != nil {
			return nil
		}
		if len(out) > 0 && b.Index <= out[len(out)-1].Index {
			d.Fail(fmt.Errorf("%w: batch indices not ascending", errRecords))
			return nil
		}
		alerts += len(b.Alerts)
		out = append(out, b)
	}
	return out
}

// ChainRecordList is one page of a TypeChainRecords answer. Head is the
// published co-signed head (MarshalCoSigned); each record's proof is
// against its reference to the server's chain. Batches are the alert
// batches of the page's range with anything for the caller (ReportBatch);
// the alerts of one batch may run over pages. More is set when the chain
// goes on past the page: the next page starts at Next (Skip NextSkip).
type ChainRecordList struct {
	Head     []byte
	Records  []ChainLeaf
	Batches  []ReportBatch
	More     bool
	Next     uint64
	NextSkip uint32
}

// Marshal is Bytes(head) ‖ records ‖ batches ‖ U8 more ‖ U64 next ‖ U32
// next skip (records: U32 n ‖ n × (U64 index ‖ Bytes(leaf) ‖
// path(proof)); batches: U32 n ‖ n × ReportBatch).
func (l ChainRecordList) Marshal() []byte {
	var e wire.Enc
	e.Bytes(l.Head)
	putLeaves(&e, l.Records)
	putBatches(&e, l.Batches)
	e.U8(boolByte(l.More))
	e.U64(l.Next)
	e.U32(l.NextSkip)
	return e.Out()
}

// UnmarshalChainRecordList strictly decodes a ChainRecordList of at most
// MaxFrame bytes: a head of at most MaxCoSigned bytes (not decoded), at
// most MaxChainPage records (each at most chain.MaxRecord, indices
// strictly ascending), at most MaxChainPage batches holding at most
// MaxChainPage alerts in all (indices strictly ascending), More 0 or 1.
// It verifies nothing.
func UnmarshalChainRecordList(b []byte) (ChainRecordList, error) {
	d := wire.NewDec(b, MaxFrame)
	l := ChainRecordList{Head: d.Bytes(MaxCoSigned)}
	l.Records = getLeaves(d, MaxChainPage)
	l.Batches = getBatches(d, MaxChainPage)
	l.More = readBool(d, "chain records more flag")
	l.Next = d.U64()
	l.NextSkip = d.U32()
	if err := d.Done(); err != nil {
		return ChainRecordList{}, err
	}
	return l, nil
}

// ReportBody is what a report's signer signs (DomainReport): the team,
// the signer (Requester, the key id that signs it), the filter, when it
// was made (Unix seconds, the signer's clock), the published co-signed
// head it was read at (MarshalCoSigned: the chain size and root every
// record is proven against), the records with their proofs, and the
// alert batches (ReportBatch, the server's word).
type ReportBody struct {
	TeamID    [16]byte
	Requester [32]byte
	Filter    chain.Filter
	Made      int64
	Head      []byte
	Records   []ChainLeaf
	Batches   []ReportBatch
}

// Marshal is team[16] ‖ requester[32] ‖ filter ‖ U64 made ‖ Bytes(head) ‖
// records ‖ batches (as in ChainRecordList).
func (r ReportBody) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.TeamID[:])
	e.Fixed(r.Requester[:])
	r.Filter.Encode(&e)
	e.U64(uint64(r.Made))
	e.Bytes(r.Head)
	putLeaves(&e, r.Records)
	putBatches(&e, r.Batches)
	return e.Out()
}

// UnmarshalReportBody strictly decodes a ReportBody of at most
// MaxReportBytes: a filter chain.UnmarshalFilter accepts, a head of at
// most MaxCoSigned bytes (not decoded), at most MaxReportRecords records
// and alerts in all, record and batch indices each strictly ascending. It
// verifies nothing (the client's VerifyReport does).
func UnmarshalReportBody(b []byte) (ReportBody, error) {
	d := wire.NewDec(b, MaxReportBytes)
	var r ReportBody
	copy(r.TeamID[:], d.Fixed(16))
	copy(r.Requester[:], d.Fixed(32))
	r.Filter = chain.DecodeFilter(d)
	r.Made = int64(d.U64())
	r.Head = d.Bytes(MaxCoSigned)
	r.Records = getLeaves(d, MaxReportRecords)
	r.Batches = getBatches(d, MaxReportRecords-len(r.Records))
	if err := d.Done(); err != nil {
		return ReportBody{}, err
	}
	return r, nil
}
