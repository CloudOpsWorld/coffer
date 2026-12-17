package proto

import (
	"crypto/sha256"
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

// DomainReportPage is the signature domain of a report page: the server's
// log node signs each ChainRecordList it serves (PageSummary, T11-6), and
// a report carries the signatures, so a record or alert left out of a
// report is the server's doing or its maker's, and which can be told.
const DomainReportPage = "team/report-page"

// Report caps: the records and alerts of one report, and its encoded body.
const (
	MaxReportRecords = 65536
	MaxReportBytes   = 8 << 20
)

// errRecords is every chain records decoding failure.
var errRecords = errors.New("proto: malformed chain records")

// ChainRecordsReq asks for the records Filter selects from chain index
// After on (0: the start). Token, when After is an alert batch's index,
// is the last page's (ChainRecordList.Token): where in that batch's
// alerts the page starts (a batch's alerts may run over pages). It is
// opaque, the server's, bound to the caller, the filter and After (Minor
// 4): empty for the batch's start.
type ChainRecordsReq struct {
	Filter chain.Filter
	After  uint64
	Token  []byte
}

// CursorTokenSize is the size of a non-empty cursor token.
const CursorTokenSize = 20

// chainRecordsReqSize is the largest encoded ChainRecordsReq.
const chainRecordsReqSize = chain.MaxFilter + 8 + 4 + CursorTokenSize

// Marshal is filter ‖ U64 after ‖ Bytes(token).
func (r ChainRecordsReq) Marshal() []byte {
	var e wire.Enc
	r.Filter.Encode(&e)
	e.U64(r.After)
	e.Bytes(r.Token)
	return e.Out()
}

// getToken reads a cursor token: empty or CursorTokenSize bytes.
func getToken(d *wire.Dec) []byte {
	t := d.Bytes(CursorTokenSize)
	if len(t) != 0 && len(t) != CursorTokenSize {
		d.Fail(fmt.Errorf("%w: a %d-byte cursor token", errRecords, len(t)))
	}
	return t
}

// UnmarshalChainRecordsReq strictly decodes a ChainRecordsReq: a filter
// chain.UnmarshalFilter accepts, a token empty or CursorTokenSize bytes,
// and no trailing bytes.
func UnmarshalChainRecordsReq(b []byte) (ChainRecordsReq, error) {
	d := wire.NewDec(b, chainRecordsReqSize)
	r := ChainRecordsReq{Filter: chain.DecodeFilter(d)}
	r.After = d.U64()
	r.Token = getToken(d)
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
// may see that the filter selects, each with its proof in the batch's
// commitment (Proofs, in step: BatchProof, T11-5), the batch's overflow
// counts (rules' alerts counted, not sent; team admins only) with theirs
// (OverflowProof), or, when its file could not be used, Gap (then nothing
// else; a gap is the server's word). A batch's first part carries its
// chain record (Record: the leaf, with its inclusion proof at the head),
// whose digest is the commitment's root; a part that goes on with a batch
// begun on the last page carries none.
type ReportBatch struct {
	Index         uint64
	Gap           uint8
	Record        []byte
	RecordProof   [][32]byte
	Alerts        []Alert
	Proofs        []BatchProof
	Overflow      map[uint8]uint32
	OverflowProof BatchProof
}

// Size is the encoded size of b.
func (b ReportBatch) Size() int {
	n := 8 + 1 + 4 + len(b.Record) + 2 + 32*len(b.RecordProof) + 4 + 1 + 5*len(b.Overflow)
	for _, a := range b.Alerts {
		n += 4 + len(a.Marshal()) + BatchProofSize
	}
	if len(b.Overflow) > 0 {
		n += BatchProofSize
	}
	return n
}

// encode is U64 index ‖ U8 gap ‖ Bytes(record) ‖ path(record proof) ‖
// U32 n ‖ n × (Bytes(alert) ‖ proof) ‖ U8 m ‖ m × (U8 rule ‖ U32 count)
// [‖ overflow proof, when m > 0], the rules ascending and each count
// non-zero; a proof is U16 slot ‖ salt[32] ‖ BatchTreeDepth × 32 bytes.
func (b ReportBatch) encode(e *wire.Enc) {
	e.U64(b.Index)
	e.U8(b.Gap)
	e.Bytes(b.Record)
	putPath(e, b.RecordProof)
	e.U32(uint32(len(b.Alerts)))
	for i, a := range b.Alerts {
		e.Bytes(a.Marshal())
		p := BatchProof{Path: make([][32]byte, BatchTreeDepth)}
		if i < len(b.Proofs) {
			p = b.Proofs[i]
		}
		p.encode(e)
	}
	encodeOverflow(e, b.Overflow)
	if len(b.Overflow) > 0 {
		p := b.OverflowProof
		if len(p.Path) != BatchTreeDepth {
			p.Path = make([][32]byte, BatchTreeDepth)
		}
		p.encode(e)
	}
}

// decodeReportBatch reads a ReportBatch of at most maxAlerts alerts: a
// gap reason known (and then no record, no alerts and no counts; without
// one, an alert or a count at least), a record of at most
// chain.MaxRecord bytes, each alert decoding (UnmarshalAlert) with its
// proof (its slot in the tree), the counts' rules known, strictly
// ascending, each count non-zero, with their proof. It verifies nothing.
func decodeReportBatch(d *wire.Dec, maxAlerts int) ReportBatch {
	b := ReportBatch{Index: d.U64(), Gap: d.U8()}
	b.Record = d.Bytes(chain.MaxRecord)
	b.RecordProof = getPath(d)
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
		p := decodeBatchProof(d)
		if d.Err() != nil {
			return b
		}
		a, err := UnmarshalAlert(ab)
		if err != nil {
			d.Fail(err)
			return b
		}
		b.Alerts, b.Proofs = append(b.Alerts, a), append(b.Proofs, p)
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
	if m > 0 {
		b.OverflowProof = decodeBatchProof(d)
	}
	if b.Gap != 0 && (len(b.Alerts) > 0 || len(b.Overflow) > 0 || len(b.Record) > 0 || len(b.RecordProof) > 0) {
		d.Fail(fmt.Errorf("%w: batch %d: a gap with a record, alerts or counts", errRecords, b.Index))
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

// CappedRow is a by-item report page's summary of one member's events
// on one version of the item past the per-version caps (T12-5): those
// events are not indexed under the item (so they are not the page's
// records) but under the member, so they are in its by-member report.
// Leaf is the first of them in the page's range (from the page's after,
// up to its next), proven like a record; K is how many of that member's
// events on that version are in the range, Leaf's included (at least 1),
// the server's word under the page's signature.
type CappedRow struct {
	Leaf ChainLeaf
	K    uint32
}

// putCapped encodes the rows' leaves (putLeaves), then U32 K for each.
func putCapped(e *wire.Enc, rows []CappedRow) {
	ls := make([]ChainLeaf, len(rows))
	for j, r := range rows {
		ls[j] = r.Leaf
	}
	putLeaves(e, ls)
	for _, r := range rows {
		e.U32(r.K)
	}
}

// getCapped decodes at most max rows (getLeaves: their indices strictly
// ascending), each K at least 1.
func getCapped(d *wire.Dec, max int) []CappedRow {
	ls := getLeaves(d, max)
	var out []CappedRow
	for _, l := range ls {
		k := d.U32()
		if d.Err() != nil {
			return nil
		}
		if k == 0 {
			d.Fail(fmt.Errorf("%w: a capped row of no events", errRecords))
			return nil
		}
		out = append(out, CappedRow{Leaf: l, K: k})
	}
	return out
}

// ChainRecordList is one page of a TypeChainRecords answer. Head is the
// published co-signed head (MarshalCoSigned); each record's proof is
// against its reference to the server's chain. Batches are the alert
// batches of the page's range with anything for the caller (ReportBatch);
// the alerts of one batch may run over pages. More is set when the chain
// goes on past the page: the next page starts at Next (with Token). Sig
// is the log node's signature of the page (PageSummary,
// DomainReportPage). Capped is a by-item page's rows of events past the
// per-version caps (CappedRow, T12-5).
type ChainRecordList struct {
	Head    []byte
	Records []ChainLeaf
	Batches []ReportBatch
	Capped  []CappedRow
	More    bool
	Next    uint64
	Token   []byte
	Sig     []byte
}

// Marshal is Bytes(head) ‖ records ‖ batches ‖ capped ‖ U8 more ‖ U64
// next ‖ Bytes(token) ‖ Bytes(sig) (records: U32 n ‖ n × (U64 index ‖
// Bytes(leaf) ‖ path(proof)); batches: U32 n ‖ n × ReportBatch; capped:
// the rows' leaves as records, then U32 K each).
func (l ChainRecordList) Marshal() []byte {
	var e wire.Enc
	e.Bytes(l.Head)
	l.Page().encode(&e)
	return e.Out()
}

// Page is l as a report keeps it (its head left out).
func (l ChainRecordList) Page() ReportPage {
	return ReportPage{Records: l.Records, Batches: l.Batches, Capped: l.Capped, More: l.More, Next: l.Next, Token: l.Token, Sig: l.Sig}
}

// UnmarshalChainRecordList strictly decodes a ChainRecordList of at most
// MaxFrame bytes: a head of at most MaxCoSigned bytes (not decoded), and
// a page as ReportPage (at most MaxChainPage records, MaxChainPage
// alerts and MaxChainPage capped rows). It verifies nothing.
func UnmarshalChainRecordList(b []byte) (ChainRecordList, error) {
	d := wire.NewDec(b, MaxFrame)
	l := ChainRecordList{Head: d.Bytes(MaxCoSigned)}
	p := decodeReportPage(d, MaxChainPage, MaxChainPage)
	if err := d.Done(); err != nil {
		return ChainRecordList{}, err
	}
	l.Records, l.Batches, l.Capped, l.More, l.Next, l.Token, l.Sig = p.Records, p.Batches, p.Capped, p.More, p.Next, p.Token, p.Sig
	return l, nil
}

// ReportPage is one page as a report keeps it (ChainRecordList but its
// head, which the report holds once): so its signature can be checked.
type ReportPage struct {
	Records []ChainLeaf
	Batches []ReportBatch
	Capped  []CappedRow
	More    bool
	Next    uint64
	Token   []byte
	Sig     []byte
}

// PageSigSize is the size of a page's signature (Ed25519).
const PageSigSize = 64

// Entries is the encoding of p's records, batches and capped rows, as
// PageSummary hashes it.
func (p ReportPage) Entries() []byte {
	var e wire.Enc
	putLeaves(&e, p.Records)
	putBatches(&e, p.Batches)
	putCapped(&e, p.Capped)
	return e.Out()
}

// encode is records ‖ batches ‖ capped ‖ U8 more ‖ U64 next ‖
// Bytes(token) ‖ Bytes(sig).
func (p ReportPage) encode(e *wire.Enc) {
	putLeaves(e, p.Records)
	putBatches(e, p.Batches)
	putCapped(e, p.Capped)
	e.U8(boolByte(p.More))
	e.U64(p.Next)
	e.Bytes(p.Token)
	e.Bytes(p.Sig)
}

// decodeReportPage reads a page of at most maxRecords records (each at
// most chain.MaxRecord, indices strictly ascending), at most maxAlerts
// alerts in its batches (indices strictly ascending) and at most
// maxRecords capped rows (getCapped), More 0 or 1, a token empty or CursorTokenSize bytes, and a signature of
// PageSigSize bytes.
func decodeReportPage(d *wire.Dec, maxRecords, maxAlerts int) ReportPage {
	var p ReportPage
	p.Records = getLeaves(d, maxRecords)
	p.Batches = getBatches(d, maxAlerts)
	p.Capped = getCapped(d, maxRecords)
	p.More = readBool(d, "chain records more flag")
	p.Next = d.U64()
	p.Token = getToken(d)
	p.Sig = d.Bytes(PageSigSize)
	if d.Err() == nil && len(p.Sig) != PageSigSize {
		d.Fail(fmt.Errorf("%w: a %d-byte page signature", errRecords, len(p.Sig)))
	}
	return p
}

// PageSummary is what the log node signs of a page (DomainReportPage):
// team[16] ‖ requester[32] ‖ filter ‖ SHA-256(head) ‖ U64 after ‖
// Bytes(token in) ‖ SHA-256(p.Entries()) ‖ U8 more ‖ U64 next ‖
// Bytes(token out). The request (after, token in) is in it, so the pages
// of a report chain: each starts where the last ended.
func PageSummary(team [16]byte, requester [32]byte, f chain.Filter, head []byte, after uint64, tokenIn []byte, p ReportPage) []byte {
	var e wire.Enc
	e.Fixed(team[:])
	e.Fixed(requester[:])
	f.Encode(&e)
	hh := sha256.Sum256(head)
	e.Fixed(hh[:])
	e.U64(after)
	e.Bytes(tokenIn)
	eh := sha256.Sum256(p.Entries())
	e.Fixed(eh[:])
	e.U8(boolByte(p.More))
	e.U64(p.Next)
	e.Bytes(p.Token)
	return e.Out()
}

// ReportBody is what a report's signer signs (DomainReport): the team,
// the signer (Requester, the key id that signs it), the filter, when it
// was made (Unix seconds, the signer's clock), the published co-signed
// head it was read at (MarshalCoSigned: the chain size and root every
// record is proven against), and the pages as the server served them,
// each with the log node's signature (ReportPage, T11-6): their records
// with their proofs and their alert batches (ReportBatch).
type ReportBody struct {
	TeamID    [16]byte
	Requester [32]byte
	Filter    chain.Filter
	Made      int64
	Head      []byte
	Pages     []ReportPage
}

// MaxReportPages caps a report's pages.
const MaxReportPages = 1 << 16

// Marshal is team[16] ‖ requester[32] ‖ filter ‖ U64 made ‖ Bytes(head) ‖
// U32 n ‖ n × page (as in ChainRecordList).
func (r ReportBody) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.TeamID[:])
	e.Fixed(r.Requester[:])
	r.Filter.Encode(&e)
	e.U64(uint64(r.Made))
	e.Bytes(r.Head)
	e.U32(uint32(len(r.Pages)))
	for _, p := range r.Pages {
		p.encode(&e)
	}
	return e.Out()
}

// UnmarshalReportBody strictly decodes a ReportBody of at most
// MaxReportBytes: a filter chain.UnmarshalFilter accepts, a head of at
// most MaxCoSigned bytes (not decoded), at most MaxReportPages pages
// (each as ReportPage) holding at most MaxReportRecords records, capped rows and
// alerts in all. It verifies nothing (the client's VerifyReport does,
// the order across pages included).
func UnmarshalReportBody(b []byte) (ReportBody, error) {
	d := wire.NewDec(b, MaxReportBytes)
	var r ReportBody
	copy(r.TeamID[:], d.Fixed(16))
	copy(r.Requester[:], d.Fixed(32))
	r.Filter = chain.DecodeFilter(d)
	r.Made = int64(d.U64())
	r.Head = d.Bytes(MaxCoSigned)
	n := d.U32()
	if d.Err() == nil && n > MaxReportPages {
		d.Fail(fmt.Errorf("%w: %d pages", errRecords, n))
	}
	left := MaxReportRecords
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		p := decodeReportPage(d, left, left)
		if d.Err() != nil {
			break
		}
		left -= len(p.Records) + len(p.Capped)
		for _, b := range p.Batches {
			left -= len(b.Alerts)
		}
		if left < 0 {
			d.Fail(fmt.Errorf("%w: more than %d records and alerts", errRecords, MaxReportRecords))
			break
		}
		r.Pages = append(r.Pages, p)
	}
	if err := d.Done(); err != nil {
		return ReportBody{}, err
	}
	return r, nil
}

// Flat is r's records and batches over its pages, in order, a batch
// going on over pages merged into one (its proofs in step).
func (r ReportBody) Flat() ([]ChainLeaf, []ReportBatch) {
	var recs []ChainLeaf
	var bs []ReportBatch
	for _, p := range r.Pages {
		recs = append(recs, p.Records...)
		for _, b := range p.Batches {
			if n := len(bs); n > 0 && bs[n-1].Index == b.Index && len(b.Record) == 0 && b.Gap == 0 {
				bs[n-1].Alerts = append(bs[n-1].Alerts, b.Alerts...)
				bs[n-1].Proofs = append(bs[n-1].Proofs, b.Proofs...)
				continue
			}
			b.Alerts, b.Proofs = slices.Clone(b.Alerts), slices.Clone(b.Proofs)
			bs = append(bs, b)
		}
	}
	return recs, bs
}
