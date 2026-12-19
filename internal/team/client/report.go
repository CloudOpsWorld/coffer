package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Signed audit reports (Task 11). Report reads, page by page, the chain
// records one filter selects that this member may read (TypeChainRecords)
// at one published co-signed head, checks the head as Sync does and every
// record's inclusion proof, and signs what it read (proto.ReportBody,
// DomainReport). VerifyReport checks a report offline against the log
// this vault verified: no trust in the server.
//
// The alert batches a report holds (the alerts about members its maker
// may see, the overflow counts) are each proven in their batch's
// commitment, whose root the batch's chain record holds (proto.BatchProof,
// T11-5); a batch whose file was lost or changed (a gap) is the server's
// word. Every page is signed by the log node with its request
// (DomainReportPage, T11-6) and kept in the report, so the pages chain
// from the first to the last as the server served them: a record left
// out is the server's doing or the maker's, and which can be told.
// Completeness is not proven: the server chooses what it serves.

var (
	// ErrReportTooLarge: the report would hold more than
	// proto.MaxReportRecords records and alerts, or more than
	// proto.MaxReportBytes.
	ErrReportTooLarge = errors.New("team: too many records: narrow it with --since")
	// ErrReportStale: the report's head is ahead of the log this vault
	// verified (sync, then make or check it again).
	ErrReportStale = errors.New("team: the report's head is newer than the log this vault verified; sync and try again")
)

// Report caps (vars for tests): the records and alerts, and the bytes, of
// one report.
var (
	maxReportRecords = proto.MaxReportRecords
	maxReportBytes   = proto.MaxReportBytes
)

// maxReportRestarts is how many times Report starts again when the
// server's head moves between pages.
const maxReportRestarts = 3

// maxReportPages bounds the pages of one read (each moves the cursor on).
const maxReportPages = proto.MaxReportPages

// errHeadMoved: a page named another head than the first page's.
var errHeadMoved = errors.New("team: the server's head moved during the report")

// Report makes a signed report of the records f selects that this member
// may read: every page of the server's answer at one published head (a
// page naming another head starts the read again, at most
// maxReportRestarts times), the head checked as Sync checks a head (at
// the log this vault verified: ErrReportStale when it is ahead, sync
// first), each record's inclusion proof against the head's chain
// reference and the filter, each batch alert's filter. Only an admin's
// report is accepted by VerifyReport, so a member who is not an admin
// (a team admin, or an admin of some scope) is refused before any
// request (ErrNotAdmin). Past maxReportRecords records and alerts or
// maxReportBytes it is refused (ErrReportTooLarge). It returns the
// wire.Signed report, signed with Keys.Sign.
func (c *Client) Report(ctx context.Context, f chain.Filter) ([]byte, error) {
	return c.ReportWithin(ctx, f, maxReportBytes)
}

// ReportWithin is Report with a report of at most limit bytes (at most
// proto.MaxReportBytes): a larger one is refused before it is signed
// (ErrReportTooLarge), so no report is made that its reader cannot take
// (T11-3: the agent's bound on what it verifies).
func (c *Client) ReportWithin(ctx context.Context, f chain.Filter, limit int) ([]byte, error) {
	limit = min(limit, maxReportBytes)
	if _, err := chain.UnmarshalFilter(f.Marshal()); err != nil {
		return nil, err
	}
	b := c.snap()
	if b.st == nil {
		return nil, ErrNoHead
	}
	me := c.cfg.Keys.KeyID()
	if !anyAdmin(b.st, me) {
		return nil, fmt.Errorf("%w: reports are made by admins", ErrNotAdmin)
	}
	var body proto.ReportBody
	err := c.do(ctx, func(s *session) error {
		for range maxReportRestarts + 1 {
			var err error
			body, err = c.readReport(s, b, f, limit)
			if !errors.Is(err, errHeadMoved) {
				return err
			}
		}
		return fmt.Errorf("%w: the server's head kept moving; try again", ErrRefused)
	})
	if err != nil {
		return nil, err
	}
	out := body.Marshal()
	// The signed report's size, its signature's length (64) included, is
	// known before signing: none is signed that is refused.
	sized := wire.Signed{Domain: proto.DomainReport, Body: out, Sig: make([]byte, 64)}
	if len(sized.Marshal()) > limit {
		return nil, ErrReportTooLarge
	}
	sg, err := c.cfg.Keys.Sign(proto.DomainReport, out)
	if err != nil {
		return nil, err
	}
	if rep := sg.Marshal(); len(rep) <= limit {
		return rep, nil
	}
	return nil, ErrReportTooLarge
}

// anyAdmin reports whether id is a team admin or an admin of some scope
// on st.
func anyAdmin(st *teamlog.State, id [32]byte) bool {
	if st.TeamAdmins[id] {
		return true
	}
	for sc := range st.Scopes {
		if st.Scopes[sc][id] {
			return true
		}
	}
	return false
}

// readReport reads every page of f's records at one head (errHeadMoved
// when a page names another), checking each as VerifyReport will
// (pageChain) against the log nodes of the log this vault verified.
func (c *Client) readReport(s *session, b snapshot, f chain.Filter, limit int) (proto.ReportBody, error) {
	out := proto.ReportBody{TeamID: c.cfg.TeamID, Requester: c.cfg.Keys.KeyID(), Filter: f, Made: c.Now().Unix()}
	var pc *pageChain
	q := proto.ChainRecordsReq{Filter: f}
	size := 0
	for range maxReportPages {
		raw, err := s.call(proto.TypeChainRecords, q.Marshal())
		if err != nil {
			return out, err
		}
		l, err := proto.UnmarshalChainRecordList(raw)
		if err != nil {
			return out, fmt.Errorf("%w: the server's report page is malformed: %v", ErrRefused, err)
		}
		if out.Head == nil {
			ch, err := proto.UnmarshalCoSigned(l.Head)
			if err != nil {
				return out, fmt.Errorf("%w: malformed head: %v", ErrHead, err)
			}
			if err := c.acceptReportHead(b, ch); err != nil {
				return out, err
			}
			out.Head = l.Head
			pc = newPageChain(out, logChainRef(ch.Head, c.cfg.TeamID), b.st.Nodes)
		} else if !bytes.Equal(l.Head, out.Head) {
			return out, errHeadMoved
		}
		pg := l.Page()
		if err := pc.add(pg); err != nil {
			return out, fmt.Errorf("%w: the server's report page %v", ErrRefused, err)
		}
		out.Pages = append(out.Pages, pg)
		size += len(pg.Entries()) + 9 + 4 + len(pg.Token) + 4 + len(pg.Sig)
		if pc.n > maxReportRecords || size > limit {
			return out, ErrReportTooLarge
		}
		if !l.More {
			if err := pc.done(); err != nil {
				return out, fmt.Errorf("%w: the server's report page %v", ErrRefused, err)
			}
			return out, nil
		}
		q.After, q.Token = l.Next, l.Token
	}
	return out, fmt.Errorf("%w: the server's report runs past %d pages", ErrRefused, maxReportPages)
}

// pageChain checks a report's pages in order (readReport as it reads
// them, VerifyReport from the report): each signed by one of nodes (the
// log nodes at the head's size: newPageChain keeps the RoleLog ones of
// the nodes it is given, as CheckHeadSigners does, T11-7) under DomainReportPage with its request
// (the last page's cursor: the first page's the start), its records and
// batches each in order (checkReportRecord, checkReportBatch: every
// alert proven, T11-5), the cursor moving on, and (done) the last page
// ending the chain at the head's size with More unset. It keeps the
// records and the batches (a batch over pages merged), and counts the
// records and alerts (n).
type pageChain struct {
	body    proto.ReportBody
	ref     chain.Ref
	nodes   []teamlog.Node
	after   uint64
	token   []byte
	ended   bool
	n       int
	lastRec int64
	records []proto.ChainLeaf
	recs    []chain.Record
	batches []proto.ReportBatch
	root    [32]byte // the last batch's root
	capped  []CappedSummary
	lastRow int64
}

// CappedSummary is the capped rows of a verified by-item report for one
// member and version (T12-5), over its pages: K events past the
// per-version caps, in the by-member report; First is the first row's
// proven event record, at index Index.
type CappedSummary struct {
	Index      uint64
	First      chain.Record
	K          uint64
	MemberName string
}

func newPageChain(body proto.ReportBody, ref chain.Ref, nodes []teamlog.Node) *pageChain {
	var logs []teamlog.Node
	for _, n := range nodes {
		if n.Role == teamlog.RoleLog {
			logs = append(logs, n)
		}
	}
	return &pageChain{body: body, ref: ref, nodes: logs, lastRec: -1, lastRow: -1}
}

func (pc *pageChain) add(p proto.ReportPage) error {
	if pc.ended {
		return errors.New("goes on after the last page")
	}
	sum := proto.PageSummary(pc.body.TeamID, pc.body.Requester, pc.body.Filter, pc.body.Head, pc.after, pc.token, p)
	signed := false
	for _, nd := range pc.nodes {
		sg := wire.Signed{Alg: wire.AlgEd25519, Signer: wire.KeyID(nd.Key), Domain: proto.DomainReportPage, Body: sum, Sig: p.Sig}
		if sg.Verify(nd.Key) == nil {
			signed = true
			break
		}
	}
	if !signed {
		return fmt.Errorf("after %d is not signed by a log node with its request", pc.after)
	}
	end := p.Next // the page's records and capped rows are below it
	if !p.More {
		end = pc.ref.Size
	}
	for _, r := range p.Records {
		if r.Index < pc.after || r.Index >= end || int64(r.Index) <= pc.lastRec {
			return fmt.Errorf("has a record out of its range or order (%d)", r.Index)
		}
		rec, err := checkReportRecord(r, pc.ref, pc.body.Filter)
		if err != nil {
			return err
		}
		pc.records, pc.recs, pc.lastRec = append(pc.records, r), append(pc.recs, rec), int64(r.Index)
		pc.n++
	}
	for _, rb := range p.Batches {
		last := len(pc.batches) - 1
		if rb.Index == pc.after && len(pc.token) > 0 { // the rest of a batch begun on the last page
			if last < 0 || pc.batches[last].Index != rb.Index || rb.Gap != 0 || len(rb.Record) != 0 || rb.Overflow != nil {
				return fmt.Errorf("goes on with batch %d wrongly", rb.Index)
			}
			if err := checkBatchAlerts(rb, pc.root, pc.ref, pc.body.Filter, pc.body.TeamID); err != nil {
				return err
			}
			pc.batches[last].Alerts = append(pc.batches[last].Alerts, rb.Alerts...)
			pc.batches[last].Proofs = append(pc.batches[last].Proofs, rb.Proofs...)
		} else {
			if rb.Index < pc.after || last >= 0 && rb.Index <= pc.batches[last].Index {
				return fmt.Errorf("repeats an alert batch or goes back (%d)", rb.Index)
			}
			root, err := checkReportBatch(rb, pc.ref, pc.body.Filter, pc.body.TeamID)
			if err != nil {
				return err
			}
			rb.Alerts, rb.Proofs = slices.Clone(rb.Alerts), slices.Clone(rb.Proofs)
			pc.batches, pc.root = append(pc.batches, rb), root
		}
		pc.n += len(rb.Alerts)
	}
	type memberV struct {
		member [32]byte
		v      uint64
	}
	seen := map[memberV]bool{}
	for _, c := range p.Capped {
		if c.Leaf.Index < pc.after || c.Leaf.Index >= end || int64(c.Leaf.Index) <= pc.lastRow {
			return fmt.Errorf("has a capped row out of its range or order (%d)", c.Leaf.Index)
		}
		rec, err := checkCappedRow(c, pc.ref, pc.body.Filter)
		if err != nil {
			return err
		}
		if k := (memberV{rec.Actor, rec.V}); seen[k] {
			return fmt.Errorf("has two capped rows of one member and version (%d)", c.Leaf.Index)
		} else {
			seen[k] = true
		}
		pc.lastRow = int64(c.Leaf.Index)
		pc.n++
		j := slices.IndexFunc(pc.capped, func(s CappedSummary) bool { return s.First.Actor == rec.Actor && s.First.V == rec.V })
		if j < 0 {
			pc.capped = append(pc.capped, CappedSummary{Index: c.Leaf.Index, First: rec})
			j = len(pc.capped) - 1
		}
		pc.capped[j].K += uint64(c.K)
	}
	switch {
	case !p.More:
		if p.Next != pc.ref.Size {
			return fmt.Errorf("ends at %d, not at the head's chain size %d", p.Next, pc.ref.Size)
		}
		pc.ended = true
	case p.Next > pc.ref.Size || p.Next < pc.after || p.Next == pc.after && bytes.Equal(p.Token, pc.token):
		return fmt.Errorf("does not move on (%d after %d)", p.Next, pc.after)
	}
	pc.after, pc.token = p.Next, p.Token
	return nil
}

// done reports whether the pages ended (the last with More unset).
func (pc *pageChain) done() error {
	if !pc.ended {
		return errors.New("ends before its last page")
	}
	return nil
}

// acceptReportHead checks ch as Sync checks the newest head, at the log
// this vault verified (b): for its size (ErrReportStale when ahead, an
// older one refused), its root, teamlog.CheckHead (the log node's
// signature, a quorum of the witnesses, freshness), and no chain shrunk
// or forked since the head accepted last.
func (c *Client) acceptReportHead(b snapshot, ch teamlog.CoSigned) error {
	switch {
	case ch.Head.Size > uint64(len(b.leaves)):
		return ErrReportStale
	case ch.Head.Size < uint64(len(b.leaves)):
		return fmt.Errorf("%w: the report's head (size %d) is older than the log this vault verified (size %d)", ErrHead, ch.Head.Size, len(b.leaves))
	case ch.Head.Root != merkle.Root(b.leaves):
		return fmt.Errorf("%w: the report's head is not the root of the log this vault verified (a fork)", ErrHead)
	}
	if err := teamlog.CheckHead(b.st, b.st, ch, c.Now()); err != nil {
		return headErr("report head", err)
	}
	if b.head != nil {
		if err := teamlog.CheckChainGrowth(b.head.Head, ch.Head); err != nil {
			return headErr("report head", err)
		}
	}
	return nil
}

// checkReportRecord checks one record of a report: below ref's size, its
// inclusion proof at ref, it decodes, it is not an alert batch (no one
// reads one) and f selects it.
func checkReportRecord(r proto.ChainLeaf, ref chain.Ref, f chain.Filter) (chain.Record, error) {
	if r.Index >= ref.Size {
		return chain.Record{}, fmt.Errorf("record %d is past the head's chain (%d records)", r.Index, ref.Size)
	}
	if err := merkle.VerifyInclusion(r.Index, ref.Size, chain.LeafHash(r.Leaf), r.Proof, ref.Root); err != nil {
		return chain.Record{}, fmt.Errorf("record %d: inclusion proof: %v", r.Index, err)
	}
	rec, err := chain.Unmarshal(r.Leaf)
	if err != nil {
		return chain.Record{}, fmt.Errorf("record %d: %v", r.Index, err)
	}
	if rec.Kind == chain.KindAlertBatch || !f.Match(rec) {
		return chain.Record{}, fmt.Errorf("record %d (%s) is not one the filter selects", r.Index, rec.Kind)
	}
	return rec, nil
}

// checkCappedRow checks a capped row (T12-5) of a by-item report: its
// leaf proven as a record (checkReportRecord: of the filter's item), and a
// member's audit event.
func checkCappedRow(c proto.CappedRow, ref chain.Ref, f chain.Filter) (chain.Record, error) {
	if f.By != chain.ByItem {
		return chain.Record{}, fmt.Errorf("capped row %d in a report not by item", c.Leaf.Index)
	}
	rec, err := checkReportRecord(c.Leaf, ref, f)
	if err != nil {
		return chain.Record{}, fmt.Errorf("capped row: %v", err)
	}
	if rec.Kind != chain.KindEvent || rec.Actor == ([32]byte{}) {
		return chain.Record{}, fmt.Errorf("capped row %d is not a member's event (%s)", c.Leaf.Index, rec.Kind)
	}
	return rec, nil
}

// checkReportBatch checks the first part of one alert batch of a report
// and returns the batch's root: below ref's size; a gap holds nothing
// (and is the server's word); else its record is included at ref at its
// index, an alert batch record whose body's digest is the record's, and
// every alert and the overflow counts are proven against that root
// (checkBatchAlerts).
func checkReportBatch(rb proto.ReportBatch, ref chain.Ref, f chain.Filter, team [16]byte) ([32]byte, error) {
	if rb.Index >= ref.Size {
		return [32]byte{}, fmt.Errorf("alert batch %d is past the head's chain (%d records)", rb.Index, ref.Size)
	}
	if rb.Gap != 0 {
		return [32]byte{}, nil // nothing to prove: the decoder left it empty
	}
	if err := merkle.VerifyInclusion(rb.Index, ref.Size, chain.LeafHash(rb.Record), rb.RecordProof, ref.Root); err != nil {
		return [32]byte{}, fmt.Errorf("alert batch %d: its record's inclusion proof: %v", rb.Index, err)
	}
	rec, err := chain.Unmarshal(rb.Record)
	if err != nil || rec.Kind != chain.KindAlertBatch {
		return [32]byte{}, fmt.Errorf("alert batch %d: its record is not an alert batch's", rb.Index)
	}
	body, err := proto.UnmarshalAlertBatchRecord(rec.Body)
	if err != nil || body.Digest != rec.Digest {
		return [32]byte{}, fmt.Errorf("alert batch %d: its record's body does not hold its digest", rb.Index)
	}
	if len(rb.Overflow) > 0 {
		if err := rb.OverflowProof.Verify(proto.OverflowLeaf(rb.OverflowProof.Salt, rb.Overflow), rec.Digest); err != nil {
			return [32]byte{}, fmt.Errorf("alert batch %d: its overflow counts are not proven: %v", rb.Index, err)
		}
	}
	return rec.Digest, checkBatchAlerts(rb, rec.Digest, ref, f, team)
}

// checkBatchAlerts checks each alert of a batch part: of team, sent in
// this batch, selected by f, and proven against the batch's root.
func checkBatchAlerts(rb proto.ReportBatch, root [32]byte, ref chain.Ref, f chain.Filter, team [16]byte) error {
	if len(rb.Proofs) != len(rb.Alerts) {
		return fmt.Errorf("alert batch %d: %d proofs for %d alerts", rb.Index, len(rb.Proofs), len(rb.Alerts))
	}
	for k, a := range rb.Alerts {
		if a.TeamID != team || a.Chain != rb.Index || !proto.AlertMatches(f, a) {
			return fmt.Errorf("alert batch %d holds an alert the filter does not select", rb.Index)
		}
		if err := rb.Proofs[k].Verify(proto.AlertLeaf(rb.Proofs[k].Salt, a), root); err != nil {
			return fmt.Errorf("alert batch %d: alert %d is not proven in its batch: %v", rb.Index, k, err)
		}
	}
	return nil
}

// ReportRecord is one record of a verified report, with the names this
// vault knows (empty where not known): its actor's and subject's (or
// "server" for the log node's own records) and its item's.
type ReportRecord struct {
	Index uint64
	chain.Record
	ActorName, SubjectName, ItemName string
}

// VerifiedReport is a report VerifyReport accepted: who signed it (an
// admin at the head's log size) and when (its own clock), the filter, the
// head it was read at and the chain's size there, and the records, each
// proven in that chain. Batches are the alerts with their batch's index
// (Alert.Chain) and the overflow counts, each proven in its batch's
// record (T11-5), and the gaps (the server's word). Pages is how many
// pages the server signed (T11-6). That the server served all it should
// have is not proven.
type VerifiedReport struct {
	Signer     [32]byte
	SignerName string
	Filter     chain.Filter
	Made       time.Time
	Head       teamlog.TreeHead
	ChainSize  uint64
	Records    []ReportRecord
	Batches    []proto.ReportBatch
	// Capped is a by-item report's events past the per-version caps,
	// by member and version (T12-5): the server's count, each with one
	// such event proven.
	Capped []CappedSummary
	Pages  int
}

// VerifyReport checks a report (Report's output) offline, trusting no
// server: it is signed under DomainReport by a key in this vault's key
// history, for this team, its Requester is its signer; its head is of
// this team's log, its size within the log this vault verified
// (ErrReportStale when ahead: sync first) and its root that log's root
// at that size; the head is signed as the log's heads were at its size (a
// log node then, and at least that size's quorum of that size's
// witnesses: the role history's signer set, T11-4); it was not made before
// its head (MaxHeadSkew allowed);
// the signer was an admin (a team admin, or an admin of a scope) at the
// head's log size, by the role history; every page is signed by a log
// node at that size with its request, the pages chaining from the start
// to the head's chain size (T11-6); every record's inclusion proof
// verifies at the head's chain reference, every alert and overflow count
// is proven in its batch's record (T11-5), and the filter selects every
// record and every alert; a by-item report's capped rows each prove a
// member's event on the item in its page's range, one per member and
// version a page (T12-5).
func (c *Client) VerifyReport(b []byte) (VerifiedReport, error) {
	refuse := func(format string, a ...any) (VerifiedReport, error) {
		return VerifiedReport{}, fmt.Errorf("%w: report: %s", ErrRefused, fmt.Sprintf(format, a...))
	}
	sg, err := wire.UnmarshalSigned(b)
	if err != nil || sg.Domain != proto.DomainReport {
		return refuse("not a signed report")
	}
	c.mu.Lock()
	st, leaves, roles := c.st, c.leaves[:len(c.leaves):len(c.leaves)], c.roles.Clip()
	pub, known := c.keyHist[sg.Signer]
	names, members := maps.Clone(c.names), maps.Clone(c.nameHist)
	c.mu.Unlock()
	if st == nil {
		return VerifiedReport{}, ErrNoHead
	}
	if !known {
		return refuse("signed by a key this vault does not know")
	}
	if err := sg.Verify(pub.Sign); err != nil {
		return refuse("signature: %v", err)
	}
	body, err := proto.UnmarshalReportBody(sg.Body)
	if err != nil {
		return refuse("malformed: %v", err)
	}
	if body.TeamID != c.cfg.TeamID || body.Requester != sg.Signer {
		return refuse("for another team, or not signed by its maker")
	}
	ch, err := proto.UnmarshalCoSigned(body.Head)
	if err != nil {
		return refuse("malformed head: %v", err)
	}
	signers, err := checkReportHeadOffline(st, leaves, &roles, ch)
	if err != nil {
		return VerifiedReport{}, err
	}
	if body.Made < ch.Head.Time-int64(teamlog.MaxHeadSkew/time.Second) {
		return refuse("made (%s) before its own head (%s)", time.Unix(body.Made, 0).UTC().Format(time.RFC3339),
			time.Unix(ch.Head.Time, 0).UTC().Format(time.RFC3339))
	}
	if !roles.AdminAt(sg.Signer, ch.Head.Size) {
		return refuse("its signer was not an admin at log size %d (or this vault's role history does not reach back to it)", ch.Head.Size)
	}
	ref := logChainRef(ch.Head, c.cfg.TeamID)
	node := append(slices.Clone(signers.Nodes), st.Nodes...)
	name := func(id [32]byte) string {
		if id == ([32]byte{}) {
			return ""
		}
		for _, n := range node {
			if wire.KeyID(n.Key) == id {
				return "server"
			}
		}
		return members[id]
	}
	out := VerifiedReport{Signer: sg.Signer, SignerName: members[sg.Signer], Filter: body.Filter, Made: time.Unix(body.Made, 0),
		Head: ch.Head, ChainSize: ref.Size}
	pc := newPageChain(body, ref, signers.Nodes)
	for k, p := range body.Pages {
		if err := pc.add(p); err != nil {
			return refuse("page %d %v", k+1, err)
		}
	}
	if err := pc.done(); err != nil {
		return refuse("%v", err)
	}
	for j, r := range pc.records {
		rec := pc.recs[j]
		out.Records = append(out.Records, ReportRecord{Index: r.Index, Record: rec, ActorName: name(rec.Actor),
			SubjectName: name(rec.Subject), ItemName: names[rec.Item]})
	}
	for _, s := range pc.capped {
		s.MemberName = name(s.First.Actor)
		out.Capped = append(out.Capped, s)
	}
	out.Batches, out.Pages = pc.batches, len(body.Pages)
	return out, nil
}

// checkReportHeadOffline checks a report's head with no server: of this
// team's log, at a size within leaves (ErrReportStale past them) whose
// root it is; signed as the log's heads were signed at that size
// (teamlog.CheckHeadSigners with the role history's signer set there,
// T11-4): by a log node of that size, and by at least that size's quorum
// of that size's witnesses (a key removed before it, or added after it,
// is not counted). It returns that signer set. No freshness: a report is
// checked long after it was made.
func checkReportHeadOffline(st *teamlog.State, leaves [][32]byte, roles *teamlog.RoleHistory, ch teamlog.CoSigned) (teamlog.Signers, error) {
	h := ch.Head
	switch {
	case h.TeamID != st.TeamID || h.GenesisHash != st.GenesisHash:
		return teamlog.Signers{}, fmt.Errorf("%w: the report's head is of another team or log", ErrHead)
	case h.Size > uint64(len(leaves)):
		return teamlog.Signers{}, ErrReportStale
	case h.Size == 0 || merkle.Root(leaves[:h.Size]) != h.Root:
		return teamlog.Signers{}, fmt.Errorf("%w: the report's head is not of the log this vault verified", ErrHead)
	}
	set, ok := roles.SignersAt(h.Size)
	if !ok {
		return teamlog.Signers{}, fmt.Errorf("%w: this vault's history of the log's signers does not reach back to the report's head (size %d)", ErrHead, h.Size)
	}
	if err := teamlog.CheckHeadSigners(ch, set.Nodes, set.Witnesses, set.Quorum); err != nil {
		return teamlog.Signers{}, fmt.Errorf("%w: the report's head, as the log was signed at size %d: %v", ErrHead, h.Size, err)
	}
	return set, nil
}
