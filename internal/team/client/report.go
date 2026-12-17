package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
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
// may see, the batches whose file was lost or changed, the overflow
// counts) are the server's word, signed by the report's maker: a batch's
// chain record commits to the whole batch, which no member gets, so they
// are not proven against the chain. VerifyReport returns them apart.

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
const maxReportPages = 1 << 16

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
			body, err = c.readReport(s, b, f)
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
	if len(out) > maxReportBytes {
		return nil, ErrReportTooLarge
	}
	sg, err := c.cfg.Keys.Sign(proto.DomainReport, out)
	if err != nil {
		return nil, err
	}
	return sg.Marshal(), nil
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
// when a page names another).
func (c *Client) readReport(s *session, b snapshot, f chain.Filter) (proto.ReportBody, error) {
	out := proto.ReportBody{TeamID: c.cfg.TeamID, Requester: c.cfg.Keys.KeyID(), Filter: f, Made: c.Now().Unix()}
	var ref chain.Ref
	q := proto.ChainRecordsReq{Filter: f}
	n, size := 0, 0
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: the server's report page %s", ErrRefused, fmt.Sprintf(format, a...))
	}
	for range maxReportPages {
		raw, err := s.call(proto.TypeChainRecords, q.Marshal())
		if err != nil {
			return out, err
		}
		l, err := proto.UnmarshalChainRecordList(raw)
		if err != nil {
			return out, refuse("is malformed: %v", err)
		}
		if out.Head == nil {
			ch, err := proto.UnmarshalCoSigned(l.Head)
			if err != nil {
				return out, fmt.Errorf("%w: malformed head: %v", ErrHead, err)
			}
			if err := c.acceptReportHead(b, ch); err != nil {
				return out, err
			}
			out.Head, ref = l.Head, logChainRef(ch.Head, c.cfg.TeamID)
		} else if !bytes.Equal(l.Head, out.Head) {
			return out, errHeadMoved
		}
		for _, r := range l.Records {
			if r.Index < q.After || len(out.Records) > 0 && r.Index <= out.Records[len(out.Records)-1].Index {
				return out, refuse("repeats a record or goes back (%d)", r.Index)
			}
			if _, err := checkReportRecord(r, ref, f); err != nil {
				return out, refuse("%v", err)
			}
			out.Records = append(out.Records, r)
			n, size = n+1, size+8+4+len(r.Leaf)+2+32*len(r.Proof)
		}
		for _, rb := range l.Batches {
			if err := checkReportBatch(rb, ref, f, c.cfg.TeamID); err != nil {
				return out, refuse("%v", err)
			}
			last := len(out.Batches) - 1
			switch {
			case rb.Index == q.After && q.Skip > 0: // the rest of a batch begun on the last page
				if last < 0 || out.Batches[last].Index != rb.Index || rb.Gap != 0 || rb.Overflow != nil {
					return out, refuse("goes on with batch %d wrongly", rb.Index)
				}
				out.Batches[last].Alerts = append(out.Batches[last].Alerts, rb.Alerts...)
			case rb.Index < q.After || last >= 0 && rb.Index <= out.Batches[last].Index:
				return out, refuse("repeats an alert batch or goes back (%d)", rb.Index)
			default:
				out.Batches = append(out.Batches, rb)
			}
			n, size = n+len(rb.Alerts), size+rb.Size()
		}
		if n > maxReportRecords || size > maxReportBytes {
			return out, ErrReportTooLarge
		}
		if !l.More {
			if l.Next != ref.Size {
				return out, refuse("ends at %d, not at the head's chain size %d", l.Next, ref.Size)
			}
			return out, nil
		}
		if l.Next > ref.Size || l.Next < q.After || l.Next == q.After && l.NextSkip <= q.Skip {
			return out, refuse("does not move on (%d/%d after %d/%d)", l.Next, l.NextSkip, q.After, q.Skip)
		}
		q.After, q.Skip = l.Next, l.NextSkip
	}
	return out, fmt.Errorf("%w: the server's report runs past %d pages", ErrRefused, maxReportPages)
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

// checkReportBatch checks one alert batch of a report: below ref's size,
// and each alert of team, sent in this batch and selected by f.
func checkReportBatch(rb proto.ReportBatch, ref chain.Ref, f chain.Filter, team [16]byte) error {
	if rb.Index >= ref.Size {
		return fmt.Errorf("alert batch %d is past the head's chain (%d records)", rb.Index, ref.Size)
	}
	for _, a := range rb.Alerts {
		if a.TeamID != team || a.Chain != rb.Index || !proto.AlertMatches(f, a) {
			return fmt.Errorf("alert batch %d holds an alert the filter does not select", rb.Index)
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
// proven in that chain. Batches are the server's word, signed by the
// report's maker, not proven (see Report): alerts with their batch's
// index (Alert.Chain), gaps and overflow counts.
type VerifiedReport struct {
	Signer     [32]byte
	SignerName string
	Filter     chain.Filter
	Made       time.Time
	Head       teamlog.TreeHead
	ChainSize  uint64
	Records    []ReportRecord
	Batches    []proto.ReportBatch
}

// VerifyReport checks a report (Report's output) offline, trusting no
// server: it is signed under DomainReport by a key in this vault's key
// history, for this team, its Requester is its signer; its head is of
// this team's log, its size within the log this vault verified
// (ErrReportStale when ahead: sync first) and its root that log's root
// at that size; the head's server signature is by a log node, and keys in
// the witness history (witHist) signed it, at least the current quorum;
// the signer was an admin (a team admin, or an admin of a scope) at the
// head's log size, by the role history; every record's inclusion proof
// verifies at the head's chain reference, and the filter selects every
// record and every alert.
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
	wits := maps.Clone(c.witHist)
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
	if err := checkReportHeadOffline(st, leaves, wits, ch); err != nil {
		return VerifiedReport{}, err
	}
	if !roles.AdminAt(sg.Signer, ch.Head.Size) {
		return refuse("its signer was not an admin at log size %d (or this vault's role history does not reach back to it)", ch.Head.Size)
	}
	ref := logChainRef(ch.Head, c.cfg.TeamID)
	node := st.Nodes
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
	for _, r := range body.Records {
		rec, err := checkReportRecord(r, ref, body.Filter)
		if err != nil {
			return refuse("%v", err)
		}
		out.Records = append(out.Records, ReportRecord{Index: r.Index, Record: rec, ActorName: name(rec.Actor),
			SubjectName: name(rec.Subject), ItemName: names[rec.Item]})
	}
	for _, rb := range body.Batches {
		if err := checkReportBatch(rb, ref, body.Filter, c.cfg.TeamID); err != nil {
			return refuse("%v", err)
		}
	}
	out.Batches = body.Batches
	return out, nil
}

// checkReportHeadOffline checks a report's head with no server: of this
// team's log, at a size within leaves (ErrReportStale past them) whose
// root it is; signed by a log node of st under teamlog.HeadDomain; and
// signed by at least st's quorum (and one) of the distinct keys in wits
// (every witness this vault saw): a bad signature by one of them refuses
// it, a signature by any other key is not counted. No freshness: a
// report is checked long after it was made.
func checkReportHeadOffline(st *teamlog.State, leaves [][32]byte, wits map[[32]byte]ed25519.PublicKey, ch teamlog.CoSigned) error {
	h := ch.Head
	switch {
	case h.TeamID != st.TeamID || h.GenesisHash != st.GenesisHash:
		return fmt.Errorf("%w: the report's head is of another team or log", ErrHead)
	case h.Size > uint64(len(leaves)):
		return ErrReportStale
	case h.Size == 0 || merkle.Root(leaves[:h.Size]) != h.Root:
		return fmt.Errorf("%w: the report's head is not of the log this vault verified", ErrHead)
	}
	want := h.Marshal()
	signs := func(s wire.Signed) bool { return s.Domain == teamlog.HeadDomain && bytes.Equal(s.Body, want) }
	server := false
	for _, n := range st.Nodes {
		if n.Role == teamlog.RoleLog && wire.KeyID(n.Key) == ch.Server.Signer && signs(ch.Server) && ch.Server.Verify(n.Key) == nil {
			server = true
		}
	}
	if !server {
		return fmt.Errorf("%w: the report's head is not signed by the team's log node", ErrHead)
	}
	counted := map[[32]byte]bool{}
	for _, s := range ch.Witnesses {
		pub, ok := wits[s.Signer]
		if !ok {
			continue
		}
		if !signs(s) || s.Verify(pub) != nil {
			return fmt.Errorf("%w: the report's head has a bad witness signature", ErrHead)
		}
		counted[s.Signer] = true
	}
	if len(counted) == 0 || len(counted) < int(st.Quorum) {
		return fmt.Errorf("%w: the report's head has %d witness signatures, the quorum is %d", ErrHead, len(counted), st.Quorum)
	}
	return nil
}
