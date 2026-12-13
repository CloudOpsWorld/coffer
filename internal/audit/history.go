package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Per-item history (spec §7, Q6). The current log is verified in full
// against the vault's head first; a failure is an ErrTampered error and no
// history at all. Side logs in the same directory (quarantined and
// moved-aside logs, see SideLogs) of this vault are shown only if the
// current log anchors them: a keyed entry of it records the side file's
// name and SHA-256 (the keyed log-rebased entry, or the keyed restore or
// enroll entry that starts the log). The SHA-256 covers the file's tail,
// which no head covers. The quarantined file named by log-rebased is in
// addition verified against the old head that entry records.
//
// Only an entry written under the log key (Keyed) is shown as verified.
// Unkeyed entries are SHA-256 chained only: anyone who can write the file
// can append one, and a later keyed entry (a seal at the next unlock)
// only protects it from later edits, it says nothing about who wrote it
// (final review FR-1). The agent's own unkeyed item entries are refusals
// (KindDenied); verification treats any other unkeyed item entry as
// tampering. Unkeyed item entries are shown apart, behind gap markers,
// flagged Unverified: those before the log's last keyed entry also
// Sealed, those after it not. Where a log starts somewhere other than the
// vault's creation, a gap marker says why history is missing, so a gap is
// never silent.

// Record is one line of an item's history: an event, or a gap marker
// saying why history is missing at that point.
type Record struct {
	Source string    `json:"source"`        // "audit.log" or a side log's file name
	Gap    string    `json:"gap,omitempty"` // set: a gap marker (why history is missing here); Event nil
	Time   time.Time `json:"time"`
	Event  *Event    `json:"event,omitempty"`
	// Unverified: the event was not written under the log key (an unkeyed
	// entry), so who wrote it cannot be verified; shown after a gap marker
	// saying so.
	Unverified bool `json:"unverified,omitempty"`
	// Sealed: an Unverified event that a later keyed entry covers through
	// the Prev chain, so it cannot be edited or dropped without
	// verification noticing; it is still not authenticated.
	Sealed bool `json:"sealed,omitempty"`
}

// History is the verified history of one item.
type History struct {
	ItemID    string   `json:"item_id"`
	Records   []Record `json:"records"`
	Truncated bool     `json:"truncated,omitempty"`
}

// History limits: the default and the largest number of events returned.
const (
	DefaultHistoryLimit = 100
	MaxHistoryLimit     = 1000
)

// Gap marker texts.
const (
	gapRestore = "log started fresh at a restore from backup; history between the backup and the " +
		"restore is in the log of the machine the backup came from"
	gapAdopted = "vault adopted from another machine (device transfer); earlier history is in that " +
		"machine's log, not reachable from here"
	gapUnanchored = "side log is not anchored by the current log; its tail cannot be verified"
)

// sideLogLabels are the suffixes (after "<base>.") of side log names:
// audit.Quarantine and the CLI's moveAsideLog (restore, init).
var sideLogLabels = []string{"tampered-", "before-restore-", "previous-"}

// SideLogs returns the side logs of the log at path: the regular files
// <base>.tampered-*, <base>.before-restore-* and <base>.previous-* in its
// directory, sorted.
func SideLogs(path string) ([]string, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range ents {
		if !d.Type().IsRegular() {
			continue
		}
		n := d.Name()
		for _, l := range sideLogLabels {
			if p := base + "." + l; strings.HasPrefix(n, p) && len(n) > len(p) {
				out = append(out, filepath.Join(dir, n))
				break
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

const (
	movedAsidePrefix = "previous audit.log moved aside to "
	movedAsideSHA    = " (sha256 "
)

// MovedAsideText describes a log moved out of the way (name, hex SHA-256
// of its content) for the Key of the restore or enroll entry that starts
// the new log. ItemHistory reads it back to anchor the moved-aside file.
func MovedAsideText(name, sha256Hex string) string {
	return movedAsidePrefix + name + movedAsideSHA + sha256Hex + ")"
}

// parseMovedAside parses exactly what MovedAsideText writes.
func parseMovedAside(s string) (name, sha256Hex string, ok bool) {
	rest, ok1 := strings.CutPrefix(s, movedAsidePrefix)
	rest, ok2 := strings.CutSuffix(rest, ")")
	i := strings.LastIndex(rest, movedAsideSHA)
	if !ok1 || !ok2 || i <= 0 {
		return "", "", false
	}
	name, sha256Hex = rest[:i], rest[i+len(movedAsideSHA):]
	if len(sha256Hex) != 2*sha256.Size || strings.Trim(sha256Hex, "0123456789abcdef") != "" {
		return "", "", false
	}
	return name, sha256Hex, true
}

// anchor is a side file recorded by a keyed entry of the current log.
type anchor struct {
	name, sha string
	at        time.Time // time of the recording entry
	rebased   bool      // named by log-rebased: verified against the old head below
	headSeq   uint64
	headMAC   []byte
	headErr   bool // the old head could not be read
}

// ring keeps the newest MaxHistoryLimit events pushed to it, oldest
// first, and counts every event pushed (total), so a marker can say how
// many there were however many are kept. A push never shifts the kept
// events.
type ring struct {
	buf   []Event
	start int // index of the oldest kept event once buf is full
	total int
}

func (r *ring) push(e Event) {
	r.total++
	if len(r.buf) < MaxHistoryLimit {
		r.buf = append(r.buf, e)
		return
	}
	r.buf[r.start] = e
	r.start = (r.start + 1) % len(r.buf)
}

// events returns the kept events, oldest first.
func (r *ring) events() []Event {
	return append(slices.Clone(r.buf[r.start:]), r.buf[:r.start]...)
}

func (r *ring) dropped() bool { return r.total > len(r.buf) }

// logView is what a verified pass over one log keeps. Of the item's
// events at or after since, it keeps the newest MaxHistoryLimit keyed
// ones (verified), unkeyed ones up to the last keyed entry (sealed) and
// unkeyed ones after it (unsealed), each counted in full, so memory stays
// bounded however large the log.
type logView struct {
	first, second *Event
	verified      ring   // the item's keyed events
	sealed        ring   // the item's unkeyed events, up to the last keyed entry
	unsealed      ring   // the item's unkeyed events, after the last keyed entry
	lastKeyed     uint64 // seq of the last keyed entry (0: none)
	anchors       []anchor
}

// dropped reports events (verified or not) dropped by the bound.
func (v *logView) dropped() bool {
	return v.verified.dropped() || v.sealed.dropped() || v.unsealed.dropped()
}

// startsLog reports whether e is the entry that starts the log: entry 1,
// or the one after the quarantine marker (and its log-rebased entry).
func startsLog(e *Event, first, second *Event) bool {
	switch {
	case e.Seq == 1:
		return true
	case first == nil || first.Kind != KindLogQuarantined:
		return false
	case e.Seq == 2:
		return e.Kind != KindLogRebased
	}
	return e.Seq == 3 && second != nil && second.Kind == KindLogRebased
}

// bookkeeping kinds carry a SHA-256 in ItemID, never an item id.
func bookkeeping(kind string) bool {
	return kind == KindLogQuarantined || kind == KindLogRebased || kind == KindLogRecovered
}

// clipped is e with every string field cut to the writer's cap
// (capField). Readers accept lines of up to 1 MiB, so an entry the agent
// did not write can carry far larger fields; what history keeps is
// clipped (final review FR-2). Verification has already run on the raw
// line, so the verdict is unchanged.
func clipped(e *Event) Event {
	c := *e
	for _, p := range []*string{&c.Kind, &c.Item, &c.ItemID, &c.Requester, &c.Decision, &c.Method, &c.Key, &c.Field, &c.Action} {
		*p = capField(*p)
	}
	return c
}

// scanLog verifies the log read from r and returns what history needs of
// it. Nothing is returned unless the whole log verifies.
func scanLog(r io.Reader, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string, since time.Time, o verifyOpts) (logView, error) {
	var v logView
	o.visit = func(e *Event) {
		switch e.Seq {
		case 1:
			c := clipped(e)
			v.first = &c
		case 2:
			c := clipped(e)
			v.second = &c
		}
		if e.ItemID == itemID && !bookkeeping(e.Kind) && !e.Time.Before(since) {
			if e.Keyed {
				v.verified.push(clipped(e))
			} else {
				v.unsealed.push(clipped(e))
			}
		}
		if !e.Keyed {
			return // an anchor only from an entry the log key authenticates
		}
		// A keyed entry seals everything before it against later edits
		// (Prev chain); it does not authenticate the unkeyed ones.
		v.lastKeyed = e.Seq
		if v.unsealed.total > 0 {
			for _, u := range v.unsealed.events() {
				v.sealed.push(u)
			}
			v.sealed.total += v.unsealed.total - len(v.unsealed.buf) // counted, not kept
			v.unsealed = ring{}
		}
		switch e.Kind {
		case KindLogRebased:
			// Its name and SHA-256 equal the log-quarantined entry's (checked
			// by the verifier); it adds the old head.
			a := anchor{name: e.Item, sha: e.ItemID, at: e.Time, rebased: true}
			hs, err1 := strconv.ParseUint(e.Decision, 10, 64)
			hm, err2 := hex.DecodeString(e.Method)
			a.headSeq, a.headMAC, a.headErr = hs, hm, err1 != nil || err2 != nil
			v.anchors = append(v.anchors, a)
		case KindRestore, KindEnroll:
			if !startsLog(e, v.first, v.second) {
				break
			}
			if n, s, ok := parseMovedAside(e.Key); ok {
				v.anchors = append(v.anchors, anchor{name: n, sha: s, at: e.Time})
			}
		}
	}
	if _, err := verifyEntries(r, vaultID, keys, headSeq, headMAC, o); err != nil {
		return logView{}, err
	}
	return v, nil
}

// startGap is the gap marker for where a log starts (entry 1, and entry 2
// after a quarantine), or "" if it starts at the vault's creation.
func startGap(first, second *Event) string {
	if first == nil {
		return ""
	}
	at := first.Time.UTC().Format(time.RFC3339)
	switch first.Kind {
	case KindEnroll:
		return ""
	case KindRestore:
		return gapRestore
	case KindEnrollComplete:
		return gapAdopted
	case KindLogQuarantined:
		// enroll-complete on a machine with a leftover log quarantines it
		// and starts the adopted vault's log after it.
		if second != nil && second.Kind == KindEnrollComplete {
			return gapAdopted
		}
		return "log quarantined at " + at + "; earlier history is in " + first.Item
	}
	return "history before " + at + " is not in this log"
}

// sealedGap and unsealedGap are the markers before the unkeyed events of
// a log; n counts all of them, kept or not.
func sealedGap(n int, lastKeyed uint64) string {
	if n == 1 {
		return fmt.Sprintf("1 of this item's entries up to seq %d was written without the log key (a refusal, or while "+
			"the vault was locked): sealed against later edits, but who wrote it cannot be verified", lastKeyed)
	}
	return fmt.Sprintf("%d of this item's entries up to seq %d were written without the log key (refusals, or while "+
		"the vault was locked): sealed against later edits, but who wrote them cannot be verified", n, lastKeyed)
}

func unsealedGap(n int, lastKeyed uint64) string {
	if n == 1 {
		return fmt.Sprintf("1 of this item's entries after seq %d is not sealed by the log key and cannot be verified", lastKeyed)
	}
	return fmt.Sprintf("%d of this item's entries after seq %d are not sealed by the log key and cannot be verified", n, lastKeyed)
}

// records renders a verified log: its start gap, the item's keyed events,
// then its unkeyed ones, sealed and unsealed, each group after a gap
// marker and flagged Unverified.
func (v *logView) records(source string) []Record {
	var out []Record
	if g := startGap(v.first, v.second); g != "" {
		out = append(out, Record{Source: source, Gap: g, Time: v.first.Time})
	}
	for _, e := range v.verified.events() {
		out = append(out, Record{Source: source, Time: e.Time, Event: &e})
	}
	group := func(r *ring, gap string, sealed bool) {
		evs := r.events()
		if len(evs) == 0 {
			return
		}
		out = append(out, Record{Source: source, Gap: gap, Time: evs[0].Time})
		for _, e := range evs {
			out = append(out, Record{Source: source, Time: e.Time, Event: &e, Unverified: true, Sealed: sealed})
		}
	}
	group(&v.sealed, sealedGap(v.sealed.total, v.lastKeyed), true)
	group(&v.unsealed, unsealedGap(v.unsealed.total, v.lastKeyed), false)
	return out
}

// maxSideLogBytes bounds how much of one side log is read (256 MiB, about
// half a million entries): a larger file is reported, not read. Side logs
// are streamed, never held in memory whole. A variable for tests.
var maxSideLogBytes int64 = 256 << 20

// maxSideLogsTotal bounds the bytes one ItemHistory call reads from all
// side logs together (an anchored one is read twice), so many copies or
// hard links of a large file cannot multiply the per-file bound (ledger
// N-1). Side logs it leaves unread are named by a marker. A variable for
// tests.
var maxSideLogsTotal int64 = 1 << 30

// readBudget is what is left of maxSideLogsTotal in one ItemHistory call.
type readBudget struct{ left int64 }

// take reports whether n more bytes may be read, and counts them if so.
func (b *readBudget) take(n int64) bool {
	if n > b.left {
		return false
	}
	b.left -= n
	return true
}

// sideSize returns the size of the open side log f, or an error.
func sideSize(f *os.File) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// boundedHash streams r (at most maxSideLogBytes+1 bytes) to fn through a
// SHA-256, then reads what fn left so the sum covers everything read. big
// reports a file over the bound.
func boundedHash(r io.Reader, fn func(io.Reader)) (sum string, big bool, err error) {
	lr := &io.LimitedReader{R: r, N: maxSideLogBytes + 1}
	h := sha256.New()
	tr := io.TeeReader(lr, h)
	fn(tr)
	if _, err := io.Copy(io.Discard, tr); err != nil {
		return "", false, err
	}
	return hex.EncodeToString(h.Sum(nil)), lr.N == 0, nil
}

// sideGroup is the records of one side log and the time it sorts by.
type sideGroup struct {
	at      time.Time
	recs    []Record
	dropped bool // events were dropped by the per-log bound
}

func failReason(err error) string {
	var te *TamperError
	if errors.As(err, &te) {
		return fmt.Sprintf("seq %d: %s", te.Seq, te.Reason)
	}
	return err.Error()
}

func notVerifying(name string, err error) sideGroup {
	return sideGroup{recs: []Record{{Source: name, Gap: name + ": does not verify (" + failReason(err) + "); its entries are not shown"}}}
}

func tooLarge(name string) sideGroup {
	return notVerifying(name, fmt.Errorf("larger than %d bytes", maxSideLogBytes))
}

func shaMismatch(name string) sideGroup {
	return sideGroup{recs: []Record{{Source: name, Gap: name + ": its content does not match the SHA-256 the current log " +
		"records for it; its entries are not shown"}}}
}

// sideOutcome says what one side log contributes.
type sideOutcome int

const (
	sideSkip       sideOutcome = iota // another vault's log: nothing
	sideUnanchored                    // counted into one marker
	sideRecords                       // the group's records
	sideUnread                        // left unread: the read budget is spent
)

// unanchoredSide classifies the side log at p that no anchor names: it
// is never shown, so it is only streamed (bounded). Another vault's log,
// read to its end, is skipped; anything else (this vault's, too large,
// unreadable, not a regular file) is counted as unanchored.
func unanchoredSide(p string, keys [][]byte, b *readBudget, stop func() error) sideOutcome {
	f, err := openSide(p)
	if err != nil {
		return sideUnanchored
	}
	defer f.Close()
	size, err := sideSize(f)
	switch {
	case err != nil, size > maxSideLogBytes:
		return sideUnanchored
	case !b.take(size):
		return sideUnread
	}
	lr := &io.LimitedReader{R: stopReader(f, stop), N: maxSideLogBytes + 1}
	if ours, err := keyedBy(lr, keys); ours || err != nil || lr.N == 0 {
		return sideUnanchored
	}
	return sideSkip
}

// anchoredSide checks and verifies the side log at p against its anchor a.
// The SHA-256 is compared first: a file that differs from what the current
// log records is reported, never skipped. A matching file of another vault
// is skipped (a restore's or init's move-aside), except the quarantined
// file a log was rebased from, which is this vault's. The file is opened
// once and read in two bounded passes; the second (verify and collect)
// pass is hashed again, so what is shown is exactly what is anchored.
func anchoredSide(p string, a anchor, vaultID []byte, keys [][]byte, itemID string, since time.Time, b *readBudget,
	stop func() error) (sideGroup, sideOutcome) {
	name := filepath.Base(p)
	f, err := openSide(p)
	if err != nil {
		return notVerifying(name, err), sideRecords
	}
	defer f.Close()
	size, err := sideSize(f)
	switch {
	case err != nil:
		return notVerifying(name, err), sideRecords
	case size > maxSideLogBytes:
		return tooLarge(name), sideRecords
	case !b.take(2 * size): // two passes
		return sideGroup{}, sideUnread
	}
	var ours bool
	var kerr error
	sum, big, err := boundedHash(stopReader(f, stop), func(r io.Reader) { ours, kerr = keyedBy(r, keys) })
	switch {
	case err != nil:
		return notVerifying(name, err), sideRecords
	case big:
		return tooLarge(name), sideRecords
	case sum != a.sha:
		return shaMismatch(name), sideRecords
	case kerr != nil:
		return notVerifying(name, kerr), sideRecords
	case !ours && a.rebased:
		return notVerifying(name, errors.New("no entry verifies under this vault's keys")), sideRecords
	case !ours:
		return sideGroup{}, sideSkip
	case a.headErr:
		return notVerifying(name, errors.New("the old head recorded for it is unreadable")), sideRecords
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return notVerifying(name, err), sideRecords
	}
	var v logView
	var verr error
	sum, big, err = boundedHash(stopReader(f, stop), func(r io.Reader) {
		v, verr = scanLog(r, vaultID, keys, a.headSeq, a.headMAC, itemID, since, verifyOpts{anyEndKey: true})
	})
	switch {
	case err != nil:
		return notVerifying(name, err), sideRecords
	case big:
		return tooLarge(name), sideRecords
	case sum != a.sha:
		return shaMismatch(name), sideRecords
	case verr != nil:
		return notVerifying(name, verr), sideRecords
	}
	g := sideGroup{recs: v.records(name), dropped: v.dropped()}
	if v.first != nil {
		g.at = v.first.Time
	}
	return g, sideRecords
}

// ItemHistory returns the history of the item itemID: its events (Event.ItemID
// == itemID, so a renamed or deleted item keeps its history) from the log at
// path, verified in full against the head (headSeq, headMAC) under keys
// (oldest..current), and from the side logs that log anchors, with gap
// markers. Side logs come first, ordered by their first entry's time, then
// the current log. Each log gives its verified (keyed) events in chain
// order, then its unkeyed events in two groups, sealed and unsealed, each
// behind its gap marker and in chain order. Events before since (if not zero)
// are left out. Of the rest, the newest limit (<= 0: DefaultHistoryLimit,
// at most MaxHistoryLimit) verified events are kept, and separately the
// newest limit unverified ones, so unverified entries never push verified
// ones out; Truncated says some were dropped. Gap markers are always kept.
// A current log that does not verify is an ErrTampered error and no
// records.
func ItemHistory(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string, since time.Time, limit int) (History, error) {
	snap, err := OpenSnapshot(path)
	if err != nil {
		return History{}, err
	}
	defer snap.Close()
	return itemHistory(snap, vaultID, keys, headSeq, headMAC, itemID, since, limit, nil)
}

// itemHistory is ItemHistory with the current log read from snap; stop
// (optional) is checked before every read of any log, and its error ends
// the call.
func itemHistory(snap *Snapshot, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string,
	since time.Time, limit int, stop func() error) (History, error) {
	if itemID == "" {
		return History{}, errors.New("audit: history needs an item id")
	}
	path := snap.path
	var cur logView
	var err error
	if snap.f == nil {
		err = missingLog(headSeq)
	} else {
		cur, err = scanLog(snap.reader(stop), vaultID, keys, headSeq, headMAC, itemID, since, verifyOpts{})
	}
	if err != nil {
		return History{}, err
	}
	sides, err := SideLogs(path)
	if err != nil {
		return History{}, err
	}
	var groups []sideGroup
	var unanchored, unread []string
	present := map[string]bool{}
	dropped := cur.dropped()
	budget := &readBudget{left: maxSideLogsTotal}
	for _, p := range sides {
		name := filepath.Base(p)
		present[name] = true
		i := slices.IndexFunc(cur.anchors, func(a anchor) bool { return a.name == name })
		var out sideOutcome
		var g sideGroup
		if i < 0 {
			out = unanchoredSide(p, keys, budget, stop)
		} else {
			g, out = anchoredSide(p, cur.anchors[i], vaultID, keys, itemID, since, budget, stop)
		}
		if err := stopErr(stop); err != nil {
			return History{}, unstopped(err) // a side log read stopped: its outcome is no verdict
		}
		switch out {
		case sideUnanchored:
			unanchored = append(unanchored, name)
		case sideUnread:
			unread = append(unread, name)
		case sideRecords:
			groups = append(groups, g)
			dropped = dropped || g.dropped
		}
	}
	slices.SortStableFunc(groups, func(a, b sideGroup) int { return a.at.Compare(b.at) })
	src := filepath.Base(path)
	var recs []Record
	switch len(unread) {
	case 0:
	case 1:
		recs = append(recs, Record{Source: unread[0], Gap: fmt.Sprintf("%s: not read: this request's side-log read "+
			"budget of %d bytes is spent; its entries are not shown", unread[0], maxSideLogsTotal)})
	default:
		recs = append(recs, Record{Source: src, Gap: fmt.Sprintf("%d side logs were not read: this request's side-log "+
			"read budget of %d bytes is spent (the first: %s)", len(unread), maxSideLogsTotal, unread[0])})
	}
	switch len(unanchored) {
	case 0:
	case 1:
		recs = append(recs, Record{Source: unanchored[0], Gap: gapUnanchored})
	default:
		recs = append(recs, Record{Source: src, Gap: fmt.Sprintf("%d side logs are not anchored by the current log; "+
			"their tails cannot be verified and their entries are not shown (the first: %s)", len(unanchored), unanchored[0])})
	}
	for _, g := range groups {
		recs = append(recs, g.recs...)
	}
	for _, a := range cur.anchors {
		switch {
		case present[a.name]:
		case a.rebased:
			recs = append(recs, Record{Source: src, Gap: "earlier history was in " + a.name + ", which is not here", Time: a.at})
		default:
			recs = append(recs, Record{Source: src, Gap: "the moved-aside log " + a.name + ", recorded by the current log, is not here", Time: a.at})
		}
	}
	recs = append(recs, cur.records(src)...)
	h := limitHistory(itemID, recs, limit)
	h.Truncated = h.Truncated || dropped
	return h, nil
}

// limitHistory keeps the newest limit verified events and, separately, the
// newest limit unverified ones; gap markers are kept.
func limitHistory(itemID string, recs []Record, limit int) History {
	if limit <= 0 {
		limit = DefaultHistoryLimit
	}
	limit = min(limit, MaxHistoryLimit)
	var nv, nu int
	for _, r := range recs {
		switch {
		case r.Event == nil:
		case r.Unverified:
			nu++
		default:
			nv++
		}
	}
	h := History{ItemID: itemID, Records: make([]Record, 0, len(recs)), Truncated: nv > limit || nu > limit}
	dropV, dropU := nv-limit, nu-limit
	for _, r := range recs {
		switch {
		case r.Event == nil:
		case r.Unverified && dropU > 0:
			dropU--
			continue
		case !r.Unverified && dropV > 0:
			dropV--
			continue
		}
		h.Records = append(h.Records, r)
	}
	return h
}
