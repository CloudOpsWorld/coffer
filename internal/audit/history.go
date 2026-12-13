package audit

import (
	"bytes"
	"cmp"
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
// addition verified against the old head that entry records. Entries after
// a log's last keyed entry are covered by no key (anyone can append an
// unkeyed entry): they are shown apart, behind a gap marker, and flagged
// Unverified. Where a log starts somewhere other than the vault's
// creation, a gap marker says why history is missing, so a gap is never
// silent.

// Record is one line of an item's history: an event, or a gap marker
// saying why history is missing at that point.
type Record struct {
	Source string    `json:"source"`        // "audit.log" or a side log's file name
	Gap    string    `json:"gap,omitempty"` // set: a gap marker (why history is missing here); Event nil
	Time   time.Time `json:"time"`
	Event  *Event    `json:"event,omitempty"`
	// Unverified: the event follows the log's last keyed entry, so no log
	// key covers it (shown after a gap marker saying so).
	Unverified bool `json:"unverified,omitempty"`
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

// logView is what a verified pass over one log keeps.
type logView struct {
	first, second *Event
	events        []Event // the item's, up to the last keyed entry
	unsealed      []Event // the item's, after the last keyed entry
	lastKeyed     uint64  // seq of the last keyed entry (0: none)
	anchors       []anchor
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

// scanLog verifies the log read from r and returns what history needs of
// it. Nothing is returned unless the whole log verifies.
func scanLog(r io.Reader, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string, o verifyOpts) (logView, error) {
	var v logView
	var lastKeyed uint64
	o.visit = func(e *Event) {
		switch e.Seq {
		case 1:
			c := *e
			v.first = &c
		case 2:
			c := *e
			v.second = &c
		}
		if e.Keyed {
			lastKeyed = e.Seq
		}
		if e.ItemID == itemID && !bookkeeping(e.Kind) {
			v.events = append(v.events, *e)
		}
		if !e.Keyed {
			return // an anchor only from an entry the log key authenticates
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
	v.lastKeyed = lastKeyed
	i, _ := slices.BinarySearchFunc(v.events, lastKeyed+1, func(e Event, seq uint64) int { return cmp.Compare(e.Seq, seq) })
	v.events, v.unsealed = v.events[:i:i], v.events[i:]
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

// records renders a verified log: its start gap, then the item's events.
func (v *logView) records(source string) []Record {
	var out []Record
	if g := startGap(v.first, v.second); g != "" {
		out = append(out, Record{Source: source, Gap: g, Time: v.first.Time})
	}
	for i := range v.events {
		e := &v.events[i]
		out = append(out, Record{Source: source, Time: e.Time, Event: e})
	}
	if n := len(v.unsealed); n > 0 {
		g := fmt.Sprintf("%d entries after seq %d are not sealed by the log key and cannot be verified", n, v.lastKeyed)
		if n == 1 {
			g = fmt.Sprintf("1 entry after seq %d is not sealed by the log key and cannot be verified", v.lastKeyed)
		}
		out = append(out, Record{Source: source, Gap: g, Time: v.unsealed[0].Time})
		for i := range v.unsealed {
			e := &v.unsealed[i]
			out = append(out, Record{Source: source, Time: e.Time, Event: e, Unverified: true})
		}
	}
	return out
}

// sideGroup is the records of one side log and the time it sorts by.
type sideGroup struct {
	at   time.Time
	recs []Record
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

// readSide classifies, anchors and verifies the side log at p. ok is false
// for another vault's log (skipped silently). The file is read once: the
// bytes hashed are the bytes verified and shown.
func readSide(p string, vaultID []byte, keys [][]byte, itemID string, anchors []anchor) (g sideGroup, ok bool) {
	name := filepath.Base(p)
	b, err := os.ReadFile(p)
	if err != nil {
		return notVerifying(name, err), true
	}
	// An anchor names one file: a copy under another name is not anchored.
	i := slices.IndexFunc(anchors, func(a anchor) bool { return a.name == name })
	if ours, err := keyedBy(bytes.NewReader(b), keys); !ours {
		switch {
		case err != nil:
			return notVerifying(name, err), true
		case i >= 0 && anchors[i].rebased:
			// The quarantined file this log was rebased from is this
			// vault's log: replaced or wholly altered, it is reported.
			return notVerifying(name, errors.New("no entry verifies under this vault's keys")), true
		}
		return sideGroup{}, false
	}
	sum := sha256.Sum256(b)
	if i < 0 || anchors[i].sha != hex.EncodeToString(sum[:]) {
		return sideGroup{recs: []Record{{Source: name, Gap: gapUnanchored}}}, true
	}
	a := anchors[i]
	if a.headErr {
		return notVerifying(name, errors.New("the old head recorded for it is unreadable")), true
	}
	v, err := scanLog(bytes.NewReader(b), vaultID, keys, a.headSeq, a.headMAC, itemID, verifyOpts{anyEndKey: true})
	if err != nil {
		return notVerifying(name, err), true
	}
	g = sideGroup{recs: v.records(name)}
	if v.first != nil {
		g.at = v.first.Time
	}
	return g, true
}

// ItemHistory returns the history of the item itemID: its events (Event.ItemID
// == itemID, so a renamed or deleted item keeps its history) from the log at
// path, verified in full against the head (headSeq, headMAC) under keys
// (oldest..current), and from the side logs that log anchors, with gap
// markers. Side logs come first, ordered by their first entry's time, then
// the current log, each in chain order. Events before since (if not zero)
// are left out; of the rest the newest limit (<= 0: DefaultHistoryLimit, at
// most MaxHistoryLimit) are kept, and Truncated says some were dropped. Gap
// markers are always kept. A current log that does not verify is an
// ErrTampered error and no records.
func ItemHistory(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte, itemID string, since time.Time, limit int) (History, error) {
	if itemID == "" {
		return History{}, errors.New("audit: history needs an item id")
	}
	var cur logView
	f, err := os.Open(path)
	switch {
	case err == nil:
		cur, err = scanLog(f, vaultID, keys, headSeq, headMAC, itemID, verifyOpts{})
		f.Close()
	case errors.Is(err, os.ErrNotExist) && headSeq == 0:
		err = nil
	case errors.Is(err, os.ErrNotExist):
		err = tampered(headSeq, "log file missing")
	}
	if err != nil {
		return History{}, err
	}
	sides, err := SideLogs(path)
	if err != nil {
		return History{}, err
	}
	var groups []sideGroup
	present := map[string]bool{}
	for _, p := range sides {
		present[filepath.Base(p)] = true
		if g, ok := readSide(p, vaultID, keys, itemID, cur.anchors); ok {
			groups = append(groups, g)
		}
	}
	slices.SortStableFunc(groups, func(a, b sideGroup) int { return a.at.Compare(b.at) })
	var recs []Record
	for _, g := range groups {
		recs = append(recs, g.recs...)
	}
	src := filepath.Base(path)
	for _, a := range cur.anchors {
		if a.rebased && !present[a.name] {
			recs = append(recs, Record{Source: src, Gap: "earlier history was in " + a.name + ", which is not here", Time: a.at})
		}
	}
	recs = append(recs, cur.records(src)...)
	return limitHistory(itemID, recs, since, limit), nil
}

// limitHistory applies since and limit to recs; gap markers are kept.
func limitHistory(itemID string, recs []Record, since time.Time, limit int) History {
	if limit <= 0 {
		limit = DefaultHistoryLimit
	}
	limit = min(limit, MaxHistoryLimit)
	recs = slices.DeleteFunc(recs, func(r Record) bool { return r.Event != nil && r.Time.Before(since) })
	n := 0
	for _, r := range recs {
		if r.Event != nil {
			n++
		}
	}
	h := History{ItemID: itemID, Records: make([]Record, 0, len(recs)), Truncated: n > limit}
	drop := n - limit
	for _, r := range recs {
		if r.Event != nil && drop > 0 {
			drop--
			continue
		}
		h.Records = append(h.Records, r)
	}
	return h
}
