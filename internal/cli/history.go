package cli

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"coffer/internal/audit"
)

// historyHelp is the help line of `coffer history`.
const historyHelp = "show an item's history (by name, or a deleted item's id) from the verified audit log, with gap markers " +
	"where history is missing; entries after the last sealed entry can be truncated while the agent is stopped " +
	"without verification noticing"

func cmdHistory(e *Env, args []string) error {
	fs := flags(e, "history")
	since := fs.String("since", "", "only entries at or after this time (`RFC3339`, or a duration back from now such as 24h)")
	limit := fs.Int("limit", 0, "at most `N` entries, the newest (default 100, at most 1000)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: coffer history <name>|<id> [--since RFC3339|duration] [--limit N]")
	}
	if *limit < 0 || *limit > audit.MaxHistoryLimit {
		return usagef("--limit must be 0..%d (0: the default, %d)", audit.MaxHistoryLimit, audit.DefaultHistoryLimit)
	}
	var from time.Time
	if *since != "" {
		if from, err = parseSince(*since, time.Now()); err != nil {
			return err
		}
	}
	c, err := connect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	h, err := c.ItemHistory(pos[0], from, *limit)
	if err != nil {
		return err
	}
	return printHistory(e.Stdout, h)
}

// parseSince reads --since: an RFC 3339 time, or a positive duration back
// from now.
func parseSince(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(-d), nil
	}
	return time.Time{}, usagef("--since wants an RFC 3339 time (2026-12-01T10:00:00Z) or a duration (24h), got %q", s)
}

// printHistory writes h as a table in the agent's order (per log: verified
// events oldest first, then the unverified groups behind their markers).
// Gap markers are printed as the agent wrote them, on rows of their own;
// events not written under the log key are labelled UNVERIFIED, sealed or
// not.
func printHistory(w io.Writer, h audit.History) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tSOURCE\tKIND\tACTION\tFIELD\tREQUESTER\tDECISION")
	if h.Truncated {
		fmt.Fprintln(tw, "---- older entries not shown (see --limit and --since)")
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return clean(s)
	}
	for _, r := range h.Records {
		if r.Event == nil {
			// The text as the agent wrote it, then where and when (spec §7:
			// a gap says why and when).
			where := "source " + clean(r.Source)
			if !r.Time.IsZero() {
				where += ", at " + r.Time.Local().Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "---- gap: %s (%s)\n", clean(r.Gap), where)
			continue
		}
		ev := r.Event
		src := clean(r.Source)
		if r.Unverified {
			src += " UNVERIFIED"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Time.Local().Format(time.RFC3339), src, dash(ev.Kind),
			dash(ev.Action), dash(ev.Field), dash(ev.Requester), dash(ev.Decision))
	}
	if len(h.Records) == 0 {
		fmt.Fprintln(tw, "(no entries)")
	}
	return tw.Flush()
}
