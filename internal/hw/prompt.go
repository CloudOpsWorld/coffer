package hw

import (
	"strings"
	"unicode/utf16"
)

// Budgets of ComposePrompt, in UTF-16 code units (the unit of both the
// Windows 256 and the macOS 512 limits).
const (
	PromptReasonMax    = 48
	PromptRequesterMax = 96
)

const ellipsis = "…"

// ComposePrompt builds the OS prompt text "coffer: <Reason> <Item> for
// <Requester>" (" for <Requester>" only if there is one) in at most limit
// UTF-16 code units. Each field's characters are cleaned as by CleanText
// (without its length cap) and its runs of
// spaces collapsed (and trimmed). Reason and Requester are always kept,
// each capped first (PromptReasonMax, PromptRequesterMax, with "…"), so a
// long, attacker-chosen item name can never push the requester out of the
// prompt; only the Item is cut to the remaining room, with "…". Cuts fall
// on rune boundaries, never inside a surrogate pair. limit must leave room
// for the capped Reason and Requester (≥ 160 suffices); below that the
// result may exceed limit rather than drop the requester.
func ComposePrompt(p Prompt, limit int) string {
	// CleanText's characters, but not its 256-rune cap: that cuts from
	// the end, and the budgets below decide what is cut.
	p = SanitizePrompt(p, cleanRunes)
	reason := cutUnits(collapseSpaces(p.Reason), PromptReasonMax)
	// The end of a requester names the program (and its parents), so an
	// over-long one loses its middle, never its end. Callers that know the
	// exe and chain build it with RequesterText, which never needs this.
	req := cutMiddle(collapseSpaces(p.Requester), PromptRequesterMax)
	item := collapseSpaces(p.Item)
	head := "coffer: " + reason + " "
	tail := ""
	if req != "" {
		tail = " for " + req
	}
	room := limit - units(head) - units(tail)
	if room < units(ellipsis) {
		room = units(ellipsis)
	}
	return head + cutUnits(item, room) + tail
}

// collapseSpaces replaces each run of spaces with one and trims the ends
// (CleanText has already turned every other kind of whitespace into '?').
func collapseSpaces(s string) string { return strings.Join(strings.Fields(s), " ") }

func runeUnits(r rune) int {
	if n := utf16.RuneLen(r); n > 0 {
		return n
	}
	return 1
}

func units(s string) int {
	n := 0
	for _, r := range s {
		n += runeUnits(r)
	}
	return n
}

// cutUnits returns s if it fits in max UTF-16 units, else its longest
// rune-aligned prefix that fits together with "…", followed by "…".
func cutUnits(s string, max int) string {
	if units(s) <= max {
		return s
	}
	budget := max - units(ellipsis)
	n := 0
	for i, r := range s {
		w := runeUnits(r)
		if n+w > budget {
			return s[:i] + ellipsis
		}
		n += w
	}
	return s + ellipsis // unreachable: s did not fit
}

// cutMiddle returns s if it fits in max UTF-16 units, else its start and
// end around a "…" (the end gets the larger half), cut on rune boundaries.
func cutMiddle(s string, max int) string {
	if units(s) <= max {
		return s
	}
	budget := max - units(ellipsis)
	if budget <= 0 {
		return ellipsis
	}
	headMax := budget / 2
	tailMax := budget - headMax
	r := []rune(s)
	h, n := 0, 0
	for h < len(r) && n+runeUnits(r[h]) <= headMax {
		n += runeUnits(r[h])
		h++
	}
	t, m := len(r), 0
	for t > h && m+runeUnits(r[t-1]) <= tailMax {
		m += runeUnits(r[t-1])
		t--
	}
	return string(r[:h]) + ellipsis + string(r[t:])
}

// Per-part caps of RequesterText, in UTF-16 units.
const (
	requesterBaseMax  = 32 // the requester's own executable name
	requesterChainMax = 24 // each parent's executable name
)

// RequesterText is the prompt's requester: "<exe path> (<parent> → <parent>
// …)" in at most max UTF-16 units (max ≥ 64; use PromptRequesterMax),
// characters cleaned as by CleanText. The path is chosen by the requester
// itself, so its identifying parts are what is kept: the exe's base name
// (cut in the middle only beyond 32 units) and the parents' base names
// (24 units each; parents beyond the room are dropped from the far end,
// marked "…"). Only the exe's directory gives way, elided from its middle
// (keeping the drive or root and the nearest directories). An empty exe
// is shown as "unknown executable".
func RequesterText(exe string, chain []string, max int) string {
	exe = collapseSpaces(cleanRunes(exe))
	if exe == "" {
		exe = "unknown executable"
	}
	dir, base := splitPath(exe)
	base = cutMiddle(base, requesterBaseMax)
	var parents []string
	for _, c := range chain {
		_, b := splitPath(collapseSpaces(cleanRunes(c)))
		if b != "" {
			parents = append(parents, cutMiddle(b, requesterChainMax))
		}
	}
	const minDir = 8 // room kept for at least a little of the directory
	chainRoom := max - units(base) - minDir
	chainText := ""
	for k := len(parents); k >= 0; k-- {
		shown := append([]string{}, parents[:k]...)
		if k < len(parents) {
			shown = append(shown, ellipsis)
		}
		c := ""
		if len(shown) > 0 {
			c = " (" + strings.Join(shown, " → ") + ")"
		}
		if units(c) <= chainRoom {
			chainText = c
			break
		}
	}
	dirRoom := max - units(base) - units(chainText)
	switch {
	case dir == "":
	case dirRoom <= units(ellipsis):
		dir = ""
	default:
		dir = cutMiddle(dir, dirRoom)
	}
	return dir + base + chainText
}

// splitPath splits p after its last '\' or '/'.
func splitPath(p string) (dir, base string) {
	i := strings.LastIndexAny(p, `\/`)
	return p[:i+1], p[i+1:]
}
