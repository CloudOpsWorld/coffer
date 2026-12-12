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
// UTF-16 code units. Each field is cleaned with CleanText and its runs of
// spaces collapsed (and trimmed). Reason and Requester are always kept,
// each capped first (PromptReasonMax, PromptRequesterMax, with "…"), so a
// long, attacker-chosen item name can never push the requester out of the
// prompt; only the Item is cut to the remaining room, with "…". Cuts fall
// on rune boundaries, never inside a surrogate pair. limit must leave room
// for the capped Reason and Requester (≥ 160 suffices); below that the
// result may exceed limit rather than drop the requester.
func ComposePrompt(p Prompt, limit int) string {
	p = SanitizePrompt(p, CleanText)
	reason := cutUnits(collapseSpaces(p.Reason), PromptReasonMax)
	req := cutUnits(collapseSpaces(p.Requester), PromptRequesterMax)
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
