// Package flagset is an ordered set of rotation flags (chain.Flag), by
// their key in chain.CompareFlags order (scope, item, version, member,
// reason; a flag's Time is not part of its key). It is kept in sorted
// blocks of at most 2·blockMax flags: Put, Delete, Get and a seek cost
// O(log n + blockMax), so a page of a rotation list costs O(page + log n)
// and never walks the set (P6-16). A block that grows past 2·blockMax is
// split in two; one that shrinks below blockMin (a quarter of the most a
// block holds) is merged with a neighbour, and split in halves again when
// that is past 2·blockMax: with more than one block, every block holds at
// least blockMin flags, so the blocks stay O(n/blockMax) as the set
// shrinks.
package flagset

import (
	"slices"
	"sort"

	"coffer/internal/team/chain"
)

// blockMax is the size a block is split back to.
const blockMax = 256

// blockMin is the fewest flags a block keeps while there are others: a
// quarter of the most it holds (2·blockMax).
const blockMin = blockMax / 2

// Set is an ordered set of flags. The zero Set is empty and ready.
type Set struct {
	blocks [][]chain.Flag // each sorted and non-empty; in order
	n      int
}

// Len is the number of flags held.
func (s *Set) Len() int { return s.n }

// seek returns the block and position of the first flag whose key is at
// or after k's (b == len(s.blocks) when none).
func (s *Set) seek(k chain.Flag) (b, i int) {
	b = sort.Search(len(s.blocks), func(b int) bool {
		blk := s.blocks[b]
		return chain.CompareFlags(blk[len(blk)-1], k) >= 0
	})
	if b == len(s.blocks) {
		return b, 0
	}
	i, _ = slices.BinarySearchFunc(s.blocks[b], k, chain.CompareFlags)
	return b, i
}

// Get returns the flag held under f's key.
func (s *Set) Get(f chain.Flag) (chain.Flag, bool) {
	b, i := s.seek(f)
	if b < len(s.blocks) && chain.CompareFlags(s.blocks[b][i], f) == 0 {
		return s.blocks[b][i], true
	}
	return chain.Flag{}, false
}

// Put adds f, or replaces the flag held under its key.
func (s *Set) Put(f chain.Flag) {
	if len(s.blocks) == 0 {
		s.blocks, s.n = [][]chain.Flag{{f}}, 1
		return
	}
	b, i := s.seek(f)
	if b == len(s.blocks) { // after every flag: the last block's end
		b = len(s.blocks) - 1
		i = len(s.blocks[b])
	}
	blk := s.blocks[b]
	if i < len(blk) && chain.CompareFlags(blk[i], f) == 0 {
		blk[i] = f
		return
	}
	blk = slices.Insert(blk, i, f)
	s.n++
	if len(blk) > 2*blockMax {
		tail := slices.Clone(blk[blockMax:])
		blk = slices.Clip(blk[:blockMax])
		s.blocks = slices.Insert(s.blocks, b+1, tail)
	}
	s.blocks[b] = blk
}

// Delete removes the flag held under f's key, reporting whether there
// was one.
func (s *Set) Delete(f chain.Flag) bool {
	b, i := s.seek(f)
	if b == len(s.blocks) || chain.CompareFlags(s.blocks[b][i], f) != 0 {
		return false
	}
	blk := slices.Delete(s.blocks[b], i, i+1)
	s.n--
	switch {
	case len(blk) == 0:
		s.blocks = slices.Delete(s.blocks, b, b+1)
	case len(blk) < blockMin && len(s.blocks) > 1:
		s.blocks[b] = blk
		s.merge(min(b, len(s.blocks)-2))
	default:
		s.blocks[b] = blk
	}
	return true
}

// merge joins blocks b and b+1, or splits them in two halves when
// together they are past 2·blockMax (each half then holds more than
// blockMax).
func (s *Set) merge(b int) {
	joined := append(slices.Clip(s.blocks[b]), s.blocks[b+1]...)
	if len(joined) <= 2*blockMax {
		s.blocks[b] = joined
		s.blocks = slices.Delete(s.blocks, b+1, b+2)
		return
	}
	half := len(joined) / 2
	s.blocks[b], s.blocks[b+1] = slices.Clip(joined[:half]), slices.Clone(joined[half:])
}

// Ascend calls fn with each flag whose key is strictly after after's
// (every flag when after is nil), in order, until fn returns false. fn
// must not change the set.
func (s *Set) Ascend(after *chain.Flag, fn func(chain.Flag) bool) {
	b, i := 0, 0
	if after != nil {
		b, i = s.seek(*after)
		if b < len(s.blocks) && chain.CompareFlags(s.blocks[b][i], *after) == 0 {
			i++
		}
	}
	for ; b < len(s.blocks); b, i = b+1, 0 {
		for _, f := range s.blocks[b][i:] {
			if !fn(f) {
				return
			}
		}
	}
}

// Page collects a page of a listing over byScope (one Set per scope): the
// sets of scopes (nil: every scope of byScope), taken in scope order, and
// in each the flags strictly after after's key (nil: from the start)
// that keep accepts (nil: every flag), at most n; more is set when a
// further flag is accepted. steps, when not nil, counts the flags
// visited: at most the page, one more, and those keep refused.
func Page(byScope map[string]*Set, scopes []string, after *chain.Flag, n int, keep func(chain.Flag) bool, steps *int) (page []chain.Flag, more bool) {
	if scopes == nil {
		for sc := range byScope {
			scopes = append(scopes, sc)
		}
	} else {
		scopes = slices.Clone(scopes)
	}
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	for _, sc := range scopes {
		set := byScope[sc]
		if set == nil || after != nil && sc < after.Scope {
			continue
		}
		var from *chain.Flag
		if after != nil && sc == after.Scope {
			from = after
		}
		set.Ascend(from, func(f chain.Flag) bool {
			if steps != nil {
				*steps++
			}
			if keep != nil && !keep(f) {
				return true
			}
			if len(page) == n {
				more = true
				return false
			}
			page = append(page, f)
			return true
		})
		if more {
			break
		}
	}
	return page, more
}
