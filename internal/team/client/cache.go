package client

import (
	"slices"
	"sync"

	"coffer/internal/secmem"
)

// Grant is one grant this member holds (spec §6.4): its signed approvals
// and the signed version it covers, and, once used, the cached parts that
// let the item open offline until NotAfter: A (a_v, combined from the
// approvals' shares) and SealedW (W_v as the server released it, sealed to
// this member). One-use grants never cache their parts: each use fetches
// W.
type Grant struct {
	GrantID [16]byte
	ItemID  [16]byte
	V       uint64
	Scope   string
	Tier    uint8
	Rights  uint8
	Uses    uint32
	// Group is the group of a group grant (P3-6): its approvals' Group,
	// every member of the group holds it. The zero id for a personal
	// grant.
	Group     [16]byte
	NotAfter  int64    // Unix seconds, wall clock: the earliest of the approvals'
	Approvals [][]byte // the signed approvals
	// Envelopes is parallel to Approvals: for each approval, this
	// member's envelope of its reason's key (an items.EncodeEnvelopes
	// list, R40a); nil if none came.
	Envelopes [][]byte
	Version   []byte
	A         []byte // secret; nil until cached
	SealedW   []byte // nil until cached
}

// Cacheable reports whether the grant's parts may be kept between uses
// (R33): only a grant without a use count (Uses 0, unlimited until
// NotAfter). A counted grant fetches W at every use, so the server
// enforces the count.
func (g *Grant) Cacheable() bool { return g.Uses == 0 }

// public returns g without its secret parts.
func (g Grant) public() Grant {
	g.A, g.SealedW = nil, nil
	g.Approvals, g.Version, g.Envelopes = cloneList(g.Approvals), slices.Clone(g.Version), cloneList(g.Envelopes)
	return g
}

// cloneList copies a list and each of its elements.
func cloneList(l [][]byte) [][]byte {
	if l == nil {
		return nil
	}
	out := make([][]byte, len(l))
	for i, b := range l {
		out[i] = slices.Clone(b)
	}
	return out
}

// Cache is the member's grant cache in memory. The agent loads it from the
// vault (hidden team-grant items) and writes back what changes. Its secret
// parts are used only under its mutex, CPU only, and Wipe zeroes them at
// once.
type Cache struct {
	mu   sync.Mutex
	m    map[[16]byte]*Grant
	dead bool
}

// NewCache returns an empty cache.
func NewCache() *Cache { return &Cache{m: map[[16]byte]*Grant{}} }

// Put adds or replaces a grant, taking ownership of its buffers.
func (c *Cache) Put(g Grant) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dead || !g.Cacheable() {
		secmem.Wipe(g.A)
		secmem.Wipe(g.SealedW)
		g.A, g.SealedW = nil, nil
		if c.dead {
			return
		}
	}
	if old := c.m[g.GrantID]; old != nil {
		secmem.Wipe(old.A)
		secmem.Wipe(old.SealedW)
	}
	c.m[g.GrantID] = &g
}

// Remove drops a grant and wipes its parts; it reports whether it was held.
func (c *Cache) Remove(id [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[id]
	if ok {
		secmem.Wipe(g.A)
		secmem.Wipe(g.SealedW)
		delete(c.m, id)
	}
	return ok
}

// DropParts forgets every grant's cached parts (the approvals stay); it
// returns the ids whose parts were dropped.
func (c *Cache) DropParts() [][16]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][16]byte
	for id, g := range c.m {
		if g.A != nil || g.SealedW != nil {
			secmem.Wipe(g.A)
			secmem.Wipe(g.SealedW)
			g.A, g.SealedW = nil, nil
			out = append(out, id)
		}
	}
	return out
}

// List returns every grant without its secret parts.
func (c *Cache) List() []Grant {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Grant, 0, len(c.m))
	for _, g := range c.m {
		out = append(out, g.public())
	}
	slices.SortFunc(out, func(a, b Grant) int { return compare16(a.GrantID, b.GrantID) })
	return out
}

// Get returns one grant without its secret parts.
func (c *Cache) Get(id [16]byte) (Grant, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[id]
	if !ok {
		return Grant{}, false
	}
	return g.public(), true
}

// Has reports whether a grant is held (no copy made).
func (c *Cache) Has(id [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.m[id]
	return ok
}

// Cached reports whether a grant holds its cached parts.
func (c *Cache) Cached(id [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[id]
	return ok && g.A != nil && g.SealedW != nil
}

// Parts returns copies of a grant's cached parts (the caller wipes A) for
// writing them to the vault; nil if none.
func (c *Cache) Parts(id [16]byte) (a, sealedW []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[id]
	if !ok || c.dead || g.A == nil {
		return nil, nil
	}
	return slices.Clone(g.A), slices.Clone(g.SealedW)
}

// SealedW returns a copy of a grant's cached sealed W alone (nil if it has
// no cached parts): a key job's check needs no a_v (T8-3).
func (c *Cache) SealedW(id [16]byte) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[id]
	if !ok || c.dead || g.A == nil {
		return nil
	}
	return slices.Clone(g.SealedW)
}

// withParts runs fn with a grant's cached parts under the mutex (CPU
// only). ok is false if the grant or its parts are missing.
func (c *Cache) withParts(id [16]byte, fn func(a, sealedW []byte) error) (ok bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dead {
		return false, ErrLocked
	}
	g, has := c.m[id]
	if !has || g.A == nil || g.SealedW == nil || !g.Cacheable() {
		return false, nil // a counted grant is never used from the cache (R33)
	}
	return true, fn(g.A, g.SealedW)
}

// setParts stores a grant's parts (taking ownership); false if the grant
// is gone (revoked meanwhile) or the cache wiped.
func (c *Cache) setParts(id [16]byte, a, sealedW []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[id]
	if c.dead || !ok || !g.Cacheable() {
		secmem.Wipe(a)
		secmem.Wipe(sealedW)
		return false
	}
	secmem.Wipe(g.A)
	secmem.Wipe(g.SealedW)
	g.A, g.SealedW = a, sealedW
	return true
}

// Wipe zeroes every cached part. CPU only; idempotent.
func (c *Cache) Wipe() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.m {
		secmem.Wipe(g.A)
		secmem.Wipe(g.SealedW)
	}
	c.dead = true
}

// Zero reports whether every cached part is zero (tests).
func (c *Cache) Zero() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.m {
		if !allZero(g.A) || !allZero(g.SealedW) {
			return false
		}
	}
	return true
}

func compare16(a, b [16]byte) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}
