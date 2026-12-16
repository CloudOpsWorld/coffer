package client

// Final review M-1: a_v of a group grant is rebuilt to check the wrap
// and shares before W is fetched, and wiped before that round trip; it is
// rebuilt again, inside the key store, after it.

import (
	"sync"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
)

// TestGroupUseWipesBeforeFetch (M-1): when m2's use of a group grant
// fetches W, every a_v rebuilt so far is already zero; the use still
// opens the item.
func TestGroupUseWipesBeforeFetch(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tm.groupGrant("m1", item, 5) // limited: nothing cached, W fetched
	tm.sync("m2")

	var mu sync.Mutex
	var built [][]byte
	groupGrantKeyOf = func(ver items.Version, g items.Grant, gp *groupkey.Private, rws []items.Rewrap) ([]byte, error) {
		a, err := items.GroupGrantKey(ver, g, gp, rws)
		if err == nil {
			mu.Lock()
			built = append(built, a)
			mu.Unlock()
		}
		return a, err
	}
	t.Cleanup(func() { groupGrantKeyOf = items.GroupGrantKey })

	tp := tm.tap("m2")
	checked := false
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeFetchW {
			mu.Lock()
			defer mu.Unlock()
			checked = true
			if len(built) == 0 {
				t.Error("W fetched before the wrap and shares were checked")
			}
			for _, a := range built {
				for _, b := range a {
					if b != 0 {
						t.Error("an a_v is held across the W fetch")
						return typ, body
					}
				}
			}
		}
		return typ, body
	})
	tm.use("m2", item, "s3cret")
	if !checked {
		t.Fatal("W was not fetched")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(built) != 2 {
		t.Fatalf("a_v rebuilt %d times, want 2 (check, then open)", len(built))
	}
}
