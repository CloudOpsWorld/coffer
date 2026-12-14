package agent

import (
	"errors"
	"testing"
	"time"

	"coffer/internal/hw/soft"
	"coffer/internal/vault"
)

// TestInternalItemsRefused (carry-forward N3): the team module's own items
// are not reachable through the public item ops, by name or by id: no get,
// field reveal (--field sign-key), show, put by id (put --type login),
// put by name without --type, delete, lock or history; list and the
// status count leave them out.
func TestInternalItemsRefused(t *testing.T) {
	e, c := unlockedEnv(t, soft.NewPresence(true))
	const name = "coffer.team-identity"
	e.srv.mu.Lock()
	err := e.srv.v.Put(vault.Item{Name: name, Type: vault.TypeTeamIdentity, Fields: []vault.Field{
		{Name: "sign-key", Kind: vault.KindText, Level: vault.LevelSecret},
		{Name: "team-name", Kind: vault.KindText, Level: vault.LevelPlain}}},
		map[string][]byte{"sign-key": []byte("c2VjcmV0"), "team-name": []byte("acme")})
	var it vault.Item
	if err == nil {
		err = e.srv.v.Save()
		it, _ = e.srv.v.Get(name)
	}
	e.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{name, it.ID} {
		if _, err := c.Get(ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %s: %v", ref, err)
		}
		if _, _, err := c.RevealField(ref, "sign-key", nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("get --field sign-key %s: %v", ref, err)
		}
		if _, _, err := c.CopyField(ref, "sign-key", nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("copy %s: %v", ref, err)
		}
		if _, err := c.Show(ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("show %s: %v", ref, err)
		}
		if err := c.Delete(ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("delete %s: %v", ref, err)
		}
		if err := c.ItemLockSet(ref, []string{"sign-key"}, []byte("lock-pass-123")); !errors.Is(err, ErrNotFound) {
			t.Errorf("lock %s: %v", ref, err)
		}
		if _, err := c.ItemHistory(ref, time.Time{}, 10); !errors.Is(err, ErrNotFound) {
			t.Errorf("history %s: %v", ref, err)
		}
	}
	if _, err := c.Put(PutArgs{ID: it.ID, Type: "login"}, map[string][]byte{"password": []byte("x")}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("put --type login: %v", err)
	}
	if _, err := c.Put(PutArgs{Name: name}, map[string][]byte{"password": []byte("x")}, nil, nil); err == nil {
		t.Error("put without --type on the internal item's name accepted")
	}
	ls, err := c.List(ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ls {
		if m.Name == name {
			t.Error("list shows the internal item")
		}
	}
	if st, err := c.Status(); err != nil || st.Items != 1 {
		t.Errorf("status items %d %v", st.Items, err)
	}
	e.srv.mu.Lock()
	cur, err := e.srv.v.Get(it.ID)
	e.srv.mu.Unlock()
	if err != nil || cur.Version != it.Version || cur.Type != vault.TypeTeamIdentity {
		t.Fatalf("internal item changed: %+v %v", cur, err)
	}
}
