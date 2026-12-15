package client

import (
	"errors"
	"testing"
	"time"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
)

// TestUseRetryNeverGoesBack (final review, T12 m-1): carol holds an
// unlimited grant of version 1 with its parts cached and a one-use grant
// of version 2, and has not listed the items since. Version 2's grant is
// revoked; Use picks it, the server refuses it for good, and the retry
// must not fall back to the cached version-1 grant: that would serve the
// old secret as if it were current. The refusal is returned instead.
func TestUseRetryNeverGoesBack(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierStandard, content("v1"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tm.grant("carol", "alice", id, time.Hour, 0) // unlimited: cached at its first use
	if o, err := tm.cl["carol"].Use(ctx(t), id); err != nil || string(o.Secret) != "v1" {
		t.Fatalf("use of version 1: %+v %v", o, err)
	}
	if _, v, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", 0, content("v2"), &id, 1); err != nil || v != 2 {
		t.Fatalf("edit: %d %v", v, err)
	}
	g2 := tm.grant("carol", "alice", id, time.Hour, 1)
	if err := tm.cl["alice"].Revoke(ctx(t), g2.GrantID); err != nil {
		t.Fatal(err)
	}
	o, err := tm.cl["carol"].Use(ctx(t), id)
	if err == nil {
		t.Fatalf("the use fell back to version %d: %q", o.V, o.Secret)
	}
	if !errors.Is(err, ErrRevoked) {
		t.Fatalf("use after the version-2 grant was revoked: %v", err)
	}
}

// TestUseNewVersionNoRetry (final review, T12 m-3): carol holds two
// one-use grants of version 1 and has not listed version 2. The server
// refuses the first with CodeSuperseded (ErrNewVersion), which ends every
// grant of version 1: Use does not try the second (one FetchW).
func TestUseNewVersionNoRetry(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	id, _, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", items.TierStandard, content("v1"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tm.grant("carol", "alice", id, time.Hour, 1)
	tm.grant("carol", "alice", id, time.Hour, 1)
	if _, v, err := tm.cl["alice"].PutVersion(ctx(t), "ops", "db", 0, content("v2"), &id, 1); err != nil || v != 2 {
		t.Fatalf("edit: %d %v", v, err)
	}
	tp := tm.tap("carol")
	if o, err := tm.cl["carol"].Use(ctx(t), id); !errors.Is(err, ErrNewVersion) || o != nil {
		t.Fatalf("use: %+v %v", o, err)
	}
	if n := tp.count(proto.TypeFetchW); n != 1 {
		t.Fatalf("%d FetchW: the second version-1 grant was tried after ErrNewVersion", n)
	}
}
