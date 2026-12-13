# v1 vault fixture

A vault written by the v1 item model (body without `body_version`), used by
`TestMigrateV1Fixture` and `TestMigrateKeepsIdentity` to check the v1 → v2
migration. Test data only: the keys and secrets in it protect nothing.

- `vault.coffer`: the vault file (generation 2, header counter 2: one Create, one Save).
- `counter2.json`: the soft machine counter that goes with it (`{"value":2}`).

Open it with `soft.NewNone()` (passphrase-only device slot), the passphrase
`v1 fixture passphrase`, and `soft.NewCounter(dir)` on a copy of this
directory.

Items (v1 types, `Fields` map, single sealed secret):

| name | v1 type | fields | secret | policy |
|---|---|---|---|---|
| `web` | `password` | `username=alice`, `url=https://git.example.test/org`, `API key:=x` | `fixture password` | confirm |
| `deploy` | `ssh-key` | `public=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC/YpM6lvBkALZzr7TLnG8aJEOa54Ce0sMB1JShLeG8p fixture@coffer.test` | that key's OpenSSH ed25519 PEM | grace 5 |
| `memo` | `note` | none | `fixture memo\nsecond line` | confirm |
| `tok` | `token` | `url=https://ci.example.test`, `username=bot` | `fixture token` | confirm |

## How it was made

With the generator `TestWriteV1Fixture` (`internal/vault/v1fixture_test.go`),
run on the v1 code (commit 1631a74) and committed together with this
fixture in the commit that added it:

    COFFER_WRITE_V1_FIXTURE=1 go test ./internal/vault/ -run TestWriteV1Fixture

It created a vault in a temp dir with the minimum test KDF (`TestMain`), put
the four items above, saved, and copied `vault.coffer` and `counter2.json`
here. The next commit (body v2) deleted the generator: it uses the v1 `Item`
and the one-argument `Put`, which no longer exist. To regenerate, check out
the commit that added this fixture and run the command above there.
