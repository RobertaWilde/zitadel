# Device Binding Migration State Machine

`package devicebinding` implements the device-binding migration flow for ZITADEL:
when a user replaces their device, the old binding stays effective and blocks the
new device until the migration state machine drives the hand-over.

It is a self-contained domain package with a Postgres adapter
(`./pgstore`) and migration `019_device_bindings_table`.

## Recorded tuple

The `zitadel.device_bindings` table records the required fields:

| Column          | Meaning                                              |
| --------------- | ---------------------------------------------------- |
| `fingerprint`   | Stable device fingerprint (same space as session `UserAgent.FingerprintID`) |
| `user_id`       | Owner (ZITADEL user)                                 |
| `credential_id` | Credential id, e.g. `zitadel.user_passkeys.token_id` |
| `state`         | Binding/migration state (enum)                       |
| `effective_at`  | Moment the binding entered its current state         |

Plus `instance_id`, `id`, `migration_id`, `migration_role` (`old`/`new`),
`version` (optimistic CAS), `reason`, `created_at`, `updated_at`.

## States

```
                         bind (first device)
  (none) ───────────────────────────────────────► active

  active ──Bind(replacement device)──► old_pending_unbind (old row, role=old)
                                        new_pending_confirm (new row, role=new)

  old_pending_unbind ──ConfirmMigration──► unbound
  new_pending_confirm ──ConfirmMigration──► active

  old_pending_unbind ──CancelMigration──► active (old restored)
  new_pending_confirm ──CancelMigration──► unbound

  any non-terminal ──scan/MarkConflict──► dual_conflict
  dual_conflict ──ResolveConflict(winner=old|new)──► active (winner) / unbound (loser)

  active|pending|dual_conflict ──unbind──► unbound (terminal)
  active|pending|dual_conflict ──credential revoked──► revoked (terminal)
```

Only `active` bindings are effective. Storage enforces:

- one active binding per `(instance_id, credential_id)` — required invariant;
- one active binding per `(instance_id, user_id)` — the current-device cardinality;
- one live (non-terminal) binding per `(instance_id, fingerprint)` — safe retries.

These are partial unique indexes in migration 019; the in-memory store enforces
the same rules for tests.

## Boundary coverage

| Boundary | Handling | Tests |
| -------- | -------- | ----- |
| Same fingerprint repeated bind | Same fingerprint+credential is idempotent; same fingerprint with another credential/user is rejected | `TestBind_SameFingerprintRepeat` |
| Migration started again | Open migration rejects a different replacement; retrying the same request is idempotent; concurrent starts serialize on the old-row CAS | `TestMigration_AgainWhileInProgress`, `TestBind_ConcurrentMigrationRace`, PG `TestPGStore_*` |
| Credential revoked | Bind/Confirm check `CredentialLookup`; revoked new credential aborts and restores the old binding; revocation reconciles rows to `revoked` | `TestBind_CredentialRevoked`, `TestConfirm_NewCredentialRevokedAborts`, `TestConfirm_OldCredentialRevokedConcurrently`, PG `TestPGStore_RevokedCredentialBlocksConfirmation` |
| Binding concurrently unbound | Confirm's old-side CAS misses; the service reloads the terminal old row and completes cut-over; stale CAS returns `ErrConcurrentUpdate` | `TestConfirm_OldBindingConcurrentlyUnbound`, `TestUnbind_CASVersionConflictAndTerminal`, PG `TestPGStore_ConcurrentUnbindEdge` |
| Dual-binding conflict | Sweep detects duplicate active credential/user rows; `MarkConflict` + `ResolveConflict` picks a winner | `TestScanMigrations_ClassifiesGroupsAndConflicts`, `TestResolveConflict_*` |

## Performance gate

The migration sweep is a single O(n) keyset scan with batched paging and
O(active maps) retained state. The covering index
`(instance_id, state, effective_at, id)` backs the SQL path.

- `TestScanMigrations_100k_Under500ms`: 100k in-memory bindings, scanner
  must finish within 500 ms (observed ~96 ms under `-race`).
- `TestPGScanMigrations_100k_PerfGate` (opt-in via `DEVICEBINDING_PG_PERF=1`):
  100k rows in embedded Postgres, observed ~230 ms on a loaded host.
- Benchmark: `go test ./backend/v3/domain/devicebinding/ -run=^$ -bench=BenchmarkScanMigrations100k`.

## Run tests

```sh
go test ./backend/v3/domain/devicebinding/...
go test -race ./backend/v3/domain/devicebinding/...
# Postgres integration tests start an embedded PostgreSQL automatically.
DEVICEBINDING_PG_PERF=1 go test ./backend/v3/domain/devicebinding/pgstore/ -run TestPGScanMigrations_100k_PerfGate -count=1 -v
```

The Postgres adapter can also use an external database via
`ZITADEL_TEST_POSTGRES_URL` (used by the pgstore test `TestMain`).

## Compatibility

The feature is additive: it introduces a new table and package and does not
modify the OAuth2 device authorization flow (`internal/domain/device_auth.go`)
or the passkey credential lifecycle (`zitadel.user_passkeys`). The credential
lookup adapter reads existing passkey rows; removed passkeys are treated as
revoked in the relational model.
