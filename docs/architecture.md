# Architecture

## Trapezius of the system

```text
                    ┌──────────────────────────────┐
                    │        web console UI        │  (phase 2; placeholder now)
                    └──────────────┬───────────────┘
                                   │ JSON over HTTP
                    ┌──────────────▼───────────────┐
                    │ web/router  (wisp on mist)   │
                    └──┬─────────┬─────────┬────┬──┘
       ┌───────────────┘         │         │    └──────────────┐
       ▼                         ▼         ▼                    ▼
┌─────────────┐          ┌───────────┐ ┌────────────┐   ┌────────────────┐
│   stores    │          │ orchestr. │ │ osint      │   │   agent        │
│ (sqlight)   │          │  actor    │ │ watcher    │   │   runtime(6)   │
└──────┬──────┘          └───────────┘ │  actor     │   └───────┬────────┘
       ▼                               └────────────┘           │
┌─────────────────────┐      ┌──────────────┐         ┌────────▼─────────┐
│ SQLite (sentinel.db) │◀──── │ approvals +  │         │ tool executors   │
│ WAL, per-engagement  │      │ audit trail  │         │ (fuzz, cmd, ...)  │
└─────────────────────┘      └──────────────┘         └──────────────────┘
```

(ASCII diagram; keep it as plain as the repo.)

## Layers and rules

1. **`model/`** — pure types with three duties: the type itself, a raw SQL row decoder (positional `decode.field(0, …)` matching the select order), and a JSON encoder. No SQL strings here, no HTTP here.
2. **`store/`** — one module per aggregate table group. All SQL lives here. `store/projects` is the canonical shape: `list`, `get`, `create`, `set_status`, `delete`. Writes read back the record (via `last_insert_rowid()`) so callers always receive domain values, never ids alone.
3. **Actors** (`orchestrator.gleam`, `osint/watcher.gleam`) — own in-memory state and a message protocol with `GetSnapshot`-style request messages answered via `process.call` subjects. Long-running work goes here, never in HTTP handler processes beyond quick calls.
4. **`web/`** — routes, input decoders, response shaping. Handlers receive a `Context` (db connection, config, actor subjects) — the single composition point is `app.serve`.
5. **Feature modules** (`fuzz.gleam`, `mitm.gleam`, `agent.gleam`) — the subsystem seams with typed contracts fixed early so later phases touch implementation only, not call sites.

Rules of thumb:
- Handlers never embed SQL; stores never know HTTP; models know neither.
- Every state change worth reviewing writes an `audit_log` row via `store/approvals.audit_record` (or inside `decide`).
- One-way state machines (approval decided-once, task lifecycle) live in the `model` so stores and actors both inherit the invariants.

## Data model (SQLite)

Per engagement one database file (default `data/sentinel.db`):

- `projects` — the isolation scope; nearly everything references a project with `on delete cascade`.
- `assets` (+kind: domain/ip/service/url), `findings` (severity, cvss, status, evidence JSON) — the reporting core.
- `approvals` — command requests with mode/status decided_at; `audit_log` — append-only trail.
- `pocs`, `poc_feeds` — Nuclei template catalog and subscription sources.
- `osint_repos`, `osint_events` — watch list + detected commit events.
- `tasks` — orchestrator unit-of-work records with lifecycle status.
- `flows` — captured/sent HTTP exchanges with raw text evidence.
- `chat_sessions`, `chat_messages` — agent conversations replayed as model context.

Migrations: `db.gleam` `migrations` const, version records in `schema_migrations`; schema changes append a new `(version, ddl)` tuple. `pragma journal_mode=wal` and `foreign_keys=on` are applied at migrate time.

## HTTP wiring

wisp 2 on mist 6 (`wisp_mist.handler`) — wisp gives body parsing (`require_json` with stdlib decoders), logging, crash rescue; mist owns the socket. The router pattern-matches `(request.method, request.path_segments(request))` directly — no macro framework on purpose; the case list doubles as the API table.

## Concurrency model

Everything interactive is request-scoped except the two actors:

- **Orchestrator** — queue runner; phase 6 replaces its stub executor with the agent runtime + tool calls, persisting through `store/tasks`.
- **OSINT watcher** — self-reschedules via `process.send_after`; phase 5 fills `poll/1` with provider API calls and `store/osint.record_event`.

Supervision: actors start unsupervised in the scaffold (`let assert Ok(...)` in `app.serve`). Phase 6/7 move them under `gleam/otp/supervisor` when restart policy matters.

## Security posture of the scaffold itself

- Console binds `127.0.0.1` by default. Authentication is the bearer-token gate in `web/auth.gleam`: every `/api` route except the open probes (`/api/health`, `/api/version`, the console page) requires `Authorization: Bearer <token>`. The comparison is constant-time (`crypto.secure_compare` over the raw bytes) and fails closed on an empty configured token. The token comes from `SENTINEL_TOKEN`, or is generated on first boot into `data/sentinel.token` with owner-only permissions (0600). Phase 2 replaces this static token with user accounts, sessions and TOTP.
- Secret key base is generated per boot (fine while there are no cookies to keep; becomes persistent in phase 2).
- The DB runs with WAL; the data directory is the trust boundary for now — keep one per engagement.
