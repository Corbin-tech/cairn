# Architecture

```text
                 ┌────────────────────────────┐
                 │ priv/static console UI     │
                 └─────────────┬──────────────┘
                               │ JSON over HTTP
                 ┌─────────────▼──────────────┐
                 │ web/router (wisp on mist)  │
                 └──┬───────┬────────┬───────┬┘
       ┌────────────┘       │        │       └─────────────┐
       ▼                    ▼        ▼                     ▼
┌─────────────┐      ┌───────────┐ ┌────────────┐   ┌──────────────┐
│ stores      │      │ orchestr. │ │ osint      │   │ mitm manager │
│ (sqlight)   │      │ actor     │ │ watcher    │   │ + glisten    │
└──────┬──────┘      └─────┬─────┘ └─────┬──────┘   └──────┬───────┘
       ▼                   ▼             ▼                 ▼
┌────────────────────────────────────────────────────────────────┐
│ SQLite data/sentinel.db + data/workspaces + evidence + feeds   │
└────────────────────────────────────────────────────────────────┘
```

## Layers

1. `model/` — pure domain types, row decoders, JSON encoders, and state machines.
2. `store/` — all SQL. Writes read back domain records where practical. Shared row helpers live in `store/sql.gleam`.
3. `web/` — routing, auth boundary, request decoders, response shaping, and approval-bound tool orchestration.
4. Actors — orchestrator executes persisted tasks; OSINT watcher self-reschedules GitHub polls; MITM manager owns listener state.
5. Runtime/feature modules — workspace command execution, WebFuzz/egress, POC sync, LLM provider clients, evidence/report handling.

Rules remain strict: handlers do not embed SQL, stores know nothing about HTTP, and models know neither.

## Security composition

- `web/auth.gleam` gates every non-open API route. Accepted credentials are the machine bearer token or a live row in `console_sessions`.
- `web/tools.gleam` binds executable work to pending `tool_runs` rows. Rows complete only after their approval is irreversibly approved.
- `runtime.gleam` executes approved commands through `/bin/sh` with the port working directory set to `data/workspaces/p<numeric project id>`.
- `audit_log` is append-only; there is intentionally no mutation route.
- LLM keys live in SQLite and are never returned by the settings API.

## Data model additions beyond phase 1

- `users`, `console_sessions` — operator authentication.
- `tool_runs` — approval-bound executable work and output.
- `egress_profiles` — project-scoped direct/HTTP/SOCKS5/VPN route configuration.
- `campaigns`, `campaign_targets`, `devices` — campaign orchestration and device inventory.
- `model_settings` — provider endpoint/model/key configuration.

Migrations append `(version, ddl)` in `db.gleam`; existing migrations are never rewritten.

## Concurrency model

- HTTP requests are request-scoped and quick.
- The orchestrator synchronously executes a task inside its actor and persists `running` → `completed|failed` plus result text.
- The OSINT watcher self-schedules with `process.send_after` and records only unseen commit SHAs.
- The MITM listener uses a glisten acceptor pool. Each authenticated plaintext HTTP connection is forwarded once, recorded as a flow, answered, and closed. CONNECT is explicitly rejected with 501.

The actors are currently started directly in `app.serve` rather than beneath a richer supervision tree; that remains roadmap work.

## Explicit limits

- Working-directory workspace confinement is not container isolation.
- MITM is plaintext HTTP only; TLS interception and opaque CONNECT tunneling are not implemented.
- Agent execution is a completion client plus local slash command, not yet a model-native tool loop.
- Device inventory is not an adb/iOS bridge.
