# AGENTS.md — working notes for coding agents

Commands: `gleam check` (types), `gleam test` (suite), `gleam run` (console on :7900).
`gleam format` is enforced — CI runs `gleam format --check`; format before committing.

## Layout

- `src/gleam_sentinel/model/` — pure domain types + row decoders + JSON views. No SQL, no HTTP. State machines (one-way decisions, review-workflow transitions) live here.
- `src/gleam_sentinel/store/` — all SQL. `store/projects.gleam` is the canonical shape for new stores (list/get/create/set_status/delete; writes read back the record). Shared helpers (`nil_decoder`, `unexpected`, `int_decoder`, `changed`) live in `store/sql.gleam` — import them from there, not from other stores.
- `src/gleam_sentinel/web/router.gleam` — routes; add to the big `(method, segments)` case, keep handlers below it. Request-body decoders live in `web/inputs.gleam`.
- `web/auth.gleam` gates every `/api` route behind a bearer token (`auth.is_open_route` lists the exceptions — health, version, help, readiness, auth bootstrap/login/status, console). New routes are protected automatically; do not add open routes without updating `docs/security.md`.
- Actors: `orchestrator.gleam`, `osint/watcher.gleam`, `mitm.gleam` manager — messages with `Get*` reply subjects, `process.call` wrappers.
- Subsystem seams: `agent.gleam` + `agent/` (LLM contract/client/runtime), `mitm.gleam` (plaintext HTTP proxy), `fuzz.gleam` (raw send), `evidence.gleam` (attachments), `report.gleam` (markdown export), `http/raw.gleam` (raw HTTP text).
- Migrations: append `(version, ddl)` in `db.gleam`; never rewrite an applied migration. DB file default `data/sentinel.db` (git-ignored).

## Conventions that matter

- The product name users see is **Cairn** (console, banner, API `app`, reports, prompts, docs). Code, package (`gleam_sentinel`), FFI modules, `SENTINEL_*` env vars, `data/sentinel.*` files and storage keys keep the old name on purpose: do not rename them. Mascot SVGs live in `docs/brand/`; the console draws the same rock inline (`rock()` in `console.html`).

- Calls to your own functions use **positional** arguments; labels only where a dependency declares them (sqlight, mist, wisp). Gleam rejects labels the callee did not declare.
- State machines (approval decide-once, task lifecycle) live in `model/` and must stay one-way; stores enforce them, handlers map `Error(Nil)` to 409/400 in this spirit.
- Any state change worth reviewing writes an `audit_log` row.
- Every LLM provider call goes through `agent/llm.complete` with a source label: it enforces the call budget, records `llm_usage` (the console meter), and keeps the meter outside the cached prompt prefix. Do not call providers elsewhere.
- Approved commands run through `runtime.run_command_in`: OS sandbox (`sandbox.gleam`, fails closed), secret-free environment, process-tree kill on timeout. Do not spawn shells another way; `runtime.run_fixed` is only for Sentinel's own fixed commands. Seatbelt applies the last matching rule and silently ignores unresolved paths: keep rules ordered and paths `realpath`-resolved, and extend `test/sandbox_test.gleam` with any new escape you think of.
- Partial capabilities must stay explicit in API/docs/UI; do not fake functionality (TLS interception, VPN tunnels, device bridges, model-native tools).
- Do not compile-guess APIs: dependency sources are in `build/packages/<dep>/src` — read them.

## Safety

This is an authorized-pentest console. Keep approval gating intact when touching the agent/runtime; see `docs/security.md`. Never add a route that edits/deletes `audit_log`.

## Update this file

…when commands, layout, or conventions change. Keep it short.
