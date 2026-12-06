# Roadmap

The scaffold intentionally includes a typed home for every reference-system capability. Phases are ordered so each builds on the last and stays independently useful.

## Phase 0 — Scaffold (done)

Done:
- Project layout, manifest, SQLite schema + migration runner, CI.
- Domain models with legal-value state machines (severities, statuses, approval modes, task lifecycle).
- Store layer for every table (projects as the canonical exemplar).
- Actor layer: orchestrator queue (stub executor), OSINT watcher (self-scheduling no-op poll).
- Web API: all resource routes; project→asset→finding→dashboard→approval→audit vertical slice verified end to end; WebFuzz send verified against a live host.
- Raw HTTP parser + renderer with tests; chat + tool-registry contracts in `agent.gleam`.
- API bearer-token gate (`web/auth.gleam`): every `/api` route except `health`, `version` and the console page requires `Authorization: Bearer <token>` — constant-time compare, fail-closed on an empty token; the token comes from `SENTINEL_TOKEN` or is generated on first boot into `data/sentinel.token` (0600).
- 58 passing tests.

## Phase 1 — Core CRUD + report polish (done)

- Finding review workflow: validated transitions (open → confirmed → fixed, false-positive and reopen paths; see `model/finding.can_transition`), enforced in the store with a status-guarded update so concurrent reviewers cannot skip states. Conflicts surface as 409 with the current state.
- Evidence attachments on disk under `data/evidence/<finding_id>/`: sanitised, digest-prefixed file names, sha256 + size + content-type catalogued in the `finding_evidence` table (migration 2), download route serves the stored bytes.
- Asset tags stored as JSON arrays (migration 2) with filter endpoints: `GET /api/assets?project=&kind=&tag=&value=`.
- Markdown report export per project — findings grouped by severity, asset inventory, recent audit tail: `GET /api/projects/:id/report.md`.
- Session-scoped approval mode: `GET`/`PATCH /api/sessions/:id` (`manual|auto|ai`); approval requests carrying a `session_id` inherit the session's mode server-side — callers never set a mode.
- Exit criteria met: an engagement can be recorded (findings, evidence, review workflow) and exported without touching the DB manually.

## Phase 2 — Console UI + user auth

- Serve a static web UI (single-page, no build step yet: hand-rolled or htmx-style) on top of the existing API; the console placeholder page becomes the dashboard.
- User accounts for the console: hashed credentials in a `users` table, first-run bootstrap flow, secret key persisted under `data/`. The phase-1 static bearer token (`web/auth.gleam`) remains as the machine-to-machine gate.
- Exit criteria: a second operator can use the tool without curl.

## Phase 3 — MITM

- glisten TCP listener as explicit HTTP proxy; per-project capture into `flows`.
- CONNECT interception with a generated per-project CA cert (documented trust-store install); refuse opaque-tunnel recording otherwise.
- Raw-socket send path for WebFuzz so wire bytes are byte-exact (replaces hackney for fuzz when fidelity matters).
- Flow viewer API filters (method/status/host) + "send to fuzz" endpoint.
- Exit criteria: browser traffic shows up live in the flow list and replays from fuzz.

## Phase 4 — Egress + proxies

- Project-scoped egress profiles (SOCKS5/HTTP via ports or hackney's proxy options; WireGuard/OpenVPN delegated to a local tun manager or shell-out with approval).
- WebFuzz route selection (direct / project proxy / MITM).
- Exit criteria: a fuzz request visibly exits through the selected project route.

## Phase 5 — POC library + OSINT

- Nuclei template sync from feeds (git clone or raw file fetch, indexes `id`, `name`, `severity`, `tags` from template front matter — YAML parsing dependency decision lands here), POC search already exists.
- Template execution via subprocess (approval-gated) with output parsing into findings.
- OSINT poller body in `osint/watcher.poll`: GitHub API walk of new commits, event recording, simple rule hints (security keywords → verdict suggestions).
- Exit criteria: a watched repo's security-relevant commit appears in `osint_events`.

## Phase 6 — Agent runtime

- Provider-agnostic chat completion client (OpenAI-compatible + Anthropic wire formats) with streaming to the console.
- Tool loop for `agent.default_tools` against real store/fuzz functions; every `requires_approval` tool call enforced through the approval workflow.
- Model settings endpoint (API key storage), supervision of stuck sessions, goal continuation across restarts.
- Exit criteria: a session performs a scoped task (e.g., "check headers of these URLs", "record finding") gated by approvals.

## Phase 7 — Workspaces / containers

- Per-project workspace isolation (Docker or jail-based) behind a `runtime` port module; `run_command` tool executes inside the workspace only.
- Supervised actor tree for all services.
- Exit criteria: agent tool `run_command` executes in the project workspace, cross-project contamination impossible.

## Phase 8 — Devices + campaigns

- Device bridges (Android via adb/ship, iOS via idevice*) as tool providers — requires physical rig; only after runtime proven.
- Campaign/engagement mode: multi-target projects, shared asset pool, per-target task fanning.

## Deliberately out of scope

- Attacking unowned systems — every phase keeps the authorization gate; see `docs/security.md`.
- Cloud attack-surface mapping (the reference system's IaC features are covered better by dedicated tooling).
