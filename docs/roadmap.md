# Roadmap and implementation status

Statuses are intentionally explicit. “Partial” items are exposed as such in the API/docs rather than presented as complete.

## Phase 0 — Scaffold: done

- Project layout, manifest, SQLite schema/migrations, CI, tests.
- Domain models, state machines, stores, actor seams, router/context/input structure.

## Phase 1 — Core CRUD + report polish: done

- Projects/assets/findings/evidence, review transitions, Markdown report, audit trail.
- Session-scoped approval mode and decide-once approvals.

## Phase 2 — Console UI + user auth: done with follow-ups

Implemented:
- Single-page console (`priv/static/console.html`) covering dashboard, traffic, operations, intelligence, agent, and help.
- First-user bootstrap, login, PBKDF2 password hashes, 12-hour sessions, machine-token compatibility.
- Open probes plus machine-readable `/api/help`.

Follow-ups:
- Password change, richer operator administration, CSRF/cookie-session hardening if cookie auth is added later.

## Phase 3 — MITM: partial

Implemented:
- glisten explicit HTTP proxy listener (`POST /api/mitm`).
- Plaintext HTTP forwarding and per-project flow capture.
- Explicit 501 for CONNECT/TLS interception.

Not yet implemented:
- Per-project CA generation and TLS interception.
- Opaque CONNECT tunneling.
- Byte-exact raw-socket WebFuzz mode.
- Multi-project listener demultiplexing.

## Phase 4 — Egress + proxies: partial

Implemented:
- Project-scoped HTTP/SOCKS5/direct profiles.
- WebFuzz egress route selection and validation.

Not yet implemented:
- WireGuard/OpenVPN tunnel-manager integration.
- Per-route health checks and automatic failover.

## Phase 5 — POC library + OSINT: implemented core

Implemented:
- Local-directory/git POC feeds, template metadata indexing.
- Approval-gated Nuclei execution and JSONL-to-findings import.
- GitHub commit polling with security-keyword hints.

Caveats:
- Template metadata parser is deliberately small/line-oriented, not a complete YAML implementation.
- OSINT hints are triage hints, not vulnerability verdicts.

## Phase 6 — Agent runtime: partial

Implemented:
- Model settings store/endpoints; keys are write-only over the API.
- OpenAI-compatible and Anthropic completion clients.
- Persistent chat messages with truthful no-provider/provider-error responses.
- `/finding` operator command.
- LLM-backed orchestrator task execution with persisted task results.

Not yet implemented:
- Streaming responses.
- Model-native tool loop for `run_command`, `send_raw_http`, and `record_finding`.
- AI approval reviewer; `ai` mode still fails closed to manual.
- Session supervision/goal continuation across restarts.

## Phase 7 — Workspaces: partial

Implemented:
- Per-project workspace directories.
- Approval-gated command execution inside the correct workspace.
- Fixed-timeout Erlang port runner and one-shot tool completion.

Not yet implemented:
- Docker/jail isolation, resource limits, network policy, or syscall sandboxing.
- Workspace reset/export lifecycle.

## Phase 8 — Devices + campaigns: partial

Implemented:
- Device inventory records.
- Campaigns, targets, launch fanout into persisted orchestrator tasks.

Not yet implemented:
- adb or iOS device bridges.
- Per-target task dependency graph and richer campaign reporting.

## Deliberately out of scope

- Attacking unowned systems or systems without written authorization.
- Autonomous crawling/exploitation.
- Cloud attack-surface mapping better served by dedicated tooling.
