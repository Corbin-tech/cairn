# Gleam Sentinel

An authorized-penetration-testing agent console, written in [Gleam](https://gleam.run) on the BEAM — a from-scratch system inspired by zgsfsec's [Full-Chain-Sentinel-System](https://github.com/zgsfsec/Full-Chain-Sentinel-System) (中文: 全链哨兵).

> **Authorized targets only.** Sentinel exists to support penetration testing of systems you have written authorization to test. Read [`docs/security.md`](docs/security.md) before running it. Found a vulnerability in Sentinel itself? Report it privately per [`SECURITY.md`](SECURITY.md).

**Status: Phase 1 complete; static bearer token now, user accounts in phase 2.** The application compiles, its 58 tests pass, a vertical slice (project → asset → finding → dashboard → approval → audit) works end to end over JSON, and every remaining subsystem has a typed home with a documented next phase. See [`docs/roadmap.md`](docs/roadmap.md).

## Feature map (reference system → this project)

| Reference system capability | Where it lives here | Phase |
| --- | --- | --- |
| Project overview / dashboard | `web/router.gleam` → `GET /api/projects/:id/dashboard` | 1 (core done; UI in 2) |
| Projects + isolation | `model/project`, `store/projects` + SQLite schema | 1 (done) |
| Asset library (domains / IPs / services / URLs) | `model/asset`, `store/assets` | 1 (done) |
| Vulnerability library (severity, CVSS, status, evidence) | `model/finding`, `store/findings` | 1 (done) |
| Approvals (manual / auto / AI) + immutable audit | `model/approval`, `store/approvals`, `audit_log` | 1 (manual + auto flags; AI gate in 6) |
| Task running / orchestration | `orchestrator.gleam` actor + `tasks` table | 6 |
| Chat agent with tools | `agent.gleam` (tool registry + message types), `chat_sessions`/`chat_messages` stores | 6 |
| WebFuzz (raw request sender) | `http/raw.gleam`, `fuzz.gleam` → `POST /api/fuzz/send` | 1 (done; byte-exact socket mode in 3) |
| MITM centre (capture + inspect + hand-off to fuzz) | `mitm.gleam` stub, `flows` store | 3 |
| POC library + subscriptions (Nuclei) | `model/poc`, `store/pocs`, `poc_feeds` table | 5 |
| OSINT / open-source vulnerability monitoring | `osint/watcher.gleam` actor, `store/osint` | 5 |
| Per-project proxy egress (SOCKS5/HTTP/WireGuard/OpenVPN) | not yet scoped (needs a port driver) | 7 |
| Android/iOS device bridges | not yet scoped | 8 |
| Engagement/campaign orchestration | task model extends naturally; not yet scoped | 8 |

Phases and acceptance criteria: [`docs/roadmap.md`](docs/roadmap.md). Architecture and module map: [`docs/architecture.md`](docs/architecture.md).

## Quick start

Requires: Gleam 1.19+, Erlang/OTP 27+ (built against OTP 29; SQLite via the `esqlite` NIF, compiled automatically).

```sh
gleam run          # start the console on http://127.0.0.1:7900
gleam test         # run the test suite
gleam run -m gleam_sentinel -- version
```

**Authentication:** every `/api` route except `health`, `version` and the console placeholder requires `Authorization: Bearer <token>`. The token is read from `SENTINEL_TOKEN`, or generated on first boot into `data/sentinel.token` (mode 0600). Verified by a 16-sub-agent security audit; full auth lands in phase 2.

Configuration is environment-driven with development defaults:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SENTINEL_HOST` | `127.0.0.1` | Bind address |
| `SENTINEL_PORT` | `7900` | Console port |
| `SENTINEL_DATA_DIR` | `data` | Runtime artifacts directory |
| `SENTINEL_DB` | `data/sentinel.db` | SQLite database path |
| `SENTINEL_TOKEN` | (generated) | API bearer token override |
| `SENTINEL_OSINT_INTERVAL_MS` | `60000` | OSINT watcher poll interval |
| `SENTINEL_APPROVAL_MODE` | `manual` | Default approval mode (`manual`, `auto`, `ai`) |

By default the console binds to loopback only. Do not expose it to a network before phase 2 lands user auth.

## API sketch

All routes live under `/api`. State-changing actions write rows to the audit trail. Highlights:

```http
GET    /api/health                              (open)   liveness probe
GET    /api/version                             (open)   version info
GET    /api/projects
POST   /api/projects                        {"name": "...", "description": "..."}
GET    /api/projects/:id
PATCH  /api/projects/:id                     {"status": "active|paused|archived"}
DELETE /api/projects/:id
GET    /api/projects/:id/dashboard          project + open findings by severity + orchestrator status
GET    /api/projects/:id/report.md          markdown engagement report (phase 1)
POST   /api/assets                          {"project_id": 1, "kind": "domain", "value": "example.com", "tags": ["web"]}
GET    /api/assets?project=1&kind=&tag=&value=   filter by kind, JSON tag, value substring
POST   /api/findings                        {"project_id": 1, "title": "...", "severity": "high", "cvss": 8.1}
GET    /api/findings?project=1
PATCH  /api/findings/:id                     {"status": "open|confirmed|false_positive|fixed"}
                                                  transitions validated; conflicts return 409 with current state
POST   /api/findings/:id/evidence           {"name": "...", "content_b64": "...", "content_type": "..."} (phase 1)
GET    /api/findings/:id/evidence            list attachments
GET    /api/findings/:id/evidence/:eid       download (content served from the store, digest-prefixed path)
POST   /api/approvals                        {"command": "...", "reason": "...", "session_id?": 1}
POST   /api/approvals/:id/decision           {"verdict": "approve|deny"}          → one-shot; 409 if already decided
GET    /api/approvals
GET    /api/audit
POST   /api/fuzz/send                        {"raw": "GET / HTTP/1.1\r\nHost: ...\r\n\r\n", "tls": true}
GET    /api/flows?project=1&limit=50          limit clamped to 1..500
GET    /api/mitm                             stub status (phase 3)
GET    /api/osint/repos / POST /api/osint/repos / GET /api/osint/repos/:id/events
GET    /api/osint/status
POST   /api/tasks                           {"prompt": "...", "project_id": 1}
GET    /api/orchestrator
GET    /api/agent/tools
POST   /api/sessions / GET /api/sessions/:id / PATCH /api/sessions/:id {"mode": "manual|auto|ai"}
GET    /api/sessions/:id/messages / POST /api/sessions/:id/messages
GET    /api/pocs?q=cve-2021  /  GET|POST /api/poc-feeds
```

## Demo walkthrough (example.com only)

Screenshots captured from a local demo instance seeded exclusively with `example.com` (RFC 2606) data:

![Console landing page](docs/screenshots/console.png)

![`GET /api/projects` with the bearer token](docs/screenshots/api-projects.png)

![`GET /api/projects` without a token returns 401](docs/screenshots/api-401.png)

The console placeholder is already a semantic, accessible page — `lang`, landmarks, skip link, one `h1`, scoped table headers, visible `:focus-visible` rings, ≥ 4.5:1 text contrast and a `prefers-reduced-motion`-safe stylesheet — and the impeccable detector (`detect --json`) reports no anti-patterns on the served HTML.

## Repository layout

```text
src/gleam_sentinel.gleam          entrypoint (CLI: serve / version / help)
src/gleam_sentinel/
  app.gleam                        assembly: db + token + actors + web server
  config.gleam                     env-driven configuration
  db.gleam                         SQLite open + versioned migrations
  version.gleam                    version constants
  model/                           domain types + decoders + JSON views
  store/                           SQL per aggregate (sql.gleam holds shared helpers)
  web/                             router + token gate + input decoders + context
  orchestrator.gleam               task-queue actor (stub executor until phase 6)
  osint/watcher.gleam              self-rescheduling poll actor
  agent.gleam                      agent contract: messages, tool registry, run_step
  fuzz.gleam                       raw-request sender + flow recording
  evidence.gleam                   evidence attachments: sanitise, digest, persist
  report.gleam                     markdown engagement report builder
  http/raw.gleam                   raw HTTP text <-> gleam/http request/response
  mitm.gleam                       MITM service stub (phase 3 plan recorded)
test/                              gleeunit suites (auth, router, workflow, evidence, report, db, raw http, sessions, model, approvals)
docs/                              architecture, roadmap, security
```

## Design choices

- **BEAM instead of Docker-centric design.** The reference system boots Kali work containers per project. On BEAM, isolation per engagement is first achieved by separate Sentinel **data directories** (one SQLite file per engagement, `SENTINEL_DATA_DIR`), container workspaces arrive in phase 7. Concurrency (proxying, watching repos, running tasks) maps to OTP actors rather than external services.
- **Everything through approvals.** Side-effecting agent tools declare `requires_approval: True` in `agent.gleam`; the decision state machine is one-way and every decision writes an immutable audit row. The scaffold already enforces this in `store/approvals`.
- **SQLite over a client-server DB.** An operator workstation tool wants one file per engagement, trivially backed up and exported; WAL mode handles the console's concurrency.
- **Raw text fidelity.** Flows persist the exact request/response text the way Burp/Evidence panels need; phase 3 moves the wire paths to raw sockets for byte-exact bodies.

## License

Apache-2.0 (see `licences` in `gleam.toml`; confirm before first publish).
