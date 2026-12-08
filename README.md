<p align="center"><img src="docs/brand/cairn.svg" width="180" alt="Cairn, a friendly granite rock with a glowing blue crystal seam"></p>

<h1 align="center">Cairn</h1>

<p align="center">An authorized-penetration-testing operations console written in <a href="https://gleam.run">Gleam</a> on the BEAM.</p>

<p align="center"><sub>Formerly Gleam Sentinel. The repository, the Gleam package (<code>gleam_sentinel</code>) and the <code>SENTINEL_*</code> settings keep the original name, so existing setups keep working.</sub></p>

> **Authorized targets only.** Cairn supports testing of systems you have written authorization to test. Read [`docs/security.md`](docs/security.md) before use. Report vulnerabilities in Cairn itself privately per [`SECURITY.md`](SECURITY.md).

**Status: 0.2.0 integration release.** The application compiles, the test suite passes, and the main workflows are live: operator auth, projects/assets/findings/evidence/reports, approval-gated workspace command execution, plaintext HTTP MITM capture, WebFuzz with egress profiles, Nuclei template sync/execution, GitHub OSINT polling, LLM-backed chat/tasks, devices inventory, and campaign fanout. Some roadmap items remain explicitly partial; see [`docs/roadmap.md`](docs/roadmap.md).

![Cairn console dashboard](docs/screenshots/console.png)

## Console

`gleam run` serves an accessible single-page console at `http://127.0.0.1:7900` with:

- machine-token or operator-account sign-in (first-user bootstrap)
- dashboard for projects, assets, and findings
- traffic workbench for WebFuzz, egress profiles, MITM, and captured flows
- operations view for approvals, approval-bound command execution, tool runs, and audit tail
- intelligence view for POC feeds/templates, OSINT watches, and campaigns
- agent view for OpenAI-compatible/Anthropic settings and chat
- built-in feature help and open probe shortcuts

![Traffic workbench and MITM controls](docs/screenshots/console-traffic.png)

![Operations and approval execution](docs/screenshots/console-operations.png)
![Console help](docs/screenshots/console-help.png)

## Meet Cairn

A cairn is a stack of stones that marks the safe path on a trail. The rock in the console header shows what the console needs from you, and the browser tab icon follows it:

<p align="center"><img src="docs/brand/cairn-moods.svg" width="900" alt="Cairn's six moods: idle, scanning, holding an amber approval flag, all clear with a green check, found something with a pink alert, and asleep"></p>

| Mood | When |
| --- | --- |
| Idle | Nothing needs you |
| Scanning | The console is refreshing its data |
| Holding the flag | An approval is waiting for a decision |
| All clear | An approved run just finished with exit 0 (shown for a few seconds) |
| Found something | An approved run failed, or a new high or critical finding appeared (shown for a few seconds) |
| Asleep | Signed out, or the server is unreachable |

The artwork is original SVG drawn in the console's own colours. Each mood is in [`docs/brand/`](docs/brand/) as its own file.

## Quick start

Requires Gleam 1.19+ and Erlang/OTP 27+.

```sh
gleam run          # console on http://127.0.0.1:7900
gleam test         # test suite
gleam run -m gleam_sentinel -- version
```

On first boot Cairn creates `data/sentinel.db` and `data/sentinel.token` (mode 0600). Every `/api` route except documented probes/auth status/login requires `Authorization: Bearer <token>`; operator session tokens are also accepted. First-user bootstrap is open only as a route but requires the machine bearer token, so local shell access alone cannot silently create an operator account.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SENTINEL_HOST` | `127.0.0.1` | Bind address |
| `SENTINEL_PORT` | `7900` | Console port |
| `SENTINEL_DATA_DIR` | `data` | Runtime artifacts directory |
| `SENTINEL_DB` | `data/sentinel.db` | SQLite database path |
| `SENTINEL_TOKEN` | generated | Machine bearer token override |
| `SENTINEL_OSINT_INTERVAL_MS` | `60000` | OSINT watcher poll interval |
| `SENTINEL_APPROVAL_MODE` | `manual` | Default approval mode |
| `SENTINEL_COMMAND_TIMEOUT_MS` | `300000` | Ceiling for one approved command; requests may ask for less |
| `SENTINEL_SANDBOX` | `auto` | `auto`: run approved commands in Seatbelt (macOS) or bubblewrap (Linux) and refuse them when neither works; `off`: run unsandboxed |
| `SENTINEL_SANDBOX_ALLOW_READ` | (empty) | Extra read-only folders for sandboxed commands, colon-separated |
| `GITHUB_TOKEN` | unset | Optional GitHub API token for OSINT polling |

Keep the console loopback-only unless you have independently secured the deployment.

## Capability map

| Capability | Implementation state |
| --- | --- |
| Projects, assets, findings, evidence, review workflow, Markdown report | Implemented |
| Operator accounts + machine bearer token | Implemented; passwords use PBKDF2-HMAC-SHA256 |
| Immutable audit trail | Implemented; no edit/delete route exists |
| Approvals | Implemented; one-way decisions, session/default modes resolved server-side |
| Approval-gated command execution | Implemented; executes once in `data/workspaces/p<project>` |
| WebFuzz | Implemented through hackney; optional HTTP/SOCKS5 egress profile |
| MITM | **Partial:** authenticated plaintext HTTP explicit proxy with flow capture; CONNECT/TLS interception returns 501 |
| Egress | HTTP/SOCKS5 proxy profiles implemented; WireGuard/OpenVPN require an external tunnel manager |
| POC library | Local/git feed sync, metadata indexing, approval-gated Nuclei execution, JSONL finding import |
| OSINT | GitHub commit polling with security-keyword hints |
| Agent | OpenAI-compatible/Anthropic chat completion, persistent messages, `/finding` operator command, LLM-backed tasks; no streaming or autonomous tool loop yet |
| Campaigns | Multi-target fanout into orchestrator tasks |
| Devices | Inventory only; physical adb/iOS bridges are not implemented |

The implementation does not fake unavailable capabilities; partial limitations are exposed in API notes, console help, and the roadmap.

## API overview

Open probes:

```http
GET /api/health
GET /api/version
GET /api/probes/ready
GET /api/help
GET /api/auth/status
POST /api/auth/bootstrap   # machine token required; only while no users exist
POST /api/auth/login
```

Authenticated groups include:

```http
GET|POST /api/projects
GET|POST /api/assets
GET|POST /api/findings
POST /api/tools/run-command
GET /api/tools/runs
GET|POST /api/egress
POST /api/fuzz/send
GET /api/flows
GET|POST|DELETE /api/mitm
GET|POST /api/poc-feeds
POST /api/poc-feeds/:id/sync
POST /api/pocs/:id/run
GET|POST /api/osint/repos
GET|POST /api/campaigns
POST /api/campaigns/:id/launch
GET|POST /api/devices
GET /api/agent/settings
PUT /api/agent/settings
POST /api/sessions/:id/messages
GET /api/audit
GET|POST /api/users
POST /api/auth/logout
```

Use `GET /api/help` for the machine-readable route/help index.

## Repository layout

```text
src/gleam_sentinel.gleam          entrypoint
src/gleam_sentinel/app.gleam      database + actors + web server assembly
src/gleam_sentinel/db.gleam       SQLite migrations
src/gleam_sentinel/model/         domain types and state machines
src/gleam_sentinel/store/         SQL access per aggregate
src/gleam_sentinel/web/           router, auth, inputs, tool execution, context
src/gleam_sentinel/agent/         LLM provider client and runtime glue
src/gleam_sentinel/osint/         GitHub polling watcher
src/gleam_sentinel/poc/           feed checkout/indexing
src/gleam_sentinel/mitm.gleam     explicit HTTP proxy listener
src/gleam_sentinel/fuzz.gleam     raw request sending and flow capture
priv/static/console.html          single-page console
docs/                             architecture, roadmap, security, screenshots
test/                             63 gleeunit tests
```

## License

Apache-2.0.
