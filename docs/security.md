# Authorization statement and security boundaries

Sentinel is an operator-side tool for **authorized** penetration testing only: engagements with written permission defining targets, scope, timing, and rules of engagement. The software cannot verify authorization; the operator must hold it before using any capability.

## Hard rules in the implementation

1. **Approval-gated target-side effects.** Command execution and Nuclei template execution create pending approval rows plus bound `tool_runs` rows. Pending or denied approvals never execute. Approval is one-way; approval executes the bound tool once. WebFuzz remains explicitly operator-supplied raw requests.
2. **Append-only audit.** Important mutations write `audit_log` rows. The API has no route to edit or delete audit rows.
3. **Loopback by default.** The console binds `127.0.0.1` unless the operator overrides `SENTINEL_HOST`. Do not expose it without independent transport/auth hardening.
4. **Bearer-protected API.** Open routes are limited to `/api/health`, `/api/version`, `/api/help`, `/api/probes/ready`, `/api/auth/status`, `/api/auth/bootstrap`, `/api/auth/login`, and the console page. `/api/auth/bootstrap` is network-open so first-run setup can render, but the handler itself requires the machine bearer token. Everything else requires the machine token or a live operator session token. `/api/auth/status` reports only whether bootstrap is needed and how many users exist, not where the token lives. Bootstrap is a single atomic insert, so two racing requests cannot both create a first user. Every response carries `Content-Security-Policy` (connections, images and forms limited to this origin; no framing), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The console keeps credentials in `sessionStorage` (one tab), not `localStorage`.
5. **Operator credentials.** Passwords are stored as PBKDF2-HMAC-SHA256 (`salt:iterations:digest`) with 210,000 iterations. Console sessions expire after 12 hours. Login takes the same PBKDF2 time for unknown usernames, and is refused (429) after 5 failures for one username in 15 minutes or 30 failures in total in a minute; failures are audited as `auth.login_failed`. The machine token is unaffected by the lock. The machine token is generated into `data/sentinel.token` with owner-only permissions unless `SENTINEL_TOKEN` overrides it.
6. **Sandboxed command execution.** Approved commands (run command, Nuclei) run inside the operating system's sandbox with the working directory set to `data/workspaces/p<numeric project id>`, derived server-side from the project id. They can use the network and their own workspace; they cannot read or write Sentinel's data directory (token, database with provider keys, evidence, other projects' workspaces) or the operator's home directory, and they can write nowhere else except temp folders. Tools get `HOME` and `TMPDIR` inside the workspace. Folders on `PATH` under the home directory stay readable so tools installed there still run; add more read-only folders with `SENTINEL_SANDBOX_ALLOW_READ` (colon-separated).
   - **macOS:** Seatbelt (`sandbox-exec`) with a deny-by-default profile generated per run from fully resolved paths. Only listed system services are reachable. Seatbelt on current macOS does not block Apple Events, so the profile also refuses to execute `osascript`, `osacompile`, `open`, `automator`, `shortcuts`, `swift`, `xcrun`, `launchctl` and Finder; macOS Automation permissions (TCC) remain the boundary for any other route to Apple Events or launchd. Run Sentinel from a terminal that has not been granted Automation access to other apps. Apple marks `sandbox-exec` as deprecated; it works on macOS 27.
   - **Linux:** bubblewrap (`bwrap`) with a fresh root: system folders read-only, the workspace read-write, `/tmp` a private tmpfs, all namespaces unshared except the network, `--die-with-parent`. `data/` and the home directory are not mounted at all. Requires unprivileged user namespaces (on Ubuntu 24.04+ allow bwrap through AppArmor).
   - **Fail closed.** With `SENTINEL_SANDBOX=auto` (default) a command is refused when no sandbox works; `SENTINEL_SANDBOX=off` runs commands unsandboxed. The startup banner, `GET /api/sandbox`, the approval dialog and every tool run's output record which sandbox was used.
   - The network is deliberately open so tools can reach engagement targets; scope comes from approvals and the asset-match rule, not the sandbox. On timeout the whole process tree is signalled (TERM, then KILL). Output is kept up to 256 KiB per command. Commands get a minimal environment: `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `TMPDIR`, `USER`, `TZ` and the proxy variables; any name containing `KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PASSWD` or `CREDENTIAL` is unset. Each command request carries a timeout (default 60 s) that the approver sees, capped at `SENTINEL_COMMAND_TIMEOUT_MS` (default 300000). The POC feed `git` sync is Sentinel's own fixed command and runs outside the sandbox.
7. **Secret handling.** LLM API keys are stored unencrypted in the engagement SQLite database, write-only over the API (`api_key_set` is exposed, never the key). Sentinel restricts the database file to its owner at startup. Protect its directory, SQLite sidecars, and backups; do not commit `data/`. Upgrading clears legacy provider keys because their original endpoint cannot be verified. Re-enter keys for trusted endpoints only. Changes to the endpoint's scheme, host, or port clear the old key unless a new one is supplied. Provider calls use HTTPS (plain HTTP is allowed only for numeric loopback), don't follow redirects, and don't use environment proxies. Put credentials only in the dedicated key field, not in URLs, model names, chat, or commands.
8. **Honest capability boundaries.** TLS interception is not implemented. The MITM listener returns 501 for CONNECT rather than silently mishandling opaque tunnels. WireGuard/OpenVPN profiles are rejected until an external tunnel manager is configured. The agent says when no provider is configured rather than fabricating output.

## Approval modes

| Mode | Current behaviour |
| --- | --- |
| `manual` | Human decision required before execution. |
| `auto` | Marks the approval as auto-originated, but execution still waits for approval decision. Do not treat this as an allowlist engine yet. |
| `ai` | Currently falls back to manual behaviour; no autonomous approval is granted. |

This conservative behaviour is deliberate: failure must close, never open.

## Network exposure notes

- The MITM listener binds through glisten's default loopback interface and handles plaintext HTTP explicit-proxy requests only. Every proxied request must carry `Proxy-Authorization` with the machine token or a valid operator session token: `Bearer <token>` for scripts, or `Basic` with any username and the token as the password, which is what browsers send to a proxy. Only the header block is read. Unauthorized traffic receives 407 and is not forwarded or captured. A port that is already in use returns an error instead of stopping Sentinel.
- HTTP/SOCKS5 egress applies to WebFuzz requests. VPN kinds are placeholders for externally managed tunnels.
- GitHub watches and the MITM listener's outbound requests honor Hackney's environment proxy settings. WebFuzz's direct route and LLM provider calls do not use environment proxies.
- GitHub OSINT polling starts for configured repository watches and uses `GITHUB_TOKEN` if set. It runs in the background at the stored per-repository interval (at least 60 seconds, subject to the global scheduler cadence), with up to 10 paginated requests per watch per poll. This can consume GitHub API quota; omit the token or refrain from adding watches if you don't want that usage.
- Natural-language chat, task submission, and campaign launch can send text to the configured LLM provider; loading the console and saving provider settings do not. Campaign launch queues at most 10 tasks and a task is claimed at most once. Sentinel permits at most 10 provider calls per rolling minute and 100 per rolling day per database, requests at most 1,024 output tokens per call, and bounds the input. These are application limits, not a monetary cap; the provider controls billing and may have its own limits. There is no model-initiated tool execution or application-level retry loop. Every provider call that is sent is recorded in `llm_usage` with the token counts the provider reported (input including cached tokens, cache writes, output) and its latency; `GET /api/agent/usage` and the console's usage meter show them against the call budget. Sentinel shows no cost estimate. The model sees a one-line meter after the newest turn (calls used, the output cap). Anthropic requests mark the system prompt and the newest turn as cacheable (`cache_control: ephemeral`), so repeated history is read from the provider's prompt cache; the meter sits outside the cached prefix.

## Data lifetime

Runtime state lives under `data/`: SQLite, token, evidence, POC feed checkouts, and workspaces. Delete the per-engagement data directory at end of engagement according to your retention requirements. SQLite foreign keys cascade project-owned assets/findings/flows when projects are deleted, and the project's evidence files are removed from `data/evidence/` too.

## Scope and feeds

- Nuclei runs only against a target that exactly matches one of the project's assets; free-text targets are refused before an approval is raised.
- A local POC feed must be a templates folder. `/`, top-level folders such as `/home`, the home directory itself, `.`/`..` and paths containing `..` are refused, and one sync indexes at most 20,000 templates.
- The audit log records a 400-character preview of each approved run's output; the full output stays on the tool run (`GET /api/tools/runs`).

## What Sentinel is not

- Not permission to test anything.
- Not an autonomous scanner or exploitation framework.
- Not a byte-exact TLS interception proxy yet.
- Not a sandboxed malware/exploit execution environment.

Report vulnerabilities in Sentinel itself through the private process in `SECURITY.md`.
