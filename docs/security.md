# Authorization statement and security boundaries

Sentinel is an operator-side tool for **authorized** penetration testing only: engagements with written permission defining targets, scope, timing, and rules of engagement. The software cannot verify authorization; the operator must hold it before using any capability.

## Hard rules in the implementation

1. **Approval-gated target-side effects.** Command execution and Nuclei template execution create pending approval rows plus bound `tool_runs` rows. Pending or denied approvals never execute. Approval is one-way; approval executes the bound tool once. WebFuzz remains explicitly operator-supplied raw requests.
2. **Append-only audit.** Important mutations write `audit_log` rows. The API has no route to edit or delete audit rows.
3. **Loopback by default.** The console binds `127.0.0.1` unless the operator overrides `SENTINEL_HOST`. Do not expose it without independent transport/auth hardening.
4. **Bearer-protected API.** Open routes are limited to `/api/health`, `/api/version`, `/api/help`, `/api/probes/ready`, `/api/auth/status`, `/api/auth/bootstrap`, `/api/auth/login`, and the console page. `/api/auth/bootstrap` is network-open so first-run setup can render, but the handler itself requires the machine bearer token. Everything else requires the machine token or a live operator session token.
5. **Operator credentials.** Passwords are stored as PBKDF2-HMAC-SHA256 (`salt:iterations:digest`) with 210,000 iterations. Console sessions expire after 12 hours. The machine token is generated into `data/sentinel.token` with owner-only permissions unless `SENTINEL_TOKEN` overrides it.
6. **Workspace confinement.** Approved shell commands run with the process working directory set to `data/workspaces/p<numeric project id>`. The workspace is derived server-side from the numeric project id, not from command text. This is process working-directory confinement, **not** a container or syscall sandbox.
7. **Secret handling.** LLM API keys are stored in the engagement SQLite database, write-only over the API (`api_key_set` is exposed, never the key). Do not commit `data/`.
8. **Honest capability boundaries.** TLS interception is not implemented. The MITM listener returns 501 for CONNECT rather than silently mishandling opaque tunnels. WireGuard/OpenVPN profiles are rejected until an external tunnel manager is configured. The agent says when no provider is configured rather than fabricating output.

## Approval modes

| Mode | Current behaviour |
| --- | --- |
| `manual` | Human decision required before execution. |
| `auto` | Marks the approval as auto-originated, but execution still waits for approval decision. Do not treat this as an allowlist engine yet. |
| `ai` | Currently falls back to manual behaviour; no autonomous approval is granted. |

This conservative behaviour is deliberate: failure must close, never open.

## Network exposure notes

- The MITM listener binds through glisten's default loopback interface and handles plaintext HTTP explicit-proxy requests only. Every proxied request must carry `Proxy-Authorization: Bearer <machine token>` (or a valid operator session token); unauthorized traffic receives 407 and is not forwarded or captured.
- HTTP/SOCKS5 egress applies to WebFuzz requests. VPN kinds are placeholders for externally managed tunnels.
- GitHub OSINT polling and LLM provider calls are outbound operator-configured traffic; use an egress/network policy appropriate to the engagement.

## Data lifetime

Runtime state lives under `data/`: SQLite, token, evidence, POC feed checkouts, and workspaces. Delete the per-engagement data directory at end of engagement according to your retention requirements. SQLite foreign keys cascade project-owned assets/findings/flows when projects are deleted.

## What Sentinel is not

- Not permission to test anything.
- Not an autonomous scanner or exploitation framework.
- Not a byte-exact TLS interception proxy yet.
- Not a sandboxed malware/exploit execution environment.

Report vulnerabilities in Sentinel itself through the private process in `SECURITY.md`.
