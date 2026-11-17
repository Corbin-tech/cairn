# Authorization statement and security boundaries

Sentinel is an operator-side tool for **authorized** penetration testing: engagements with written permission defining targets, scope, and rules of engagement (RoE). It is the operator's responsibility to hold that authorization before enabling any capability below. The tool will remind; it cannot verify.

## Hard rules baked into the design

1. **Approval workflow for side effects.** All side-effecting agent tools (`run_command`, `send_raw_http`) must pass through the approval workflow (`model/approval`). The default mode is `manual`: **nothing runs without a human decision**. Each decision is one-way and audited; there is no code path that flips an approval back to pending.
2. **The audit trail is append-only and unforgeable from the tool's own API.** The API exposes no route to edit or delete `audit_log`, `approvals.decided_at` is set by the state machine only, and every mutation currently in the codebase records what it did.
3. **Loopback-only console by default.** `SENTINEL_HOST=127.0.0.1`. Exposing the console on a network before phase 2 lands auth is explicitly unsupported.
4. **Scoping is structural.** Assets and findings cascade-delete with their project; there is no "global" place the tool itself writes temporary attack data outside `data/`, one directory per engagement.
5. **Explicit stubs, no fake capabilities.** Anything not implemented (MITM capture, OSINT polling, LLM runtime) reports its phase instead of pretending to work. The chat assistant never fabricates an answer; unreplied messages say the runtime is pending.

## Approval modes and their failure behaviour

| Mode | Behaviour in the scaffold | Intended final behaviour (phase 6) |
| --- | --- | --- |
| `manual` | every request blocks until a human decides | unchanged |
| `auto` | `bypasses_review` returns true; **executor still refuses unapproved side effects** until phase 6 ships the allowlist | commands matching a project allowlist run immediately, allowlist itself approval-gated |
| `ai` | falls back to manual behaviour | second model judges the request; judgement failure/timeout **fails closed** (falls back to manual), never silently allows |

The AI reviewer failing **closed** is a hard requirement for phase 6 acceptance.

## Operator safety net (what the tool does to protect itself)

- No listening service other than the console, which binds loopback by default.
- No credentials in the repo; model API keys live in the per-engagement data directory (phase 6) with file permissions tightened.
- SQLite in WAL mode + foreign keys; deleting a project removes its assets/findings/flows with it — one switch to end-of-engagement cleanup.

## What this tool is not

- Not a scanner that runs against arbitrary hosts: it has no autonomous crawling; fuzzing requires explicit operator-supplied requests.
- Not an exploitation framework: nothing ships an exploit; the POC library indexes templates for authorized verification.
- Not for use against systems you don't own or have written permission to test. Keep it that way.
