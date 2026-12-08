# Milestones — gleam-sentinel

Goal: make this hire-able on a resume. Deployed as a **private** GitHub repo
(`Corbin-tech/gleam-sentinel`). **No keys/secrets/engagement data in git** — `data/`, `.env`, `*.db*`
must stay ignored and untracked forever. Verified starting state: `gleam test` 52/52 green, CI exists,
clean tree, Apache-2.0 LICENSE.

- [x] **M0 — Safety & hygiene**
  - Harden root `.gitignore`: add `.env`, `.env.*` (except `.env.example`), `*.db`, `*.db-wal`, `*.db-shm`,
    `.DS_Store`. Verify `data/sentinel.token` and `data/sentinel.db*` are untracked (`git status --ignored`).
  - Add root `SECURITY.md`: authorized-use-only policy + private disclosure channel (GitHub private vulnerability reporting).
  - Keep `.sunfire/` ignored (already self-ignored).
- [x] **M1 — Doc truth pass (blocker for a security project)**
  - `README.md`: change "Status: scaffold (phase 0)" to "Phase 1 complete; static bearer token now, user
    accounts in phase 2". Sync test count (52) everywhere.
  - `src/gleam_sentinel/version.gleam`: update `phase` string to match reality.
  - `docs/architecture.md` (~line 71): remove "no authentication yet"; describe the token gate in
    `web/auth.gleam` (constant-time compare, fail-closed on empty token).
  - `docs/roadmap.md`: fix "30 passing tests" → 52.
- [x] **M2 — CI hardening**
  - `.github/workflows/gleam.yml`: add `gleam format --check`, an OTP 27+28 matrix, and a coverage step.
  - Add `.github/dependabot.yml` for gleam deps.
- [x] **M3 — HTTP-layer tests**
  - Add `test/router_test.gleam`: drive `router.handle` with simulated requests against a `:memory:` DB —
    401 unauthenticated on `/api/projects`, authenticated CRUD round-trip, decide-once returns 409,
    `?limit=` clamped 1..500.
- [x] **M4 — Demo evidence & AX pass**
  - The console route (`web/router.gleam` console placeholder) is the only UI: make it a real, accessible
    landing page (semantic HTML, lang, title, focus styles, sufficient contrast, reduced-motion safe) even
    while it's a placeholder. Audit it with the impeccable skill (`scripts/impeccable detect --json` +
    `audit` on the served HTML; read `reference/craft-floor.md` bans).
  - Capture 2–3 screenshots of the API flow (use the demo data) and reference them in README.
- [x] **M5 — Final verification (push-ready)**
  - `gleam format --check`, `gleam test` all green; `git status` clean; confirm no tracked file contains
    tokens/keys (`git grep -E 'AKI[A]|ghp[_]|sk[-]ant[-]|mstrl[_]|sk[-]lf[-]|PRIVATE[ ]KEY'` empty; also grep
    for the live token value from `data/sentinel.token`); commit everything. Do NOT push; coordinator pushes private.

Definition of done: docs match code, router tests added, CI hardened, no secrets tracked, ready for private push.
