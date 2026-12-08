# Security Policy

## Authorized use only

Cairn is an **authorized-penetration-testing agent console**. It is
built to support security testing of systems you have written authorization
to test — nothing else. Do not run it against, or use it to attack, systems
you do not own or lack explicit written permission to test. Misuse may
violate the CFAA, the Computer Fraud and Abuse Act (and equivalents in other
jurisdictions), and the terms of your engagement. The approval workflow and
audit trail exist to keep every action inside that authorization.

## Reporting a vulnerability

If you find a security vulnerability in Cairn itself, please report
it privately rather than opening a public issue:

- Open the repository's **Security** tab and choose **Report a vulnerability**
  (GitHub private vulnerability reporting). Only the maintainers can see it.

Please include a description of the issue, the affected version/commit, and
steps to reproduce. You should receive an acknowledgement within 72 hours.
We ask that you give us a reasonable window to investigate and release a fix
before any public disclosure.

## Scope

In scope: the source code in this repository (HTTP API, token gate, stores,
actors, report/evidence handling).

Out of scope:

- Vulnerabilities in third-party dependencies — please report those upstream
  (we track them via Dependabot).
- Issues that require physical access to the operator's machine, or that
  assume the attacker already holds the API bearer token or can read the
  per-engagement `data/` directory (that directory is the trust boundary).
- Social engineering of the maintainer.

## Handling of engagement data

`data/` (SQLite databases, the bearer token file `sentinel.token`, evidence
attachments) contains live engagement data and is git-ignored. **Never
commit it.** If you believe engagement data or secrets were committed, treat
it as a secret-exposure incident: rotate the token immediately and contact
the address above.

## Supported versions

| Version | Supported |
| --- | --- |
| main (0.1.x, phase 1) | Yes |
| older phases | No |
