//// Shared request context for all web handlers: database handle, config,
//// the API token, and the subjects of the long-running actors.

import gleam/erlang/process.{type Subject}
import gleam_sentinel/config.{type Config}
import gleam_sentinel/mitm
import gleam_sentinel/orchestrator
import gleam_sentinel/osint/watcher
import sqlight

pub type Context {
  Context(
    db: sqlight.Connection,
    config: Config,
    /// Bearer token required on every non-open `/api` route.
    api_token: String,
    orchestrator: Subject(orchestrator.Message),
    mitm: Subject(mitm.Message),
    watcher: Subject(watcher.Message),
  )
}
