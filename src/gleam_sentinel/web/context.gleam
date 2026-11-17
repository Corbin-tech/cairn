//// Shared request context for all web handlers: database handle, config,
//// and the subjects of the long-running actors.

import gleam/erlang/process.{type Subject}
import gleam_sentinel/config.{type Config}
import gleam_sentinel/orchestrator
import gleam_sentinel/osint/watcher
import sqlight

pub type Context {
  Context(
    db: sqlight.Connection,
    config: Config,
    orchestrator: Subject(orchestrator.Message),
    watcher: Subject(watcher.Message),
  )
}
