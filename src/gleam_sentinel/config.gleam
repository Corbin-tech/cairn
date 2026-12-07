//// Application configuration, loaded from environment variables with
//// sensible local development defaults.

import envoy
import gleam/int
import gleam/result
import gleam/string
import gleam_sentinel/model/approval

pub type Config {
  Config(
    /// Interface the web console binds to.
    host: String,
    /// Port the web console listens on.
    port: Int,
    /// Directory for all runtime artifacts (SQLite database, exports).
    data_dir: String,
    /// Path of the SQLite database file inside `data_dir`.
    db_path: String,
    /// How often the OSINT watcher polls monitored repositories.
    osint_poll_ms: Int,
    /// Approval mode used when a session does not override it.
    default_approval_mode: approval.Mode,
    /// Ceiling for one approved command's wall-clock time. A request may
    /// ask for less; it can never ask for more.
    command_timeout_ms: Int,
  )
}

/// Build a configuration from the process environment, falling back to
/// defaults for anything missing or unparsable.
pub fn load() -> Config {
  let data_dir = env_or("SENTINEL_DATA_DIR", "data")
  Config(
    host: env_or("SENTINEL_HOST", "127.0.0.1"),
    port: int_or("SENTINEL_PORT", 7900),
    data_dir: data_dir,
    db_path: env_or("SENTINEL_DB", data_dir <> "/sentinel.db"),
    osint_poll_ms: int_or("SENTINEL_OSINT_INTERVAL_MS", 60_000),
    default_approval_mode: mode_or("SENTINEL_APPROVAL_MODE", approval.Manual),
    command_timeout_ms: int_or("SENTINEL_COMMAND_TIMEOUT_MS", 300_000)
      |> int.clamp(1000, 3_600_000),
  )
}

fn env_or(name: String, default: String) -> String {
  envoy.get(name) |> result.unwrap(default)
}

fn int_or(name: String, default: Int) -> Int {
  case envoy.get(name) {
    Ok(value) -> int.parse(value) |> result.unwrap(default)
    Error(_) -> default
  }
}

fn mode_or(name: String, default: approval.Mode) -> approval.Mode {
  case envoy.get(name) {
    Ok(value) -> parse_mode(value, default)
    Error(_) -> default
  }
}

fn parse_mode(value: String, default: approval.Mode) -> approval.Mode {
  case string.lowercase(value) {
    "manual" -> approval.Manual
    "auto" -> approval.Auto
    "ai" -> approval.AiReviewed
    _ -> default
  }
}
