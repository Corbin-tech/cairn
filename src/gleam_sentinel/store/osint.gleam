//// Store: OSINT repository watch list and detected commit events.
////
//// The watcher actor polls provider APIs (phase 5) and records new
//// commits here; classification of security-relevant commits and
//// reproduction projects land at the same time.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam_sentinel/store/sql.{nil_decoder, unexpected}
import sqlight

pub type Repo {
  Repo(
    id: Int,
    provider: String,
    repo: String,
    branch: String,
    interval_sec: Int,
    enabled: Bool,
    last_seen_sha: Option(String),
    created_at: String,
  )
}

pub type Event {
  Event(
    id: Int,
    repo_id: Int,
    sha: String,
    summary: String,
    verdict: String,
    created_at: String,
  )
}

pub fn list_repos(
  connection: sqlight.Connection,
) -> Result(List(Repo), sqlight.Error) {
  sqlight.query(
    "select id, provider, repo, branch, interval_sec, enabled, last_seen_sha,
            created_at
     from osint_repos order by created_at desc",
    on: connection,
    with: [],
    expecting: repo_decoder(),
  )
}

pub fn get_repo(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(Repo), sqlight.Error) {
  case
    sqlight.query(
      "select id, provider, repo, branch, interval_sec, enabled, last_seen_sha,
              created_at
       from osint_repos where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: repo_decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn add_repo(
  connection: sqlight.Connection,
  repo: String,
  branch: String,
  interval_sec: Int,
) -> Result(Repo, sqlight.Error) {
  case
    sqlight.query(
      "insert into osint_repos (repo, branch, interval_sec) values (?, ?, ?)",
      on: connection,
      with: [
        sqlight.text(repo),
        sqlight.text(branch),
        sqlight.int(interval_sec),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) ->
      case
        sqlight.query(
          "select last_insert_rowid()",
          on: connection,
          with: [],
          expecting: int_decoder(),
        )
      {
        Ok([id]) ->
          case get_repo(connection, id) {
            Ok(Some(found)) -> Ok(found)
            Ok(None) ->
              Error(unexpected("inserted repo could not be read back"))
            Error(error) -> Error(error)
          }
        Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
        Error(error) -> Error(error)
      }
    Error(error) -> Error(error)
  }
}

/// Record a detected commit. The watcher advances `last_seen_sha` after the batch is persisted.
pub fn record_event(
  connection: sqlight.Connection,
  repo_id: Int,
  sha: String,
  summary: String,
) -> Result(Event, sqlight.Error) {
  case
    sqlight.query(
      "insert into osint_events (repo_id, sha, summary) values (?, ?, ?)",
      on: connection,
      with: [sqlight.int(repo_id), sqlight.text(sha), sqlight.text(summary)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) ->
      case
        sqlight.query(
          "select id, repo_id, sha, summary, verdict, created_at
           from osint_events where id = last_insert_rowid()",
          on: connection,
          with: [],
          expecting: event_decoder(),
        )
      {
        Ok([event]) -> Ok(event)
        Ok(_) -> Error(unexpected("inserted event could not be read back"))
        Error(error) -> Error(error)
      }
    Error(error) -> Error(error)
  }
}

pub fn mark_seen(
  connection: sqlight.Connection,
  repo_id: Int,
  sha: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update osint_repos set last_seen_sha = ? where id = ?",
      on: connection,
      with: [sqlight.text(sha), sqlight.int(repo_id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Record an event with a triage verdict. Kept separate from the original
/// helper so older callers retain the default `unknown` verdict.
pub fn record_event_with_verdict(
  connection: sqlight.Connection,
  repo_id: Int,
  sha: String,
  summary: String,
  verdict: String,
) -> Result(Event, sqlight.Error) {
  use event <- result.try(record_event(connection, repo_id, sha, summary))
  case
    sqlight.query(
      "update osint_events set verdict = ? where id = ?",
      on: connection,
      with: [sqlight.text(verdict), sqlight.int(event.id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) ->
      case
        sqlight.query(
          "select id, repo_id, sha, summary, verdict, created_at
           from osint_events where id = ?",
          on: connection,
          with: [sqlight.int(event.id)],
          expecting: event_decoder(),
        )
      {
        Ok([updated]) -> Ok(updated)
        Ok(_) -> Error(unexpected("updated event could not be read back"))
        Error(error) -> Error(error)
      }
    Error(error) -> Error(error)
  }
}

pub fn list_events(
  connection: sqlight.Connection,
  repo_id: Int,
) -> Result(List(Event), sqlight.Error) {
  sqlight.query(
    "select id, repo_id, sha, summary, verdict, created_at
     from osint_events where repo_id = ? order by created_at desc, id desc limit 100",
    on: connection,
    with: [sqlight.int(repo_id)],
    expecting: event_decoder(),
  )
}

fn repo_decoder() -> decode.Decoder(Repo) {
  use id <- decode.field(0, decode.int)
  use provider <- decode.field(1, decode.string)
  use repo <- decode.field(2, decode.string)
  use branch <- decode.field(3, decode.string)
  use interval_sec <- decode.field(4, decode.int)
  use enabled <- decode.field(5, sqlight.decode_bool())
  use last_seen_sha <- decode.field(6, decode.optional(decode.string))
  use created_at <- decode.field(7, decode.string)
  decode.success(Repo(
    id:,
    provider:,
    repo:,
    branch:,
    interval_sec:,
    enabled:,
    last_seen_sha:,
    created_at:,
  ))
}

fn event_decoder() -> decode.Decoder(Event) {
  use id <- decode.field(0, decode.int)
  use repo_id <- decode.field(1, decode.int)
  use sha <- decode.field(2, decode.string)
  use summary <- decode.field(3, decode.string)
  use verdict <- decode.field(4, decode.string)
  use created_at <- decode.field(5, decode.string)
  decode.success(Event(id:, repo_id:, sha:, summary:, verdict:, created_at:))
}

fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}
