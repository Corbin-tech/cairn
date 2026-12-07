//// The OSINT watcher: an actor that wakes on a timer and polls the
//// monitored repository list for new commits.
////
//// The global interval controls scheduler granularity; each configured
//// repository is fetched only once per repository interval.

import gleam/dict.{type Dict}
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/string
import gleam_sentinel/osint/github
import gleam_sentinel/store/osint
import sqlight

pub type Message {
  /// Timer-driven wake-up: run one poll cycle.
  Poll
  /// Ask for watcher status.
  GetStatus(reply_with: Subject(Status))
}

/// Counters reported to the API.
pub type Status {
  Status(polls: Int, watching: Int)
}

pub type State {
  State(
    subject: Subject(Message),
    polls: Int,
    watching: Int,
    interval_ms: Int,
    last_attempt: Dict(Int, Int),
    connection: sqlight.Connection,
  )
}

/// Start the watcher. The first poll is scheduled one interval out.
pub fn start(
  interval_ms: Int,
  connection: sqlight.Connection,
) -> Result(Subject(Message), actor.StartError) {
  let started =
    actor.new_with_initialiser(
      1000,
      initialise(int.max(interval_ms, 1000), connection),
    )
    |> actor.on_message(handle_message)
    |> actor.start
  case started {
    Ok(started) -> Ok(started.data)
    Error(error) -> Error(error)
  }
}

fn initialise(
  interval_ms: Int,
  connection: sqlight.Connection,
) -> fn(Subject(Message)) ->
  Result(actor.Initialised(State, Message, Subject(Message)), String) {
  fn(subject: Subject(Message)) {
    process.send_after(subject, interval_ms, Poll)
    let state =
      State(
        subject:,
        polls: 0,
        watching: 0,
        interval_ms:,
        last_attempt: dict.new(),
        connection:,
      )
    actor.initialised(state) |> actor.returning(subject) |> Ok
  }
}

fn handle_message(
  state: State,
  message: Message,
) -> actor.Next(State, Message) {
  case message {
    Poll -> {
      let #(watching, last_attempt) = poll(state)
      process.send_after(state.subject, state.interval_ms, Poll)
      actor.continue(
        State(..state, polls: state.polls + 1, watching:, last_attempt:),
      )
    }
    GetStatus(reply_with) -> {
      process.send(
        reply_with,
        Status(polls: state.polls, watching: state.watching),
      )
      actor.continue(state)
    }
  }
}

@external(erlang, "sentinel_http_ffi", "monotonic_milliseconds")
fn monotonic_ms() -> Int

pub fn due(now_ms: Int, last_ms: Int, interval_sec: Int) -> Bool {
  now_ms - last_ms >= int.max(interval_sec, 60) * 1000
}

fn poll(state: State) -> #(Int, Dict(Int, Int)) {
  case osint.list_repos(state.connection) {
    Error(_) -> #(state.watching, state.last_attempt)
    Ok(repos) -> {
      let enabled = list.filter(repos, fn(repo) { repo.enabled })
      let attempts =
        list.fold(enabled, dict.new(), fn(acc, repo) {
          let now = monotonic_ms()
          let previous = dict.get(state.last_attempt, repo.id)
          case previous |> gleam_due(now, repo.interval_sec) {
            Ok(last) -> dict.insert(acc, repo.id, last)
            Error(_) -> {
              poll_repo(state.connection, repo)
              dict.insert(acc, repo.id, monotonic_ms())
            }
          }
        })
      #(list.length(enabled), attempts)
    }
  }
}

fn gleam_due(
  previous: Result(Int, Nil),
  now: Int,
  interval_sec: Int,
) -> Result(Int, Nil) {
  case previous {
    Ok(last) ->
      case due(now, last, interval_sec) {
        True -> Error(Nil)
        False -> Ok(last)
      }
    Error(_) -> Error(Nil)
  }
}

fn poll_repo(connection: sqlight.Connection, repo: osint.Repo) -> Nil {
  case repo.provider {
    "github" ->
      case repo.last_seen_sha {
        None ->
          case github.commits(repo.repo, repo.branch, 1) {
            Error(_) -> Nil
            Ok(commits) -> record_new_commits(connection, repo, commits)
          }
        Some(last) ->
          case github.commits_since(repo.repo, repo.branch, last) {
            Error(_) -> Nil
            Ok(commits) -> record_new_commits(connection, repo, commits)
          }
      }
    _ -> Nil
  }
}

fn record_new_commits(
  connection: sqlight.Connection,
  repo: osint.Repo,
  commits: List(github.Commit),
) -> Nil {
  case commits {
    [] -> Nil
    [newest, ..] -> {
      let already_seen = case repo.last_seen_sha {
        Some(sha) -> sha == newest.sha
        None -> False
      }
      case already_seen {
        True -> Nil
        False -> {
          let unseen = case repo.last_seen_sha {
            None -> list.take(commits, 1)
            Some(last) -> take_until_sha(commits, last, [])
          }
          let all_recorded =
            unseen
            |> list.reverse
            |> list.fold(True, fn(recorded, commit) {
              let summary = first_line(commit.message)
              case
                osint.record_event_with_verdict(
                  connection,
                  repo.id,
                  commit.sha,
                  summary,
                  github.verdict(commit.message),
                )
              {
                Ok(_) -> recorded
                Error(_) -> False
              }
            })
          case all_recorded {
            True -> {
              let _ = osint.mark_seen(connection, repo.id, newest.sha)
              Nil
            }
            False -> Nil
          }
        }
      }
    }
  }
}

fn take_until_sha(
  commits: List(github.Commit),
  sha: String,
  acc: List(github.Commit),
) -> List(github.Commit) {
  case commits {
    [] -> list.reverse(acc)
    [commit, ..rest] ->
      case commit.sha == sha {
        True -> list.reverse(acc)
        False -> take_until_sha(rest, sha, [commit, ..acc])
      }
  }
}

fn first_line(text: String) -> String {
  case string.split_once(text, "\n") {
    Ok(#(first, _)) -> first
    Error(_) -> text
  }
}

/// Convenience wrapper for API handlers.
pub fn status(watcher: Subject(Message)) -> Status {
  process.call(watcher, 5000, GetStatus)
}
