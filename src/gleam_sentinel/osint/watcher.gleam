//// The OSINT watcher: an actor that wakes on a timer and polls the
//// monitored repository list for new commits.
////
//// Polling (GitHub API over the project's egress) lands in phase 5; the
//// actor scaffolding here — self-rescheduling timer, status subject — is
//// final so the real poller drops into `poll/1` without touching the
//// web layer or supervision.

import gleam/erlang/process.{type Subject}
import gleam/otp/actor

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
  State(subject: Subject(Message), polls: Int, watching: Int, interval_ms: Int)
}

/// Start the watcher. The first poll is scheduled one interval out.
pub fn start(interval_ms: Int) -> Result(Subject(Message), actor.StartError) {
  let started =
    actor.new_with_initialiser(1000, initialise(interval_ms))
    |> actor.on_message(handle_message)
    |> actor.start
  case started {
    Ok(started) -> Ok(started.data)
    Error(error) -> Error(error)
  }
}

fn initialise(
  interval_ms: Int,
) -> fn(Subject(Message)) ->
  Result(actor.Initialised(State, Message, Subject(Message)), String) {
  fn(subject: Subject(Message)) {
    process.send_after(subject, interval_ms, Poll)
    let state = State(subject:, polls: 0, watching: 0, interval_ms:)
    actor.initialised(state) |> actor.returning(subject) |> Ok
  }
}

fn handle_message(
  state: State,
  message: Message,
) -> actor.Next(State, Message) {
  case message {
    Poll -> {
      // Phase 5 replaces this no-op body with the provider poll.
      let _ = poll(state)
      process.send_after(state.subject, state.interval_ms, Poll)
      actor.continue(State(..state, polls: state.polls + 1))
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

/// One poll cycle. Phase 5 replaces this body: list enabled repos from
/// the store, fetch each branch head over the provider API using the
/// project's egress, record unseen commits as osint events.
fn poll(state: State) -> Nil {
  let _ = state
  Nil
}

/// Convenience wrapper for API handlers.
pub fn status(watcher: Subject(Message)) -> Status {
  process.call(watcher, 5000, GetStatus)
}
