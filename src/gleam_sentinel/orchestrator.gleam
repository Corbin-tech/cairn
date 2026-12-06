//// The orchestrator: a BEAM actor that owns the in-memory task queue and
//// drives the task lifecycle (`model/task`).
////
//// In the scaffold, enqueueing a task runs it through a stub executor
//// that walks the `Queued -> Running -> Completed` transitions and
//// returns a placeholder result. This is the seam where the agent
//// runtime (phase 6) plugs in: it will pop queued tasks, execute them
//// with the agent + approval gates, and write real results back to the
//// store. The actor exists now so supervision and API wiring are correct
//// from day one.

import gleam/erlang/process.{type Subject}
import gleam/otp/actor
import gleam_sentinel/model/task

pub type Message {
  /// Queue a task for execution.
  Enqueue(prompt: String)
  /// Ask for a snapshot of the queue.
  GetSnapshot(reply_with: Subject(Snapshot))
}

/// Counters reported to the API and dashboards.
pub type Snapshot {
  Snapshot(runs: Int, completed: Int, failed: Int)
}

pub type State {
  State(runs: Int, completed: Int, failed: Int)
}

pub fn start() -> Result(Subject(Message), actor.StartError) {
  let started =
    actor.new(State(runs: 0, completed: 0, failed: 0))
    |> actor.on_message(handle_message)
    |> actor.start
  case started {
    Ok(started) -> Ok(started.data)
    Error(error) -> Error(error)
  }
}

fn handle_message(
  state: State,
  message: Message,
) -> actor.Next(State, Message) {
  case message {
    Enqueue(prompt) -> {
      // Stub executor. The agent runtime replaces the body of this
      // branch in phase 6; until then the lifecycle transitions below
      // exercise the model on every enqueue.
      case stub_run(prompt) {
        task.Completed ->
          actor.continue(State(
            state.runs + 1,
            state.completed + 1,
            state.failed,
          ))
        _ ->
          actor.continue(State(
            state.runs + 1,
            state.completed,
            state.failed + 1,
          ))
      }
    }
    GetSnapshot(reply_with) -> {
      process.send(
        reply_with,
        Snapshot(
          runs: state.runs,
          completed: state.completed,
          failed: state.failed,
        ),
      )
      actor.continue(state)
    }
  }
}

/// Run the task lifecycle in memory with a placeholder result.
fn stub_run(prompt: String) -> task.TaskStatus {
  let final = case task.advance(task.Queued) {
    Ok(task.Running) ->
      case task.advance(task.Running) {
        Ok(done) -> done
        Error(_) -> task.Failed
      }
    // advance only returns Running from Queued; anything else is a bug
    // in the lifecycle and is surfaced as a failed run.
    Ok(_) | Error(_) -> task.Failed
  }
  let _ = prompt
  final
}

/// Convenience wrapper for API handlers: ask the orchestrator for its
/// snapshot with a bounded wait.
pub fn snapshot(orchestrator: Subject(Message)) -> Snapshot {
  process.call(orchestrator, 5000, GetSnapshot)
}

/// Fire-and-forget enqueue used by the tasks API.
pub fn send_enqueue(orchestrator: Subject(Message), prompt: String) -> Nil {
  process.send(orchestrator, Enqueue(prompt))
}
