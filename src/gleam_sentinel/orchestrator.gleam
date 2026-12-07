//// The orchestrator: a BEAM actor that owns task execution and drives the
//// one-way task lifecycle (`model/task`) while persisting results.
////
//// The executor is deliberately conservative. General prompts are answered
//// by the configured LLM provider. Target-side effects are not executed from
//// prompt text: they remain approval-gated tools in `web/tools.gleam`. If no
//// provider is configured the task fails with a transparent reason rather
//// than fabricated output.

import gleam/erlang/process.{type Subject}
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam_sentinel/agent.{ChatMessage, System, User}
import gleam_sentinel/agent/llm
import gleam_sentinel/model/task
import gleam_sentinel/store/model_settings
import gleam_sentinel/store/tasks
import sqlight

pub type Message {
  /// Queue a persisted task for execution.
  Enqueue(task_id: Int, prompt: String)
  /// Ask for a snapshot of the queue.
  GetSnapshot(reply_with: Subject(Snapshot))
}

/// Counters reported to the API and dashboards.
pub type Snapshot {
  Snapshot(runs: Int, completed: Int, failed: Int)
}

pub type State {
  State(db: sqlight.Connection, runs: Int, completed: Int, failed: Int)
}

pub fn start(
  connection: sqlight.Connection,
) -> Result(Subject(Message), actor.StartError) {
  let started =
    actor.new(State(db: connection, runs: 0, completed: 0, failed: 0))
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
    Enqueue(task_id, prompt) -> {
      case execute(state.db, task_id, prompt) {
        Ok(_) ->
          actor.continue(
            State(..state, runs: state.runs + 1, completed: state.completed + 1),
          )
        Error(_) ->
          actor.continue(
            State(..state, runs: state.runs + 1, failed: state.failed + 1),
          )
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

fn execute(
  connection: sqlight.Connection,
  task_id: Int,
  prompt: String,
) -> Result(Nil, String) {
  let _ = tasks.set_task_status(connection, task_id, task.Running)
  let result = case model_settings.active(connection) {
    Ok(Some(settings)) ->
      case
        llm.complete(settings, [
          ChatMessage(
            System,
            "You are Sentinel's orchestrator for authorized security testing. Answer the operator's task accurately. Do not claim target-side actions were performed; those require approval-gated tools.",
          ),
          ChatMessage(User, prompt),
        ])
      {
        Ok(text) -> Ok(text)
        Error(error) -> Error("provider error: " <> describe_llm_error(error))
      }
    Ok(None) ->
      Error("no LLM provider configured; configure PUT /api/agent/settings")
    Error(_) -> Error("model settings could not be read")
  }
  case result {
    Ok(text) ->
      case tasks.set_task_result(connection, task_id, task.Completed, text) {
        Ok(Nil) -> Ok(Nil)
        Error(_) -> Error("result could not be persisted")
      }
    Error(reason) -> {
      let _ = tasks.set_task_result(connection, task_id, task.Failed, reason)
      Error(reason)
    }
  }
}

/// Convenience wrapper for API handlers: ask the orchestrator for its
/// snapshot with a bounded wait.
pub fn snapshot(orchestrator: Subject(Message)) -> Snapshot {
  process.call(orchestrator, 5000, GetSnapshot)
}

/// Fire-and-forget enqueue used by the tasks API.
pub fn send_enqueue(
  orchestrator: Subject(Message),
  task_id: Int,
  prompt: String,
) -> Nil {
  process.send(orchestrator, Enqueue(task_id, prompt))
}

fn describe_llm_error(error: llm.LlmError) -> String {
  case error {
    llm.NotConfigured -> "not configured"
    llm.EmptyApiKey -> "API key is empty"
    llm.InvalidResponse -> "provider response could not be decoded"
    llm.HttpFailed(reason) -> reason
  }
}
