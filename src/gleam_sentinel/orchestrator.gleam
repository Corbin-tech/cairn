//// The orchestrator: a BEAM actor that owns task execution and drives the
//// one-way task lifecycle (`model/task`) while persisting results.
////
//// The executor is deliberately conservative. General prompts are answered
//// by the configured LLM provider. Target-side effects are not executed from
//// prompt text: they remain approval-gated tools in `web/tools.gleam`. If no
//// provider is configured the task fails with a transparent reason rather
//// than fabricated output.

import gleam/erlang/process.{type Subject}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam_sentinel/agent.{ChatMessage, System, User}
import gleam_sentinel/agent/llm
import gleam_sentinel/model/task
import gleam_sentinel/store/model_settings
import gleam_sentinel/store/tasks
import sqlight

pub type Message {
  /// Queue a persisted task for execution.
  Enqueue(task_id: Int)
  /// Ask for a snapshot of the queue.
  GetSnapshot(reply_with: Subject(Snapshot))
  /// A worker finished its task (sent by the worker itself).
  Finished(task_id: Int, outcome: Result(Nil, String))
  /// A monitored worker exited; abnormal if no `Finished` came first.
  WorkerDown(process.Down)
}

/// Counters reported to the API and dashboards.
pub type Snapshot {
  Snapshot(runs: Int, completed: Int, failed: Int, pending: Int, busy: Bool)
}

/// Tasks run one at a time in a monitored worker process, so a slow
/// provider call never blocks the actor: snapshots and enqueues are always
/// answered at once.
pub type State {
  State(
    db: sqlight.Connection,
    self: Subject(Message),
    queue: List(Int),
    current: Option(Int),
    runs: Int,
    completed: Int,
    failed: Int,
  )
}

pub fn start(
  connection: sqlight.Connection,
) -> Result(Subject(Message), actor.StartError) {
  let started =
    actor.new_with_initialiser(1000, fn(self) {
      let selector =
        process.new_selector()
        |> process.select(self)
        |> process.select_monitors(WorkerDown)
      State(
        db: connection,
        self:,
        queue: [],
        current: None,
        runs: 0,
        completed: 0,
        failed: 0,
      )
      |> actor.initialised
      |> actor.selecting(selector)
      |> actor.returning(self)
      |> Ok
    })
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
    Enqueue(task_id) ->
      State(..state, queue: list.append(state.queue, [task_id]))
      |> run_next
      |> actor.continue
    Finished(_, outcome) ->
      State(..record(state, outcome), current: None)
      |> run_next
      |> actor.continue
    WorkerDown(_) ->
      case state.current {
        // Finished already arrived: a normal exit.
        None -> actor.continue(state)
        Some(task_id) -> {
          let reason = "task worker crashed before finishing"
          let _ = tasks.set_task_result(state.db, task_id, task.Failed, reason)
          State(..record(state, Error(reason)), current: None)
          |> run_next
          |> actor.continue
        }
      }
    GetSnapshot(reply_with) -> {
      process.send(
        reply_with,
        Snapshot(
          runs: state.runs,
          completed: state.completed,
          failed: state.failed,
          pending: list.length(state.queue),
          busy: option.is_some(state.current),
        ),
      )
      actor.continue(state)
    }
  }
}

fn record(state: State, outcome: Result(Nil, String)) -> State {
  case outcome {
    Ok(_) ->
      State(..state, runs: state.runs + 1, completed: state.completed + 1)
    Error(_) -> State(..state, runs: state.runs + 1, failed: state.failed + 1)
  }
}

/// Start the next queued task if no worker is running.
fn run_next(state: State) -> State {
  case state.current, state.queue {
    None, [task_id, ..rest] -> {
      let db = state.db
      let self = state.self
      let worker =
        process.spawn_unlinked(fn() {
          process.send(self, Finished(task_id, execute(db, task_id)))
        })
      let _ = process.monitor(worker)
      State(..state, queue: rest, current: Some(task_id))
    }
    _, _ -> state
  }
}

fn execute(
  connection: sqlight.Connection,
  task_id: Int,
) -> Result(Nil, String) {
  use queued <- result.try(
    tasks.claim_task(connection, task_id)
    |> result.replace_error("task is not queued"),
  )
  let result = case model_settings.active(connection) {
    Ok(Some(settings)) ->
      case
        llm.complete(
          connection,
          settings,
          [
            ChatMessage(
              System,
              "You are Sentinel's orchestrator for authorized security testing. Answer the operator's task accurately. Do not claim target-side actions were performed; those require approval-gated tools.",
            ),
            ChatMessage(User, queued.prompt),
          ],
          "task",
        )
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
pub fn send_enqueue(orchestrator: Subject(Message), task_id: Int) -> Nil {
  process.send(orchestrator, Enqueue(task_id))
}

fn describe_llm_error(error: llm.LlmError) -> String {
  case error {
    llm.NotConfigured -> "not configured"
    llm.InvalidEndpoint -> "provider endpoint is invalid"
    llm.BudgetExceeded -> "provider usage limit reached; no request sent"
    llm.BudgetUnavailable ->
      "provider usage limit could not be checked; no request sent"
    llm.InputTooLarge ->
      "provider input exceeds the size limit; no request sent"
    llm.EmptyApiKey -> "API key is empty"
    llm.InvalidResponse -> "provider response could not be decoded"
    llm.HttpFailed(reason) -> reason
  }
}
