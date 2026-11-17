//// Unit-of-work records for the orchestrator: an ordered, one-way
//// lifecycle that the queue actor and the API both respect.

import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option}

pub type TaskStatus {
  Queued
  Running
  Completed
  Failed
}

pub type Task {
  Task(
    id: Int,
    project_id: Option(Int),
    kind: String,
    prompt: String,
    status: TaskStatus,
    result: Option(String),
    created_at: String,
  )
}

pub fn status_to_string(status: TaskStatus) -> String {
  case status {
    Queued -> "queued"
    Running -> "running"
    Completed -> "completed"
    Failed -> "failed"
  }
}

pub fn status_from_string(value: String) -> Result(TaskStatus, Nil) {
  case value {
    "queued" -> Ok(Queued)
    "running" -> Ok(Running)
    "completed" -> Ok(Completed)
    "failed" -> Ok(Failed)
    _ -> Error(Nil)
  }
}

/// Only forward transitions are legal. Running a task twice, or
/// completing a failed one, is rejected.
pub fn advance(status: TaskStatus) -> Result(TaskStatus, Nil) {
  case status {
    Queued -> Ok(Running)
    Running -> Ok(Completed)
    Completed | Failed -> Error(Nil)
  }
}

/// Mark a running task failed instead of completing it.
pub fn fail(status: TaskStatus) -> Result(TaskStatus, Nil) {
  case status {
    Running -> Ok(Failed)
    _ -> Error(Nil)
  }
}

/// Decode an `(id, project_id, kind, prompt, status, result, created_at)`
/// row.
pub fn decoder() -> decode.Decoder(Task) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.optional(decode.int))
  use kind <- decode.field(2, decode.string)
  use prompt <- decode.field(3, decode.string)
  use status_s <- decode.field(4, decode.string)
  use result <- decode.field(5, decode.optional(decode.string))
  use created_at <- decode.field(6, decode.string)
  let status = status_from_string(status_s) |> fallback(Queued)
  decode.success(Task(
    id:,
    project_id:,
    kind:,
    prompt:,
    status:,
    result:,
    created_at:,
  ))
}

pub fn to_json(task: Task) -> json.Json {
  json.object([
    #("id", json.int(task.id)),
    #("project_id", json.nullable(task.project_id, json.int)),
    #("kind", json.string(task.kind)),
    #("prompt", json.string(task.prompt)),
    #("status", json.string(status_to_string(task.status))),
    #("result", json.nullable(task.result, json.string)),
    #("created_at", json.string(task.created_at)),
  ])
}

fn fallback(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}
