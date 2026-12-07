//// The approval workflow that gates every potentially destructive action
//// the agent performs.
////
//// Three modes mirror the reference system:
////
//// - `Manual`: every request waits for a human decision.
//// - `AiReviewed`: a second model judges the request first; on failure or
////   timeout decisions fall back to import-time policy (see
////   `docs/security.md`).
//// - `Auto`: commands matching the project's allowlist run immediately.
////
//// The decision state machine is deliberately one-way: an approval can be
//// decided exactly once, which the audit trail relies on.

import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option}

pub type Mode {
  Manual
  AiReviewed
  Auto
}

pub type Status {
  Preparing
  Pending
  Approved
  Denied
}

pub type Verdict {
  Approve
  Deny
}

pub type Approval {
  Approval(
    id: Int,
    project_id: Option(Int),
    command: String,
    reason: String,
    mode: Mode,
    status: Status,
    decided_at: Option(String),
    created_at: String,
  )
}

pub fn mode_to_string(mode: Mode) -> String {
  case mode {
    Manual -> "manual"
    AiReviewed -> "ai_reviewed"
    Auto -> "auto"
  }
}

pub fn mode_from_string(value: String) -> Result(Mode, Nil) {
  case value {
    "manual" -> Ok(Manual)
    "ai_reviewed" -> Ok(AiReviewed)
    "auto" -> Ok(Auto)
    _ -> Error(Nil)
  }
}

pub fn status_to_string(status: Status) -> String {
  case status {
    Preparing -> "preparing"
    Pending -> "pending"
    Approved -> "approved"
    Denied -> "denied"
  }
}

pub fn status_from_string(value: String) -> Result(Status, Nil) {
  case value {
    "preparing" -> Ok(Preparing)
    "pending" -> Ok(Pending)
    "approved" -> Ok(Approved)
    "denied" -> Ok(Denied)
    _ -> Error(Nil)
  }
}

/// Apply a verdict to a pending approval. Terminal statuses are immutable,
/// so deciding either way again fails.
pub fn decide(status: Status, verdict: Verdict) -> Result(Status, Nil) {
  case status, verdict {
    Pending, Approve -> Ok(Approved)
    Pending, Deny -> Ok(Denied)
    Preparing, _ | Approved, _ | Denied, _ -> Error(Nil)
  }
}

/// Should a command in this mode run immediately, without waiting for a
/// human? The scaffold answer: only `Auto`. `AiReviewed` support arrives
/// with the agent runtime (phase 6).
pub fn bypasses_review(mode: Mode) -> Bool {
  case mode {
    Auto -> True
    _ -> False
  }
}

/// Decode an `(id, project_id, command, reason, mode, status, decided_at,
/// created_at)` row.
pub fn decoder() -> decode.Decoder(Approval) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.optional(decode.int))
  use command <- decode.field(2, decode.string)
  use reason <- decode.field(3, decode.string)
  use mode_s <- decode.field(4, decode.string)
  use status_s <- decode.field(5, decode.string)
  use decided_at <- decode.field(6, decode.optional(decode.string))
  use created_at <- decode.field(7, decode.string)
  let mode = mode_from_string(mode_s) |> fallback(Manual)
  let status = status_from_string(status_s) |> fallback(Pending)
  decode.success(Approval(
    id:,
    project_id:,
    command:,
    reason:,
    mode:,
    status:,
    decided_at:,
    created_at:,
  ))
}

pub fn to_json(approval: Approval) -> json.Json {
  json.object([
    #("id", json.int(approval.id)),
    #("project_id", json.nullable(approval.project_id, json.int)),
    #("command", json.string(approval.command)),
    #("reason", json.string(approval.reason)),
    #("mode", json.string(mode_to_string(approval.mode))),
    #("status", json.string(status_to_string(approval.status))),
    #("decided_at", json.nullable(approval.decided_at, json.string)),
    #("created_at", json.string(approval.created_at)),
  ])
}

fn fallback(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}
