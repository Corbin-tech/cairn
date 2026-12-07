//// Store: approvals and the audit trail.
////
//// Every action the agent wants to perform is recorded here first. The
//// decision uses `model/approval.decide` so the state machine (single
//// irreversible decision per request) is enforced at the storage layer,
//// and each decision writes an audit row.

import gleam/dynamic/decode
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam_sentinel/model/approval
import gleam_sentinel/store/sql.{changed, nil_decoder, unexpected}
import sqlight

pub fn create(
  connection: sqlight.Connection,
  project_id: Option(Int),
  command: String,
  reason: String,
  mode: approval.Mode,
) -> Result(approval.Approval, sqlight.Error) {
  case
    sqlight.query(
      "insert into approvals (project_id, command, reason, mode)
       values (?, ?, ?, ?)
       returning id, project_id, command, reason, mode, status, decided_at, created_at",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(command),
        sqlight.text(reason),
        sqlight.text(approval.mode_to_string(mode)),
      ],
      expecting: approval.decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted approval could not be read back"))
    Error(error) -> Error(error)
  }
}

/// Create an approval that is not yet actionable. Tool-bound requests use
/// this while their run row is being attached; `mark_ready` moves it to
/// pending only after the pair exists, without wrapping unrelated writes
/// on the shared connection in a transaction.
pub fn create_preparing(
  connection: sqlight.Connection,
  project_id: Option(Int),
  command: String,
  reason: String,
  mode: approval.Mode,
) -> Result(approval.Approval, sqlight.Error) {
  case
    sqlight.query(
      "insert into approvals (project_id, command, reason, mode, status)
       values (?, ?, ?, ?, 'preparing')
       returning id, project_id, command, reason, mode, status, decided_at, created_at",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(command),
        sqlight.text(reason),
        sqlight.text(approval.mode_to_string(mode)),
      ],
      expecting: approval.decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted approval could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn mark_ready(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update approvals set status = 'pending' where id = ? and status = 'preparing'",
      on: connection,
      with: [sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(approval.Approval), sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, command, reason, mode, status, decided_at,
              created_at
       from approvals where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: approval.decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

/// Pending approvals first, then everything else, newest first.
pub fn list(
  connection: sqlight.Connection,
) -> Result(List(approval.Approval), sqlight.Error) {
  sqlight.query(
    "select id, project_id, command, reason, mode, status, decided_at,
            created_at
     from approvals
     order by status = 'pending' desc, created_at desc
     limit 200",
    on: connection,
    with: [],
    expecting: approval.decoder(),
  )
}

/// Apply a verdict to a pending approval. Returns the updated record, or
/// `Error(Nil)` when the approval is missing or already decided — callers
/// translate that into a conflict response. The update is guarded by
/// `status = 'pending'` and verified with `changes()`, so exactly one
/// racing decision wins; the loser sees `Error(Nil)` instead of a
/// misleading success. Every applied decision writes an audit row.
pub fn decide(
  connection: sqlight.Connection,
  id: Int,
  verdict: approval.Verdict,
) -> Result(approval.Approval, Nil) {
  let found = get(connection, id)
  use record <- result.try(found |> result.replace_error(Nil))
  use record <- result.try(record |> option.to_result(Nil))
  use next_status <- result.try(
    approval.decide(record.status, verdict) |> result.replace_error(Nil),
  )
  let updated =
    sqlight.query(
      "update approvals set status = ?, decided_at = datetime('now')
       where id = ? and status = 'pending'",
      on: connection,
      with: [
        sqlight.text(approval.status_to_string(next_status)),
        sqlight.int(id),
      ],
      expecting: nil_decoder(),
    )
  case updated {
    Error(_) -> Error(Nil)
    Ok(_) ->
      // A zero-row update means another decision won the race: the
      // stored status never took this verdict, so report failure
      // rather than a success that contradicts the record.
      case changed(connection) {
        Ok(True) ->
          case get(connection, id) {
            Ok(Some(applied)) -> {
              // Best-effort: audit rows never block the decision itself.
              let _ =
                audit_record(
                  connection,
                  "operator",
                  "approval." <> approval.status_to_string(next_status),
                  "approvals/" <> int.to_string(id),
                  record.command,
                )
              Ok(applied)
            }
            _ -> Error(Nil)
          }
        _ -> Error(Nil)
      }
  }
}

// -- Audit trail --

pub type AuditEntry {
  AuditEntry(
    id: Int,
    actor: String,
    action: String,
    subject: String,
    detail: String,
    created_at: String,
  )
}

pub fn audit_record(
  connection: sqlight.Connection,
  actor: String,
  action: String,
  subject: String,
  detail: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "insert into audit_log (actor, action, subject, detail)
       values (?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.text(actor),
        sqlight.text(action),
        sqlight.text(subject),
        sqlight.text(detail),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn audit_recent(
  connection: sqlight.Connection,
  limit: Int,
) -> Result(List(AuditEntry), sqlight.Error) {
  sqlight.query(
    "select id, actor, action, subject, detail, created_at
     from audit_log order by id desc limit ?",
    on: connection,
    with: [sqlight.int(limit)],
    expecting: audit_decoder(),
  )
}

fn audit_decoder() -> decode.Decoder(AuditEntry) {
  use id <- decode.field(0, decode.int)
  use actor <- decode.field(1, decode.string)
  use action <- decode.field(2, decode.string)
  use subject <- decode.field(3, decode.string)
  use detail <- decode.field(4, decode.string)
  use created_at <- decode.field(5, decode.string)
  decode.success(AuditEntry(
    id:,
    actor:,
    action:,
    subject:,
    detail:,
    created_at:,
  ))
}
