//// Store: approval-bound tool executions.
////
//// A tool run cannot execute until its approval is approved. The row keeps
//// the exact input JSON and final output so the audit trail can connect
//// decision -> execution -> result without trusting caller-supplied text.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/store/sql.{nil_decoder, unexpected}
import sqlight

pub type ToolRun {
  ToolRun(
    id: Int,
    approval_id: Int,
    project_id: Option(Int),
    tool: String,
    input_json: String,
    status: String,
    output: Option(String),
    created_at: String,
    completed_at: Option(String),
  )
}

pub fn decoder() -> decode.Decoder(ToolRun) {
  use id <- decode.field(0, decode.int)
  use approval_id <- decode.field(1, decode.int)
  use project_id <- decode.field(2, decode.optional(decode.int))
  use tool <- decode.field(3, decode.string)
  use input_json <- decode.field(4, decode.string)
  use status <- decode.field(5, decode.string)
  use output <- decode.field(6, decode.optional(decode.string))
  use created_at <- decode.field(7, decode.string)
  use completed_at <- decode.field(8, decode.optional(decode.string))
  decode.success(ToolRun(
    id:,
    approval_id:,
    project_id:,
    tool:,
    input_json:,
    status:,
    output:,
    created_at:,
    completed_at:,
  ))
}

pub fn create(
  connection: sqlight.Connection,
  approval_id: Int,
  project_id: Option(Int),
  tool: String,
  input_json: String,
) -> Result(ToolRun, sqlight.Error) {
  case
    sqlight.query(
      "insert into tool_runs (approval_id, project_id, tool, input_json)
       values (?, ?, ?, ?)
       returning id, approval_id, project_id, tool, input_json, status, output, created_at, completed_at",
      on: connection,
      with: [
        sqlight.int(approval_id),
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(tool),
        sqlight.text(input_json),
      ],
      expecting: decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted tool run could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(ToolRun), sqlight.Error) {
  case
    sqlight.query(
      "select id, approval_id, project_id, tool, input_json, status, output,
              created_at, completed_at
       from tool_runs where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn list(
  connection: sqlight.Connection,
  limit: Int,
) -> Result(List(ToolRun), sqlight.Error) {
  sqlight.query(
    "select id, approval_id, project_id, tool, input_json, status, output,
            created_at, completed_at
     from tool_runs order by id desc limit ?",
    on: connection,
    with: [sqlight.int(limit)],
    expecting: decoder(),
  )
}

pub fn pending_for_approval(
  connection: sqlight.Connection,
  approval_id: Int,
) -> Result(List(ToolRun), sqlight.Error) {
  sqlight.query(
    "select id, approval_id, project_id, tool, input_json, status, output,
            created_at, completed_at
     from tool_runs where approval_id = ? and status = 'pending'",
    on: connection,
    with: [sqlight.int(approval_id)],
    expecting: decoder(),
  )
}

pub fn deny_for_approval(
  connection: sqlight.Connection,
  approval_id: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update tool_runs
       set status = 'denied', output = 'approval denied before execution', completed_at = datetime('now')
       where approval_id = ? and status = 'pending'",
      on: connection,
      with: [sqlight.int(approval_id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Mark a run terminal. The status transition is guarded so a duplicate
/// decision or actor retry cannot execute/complete the same row twice.
pub fn complete(
  connection: sqlight.Connection,
  id: Int,
  status: String,
  output: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update tool_runs
       set status = ?, output = ?, completed_at = datetime('now')
       where id = ? and status = 'pending'",
      on: connection,
      with: [sqlight.text(status), sqlight.text(output), sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}
