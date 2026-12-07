//// Store: orchestrator task records and chat sessions.
////
//// Task rows persist what the queue actor runs so progress survives
//// restarts; chat sessions persist the agent conversation history the
//// agent runtime (phase 6) will replay as model context.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/task
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

pub fn create_task(
  connection: sqlight.Connection,
  project_id: Option(Int),
  kind: String,
  prompt: String,
) -> Result(task.Task, sqlight.Error) {
  case
    sqlight.query(
      "insert into tasks (project_id, kind, prompt) values (?, ?, ?)
       returning id, project_id, kind, prompt, status, result, created_at",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(kind),
        sqlight.text(prompt),
      ],
      expecting: task.decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn list_tasks(
  connection: sqlight.Connection,
) -> Result(List(task.Task), sqlight.Error) {
  sqlight.query(
    "select id, project_id, kind, prompt, status, result, created_at
     from tasks order by id desc limit 200",
    on: connection,
    with: [],
    expecting: task.decoder(),
  )
}

pub fn set_task_result(
  connection: sqlight.Connection,
  id: Int,
  status: task.TaskStatus,
  result: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update tasks set status = ?, result = ?, updated_at = datetime('now')
       where id = ? and status = 'running' returning id",
      on: connection,
      with: [
        sqlight.text(task.status_to_string(status)),
        sqlight.text(result),
        sqlight.int(id),
      ],
      expecting: int_decoder(),
    )
  {
    Ok([_]) -> Ok(Nil)
    Ok(_) -> Error(unexpected("task is not running"))
    Error(error) -> Error(error)
  }
}

pub fn claim_task(
  connection: sqlight.Connection,
  id: Int,
) -> Result(task.Task, sqlight.Error) {
  case
    sqlight.query(
      "update tasks set status = 'running', updated_at = datetime('now')
     where id = ? and status = 'queued'
     returning id, project_id, kind, prompt, status, result, created_at",
      on: connection,
      with: [sqlight.int(id)],
      expecting: task.decoder(),
    )
  {
    Ok([task]) -> Ok(task)
    Ok(_) -> Error(unexpected("task is not queued"))
    Error(error) -> Error(error)
  }
}

// -- Chat sessions --

pub type ChatMessage {
  ChatMessage(
    id: Int,
    session_id: Int,
    role: String,
    content: String,
    created_at: String,
  )
}

/// A chat session row, including the session-scoped approval mode
/// (phase 1): approvals raised inside a session inherit its mode unless
/// the operator changed it.
pub type Session {
  Session(
    id: Int,
    project_id: Option(Int),
    title: String,
    mode: String,
    created_at: String,
  )
}

/// Fetch one session, if it exists.
pub fn get_session(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(Session), sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, title, mode, created_at
       from chat_sessions where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: session_decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

/// Set the session-scoped approval mode. Mode strings are validated by
/// the caller (`model/approval.mode_from_string`) before they get here.
pub fn set_session_mode(
  connection: sqlight.Connection,
  id: Int,
  mode: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update chat_sessions set mode = ? where id = ?",
      on: connection,
      with: [sqlight.text(mode), sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

fn session_decoder() -> decode.Decoder(Session) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.optional(decode.int))
  use title <- decode.field(2, decode.string)
  use mode <- decode.field(3, decode.string)
  use created_at <- decode.field(4, decode.string)
  decode.success(Session(id:, project_id:, title:, mode:, created_at:))
}

pub fn create_session(
  connection: sqlight.Connection,
  project_id: Option(Int),
  title: String,
) -> Result(Int, sqlight.Error) {
  case
    sqlight.query(
      "insert into chat_sessions (project_id, title) values (?, ?)
       returning id",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(title),
      ],
      expecting: int_decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn add_message(
  connection: sqlight.Connection,
  session_id: Int,
  role: String,
  content: String,
) -> Result(ChatMessage, sqlight.Error) {
  case
    sqlight.query(
      "insert into chat_messages (session_id, role, content) values (?, ?, ?)
       returning id, session_id, role, content, created_at",
      on: connection,
      with: [
        sqlight.int(session_id),
        sqlight.text(role),
        sqlight.text(content),
      ],
      expecting: message_decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn list_messages(
  connection: sqlight.Connection,
  session_id: Int,
) -> Result(List(ChatMessage), sqlight.Error) {
  sqlight.query(
    "select id, session_id, role, content, created_at from (
       select id, session_id, role, content, created_at
       from chat_messages where session_id = ? order by id desc limit 500
     ) order by id asc",
    on: connection,
    with: [sqlight.int(session_id)],
    expecting: message_decoder(),
  )
}

pub fn recent_messages_through(
  connection: sqlight.Connection,
  session_id: Int,
  message_id: Int,
) -> Result(List(ChatMessage), sqlight.Error) {
  sqlight.query(
    "select id, session_id, role, content, created_at from (
       select id, session_id, role, content, created_at from chat_messages
       where session_id = ? and id <= ? order by id desc limit 50
     ) order by id asc",
    on: connection,
    with: [sqlight.int(session_id), sqlight.int(message_id)],
    expecting: message_decoder(),
  )
}

fn message_decoder() -> decode.Decoder(ChatMessage) {
  use id <- decode.field(0, decode.int)
  use session_id <- decode.field(1, decode.int)
  use role <- decode.field(2, decode.string)
  use content <- decode.field(3, decode.string)
  use created_at <- decode.field(4, decode.string)
  decode.success(ChatMessage(id:, session_id:, role:, content:, created_at:))
}
