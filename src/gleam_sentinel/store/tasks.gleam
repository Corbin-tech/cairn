//// Store: orchestrator task records and chat sessions.
////
//// Task rows persist what the queue actor runs so progress survives
//// restarts; chat sessions persist the agent conversation history the
//// agent runtime (phase 6) will replay as model context.

import gleam/dynamic/decode
import gleam/option.{type Option}
import gleam_sentinel/model/task
import gleam_sentinel/store/projects.{nil_decoder, unexpected}
import sqlight

pub fn create_task(
  connection: sqlight.Connection,
  project_id: Option(Int),
  kind: String,
  prompt: String,
) -> Result(task.Task, sqlight.Error) {
  case
    sqlight.query(
      "insert into tasks (project_id, kind, prompt) values (?, ?, ?)",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(kind),
        sqlight.text(prompt),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last_task(connection)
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

pub fn set_task_status(
  connection: sqlight.Connection,
  id: Int,
  status: task.TaskStatus,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update tasks set status = ?, updated_at = datetime('now')
       where id = ?",
      on: connection,
      with: [
        sqlight.text(task.status_to_string(status)),
        sqlight.int(id),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

fn fetch_last_task(
  connection: sqlight.Connection,
) -> Result(task.Task, sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, kind, prompt, status, result, created_at
       from tasks where id = last_insert_rowid()",
      on: connection,
      with: [],
      expecting: task.decoder(),
    )
  {
    Ok([found]) -> Ok(found)
    Ok(_) -> Error(unexpected("inserted task could not be read back"))
    Error(error) -> Error(error)
  }
}

// -- Chat sessions --

pub type ChatMessage {
  ChatMessage(id: Int, session_id: Int, role: String, content: String, created_at: String)
}

pub fn create_session(
  connection: sqlight.Connection,
  project_id: Option(Int),
  title: String,
) -> Result(Int, sqlight.Error) {
  case
    sqlight.query(
      "insert into chat_sessions (project_id, title) values (?, ?)",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(title),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) ->
      case
        sqlight.query(
          "select last_insert_rowid()",
          on: connection,
          with: [],
          expecting: int_decoder(),
        )
      {
        Ok([id]) -> Ok(id)
        Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
        Error(error) -> Error(error)
      }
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
      "insert into chat_messages (session_id, role, content) values (?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(session_id),
        sqlight.text(role),
        sqlight.text(content),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) ->
      case
        sqlight.query(
          "select id, session_id, role, content, created_at
           from chat_messages where id = last_insert_rowid()",
          on: connection,
          with: [],
          expecting: message_decoder(),
        )
      {
        Ok([found]) -> Ok(found)
        Ok(_) -> Error(unexpected("inserted message could not be read back"))
        Error(error) -> Error(error)
      }
    Error(error) -> Error(error)
  }
}

pub fn list_messages(
  connection: sqlight.Connection,
  session_id: Int,
) -> Result(List(ChatMessage), sqlight.Error) {
  sqlight.query(
    "select id, session_id, role, content, created_at
     from chat_messages where session_id = ? order by id asc limit 500",
    on: connection,
    with: [sqlight.int(session_id)],
    expecting: message_decoder(),
  )
}

fn message_decoder() -> decode.Decoder(ChatMessage) {
  use id <- decode.field(0, decode.int)
  use session_id <- decode.field(1, decode.int)
  use role <- decode.field(2, decode.string)
  use content <- decode.field(3, decode.string)
  use created_at <- decode.field(4, decode.string)
  decode.success(ChatMessage(
    id:,
    session_id:,
    role:,
    content:,
    created_at:,
  ))
}

fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}
