//// Store: projects. The exemplar CRUD store — every other store module
//// follows this layout (query, decode row tuples, return models).

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/project
import sqlight

pub fn list(
  connection: sqlight.Connection,
) -> Result(List(project.Project), sqlight.Error) {
  sqlight.query(
    "select id, name, description, status, created_at
     from projects order by created_at desc",
    on: connection,
    with: [],
    expecting: project.decoder(),
  )
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(project.Project), sqlight.Error) {
  case
    sqlight.query(
      "select id, name, description, status, created_at
       from projects where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: project.decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn create(
  connection: sqlight.Connection,
  name: String,
  description: String,
) -> Result(project.Project, sqlight.Error) {
  case
    sqlight.query(
      "insert into projects (name, description) values (?, ?)",
      on: connection,
      with: [sqlight.text(name), sqlight.text(description)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last(connection)
    Error(error) -> Error(error)
  }
}

pub fn set_status(
  connection: sqlight.Connection,
  id: Int,
  status: project.Status,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update projects set status = ? where id = ?",
      on: connection,
      with: [
        sqlight.text(project.status_to_string(status)),
        sqlight.int(id),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn delete(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "delete from projects where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Parameterised statements return rows through `query`, so writes pass a
/// decoder that no row will ever be decoded with.
pub fn nil_decoder() -> decode.Decoder(Nil) {
  decode.success(Nil)
}

fn last_inserted_id(connection: sqlight.Connection) -> Result(Int, sqlight.Error) {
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
}

fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}

fn fetch_last(
  connection: sqlight.Connection,
) -> Result(project.Project, sqlight.Error) {
  case last_inserted_id(connection) {
    Ok(id) ->
      case get(connection, id) {
        Ok(Some(found)) -> Ok(found)
        Ok(None) -> Error(unexpected("inserted project could not be read back"))
        Error(error) -> Error(error)
      }
    Error(error) -> Error(error)
  }
}

pub fn unexpected(reason: String) -> sqlight.Error {
  sqlight.SqlightError(
    code: sqlight.GenericError,
    message: reason,
    offset: -1,
  )
}
