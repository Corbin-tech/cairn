//// Store: project egress profiles.

import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/egress
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

pub fn list_by_project(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(egress.EgressProfile), sqlight.Error) {
  sqlight.query(
    "select id, project_id, name, kind, host, port, username, password,
            enabled, created_at
     from egress_profiles where project_id = ? order by name",
    on: connection,
    with: [sqlight.int(project_id)],
    expecting: egress.decoder(),
  )
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(egress.EgressProfile), sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, name, kind, host, port, username, password,
              enabled, created_at
       from egress_profiles where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: egress.decoder(),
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
  project_id: Int,
  name: String,
  kind: egress.Kind,
  host: String,
  port: Option(Int),
  username: String,
  password: String,
) -> Result(egress.EgressProfile, sqlight.Error) {
  case
    sqlight.query(
      "insert into egress_profiles
         (project_id, name, kind, host, port, username, password)
       values (?, ?, ?, ?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(project_id),
        sqlight.text(name),
        sqlight.text(egress.kind_to_string(kind)),
        sqlight.text(host),
        sqlight.nullable(sqlight.int, port),
        sqlight.text(username),
        sqlight.text(password),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last(connection)
    Error(error) -> Error(error)
  }
}

pub fn set_enabled(
  connection: sqlight.Connection,
  id: Int,
  enabled: Bool,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update egress_profiles set enabled = ? where id = ?",
      on: connection,
      with: [sqlight.bool(enabled), sqlight.int(id)],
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
      "delete from egress_profiles where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

fn fetch_last(
  connection: sqlight.Connection,
) -> Result(egress.EgressProfile, sqlight.Error) {
  case
    sqlight.query(
      "select last_insert_rowid()",
      on: connection,
      with: [],
      expecting: int_decoder(),
    )
  {
    Ok([id]) ->
      case get(connection, id) {
        Ok(Some(found)) -> Ok(found)
        Ok(None) ->
          Error(unexpected("inserted egress profile could not be read back"))
        Error(error) -> Error(error)
      }
    Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
    Error(error) -> Error(error)
  }
}
