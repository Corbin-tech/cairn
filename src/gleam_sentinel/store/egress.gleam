//// Store: project egress profiles.

import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/egress
import gleam_sentinel/store/sql.{nil_decoder, unexpected}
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
  case kind {
    egress.HttpProxy | egress.Socks5 ->
      case egress.valid_address(host, port) {
        False ->
          Error(unexpected("proxy profile requires a valid host and port"))
        True ->
          insert(
            connection,
            project_id,
            name,
            kind,
            host,
            port,
            username,
            password,
          )
      }
    _ ->
      insert(connection, project_id, name, kind, host, port, username, password)
  }
}

fn insert(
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
       values (?, ?, ?, ?, ?, ?, ?)
       returning id, project_id, name, kind, host, port, username, password, enabled, created_at",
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
      expecting: egress.decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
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
