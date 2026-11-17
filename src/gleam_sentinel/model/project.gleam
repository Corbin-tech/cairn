//// Projects isolate the work of one engagement: scope, assets, findings,
//// sessions and task runs all hang off a project.

import gleam/dynamic/decode
import gleam/json

pub type Status {
  Active
  Paused
  Archived
}

pub type Project {
  Project(
    id: Int,
    name: String,
    description: String,
    status: Status,
    created_at: String,
  )
}

pub fn status_to_string(status: Status) -> String {
  case status {
    Active -> "active"
    Paused -> "paused"
    Archived -> "archived"
  }
}

pub fn status_from_string(value: String) -> Result(Status, Nil) {
  case value {
    "active" -> Ok(Active)
    "paused" -> Ok(Paused)
    "archived" -> Ok(Archived)
    _ -> Error(Nil)
  }
}

/// Decode a `(id, name, description, status, created_at)` row.
pub fn decoder() -> decode.Decoder(Project) {
  use id <- decode.field(0, decode.int)
  use name <- decode.field(1, decode.string)
  use description <- decode.field(2, decode.string)
  use status_s <- decode.field(3, decode.string)
  use created_at <- decode.field(4, decode.string)
  let status = status_from_string(status_s) |> fallback(Active)
  decode.success(Project(id:, name:, description:, status:, created_at:))
}

pub fn to_json(project: Project) -> json.Json {
  json.object([
    #("id", json.int(project.id)),
    #("name", json.string(project.name)),
    #("description", json.string(project.description)),
    #("status", json.string(status_to_string(project.status))),
    #("created_at", json.string(project.created_at)),
  ])
}

fn fallback(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}
