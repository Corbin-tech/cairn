//// The asset library, modelled after the original system's asset list:
//// per-project domains, IPs, services and URLs, with tags, notes and
//// links to the findings that reference them.

import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/string

pub type Kind {
  Domain
  Ip
  Service
  Url
}

pub type Asset {
  Asset(
    id: Int,
    project_id: Int,
    kind: Kind,
    value: String,
    tags: List(String),
    notes: String,
    created_at: String,
  )
}

pub fn kind_to_string(kind: Kind) -> String {
  case kind {
    Domain -> "domain"
    Ip -> "ip"
    Service -> "service"
    Url -> "url"
  }
}

pub fn kind_from_string(value: String) -> Result(Kind, Nil) {
  case value {
    "domain" -> Ok(Domain)
    "ip" -> Ok(Ip)
    "service" -> Ok(Service)
    "url" -> Ok(Url)
    _ -> Error(Nil)
  }
}

/// Tags are stored as a JSON array in the column (migration 2); helpers
/// hide that, and malformed rows decode as no tags rather than failing.
pub fn encode_tags(tags: List(String)) -> String {
  tags
  |> list.map(string.trim)
  |> list.filter(fn(tag) { tag != "" })
  |> json.array(json.string)
  |> json.to_string
}

pub fn decode_tags(raw: String) -> List(String) {
  case json.parse(from: raw, using: decode.list(decode.string)) {
    Ok(tags) -> tags
    Error(_) -> []
  }
}

/// Decode an `(id, project_id, kind, value, tags, notes, created_at)` row.
pub fn decoder() -> decode.Decoder(Asset) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.int)
  use kind_s <- decode.field(2, decode.string)
  use value <- decode.field(3, decode.string)
  use tags_raw <- decode.field(4, decode.string)
  use notes <- decode.field(5, decode.string)
  use created_at <- decode.field(6, decode.string)
  let kind = kind_from_string(kind_s) |> fallback(Domain)
  decode.success(Asset(
    id:,
    project_id:,
    kind:,
    value:,
    tags: decode_tags(tags_raw),
    notes:,
    created_at:,
  ))
}

pub fn to_json(asset: Asset) -> json.Json {
  json.object([
    #("id", json.int(asset.id)),
    #("project_id", json.int(asset.project_id)),
    #("kind", json.string(kind_to_string(asset.kind))),
    #("value", json.string(asset.value)),
    #("tags", json.array(asset.tags, json.string)),
    #("notes", json.string(asset.notes)),
    #("created_at", json.string(asset.created_at)),
  ])
}

fn fallback(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}
