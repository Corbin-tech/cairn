//// HTTP request/response pairs captured by the MITM proxy or sent from the
//// WebFuzz workbench. Storing the raw text (rather than only the parsed
//// view) keeps byte evidence for reports, the way the reference system's
//// MITM centre does.

import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option}

pub type Source {
  Mitm
  Fuzz
}

pub type Flow {
  Flow(
    id: Int,
    project_id: Option(Int),
    source: Source,
    method: String,
    url: String,
    status_code: Option(Int),
    request_raw: String,
    response_raw: Option(String),
    created_at: String,
  )
}

pub fn source_to_string(source: Source) -> String {
  case source {
    Mitm -> "mitm"
    Fuzz -> "fuzz"
  }
}

pub fn source_from_string(value: String) -> Result(Source, Nil) {
  case value {
    "mitm" -> Ok(Mitm)
    "fuzz" -> Ok(Fuzz)
    _ -> Error(Nil)
  }
}

/// Decode an `(id, project_id, source, method, url, status_code,
/// request_raw, response_raw, created_at)` row.
pub fn decoder() -> decode.Decoder(Flow) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.optional(decode.int))
  use source_s <- decode.field(2, decode.string)
  use method <- decode.field(3, decode.string)
  use url <- decode.field(4, decode.string)
  use status_code <- decode.field(5, decode.optional(decode.int))
  use request_raw <- decode.field(6, decode.string)
  use response_raw <- decode.field(7, decode.optional(decode.string))
  use created_at <- decode.field(8, decode.string)
  let source = source_from_string(source_s) |> fallback(Fuzz)
  decode.success(Flow(
    id:,
    project_id:,
    source:,
    method:,
    url:,
    status_code:,
    request_raw:,
    response_raw:,
    created_at:,
  ))
}

pub fn to_json(flow: Flow) -> json.Json {
  json.object([
    #("id", json.int(flow.id)),
    #("project_id", json.nullable(flow.project_id, json.int)),
    #("source", json.string(source_to_string(flow.source))),
    #("method", json.string(flow.method)),
    #("url", json.string(flow.url)),
    #("status_code", json.nullable(flow.status_code, json.int)),
    #("request_raw", json.string(flow.request_raw)),
    #("response_raw", json.nullable(flow.response_raw, json.string)),
    #("created_at", json.string(flow.created_at)),
  ])
}

fn fallback(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}
