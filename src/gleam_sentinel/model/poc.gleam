//// POC library entries, one per Nuclei (or Nuclei-like) template.
//// Templates are stored as files on disk; this record is the catalog row.

import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option}
import gleam_sentinel/model/asset
import gleam_sentinel/model/finding.{
  type Severity, severity_from_string, severity_to_string,
}

pub type Poc {
  Poc(
    id: Int,
    template_id: String,
    name: String,
    severity: Severity,
    tags: List(String),
    path: String,
    feed_id: Option(Int),
    synced_at: String,
  )
}

fn decode_severity(value: String) -> Severity {
  case severity_from_string(value) {
    Ok(severity) -> severity
    Error(_) -> finding.Info
  }
}

/// Decode an `(id, template_id, name, severity, tags, path, feed_id,
/// synced_at)` row.
pub fn decoder() -> decode.Decoder(Poc) {
  use id <- decode.field(0, decode.int)
  use template_id <- decode.field(1, decode.string)
  use name <- decode.field(2, decode.string)
  use severity_s <- decode.field(3, decode.string)
  use tags_raw <- decode.field(4, decode.string)
  use path <- decode.field(5, decode.string)
  use feed_id <- decode.field(6, decode.optional(decode.int))
  use synced_at <- decode.field(7, decode.string)
  decode.success(Poc(
    id:,
    template_id:,
    name:,
    severity: decode_severity(severity_s),
    tags: asset.decode_tags(tags_raw),
    path:,
    feed_id:,
    synced_at:,
  ))
}

pub fn to_json(poc: Poc) -> json.Json {
  json.object([
    #("id", json.int(poc.id)),
    #("template_id", json.string(poc.template_id)),
    #("name", json.string(poc.name)),
    #("severity", json.string(severity_to_string(poc.severity))),
    #("tags", json.array(poc.tags, json.string)),
    #("path", json.string(poc.path)),
    #("feed_id", json.nullable(poc.feed_id, json.int)),
    #("synced_at", json.string(poc.synced_at)),
  ])
}
