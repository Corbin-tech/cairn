//// Evidence attachment service: persists finding evidence under the
//// engagement's data directory and catalogs it with a digest.
////
//// Layout: `data/evidence/<finding_id>/<sha12>-<sanitised-name>`. The
//// generated prefix makes collisions and traversal-style names
//// irrelevant; the caller-supplied name only survives sanitised.

import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam_sentinel/store/evidence
import gleam_sentinel/store/findings
import simplifile
import sqlight

/// Hard cap on a single attachment (the route also caps the request
/// body slightly above this).
pub const max_bytes = 10_485_760

/// Longest display name we accept before sanitising.
pub const max_name_chars = 80

pub type SaveError {
  FindingMissing
  NameInvalid
  TooLarge(size: Int)
  WriteFailed
  StoreFailed
}

/// Save an attachment for a finding. The name is sanitised (lowercase,
/// `[a-z0-9._-]`, no leading dots, bounded length), the content is
/// digested, and the row records everything a report needs.
pub fn save(
  connection: sqlight.Connection,
  data_dir: String,
  finding_id: Int,
  name: String,
  content: BitArray,
  content_type: Option(String),
) -> Result(evidence.Evidence, SaveError) {
  case findings.get(connection, finding_id) {
    Error(_) -> Error(StoreFailed)
    Ok(None) -> Error(FindingMissing)
    Ok(Some(_)) ->
      case validate_name(name) {
        Error(_) -> Error(NameInvalid)
        Ok(name) ->
          case bit_array.byte_size(content) > max_bytes {
            True -> Error(TooLarge(bit_array.byte_size(content)))
            False ->
              save_bytes(
                connection,
                data_dir,
                finding_id,
                name,
                content,
                content_type,
              )
          }
      }
  }
}

fn save_bytes(
  connection: sqlight.Connection,
  data_dir: String,
  finding_id: Int,
  name: String,
  content: BitArray,
  content_type: Option(String),
) -> Result(evidence.Evidence, SaveError) {
  let sha = digest_hex(content)
  let dir = evidence_dir(data_dir, finding_id)
  let stored_as = string.slice(sha, 0, 12) <> "-" <> name
  let path = dir <> "/" <> stored_as
  let _ = simplifile.create_directory_all(dir)
  case simplifile.write_bits(path, content) {
    Error(_) -> Error(WriteFailed)
    Ok(_) -> {
      let type_ =
        option.unwrap(content_type, "application/octet-stream")
        |> string.slice(0, 100)
      case
        evidence.add(
          connection,
          finding_id,
          name,
          stored_as,
          sha,
          bit_array.byte_size(content),
          type_,
        )
      {
        Ok(record) -> Ok(record)
        Error(_) -> Error(StoreFailed)
      }
    }
  }
}

/// Directory holding one finding's attachments.
pub fn evidence_dir(data_dir: String, finding_id: Int) -> String {
  data_dir <> "/evidence/" <> int.to_string(finding_id)
}

/// Absolute-ish path of a stored attachment, for the download route.
pub fn stored_path(data_dir: String, record: evidence.Evidence) -> String {
  evidence_dir(data_dir, record.finding_id) <> "/" <> record.stored_as
}

pub fn digest_hex(content: BitArray) -> String {
  crypto.hash(crypto.Sha256, content)
  |> bit_array.base16_encode
  |> string.lowercase
}

/// Names must be non-empty and not absurd; sanitising then does the real
/// work. Returns `Error(Nil)` for names with nothing usable in them.
pub fn validate_name(name: String) -> Result(String, Nil) {
  let trimmed = string.trim(name)
  case string.length(trimmed) == 0 || string.length(trimmed) > max_name_chars {
    True -> Error(Nil)
    False -> Ok(sanitise(trimmed))
  }
}

/// Lowercase, keep `[a-z0-9._-]`, drop leading dots, collapse to a sane
/// length; falls back to a default when nothing survives.
pub fn sanitise(name: String) -> String {
  let cleaned =
    name
    |> string.lowercase
    |> string.to_graphemes
    |> list.filter(fn(grapheme) { string.contains(allowed_chars, grapheme) })
    |> string.concat
    |> drop_leading_dots
    |> string.slice(0, 60)
  case cleaned {
    "" -> "attachment.bin"
    other -> other
  }
}

const allowed_chars = "abcdefghijklmnopqrstuvwxyz0123456789._-"

fn drop_leading_dots(name: String) -> String {
  case string.starts_with(name, ".") {
    True -> drop_leading_dots(string.drop_start(name, 1))
    False -> name
  }
}
