//// Store: evidence attachments for findings.
////
//// File bytes live under `data/evidence/<finding_id>/` (written by the
//// `evidence` service); this table is the catalog with the sha256
//// digest, so a report can point at verifiable evidence.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

pub type Evidence {
  Evidence(
    id: Int,
    finding_id: Int,
    /// Caller-supplied display name (sanitised by the service).
    name: String,
    /// File name on disk under the evidence directory.
    stored_as: String,
    sha256: String,
    byte_size: Int,
    content_type: String,
    created_at: String,
  )
}

pub fn add(
  connection: sqlight.Connection,
  finding_id: Int,
  name: String,
  stored_as: String,
  sha256: String,
  byte_size: Int,
  content_type: String,
) -> Result(Evidence, sqlight.Error) {
  case
    sqlight.query(
      "insert into finding_evidence
         (finding_id, name, stored_as, sha256, byte_size, content_type)
       values (?, ?, ?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(finding_id),
        sqlight.text(name),
        sqlight.text(stored_as),
        sqlight.text(sha256),
        sqlight.int(byte_size),
        sqlight.text(content_type),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last(connection)
    Error(error) -> Error(error)
  }
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(Evidence), sqlight.Error) {
  case
    sqlight.query(
      "select id, finding_id, name, stored_as, sha256, byte_size,
              content_type, created_at
       from finding_evidence where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn list_by_finding(
  connection: sqlight.Connection,
  finding_id: Int,
) -> Result(List(Evidence), sqlight.Error) {
  sqlight.query(
    "select id, finding_id, name, stored_as, sha256, byte_size,
            content_type, created_at
     from finding_evidence where finding_id = ?
     order by id desc limit 200",
    on: connection,
    with: [sqlight.int(finding_id)],
    expecting: decoder(),
  )
}

/// How many attachments a finding carries (for report lines and the
/// finding view).
pub fn count_by_finding(
  connection: sqlight.Connection,
  finding_id: Int,
) -> Result(Int, sqlight.Error) {
  case
    sqlight.query(
      "select count(*) from finding_evidence where finding_id = ?",
      on: connection,
      with: [sqlight.int(finding_id)],
      expecting: int_decoder(),
    )
  {
    Ok([count]) -> Ok(count)
    Ok(_) -> Ok(0)
    Error(error) -> Error(error)
  }
}

pub fn decoder() -> decode.Decoder(Evidence) {
  use id <- decode.field(0, decode.int)
  use finding_id <- decode.field(1, decode.int)
  use name <- decode.field(2, decode.string)
  use stored_as <- decode.field(3, decode.string)
  use sha256 <- decode.field(4, decode.string)
  use byte_size <- decode.field(5, decode.int)
  use content_type <- decode.field(6, decode.string)
  use created_at <- decode.field(7, decode.string)
  decode.success(Evidence(
    id:,
    finding_id:,
    name:,
    stored_as:,
    sha256:,
    byte_size:,
    content_type:,
    created_at:,
  ))
}

fn fetch_last(
  connection: sqlight.Connection,
) -> Result(Evidence, sqlight.Error) {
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
          Error(unexpected("inserted evidence could not be read back"))
        Error(error) -> Error(error)
      }
    Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
    Error(error) -> Error(error)
  }
}
