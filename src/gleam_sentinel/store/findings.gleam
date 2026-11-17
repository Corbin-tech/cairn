//// Store: vulnerability findings.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/finding
import gleam_sentinel/store/projects.{nil_decoder, unexpected}
import sqlight

pub fn list_by_project(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(finding.Finding), sqlight.Error) {
  sqlight.query(
    "select id, project_id, asset_id, title, severity, cvss, status,
            evidence, created_at
     from findings where project_id = ? order by created_at desc",
    on: connection,
    with: [sqlight.int(project_id)],
    expecting: finding.decoder(),
  )
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(finding.Finding), sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, asset_id, title, severity, cvss, status,
              evidence, created_at
       from findings where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: finding.decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

/// Record a finding. `asset_id` may be `None` when no library asset is
/// linked yet.
pub fn create(
  connection: sqlight.Connection,
  project_id: Int,
  asset_id: Option(Int),
  title: String,
  severity: finding.Severity,
  cvss: Option(Float),
  evidence: String,
) -> Result(finding.Finding, sqlight.Error) {
  case
    sqlight.query(
      "insert into findings (project_id, asset_id, title, severity, cvss, evidence)
       values (?, ?, ?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(project_id),
        sqlight.nullable(sqlight.int, asset_id),
        sqlight.text(title),
        sqlight.text(finding.severity_to_string(severity)),
        sqlight.nullable(sqlight.float, cvss),
        sqlight.text(evidence),
      ],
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
  status: finding.Status,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update findings set status = ?, updated_at = datetime('now')
       where id = ?",
      on: connection,
      with: [
        sqlight.text(finding.status_to_string(status)),
        sqlight.int(id),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Open findings per severity for the project dashboard.
pub fn counts_by_severity(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(#(String, Int)), sqlight.Error) {
  case
    sqlight.query(
      "select severity, count(*) from findings
       where project_id = ? and status = 'open'
       group by severity",
      on: connection,
      with: [sqlight.int(project_id)],
      expecting: count_decoder(),
    )
  {
    Ok(rows) -> Ok(rows)
    Error(error) -> Error(error)
  }
}

fn count_decoder() -> decode.Decoder(#(String, Int)) {
  use severity <- decode.field(0, decode.string)
  use count <- decode.field(1, decode.int)
  decode.success(#(severity, count))
}

fn fetch_last(
  connection: sqlight.Connection,
) -> Result(finding.Finding, sqlight.Error) {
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
        Ok(None) -> Error(unexpected("inserted finding could not be read back"))
        Error(error) -> Error(error)
      }
    Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
    Error(error) -> Error(error)
  }
}

fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}
