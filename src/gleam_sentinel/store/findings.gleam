//// Store: vulnerability findings.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/finding
import gleam_sentinel/store/sql.{int_decoder, unexpected}
import sqlight

pub type SetStatusError {
  /// No finding with this id.
  FindingMissing
  /// The requested status is not reachable from the current one.
  InvalidTransition(current: finding.Status, requested: finding.Status)
  /// The store failed.
  StoreError(sqlight.Error)
}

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
       values (?, ?, ?, ?, ?, ?)
       returning id, project_id, asset_id, title, severity, cvss, status, evidence, created_at, updated_at",
      on: connection,
      with: [
        sqlight.int(project_id),
        sqlight.nullable(sqlight.int, asset_id),
        sqlight.text(title),
        sqlight.text(finding.severity_to_string(severity)),
        sqlight.nullable(sqlight.float, cvss),
        sqlight.text(evidence),
      ],
      expecting: finding.decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

/// Move a finding through the review workflow. Transitions are validated
/// with `finding.can_transition` and the update is guarded by the current
/// status, so concurrent reviewers cannot skip states: the loser sees
/// `FindingMissing` (0 rows changed) instead of a silent overwrite.
pub fn set_status(
  connection: sqlight.Connection,
  id: Int,
  next: finding.Status,
) -> Result(Nil, SetStatusError) {
  case get(connection, id) {
    Error(error) -> Error(StoreError(error))
    Ok(None) -> Error(FindingMissing)
    Ok(Some(current)) ->
      case finding.can_transition(current.status, next) {
        False -> Error(InvalidTransition(current.status, next))
        True ->
          case
            sqlight.query(
              "update findings set status = ?, updated_at = datetime('now')
               where id = ? and status = ? returning id",
              on: connection,
              with: [
                sqlight.text(finding.status_to_string(next)),
                sqlight.int(id),
                sqlight.text(finding.status_to_string(current.status)),
              ],
              expecting: int_decoder(),
            )
          {
            Error(error) -> Error(StoreError(error))
            Ok([_]) -> Ok(Nil)
            Ok(_) -> Error(FindingMissing)
          }
      }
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
