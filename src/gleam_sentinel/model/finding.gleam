//// Vulnerability records with CVSS scores, review status and evidence.
//// Severity is ordered so the dashboard and reports can sort and filter
//// consistently.

import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option}

pub type Severity {
  Info
  Low
  Medium
  High
  Critical
}

pub type Status {
  Open
  Confirmed
  FalsePositive
  Fixed
}

pub type Finding {
  Finding(
    id: Int,
    project_id: Int,
    asset_id: Option(Int),
    title: String,
    severity: Severity,
    cvss: Option(Float),
    status: Status,
    evidence: String,
    created_at: String,
  )
}

/// Nuclei-compatible severity names.
pub fn severity_to_string(severity: Severity) -> String {
  case severity {
    Info -> "info"
    Low -> "low"
    Medium -> "medium"
    High -> "high"
    Critical -> "critical"
  }
}

pub fn severity_from_string(value: String) -> Result(Severity, Nil) {
  case value {
    "info" -> Ok(Info)
    "low" -> Ok(Low)
    "medium" -> Ok(Medium)
    "high" -> Ok(High)
    "critical" -> Ok(Critical)
    _ -> Error(Nil)
  }
}

/// Rank used for sorting: `severity_order` of Critical is greater than High.
pub fn severity_order(severity: Severity) -> Int {
  case severity {
    Info -> 0
    Low -> 1
    Medium -> 2
    High -> 3
    Critical -> 4
  }
}

pub fn status_to_string(status: Status) -> String {
  case status {
    Open -> "open"
    Confirmed -> "confirmed"
    FalsePositive -> "false_positive"
    Fixed -> "fixed"
  }
}

pub fn status_from_string(value: String) -> Result(Status, Nil) {
  case value {
    "open" -> Ok(Open)
    "confirmed" -> Ok(Confirmed)
    "false_positive" -> Ok(FalsePositive)
    "fixed" -> Ok(Fixed)
    _ -> Error(Nil)
  }
}

/// The review workflow: an open finding is confirmed or dismissed as a
/// false positive; a confirmed finding is fixed, reclassified, or
/// reopened; fixed and false-positive findings can be reopened if the
/// issue resurfaces or the assessment changes. Re-asserting the current
/// status is allowed (idempotent), everything else is a 409.
pub fn can_transition(from: Status, to: Status) -> Bool {
  case from, to {
    Open, Confirmed | Open, FalsePositive -> True
    Confirmed, Fixed | Confirmed, FalsePositive | Confirmed, Open -> True
    FalsePositive, Open | Fixed, Open -> True
    _, _ -> from == to
  }
}

/// Decode a `(id, project_id, asset_id, title, severity, cvss, status,
/// evidence, created_at)` row.
pub fn decoder() -> decode.Decoder(Finding) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.int)
  use asset_id <- decode.field(2, decode.optional(decode.int))
  use title <- decode.field(3, decode.string)
  use severity_s <- decode.field(4, decode.string)
  use cvss <- decode.field(5, decode.optional(decode.float))
  use status_s <- decode.field(6, decode.string)
  use evidence <- decode.field(7, decode.string)
  use created_at <- decode.field(8, decode.string)
  let severity = severity_from_string(severity_s) |> fallback(Info)
  let status = status_from_string(status_s) |> fallback(Open)
  decode.success(Finding(
    id:,
    project_id:,
    asset_id:,
    title:,
    severity:,
    cvss:,
    status:,
    evidence:,
    created_at:,
  ))
}

pub fn to_json(finding: Finding) -> json.Json {
  json.object([
    #("id", json.int(finding.id)),
    #("project_id", json.int(finding.project_id)),
    #("asset_id", json.nullable(finding.asset_id, json.int)),
    #("title", json.string(finding.title)),
    #("severity", json.string(severity_to_string(finding.severity))),
    #("cvss", json.nullable(finding.cvss, json.float)),
    #("status", json.string(status_to_string(finding.status))),
    #("evidence", json.string(finding.evidence)),
    #("created_at", json.string(finding.created_at)),
  ])
}

fn fallback(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}
