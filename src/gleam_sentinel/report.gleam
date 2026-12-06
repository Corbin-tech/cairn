//// Markdown report export: one engagement, one artefact. Findings
//// grouped by severity, asset summary, and the recent activity tail —
//// everything an engagement hand-off needs, straight from the store.

import gleam/dynamic/decode
import gleam/float
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import gleam_sentinel/model/asset
import gleam_sentinel/model/finding
import gleam_sentinel/model/project
import gleam_sentinel/store/approvals
import gleam_sentinel/store/assets
import gleam_sentinel/store/evidence
import gleam_sentinel/store/findings
import gleam_sentinel/store/projects
import sqlight

pub type ReportError {
  ProjectMissing
  DataError(sqlight.Error)
}

/// Build the engagement report: header, summary, findings grouped by
/// severity (most severe first), asset inventory, recent activity.
pub fn markdown(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(String, ReportError) {
  use found <- result.try(
    projects.get(connection, project_id)
    |> result.map_error(DataError),
  )
  case found {
    None -> Error(ProjectMissing)
    Some(project) -> {
      use now <- result.try(generated_at(connection))
      use finding_rows <- result.try(
        findings.list_by_project(connection, project_id)
        |> result.map_error(DataError),
      )
      use asset_rows <- result.try(
        assets.list_by_project(connection, project_id)
        |> result.map_error(DataError),
      )
      use audit_rows <- result.try(
        approvals.audit_recent(connection, 10)
        |> result.map_error(DataError),
      )
      Ok(
        header(project, now)
        <> findings_summary(finding_rows)
        <> findings_sections(connection, finding_rows)
        <> assets_section(asset_rows)
        <> activity_section(audit_rows)
        <> footer,
      )
    }
  }
}

fn generated_at(connection: sqlight.Connection) -> Result(String, ReportError) {
  case
    sqlight.query(
      "select datetime('now')",
      on: connection,
      with: [],
      expecting: string_decoder(),
    )
  {
    Ok([stamp]) -> Ok(stamp)
    _ -> Ok("")
  }
}

fn string_decoder() -> decode.Decoder(String) {
  use value <- decode.field(0, decode.string)
  decode.success(value)
}

fn header(project: project.Project, now: String) -> String {
  "# Sentinel engagement report — "
  <> project.name
  <> "\n\n"
  <> "- Project: "
  <> project.name
  <> " (id "
  <> int.to_string(project.id)
  <> ")\n"
  <> "- Status: "
  <> project.status_to_string(project.status)
  <> "\n"
  <> "- Generated: "
  <> now
  <> "\n"
  <> "- Scope: "
  <> project.description
  <> "\n\n"
}

fn findings_summary(rows: List(finding.Finding)) -> String {
  let total = list.length(rows)
  let open =
    list.filter(rows, fn(row) { row.status == finding.Open })
    |> list.length
  "## Summary\n\n"
  <> "- Total findings: "
  <> int.to_string(total)
  <> "\n"
  <> "- Open findings: "
  <> int.to_string(open)
  <> "\n\n"
}

fn findings_sections(
  connection: sqlight.Connection,
  rows: List(finding.Finding),
) -> String {
  case rows {
    [] -> "## Findings\n\nNo findings recorded.\n\n"
    _ ->
      "## Findings\n\n"
      <> list.fold(ordered_severities(), "", fn(acc, severity) {
        let group = list.filter(rows, fn(row) { row.severity == severity })
        case group {
          [] -> acc
          _ ->
            acc
            <> "### "
            <> string.capitalise(finding.severity_to_string(severity))
            <> " ("
            <> int.to_string(list.length(group))
            <> ")\n\n"
            <> list.fold(group, "", fn(acc, row) {
              acc <> finding_line(connection, row)
            })
            <> "\n"
        }
      })
  }
}

fn ordered_severities() -> List(finding.Severity) {
  [finding.Critical, finding.High, finding.Medium, finding.Low, finding.Info]
}

fn finding_line(
  connection: sqlight.Connection,
  row: finding.Finding,
) -> String {
  let evidence_count = case evidence.count_by_finding(connection, row.id) {
    Ok(count) -> count
    Error(_) -> 0
  }
  let cvss = case row.cvss {
    Some(score) -> ", CVSS " <> float.to_string(score)
    option.None -> ""
  }
  let linked = case row.asset_id {
    Some(asset_id) -> ", asset #" <> int.to_string(asset_id)
    option.None -> ""
  }
  "- **"
  <> row.title
  <> "** — "
  <> finding.status_to_string(row.status)
  <> cvss
  <> linked
  <> ", evidence attachments: "
  <> int.to_string(evidence_count)
  <> ", recorded "
  <> row.created_at
  <> "\n"
}

fn assets_section(rows: List(asset.Asset)) -> String {
  case rows {
    [] -> "## Assets\n\nNo assets recorded.\n\n"
    _ ->
      "## Assets\n\n"
      <> "| Kind | Value | Tags | Notes |\n"
      <> "| --- | --- | --- | --- |\n"
      <> list.fold(rows, "", fn(acc, row) {
        acc
        <> "| "
        <> asset.kind_to_string(row.kind)
        <> " | "
        <> row.value
        <> " | "
        <> string.join(row.tags, ", ")
        <> " | "
        <> row.notes
        <> " |\n"
      })
      <> "\n"
  }
}

fn activity_section(rows: List(approvals.AuditEntry)) -> String {
  case rows {
    [] -> "## Recent activity\n\nNo recorded activity.\n\n"
    _ ->
      "## Recent activity\n\n"
      <> list.fold(rows, "", fn(acc, row) {
        acc
        <> "- "
        <> row.created_at
        <> " — "
        <> row.actor
        <> " — "
        <> row.action
        <> case row.subject {
          "" -> ""
          subject -> " — " <> subject
        }
        <> "\n"
      })
      <> "\n"
  }
}

const footer =
  "---\n\nGenerated by Sentinel for an authorized engagement. Handle in line with your engagement's rules of engagement.\n"
