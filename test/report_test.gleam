//// Tests for the markdown report (phase 1).

import gleam/option.{None}
import gleam/string
import gleam_sentinel/db
import gleam_sentinel/model/asset
import gleam_sentinel/model/finding
import gleam_sentinel/report
import gleam_sentinel/store/approvals
import gleam_sentinel/store/assets
import gleam_sentinel/store/findings
import gleam_sentinel/store/projects
import gleeunit/should
import sqlight

pub fn markdown_renders_engagement_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) =
    projects.create(connection, "ACME Web", "scope: example.com")

  let assert Ok(_) =
    assets.create(
      connection,
      project.id,
      asset.Domain,
      "example.com",
      ["web"],
      "primary",
    )
  let assert Ok(_) =
    findings.create(
      connection,
      project.id,
      None,
      "Reflected XSS",
      finding.High,
      None,
      "{}",
    )
  let assert Ok(_) =
    findings.create(
      connection,
      project.id,
      None,
      "Info banner",
      finding.Info,
      None,
      "{}",
    )

  let assert Ok(markdown) = report.markdown(connection, project.id)

  // Header carries the project and its scope.
  { string.starts_with(markdown, "# Sentinel engagement report — ACME Web") }
  |> should.be_true
  string.contains(markdown, "scope: example.com") |> should.be_true

  // Findings grouped by severity, most severe first.
  string.contains(markdown, "### High (1)") |> should.be_true
  string.contains(markdown, "- **Reflected XSS** — open") |> should.be_true
  string.contains(markdown, "### Info (1)") |> should.be_true

  // Asset inventory table.
  string.contains(markdown, "## Assets") |> should.be_true
  string.contains(markdown, "| domain | example.com | web | primary |")
  |> should.be_true
}

pub fn markdown_missing_project_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  report.markdown(connection, 999)
  |> should.equal(Error(report.ProjectMissing))
}

pub fn project_report_does_not_include_global_audit_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "Alpha", "")
  let assert Ok(Nil) =
    approvals.audit_record(
      connection,
      "operator",
      "project.create",
      "Beta secret subject",
      "",
    )
  let assert Ok(markdown) = report.markdown(connection, project.id)
  string.contains(markdown, "Beta secret subject") |> should.be_false
}
