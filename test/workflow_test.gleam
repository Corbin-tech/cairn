//// Tests for the finding review workflow (phase 1).

import gleam/option.{None}
import gleam_sentinel/db
import gleam_sentinel/model/finding
import gleam_sentinel/store/findings
import gleam_sentinel/store/projects
import gleeunit/should
import sqlight

pub fn transitions_from_open_test() {
  finding.can_transition(finding.Open, finding.Confirmed) |> should.be_true
  finding.can_transition(finding.Open, finding.FalsePositive) |> should.be_true
  finding.can_transition(finding.Open, finding.Fixed) |> should.be_false
}

pub fn transitions_from_confirmed_test() {
  finding.can_transition(finding.Confirmed, finding.Fixed) |> should.be_true
  finding.can_transition(finding.Confirmed, finding.FalsePositive)
  |> should.be_true
  finding.can_transition(finding.Confirmed, finding.Open) |> should.be_true
}

pub fn reopen_paths_test() {
  finding.can_transition(finding.FalsePositive, finding.Open) |> should.be_true
  finding.can_transition(finding.Fixed, finding.Open) |> should.be_true
  finding.can_transition(finding.Fixed, finding.Confirmed) |> should.be_false
}

pub fn same_status_is_idempotent_test() {
  finding.can_transition(finding.Open, finding.Open) |> should.be_true
  finding.can_transition(finding.Fixed, finding.Fixed) |> should.be_true
}

pub fn store_enforces_workflow_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "WF", "")
  let assert Ok(created) =
    findings.create(
      connection,
      project.id,
      None,
      "SQLi",
      finding.High,
      None,
      "{}",
    )

  // open -> confirmed: legal.
  findings.set_status(connection, created.id, finding.Confirmed)
  |> should.be_ok

  // confirmed -> fixed: legal.
  findings.set_status(connection, created.id, finding.Fixed)
  |> should.be_ok

  // fixed -> confirmed: illegal, reported as a conflict.
  let assert Error(findings.InvalidTransition(current, requested)) =
    findings.set_status(connection, created.id, finding.Confirmed)
  current |> should.equal(finding.Fixed)
  requested |> should.equal(finding.Confirmed)
}

pub fn store_reports_missing_finding_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  findings.set_status(connection, 9999, finding.Confirmed)
  |> should.equal(Error(findings.FindingMissing))
}
