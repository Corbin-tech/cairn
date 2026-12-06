//// Integration tests: migrations, the projects store round-trip, the
//// approval store state machine, and the audit trail. Runs against an
//// in-memory SQLite database.

import gleam/option.{None, Some}
import gleam_sentinel/db
import gleam_sentinel/model/approval
import gleam_sentinel/model/project
import gleam_sentinel/store/approvals
import gleam_sentinel/store/projects
import gleeunit/should
import sqlight

pub fn migrate_applies_schema_test() {
  use connection <- sqlight.with_connection(":memory:")
  db.migrate(connection) |> should.be_ok
  db.all_applied(connection) |> should.be_true
}

pub fn migrate_is_idempotent_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  db.migrate(connection) |> should.be_ok
}

pub fn project_roundtrip_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(created) =
    projects.create(connection, "ACME Web", "scope: example.com")
  created.name |> should.equal("ACME Web")
  created.status |> should.equal(project.Active)

  let assert Ok(rows) = projects.list(connection)
  rows |> should.equal([created])

  let assert Ok(Nil) =
    projects.set_status(connection, created.id, project.Paused)
  let assert Ok(Some(updated)) = projects.get(connection, created.id)
  updated.status |> should.equal(project.Paused)

  let assert Ok(Nil) = projects.delete(connection, created.id)
  let assert Ok([]) = projects.list(connection)
}

pub fn duplicate_project_names_rejected_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(_) = projects.create(connection, "Same", "")
  let assert Error(_) = projects.create(connection, "same", "")
  Nil
}

pub fn approval_decision_writes_audit_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(requested) =
    approvals.create(
      connection,
      None,
      "nmap -sV target",
      "service probe",
      approval.Manual,
    )
  requested.status |> should.equal(approval.Pending)

  let assert Ok(approved) =
    approvals.decide(connection, requested.id, approval.Approve)
  approved.status |> should.equal(approval.Approved)

  // One-way door: deciding again fails.
  let assert Error(Nil) =
    approvals.decide(connection, requested.id, approval.Deny)

  // The decision was audited.
  let assert Ok(entries) = approvals.audit_recent(connection, 10)
  case entries {
    [first, ..] ->
      first.action
      |> should.equal(
        "approval." <> approval.status_to_string(approval.Approved),
      )
    [] -> should.fail()
  }
}
