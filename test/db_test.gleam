//// Integration tests: migrations, the projects store round-trip, the
//// approval store state machine, and the audit trail. Runs against an
//// in-memory SQLite database.

import gleam/option.{None, Some}
import gleam_sentinel/db
import gleam_sentinel/model/approval
import gleam_sentinel/model/project
import gleam_sentinel/store/approvals
import gleam_sentinel/store/assets
import gleam_sentinel/store/pocs
import gleam_sentinel/store/projects
import gleam_sentinel/store/sql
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

pub fn legacy_upgrade_preserves_tags_and_archives_duplicate_pocs_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) =
    sqlight.exec(
      "create table schema_migrations (version integer primary key)",
      on: connection,
    )
  let assert [#(1, v1), ..] = db.migrations
  let assert Ok(Nil) = sqlight.exec(v1, on: connection)
  let assert Ok(Nil) =
    sqlight.exec(
      "insert into schema_migrations values (1);
     insert into projects (id, name) values (1, 'Legacy');
     insert into assets (project_id, kind, value, tags)
       values (1, 'domain', 'example.invalid', 'name\"quoted,back\\slash');
     insert into pocs (template_id, name, path)
       values ('duplicate', 'older', 'a.yaml'), ('duplicate', 'newer', 'b.yaml');",
      on: connection,
    )
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok([asset]) = assets.list_by_project(connection, 1)
  asset.tags |> should.equal(["name\"quoted", "back\\slash"])
  let assert Ok([template]) = pocs.search(connection, "duplicate")
  template.name |> should.equal("newer")
  sqlight.query(
    "select count(*) from poc_duplicates_archive",
    on: connection,
    with: [],
    expecting: sql.int_decoder(),
  )
  |> should.equal(Ok([1]))
}
