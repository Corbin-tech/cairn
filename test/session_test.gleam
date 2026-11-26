//// Tests for session-scoped approval modes and asset tag/value filters
//// (phase 1).

import gleam/list
import gleam/option.{None, Some}
import gleam_sentinel/db
import gleam_sentinel/model/approval
import gleam_sentinel/model/asset
import gleam_sentinel/store/approvals
import gleam_sentinel/store/assets
import gleam_sentinel/store/projects
import gleam_sentinel/store/tasks
import gleeunit/should
import sqlight

pub fn session_mode_roundtrip_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)

  let assert Ok(session_id) = tasks.create_session(connection, None, "Web recon")
  let assert Ok(Some(session)) = tasks.get_session(connection, session_id)
  session.mode |> should.equal("manual")

  let assert Ok(Nil) =
    tasks.set_session_mode(
      connection,
      session_id,
      approval.mode_to_string(approval.AiReviewed),
    )
  let assert Ok(Some(updated)) = tasks.get_session(connection, session_id)
  updated.mode |> should.equal("ai_reviewed")
}

pub fn session_mode_missing_session_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  // The update is a no-op for missing rows; the API checks existence
  // with get_session first.
  tasks.get_session(connection, 999) |> should.equal(Ok(None))
}

pub fn approval_inherits_session_mode_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(session_id) = tasks.create_session(connection, None, "Recon")
  let assert Ok(Nil) =
    tasks.set_session_mode(connection, session_id, "auto")

  // The API resolves an approval's mode from its session (see
  // resolve_approval_mode); verify the store round that resolution
  // would perform.
  let assert Ok(Some(session)) = tasks.get_session(connection, session_id)
  let mode =
    approval.mode_from_string(session.mode)
    |> unwrap_or(approval.Manual)
  let assert Ok(requested) =
    approvals.create(connection, None, "nuclei -t xss.yaml", "verify", mode)
  requested.mode |> should.equal(approval.Auto)
}

fn unwrap_or(result: Result(a, Nil), default: a) -> a {
  case result {
    Ok(value) -> value
    Error(_) -> default
  }
}

pub fn asset_search_by_tag_kind_value_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "FilterCo", "")

  let assert Ok(web_asset) =
    assets.create(
      connection,
      project.id,
      asset.Url,
      "https://a.example.com",
      ["web", "auth"],
      "",
    )
  let assert Ok(infra_asset) =
    assets.create(connection, project.id, asset.Ip, "10.0.0.5", ["infra"], "")

  // Tag filter matches a JSON element, not a substring of another tag.
  let assert Ok([hit]) =
    assets.search(
      connection,
      project.id,
      assets.Filters(kind: None, tag: Some("auth"), value: None),
    )
  hit.id |> should.equal(web_asset.id)

  // Kind filter.
  let assert Ok([hit]) =
    assets.search(
      connection,
      project.id,
      assets.Filters(kind: Some("ip"), tag: None, value: None),
    )
  hit.id |> should.equal(infra_asset.id)

  // Value substring filter.
  let assert Ok(rows) =
    assets.search(
      connection,
      project.id,
      assets.Filters(kind: None, tag: None, value: Some("example")),
    )
  rows |> list.length |> should.equal(1)

  // No filters returns everything for the project.
  let assert Ok(rows) =
    assets.search(connection, project.id, assets.no_filters())
  rows |> list.length |> should.equal(2)
}
