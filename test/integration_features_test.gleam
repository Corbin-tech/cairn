//// Integration coverage for the phase 2-8 reconstruction: auth, workspace
//// execution, approval-bound tools, POC uniqueness, and model settings.

import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam_sentinel/config.{type Config}
import gleam_sentinel/db
import gleam_sentinel/model/approval
import gleam_sentinel/model/finding
import gleam_sentinel/model/task
import gleam_sentinel/osint/watcher
import gleam_sentinel/runtime
import gleam_sentinel/store/approvals
import gleam_sentinel/store/campaigns
import gleam_sentinel/store/model_settings
import gleam_sentinel/store/pocs
import gleam_sentinel/store/projects
import gleam_sentinel/store/tasks
import gleam_sentinel/store/tool_runs
import gleam_sentinel/store/users
import gleam_sentinel/web/tools
import gleeunit/should
import simplifile
import sqlight

pub fn user_password_and_session_roundtrip_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(created) =
    users.create(connection, "operator", "correct horse battery staple")
  created.username |> should.equal("operator")

  users.verify_password(connection, "operator", "correct horse battery staple")
  |> should.equal(Ok(Some(created)))
  users.verify_password(connection, "operator", "wrong-password")
  |> should.equal(Ok(None))

  let assert Ok(token) = users.create_session(connection, created.id)
  users.valid_session(connection, token) |> should.equal(Ok(True))
  users.valid_session(connection, "not-a-session") |> should.equal(Ok(False))
  let assert Ok(Nil) = users.delete_session(connection, token)
  users.valid_session(connection, token) |> should.equal(Ok(False))
}

pub fn workspace_command_executes_in_project_workspace_test() {
  let data_dir = "data/test-runtime-workspace"
  let assert Ok(_) = simplifile.create_directory_all(data_dir)
  let assert Ok(result) =
    runtime.run_command_in(data_dir, 42, "printf marker", 1000)
  result.exit_code |> should.equal(0)
  result.output |> should.equal("marker")
  result.workspace |> should.equal(data_dir <> "/workspaces/p42")
}

pub fn approved_tool_run_completes_once_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "Exec", "")
  let assert Ok(#(approval_row, run)) =
    tools.request_run_command(
      connection,
      project.id,
      "printf approved",
      "test",
      30,
      approval.Manual,
    )
  run.status |> should.equal("pending")

  let assert Ok(_) =
    approvals.decide(connection, approval_row.id, approval.Approve)
  let config = test_config()
  let executions = tools.execute_approved(connection, config, approval_row.id)
  case executions {
    [execution] -> {
      execution.executed |> should.be_true
      let assert Some(output) = execution.output
      string.contains(output, "approved") |> should.be_true
    }
    _ -> panic as "expected one execution"
  }

  // Claiming requires status=pending; a repeated execution pass is empty.
  tools.execute_approved(connection, config, approval_row.id)
  |> should.equal([])
}

pub fn failing_command_is_terminal_failure_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "Fail", "")
  let assert Ok(#(approval_row, run)) =
    tools.request_run_command(
      connection,
      project.id,
      "printf nope; exit 7",
      "test failure handling",
      30,
      approval.Manual,
    )
  let assert Ok(_) =
    approvals.decide(connection, approval_row.id, approval.Approve)
  let executions =
    tools.execute_approved(connection, test_config(), approval_row.id)
  case executions {
    [execution] -> execution.executed |> should.be_false
    _ -> panic as "expected one execution"
  }
  let assert Ok(Some(stored)) = tool_runs.get(connection, run.id)
  stored.status |> should.equal("failed")
  let assert Some(output) = stored.output
  string.contains(output, "exit: 7") |> should.be_true
}

pub fn denied_tool_run_becomes_terminal_denied_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "Deny", "")
  let assert Ok(#(approval_row, run)) =
    tools.request_run_command(
      connection,
      project.id,
      "printf must-not-run",
      "test denial",
      30,
      approval.Manual,
    )
  let assert Ok(_) =
    approvals.decide(connection, approval_row.id, approval.Deny)
  tools.execute_approved(connection, test_config(), approval_row.id)
  |> should.equal([])
  let assert Ok(Some(stored)) = tool_runs.get(connection, run.id)
  stored.status |> should.equal("denied")
}

pub fn poc_upsert_is_stable_by_template_id_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(Nil) =
    pocs.upsert(
      connection,
      "cve-test",
      "Template",
      "high",
      ["cve", "test"],
      "/tmp/a.yaml",
      None,
    )
  let assert Ok(Nil) =
    pocs.upsert(
      connection,
      "cve-test",
      "Template updated",
      "critical",
      ["cve"],
      "/tmp/a.yaml",
      None,
    )
  let assert Ok([row]) = pocs.search(connection, "cve-test")
  row.name |> should.equal("Template updated")
  row.severity |> should.equal(finding.Critical)
}

pub fn model_settings_never_expose_keys_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(Nil) =
    model_settings.upsert(
      connection,
      "openai",
      "https://example.invalid/v1/chat/completions",
      "model-x",
      "secret-key",
    )
  let assert Ok(Some(settings)) = model_settings.active(connection)
  settings.api_key |> should.equal("secret-key")
  let assert Ok(public) = model_settings.list_public(connection)
  case public {
    [#(provider, endpoint, model, key_set)] -> {
      provider |> should.equal("openai")
      endpoint |> should.equal("https://example.invalid/v1/chat/completions")
      model |> should.equal("model-x")
      key_set |> should.be_true
    }
    _ -> panic as "expected one public settings row"
  }
}

fn test_config() -> Config {
  config.Config(
    host: "127.0.0.1",
    port: 7900,
    data_dir: "data/test-runtime-workspace",
    db_path: ":memory:",
    osint_poll_ms: 60_000,
    default_approval_mode: approval.Manual,
    command_timeout_ms: 300_000,
  )
}

pub fn model_key_is_bound_to_endpoint_origin_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let save = fn(endpoint, key) {
    model_settings.upsert(connection, "openai", endpoint, "test", key)
  }
  let assert Ok(Nil) = save("", "test-key")
  let assert Ok(Nil) = save("https://api.openai.com:443/other", "")
  let assert Ok(Some(same_origin)) = model_settings.active(connection)
  same_origin.api_key |> should.equal("test-key")
  let assert Error(_) = save("http://example.invalid/v1", "test-key")
  let assert Ok(Nil) = save("https://example.invalid/v1", "")
  model_settings.active(connection) |> should.equal(Ok(None))
  let assert Ok(Nil) = save("", "")
  model_settings.active(connection) |> should.equal(Ok(None))
}

pub fn provider_usage_is_reserved_before_request_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  int.range(0, 10, Nil, fn(_, _) {
    model_settings.reserve_request(connection) |> should.equal(Ok(True))
  })
  model_settings.reserve_request(connection) |> should.equal(Ok(False))
}

pub fn chat_keeps_newest_messages_in_chronological_order_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(session) = tasks.create_session(connection, None, "long chat")
  int.range(0, 501, Nil, fn(_, n) {
    let assert Ok(_) =
      tasks.add_message(connection, session, "user", int.to_string(n))
    Nil
  })
  let assert Ok(rows) = tasks.list_messages(connection, session)
  list.length(rows) |> should.equal(500)
  let assert Ok(first) = list.first(rows)
  first.content |> should.equal("1")
  let assert Ok(last) = list.last(rows)
  last.content |> should.equal("500")
  let assert Ok(context) =
    tasks.recent_messages_through(connection, session, last.id - 1)
  let assert Ok(latest) = list.last(context)
  latest.content |> should.equal("499")
}

pub fn campaign_launch_is_single_use_and_tracks_task_status_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "Campaign project", "")
  let assert Ok(campaign) =
    campaigns.create_campaign(connection, project.id, "Campaign", "")
  let assert Ok(_) =
    campaigns.add_target(connection, campaign.id, None, "example.invalid")
  let assert Ok([queued]) = campaigns.launch(connection, campaign.id)
  campaigns.launch(connection, campaign.id)
  |> should.equal(Error(campaigns.NotLaunchable))
  let assert Ok([_]) = tasks.list_tasks(connection)
  let assert Ok(_) = tasks.claim_task(connection, queued.id)
  let assert Error(_) = tasks.claim_task(connection, queued.id)
  let assert Ok(Nil) =
    tasks.set_task_result(connection, queued.id, task.Completed, "done")
  let assert Ok([updated]) = campaigns.list_campaigns(connection, project.id)
  updated.status |> should.equal("completed")
  let assert Ok([target]) = campaigns.list_targets(connection, campaign.id)
  target.status |> should.equal("completed")
}

pub fn watcher_respects_repository_interval_and_minimum_test() {
  watcher.due(119_999, 0, 120) |> should.be_false
  watcher.due(120_000, 0, 120) |> should.be_true
  watcher.due(59_999, 0, 1) |> should.be_false
}
