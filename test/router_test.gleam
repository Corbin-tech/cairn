//// HTTP-layer tests: drive `router.handle` with simulated requests
//// (`wisp/simulate`) against a `:memory:` SQLite database, with the real
//// orchestrator/watcher actors wired into the shared `Context`.

import gleam/dynamic/decode
import gleam/http
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam_sentinel/config
import gleam_sentinel/db
import gleam_sentinel/evidence as evidence_files
import gleam_sentinel/mitm
import gleam_sentinel/model/approval
import gleam_sentinel/model/asset
import gleam_sentinel/model/finding
import gleam_sentinel/model/flow
import gleam_sentinel/orchestrator
import gleam_sentinel/osint/watcher
import gleam_sentinel/store/assets
import gleam_sentinel/store/campaigns
import gleam_sentinel/store/evidence
import gleam_sentinel/store/findings
import gleam_sentinel/store/flows
import gleam_sentinel/store/model_settings
import gleam_sentinel/store/projects
import gleam_sentinel/store/users
import gleam_sentinel/web/context.{type Context}
import gleam_sentinel/web/router
import gleeunit/should
import simplifile
import sqlight
import wisp
import wisp/simulate

const token = "router-test-token-0123456789"

fn test_context(connection: sqlight.Connection) -> Context {
  let assert Ok(orchestrator_subject) = orchestrator.start(connection)
  // One-hour interval: the watcher never fires during a test run.
  let assert Ok(mitm_subject) = mitm.start(connection, token)
  let assert Ok(watcher_subject) = watcher.start(3_600_000, connection)
  context.Context(
    db: connection,
    config: config.Config(
      host: "127.0.0.1",
      port: 7900,
      data_dir: "tmp-router-test",
      db_path: ":memory:",
      osint_poll_ms: 3_600_000,
      default_approval_mode: approval.Manual,
      command_timeout_ms: 300_000,
    ),
    api_token: token,
    orchestrator: orchestrator_subject,
    mitm: mitm_subject,
    watcher: watcher_subject,
  )
}

fn authed(request: wisp.Request) -> wisp.Request {
  simulate.header(request, "authorization", "Bearer " <> token)
}

fn body_contains(response: wisp.Response, needle: String) -> Bool {
  string.contains(simulate.read_body(response), needle)
}

fn json_array_length(body: String) -> Int {
  let assert Ok(rows) =
    json.parse(from: body, using: decode.list(decode.dynamic))
  list.length(rows)
}

pub fn model_only_save_preserves_replacement_endpoint_and_key_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let save = fn(extra) {
    simulate.request(http.Put, "/api/agent/settings")
    |> authed
    |> simulate.json_body(
      json.object([
        #("provider", json.string("openai")),
        #("model", json.string("after")),
        ..extra
      ]),
    )
    |> router.handle(ctx)
  }
  let endpoint = "https://replacement.example.invalid/v1/chat/completions"
  let assert Ok(Nil) =
    model_settings.upsert(connection, "openai", endpoint, "before", "new-key")
  save([#("api_key", json.string(""))]).status |> should.equal(200)
  let assert Ok(Some(preserved)) = model_settings.active(connection)
  preserved.endpoint |> should.equal(endpoint)
  preserved.model |> should.equal("after")
  preserved.api_key |> should.equal("new-key")

  save([#("endpoint", json.string(""))]).status |> should.equal(200)
  let assert Ok(Some(reset)) = model_settings.get(connection, "openai")
  reset.endpoint |> should.equal("")
  reset.api_key |> should.equal("")
}

pub fn finding_creation_rejects_another_projects_asset_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(owner) = projects.create(connection, "Asset owner", "")
  let assert Ok(other) = projects.create(connection, "Other project", "")
  let assert Ok(asset) =
    assets.create(connection, owner.id, asset.Domain, "example.invalid", [], "")
  let create = fn(project_id) {
    simulate.request(http.Post, "/api/findings")
    |> authed
    |> simulate.json_body(
      json.object([
        #("project_id", json.int(project_id)),
        #("asset_id", json.int(asset.id)),
        #("title", json.string("Finding")),
      ]),
    )
    |> router.handle(ctx)
  }
  let rejected = create(other.id)
  rejected.status |> should.equal(400)
  body_contains(
    rejected,
    "asset_id must identify an asset in the finding's project",
  )
  |> should.be_true
  create(owner.id).status |> should.equal(201)
}

pub fn campaign_creation_rejects_unlaunchable_target_counts_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Campaign project", "")
  let create = fn(count) {
    simulate.request(http.Post, "/api/campaigns")
    |> authed
    |> simulate.json_body(
      json.object([
        #("project_id", json.int(project.id)),
        #("name", json.string("Plan")),
        #(
          "targets",
          json.array(list.repeat("example.invalid", count), json.string),
        ),
      ]),
    )
    |> router.handle(ctx)
  }
  create(0).status |> should.equal(400)
  let too_many = create(11)
  too_many.status |> should.equal(400)
  body_contains(too_many, "campaign must have 1-10 targets") |> should.be_true
  campaigns.list_campaigns(connection, project.id) |> should.equal(Ok([]))
  create(1).status |> should.equal(201)
  create(10).status |> should.equal(201)
}

pub fn evidence_download_requires_its_parent_finding_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Evidence", "")
  let assert Ok(first) =
    findings.create(
      connection,
      project.id,
      None,
      "First",
      finding.Info,
      None,
      "{}",
    )
  let assert Ok(second) =
    findings.create(
      connection,
      project.id,
      None,
      "Second",
      finding.Info,
      None,
      "{}",
    )
  let assert Ok(record) =
    evidence.add(
      connection,
      first.id,
      "page.html",
      "stored",
      "hash",
      10,
      "text/html",
    )
  let download = fn(finding_id) {
    simulate.request(
      http.Get,
      "/api/findings/"
        <> int.to_string(finding_id)
        <> "/evidence/"
        <> int.to_string(record.id),
    )
    |> authed
    |> router.handle(ctx)
  }
  download(second.id).status |> should.equal(404)
  download(first.id).status |> should.equal(200)
}

pub fn invalid_legacy_egress_profile_is_rejected_before_send_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Egress", "")
  let assert Ok(Nil) =
    sqlight.exec(
      "insert into egress_profiles (id, project_id, name, kind)
      values (1, 1, 'Legacy', 'http')",
      on: connection,
    )
  let result =
    simulate.request(http.Post, "/api/fuzz/send")
    |> authed
    |> simulate.json_body(
      json.object([
        #("raw", json.string("not a raw request")),
        #("egress_profile_id", json.int(1)),
        #("project_id", json.int(project.id)),
      ]),
    )
    |> router.handle(ctx)
  result.status |> should.equal(400)
  body_contains(result, "proxy profile has an invalid host or port")
  |> should.be_true
}

pub fn unknown_stored_egress_kind_is_not_read_as_direct_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Egress", "")
  let assert Ok(Nil) =
    sqlight.exec(
      "insert into egress_profiles (id, project_id, name, kind)
      values (1, 1, 'Unknown', 'unrecognized')",
      on: connection,
    )
  let result =
    simulate.request(http.Post, "/api/fuzz/send")
    |> authed
    |> simulate.json_body(
      json.object([
        #("raw", json.string("not a raw request")),
        #("egress_profile_id", json.int(1)),
        #("project_id", json.int(project.id)),
      ]),
    )
    |> router.handle(ctx)
  result.status |> should.equal(400)
  body_contains(result, "egress lookup failed") |> should.be_true
}

pub fn unauthenticated_api_returns_401_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)

  let missing = router.handle(simulate.request(http.Get, "/api/projects"), ctx)
  missing.status |> should.equal(401)
  body_contains(missing, "missing or invalid bearer token") |> should.be_true

  let wrong =
    simulate.request(http.Get, "/api/projects")
    |> simulate.header("authorization", "Bearer not-the-token")
  router.handle(wrong, ctx).status |> should.equal(401)
}

pub fn open_routes_answer_without_token_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)

  let health = router.handle(simulate.request(http.Get, "/api/health"), ctx)
  health.status |> should.equal(200)
  body_contains(health, "\"status\":\"ok\"") |> should.be_true

  let version = router.handle(simulate.request(http.Get, "/api/version"), ctx)
  version.status |> should.equal(200)
  body_contains(version, "\"phase\":") |> should.be_true

  let console = router.handle(simulate.request(http.Get, "/"), ctx)
  console.status |> should.equal(200)
  body_contains(console, "<html lang=\"en\">") |> should.be_true
  body_contains(console, "<title>") |> should.be_true
}

pub fn bootstrap_requires_machine_token_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let credentials =
    json.object([
      #("username", json.string("first-operator")),
      #("password", json.string("correct horse battery staple")),
    ])

  let open =
    simulate.request(http.Post, "/api/auth/bootstrap")
    |> simulate.json_body(credentials)
  router.handle(open, ctx).status |> should.equal(401)

  let authorised =
    simulate.request(http.Post, "/api/auth/bootstrap")
    |> authed
    |> simulate.json_body(credentials)
  let response = router.handle(authorised, ctx)
  response.status |> should.equal(201)
  body_contains(response, "first-operator") |> should.be_true
}

pub fn project_crud_round_trip_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)

  // Create.
  let create =
    simulate.request(http.Post, "/api/projects")
    |> authed
    |> simulate.json_body(
      json.object([
        #("name", json.string("Demo")),
        #("description", json.string("example.com engagement")),
      ]),
    )
  let created = router.handle(create, ctx)
  created.status |> should.equal(201)
  body_contains(created, "Demo") |> should.be_true

  // List + show.
  let list =
    router.handle(simulate.request(http.Get, "/api/projects") |> authed, ctx)
  list.status |> should.equal(200)
  body_contains(list, "Demo") |> should.be_true

  let show =
    router.handle(simulate.request(http.Get, "/api/projects/1") |> authed, ctx)
  show.status |> should.equal(200)
  body_contains(show, "\"status\":\"active\"") |> should.be_true

  // Dashboard exercises the orchestrator actor through the router.
  let dashboard =
    router.handle(
      simulate.request(http.Get, "/api/projects/1/dashboard") |> authed,
      ctx,
    )
  dashboard.status |> should.equal(200)
  body_contains(dashboard, "open_findings_by_severity") |> should.be_true

  // Patch status, then confirm it persisted.
  let patch =
    simulate.request(http.Patch, "/api/projects/1")
    |> authed
    |> simulate.json_body(json.object([#("status", json.string("paused"))]))
  router.handle(patch, ctx).status |> should.equal(200)
  let shown_again =
    router.handle(simulate.request(http.Get, "/api/projects/1") |> authed, ctx)
  body_contains(shown_again, "\"status\":\"paused\"") |> should.be_true

  // Delete, then 404.
  let delete =
    router.handle(
      simulate.request(http.Delete, "/api/projects/1") |> authed,
      ctx,
    )
  delete.status |> should.equal(200)
  let gone =
    router.handle(simulate.request(http.Get, "/api/projects/1") |> authed, ctx)
  gone.status |> should.equal(404)
}

pub fn decide_once_returns_409_on_second_decision_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)

  let create =
    simulate.request(http.Post, "/api/approvals")
    |> authed
    |> simulate.json_body(
      json.object([
        #("command", json.string("nmap -sV example.com")),
        #("reason", json.string("demo engagement")),
      ]),
    )
  router.handle(create, ctx).status |> should.equal(201)

  let decide = fn() {
    simulate.request(http.Post, "/api/approvals/1/decision")
    |> authed
    |> simulate.json_body(json.object([#("verdict", json.string("approve"))]))
    |> router.handle(ctx)
  }

  let first = decide()
  first.status |> should.equal(200)
  body_contains(first, "\"ok\":true") |> should.be_true

  // The decision state machine is one-way: a second decision conflicts.
  decide().status |> should.equal(409)
}

pub fn flows_limit_is_clamped_to_1_500_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)

  let record_one = fn(n: Int) {
    let assert Ok(_) =
      flows.record(
        connection,
        None,
        flow.Fuzz,
        "GET",
        "http://example.com/" <> int.to_string(n),
        Some(200),
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
      )
    Nil
  }
  record_one(1)
  record_one(2)
  record_one(3)

  let get = fn(query: String) {
    router.handle(
      simulate.request(http.Get, "/api/flows" <> query) |> authed,
      ctx,
    )
  }

  // No limit: default 50 — all three rows come back.
  let default = get("")
  default.status |> should.equal(200)
  json_array_length(simulate.read_body(default)) |> should.equal(3)

  // limit=0 clamps up to 1.
  let zero = get("?limit=0")
  json_array_length(simulate.read_body(zero)) |> should.equal(1)

  // limit=2 passes through.
  let two = get("?limit=2")
  json_array_length(simulate.read_body(two)) |> should.equal(2)

  // limit=99999 clamps down to 500; only 3 rows exist.
  let huge = get("?limit=99999")
  json_array_length(simulate.read_body(huge)) |> should.equal(3)
}

pub fn usage_meter_reports_budget_without_cost_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let response =
    simulate.request(http.Get, "/api/agent/usage")
    |> authed
    |> router.handle(ctx)
  response.status |> should.equal(200)
  body_contains(response, "\"calls_per_day\":100") |> should.be_true
  body_contains(response, "cost_usd") |> should.be_false
}

pub fn command_timeout_is_clamped_and_shown_to_the_approver_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Timeouts", "")
  let response =
    simulate.request(http.Post, "/api/tools/run-command")
    |> authed
    |> simulate.json_body(
      json.object([
        #("project_id", json.int(project.id)),
        #("command", json.string("sleep 1")),
        #("reason", json.string("check")),
        #("timeout_s", json.int(99_999)),
      ]),
    )
    |> router.handle(ctx)
  response.status |> should.equal(201)
  body_contains(response, "check [timeout 300s]") |> should.be_true
  body_contains(response, "\\\"timeout_s\\\":300") |> should.be_true
}

pub fn security_headers_are_on_every_response_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let open = router.handle(simulate.request(http.Get, "/api/health"), ctx)
  let denied = router.handle(simulate.request(http.Get, "/api/projects"), ctx)
  list.each([open, denied], fn(response) {
    let headers = response.headers
    list.key_find(headers, "x-content-type-options")
    |> should.equal(Ok("nosniff"))
    list.key_find(headers, "x-frame-options") |> should.equal(Ok("DENY"))
    let assert Ok(policy) = list.key_find(headers, "content-security-policy")
    string.contains(policy, "connect-src 'self'") |> should.be_true
    string.contains(policy, "frame-ancestors 'none'") |> should.be_true
  })
}

pub fn auth_status_does_not_reveal_the_token_path_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let response =
    router.handle(simulate.request(http.Get, "/api/auth/status"), ctx)
  response.status |> should.equal(200)
  body_contains(response, "sentinel.token") |> should.be_false
  body_contains(response, "bootstrap_required") |> should.be_true
}

pub fn login_is_refused_after_repeated_failures_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(_) =
    users.create(connection, "operator", "correct horse battery")
  let login = fn(password) {
    simulate.request(http.Post, "/api/auth/login")
    |> simulate.json_body(
      json.object([
        #("username", json.string("operator")),
        #("password", json.string(password)),
      ]),
    )
    |> router.handle(ctx)
  }
  list.each([1, 2, 3, 4, 5], fn(_) {
    login("wrong password!!").status |> should.equal(401)
  })
  // Even the right password is refused while the lock holds.
  login("correct horse battery").status |> should.equal(429)
}

pub fn nuclei_target_must_be_a_listed_asset_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Scope", "")
  let assert Ok(_) =
    assets.create(
      connection,
      project.id,
      asset.Url,
      "https://in.example",
      [],
      "",
    )
  let response =
    simulate.request(http.Post, "/api/pocs/1/run")
    |> authed
    |> simulate.json_body(
      json.object([
        #("project_id", json.int(project.id)),
        #("target", json.string("https://elsewhere.example")),
      ]),
    )
    |> router.handle(ctx)
  response.status |> should.equal(400)
  body_contains(response, "project's assets") |> should.be_true
}

pub fn orchestrator_status_reports_its_queue_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let response =
    simulate.request(http.Get, "/api/orchestrator")
    |> authed
    |> router.handle(ctx)
  response.status |> should.equal(200)
  body_contains(response, "\"pending\":0") |> should.be_true
  body_contains(response, "\"busy\":false") |> should.be_true
}

pub fn deleting_a_project_removes_its_evidence_files_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let ctx = test_context(connection)
  let assert Ok(project) = projects.create(connection, "Cleanup", "")
  let assert Ok(found) =
    findings.create(
      connection,
      project.id,
      None,
      "leak",
      finding.High,
      None,
      "",
    )
  let assert Ok(_) =
    evidence_files.save(
      connection,
      ctx.config.data_dir,
      found.id,
      "proof.txt",
      <<"proof":utf8>>,
      None,
    )
  let dir = evidence_files.evidence_dir(ctx.config.data_dir, found.id)
  simplifile.is_directory(dir) |> should.equal(Ok(True))
  let response =
    simulate.request(http.Delete, "/api/projects/" <> int.to_string(project.id))
    |> authed
    |> router.handle(ctx)
  response.status |> should.equal(200)
  simplifile.is_directory(dir) |> should.equal(Ok(False))
}
