//// The JSON API and console placeholder.
////
//// Route layout mirrors the reference system's feature set so the eventual
//// web UI (phase 2) maps 1:1 onto it. All handlers take the shared
//// `Context`; state-changing actions write audit rows (approvals do so
//// in `store/approvals.decide`).

import gleam/bit_array
import gleam/bool
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/http/response
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam_sentinel/agent
import gleam_sentinel/agent/llm
import gleam_sentinel/agent/runtime
import gleam_sentinel/config.{type Config}
import gleam_sentinel/evidence
import gleam_sentinel/fuzz
import gleam_sentinel/http/raw
import gleam_sentinel/mitm
import gleam_sentinel/model/approval
import gleam_sentinel/model/asset
import gleam_sentinel/model/campaign
import gleam_sentinel/model/egress
import gleam_sentinel/model/finding
import gleam_sentinel/model/flow
import gleam_sentinel/model/poc
import gleam_sentinel/model/project
import gleam_sentinel/model/task as task_model
import gleam_sentinel/model/user
import gleam_sentinel/orchestrator
import gleam_sentinel/osint/watcher
import gleam_sentinel/poc/sync
import gleam_sentinel/report
import gleam_sentinel/sandbox
import gleam_sentinel/store/approvals
import gleam_sentinel/store/assets
import gleam_sentinel/store/campaigns
import gleam_sentinel/store/egress as egress_store
import gleam_sentinel/store/evidence as evidence_store
import gleam_sentinel/store/findings
import gleam_sentinel/store/flows
import gleam_sentinel/store/llm_usage
import gleam_sentinel/store/model_settings
import gleam_sentinel/store/osint
import gleam_sentinel/store/pocs
import gleam_sentinel/store/projects
import gleam_sentinel/store/tasks
import gleam_sentinel/store/tool_runs
import gleam_sentinel/store/users
import gleam_sentinel/version
import gleam_sentinel/web/auth
import gleam_sentinel/web/context.{type Context}
import gleam_sentinel/web/inputs.{
  approval_input_decoder, asset_input_decoder, campaign_input_decoder,
  chat_message_input_decoder, credentials_input_decoder, decision_input_decoder,
  device_input_decoder, egress_input_decoder, evidence_input_decoder,
  feed_input_decoder, finding_input_decoder, fuzz_input_decoder,
  mitm_start_input_decoder, model_settings_input_decoder,
  nuclei_run_input_decoder, osint_repo_input_decoder, project_input_decoder,
  run_command_input_decoder, session_input_decoder, session_mode_input_decoder,
  status_input_decoder, task_input_decoder,
}
import gleam_sentinel/web/tools
import simplifile
import sqlight
import wisp.{type Request, type Response}

pub fn handle(request: Request, ctx: Context) -> Response {
  use <- security_headers
  use <- wisp.log_request(request)
  use <- wisp.rescue_crashes
  let segments = request.path_segments(request)
  // Bearer-token gate: every route except the open probes requires the
  // token, so a stray local process cannot drive approvals, deletions
  // or the fuzz sender.
  case
    auth.is_open_route(segments)
    || auth.authorised_operator(request, ctx.api_token, ctx.db)
  {
    True ->
      case request.method, segments {
        // -- Meta --------------------------------------------------------
        http.Get, [] -> console_page(ctx.config)
        http.Get, ["api", "health"] -> health()
        http.Get, ["api", "version"] -> json_ok(version_payload())
        http.Get, ["api", "help"] -> api_help()
        http.Get, ["api", "probes", "ready"] -> readiness_probe(ctx)
        http.Get, ["api", "console"] -> console_page(ctx.config)

        // -- Console user auth ------------------------------------------------
        http.Get, ["api", "auth", "status"] -> auth_status(ctx)
        http.Post, ["api", "auth", "bootstrap"] -> auth_bootstrap(request, ctx)
        http.Post, ["api", "auth", "login"] -> auth_login(request, ctx)
        http.Post, ["api", "auth", "logout"] -> auth_logout(request, ctx)
        http.Get, ["api", "users"] -> list_users(ctx)
        http.Post, ["api", "users"] -> create_user(request, ctx)

        // -- Projects ------------------------------------------------------
        http.Get, ["api", "projects"] -> list_projects(ctx)
        http.Post, ["api", "projects"] -> create_project(request, ctx)
        http.Get, ["api", "projects", id] -> show_project(id, ctx)
        http.Patch, ["api", "projects", id] ->
          set_project_status(id, request, ctx)
        http.Delete, ["api", "projects", id] -> delete_project(id, ctx)
        http.Get, ["api", "projects", id, "dashboard"] ->
          project_dashboard(id, ctx)
        http.Get, ["api", "projects", id, "report.md"] ->
          project_report(id, ctx)

        // -- Assets ---------------------------------------------------------
        http.Get, ["api", "assets"] -> list_assets(request, ctx)
        http.Post, ["api", "assets"] -> create_asset(request, ctx)

        // -- Findings --------------------------------------------------
        http.Get, ["api", "findings"] -> list_findings(request, ctx)
        http.Post, ["api", "findings"] -> create_finding(request, ctx)
        http.Patch, ["api", "findings", id] ->
          set_finding_status(id, request, ctx)
        http.Get, ["api", "findings", id, "evidence"] -> evidence_list(id, ctx)
        http.Post, ["api", "findings", id, "evidence"] ->
          evidence_upload(id, request, ctx)
        http.Get, ["api", "findings", id, "evidence", evidence_id] ->
          evidence_download(id, evidence_id, ctx)

        // -- Approvals + audit -------------------------------------------
        http.Get, ["api", "approvals"] -> list_approvals(ctx)
        http.Post, ["api", "approvals"] -> create_approval(request, ctx)
        http.Post, ["api", "approvals", id, "decision"] ->
          decide_approval(id, request, ctx)
        http.Get, ["api", "audit"] -> list_audit(ctx)
        http.Post, ["api", "tools", "run-command"] ->
          request_command_run(request, ctx)
        http.Get, ["api", "tools", "runs"] -> list_tool_runs(request, ctx)
        http.Get, ["api", "sandbox"] -> sandbox_status()

        // -- POC library -----------------------------------------------
        http.Get, ["api", "pocs"] -> list_pocs(request, ctx)
        http.Get, ["api", "poc-feeds"] -> list_poc_feeds(ctx)
        http.Post, ["api", "poc-feeds"] -> create_poc_feed(request, ctx)
        http.Post, ["api", "poc-feeds", id, "sync"] -> sync_poc_feed(id, ctx)
        http.Post, ["api", "pocs", id, "run"] ->
          request_nuclei_run(id, request, ctx)

        // -- WebFuzz + flows + MITM ---------------------------------------
        http.Post, ["api", "fuzz", "send"] -> fuzz_send(request, ctx)
        http.Get, ["api", "flows"] -> list_flows(request, ctx)
        http.Get, ["api", "mitm"] -> mitm_status(ctx)
        http.Post, ["api", "mitm"] -> start_mitm(request, ctx)
        http.Delete, ["api", "mitm"] -> stop_mitm(ctx)

        // -- Egress profiles -----------------------------------------------
        http.Get, ["api", "egress"] -> list_egress(request, ctx)
        http.Post, ["api", "egress"] -> create_egress(request, ctx)
        http.Patch, ["api", "egress", id] ->
          set_egress_enabled(id, request, ctx)
        http.Delete, ["api", "egress", id] -> delete_egress(id, ctx)

        // -- OSINT --------------------------------------------------------
        http.Get, ["api", "osint", "repos"] -> list_osint_repos(ctx)
        http.Post, ["api", "osint", "repos"] -> add_osint_repo(request, ctx)
        http.Get, ["api", "osint", "repos", id, "events"] ->
          osint_events(id, ctx)
        http.Get, ["api", "osint", "status"] -> osint_status(ctx)

        // -- Campaigns + devices -------------------------------------------
        http.Get, ["api", "campaigns"] -> list_campaigns(request, ctx)
        http.Post, ["api", "campaigns"] -> create_campaign(request, ctx)
        http.Get, ["api", "campaigns", id, "targets"] ->
          list_campaign_targets(id, ctx)
        http.Post, ["api", "campaigns", id, "launch"] ->
          launch_campaign(id, ctx)
        http.Get, ["api", "devices"] -> list_devices(ctx)
        http.Post, ["api", "devices"] -> create_device(request, ctx)

        // -- Orchestrator + tasks ---------------------------------------
        http.Get, ["api", "orchestrator"] -> orchestrator_status(ctx)
        http.Get, ["api", "tasks"] -> list_tasks(ctx)
        http.Post, ["api", "tasks"] -> create_task(request, ctx)

        // -- Agent + chat sessions ---------------------------------------
        http.Get, ["api", "agent", "tools"] -> agent_tools()
        http.Get, ["api", "agent", "settings"] -> agent_settings(ctx)
        http.Get, ["api", "agent", "usage"] -> agent_usage(ctx)
        http.Put, ["api", "agent", "settings"] ->
          save_agent_settings(request, ctx)
        http.Post, ["api", "sessions"] -> create_chat_session(request, ctx)
        http.Get, ["api", "sessions", id] -> show_session(id, ctx)
        http.Patch, ["api", "sessions", id] ->
          update_session_mode(id, request, ctx)
        http.Get, ["api", "sessions", id, "messages"] -> chat_messages(id, ctx)
        http.Post, ["api", "sessions", id, "messages"] ->
          append_chat_message(id, request, ctx)

        _, _ -> wisp.not_found()
      }
    False ->
      wisp.response(401)
      |> wisp.json_body(
        "{\"ok\":false,\"error\":\"missing or invalid bearer token\"}",
      )
  }
}

// -- Meta ---------------------------------------------------------------------

fn health() -> Response {
  wisp.json_response(
    json.to_string(
      json.object([
        #("status", json.string("ok")),
        #("app", json.string(version.app_name)),
        #("version", json.string(version.version)),
        #("phase", json.string(version.phase)),
      ]),
    ),
    200,
  )
}

fn version_payload() -> json.Json {
  json.object([
    #("app", json.string(version.app_name)),
    #("version", json.string(version.version)),
    #("phase", json.string(version.phase)),
  ])
}

fn console_page(config: Config) -> Response {
  wisp.html_response(console_html(config), 200)
}

// -- API help + readiness -----------------------------------------------------

fn api_help() -> Response {
  json_ok(
    json.object([
      #("name", json.string(version.app_name)),
      #(
        "authorization",
        json.string(
          "Authorization: Bearer <machine token or signed-in user session token>",
        ),
      ),
      #(
        "open_probes",
        json.array(
          [
            "/api/health",
            "/api/version",
            "/api/help",
            "/api/probes/ready",
            "/api/auth/status",
          ],
          json.string,
        ),
      ),
      #(
        "authentication",
        json.array(
          [
            "POST /api/auth/bootstrap (open only until first user exists)",
            "POST /api/auth/login",
            "POST /api/auth/logout",
            "GET/POST /api/users",
          ],
          json.string,
        ),
      ),
      #(
        "feature_groups",
        json.object([
          #(
            "projects",
            json.array(
              [
                "GET/POST /api/projects",
                "GET /api/projects/:id/dashboard",
                "GET /api/projects/:id/report.md",
              ],
              json.string,
            ),
          ),
          #(
            "assets_findings",
            json.array(
              [
                "GET/POST /api/assets",
                "GET/POST /api/findings",
                "POST /api/findings/:id/evidence",
              ],
              json.string,
            ),
          ),
          #(
            "traffic",
            json.array(
              [
                "POST /api/fuzz/send",
                "GET /api/flows",
                "GET/POST/DELETE /api/mitm",
                "GET/POST/PATCH/DELETE /api/egress",
              ],
              json.string,
            ),
          ),
          #(
            "operations",
            json.array(
              [
                "GET/POST /api/approvals",
                "POST /api/approvals/:id/decision",
                "POST /api/tools/run-command",
                "GET /api/tools/runs",
                "GET /api/sandbox",
                "GET /api/audit",
                "GET/POST /api/tasks",
              ],
              json.string,
            ),
          ),
          #(
            "intelligence",
            json.array(
              [
                "GET /api/pocs",
                "GET/POST /api/poc-feeds",
                "POST /api/poc-feeds/:id/sync",
                "POST /api/pocs/:id/run",
                "GET/POST /api/osint/repos",
                "GET/POST /api/campaigns",
                "POST /api/campaigns/:id/launch",
                "GET/POST /api/devices",
              ],
              json.string,
            ),
          ),
          #(
            "agent",
            json.array(
              [
                "GET/PUT /api/agent/settings",
                "GET /api/agent/usage",
                "GET /api/agent/tools",
                "POST /api/sessions",
                "POST /api/sessions/:id/messages",
              ],
              json.string,
            ),
          ),
        ]),
      ),
      #(
        "safety",
        json.string(
          "Authorized targets only. Side-effecting tools require approval; audit_log is append-only.",
        ),
      ),
    ]),
  )
}

fn readiness_probe(ctx: Context) -> Response {
  let db_ready = case projects.list(ctx.db) {
    Ok(_) -> True
    Error(_) -> False
  }
  let watcher_ready = watcher.status(ctx.watcher).polls >= 0
  let orchestrator_ready = orchestrator.snapshot(ctx.orchestrator).runs >= 0
  let ready = db_ready && watcher_ready && orchestrator_ready
  let status = case ready {
    True -> 200
    False -> 503
  }
  wisp.json_response(
    json.to_string(
      json.object([
        #("ready", json.bool(ready)),
        #("database", json.bool(db_ready)),
        #("watcher", json.bool(watcher_ready)),
        #("orchestrator", json.bool(orchestrator_ready)),
      ]),
    ),
    status,
  )
}

// -- Console user auth ---------------------------------------------------------

fn auth_status(ctx: Context) -> Response {
  case users.count(ctx.db) {
    Ok(count) ->
      json_ok(
        json.object([
          #("users", json.int(count)),
          #("bootstrap_required", json.bool(count == 0)),
        ]),
      )
    Error(_) -> wisp.internal_server_error()
  }
}

fn auth_bootstrap(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, credentials_input_decoder()) {
      Ok(input) ->
        case auth.authorised(request, ctx.api_token) {
          False ->
            wisp.response(401)
            |> wisp.json_body(
              "{\"ok\":false,\"error\":\"bootstrap requires the machine bearer token\"}",
            )
          True ->
            case users.create_first(ctx.db, input.username, input.password) {
              Ok(Some(created)) -> {
                let _ = users.prune_expired(ctx.db)
                case users.create_session(ctx.db, created.id) {
                  Ok(token) -> {
                    let _ =
                      approvals.audit_record(
                        ctx.db,
                        created.username,
                        "auth.bootstrap",
                        created.username,
                        "first console user",
                      )
                    json_created(auth_session_json(created, token))
                  }
                  Error(_) -> wisp.internal_server_error()
                }
              }
              Ok(None) ->
                wisp.response(409)
                |> wisp.json_body(
                  "{\"ok\":false,\"error\":\"bootstrap already completed\"}",
                )
              Error(_) ->
                bad_request(
                  "username must be 2-80 chars; password at least 12 chars",
                )
            }
        }
      Error(_) -> bad_request("expected {username, password}")
    }
  })
}

fn auth_login(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, credentials_input_decoder()) {
      Ok(input) ->
        case users.login_locked(ctx.db, input.username) {
          Error(_) -> wisp.internal_server_error()
          Ok(True) ->
            wisp.response(429)
            |> wisp.json_body(
              "{\"ok\":false,\"error\":\"too many failed sign-ins; wait 15 minutes or use the machine token\"}",
            )
          Ok(False) -> login_checked(input, ctx)
        }
      Error(_) -> bad_request("expected {username, password}")
    }
  })
}

fn login_checked(input: inputs.CredentialsInput, ctx: Context) -> Response {
  case users.verify_password(ctx.db, input.username, input.password) {
    Error(_) -> wisp.internal_server_error()
    Ok(None) -> {
      let _ = users.record_login_failure(ctx.db, input.username)
      let _ =
        approvals.audit_record(
          ctx.db,
          "anonymous",
          "auth.login_failed",
          input.username,
          "",
        )
      wisp.response(401)
      |> wisp.json_body(
        "{\"ok\":false,\"error\":\"invalid username or password\"}",
      )
    }
    Ok(Some(found)) -> {
      let _ = users.clear_login_failures(ctx.db, input.username)
      let _ = users.prune_expired(ctx.db)
      case users.create_session(ctx.db, found.id) {
        Ok(token) -> json_ok(auth_session_json(found, token))
        Error(_) -> wisp.internal_server_error()
      }
    }
  }
}

fn auth_session_json(account: user.User, token: String) -> json.Json {
  json.object([
    #("ok", json.bool(True)),
    #("token", json.string(token)),
    #("token_type", json.string("bearer")),
    #("expires_in", json.int(43_200)),
    #("user", user.to_json(account)),
  ])
}

fn auth_logout(request: Request, ctx: Context) -> Response {
  case auth.bearer_token(request) {
    Error(_) -> bad_request("missing bearer token")
    Ok(token) ->
      case users.delete_session(ctx.db, token) {
        Ok(Nil) -> ok_true()
        Error(_) -> wisp.internal_server_error()
      }
  }
}

fn create_user(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, credentials_input_decoder()) {
      Ok(input) ->
        case users.create(ctx.db, input.username, input.password) {
          Ok(created) -> {
            let _ =
              approvals.audit_record(
                ctx.db,
                "operator",
                "user.create",
                created.username,
                "",
              )
            json_created(user.to_json(created))
          }
          Error(_) ->
            wisp.response(409)
            |> wisp.json_body(
              "{\"ok\":false,\"error\":\"user exists or credentials do not meet policy\"}",
            )
        }
      Error(_) -> bad_request("expected {username, password}")
    }
  })
}

fn list_users(ctx: Context) -> Response {
  case users.list(ctx.db) {
    Ok(rows) -> json_ok(json.array(rows, user.to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

// -- Projects -----------------------------------------------------------------

fn list_projects(ctx: Context) -> Response {
  case projects.list(ctx.db) {
    Ok(rows) -> json_ok(json.array(rows, project.to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn create_project(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, project_input_decoder()) {
      Ok(#(name, description)) ->
        case projects.create(ctx.db, name, description) {
          Ok(created) -> {
            let _ =
              approvals.audit_record(
                ctx.db,
                "operator",
                "project.create",
                created.name,
                created.description,
              )
            json_created(project.to_json(created))
          }
          Error(_) ->
            wisp.response(409)
            |> wisp.json_body(
              "{\"ok\":false,\"error\":\"project name already used or invalid\"}",
            )
        }
      Error(_) -> bad_request("expected {name, description?}")
    }
  })
}

fn show_project(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Ok(id) ->
      case projects.get(ctx.db, id) {
        Ok(Some(found)) -> json_ok(project.to_json(found))
        Ok(None) -> wisp.not_found()
        Error(_) -> wisp.internal_server_error()
      }
    Error(_) -> bad_request("project id must be an integer")
  }
}

fn set_project_status(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, status_input_decoder()) {
      Ok(status) ->
        case int.parse(id), project.status_from_string(status) {
          Ok(id), Ok(status) ->
            case projects.set_status(ctx.db, id, status) {
              Ok(Nil) -> ok_true()
              Error(_) -> wisp.internal_server_error()
            }
          Error(_), _ -> bad_request("project id must be an integer")
          _, Error(_) -> bad_request("unknown project status")
        }
      Error(_) -> bad_request("expected {status}")
    }
  })
}

fn delete_project(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Ok(id) ->
      case projects.get(ctx.db, id) {
        Ok(None) -> wisp.not_found()
        Error(_) -> wisp.internal_server_error()
        Ok(Some(_)) -> {
          // Evidence files live outside SQLite, so the cascade cannot
          // reach them; remove them best-effort once the rows are gone.
          let finding_rows = findings.list_by_project(ctx.db, id)
          case projects.delete(ctx.db, id) {
            Ok(Nil) -> {
              case finding_rows {
                Ok(rows) ->
                  list.each(rows, fn(row) {
                    let _ =
                      simplifile.delete(evidence.evidence_dir(
                        ctx.config.data_dir,
                        row.id,
                      ))
                    Nil
                  })
                Error(_) -> Nil
              }
              let _ =
                approvals.audit_record(
                  ctx.db,
                  "operator",
                  "project.delete",
                  int.to_string(id),
                  "",
                )
              ok_true()
            }
            Error(_) -> wisp.internal_server_error()
          }
        }
      }
    Error(_) -> bad_request("project id must be an integer")
  }
}

fn project_dashboard(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("project id must be an integer")
    Ok(id) ->
      case projects.get(ctx.db, id) {
        Ok(None) -> wisp.not_found()
        Ok(Some(found)) -> {
          let snapshot = orchestrator.snapshot(ctx.orchestrator)
          case findings.counts_by_severity(ctx.db, id) {
            Ok(counts) ->
              json_ok(
                json.object([
                  #("project", project.to_json(found)),
                  #(
                    "open_findings_by_severity",
                    json.array(counts, severity_count_json),
                  ),
                  #(
                    "orchestrator",
                    json.object([
                      #("runs", json.int(snapshot.runs)),
                      #("completed", json.int(snapshot.completed)),
                      #("failed", json.int(snapshot.failed)),
                    ]),
                  ),
                ]),
              )
            Error(_) -> wisp.internal_server_error()
          }
        }
        Error(_) -> wisp.internal_server_error()
      }
  }
}

fn severity_count_json(count: #(String, Int)) -> json.Json {
  json.object([
    #("severity", json.string(count.0)),
    #("count", json.int(count.1)),
  ])
}

// -- Assets -----------------------------------------------------------------

fn list_assets(request: Request, ctx: Context) -> Response {
  case param(wisp.get_query(request), "project") {
    Some(project_id) ->
      case int.parse(project_id) {
        Ok(id) -> {
          let filters =
            assets.Filters(
              kind: param(wisp.get_query(request), "kind"),
              tag: param(wisp.get_query(request), "tag"),
              value: param(wisp.get_query(request), "value"),
            )
          case assets.search(ctx.db, id, filters) {
            Ok(rows) -> json_ok(json.array(rows, asset.to_json))
            Error(_) -> wisp.internal_server_error()
          }
        }
        Error(_) -> bad_request("project id must be an integer")
      }
    None -> bad_request("missing ?project= filter")
  }
}

fn create_asset(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, asset_input_decoder()) {
      Ok(input) ->
        case asset.kind_from_string(input.kind) {
          Ok(kind) ->
            case string.trim(input.value) == "" {
              True -> bad_request("asset value is required")
              False ->
                case
                  assets.create(
                    ctx.db,
                    input.project_id,
                    kind,
                    input.value,
                    input.tags,
                    input.notes,
                  )
                {
                  Ok(created) -> json_created(asset.to_json(created))
                  Error(_) -> wisp.internal_server_error()
                }
            }
          Error(_) -> bad_request("kind must be domain|ip|service|url")
        }
      Error(_) ->
        bad_request("expected {project_id, kind, value, tags?, notes?}")
    }
  })
}

// -- Findings -------------------------------------------------------------

fn list_findings(request: Request, ctx: Context) -> Response {
  case param(wisp.get_query(request), "project") {
    Some(project_id) ->
      case int.parse(project_id) {
        Ok(id) ->
          case findings.list_by_project(ctx.db, id) {
            Ok(rows) -> json_ok(json.array(rows, finding.to_json))
            Error(_) -> wisp.internal_server_error()
          }
        Error(_) -> bad_request("project id must be an integer")
      }
    None -> bad_request("missing ?project= filter")
  }
}

fn create_finding(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, finding_input_decoder()) {
      Ok(input) ->
        case finding.severity_from_string(input.severity) {
          Ok(severity) ->
            case
              findings.create(
                ctx.db,
                input.project_id,
                input.asset_id,
                input.title,
                severity,
                input.cvss,
                input.evidence,
              )
            {
              Ok(created) -> {
                let _ =
                  approvals.audit_record(
                    ctx.db,
                    "operator",
                    "finding.create",
                    input.title,
                    finding.severity_to_string(severity),
                  )
                json_created(finding.to_json(created))
              }
              Error(sqlight.SqlightError(
                _,
                "finding asset must belong to its project",
                _,
              )) ->
                bad_request(
                  "asset_id must identify an asset in the finding's project",
                )
              Error(_) -> wisp.internal_server_error()
            }
          Error(_) ->
            bad_request("severity must be info|low|medium|high|critical")
        }
      Error(_) ->
        bad_request("expected {project_id, title, severity?, cvss?, evidence?}")
    }
  })
}

fn set_finding_status(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, status_input_decoder()) {
      Ok(status) ->
        case int.parse(id), finding.status_from_string(status) {
          Error(_), _ -> bad_request("finding id must be an integer")
          _, Error(_) -> bad_request("unknown finding status")
          Ok(id), Ok(next) ->
            case findings.set_status(ctx.db, id, next) {
              Ok(Nil) -> {
                let _ =
                  approvals.audit_record(
                    ctx.db,
                    "operator",
                    "finding.status",
                    int.to_string(id),
                    finding.status_to_string(next),
                  )
                ok_true()
              }
              Error(findings.FindingMissing) -> wisp.not_found()
              Error(findings.InvalidTransition(current, requested)) ->
                wisp.response(409)
                |> wisp.json_body(
                  json.to_string(
                    json.object([
                      #("ok", json.bool(False)),
                      #("error", json.string("invalid status transition")),
                      #(
                        "current",
                        json.string(finding.status_to_string(current)),
                      ),
                      #(
                        "requested",
                        json.string(finding.status_to_string(requested)),
                      ),
                    ]),
                  ),
                )
              Error(findings.StoreError(_)) -> wisp.internal_server_error()
            }
        }
      Error(_) -> bad_request("expected {status}")
    }
  })
}

// -- Evidence attachments ------------------------------------------------------

fn evidence_upload(id: String, request: Request, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("finding id must be an integer")
    Ok(finding_id) -> {
      // Base64 in JSON costs ~4/3 the bytes; allow a little headroom
      // over the service's hard cap.
      let request = wisp.set_max_body_size(request, 15 * 1024 * 1024)
      wisp.require_json(request, fn(body: Dynamic) {
        case decode.run(body, evidence_input_decoder()) {
          Ok(input) ->
            case bit_array.base64_decode(input.content_b64) {
              Error(_) -> bad_request("content_b64 is not valid base64")
              Ok(content) ->
                case
                  evidence.save(
                    ctx.db,
                    ctx.config.data_dir,
                    finding_id,
                    input.name,
                    content,
                    input.content_type,
                  )
                {
                  Ok(saved) -> {
                    let _ =
                      approvals.audit_record(
                        ctx.db,
                        "operator",
                        "evidence.attach",
                        input.name,
                        "finding/" <> id,
                      )
                    json_created(evidence_json(saved))
                  }
                  Error(evidence.FindingMissing) -> wisp.not_found()
                  Error(evidence.NameInvalid) ->
                    bad_request("evidence name is empty or too long")
                  Error(evidence.TooLarge(size)) ->
                    wisp.response(413)
                    |> wisp.json_body(
                      "{\"ok\":false,\"error\":\"evidence exceeds "
                      <> int.to_string(evidence.max_bytes)
                      <> " bytes (got "
                      <> int.to_string(size)
                      <> ")\"}",
                    )
                  Error(evidence.WriteFailed) ->
                    wisp.response(500)
                    |> wisp.json_body(
                      "{\"ok\":false,\"error\":\"evidence write failed\"}",
                    )
                  Error(evidence.StoreFailed) -> wisp.internal_server_error()
                }
            }
          Error(_) -> bad_request("expected {name, content_b64, content_type?}")
        }
      })
    }
  }
}

fn evidence_list(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("finding id must be an integer")
    Ok(finding_id) ->
      case evidence_store.list_by_finding(ctx.db, finding_id) {
        Ok(rows) -> json_ok(json.array(rows, evidence_json))
        Error(_) -> wisp.internal_server_error()
      }
  }
}

fn evidence_download(
  id: String,
  evidence_id: String,
  ctx: Context,
) -> Response {
  case int.parse(id), int.parse(evidence_id) {
    Error(_), _ -> bad_request("finding id must be an integer")
    _, Error(_) -> bad_request("evidence id must be an integer")
    Ok(finding_id), Ok(eid) ->
      case evidence_store.get(ctx.db, eid) {
        Error(_) -> wisp.internal_server_error()
        Ok(None) -> wisp.not_found()
        Ok(Some(record)) if record.finding_id == finding_id -> {
          let path = evidence.stored_path(ctx.config.data_dir, record)
          wisp.response(200)
          |> response.set_header("content-type", "application/octet-stream")
          |> response.set_header(
            "content-disposition",
            "attachment; filename=\"" <> evidence.sanitise(record.name) <> "\"",
          )
          |> response.set_header("x-content-type-options", "nosniff")
          |> wisp.set_body(wisp.File(path: path, offset: 0, limit: option.None))
        }
        Ok(Some(_)) -> wisp.not_found()
      }
  }
}

fn evidence_json(record: evidence_store.Evidence) -> json.Json {
  json.object([
    #("id", json.int(record.id)),
    #("finding_id", json.int(record.finding_id)),
    #("name", json.string(record.name)),
    #("stored_as", json.string(record.stored_as)),
    #("sha256", json.string(record.sha256)),
    #("byte_size", json.int(record.byte_size)),
    #("content_type", json.string(record.content_type)),
    #("created_at", json.string(record.created_at)),
    #(
      "download",
      json.string(
        "/api/findings/"
        <> int.to_string(record.finding_id)
        <> "/evidence/"
        <> int.to_string(record.id),
      ),
    ),
  ])
}

// -- Reports ------------------------------------------------------------------

fn project_report(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("project id must be an integer")
    Ok(project_id) ->
      case report.markdown(ctx.db, project_id) {
        Ok(markdown) ->
          wisp.response(200)
          |> response.set_header("content-type", "text/markdown; charset=utf-8")
          |> wisp.string_body(markdown)
        Error(report.ProjectMissing) -> wisp.not_found()
        Error(report.DataError(_)) -> wisp.internal_server_error()
      }
  }
}

// -- Sessions -----------------------------------------------------------------

fn show_session(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("session id must be an integer")
    Ok(session_id) ->
      case tasks.get_session(ctx.db, session_id) {
        Ok(Some(session)) ->
          json_ok(
            json.object([
              #("id", json.int(session.id)),
              #("project_id", json.nullable(session.project_id, json.int)),
              #("title", json.string(session.title)),
              #("mode", json.string(session.mode)),
              #("created_at", json.string(session.created_at)),
            ]),
          )
        Ok(None) -> wisp.not_found()
        Error(_) -> wisp.internal_server_error()
      }
  }
}

fn update_session_mode(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, session_mode_input_decoder()) {
      Ok(mode) ->
        case int.parse(id), approval.mode_from_string(mode) {
          Error(_), _ -> bad_request("session id must be an integer")
          _, Error(_) -> bad_request("mode must be manual|auto|ai")
          Ok(session_id), Ok(parsed) ->
            case tasks.get_session(ctx.db, session_id) {
              Ok(None) -> wisp.not_found()
              Ok(Some(_)) ->
                case
                  tasks.set_session_mode(
                    ctx.db,
                    session_id,
                    approval.mode_to_string(parsed),
                  )
                {
                  Ok(Nil) -> {
                    let _ =
                      approvals.audit_record(
                        ctx.db,
                        "operator",
                        "session.mode",
                        int.to_string(session_id),
                        approval.mode_to_string(parsed),
                      )
                    ok_true()
                  }
                  Error(_) -> wisp.internal_server_error()
                }
              Error(_) -> wisp.internal_server_error()
            }
        }
      Error(_) -> bad_request("expected {mode}")
    }
  })
}

// -- Approvals + audit ------------------------------------------------------

fn list_approvals(ctx: Context) -> Response {
  case approvals.list(ctx.db) {
    Ok(rows) -> json_ok(json.array(rows, approval.to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn create_approval(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, approval_input_decoder()) {
      Ok(input) -> {
        // Server-side policy (CWE-915 fix): the mode comes from the
        // session the approval is raised in, else the configured
        // default — never from the request body.
        let mode = resolve_approval_mode(ctx, input.session_id)
        case
          approvals.create(
            ctx.db,
            input.project_id,
            input.command,
            input.reason,
            mode,
          )
        {
          Ok(created) -> {
            let _ =
              approvals.audit_record(
                ctx.db,
                "operator",
                "approval.request",
                input.command,
                approval.mode_to_string(mode),
              )
            json_created(approval.to_json(created))
          }
          Error(_) -> wisp.internal_server_error()
        }
      }
      Error(_) ->
        bad_request("expected {command, reason?, project_id?, session_id?}")
    }
  })
}

fn resolve_approval_mode(
  ctx: Context,
  session_id: Option(Int),
) -> approval.Mode {
  case session_id {
    Some(id) ->
      case tasks.get_session(ctx.db, id) {
        Ok(Some(session)) ->
          case approval.mode_from_string(session.mode) {
            Ok(mode) -> mode
            Error(_) -> ctx.config.default_approval_mode
          }
        _ -> ctx.config.default_approval_mode
      }
    None -> ctx.config.default_approval_mode
  }
}

fn decide_approval(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, decision_input_decoder()) {
      Ok(verdict) ->
        case int.parse(id), parse_verdict(verdict) {
          Ok(id), Ok(verdict) ->
            case approvals.decide(ctx.db, id, verdict) {
              Ok(updated) -> {
                let executions = case verdict {
                  approval.Approve ->
                    tools.execute_approved(ctx.db, ctx.config, updated.id)
                  approval.Deny -> []
                }
                list.each(executions, fn(execution) {
                  let _ =
                    approvals.audit_record(
                      ctx.db,
                      "operator",
                      "tool.exec",
                      execution.run.tool,
                      exec_audit_detail(execution),
                    )
                })
                json_ok(
                  json.object([
                    #("ok", json.bool(True)),
                    #("approval", approval.to_json(updated)),
                    #("executions", json.array(executions, tools.summary_json)),
                  ]),
                )
              }
              Error(_) ->
                wisp.response(409)
                |> wisp.json_body(
                  "{\"ok\":false,\"error\":\"already decided or missing\"}",
                )
            }
          Error(_), _ -> bad_request("approval id must be an integer")
          _, Error(_) -> bad_request("verdict must be approve|deny")
        }
      Error(_) -> bad_request("expected {verdict}")
    }
  })
}

/// The audit row gets a short preview; the full output stays on the tool
/// run, which the row points to, so the append-only log does not grow by
/// up to 256 KiB per command.
fn exec_audit_detail(execution: tools.ExecutionSummary) -> String {
  let output = option.unwrap(execution.output, "")
  let preview = case string.length(output) > 400 {
    True -> string.slice(output, 0, 400) <> "…"
    False -> output
  }
  "tool run #"
  <> int.to_string(execution.run.id)
  <> case execution.executed {
    True -> " completed: "
    False -> " failed: "
  }
  <> preview
}

fn parse_verdict(value: String) -> Result(approval.Verdict, Nil) {
  case value {
    "approve" -> Ok(approval.Approve)
    "deny" -> Ok(approval.Deny)
    _ -> Error(Nil)
  }
}

fn list_audit(ctx: Context) -> Response {
  case approvals.audit_recent(ctx.db, 200) {
    Ok(rows) ->
      json_ok(
        json.array(rows, fn(entry: approvals.AuditEntry) {
          json.object([
            #("id", json.int(entry.id)),
            #("actor", json.string(entry.actor)),
            #("action", json.string(entry.action)),
            #("subject", json.string(entry.subject)),
            #("detail", json.string(entry.detail)),
            #("created_at", json.string(entry.created_at)),
          ])
        }),
      )
    Error(_) -> wisp.internal_server_error()
  }
}

// -- Approval-gated tools ------------------------------------------------------

fn request_command_run(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, run_command_input_decoder()) {
      Ok(input) -> {
        let mode = resolve_approval_mode(ctx, input.session_id)
        let timeout_s =
          tools.command_timeout_s(
            option.unwrap(input.timeout_s, tools.default_command_timeout_s),
            ctx.config.command_timeout_ms,
          )
        case
          tools.request_run_command(
            ctx.db,
            input.project_id,
            input.command,
            input.reason,
            timeout_s,
            mode,
          )
        {
          Ok(#(approval_row, run)) -> {
            let _ =
              approvals.audit_record(
                ctx.db,
                "operator",
                "tool.request",
                "run_command",
                input.command
                  <> " [timeout "
                  <> int.to_string(timeout_s)
                  <> "s]",
              )
            json_created(
              json.object([
                #("approval", approval.to_json(approval_row)),
                #("run", tool_run_json(run)),
                #(
                  "note",
                  json.string(
                    "pending approvals do not execute; approve /api/approvals/:id/decision to run inside the project workspace",
                  ),
                ),
              ]),
            )
          }
          Error(_) -> wisp.internal_server_error()
        }
      }
      Error(_) ->
        bad_request(
          "expected {project_id, command, reason?, session_id?, timeout_s?}",
        )
    }
  })
}

/// Which sandbox approved commands will run under, for the approval dialog.
fn sandbox_status() -> Response {
  let mode = case sandbox.mode() {
    sandbox.Auto -> "auto"
    sandbox.Off -> "off"
  }
  case sandbox.backend() {
    Ok(backend) ->
      json_ok(
        json.object([
          #("mode", json.string(mode)),
          #("available", json.bool(True)),
          #("backend", json.string(sandbox.backend_name(backend))),
          #("protects", json.array(sandbox.protects(backend), json.string)),
        ]),
      )
    Error(reason) ->
      json_ok(
        json.object([
          #("mode", json.string(mode)),
          #("available", json.bool(False)),
          #("backend", json.null()),
          #("reason", json.string(reason)),
          #("protects", json.array([], json.string)),
        ]),
      )
  }
}

fn list_tool_runs(request: Request, ctx: Context) -> Response {
  let limit = parse_limit(param(wisp.get_query(request), "limit"))
  case tool_runs.list(ctx.db, limit) {
    Ok(rows) -> json_ok(json.array(rows, tool_run_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn tool_run_json(run: tool_runs.ToolRun) -> json.Json {
  json.object([
    #("id", json.int(run.id)),
    #("approval_id", json.int(run.approval_id)),
    #("project_id", json.nullable(run.project_id, json.int)),
    #("tool", json.string(run.tool)),
    #("input", json.string(run.input_json)),
    #("status", json.string(run.status)),
    #("output", json.nullable(run.output, json.string)),
    #("created_at", json.string(run.created_at)),
    #("completed_at", json.nullable(run.completed_at, json.string)),
  ])
}

// -- POC library --------------------------------------------------------------

fn list_pocs(request: Request, ctx: Context) -> Response {
  let query = option.unwrap(param(wisp.get_query(request), "q"), "")
  case pocs.search(ctx.db, query) {
    Ok(rows) -> json_ok(json.array(rows, poc.to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn list_poc_feeds(ctx: Context) -> Response {
  case pocs.list_feeds(ctx.db) {
    Ok(rows) ->
      json_ok(
        json.array(rows, fn(feed: #(Int, String, String, Bool)) {
          json.object([
            #("id", json.int(feed.0)),
            #("name", json.string(feed.1)),
            #("url", json.string(feed.2)),
            #("enabled", json.bool(feed.3)),
          ])
        }),
      )
    Error(_) -> wisp.internal_server_error()
  }
}

fn create_poc_feed(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, feed_input_decoder()) {
      Ok(#(name, url)) ->
        case pocs.add_feed(ctx.db, name, url) {
          Ok(id) ->
            json_created(
              json.object([#("id", json.int(id)), #("ok", json.bool(True))]),
            )
          Error(_) -> wisp.internal_server_error()
        }
      Error(_) -> bad_request("expected {name, url}")
    }
  })
}

fn sync_poc_feed(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("feed id must be an integer")
    Ok(feed_id) ->
      case sync.sync_feed(ctx.db, ctx.config.data_dir, feed_id) {
        Ok(summary) -> {
          let _ =
            approvals.audit_record(
              ctx.db,
              "operator",
              "poc.sync",
              int.to_string(feed_id),
              int.to_string(summary.indexed) <> " templates indexed",
            )
          json_ok(
            json.object([
              #("ok", json.bool(True)),
              #("feed_id", json.int(summary.feed_id)),
              #("indexed", json.int(summary.indexed)),
              #("source", json.string(summary.source)),
            ]),
          )
        }
        Error(sync.FeedMissing) -> wisp.not_found()
        Error(sync.FeedDisabled) -> bad_request("feed is disabled")
        Error(sync.CheckoutFailed) ->
          wisp.response(502)
          |> wisp.json_body(
            "{\"ok\":false,\"error\":\"feed checkout failed; use a local directory or reachable git URL\"}",
          )
        Error(sync.ReadFailed) ->
          wisp.response(502)
          |> wisp.json_body(
            "{\"ok\":false,\"error\":\"template directory unreadable\"}",
          )
        Error(sync.DirectoryTooBroad) ->
          bad_request(
            "local feed must be a templates folder, not /, a top-level folder or your home directory",
          )
      }
  }
}

fn request_nuclei_run(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, nuclei_run_input_decoder()), int.parse(id) {
      Ok(input), Ok(poc_id) ->
        case assets.list_by_project(ctx.db, input.project_id) {
          Error(_) -> wisp.internal_server_error()
          Ok(project_assets) ->
            // Scope is structural: a template only runs against a target
            // the engagement already lists as an asset, never free text.
            case
              list.any(project_assets, fn(listed) {
                listed.value == string.trim(input.target)
              })
            {
              False ->
                bad_request(
                  "target must exactly match one of the project's assets; add it under Assets first",
                )
              True -> nuclei_request_in_scope(ctx, input, poc_id)
            }
        }
      Error(_), _ ->
        bad_request("expected {project_id, target, reason?, session_id?}")
      _, Error(_) -> bad_request("poc id must be an integer")
    }
  })
}

fn nuclei_request_in_scope(
  ctx: Context,
  input: inputs.NucleiRunInput,
  poc_id: Int,
) -> Response {
  let mode = resolve_approval_mode(ctx, input.session_id)
  case
    tools.request_nuclei_run(
      ctx.db,
      input.project_id,
      poc_id,
      string.trim(input.target),
      input.reason,
      mode,
    )
  {
    Ok(#(approval_row, run)) -> {
      let _ =
        approvals.audit_record(
          ctx.db,
          "operator",
          "tool.request",
          "run_nuclei",
          input.target,
        )
      json_created(
        json.object([
          #("approval", approval.to_json(approval_row)),
          #("run", tool_run_json(run)),
        ]),
      )
    }
    Error(_) -> wisp.internal_server_error()
  }
}

// -- MITM ---------------------------------------------------------------------

fn mitm_status(ctx: Context) -> Response {
  let status = mitm.status(ctx.mitm)
  json_ok(
    json.object([
      #("service", json.string("mitm")),
      #("running", json.bool(status.running)),
      #("port", json.nullable(status.port, json.int)),
      #("project_id", json.nullable(status.project_id, json.int)),
      #("note", json.string(status.note)),
    ]),
  )
}

fn stop_mitm(ctx: Context) -> Response {
  mitm.stop_proxy(ctx.mitm)
  let _ =
    approvals.audit_record(ctx.db, "operator", "mitm.stop", "listener", "")
  ok_true()
}

fn start_mitm(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, mitm_start_input_decoder()) {
      Ok(input) ->
        case input.port >= 1024 && input.port <= 65_535 {
          False -> bad_request("port must be 1024..65535")
          True ->
            case mitm.start_proxy(ctx.mitm, input.project_id, input.port) {
              Ok(Nil) -> {
                let _ =
                  approvals.audit_record(
                    ctx.db,
                    "operator",
                    "mitm.start",
                    int.to_string(input.project_id),
                    "port " <> int.to_string(input.port),
                  )
                json_created(json.object([#("ok", json.bool(True))]))
              }
              Error(mitm.AlreadyRunning) ->
                wisp.response(409)
                |> wisp.json_body(
                  "{\"ok\":false,\"error\":\"MITM listener already running\"}",
                )
              Error(mitm.ListenerFailed) ->
                wisp.response(502)
                |> wisp.json_body(
                  "{\"ok\":false,\"error\":\"listener could not bind; try another port\"}",
                )
            }
        }
      Error(_) -> bad_request("expected {project_id, port?}")
    }
  })
}

// -- WebFuzz + flows ---------------------------------------------------------

fn fuzz_send(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, fuzz_input_decoder()) {
      Ok(input) ->
        case
          resolve_fuzz_route(ctx, input.egress_profile_id, input.project_id)
        {
          Error(message) -> bad_request(message)
          Ok(route) ->
            case
              fuzz.send(
                ctx.db,
                input.project_id,
                input.raw,
                input.tls,
                route.proxy_url,
              )
            {
              Ok(exchange) ->
                json_created(
                  json.object([
                    #("flow", flow.to_json(exchange)),
                    #("egress", route.to_json),
                  ]),
                )
              Error(fuzz.ParseError(error)) ->
                bad_request("raw request parse failed: " <> raw_error(error))
              Error(fuzz.ProjectMissing) -> wisp.not_found()
              Error(fuzz.Backend(_)) ->
                wisp.response(502)
                |> wisp.json_body(
                  "{\"ok\":false,\"error\":\"send failed (host or egress route unreachable?)\"}",
                )
            }
        }
      Error(_) ->
        bad_request("expected {raw, tls?, project_id?, egress_profile_id?}")
    }
  })
}

type FuzzRoute {
  FuzzRoute(proxy_url: Option(String), to_json: json.Json)
}

fn resolve_fuzz_route(
  ctx: Context,
  profile_id: Option(Int),
  project_id: Option(Int),
) -> Result(FuzzRoute, String) {
  case profile_id {
    None ->
      Ok(FuzzRoute(
        proxy_url: None,
        to_json: json.object([#("kind", json.string("direct"))]),
      ))
    Some(id) ->
      case egress_store.get(ctx.db, id) {
        Error(_) -> Error("egress lookup failed")
        Ok(None) -> Error("egress profile not found")
        Ok(Some(profile)) ->
          case profile.enabled {
            False -> Error("egress profile is disabled")
            True ->
              case project_id {
                Some(pid) if pid != profile.project_id ->
                  Error("egress profile belongs to a different project")
                _ ->
                  case profile.kind {
                    egress.Wireguard | egress.Openvpn ->
                      Error(
                        "VPN egress requires an external tunnel manager; connect it first or choose an HTTP/SOCKS5 profile",
                      )
                    egress.Direct ->
                      Ok(FuzzRoute(
                        proxy_url: None,
                        to_json: egress.to_json(profile),
                      ))
                    egress.HttpProxy | egress.Socks5 ->
                      case egress.proxy_url(profile) {
                        Some(url) ->
                          Ok(FuzzRoute(
                            proxy_url: Some(url),
                            to_json: egress.to_json(profile),
                          ))
                        None ->
                          Error("proxy profile has an invalid host or port")
                      }
                  }
              }
          }
      }
  }
}

fn list_flows(request: Request, ctx: Context) -> Response {
  let project = param(wisp.get_query(request), "project")
  let limit = parse_limit(param(wisp.get_query(request), "limit"))
  case project {
    Some(project_id) ->
      case int.parse(project_id) {
        Ok(id) -> flow_list_response(flows.list_by_project(ctx.db, id))
        Error(_) -> bad_request("project id must be an integer")
      }
    None -> flow_list_response(flows.list(ctx.db, limit))
  }
}

fn parse_limit(raw: Option(String)) -> Int {
  case raw {
    Some(text) -> {
      let parsed = result.unwrap(int.parse(text), 50)
      int.clamp(parsed, 1, 500)
    }
    None -> 50
  }
}

fn flow_list_response(
  rows: Result(List(flow.Flow), sqlight.Error),
) -> Response {
  case rows {
    Ok(rows) -> json_ok(json.array(rows, flow.to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

// -- Egress profiles -----------------------------------------------------------

fn list_egress(request: Request, ctx: Context) -> Response {
  case param(wisp.get_query(request), "project") {
    Some(project_id) ->
      case int.parse(project_id) {
        Ok(id) ->
          case egress_store.list_by_project(ctx.db, id) {
            Ok(rows) -> json_ok(json.array(rows, egress.to_json))
            Error(_) -> wisp.internal_server_error()
          }
        Error(_) -> bad_request("project id must be an integer")
      }
    None -> bad_request("missing ?project= filter")
  }
}

fn create_egress(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, egress_input_decoder()) {
      Ok(input) ->
        case egress.kind_from_string(input.kind) {
          Error(_) ->
            bad_request("kind must be direct|http|socks5|wireguard|openvpn")
          Ok(kind) ->
            case
              egress_store.create(
                ctx.db,
                input.project_id,
                input.name,
                kind,
                input.host,
                input.port,
                input.username,
                input.password,
              )
            {
              Ok(created) -> {
                let _ =
                  approvals.audit_record(
                    ctx.db,
                    "operator",
                    "egress.create",
                    input.name,
                    egress.kind_to_string(kind),
                  )
                json_created(egress.to_json(created))
              }
              Error(_) ->
                wisp.response(409)
                |> wisp.json_body(
                  "{\"ok\":false,\"error\":\"egress profile invalid or name already used\"}",
                )
            }
        }
      Error(_) ->
        bad_request(
          "expected {project_id, name, kind?, host?, port?, username?, password?}",
        )
    }
  })
}

fn set_egress_enabled(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, enabled_input_decoder()) {
      Ok(enabled) ->
        case int.parse(id) {
          Ok(id) ->
            case egress_store.set_enabled(ctx.db, id, enabled) {
              Ok(Nil) -> ok_true()
              Error(_) -> wisp.internal_server_error()
            }
          Error(_) -> bad_request("egress id must be an integer")
        }
      Error(_) -> bad_request("expected {enabled}")
    }
  })
}

fn enabled_input_decoder() -> decode.Decoder(Bool) {
  use enabled <- decode.field("enabled", decode.bool)
  decode.success(enabled)
}

fn delete_egress(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Ok(id) ->
      case egress_store.delete(ctx.db, id) {
        Ok(Nil) -> {
          let _ =
            approvals.audit_record(
              ctx.db,
              "operator",
              "egress.delete",
              int.to_string(id),
              "",
            )
          ok_true()
        }
        Error(_) -> wisp.internal_server_error()
      }
    Error(_) -> bad_request("egress id must be an integer")
  }
}

// -- OSINT -------------------------------------------------------------------

fn list_osint_repos(ctx: Context) -> Response {
  case osint.list_repos(ctx.db) {
    Ok(rows) -> json_ok(json.array(rows, repo_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn repo_json(repo: osint.Repo) -> json.Json {
  json.object([
    #("id", json.int(repo.id)),
    #("provider", json.string(repo.provider)),
    #("repo", json.string(repo.repo)),
    #("branch", json.string(repo.branch)),
    #("interval_sec", json.int(repo.interval_sec)),
    #("enabled", json.bool(repo.enabled)),
    #("created_at", json.string(repo.created_at)),
  ])
}

fn add_osint_repo(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, osint_repo_input_decoder()) {
      Ok(input) ->
        case
          osint.add_repo(ctx.db, input.repo, input.branch, input.interval_sec)
        {
          Ok(created) ->
            json_created(
              json.object([
                #("id", json.int(created.id)),
                #("repo", json.string(created.repo)),
                #("branch", json.string(created.branch)),
              ]),
            )
          Error(_) -> wisp.internal_server_error()
        }
      Error(_) -> bad_request("expected {repo, branch?, interval_sec?}")
    }
  })
}

fn osint_events(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Ok(id) ->
      case osint.list_events(ctx.db, id) {
        Ok(rows) -> json_ok(json.array(rows, event_json))
        Error(_) -> wisp.internal_server_error()
      }
    Error(_) -> bad_request("repo id must be an integer")
  }
}

fn event_json(event: osint.Event) -> json.Json {
  json.object([
    #("id", json.int(event.id)),
    #("repo_id", json.int(event.repo_id)),
    #("sha", json.string(event.sha)),
    #("summary", json.string(event.summary)),
    #("verdict", json.string(event.verdict)),
    #("created_at", json.string(event.created_at)),
  ])
}

fn osint_status(ctx: Context) -> Response {
  let status = watcher.status(ctx.watcher)
  json_ok(
    json.object([
      #("polls", json.int(status.polls)),
      #("watching", json.int(status.watching)),
    ]),
  )
}

// -- Campaigns + devices -------------------------------------------------------

fn list_campaigns(request: Request, ctx: Context) -> Response {
  case param(wisp.get_query(request), "project") {
    Some(project_id) ->
      case int.parse(project_id) {
        Ok(id) ->
          case campaigns.list_campaigns(ctx.db, id) {
            Ok(rows) -> json_ok(json.array(rows, campaign.campaign_to_json))
            Error(_) -> wisp.internal_server_error()
          }
        Error(_) -> bad_request("project id must be an integer")
      }
    None -> bad_request("missing ?project= filter")
  }
}

fn create_campaign(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, campaign_input_decoder()) {
      Ok(input) -> {
        let count = list.length(input.targets)
        use <- bool.guard(
          count < 1 || count > campaigns.max_targets,
          bad_request(
            "campaign must have 1-"
            <> int.to_string(campaigns.max_targets)
            <> " targets",
          ),
        )
        case
          campaigns.create_campaign(
            ctx.db,
            input.project_id,
            input.name,
            input.objective,
          )
        {
          Ok(created) -> {
            list.each(input.targets, fn(target) {
              let _ = campaigns.add_target(ctx.db, created.id, None, target)
            })
            let _ =
              approvals.audit_record(
                ctx.db,
                "operator",
                "campaign.create",
                input.name,
                int.to_string(count) <> " targets",
              )
            json_created(campaign.campaign_to_json(created))
          }
          Error(_) -> wisp.internal_server_error()
        }
      }
      Error(_) ->
        bad_request("expected {project_id, name, objective?, targets?}")
    }
  })
}

fn list_campaign_targets(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("campaign id must be an integer")
    Ok(campaign_id) ->
      case campaigns.list_targets(ctx.db, campaign_id) {
        Ok(rows) -> json_ok(json.array(rows, campaign.target_to_json))
        Error(_) -> wisp.internal_server_error()
      }
  }
}

fn launch_campaign(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Error(_) -> bad_request("campaign id must be an integer")
    Ok(campaign_id) ->
      case campaigns.launch(ctx.db, campaign_id) {
        Error(campaigns.NotLaunchable) ->
          wisp.response(409)
          |> wisp.json_body(
            "{\"ok\":false,\"error\":\"campaign must exist, be unlaunched, and have 1-10 targets\"}",
          )
        Error(campaigns.LaunchStoreError(_)) -> wisp.internal_server_error()
        Ok(created) -> {
          list.each(created, fn(task) {
            orchestrator.send_enqueue(ctx.orchestrator, task.id)
          })
          let _ =
            approvals.audit_record(
              ctx.db,
              "operator",
              "campaign.launch",
              id,
              int.to_string(list.length(created)) <> " tasks queued",
            )
          json_ok(
            json.object([
              #("ok", json.bool(True)),
              #("queued", json.int(list.length(created))),
              #("tasks", json.array(created, task_model.to_json)),
            ]),
          )
        }
      }
  }
}

fn list_devices(ctx: Context) -> Response {
  case campaigns.list_devices(ctx.db) {
    Ok(rows) -> json_ok(json.array(rows, campaign.device_to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn create_device(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, device_input_decoder()) {
      Ok(input) ->
        case
          campaigns.create_device(
            ctx.db,
            input.project_id,
            input.platform,
            input.serial,
            input.label,
          )
        {
          Ok(created) -> json_created(campaign.device_to_json(created))
          Error(_) ->
            wisp.response(409)
            |> wisp.json_body(
              "{\"ok\":false,\"error\":\"device already registered or invalid\"}",
            )
        }
      Error(_) ->
        bad_request("expected {platform, serial, project_id?, label?}")
    }
  })
}

// -- Orchestrator + tasks -----------------------------------------------------

fn orchestrator_status(ctx: Context) -> Response {
  let snapshot = orchestrator.snapshot(ctx.orchestrator)
  json_ok(
    json.object([
      #("runs", json.int(snapshot.runs)),
      #("completed", json.int(snapshot.completed)),
      #("failed", json.int(snapshot.failed)),
      #("pending", json.int(snapshot.pending)),
      #("busy", json.bool(snapshot.busy)),
    ]),
  )
}

fn list_tasks(ctx: Context) -> Response {
  case tasks.list_tasks(ctx.db) {
    Ok(rows) -> json_ok(json.array(rows, task_model.to_json))
    Error(_) -> wisp.internal_server_error()
  }
}

fn create_task(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, task_input_decoder()) {
      Ok(input) -> {
        use <- bool.guard(
          string.byte_size(input.prompt) > llm.max_user_bytes,
          bad_request("task prompt exceeds the 8192-byte limit"),
        )
        case
          tasks.create_task(ctx.db, input.project_id, input.kind, input.prompt)
        {
          Ok(record) -> {
            // The orchestrator persists status/result rows as it executes.
            orchestrator.send_enqueue(ctx.orchestrator, record.id)
            json_created(task_model.to_json(record))
          }
          Error(_) -> wisp.internal_server_error()
        }
      }
      Error(_) -> bad_request("expected {prompt, project_id?, kind?}")
    }
  })
}

// -- Agent + chat -----------------------------------------------------------

fn agent_settings(ctx: Context) -> Response {
  case model_settings.list_public(ctx.db) {
    Ok(rows) ->
      json_ok(
        json.array(rows, fn(row) {
          json.object([
            #("provider", json.string(row.0)),
            #("endpoint", json.string(row.1)),
            #("model", json.string(row.2)),
            #("api_key_set", json.bool(row.3)),
          ])
        }),
      )
    Error(_) -> wisp.internal_server_error()
  }
}

fn save_agent_settings(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, model_settings_input_decoder()) {
      Ok(input) ->
        case
          input.provider,
          model_settings.endpoint_origin(
            input.provider,
            option.unwrap(input.endpoint, ""),
          ),
          model_settings.valid_key(input.api_key)
        {
          "openai", Ok(_), True | "anthropic", Ok(_), True ->
            case
              model_settings.save(
                ctx.db,
                input.provider,
                input.endpoint,
                input.model,
                input.api_key,
              )
            {
              Ok(Nil) -> {
                let _ =
                  approvals.audit_record(
                    ctx.db,
                    "operator",
                    "agent.settings",
                    input.provider,
                    "",
                  )
                ok_true()
              }
              Error(_) -> wisp.internal_server_error()
            }
          "openai", _, _ | "anthropic", _, _ ->
            bad_request("invalid model endpoint or API key format")
          _, _, _ -> bad_request("provider must be openai|anthropic")
        }
      Error(_) -> bad_request("expected {provider, model, endpoint?, api_key?}")
    }
  })
}

fn agent_tools() -> Response {
  json_ok(json.array(agent.default_tools(), agent.tool_to_json))
}

fn create_chat_session(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, session_input_decoder()) {
      Ok(input) ->
        case tasks.create_session(ctx.db, input.project_id, input.title) {
          Ok(id) ->
            json_created(
              json.object([#("id", json.int(id)), #("ok", json.bool(True))]),
            )
          Error(_) -> wisp.internal_server_error()
        }
      Error(_) -> bad_request("expected {title?, project_id?}")
    }
  })
}

fn chat_messages(id: String, ctx: Context) -> Response {
  case int.parse(id) {
    Ok(id) ->
      case tasks.list_messages(ctx.db, id) {
        Ok(rows) ->
          json_ok(
            json.array(rows, fn(message: tasks.ChatMessage) {
              json.object([
                #("id", json.int(message.id)),
                #("session_id", json.int(message.session_id)),
                #("role", json.string(message.role)),
                #("content", json.string(message.content)),
                #("created_at", json.string(message.created_at)),
              ])
            }),
          )
        Error(_) -> wisp.internal_server_error()
      }
    Error(_) -> bad_request("session id must be an integer")
  }
}

fn append_chat_message(id: String, request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, chat_message_input_decoder()) {
      Ok(content) -> {
        use <- bool.guard(
          string.byte_size(content) > llm.max_user_bytes,
          bad_request("chat message exceeds the 8192-byte limit"),
        )
        case int.parse(id) {
          Ok(id) ->
            case tasks.add_message(ctx.db, id, "user", content) {
              Ok(message) -> {
                let before = result.unwrap(llm_usage.latest_id(ctx.db), 0)
                let reply = runtime.respond(ctx.db, message)
                let _ = tasks.add_message(ctx.db, id, "assistant", reply)
                // The meter for this turn: the provider call it made, if
                // any (local commands such as /help make none).
                let usage = case llm_usage.since(ctx.db, before, "chat") {
                  Ok(rows) ->
                    case list.last(rows) {
                      Ok(row) -> llm_usage.row_to_json(row)
                      Error(_) -> json.null()
                    }
                  Error(_) -> json.null()
                }
                wisp.json_response(
                  json.to_string(
                    json.object([
                      #("ok", json.bool(True)),
                      #("reply", json.string(reply)),
                      #("usage", usage),
                      #("meter", agent_meter_json(ctx)),
                    ]),
                  ),
                  201,
                )
              }
              Error(_) -> wisp.internal_server_error()
            }
          Error(_) -> bad_request("session id must be an integer")
        }
      }
      Error(_) -> bad_request("expected {content}")
    }
  })
}

/// The console's meter (after Freehand's status line): provider calls
/// against the budget, and tokens with their cached share. No cost.
fn agent_usage(ctx: Context) -> Response {
  case
    llm_usage.totals(ctx.db, 3600),
    llm_usage.totals(ctx.db, 86_400),
    llm_usage.totals(ctx.db, 0),
    llm_usage.recent(ctx.db, 20)
  {
    Ok(hour), Ok(day), Ok(all), Ok(recent) ->
      json_ok(
        json.object([
          #("meter", agent_meter_json(ctx)),
          #("last_hour", llm_usage.totals_to_json(hour)),
          #("last_day", llm_usage.totals_to_json(day)),
          #("all_time", llm_usage.totals_to_json(all)),
          #("recent", json.array(recent, llm_usage.row_to_json)),
          #(
            "note",
            json.string(
              "Token counts are as the provider reported them; input includes cached tokens. Sentinel shows no cost estimate.",
            ),
          ),
        ]),
      )
    _, _, _, _ -> wisp.internal_server_error()
  }
}

fn agent_meter_json(ctx: Context) -> json.Json {
  let #(minute, day) = result.unwrap(llm_usage.budget_used(ctx.db), #(0, 0))
  json.object([
    #("calls_this_minute", json.int(minute)),
    #("calls_per_minute", json.int(model_settings.calls_per_minute)),
    #("calls_today", json.int(day)),
    #("calls_per_day", json.int(model_settings.calls_per_day)),
    #("max_output_tokens", json.int(llm.max_output_tokens)),
  ])
}

/// Headers on every response. The console uses inline script and styles,
/// so the policy allows those, but it still confines connections, images
/// and forms to this origin (blocking exfiltration from injected script)
/// and refuses framing.
fn security_headers(handler: fn() -> Response) -> Response {
  handler()
  |> response.set_header(
    "content-security-policy",
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  )
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_header("x-frame-options", "DENY")
  |> response.set_header("referrer-policy", "no-referrer")
  |> response.set_header("cache-control", "no-store")
}

// -- Helpers -------------------------------------------------------------------

fn param(pairs: List(#(String, String)), key: String) -> Option(String) {
  case list.find(pairs, fn(pair) { pair.0 == key }) {
    Ok(#(_, value)) -> Some(value)
    Error(_) -> None
  }
}

fn bad_request(detail: String) -> Response {
  wisp.bad_request(detail)
}

fn ok_true() -> Response {
  wisp.json_response("{\"ok\":true}", 200)
}

fn json_ok(payload: json.Json) -> Response {
  wisp.json_response(json.to_string(payload), 200)
}

fn json_created(payload: json.Json) -> Response {
  wisp.json_response(json.to_string(payload), 201)
}

fn raw_error(error: raw.ParseError) -> String {
  case error {
    raw.EmptyInput -> "empty input"
    raw.BadRequestLine(line) -> "bad request line: " <> line
    raw.MissingHostHeader -> "missing Host header"
    raw.UnsupportedTarget(target) -> "unsupported target: " <> target
    raw.UnknownMethod(method) -> "unknown method: " <> method
    raw.MalformedHeader(line) -> "malformed header: " <> line
  }
}

// -- Console landing page ------------------------------------------------------

/// The console route serves a small, accessible landing page while the
/// full UI waits for phase 2: semantic landmarks, one h1, real table
/// headers, visible keyboard focus, a contrast-checked palette and a
/// reduced-motion-safe stylesheet (there are no animations to suppress).
fn console_html(_config: Config) -> String {
  // The console is a static single-page operator UI. Reading it at request
  // time keeps local development iteration simple; the fallback preserves an
  // accessible open probe page if the file is missing from a release layout.
  // The application's priv directory works from any working directory;
  // the relative path is the fallback for `gleam run` in the repo.
  let path = case wisp.priv_directory("gleam_sentinel") {
    Ok(priv) -> priv <> "/static/console.html"
    Error(_) -> "priv/static/console.html"
  }
  case simplifile.read(path) {
    Ok(html) -> html
    Error(_) ->
      "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sentinel Console</title></head><body><main><h1>Sentinel Console</h1><p>Console asset missing. Open probes: <a href=\"/api/health\">health</a>, <a href=\"/api/version\">version</a>, <a href=\"/api/help\">help</a>.</p><p>Authorized targets only.</p></main></body></html>"
  }
}
