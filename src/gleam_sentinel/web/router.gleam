//// The JSON API and console placeholder.
////
//// Route layout mirrors the reference system's feature set so the eventual
//// web UI (phase 2) maps 1:1 onto it. All handlers take the shared
//// `Context`; state-changing actions write audit rows (approvals do so
//// in `store/approvals.decide`).

import gleam/bit_array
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
import gleam_sentinel/agent
import gleam_sentinel/config.{type Config}
import gleam_sentinel/evidence
import gleam_sentinel/fuzz
import gleam_sentinel/http/raw
import gleam_sentinel/mitm
import gleam_sentinel/model/approval
import gleam_sentinel/model/asset
import gleam_sentinel/model/finding
import gleam_sentinel/model/flow
import gleam_sentinel/model/poc
import gleam_sentinel/model/project
import gleam_sentinel/model/task as task_model
import gleam_sentinel/orchestrator
import gleam_sentinel/osint/watcher
import gleam_sentinel/report
import gleam_sentinel/store/approvals
import gleam_sentinel/store/assets
import gleam_sentinel/store/evidence as evidence_store
import gleam_sentinel/store/findings
import gleam_sentinel/store/flows
import gleam_sentinel/store/osint
import gleam_sentinel/store/pocs
import gleam_sentinel/store/projects
import gleam_sentinel/store/tasks
import gleam_sentinel/version
import gleam_sentinel/web/auth
import gleam_sentinel/web/context.{type Context}
import gleam_sentinel/web/inputs.{
  approval_input_decoder, asset_input_decoder, chat_message_input_decoder,
  decision_input_decoder, evidence_input_decoder, feed_input_decoder,
  finding_input_decoder, fuzz_input_decoder, osint_repo_input_decoder,
  project_input_decoder, session_input_decoder, session_mode_input_decoder,
  status_input_decoder, task_input_decoder,
}
import sqlight
import wisp.{type Request, type Response}

pub fn handle(request: Request, ctx: Context) -> Response {
  use <- wisp.log_request(request)
  use <- wisp.rescue_crashes
  let segments = request.path_segments(request)
  // Bearer-token gate: every route except the open probes requires the
  // token, so a stray local process cannot drive approvals, deletions
  // or the fuzz sender.
  case auth.is_open_route(segments) || auth.authorised(request, ctx.api_token) {
    True ->
      case request.method, segments {
        // -- Meta --------------------------------------------------------
        http.Get, [] -> console_page(ctx.config)
        http.Get, ["api", "health"] -> health()
        http.Get, ["api", "version"] -> json_ok(version_payload())
        http.Get, ["api", "console"] -> console_page(ctx.config)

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

        // -- POC library -----------------------------------------------
        http.Get, ["api", "pocs"] -> list_pocs(request, ctx)
        http.Get, ["api", "poc-feeds"] -> list_poc_feeds(ctx)
        http.Post, ["api", "poc-feeds"] -> create_poc_feed(request, ctx)

        // -- WebFuzz + flows + MITM ---------------------------------------
        http.Post, ["api", "fuzz", "send"] -> fuzz_send(request, ctx)
        http.Get, ["api", "flows"] -> list_flows(request, ctx)
        http.Get, ["api", "mitm"] -> json_ok(mitm.status_json())

        // -- OSINT --------------------------------------------------------
        http.Get, ["api", "osint", "repos"] -> list_osint_repos(ctx)
        http.Post, ["api", "osint", "repos"] -> add_osint_repo(request, ctx)
        http.Get, ["api", "osint", "repos", id, "events"] ->
          osint_events(id, ctx)
        http.Get, ["api", "osint", "status"] -> osint_status(ctx)

        // -- Orchestrator + tasks ---------------------------------------
        http.Get, ["api", "orchestrator"] -> orchestrator_status(ctx)
        http.Get, ["api", "tasks"] -> list_tasks(ctx)
        http.Post, ["api", "tasks"] -> create_task(request, ctx)

        // -- Agent + chat sessions ---------------------------------------
        http.Get, ["api", "agent", "tools"] -> agent_tools()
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
      case projects.delete(ctx.db, id) {
        Ok(Nil) -> {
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
    Ok(_), Ok(eid) ->
      case evidence_store.get(ctx.db, eid) {
        Error(_) -> wisp.internal_server_error()
        Ok(None) -> wisp.not_found()
        Ok(Some(record)) -> {
          let path = evidence.stored_path(ctx.config.data_dir, record)
          // The stored prefix is the content digest, so serving is
          // integrity-checked by construction; content type comes from
          // the catalog row, not the request.
          wisp.response(200)
          |> response.set_header("content-type", record.content_type)
          |> wisp.set_body(wisp.File(path: path, offset: 0, limit: option.None))
        }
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
              Ok(updated) ->
                json_ok(
                  json.object([
                    #("ok", json.bool(True)),
                    #("approval", approval.to_json(updated)),
                  ]),
                )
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

// -- WebFuzz + flows ---------------------------------------------------------

fn fuzz_send(request: Request, ctx: Context) -> Response {
  wisp.require_json(request, fn(body: Dynamic) {
    case decode.run(body, fuzz_input_decoder()) {
      Ok(input) ->
        case fuzz.send(ctx.db, input.project_id, input.raw, input.tls) {
          Ok(exchange) -> json_created(flow.to_json(exchange))
          Error(fuzz.ParseError(error)) ->
            bad_request("raw request parse failed: " <> raw_error(error))
          Error(fuzz.Backend(_)) ->
            wisp.response(502)
            |> wisp.json_body(
              "{\"ok\":false,\"error\":\"send failed (host unreachable?)\"}",
            )
        }
      Error(_) -> bad_request("expected {raw, tls?, project_id?}")
    }
  })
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

// -- Orchestrator + tasks -----------------------------------------------------

fn orchestrator_status(ctx: Context) -> Response {
  let snapshot = orchestrator.snapshot(ctx.orchestrator)
  json_ok(
    json.object([
      #("runs", json.int(snapshot.runs)),
      #("completed", json.int(snapshot.completed)),
      #("failed", json.int(snapshot.failed)),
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
      Ok(input) ->
        case
          tasks.create_task(ctx.db, input.project_id, input.kind, input.prompt)
        {
          Ok(record) -> {
            // The orchestrator's stub run exercises the lifecycle wiring;
            // the agent runtime takes over in phase 6.
            orchestrator.send_enqueue(ctx.orchestrator, input.prompt)
            json_created(task_model.to_json(record))
          }
          Error(_) -> wisp.internal_server_error()
        }
      Error(_) -> bad_request("expected {prompt, project_id?, kind?}")
    }
  })
}

// -- Agent + chat -----------------------------------------------------------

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
      Ok(content) ->
        case int.parse(id) {
          Ok(id) ->
            case tasks.add_message(ctx.db, id, "user", content) {
              Ok(_) -> {
                // Until the runtime is wired (phase 6) the assistant
                // reply is an explicit stub, never a fabricated answer.
                let _ =
                  tasks.add_message(
                    ctx.db,
                    id,
                    "assistant",
                    "agent runtime pending (phase "
                      <> "6"
                      <> "); message recorded",
                  )
                wisp.json_response("{\"ok\":true,\"agent\":\"stub\"}", 201)
              }
              Error(_) -> wisp.internal_server_error()
            }
          Error(_) -> bad_request("session id must be an integer")
        }
      Error(_) -> bad_request("expected {content}")
    }
  })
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
fn console_html(config: Config) -> String {
  let mode = approval.mode_to_string(config.default_approval_mode)
  let console_url =
    "http://" <> config.host <> ":" <> int.to_string(config.port)
  "<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
  <meta name=\"description\" content=\"Gleam Sentinel - authorized-penetration-testing agent console. JSON API live; the full web UI lands in phase 2.\">
  <title>Sentinel Console</title>
  <style>
    :root {
      --ink: #1f2933;
      --muted: #52606d;
      --accent: #0b5cad;
      --surface: #ffffff;
      --surface-alt: #f5f7fa;
      --line: #d9e2ec;
    }
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, sans-serif;
      line-height: 1.6;
      color: var(--ink);
      background: var(--surface);
    }
    ::selection { background: #b3d4f5; }
    .skip-link {
      position: absolute;
      left: -9999px;
      top: 0;
      padding: 0.5rem 1rem;
      background: var(--surface);
      border: 2px solid var(--accent);
    }
    .skip-link:focus { left: 0.5rem; top: 0.5rem; z-index: 1; }
    a { color: var(--accent); }
    a:focus-visible {
      outline: 3px solid var(--accent);
      outline-offset: 2px;
      border-radius: 2px;
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.92em;
      background: var(--surface-alt);
      padding: 0.1em 0.35em;
      border-radius: 3px;
    }
    .site-header, main, .site-footer {
      max-width: 70ch;
      margin: 0 auto;
      padding-left: 1rem;
      padding-right: 1rem;
    }
    .site-header {
      display: flex;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 0.5rem 1rem;
      padding-top: 1rem;
      padding-bottom: 1rem;
      border-bottom: 1px solid var(--line);
    }
    .wordmark {
      margin: 0;
      font-size: 1.25rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .pill {
      margin: 0;
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--accent);
      background: #e8f1fb;
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 0.15rem 0.6rem;
    }
    h1 {
      font-size: 2rem;
      letter-spacing: -0.02em;
      margin: 2rem 0 0.5rem;
    }
    h2 { font-size: 1.25rem; margin: 2.5rem 0 0.5rem; }
    .lede {
      font-size: 1.1rem;
      color: var(--muted);
      max-width: 65ch;
      margin: 0 0 1rem;
    }
    nav ul { padding-left: 1.2rem; margin: 0.5rem 0; }
    li { margin: 0.25rem 0; }
    table { border-collapse: collapse; width: 100%; margin-top: 0.5rem; }
    caption { text-align: left; color: var(--muted); padding: 0.25rem 0; }
    th, td {
      border: 1px solid var(--line);
      padding: 0.45rem 0.8rem;
      text-align: left;
      vertical-align: top;
    }
    th[scope=\"row\"] { background: var(--surface-alt); font-weight: 600; }
    .site-footer {
      border-top: 1px solid var(--line);
      margin-top: 2rem;
      padding-top: 1rem;
      padding-bottom: 2.5rem;
      color: var(--muted);
      font-size: 0.95rem;
    }
    .notice {
      border: 1px solid var(--line);
      background: var(--surface-alt);
      border-radius: 6px;
      padding: 0.75rem 1rem;
      margin: 0;
    }
    @media (max-width: 40rem) {
      h1 { font-size: 1.6rem; }
    }
    @media (prefers-reduced-motion: reduce) {
      html { scroll-behavior: auto; }
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <a class=\"skip-link\" href=\"#main\">Skip to main content</a>
  <header class=\"site-header\">
    <p class=\"wordmark\">Sentinel</p>
    <p class=\"pill\">v" <> wisp.escape_html(version.version) <> " · " <> wisp.escape_html(
    version.phase,
  ) <> " · API ready</p>
  </header>
  <main id=\"main\">
    <h1>Sentinel console</h1>
    <p class=\"lede\">An authorized-penetration-testing agent console written in Gleam on the BEAM.
    The JSON API is live; the full web UI lands in phase 2 (see <code>docs/roadmap.md</code>).</p>
    <nav aria-label=\"Open endpoints\">
      <h2>Open probes</h2>
      <ul>
        <li><a href=\"/api/health\"><code>GET /api/health</code></a> — liveness</li>
        <li><a href=\"/api/version\"><code>GET /api/version</code></a> — version and phase</li>
        <li><a href=\"/api/console\"><code>GET /api/console</code></a> — this page</li>
      </ul>
      <p>Every other <code>/api</code> route requires
      <code>Authorization: Bearer &lt;token&gt;</code>.</p>
    </nav>
    <section aria-labelledby=\"runtime-heading\">
      <h2 id=\"runtime-heading\">Runtime</h2>
      <table>
        <caption>Current server configuration</caption>
        <tbody>
          <tr><th scope=\"row\">Console</th><td>" <> wisp.escape_html(
    console_url,
  ) <> "</td></tr>
          <tr><th scope=\"row\">Version</th><td>" <> wisp.escape_html(
    version.version,
  ) <> " (" <> wisp.escape_html(version.phase) <> ")</td></tr>
          <tr><th scope=\"row\">Database</th><td>" <> wisp.escape_html(
    config.db_path,
  ) <> "</td></tr>
          <tr><th scope=\"row\">Default approval mode</th><td>" <> wisp.escape_html(
    mode,
  ) <> "</td></tr>
        </tbody>
      </table>
    </section>
  </main>
  <footer class=\"site-footer\">
    <p class=\"notice\"><strong>Authorized targets only.</strong> Sentinel supports penetration
    testing of systems you have written authorization to test. Read
    <code>docs/security.md</code> before use; report vulnerabilities in Sentinel itself via
    <code>SECURITY.md</code>.</p>
  </footer>
</body>
</html>"
}
