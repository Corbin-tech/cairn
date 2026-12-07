//// Approval-gated tool execution shared by the web API, orchestrator and
//// agent runtime.
////
//// The invariant is simple: a row in `tool_runs` moves out of `pending`
//// only after its approval row has been irreversibly approved. Denied or
//// undecided approvals never execute.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam_sentinel/config.{type Config}
import gleam_sentinel/evidence
import gleam_sentinel/model/approval
import gleam_sentinel/model/finding
import gleam_sentinel/runtime
import gleam_sentinel/store/approvals
import gleam_sentinel/store/findings
import gleam_sentinel/store/pocs
import gleam_sentinel/store/sql
import gleam_sentinel/store/tool_runs
import simplifile
import sqlight

pub type ToolError {
  ApprovalMissing
  StoreFailed
  MissingProject
  UnsupportedTool(name: String)
  BadInput
  ExecutionFailed(reason: String)
}

pub type ExecutionSummary {
  ExecutionSummary(
    run: tool_runs.ToolRun,
    executed: Bool,
    output: Option(String),
  )
}

/// Timeout for a command request that does not name one.
pub const default_command_timeout_s = 60

/// The timeout a request asked for, kept between one second and the
/// configured ceiling.
pub fn command_timeout_s(requested: Int, ceiling_ms: Int) -> Int {
  int.clamp(requested, 1, int.max(1, ceiling_ms / 1000))
}

/// Raise an approval and bind a command execution to it. The approval mode
/// is resolved by the caller from server-side session/default policy. The
/// timeout is part of what the approver sees and approves.
pub fn request_run_command(
  connection: sqlight.Connection,
  project_id: Int,
  command: String,
  reason: String,
  timeout_s: Int,
  mode: approval.Mode,
) -> Result(#(approval.Approval, tool_runs.ToolRun), sqlight.Error) {
  let shown_reason =
    string.trim(reason <> " [timeout " <> int.to_string(timeout_s) <> "s]")
  use approval_row <- result.try(approvals.create_preparing(
    connection,
    Some(project_id),
    command,
    shown_reason,
    mode,
  ))
  let input =
    json.to_string(
      json.object([
        #("command", json.string(command)),
        #("timeout_s", json.int(timeout_s)),
      ]),
    )
  use run <- result.try(tool_runs.create(
    connection,
    approval_row.id,
    Some(project_id),
    "run_command",
    input,
  ))
  use ready <- result.try(approvals.mark_ready(connection, approval_row.id))
  Ok(#(ready, run))
}

/// Raise an approval-bound nuclei template execution. The template path is
/// resolved from the catalog at execution time, not trusted from input.
pub fn request_nuclei_run(
  connection: sqlight.Connection,
  project_id: Int,
  poc_id: Int,
  target: String,
  reason: String,
  mode: approval.Mode,
) -> Result(#(approval.Approval, tool_runs.ToolRun), sqlight.Error) {
  use template <- result.try(case pocs.get(connection, poc_id) {
    Ok(Some(template)) -> Ok(template)
    _ -> Error(sql.unexpected("nuclei template is not catalogued"))
  })
  use template_bits <- result.try(case simplifile.read_bits(template.path) {
    Ok(bits) -> Ok(bits)
    Error(_) -> Error(sql.unexpected("nuclei template file is unreadable"))
  })
  let digest = evidence.digest_hex(template_bits)
  let command =
    "nuclei template #" <> int.to_string(poc_id) <> " against " <> target
  let input =
    json.to_string(
      json.object([
        #("poc_id", json.int(poc_id)),
        #("target", json.string(target)),
        #("template_sha256", json.string(digest)),
        #(
          "template_base64",
          json.string(bit_array.base64_encode(template_bits, True)),
        ),
      ]),
    )
  use approval_row <- result.try(approvals.create_preparing(
    connection,
    Some(project_id),
    command,
    reason,
    mode,
  ))
  use run <- result.try(tool_runs.create(
    connection,
    approval_row.id,
    Some(project_id),
    "run_nuclei",
    input,
  ))
  use ready <- result.try(approvals.mark_ready(connection, approval_row.id))
  Ok(#(ready, run))
}

/// Execute all pending rows attached to an approved approval. Rows are
/// completed once; duplicate decisions or retries see no pending rows.
pub fn execute_approved(
  connection: sqlight.Connection,
  config: Config,
  approval_id: Int,
) -> List(ExecutionSummary) {
  case tool_runs.claim_for_approval(connection, approval_id) {
    Ok(claimed) ->
      list.map(claimed, fn(run) {
        case execute_run(connection, config, run) {
          Ok(output) -> {
            let _ = tool_runs.complete(connection, run.id, "completed", output)
            ExecutionSummary(run:, executed: True, output: Some(output))
          }
          Error(reason) -> {
            let text = describe_error(reason)
            let _ = tool_runs.complete(connection, run.id, "failed", text)
            ExecutionSummary(run:, executed: False, output: Some(text))
          }
        }
      })
    Error(_) -> []
  }
}

fn execute_run(
  connection: sqlight.Connection,
  config: Config,
  run: tool_runs.ToolRun,
) -> Result(String, ToolError) {
  case run.tool {
    "run_command" -> execute_command_run(config, run)
    "run_nuclei" -> execute_nuclei_run(connection, config, run)
    other -> Error(UnsupportedTool(other))
  }
}

fn execute_command_run(
  config: Config,
  run: tool_runs.ToolRun,
) -> Result(String, ToolError) {
  use project_id <- result.try(case run.project_id {
    Some(id) -> Ok(id)
    None -> Error(MissingProject)
  })
  use #(command, timeout_s) <- result.try(decode_command(run.input_json))
  // The approved timeout, re-clamped in case the ceiling was lowered since.
  let timeout_ms =
    command_timeout_s(timeout_s, config.command_timeout_ms) * 1000
  case
    runtime.run_command_in(config.data_dir, project_id, command, timeout_ms)
  {
    Ok(result) -> {
      let text =
        "workspace: "
        <> result.workspace
        <> "\nsandbox: "
        <> result.sandbox
        <> "\nexit: "
        <> int.to_string(result.exit_code)
        <> "\n"
        <> result.output
      case result.exit_code {
        0 -> Ok(text)
        _ -> Error(ExecutionFailed(text))
      }
    }
    Error(error) -> Error(ExecutionFailed(runtime.describe_error(error)))
  }
}

fn execute_nuclei_run(
  connection: sqlight.Connection,
  config: Config,
  run: tool_runs.ToolRun,
) -> Result(String, ToolError) {
  use project_id <- result.try(case run.project_id {
    Some(id) -> Ok(id)
    None -> Error(MissingProject)
  })
  use input <- result.try(decode_nuclei_input(run.input_json))
  use template_bits <- result.try(approved_template_bits(input))
  let template_file = "approved-template-" <> input.template_sha256 <> ".yaml"
  let workspace =
    config.data_dir <> "/workspaces/p" <> int.to_string(project_id)
  let template_path = workspace <> "/" <> template_file
  use Nil <- result.try(case simplifile.create_directory_all(workspace) {
    Ok(_) -> Ok(Nil)
    Error(_) -> Error(ExecutionFailed("could not create project workspace"))
  })
  use Nil <- result.try(
    case simplifile.write_bits(template_path, template_bits) {
      Ok(_) -> Ok(Nil)
      Error(_) -> Error(ExecutionFailed("could not stage approved template"))
    },
  )
  let command =
    "nuclei -t "
    <> runtime.shell_quote(template_file)
    <> " -u "
    <> runtime.shell_quote(input.target)
    <> " -jsonl -silent"
  let timeout_ms = int.min(config.command_timeout_ms, 600_000)
  case
    runtime.run_command_in(config.data_dir, project_id, command, timeout_ms)
  {
    Error(error) -> Error(ExecutionFailed(runtime.describe_error(error)))
    Ok(result) -> {
      let findings_created =
        parse_nuclei_findings(connection, project_id, result.output)
      let text =
        "workspace: "
        <> result.workspace
        <> "\nsandbox: "
        <> result.sandbox
        <> "\nexit: "
        <> int.to_string(result.exit_code)
        <> "\nfindings_created: "
        <> int.to_string(findings_created)
        <> "\n"
        <> result.output
      case result.exit_code {
        0 -> Ok(text)
        _ -> Error(ExecutionFailed(text))
      }
    }
  }
}

type NucleiInput {
  NucleiInput(
    poc_id: Int,
    target: String,
    template_sha256: String,
    template_base64: String,
  )
}

fn decode_nuclei_input(input_json: String) -> Result(NucleiInput, ToolError) {
  case json.parse(from: input_json, using: nuclei_input_decoder()) {
    Ok(input) -> Ok(input)
    Error(_) -> Error(BadInput)
  }
}

fn nuclei_input_decoder() -> decode.Decoder(NucleiInput) {
  use poc_id <- decode.field("poc_id", decode.int)
  use target <- decode.field("target", decode.string)
  use template_sha256 <- decode.optional_field(
    "template_sha256",
    "",
    decode.string,
  )
  use template_base64 <- decode.optional_field(
    "template_base64",
    "",
    decode.string,
  )
  decode.success(NucleiInput(
    poc_id:,
    target:,
    template_sha256:,
    template_base64:,
  ))
}

type NucleiResultLine {
  NucleiResultLine(host: String, name: String, severity: String)
}

fn parse_nuclei_findings(
  connection: sqlight.Connection,
  project_id: Int,
  output: String,
) -> Int {
  output
  |> string.split("\n")
  |> list.fold(0, fn(count, line) {
    case parse_nuclei_line(string.trim(line)) {
      Ok(result_line) -> {
        let severity = case finding.severity_from_string(result_line.severity) {
          Ok(severity) -> severity
          Error(_) -> finding.Info
        }
        let evidence =
          json.to_string(
            json.object([
              #("source", json.string("nuclei")),
              #("host", json.string(result_line.host)),
            ]),
          )
        case
          findings.create(
            connection,
            project_id,
            None,
            result_line.name,
            severity,
            None,
            evidence,
          )
        {
          Ok(_) -> count + 1
          Error(_) -> count
        }
      }
      Error(_) -> count
    }
  })
}

fn parse_nuclei_line(line: String) -> Result(NucleiResultLine, Nil) {
  case line {
    "" -> Error(Nil)
    _ ->
      json.parse(from: line, using: nuclei_line_decoder())
      |> result.replace_error(Nil)
  }
}

fn nuclei_line_decoder() -> decode.Decoder(NucleiResultLine) {
  use host <- decode.optional_field("host", "", decode.string)
  use info <- decode.field("info", nuclei_info_decoder())
  decode.success(NucleiResultLine(host:, name: info.0, severity: info.1))
}

fn nuclei_info_decoder() -> decode.Decoder(#(String, String)) {
  use name <- decode.field("name", decode.string)
  use severity <- decode.optional_field("severity", "info", decode.string)
  decode.success(#(name, severity))
}

fn decode_command(input_json: String) -> Result(#(String, Int), ToolError) {
  case json.parse(from: input_json, using: command_decoder()) {
    Ok(parsed) -> Ok(parsed)
    Error(_) -> Error(BadInput)
  }
}

/// Runs requested before timeouts were recorded ran with a 10s limit;
/// they keep it.
fn command_decoder() -> decode.Decoder(#(String, Int)) {
  use command <- decode.field("command", decode.string)
  use timeout_s <- decode.optional_field("timeout_s", 10, decode.int)
  decode.success(#(command, timeout_s))
}

fn approved_template_bits(input: NucleiInput) -> Result(BitArray, ToolError) {
  case input.template_sha256, input.template_base64 {
    "", _ -> Error(ExecutionFailed("approved template digest missing"))
    _, "" -> Error(ExecutionFailed("approved template content missing"))
    _, _ ->
      case bit_array.base64_decode(input.template_base64) {
        Error(_) ->
          Error(ExecutionFailed("approved template content is invalid"))
        Ok(bits) ->
          case evidence.digest_hex(bits) == input.template_sha256 {
            True -> Ok(bits)
            False ->
              Error(ExecutionFailed(
                "approved template content does not match its digest",
              ))
          }
      }
  }
}

fn describe_error(error: ToolError) -> String {
  case error {
    ApprovalMissing -> "approval missing"
    StoreFailed -> "tool run store failed"
    MissingProject -> "tool run has no project"
    UnsupportedTool(name) -> "unsupported tool: " <> name
    BadInput -> "tool input JSON is invalid"
    ExecutionFailed(reason) -> reason
  }
}

pub fn summary_json(summary: ExecutionSummary) -> json.Json {
  json.object([
    #("tool", json.string(summary.run.tool)),
    #("run_id", json.int(summary.run.id)),
    #("executed", json.bool(summary.executed)),
    #("output", json.nullable(summary.output, json.string)),
  ])
}
