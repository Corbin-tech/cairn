//// Project workspace runtime (phase 7 core).
////
//// Commands execute through `/bin/sh` with the process working directory set
//// to the project workspace by the Erlang port runner. The directory is never
//// interpolated into the command line, and every caller enters through the
//// approval-gated tool execution layer in `web/tools.gleam`.

import gleam/bit_array
import gleam/int
import gleam/result
import gleam/string
import simplifile

pub type ExecResult {
  ExecResult(exit_code: Int, output: String, workspace: String)
}

pub type ExecError {
  InvalidWorkspace
  Timeout
  OutputNotUtf8
  WorkspaceUnavailable
}

@external(erlang, "sentinel_exec_ffi", "exec_in")
fn exec_in(
  command: String,
  directory: String,
  timeout_ms: Int,
) -> Result(#(Int, BitArray), Nil)

pub fn workspace_path(data_dir: String, project_id: Int) -> String {
  data_dir <> "/workspaces/p" <> int.to_string(project_id)
}

pub fn ensure_workspace(
  data_dir: String,
  project_id: Int,
) -> Result(String, ExecError) {
  let path = workspace_path(data_dir, project_id)
  case simplifile.create_directory_all(path) {
    Ok(_) -> Ok(path)
    Error(_) -> Error(WorkspaceUnavailable)
  }
}

/// Run a command inside an existing project workspace. The workspace path is
/// intentionally derived from the numeric project id, so callers cannot use
/// `../` or shell metacharacters to choose another directory.
pub fn run_command_in(
  data_dir: String,
  project_id: Int,
  command: String,
  timeout_ms: Int,
) -> Result(ExecResult, ExecError) {
  use workspace <- result.try(ensure_workspace(data_dir, project_id))
  case exec_in(command, workspace, timeout_ms) {
    Ok(#(exit_code, output_bits)) ->
      case bit_array.to_string(output_bits) {
        Ok(output) -> Ok(ExecResult(exit_code:, output:, workspace:))
        Error(_) -> Error(OutputNotUtf8)
      }
    Error(_) -> Error(Timeout)
  }
}

pub fn describe_error(error: ExecError) -> String {
  case error {
    InvalidWorkspace -> "invalid workspace"
    Timeout -> "command timed out"
    OutputNotUtf8 -> "command output was not valid UTF-8"
    WorkspaceUnavailable -> "workspace could not be created"
  }
}

/// POSIX shell single-quote escaping for the rare cases where an argument
/// must be composed into a command line (external binaries that do not have
/// an argv port wrapper). Prefer argv-style execution where available.
pub fn shell_quote(value: String) -> String {
  "'" <> string.replace(value, "'", "'\\''") <> "'"
}

/// A display-safe one-line preview for audit rows.
pub fn audit_preview(command: String) -> String {
  command
  |> string.replace("\n", " ")
  |> string.slice(0, 160)
}
