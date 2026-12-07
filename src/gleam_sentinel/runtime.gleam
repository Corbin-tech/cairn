//// Project workspace runtime (phase 7 core).
////
//// Commands execute through `/bin/sh` with the process working directory set
//// to the project workspace by the Erlang port runner. The directory is never
//// interpolated into the command line, and every caller enters through the
//// approval-gated tool execution layer in `web/tools.gleam`.
////
//// The child gets a minimal environment (`sentinel_exec_ffi:command_env/1`):
//// core variables and proxy settings only, never tokens or API keys. On
//// timeout the whole process tree is killed, and output is capped at
//// `max_output_bytes`. This is still not a sandbox.

import gleam/bit_array
import gleam/int
import gleam/result
import gleam/string
import simplifile

pub type ExecResult {
  ExecResult(exit_code: Int, output: String, workspace: String)
}

/// Constructor names match the atoms `sentinel_exec_ffi` returns.
pub type ExecError {
  InvalidWorkspace
  ShellMissing
  /// The deadline passed; the process tree was killed. Carries whatever
  /// output arrived before then.
  TimedOut(output: String)
  OutputNotUtf8
  WorkspaceUnavailable
}

/// Most output kept from one command; the rest is drained and dropped.
pub const max_output_bytes = 262_144

@external(erlang, "sentinel_exec_ffi", "exec_in")
fn exec_in(
  command: String,
  directory: String,
  timeout_ms: Int,
  max_bytes: Int,
) -> Result(#(Int, BitArray), ExecError)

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
  case exec_in(command, workspace, timeout_ms, max_output_bytes) {
    Ok(#(exit_code, output_bits)) ->
      case bit_array.to_string(output_bits) {
        Ok(output) -> Ok(ExecResult(exit_code:, output:, workspace:))
        Error(_) -> Error(OutputNotUtf8)
      }
    Error(error) -> Error(error)
  }
}

pub fn describe_error(error: ExecError) -> String {
  case error {
    InvalidWorkspace -> "invalid workspace"
    ShellMissing -> "/bin/sh is not available"
    TimedOut("") -> "command timed out; its process tree was stopped"
    TimedOut(output) ->
      "command timed out; its process tree was stopped. Output before the timeout:\n"
      <> output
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
