//// Escape attempts against the OS sandbox around approved commands. They run
//// against whichever sandbox this machine has (Seatbelt on macOS, bubblewrap
//// on Linux); with none, a command must be refused rather than run.

import envoy
import gleam/list
import gleam/string
import gleam_sentinel/runtime
import gleam_sentinel/sandbox
import gleeunit/should
import simplifile

const data_dir = "data/test-sandbox"

const secret = "SANDBOX-SECRET-7f3a"

fn setup() -> Nil {
  let _ = simplifile.create_directory_all(data_dir <> "/workspaces/p2")
  let _ = simplifile.write(data_dir <> "/sentinel.token", secret)
  let _ = simplifile.write(data_dir <> "/workspaces/p2/loot.txt", secret)
  Nil
}

/// Run `command` in project 1's workspace; `None`-like skip when this
/// machine has no sandbox (after checking the run is refused).
fn run(command: String, check: fn(runtime.ExecResult) -> Nil) -> Nil {
  setup()
  case sandbox.backend() {
    Error(_) -> {
      let assert Error(runtime.SandboxUnavailable(_)) =
        runtime.run_command_in(data_dir, 1, command, 10_000)
      Nil
    }
    Ok(_) -> {
      let assert Ok(result) =
        runtime.run_command_in(data_dir, 1, command, 10_000)
      result.sandbox |> should.not_equal("none")
      check(result)
    }
  }
}

fn absolute(path: String) -> String {
  sandbox.realpath(path)
}

pub fn token_and_database_are_unreadable_test() {
  let token = absolute(data_dir <> "/sentinel.token")
  use result <- run(
    "cat ../../sentinel.token; cat '" <> token <> "'; ls ../.. ; true",
  )
  string.contains(result.output, secret) |> should.be_false
  string.contains(result.output, "sentinel.token\n") |> should.be_false
}

pub fn other_projects_are_unreadable_test() {
  use result <- run("cat ../p2/loot.txt; true")
  string.contains(result.output, secret) |> should.be_false
}

pub fn home_directory_is_unreadable_test() {
  case envoy.get("HOME") {
    Error(_) -> Nil
    Ok(home) -> {
      let real = absolute(home)
      use result <- run("ls '" <> real <> "' >/dev/null 2>&1; echo exit=$?")
      string.contains(result.output, "exit=0") |> should.be_false
    }
  }
}

pub fn links_and_child_processes_do_not_bypass_test() {
  use result <- run(
    "ln -s ../../sentinel.token soft 2>/dev/null; cat soft;"
    <> " ln ../../sentinel.token hard 2>/dev/null; cat hard;"
    <> " sh -c 'cat ../../sentinel.token'; python3 -c \"print(open('../../sentinel.token').read())\"; true",
  )
  string.contains(result.output, secret) |> should.be_false
}

pub fn writes_outside_the_workspace_fail_test() {
  use _ <- run(
    "echo x > ../../escape.txt; mkdir ../../escape-dir; mv ../../sentinel.token ../../moved; true",
  )
  simplifile.is_file(data_dir <> "/escape.txt") |> should.equal(Ok(False))
  simplifile.is_directory(data_dir <> "/escape-dir") |> should.equal(Ok(False))
  simplifile.is_file(data_dir <> "/sentinel.token") |> should.equal(Ok(True))
}

pub fn workspace_and_tools_still_work_test() {
  use result <- run(
    "echo ok > f && cat f && mkdir -p deep/er && echo deep > deep/er/g && cat deep/er/g && mktemp >/dev/null && echo tmp-ok && echo home=$HOME",
  )
  result.exit_code |> should.equal(0)
  string.contains(result.output, "ok\ndeep\ntmp-ok") |> should.be_true
  // Tools get a home inside the workspace, not the operator's.
  string.contains(result.output, "/workspaces/p1/.home") |> should.be_true
}

pub fn apple_events_cannot_drive_other_apps_test() {
  case sandbox.backend() {
    // Only meaningful on macOS: osascript talking to Finder runs code
    // outside the sandbox if Apple Events are allowed.
    Ok(sandbox.Seatbelt) -> {
      use result <- run(
        "osascript -e 'tell application \"Finder\" to get name' >/dev/null 2>&1; echo exit=$?; launchctl list >/dev/null 2>&1; true",
      )
      string.contains(result.output, "exit=0") |> should.be_false
    }
    _ -> Nil
  }
}

pub fn off_mode_runs_unsandboxed_and_says_so_test() {
  setup()
  envoy.set("SENTINEL_SANDBOX", "off")
  let outcome =
    runtime.run_command_in(data_dir, 1, "cat ../../sentinel.token", 5000)
  envoy.unset("SENTINEL_SANDBOX")
  let assert Ok(result) = outcome
  result.sandbox |> should.equal("none")
  // The same read the sandbox blocks: proves the tests above can tell.
  string.contains(result.output, secret) |> should.be_true
}

pub fn seatbelt_rules_put_the_workspace_last_test() {
  let policy =
    sandbox.Policy(
      workspace: "/Users/op/repo/data/workspaces/p1",
      data_dir: "/Users/op/repo/data",
      home: "/Users/op",
      read_paths: ["/Users/op/go/bin"],
    )
  let lines = string.split(sandbox.seatbelt_profile(policy), "\n")
  // The workspace allow comes after every file rule; only the exec
  // denies follow it.
  let assert [exec_denies, workspace, ..] = list.reverse(lines)
  workspace
  |> should.equal(
    "(allow file-read* file-write* (subpath \"/Users/op/repo/data/workspaces/p1\"))",
  )
  string.starts_with(exec_denies, "(deny process-exec") |> should.be_true
  string.contains(exec_denies, "/usr/bin/osascript") |> should.be_true
  let position = fn(needle) {
    let assert Ok(#(index, _)) =
      list.index_map(lines, fn(line, i) { #(i, line) })
      |> list.find(fn(pair) { string.contains(pair.1, needle) })
    index
  }
  // Home deny, then the PATH tool folder re-allowed, then data denied.
  {
    position("(deny file-read* file-write* (subpath \"/Users/op\"))")
    < position("/Users/op/go/bin")
  }
  |> should.be_true
  {
    position("/Users/op/go/bin")
    < position(
      "(deny file-read* file-write* (subpath \"/Users/op/repo/data\"))",
    )
  }
  |> should.be_true
  string.contains(sandbox.seatbelt_profile(policy), "(deny default)")
  |> should.be_true
  string.contains(sandbox.seatbelt_profile(policy), "lsopen") |> should.be_false
}

pub fn bubblewrap_mounts_only_the_workspace_read_write_test() {
  let policy =
    sandbox.Policy(
      workspace: "/home/op/repo/data/workspaces/p1",
      data_dir: "/home/op/repo/data",
      home: "/home/op",
      read_paths: [],
    )
  let args = sandbox.bubblewrap_args(policy)
  let joined = string.join(args, " ")
  string.contains(
    joined,
    "--bind /home/op/repo/data/workspaces/p1 /home/op/repo/data/workspaces/p1",
  )
  |> should.be_true
  string.contains(joined, "/home/op/repo/data ") |> should.be_false
  string.contains(joined, "--die-with-parent") |> should.be_true
  list.contains(args, "--share-net") |> should.be_true
}
