//// The OS sandbox around approved commands.
////
//// Every approved command runs inside the platform's own sandbox, so it can
//// use the network and the project's workspace but cannot read or write
//// Sentinel's data directory (the token, the database with provider keys,
//// other projects' workspaces) or the operator's home directory.
////
//// - macOS: Seatbelt (`sandbox-exec`) with a deny-by-default profile built
////   per run. Only listed system services are reachable, and `lsopen` and
////   Apple Events stay denied, so a command cannot ask launchd to start a
////   process outside the sandbox. Seatbelt applies the last matching rule,
////   so the order below matters: broad allows, then denies, then the
////   workspace.
//// - Linux: bubblewrap. The command sees a fresh root with system folders
////   mounted read-only and the workspace read-write; `data/` and the home
////   directory are simply not there.
////
//// With `SENTINEL_SANDBOX=auto` (the default) a missing sandbox fails
//// closed: the command is refused. `SENTINEL_SANDBOX=off` runs commands
//// unsandboxed, and every run records which sandbox it used.

import envoy
import gleam/list
import gleam/result
import gleam/string

pub type Backend {
  Seatbelt
  Bubblewrap
  /// Only when the operator set `SENTINEL_SANDBOX=off`.
  Unsandboxed
}

pub type Mode {
  Auto
  Off
}

/// Resolved real paths a run is confined by.
pub type Policy {
  Policy(
    workspace: String,
    data_dir: String,
    home: String,
    /// Read-only extras: PATH folders under the home directory (so tools
    /// installed there still run) and `SENTINEL_SANDBOX_ALLOW_READ`.
    read_paths: List(String),
  )
}

/// The argv to spawn and the environment overrides for it.
pub type Wrapped {
  Wrapped(argv: List(String), env: List(#(String, String)))
}

/// Returns `Seatbelt` or `Bubblewrap` (the FFI's atoms), never
/// `Unsandboxed`.
@external(erlang, "sentinel_exec_ffi", "detect_sandbox")
fn detect() -> Result(Backend, String)

@external(erlang, "sentinel_exec_ffi", "realpath")
pub fn realpath(path: String) -> String

pub fn mode() -> Mode {
  case envoy.get("SENTINEL_SANDBOX") |> result.map(string.lowercase) {
    Ok("off") | Ok("none") | Ok("0") | Ok("false") -> Off
    _ -> Auto
  }
}

/// The backend commands will run under, or why none can be used.
pub fn backend() -> Result(Backend, String) {
  case mode() {
    Off -> Ok(Unsandboxed)
    Auto -> detect()
  }
}

pub fn backend_name(backend: Backend) -> String {
  case backend {
    Seatbelt -> "seatbelt"
    Bubblewrap -> "bubblewrap"
    Unsandboxed -> "none"
  }
}

/// Build the policy for one run. `workspace` must already exist.
pub fn policy(data_dir: String, workspace: String) -> Policy {
  let home = case envoy.get("HOME") {
    Ok(path) if path != "" -> realpath(path)
    _ -> ""
  }
  let from_path =
    envoy.get("PATH")
    |> result.unwrap("")
    |> string.split(":")
    |> list.filter(fn(dir) { dir != "" })
    |> list.map(realpath)
    |> list.filter(fn(dir) { home != "" && is_within(dir, home) })
  let extra =
    envoy.get("SENTINEL_SANDBOX_ALLOW_READ")
    |> result.unwrap("")
    |> string.split(":")
    |> list.filter(fn(dir) { string.trim(dir) != "" })
    |> list.map(realpath)
  Policy(
    workspace: realpath(workspace),
    data_dir: realpath(data_dir),
    home:,
    read_paths: list.unique(list.append(from_path, extra)),
  )
}

/// Wrap `/bin/sh -c command` for the backend.
pub fn wrap(backend: Backend, policy: Policy, command: String) -> Wrapped {
  let shell = ["/bin/sh", "-c", command]
  let tmp = policy.workspace <> "/.tmp"
  case backend {
    Unsandboxed -> Wrapped(shell, [#("TMPDIR", tmp)])
    Seatbelt ->
      Wrapped(
        ["/usr/bin/sandbox-exec", "-p", seatbelt_profile(policy), ..shell],
        confined_env(policy),
      )
    Bubblewrap ->
      Wrapped(
        list.flatten([["bwrap"], bubblewrap_args(policy), shell]),
        confined_env(policy),
      )
  }
}

/// Tools write their config and caches into the workspace, and git stops
/// looking for repositories at its edge.
fn confined_env(policy: Policy) -> List(#(String, String)) {
  [
    #("HOME", policy.workspace <> "/.home"),
    #("TMPDIR", policy.workspace <> "/.tmp"),
    #("GIT_CEILING_DIRECTORIES", parent(policy.workspace)),
  ]
}

/// The macOS profile. Rule order is deliberate: later rules win, so the
/// workspace allow comes after every file deny, and the exec denies last.
pub fn seatbelt_profile(policy: Policy) -> String {
  let home_rules = case policy.home {
    "" -> []
    home -> [
      "(deny file-read* file-write* (subpath " <> quote(home) <> "))",
      ..list.map(policy.read_paths, fn(dir) {
        "(allow file-read* (subpath " <> quote(dir) <> "))"
      })
    ]
  }
  // Path lookups (git, getcwd, realpath) stat each parent folder of the
  // workspace. Allow metadata only (names and sizes), never contents.
  let ancestor_metadata =
    ancestors(policy.workspace)
    |> list.map(fn(dir) {
      "(allow file-read-metadata (literal " <> quote(dir) <> "))"
    })
  // Block renaming the data directory or any folder above it, so it cannot
  // be moved aside and replaced.
  let move_blocks =
    [policy.data_dir, ..ancestors(policy.data_dir)]
    |> list.filter(fn(dir) { dir != "/" })
    |> list.map(fn(dir) {
      "(deny file-write-unlink (literal " <> quote(dir) <> "))"
    })
  list.flatten([
    [
      "(version 1)",
      "(deny default)",
      "(allow process-exec)",
      "(allow process-fork)",
      "(allow process-info* (target same-sandbox))",
      "(allow signal (target same-sandbox))",
      "(allow sysctl-read)",
      "(allow user-preference-read)",
      "(allow mach-lookup",
      "  (global-name \"com.apple.system.logger\")",
      "  (global-name \"com.apple.system.notification_center\")",
      "  (global-name \"com.apple.system.opendirectoryd.libinfo\")",
      "  (global-name \"com.apple.system.opendirectoryd.membership\")",
      "  (global-name \"com.apple.bsd.dirhelper\")",
      "  (global-name \"com.apple.logd\")",
      "  (global-name \"com.apple.securityd.xpc\")",
      "  (global-name \"com.apple.SecurityServer\")",
      "  (global-name \"com.apple.trustd\")",
      "  (global-name \"com.apple.trustd.agent\")",
      "  (global-name \"com.apple.TrustEvaluationAgent\")",
      "  (global-name \"com.apple.ocspd\")",
      "  (global-name \"com.apple.dnssd.service\")",
      "  (global-name \"com.apple.lsd.mapdb\"))",
      // Open network: approved tools must reach engagement targets.
      "(allow network*)",
      "(allow file-read*)",
      "(allow file-ioctl (literal \"/dev/tty\") (literal \"/dev/null\"))",
      "(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (regex #\"^/dev/fd/\") (subpath \"/private/tmp\") (subpath \"/private/var/folders\"))",
    ],
    home_rules,
    [
      "(deny file-read* file-write* (subpath " <> quote(policy.data_dir) <> "))",
    ],
    move_blocks,
    ancestor_metadata,
    [
      "(allow file-read* file-write* (subpath "
      <> quote(policy.workspace)
      <> "))",
    ],
    // Seatbelt on current macOS does not stop Apple Events, and launchd can
    // start processes outside the sandbox. Refuse the standard tools that
    // drive other apps or launchd; macOS Automation permissions (TCC) remain
    // the boundary for anything else.
    [
      "(deny process-exec (literal \"/usr/bin/osascript\") (literal \"/usr/bin/osacompile\") (literal \"/usr/bin/osalang\") (literal \"/usr/bin/open\") (literal \"/usr/bin/automator\") (literal \"/usr/bin/shortcuts\") (literal \"/usr/bin/swift\") (literal \"/usr/bin/swiftc\") (literal \"/usr/bin/xcrun\") (literal \"/bin/launchctl\") (subpath \"/System/Library/CoreServices/Finder.app\"))",
    ],
  ])
  |> string.join("\n")
}

/// bubblewrap arguments: a fresh root with only what the command needs.
pub fn bubblewrap_args(policy: Policy) -> List(String) {
  let system =
    ["/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt", "/nix"]
    |> list.flat_map(fn(dir) { ["--ro-bind-try", dir, dir] })
  let extras =
    list.flat_map(policy.read_paths, fn(dir) { ["--ro-bind-try", dir, dir] })
  list.flatten([
    [
      "--unshare-all",
      "--share-net",
      "--die-with-parent",
      "--new-session",
      "--ro-bind",
      "/usr",
      "/usr",
    ],
    system,
    // DNS on systemd-resolved hosts: /etc/resolv.conf links here.
    ["--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve"],
    extras,
    ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"],
    ["--bind", policy.workspace, policy.workspace, "--chdir", policy.workspace],
  ])
}

/// What the sandbox protects, for the API and the approval dialog.
pub fn protects(backend: Backend) -> List(String) {
  case backend {
    Unsandboxed -> []
    _ -> [
      "Sentinel's data directory (token, database, evidence, other projects)",
      "your home directory (keys, credentials, documents)",
      "writes outside the project workspace and temp folders",
    ]
  }
}

fn quote(path: String) -> String {
  "\""
  <> path
  |> string.replace("\\", "\\\\")
  |> string.replace("\"", "\\\"")
  <> "\""
}

fn is_within(path: String, root: String) -> Bool {
  path == root || string.starts_with(path, root <> "/")
}

fn parent(path: String) -> String {
  case string.split(path, "/") |> list.reverse {
    [_, ..rest] ->
      case list.reverse(rest) |> string.join("/") {
        "" -> "/"
        dir -> dir
      }
    [] -> "/"
  }
}

/// Every folder above `path`, nearest first, ending at "/".
fn ancestors(path: String) -> List(String) {
  case parent(path) {
    "/" -> ["/"]
    dir if dir == path -> []
    dir -> [dir, ..ancestors(dir)]
  }
}
