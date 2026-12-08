//// Cairn (package `gleam_sentinel`): an authorized-pentest agent console in
//// Gleam, inspired by
//// zgsfsec's Full-Chain-Sentinel-System. See README.md for the feature
//// map and docs/roadmap.md for the phased build-out.
////
//// Usage: `gleam run` starts the console. `gleam run -m gleam_sentinel -- version` prints the version.

import argv
import gleam/io
import gleam_sentinel/app
import gleam_sentinel/config
import gleam_sentinel/model/approval
import gleam_sentinel/version

pub fn main() {
  let args = argv.load().arguments
  case args {
    ["version"] ->
      io.println(
        version.app_name
        <> " "
        <> version.version
        <> " ("
        <> version.phase
        <> ")",
      )
    ["help"] -> io.println(usage())
    _ -> app.serve(config.load())
  }
}

fn usage() -> String {
  "usage: gleam run [-- arguments]\n"
  <> "  (no arguments)      start the console server\n"
  <> "  version             print version and exit\n"
  <> "\n"
  <> "configuration (environment):\n"
  <> "  SENTINEL_HOST             bind address        (default 127.0.0.1)\n"
  <> "  SENTINEL_PORT             console port        (default 7900)\n"
  <> "  SENTINEL_DATA_DIR         runtime data dir    (default ./data)\n"
  <> "  SENTINEL_DB               sqlite path         (default data/sentinel.db)\n"
  <> "  SENTINEL_OSINT_INTERVAL_MS  watcher poll ms   (default 60000)\n"
  <> "  SENTINEL_COMMAND_TIMEOUT_MS  command ceiling (default 300000)\n"
  <> "  SENTINEL_SANDBOX          auto|off            (default auto)\n"
  <> "  SENTINEL_APPROVAL_MODE    manual|auto|ai      (default "
  <> approval.mode_to_string(approval.Manual)
  <> ")\n"
}
