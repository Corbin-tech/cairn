//// The console API's bearer-token gate.
////
//// Every `/api` route except the health and version probes requires an
//// `Authorization: Bearer <token>` header. The token is either supplied
//// by the operator through `SENTINEL_TOKEN`, or generated on first boot
//// and persisted in the per-engagement data directory with owner-only
//// permissions. This is the loopback-consumer gate for phases 0-1;
//// phase 2 replaces it with user accounts and sessions.
////
//// Why not nothing: the audit that introduced this module recorded that
//// any local process could decide approvals, delete projects, or use
//// WebFuzz as an SSRF pivot, unaudited. The token check makes those
//// routes reachable only by something that can read the token file (or
//// the environment it was launched from) — a much smaller trust set
//// than "anything on the machine".

import envoy
import gleam/bit_array
import gleam/crypto
import gleam/http/request.{type Request}
import gleam/string
import simplifile

pub type TokenError {
  /// The token could neither be read nor created on disk.
  TokenUnavailable
}

/// Resolve the API token: `SENTINEL_TOKEN` wins, else the token file in
/// the data directory (created on first boot).
pub fn ensure_token(data_dir: String) -> Result(String, TokenError) {
  case envoy.get("SENTINEL_TOKEN") {
    Ok(token) -> Ok(string.trim(token))
    Error(_) -> ensure_token_file(data_dir)
  }
}

fn ensure_token_file(data_dir: String) -> Result(String, TokenError) {
  let path = data_dir <> "/sentinel.token"
  case simplifile.read(path) {
    Ok(content) -> Ok(string.trim(content))
    Error(_) -> {
      // The data directory may not exist yet on first boot.
      let _ = simplifile.create_directory_all(data_dir)
      let token = bit_array.base64_encode(crypto.strong_random_bytes(32), False)
      case simplifile.write(path, token <> "\n") {
        Error(_) -> Error(TokenUnavailable)
        Ok(_) -> {
          // Best-effort hardening; the data directory itself is the
          // trust boundary on shared machines.
          let _ = simplifile.set_permissions_octal(path, 0o600)
          Ok(token)
        }
      }
    }
  }
}

/// The routes reachable without a token: liveness and version probes so
/// health checks and the console placeholder page keep working.
pub fn is_open_route(segments: List(String)) -> Bool {
  case segments {
    [] -> True
    ["api", "health"] -> True
    ["api", "version"] -> True
    ["api", "console"] -> True
    _ -> False
  }
}

/// Does this request carry the expected bearer token? The comparison is
/// constant-time over the raw bytes, and fails closed: an empty configured
/// token never authenticates (two empty binaries would otherwise compare
/// equal).
pub fn authorised(request: Request(_), token: String) -> Bool {
  case string.is_empty(token) {
    True -> False
    False ->
      case request.get_header(request, "authorization") {
        Ok(header) -> {
          case string.split_once(string.trim(header), " ") {
            Ok(#(scheme, value)) ->
              case string.lowercase(scheme) {
                "bearer" ->
                  crypto.secure_compare(
                    bit_array.from_string(string.trim(value)),
                    bit_array.from_string(token),
                  )
                _ -> False
              }
            Error(_) -> False
          }
        }
        Error(_) -> False
      }
  }
}

/// Path of the token file, for the startup banner.
pub fn token_file_path(data_dir: String) -> String {
  data_dir <> "/sentinel.token"
}
