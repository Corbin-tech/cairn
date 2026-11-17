//// The MITM centre (stub). In the reference system this is a persistent
//// per-project proxy: HTTP explicit proxy with HTTPS interception, live
//// traffic view, and hand-off to WebFuzz. Flow records are recorded in
//// the `flows` store today (via WebFuzz); the proxy listener arrives in
//// phase 3 on top of `glisten`.
////
//// Architecture note for phase 3, so decisions are recorded now:
////
//// - `glisten` TCP listener that speaks HTTP/1.1 as an explicit proxy.
//// - Plain HTTP: forward bytes upstream, capture request/response into
////   the flows store.
//// - HTTPS: only CONNECT-based interception with a generated per-project
////   CA cert after the operator installs it; without interception the
////   tunnel is opaque and cannot be recorded.
//// - Keep the wire-bytes path separate from the text parsing in
////   `http/raw` so binary bodies stay byte-exact in evidence.

import gleam/dynamic/decode
import gleam/json

/// Description of the planned capability, reported by the API so
/// tooling and UIs can present a coherent "phase 3" state.
pub fn roadmap_note() -> String {
  "MITM proxy service lands in phase 3 (see docs/roadmap.md); the flow "
  <> "store and WebFuzz send already record exchanges."
}

/// Placeholder status payload for the MITM endpoint.
pub fn status_json() -> json.Json {
  json.object([
    #("service", json.string("mitm")),
    #("running", json.bool(False)),
    #("note", json.string(roadmap_note())),
  ])
}

/// Decoder surface reserved for the listener configuration (bound port,
/// per-project CA, upstream egress) so the API contract is stable when
/// the service arrives.
pub type ListenerConfig {
  ListenerConfig(port: Int, intercept_tls: Bool)
}

pub fn config_decoder() -> decode.Decoder(ListenerConfig) {
  use port <- decode.field("port", decode.int)
  use intercept_tls <- decode.field("intercept_tls", decode.bool)
  decode.success(ListenerConfig(port:, intercept_tls:))
}
