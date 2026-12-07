//// The WebFuzz sender: parse a raw request, send it through the HTTP
//// client, record the exchange as a flow.
////
//// Routes are selected by the web layer: direct by default, or a
//// project-scoped proxy profile resolved before calling `send`.

import gleam/bit_array
import gleam/hackney
import gleam/http
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam_sentinel/http/raw
import gleam_sentinel/model/flow
import gleam_sentinel/store/flows
import gleam_sentinel/store/projects
import sqlight

pub type SendError {
  ParseError(error: raw.ParseError)
  ProjectMissing
  Backend(engine: String)
}

/// Send a raw request (editor text) for a project, optionally over TLS,
/// and persist the exchange as a `fuzz` flow.
pub fn send(
  connection: sqlight.Connection,
  project_id: Option(Int),
  raw_request: String,
  use_tls: Bool,
  proxy_url: Option(String),
) -> Result(flow.Flow, SendError) {
  use Nil <- result.try(case project_id {
    Some(id) ->
      case projects.get(connection, id) {
        Ok(Some(_)) -> Ok(Nil)
        _ -> Error(ProjectMissing)
      }
    None -> Ok(Nil)
  })
  use request <- result.try(
    raw.parse_request(raw_request) |> result.map_error(ParseError),
  )
  let request = case use_tls {
    True -> request.set_scheme(request, http.Https)
    False -> request
  }
  use response <- result.try(send_request_via(request, proxy_url))
  let sent = raw.render_request(request)
  let received = raw.render_response(response)
  flows.record(
    connection,
    project_id,
    flow.Fuzz,
    http.method_to_string(request.method),
    raw.url(request),
    Some(response.status),
    sent,
    Some(received),
  )
  |> result.replace_error(Backend("flow store write failed"))
}

/// Send a parsed request and return the client response. hackney handles
/// HTTP/1.1 and connection reuse; a byte-exact raw-socket sender lands
/// with the MITM work (phase 3), which needs fidelity for WAF evasions.
pub fn send_request(
  request: Request(String),
) -> Result(Response(String), SendError) {
  case hackney.send(request) {
    Ok(response) -> Ok(response)
    Error(_) -> Error(Backend("hackney"))
  }
}

type HackneyResponse =
  Result(#(Int, List(#(String, String)), BitArray), String)

@external(erlang, "sentinel_http_ffi", "request")
fn ffi_request(
  method: String,
  url: String,
  headers: List(#(String, String)),
  body: String,
  proxy_url: String,
) -> HackneyResponse

/// Send through an optional egress route. An empty route means direct;
/// otherwise hackney receives its documented `proxy` option. This wrapper is
/// used instead of `gleam_hackney` because that package does not expose
/// hackney's proxy options.
pub fn send_request_via(
  request: Request(String),
  proxy_url: Option(String),
) -> Result(Response(String), SendError) {
  let proxy = option.unwrap(proxy_url, "")
  case
    ffi_request(
      http.method_to_string(request.method),
      raw.url(request),
      request.headers,
      request.body,
      proxy,
    )
  {
    Ok(#(status, headers, body_bits)) -> {
      let body = case bit_array.to_string(body_bits) {
        Ok(text) -> text
        Error(_) ->
          "[binary response body: "
          <> int.to_string(bit_array.byte_size(body_bits))
          <> " bytes; base64-encoded below]\n"
          <> bit_array.base64_encode(body_bits, True)
      }
      Ok(response.Response(status:, headers:, body:))
    }
    Error(reason) -> Error(Backend(reason))
  }
}
