//// MITM centre: explicit HTTP proxy for authorized plaintext HTTP traffic.
////
//// This listener is intentionally narrower than a full intercepting proxy:
//// it forwards explicit-proxy HTTP/1.1 requests, records the exchange as a
//// `mitm` flow, and closes the connection. CONNECT receives an explicit 501
//// because Sentinel does not yet implement TLS interception or opaque byte
//// tunneling. That limitation is surfaced rather than silently mishandled.

import gleam/bit_array
import gleam/bytes_tree
import gleam/crypto
import gleam/erlang/process.{type Pid, type Subject}
import gleam/http
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/string
import gleam_sentinel/http/raw
import gleam_sentinel/model/flow
import gleam_sentinel/store/flows
import gleam_sentinel/store/users
import glisten.{type Connection, Packet}
import sqlight

type HackneyResponse =
  Result(#(Int, List(#(String, String)), BitArray), String)

@external(erlang, "sentinel_http_ffi", "request")
fn ffi_request(
  method: String,
  url: String,
  headers: List(#(String, String)),
  body: String,
) -> HackneyResponse

@external(erlang, "sentinel_mitm_ffi", "request_complete")
fn request_complete_bits(buffer: BitArray) -> Bool

@external(erlang, "sentinel_mitm_ffi", "port_available")
fn ffi_port_available(port: Int) -> Bool

pub type Message {
  Start(
    reply_with: Subject(Result(Nil, StartError)),
    project_id: Int,
    port: Int,
  )
  GetStatus(reply_with: Subject(Status))
  Stop(reply_with: Subject(Nil))
}

pub type Status {
  Status(
    running: Bool,
    port: Option(Int),
    project_id: Option(Int),
    note: String,
  )
}

pub type StartError {
  AlreadyRunning
  ListenerFailed
}

type State {
  State(
    db: sqlight.Connection,
    running: Bool,
    port: Option(Int),
    project_id: Option(Int),
    listener: Option(Pid),
    machine_token: String,
  )
}

pub fn start(
  connection: sqlight.Connection,
  machine_token: String,
) -> Result(Subject(Message), actor.StartError) {
  let started =
    actor.new(State(connection, False, None, None, None, machine_token))
    |> actor.on_message(handle_message)
    |> actor.start
  case started {
    Ok(started) -> Ok(started.data)
    Error(error) -> Error(error)
  }
}

fn handle_message(
  state: State,
  message: Message,
) -> actor.Next(State, Message) {
  case message {
    Stop(reply_with) -> {
      case state.listener {
        Some(pid) -> {
          process.unlink(pid)
          process.kill(pid)
        }
        None -> Nil
      }
      process.send(reply_with, Nil)
      actor.continue(
        State(
          ..state,
          running: False,
          port: None,
          project_id: None,
          listener: None,
        ),
      )
    }
    GetStatus(reply_with) -> {
      process.send(reply_with, status_from(state))
      actor.continue(state)
    }
    Start(reply_with, project_id, port) ->
      case state.running {
        True -> {
          process.send(reply_with, Error(AlreadyRunning))
          actor.continue(state)
        }
        False ->
          case start_listener(state.db, project_id, port, state.machine_token) {
            Ok(pid) -> {
              process.send(reply_with, Ok(Nil))
              actor.continue(
                State(
                  ..state,
                  running: True,
                  port: Some(port),
                  project_id: Some(project_id),
                  listener: Some(pid),
                ),
              )
            }
            Error(_) -> {
              process.send(reply_with, Error(ListenerFailed))
              actor.continue(state)
            }
          }
      }
  }
}

fn status_from(state: State) -> Status {
  Status(
    running: state.running,
    port: state.port,
    project_id: state.project_id,
    note: "HTTP explicit proxy; CONNECT/TLS interception is not implemented",
  )
}

fn start_listener(
  db: sqlight.Connection,
  project_id: Int,
  port: Int,
  machine_token: String,
) -> Result(Pid, Nil) {
  case ffi_port_available(port) {
    False -> Error(Nil)
    True -> start_listener_isolated(db, project_id, port, machine_token)
  }
}

fn start_listener_isolated(
  db: sqlight.Connection,
  project_id: Int,
  port: Int,
  machine_token: String,
) -> Result(Pid, Nil) {
  let started = process.new_subject()
  let owner =
    process.spawn_unlinked(fn() {
      let result =
        glisten.new(fn(_conn) { #(<<>>, None) }, fn(buffer, message, conn) {
          case message {
            Packet(packet) ->
              handle_packet(
                db,
                project_id,
                machine_token,
                bit_array.concat([buffer, packet]),
                conn,
              )
            _ -> glisten.continue(buffer)
          }
        })
        |> glisten.start(port)
      case result {
        Ok(_) -> {
          process.send(started, True)
          process.sleep_forever()
        }
        Error(_) -> process.send(started, False)
      }
    })
  case process.receive(started, 12_000) {
    Ok(True) -> Ok(owner)
    _ -> {
      process.kill(owner)
      Error(Nil)
    }
  }
}

fn handle_packet(
  db: sqlight.Connection,
  project_id: Int,
  machine_token: String,
  buffer: BitArray,
  conn: Connection(Nil),
) -> glisten.Next(BitArray, glisten.Message(Nil)) {
  case request_complete_bits(buffer) {
    False -> glisten.continue(buffer)
    True ->
      case bit_array.to_string(buffer) {
        Error(_) -> close_with(conn, 400, "request was not valid UTF-8")
        Ok(text) -> forward_request(db, project_id, machine_token, text, conn)
      }
  }
}

fn forward_request(
  db: sqlight.Connection,
  project_id: Int,
  machine_token: String,
  wire: String,
  conn: Connection(Nil),
) -> glisten.Next(BitArray, glisten.Message(Nil)) {
  case proxy_authorised(db, wire, machine_token) {
    False -> close_proxy_auth_required(conn)
    True ->
      case string.lowercase(wire) |> string.starts_with("connect ") {
        True ->
          close_with(conn, 501, "CONNECT/TLS interception is not implemented")
        False ->
          case normalize_proxy_request(wire) {
            Error(reason) -> close_with(conn, 400, reason)
            Ok(origin_form) ->
              case raw.parse_request(origin_form) {
                Error(_) ->
                  close_with(
                    conn,
                    400,
                    "could not parse explicit-proxy request",
                  )
                Ok(request) ->
                  case
                    ffi_request(
                      http.method_to_string(request.method),
                      raw.url(request),
                      request.headers,
                      request.body,
                    )
                  {
                    Error(_) -> close_with(conn, 502, "upstream request failed")
                    Ok(#(status, headers, body_bits)) -> {
                      let request_raw = raw.render_request(request)
                      let evidence_body = case bit_array.to_string(body_bits) {
                        Ok(body) -> body
                        Error(_) ->
                          "[binary response body base64]\n"
                          <> bit_array.base64_encode(body_bits, True)
                      }
                      let evidence_raw =
                        render_response_text(status, headers, evidence_body)
                      let wire_response =
                        render_binary_response(status, headers, body_bits)
                      let _ =
                        flows.record(
                          db,
                          Some(project_id),
                          flow.Mitm,
                          http.method_to_string(request.method),
                          raw.url(request),
                          Some(status),
                          request_raw,
                          Some(evidence_raw),
                        )
                      let _ =
                        glisten.send(
                          conn,
                          bytes_tree.from_bit_array(wire_response),
                        )
                      glisten.stop()
                    }
                  }
              }
          }
      }
  }
}

fn proxy_authorised(
  db: sqlight.Connection,
  wire: String,
  machine_token: String,
) -> Bool {
  case proxy_bearer(wire) {
    Error(_) -> False
    Ok(token) -> {
      let machine =
        crypto.secure_compare(
          bit_array.from_string(token),
          bit_array.from_string(machine_token),
        )
      case machine {
        True -> True
        False ->
          case users.valid_session(db, token) {
            Ok(valid) -> valid
            Error(_) -> False
          }
      }
    }
  }
}

/// The credential in `Proxy-Authorization`, read from the header block only
/// (never the body). `Bearer <token>` is for scripts; `Basic` is what
/// browsers send to a proxy, so the token is accepted as the password with
/// any username.
pub fn proxy_bearer(wire: String) -> Result(String, Nil) {
  let normalised = string.replace(wire, "\r\n", "\n")
  let head = case string.split_once(normalised, "\n\n") {
    Ok(#(head, _)) -> head
    Error(_) -> normalised
  }
  head
  |> string.split("\n")
  |> list.find_map(fn(line) {
    case string.split_once(line, ":") {
      Error(_) -> Error(Nil)
      Ok(#(name, value)) ->
        case string.lowercase(string.trim(name)) == "proxy-authorization" {
          False -> Error(Nil)
          True ->
            case string.split_once(string.trim(value), " ") {
              Ok(#(scheme, credential)) ->
                case string.lowercase(scheme) {
                  "bearer" -> Ok(string.trim(credential))
                  "basic" -> basic_password(string.trim(credential))
                  _ -> Error(Nil)
                }
              Error(_) -> Error(Nil)
            }
        }
    }
  })
}

fn basic_password(encoded: String) -> Result(String, Nil) {
  use bits <- result.try(bit_array.base64_decode(encoded))
  use decoded <- result.try(bit_array.to_string(bits))
  use #(_, password) <- result.try(string.split_once(decoded, ":"))
  case password {
    "" -> Error(Nil)
    _ -> Ok(password)
  }
}

fn normalize_proxy_request(text: String) -> Result(String, String) {
  let normalised = string.replace(text, "\r\n", "\n")
  use #(head, body) <- result.try(case string.split_once(normalised, "\n\n") {
    Ok(parts) -> Ok(parts)
    Error(_) -> Error("incomplete request head")
  })
  case string.split_once(head, "\n") {
    Error(_) ->
      case proxy_request_line(head) {
        Error(reason) -> Error(reason)
        Ok(#(method, target, version)) ->
          Ok(method <> " " <> target <> " " <> version <> "\n\n" <> body)
      }
    Ok(#(line, header_lines)) ->
      case proxy_request_line(line) {
        Error(reason) -> Error(reason)
        Ok(#(method, target, version)) -> {
          let filtered =
            header_lines
            |> string.split("\n")
            |> list.filter(fn(header) { !proxy_control_header(header) })
            |> string.join("\n")
          let header_block = case filtered {
            "" -> ""
            _ -> filtered <> "\n"
          }
          Ok(
            method
            <> " "
            <> target
            <> " "
            <> version
            <> "\n"
            <> header_block
            <> "\n"
            <> body,
          )
        }
      }
  }
}

fn proxy_request_line(
  line: String,
) -> Result(#(String, String, String), String) {
  case string.split(line, " ") {
    [method, target, version] ->
      case proxy_target_to_origin(target) {
        Ok(target) -> Ok(#(method, target, version))
        Error(reason) -> Error(reason)
      }
    _ -> Error("malformed request line")
  }
}

fn proxy_control_header(line: String) -> Bool {
  case string.split_once(line, ":") {
    Error(_) -> False
    Ok(#(name, _)) -> {
      let name = string.lowercase(string.trim(name))
      name == "proxy-connection" || name == "proxy-authorization"
    }
  }
}

fn proxy_target_to_origin(target: String) -> Result(String, String) {
  case string.starts_with(target, "/") {
    True -> Ok(target)
    False ->
      case string.starts_with(target, "http://") {
        False ->
          Error("proxy target must be origin-form or absolute http:// URI")
        True -> {
          let without_scheme = string.drop_start(target, 7)
          case string.split_once(without_scheme, "/") {
            Ok(#(_host, path)) -> Ok("/" <> path)
            Error(_) -> Ok("/")
          }
        }
      }
  }
}

fn render_response_text(
  status: Int,
  headers: List(#(String, String)),
  body: String,
) -> String {
  let filtered =
    headers
    |> list.filter(fn(pair) {
      let name = string.lowercase(pair.0)
      name != "content-length"
      && name != "transfer-encoding"
      && name != "connection"
    })
    |> list.map(fn(pair) { pair.0 <> ": " <> pair.1 })
    |> string.join("\r\n")
  let header_lines = case filtered {
    "" -> ""
    _ -> filtered <> "\r\n"
  }
  "HTTP/1.1 "
  <> int.to_string(status)
  <> "\r\n"
  <> header_lines
  <> "content-length: "
  <> int.to_string(bit_array.byte_size(bit_array.from_string(body)))
  <> "\r\nconnection: close\r\n\r\n"
  <> body
}

fn render_binary_response(
  status: Int,
  headers: List(#(String, String)),
  body: BitArray,
) -> BitArray {
  let filtered =
    headers
    |> list.filter(fn(pair) {
      let name = string.lowercase(pair.0)
      name != "content-length"
      && name != "transfer-encoding"
      && name != "connection"
    })
    |> list.map(fn(pair) { pair.0 <> ": " <> pair.1 })
    |> string.join("\r\n")
  let header_lines = case filtered {
    "" -> ""
    _ -> filtered <> "\r\n"
  }
  let head =
    "HTTP/1.1 "
    <> int.to_string(status)
    <> " Sentinel\r\n"
    <> header_lines
    <> "content-length: "
    <> int.to_string(bit_array.byte_size(body))
    <> "\r\nconnection: close\r\n\r\n"
  bit_array.concat([bit_array.from_string(head), body])
}

fn render_closing_response(
  status: Int,
  headers: List(#(String, String)),
  body: String,
) -> String {
  let body_size = bit_array.byte_size(<<body:utf8>>)
  let headers =
    headers
    |> list.filter(fn(pair) {
      pair.0 != "content-length"
      && pair.0 != "transfer-encoding"
      && pair.0 != "connection"
    })
    |> list.map(fn(pair) { pair.0 <> ": " <> pair.1 })
    |> string.join("\r\n")
  let base = "HTTP/1.1 " <> int.to_string(status) <> " Sentinel\r\n"
  let extra =
    "content-length: "
    <> int.to_string(body_size)
    <> "\r\nconnection: close\r\n"
  case headers {
    "" -> base <> extra <> "\r\n" <> body
    _ -> base <> headers <> "\r\n" <> extra <> "\r\n" <> body
  }
}

fn close_proxy_auth_required(
  conn: Connection(Nil),
) -> glisten.Next(BitArray, glisten.Message(Nil)) {
  let body = "proxy authorization required\n"
  let response =
    render_closing_response(
      407,
      [
        #(
          "proxy-authenticate",
          "Basic realm=\"sentinel-mitm (any username; token as password)\"",
        ),
        #("proxy-authenticate", "Bearer realm=\"sentinel-mitm\""),
      ],
      body,
    )
  let _ = glisten.send(conn, bytes_tree.from_string(response))
  glisten.stop()
}

fn close_with(
  conn: Connection(Nil),
  status: Int,
  message: String,
) -> glisten.Next(BitArray, glisten.Message(Nil)) {
  let body = message <> "\n"
  let response = render_closing_response(status, [], body)
  let _ = glisten.send(conn, bytes_tree.from_string(response))
  glisten.stop()
}

pub fn start_proxy(
  manager: Subject(Message),
  project_id: Int,
  port: Int,
) -> Result(Nil, StartError) {
  process.call(manager, 15_000, Start(_, project_id, port))
}

pub fn status(manager: Subject(Message)) -> Status {
  process.call(manager, 5000, GetStatus)
}

pub fn stop_proxy(manager: Subject(Message)) -> Nil {
  process.call(manager, 5000, Stop)
}
