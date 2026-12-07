//// Raw HTTP message handling for the WebFuzz workbench and MITM capture.
////
//// WebFuzz users edit a request the way Burp Repeater or the reference
//// system's WebFuzz tab present it: a literal request line, headers, and
//// body. This module converts between that text form and `gleam/http`
//// request/response values that the rest of the stack (hackney client,
//// flow store, MITM proxy) works with.
////
//// Fidelity note: messages are handled as UTF-8 strings here. Binary
//// bodies survive capture once the MITM proxy runs on raw sockets
//// (phase 3) — the store keeps the exact bytes at that point.

import gleam/http.{
  type Method, Connect, Delete, Get, Head, Options, Patch, Post, Put, Trace,
}
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string

pub type ParseError {
  EmptyInput
  BadRequestLine(line: String)
  MissingHostHeader
  UnsupportedTarget(target: String)
  UnknownMethod(method: String)
  MalformedHeader(line: String)
}

/// Parse a raw request as written in the WebFuzz editor. The target must
/// be origin-form (`/path?query`); the `Host` header is required — that is
/// what specifies where the request is sent.
pub fn parse_request(raw: String) -> Result(Request(String), ParseError) {
  // Normalise only the header block. Body bytes (including CRLF) are
  // preserved exactly so an operator-supplied Content-Length still matches
  // what is sent upstream.
  let #(raw_head, body) = case string.split_once(raw, "\r\n\r\n") {
    Ok(#(h, b)) -> #(h, b)
    Error(_) ->
      case string.split_once(raw, "\n\n") {
        Ok(#(h, b)) -> #(h, b)
        Error(_) -> #(raw, "")
      }
  }
  let head = string.replace(raw_head, "\r\n", "\n")
  let lines = string.split(head, "\n") |> list.filter(fn(l) { l != "" })
  case lines {
    [] -> Error(EmptyInput)
    [request_line, ..header_lines] -> {
      use #(method, target) <- result.try(parse_request_line(request_line))
      use <- require_origin_form(target)
      use host <- result.try(find_host(header_lines))
      use headers <- result.try(parse_headers(header_lines))
      let #(path, query) = split_target(target)
      Ok(request.Request(
        method: method,
        headers: headers,
        body: body,
        scheme: http.Http,
        host: host,
        port: None,
        path: path,
        query: query,
      ))
    }
  }
}

/// Render a request back into editor text form.
pub fn render_request(req: Request(String)) -> String {
  let target = req.path <> query_suffix(req.query)
  let head =
    string.join([http.method_to_string(req.method), target, "HTTP/1.1"], " ")
  let headers =
    req.headers
    |> list.map(fn(h) { h.0 <> ": " <> h.1 })
    |> string.join("\r\n")
  case req.body, headers {
    "", "" -> head
    body, "" -> head <> "\r\n\r\n" <> body
    body, headers -> head <> "\r\n" <> headers <> "\r\n\r\n" <> body
  }
}

/// Render a response into the evidence text stored on a flow.
pub fn render_response(resp: Response(String)) -> String {
  let head = "HTTP/1.1 " <> int_to_string(resp.status)
  let headers =
    resp.headers
    |> list.map(fn(h) { h.0 <> ": " <> h.1 })
    |> string.join("\r\n")
  head <> "\r\n" <> headers <> "\r\n\r\n" <> resp.body
}

/// Extract the URL a request will be sent to.
pub fn url(req: Request(String)) -> String {
  let scheme = case req.scheme {
    http.Http -> "http"
    http.Https -> "https"
  }
  let port = case req.port {
    Some(p) -> ":" <> int_to_string(p)
    None -> ""
  }
  scheme <> "://" <> req.host <> port <> req.path <> query_suffix(req.query)
}

fn parse_request_line(line: String) -> Result(#(Method, String), ParseError) {
  case string.split(line, " ") {
    [method_s, target, _version] | [method_s, target] ->
      case method_from_string(method_s) {
        Ok(method) -> Ok(#(method, target))
        Error(_) -> Error(UnknownMethod(method_s))
      }
    _ -> Error(BadRequestLine(line))
  }
}

fn require_origin_form(
  target: String,
  next: fn() -> Result(a, ParseError),
) -> Result(a, ParseError) {
  case string.starts_with(target, "/") {
    True -> next()
    False -> Error(UnsupportedTarget(target))
  }
}

fn find_host(headers: List(String)) -> Result(String, ParseError) {
  case list.find(headers, is_header("host")) {
    Ok(line) ->
      case parse_header(line) {
        Ok(#(_, value)) -> Ok(value)
        Error(_) -> Error(MalformedHeader(line))
      }
    Error(_) -> Error(MissingHostHeader)
  }
}

fn is_header(name: String) -> fn(String) -> Bool {
  fn(line: String) {
    case string.split_once(line, ":") {
      Ok(#(key, _)) -> string.lowercase(string.trim(key)) == name
      Error(_) -> False
    }
  }
}

fn parse_headers(
  lines: List(String),
) -> Result(List(#(String, String)), ParseError) {
  lines
  |> list.try_map(fn(line) { parse_header(line) })
}

fn parse_header(line: String) -> Result(#(String, String), ParseError) {
  case string.split_once(line, ":") {
    Ok(#(key, value)) ->
      Ok(#(string.lowercase(string.trim(key)), string.trim(value)))
    Error(_) -> Error(MalformedHeader(line))
  }
}

fn split_target(target: String) -> #(String, Option(String)) {
  case string.split_once(target, "?") {
    Ok(#(path, query)) -> #(path, Some(query))
    Error(_) -> #(target, None)
  }
}

fn query_suffix(query: Option(String)) -> String {
  case query {
    Some(query) -> "?" <> query
    None -> ""
  }
}

fn method_from_string(value: String) -> Result(Method, Nil) {
  case value {
    "GET" -> Ok(Get)
    "POST" -> Ok(Post)
    "PUT" -> Ok(Put)
    "PATCH" -> Ok(Patch)
    "DELETE" -> Ok(Delete)
    "HEAD" -> Ok(Head)
    "OPTIONS" -> Ok(Options)
    "TRACE" -> Ok(Trace)
    "CONNECT" -> Ok(Connect)
    _ -> Error(Nil)
  }
}

fn int_to_string(value: Int) -> String {
  int.to_string(value)
}
