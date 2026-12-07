//// Tests for raw HTTP request parsing and rendering.

import gleam/http
import gleam/http/request
import gleam/option.{None, Some}
import gleam_sentinel/http/raw
import gleeunit/should

pub fn parse_get_request_test() {
  let text =
    "GET /path/to/thing?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\nX-Custom: some-value\r\n\r\n"
  let assert Ok(request) = raw.parse_request(text)
  request.method |> should.equal(http.Get)
  request.host |> should.equal("example.com")
  request.path |> should.equal("/path/to/thing")
  request.query |> should.equal(Some("a=1&b=2"))
  request.get_header(request, "x-custom") |> should.equal(Ok("some-value"))
}

pub fn parse_post_with_body_test() {
  let text =
    "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"user\": \"admin\"}"
  let assert Ok(request) = raw.parse_request(text)
  request.method |> should.equal(http.Post)
  request.body |> should.equal("{\"user\": \"admin\"}")
}

pub fn parse_allows_bare_newlines_test() {
  // Captures pasted from terminals sometimes contain bare LF endings.
  let text = "GET / HTTP/1.1\nHost: example.com\n\n"
  let assert Ok(request) = raw.parse_request(text)
  request.host |> should.equal("example.com")
}

pub fn parse_lowercases_headers_test() {
  let text = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
  let assert Ok(request) = raw.parse_request(text)
  case request.headers {
    [#("host", "example.com"), ..] -> Nil
    _ -> should.fail()
  }
}

pub fn parse_missing_host_test() {
  let text = "GET / HTTP/1.1\r\n\r\n"
  raw.parse_request(text) |> should.equal(Error(raw.MissingHostHeader))
}

pub fn parse_empty_test() {
  raw.parse_request("") |> should.equal(Error(raw.EmptyInput))
}

pub fn parse_absolute_target_test() {
  let text = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
  let assert Error(raw.UnsupportedTarget(_)) = raw.parse_request(text)
  Nil
}

pub fn parse_unknown_method_test() {
  let text = "FROB / HTTP/1.1\r\nHost: example.com\r\n\r\n"
  raw.parse_request(text) |> should.equal(Error(raw.UnknownMethod("FROB")))
}

pub fn render_roundtrip_test() {
  let text = "GET /thing HTTP/1.1\r\nHost: example.com\r\n\r\n"
  let assert Ok(request) = raw.parse_request(text)
  raw.parse_request(raw.render_request(request))
  |> should.equal(Ok(request))
}

pub fn url_includes_scheme_and_query_test() {
  let text = "GET /p?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
  let assert Ok(request) = raw.parse_request(text)
  raw.url(request) |> should.equal("http://example.com/p?x=1")
}

pub fn parsed_port_is_none_test() {
  let text = "GET /p HTTP/1.1\r\nHost: example.com\r\n\r\n"
  let assert Ok(request) = raw.parse_request(text)
  request.port |> should.equal(None)
}

pub fn parse_preserves_crlf_inside_body_test() {
  let body = "first\r\nsecond"
  let text =
    "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 14\r\n\r\n"
    <> body
  let assert Ok(request) = raw.parse_request(text)
  request.body |> should.equal(body)
}
