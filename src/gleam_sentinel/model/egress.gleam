//// Project-scoped egress profiles (phase 4). Passwords are write-only in
//// JSON: exported rows carry `password_set` instead of the secret.

import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam/uri
import sqlight

pub type Kind {
  Direct
  HttpProxy
  Socks5
  Wireguard
  Openvpn
}

pub type EgressProfile {
  EgressProfile(
    id: Int,
    project_id: Int,
    name: String,
    kind: Kind,
    host: String,
    port: Option(Int),
    username: String,
    password: String,
    enabled: Bool,
    created_at: String,
  )
}

pub fn kind_to_string(kind: Kind) -> String {
  case kind {
    Direct -> "direct"
    HttpProxy -> "http"
    Socks5 -> "socks5"
    Wireguard -> "wireguard"
    Openvpn -> "openvpn"
  }
}

pub fn kind_from_string(value: String) -> Result(Kind, Nil) {
  case value {
    "direct" -> Ok(Direct)
    "http" | "http-proxy" -> Ok(HttpProxy)
    "socks5" -> Ok(Socks5)
    "wireguard" -> Ok(Wireguard)
    "openvpn" -> Ok(Openvpn)
    _ -> Error(Nil)
  }
}

pub fn decoder() -> decode.Decoder(EgressProfile) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.int)
  use name <- decode.field(2, decode.string)
  use kind <- decode.field(
    3,
    decode.then(decode.string, fn(value) {
      case kind_from_string(value) {
        Ok(kind) -> decode.success(kind)
        Error(_) -> decode.failure(Direct, "supported egress kind")
      }
    }),
  )
  use host <- decode.field(4, decode.string)
  use port <- decode.field(5, decode.optional(decode.int))
  use username <- decode.field(6, decode.string)
  use password <- decode.field(7, decode.string)
  use enabled <- decode.field(8, sqlight.decode_bool())
  use created_at <- decode.field(9, decode.string)
  decode.success(EgressProfile(
    id:,
    project_id:,
    name:,
    kind:,
    host:,
    port:,
    username:,
    password:,
    enabled:,
    created_at:,
  ))
}

/// The hackney proxy URL for supported proxy kinds. VPN profiles are
/// managed outside hackney and therefore have no URL here.
pub fn proxy_url(profile: EgressProfile) -> Option(String) {
  case profile.kind, profile.host, profile.port {
    HttpProxy, host, Some(port) ->
      case valid_address(host, Some(port)) {
        True -> Some(proxy_url_with_scheme("http", profile, host, port))
        False -> None
      }
    Socks5, host, Some(port) ->
      case valid_address(host, Some(port)) {
        True -> Some(proxy_url_with_scheme("socks5", profile, host, port))
        False -> None
      }
    _, _, _ -> None
  }
}

pub fn valid_address(host: String, port: Option(Int)) -> Bool {
  let unbracketed = case
    string.starts_with(host, "[") && string.ends_with(host, "]")
  {
    True -> host |> string.drop_start(1) |> string.drop_end(1)
    False -> host
  }
  case port {
    Some(port) if port > 0 && port <= 65_535 ->
      case uri.parse("http://" <> host <> ":" <> int.to_string(port)) {
        Ok(parsed) ->
          { parsed.host == Some(host) || parsed.host == Some(unbracketed) }
          && parsed.port == Some(port)
          && parsed.userinfo == None
          && parsed.path == ""
          && parsed.query == None
          && parsed.fragment == None
          && host != ""
          && string.trim(host) == host
        Error(_) -> False
      }
    _ -> False
  }
}

fn proxy_url_with_scheme(
  scheme: String,
  profile: EgressProfile,
  host: String,
  port: Int,
) -> String {
  let auth = case profile.username {
    "" -> ""
    username ->
      uri.percent_encode(username)
      <> ":"
      <> uri.percent_encode(profile.password)
      <> "@"
  }
  scheme <> "://" <> auth <> host <> ":" <> int.to_string(port)
}

pub fn to_json(profile: EgressProfile) -> json.Json {
  json.object([
    #("id", json.int(profile.id)),
    #("project_id", json.int(profile.project_id)),
    #("name", json.string(profile.name)),
    #("kind", json.string(kind_to_string(profile.kind))),
    #("host", json.string(profile.host)),
    #("port", json.nullable(profile.port, json.int)),
    #("username", json.string(profile.username)),
    #("password_set", json.bool(profile.password != "")),
    #("enabled", json.bool(profile.enabled)),
    #("created_at", json.string(profile.created_at)),
  ])
}
