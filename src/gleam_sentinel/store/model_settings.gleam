//// Store: LLM provider settings. API keys are write-only over the API and
//// remain inside the per-engagement database trust boundary.

import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

pub type ModelSettings {
  ModelSettings(
    provider: String,
    endpoint: String,
    model: String,
    api_key: String,
  )
}

pub fn endpoint_url(provider: String, endpoint: String) -> String {
  case provider, endpoint {
    "anthropic", "" -> "https://api.anthropic.com/v1/messages"
    _, "" -> "https://api.openai.com/v1/chat/completions"
    _, url -> url
  }
}

pub fn endpoint_origin(
  provider: String,
  endpoint: String,
) -> Result(String, Nil) {
  let url = endpoint_url(provider, endpoint)
  use Nil <- result.try(
    case
      string.starts_with(url, "https://") || string.starts_with(url, "http://")
    {
      True -> Ok(Nil)
      False -> Error(Nil)
    },
  )
  use parsed <- result.try(uri.parse(url))
  case
    parsed.scheme,
    parsed.host,
    parsed.userinfo,
    parsed.query,
    parsed.fragment
  {
    Some(scheme), Some(host), None, None, None if host != "" -> {
      let scheme = string.lowercase(scheme)
      let host = string.lowercase(host)
      let loopback = host == "127.0.0.1" || host == "::1" || host == "[::1]"
      let port = case parsed.port, scheme {
        Some(port), _ -> port
        None, "https" -> 443
        None, _ -> 80
      }
      let ascii =
        list.all(string.to_utf_codepoints(url), fn(char) {
          let n = string.utf_codepoint_to_int(char)
          n > 32 && n < 127
        })
      case
        { scheme == "https" || { scheme == "http" && loopback } }
        && !string.contains(host, "%")
        && !string.contains(url, "\\")
        && ascii
        && port > 0
        && port <= 65_535
      {
        True -> Ok(scheme <> "://" <> host <> ":" <> int.to_string(port))
        False -> Error(Nil)
      }
    }
    _, _, _, _, _ -> Error(Nil)
  }
}

pub fn valid_key(key: String) -> Bool {
  string.byte_size(key) <= 4096
  && list.all(string.to_utf_codepoints(key), fn(char) {
    let n = string.utf_codepoint_to_int(char)
    n > 32 && n < 127
  })
}

pub fn get(
  connection: sqlight.Connection,
  provider: String,
) -> Result(Option(ModelSettings), sqlight.Error) {
  case
    sqlight.query(
      "select provider, endpoint, model, api_key from model_settings where provider = ?",
      on: connection,
      with: [sqlight.text(provider)],
      expecting: decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

/// Return the first configured provider, preferring OpenAI-compatible when
/// both exist because it is the wire format most local providers implement.
pub fn active(
  connection: sqlight.Connection,
) -> Result(Option(ModelSettings), sqlight.Error) {
  case
    sqlight.query(
      "select provider, endpoint, model, api_key from model_settings
       where api_key != '' and model != '' and origin is not null
       order by case provider when 'openai' then 0 else 1 end, provider
       limit 1",
      on: connection,
      with: [],
      expecting: decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn upsert(
  connection: sqlight.Connection,
  provider: String,
  endpoint: String,
  model: String,
  api_key: String,
) -> Result(Nil, sqlight.Error) {
  save(connection, provider, Some(endpoint), model, api_key)
}

pub fn save(
  connection: sqlight.Connection,
  provider: String,
  endpoint: Option(String),
  model: String,
  api_key: String,
) -> Result(Nil, sqlight.Error) {
  let preserve_endpoint = endpoint == None && api_key == ""
  let endpoint = option.unwrap(endpoint, "")
  use origin <- result.try(
    endpoint_origin(provider, endpoint)
    |> result.replace_error(unexpected("invalid model endpoint")),
  )
  use Nil <- result.try(case valid_key(api_key) {
    True -> Ok(Nil)
    False -> Error(unexpected("invalid model key"))
  })
  case
    sqlight.query(
      "insert into model_settings (provider, endpoint, model, api_key, origin, updated_at)
       values (?, ?, ?, ?, ?, datetime('now'))
       on conflict(provider) do update set
         endpoint = case when ?6 then model_settings.endpoint else excluded.endpoint end,
         model = excluded.model,
         origin = case when ?6 then model_settings.origin else excluded.origin end,
         api_key = case
           when excluded.api_key <> '' then excluded.api_key
           when ?6 or model_settings.origin = excluded.origin
             then model_settings.api_key
           else ''
         end,
         updated_at = datetime('now')",
      on: connection,
      with: [
        sqlight.text(provider),
        sqlight.text(endpoint),
        sqlight.text(model),
        sqlight.text(api_key),
        sqlight.text(origin),
        sqlight.int(case preserve_endpoint {
          True -> 1
          False -> 0
        }),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Reserve a provider call before sending; failures count and are not retried.
/// Provider calls allowed per rolling minute and per rolling day, per
/// database. Call limits, not dollar caps.
pub const calls_per_minute = 10

pub const calls_per_day = 100

pub fn reserve_request(
  connection: sqlight.Connection,
) -> Result(Bool, sqlight.Error) {
  case
    sqlight.query(
      "insert into llm_requests (requested_at)
     select unixepoch()
     where (select count(*) from llm_requests where requested_at > unixepoch() - 60) < ?
       and (select count(*) from llm_requests where requested_at > unixepoch() - 86400) < ?
     returning id",
      on: connection,
      with: [sqlight.int(calls_per_minute), sqlight.int(calls_per_day)],
      expecting: int_decoder(),
    )
  {
    Ok([_]) -> Ok(True)
    Ok(_) -> Ok(False)
    Error(error) -> Error(error)
  }
}

pub fn list_public(
  connection: sqlight.Connection,
) -> Result(List(#(String, String, String, Bool)), sqlight.Error) {
  sqlight.query(
    "select provider, endpoint, model, api_key != '' from model_settings order by provider",
    on: connection,
    with: [],
    expecting: public_decoder(),
  )
}

fn decoder() -> decode.Decoder(ModelSettings) {
  use provider <- decode.field(0, decode.string)
  use endpoint <- decode.field(1, decode.string)
  use model <- decode.field(2, decode.string)
  use api_key <- decode.field(3, decode.string)
  decode.success(ModelSettings(provider:, endpoint:, model:, api_key:))
}

fn public_decoder() -> decode.Decoder(#(String, String, String, Bool)) {
  use provider <- decode.field(0, decode.string)
  use endpoint <- decode.field(1, decode.string)
  use model <- decode.field(2, decode.string)
  use key_set <- decode.field(3, sqlight.decode_bool())
  decode.success(#(provider, endpoint, model, key_set))
}
