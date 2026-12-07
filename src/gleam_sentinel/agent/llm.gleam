//// Provider-agnostic chat completion client (phase 6).
////
//// Supports the two wire formats Sentinel advertises: OpenAI-compatible
//// chat completions and Anthropic messages. The console polls persisted
//// messages; the response contract is already the shape a streaming adapter
//// can reuse without changing the store or web layers.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/result
import gleam/string
import gleam_sentinel/agent.{
  type ChatMessage, type Role, Assistant, System, Tool, User,
}
import gleam_sentinel/store/model_settings.{type ModelSettings}
import sqlight

pub type LlmError {
  NotConfigured
  HttpFailed(reason: String)
  InvalidResponse
  EmptyApiKey
  InvalidEndpoint
  BudgetExceeded
  BudgetUnavailable
  InputTooLarge
}

type HackneyResponse =
  Result(#(Int, List(#(String, String)), BitArray), String)

@external(erlang, "sentinel_http_ffi", "provider_request")
fn ffi_request(
  url: String,
  headers: List(#(String, String)),
  body: String,
) -> HackneyResponse

pub const max_user_bytes = 8192

const max_input_bytes = 32_768

const max_output_tokens = 1024

pub fn recent_context(messages: List(ChatMessage)) -> List(ChatMessage) {
  take_context(list.reverse(messages), max_input_bytes - 2048, [])
}

fn take_context(
  newest_first: List(ChatMessage),
  remaining: Int,
  acc: List(ChatMessage),
) -> List(ChatMessage) {
  case newest_first {
    [] -> acc
    [message, ..rest] -> {
      let size = string.byte_size(message.content) + 32
      case size <= remaining {
        True -> take_context(rest, remaining - size, [message, ..acc])
        False -> acc
      }
    }
  }
}

pub fn complete(
  connection: sqlight.Connection,
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(String, LlmError) {
  use Nil <- result.try(case settings.api_key {
    "" -> Error(EmptyApiKey)
    key ->
      case model_settings.valid_key(key) {
        True -> Ok(Nil)
        False -> Error(EmptyApiKey)
      }
  })
  use _ <- result.try(
    model_settings.endpoint_origin(settings.provider, settings.endpoint)
    |> result.replace_error(InvalidEndpoint),
  )
  let size =
    list.fold(messages, 0, fn(sum, message) {
      sum + string.byte_size(message.content) + 32
    })
  use Nil <- result.try(
    case size <= max_input_bytes && string.byte_size(settings.model) <= 256 {
      True -> Ok(Nil)
      False -> Error(InputTooLarge)
    },
  )
  use Nil <- result.try(case model_settings.reserve_request(connection) {
    Ok(True) -> Ok(Nil)
    Ok(False) -> Error(BudgetExceeded)
    Error(_) -> Error(BudgetUnavailable)
  })
  case settings.provider {
    "anthropic" -> anthropic(settings, messages)
    _ -> openai_compatible(settings, messages)
  }
  |> result.map(fn(text) {
    string.replace(text, settings.api_key, "[redacted]")
  })
}

fn openai_compatible(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(String, LlmError) {
  let endpoint =
    model_settings.endpoint_url(settings.provider, settings.endpoint)
  let payload = openai_request_body(settings, messages) |> json.to_string
  let headers = [
    #("content-type", "application/json"),
    #("authorization", "Bearer " <> settings.api_key),
  ]
  use body <- result.try(post(endpoint, headers, payload))
  case json.parse(from: body, using: openai_response_decoder()) {
    Ok(text) -> Ok(text)
    Error(_) -> Error(InvalidResponse)
  }
}

pub fn openai_request_body(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> json.Json {
  let output_limit_field = case
    model_settings.endpoint_origin(settings.provider, settings.endpoint)
  {
    Ok(origin) -> {
      let modern =
        origin == "https://api.openai.com:443"
        || string.ends_with(origin, ".openai.azure.com:443")
        || string.ends_with(origin, ".services.ai.azure.com:443")
      case modern {
        True -> "max_completion_tokens"
        False -> "max_tokens"
      }
    }
    Error(_) -> "max_tokens"
  }
  json.object([
    #("model", json.string(settings.model)),
    #("messages", json.array(messages, message_json)),
    #(output_limit_field, json.int(max_output_tokens)),
  ])
}

fn anthropic(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(String, LlmError) {
  let endpoint =
    model_settings.endpoint_url(settings.provider, settings.endpoint)
  let system = system_prompt(messages)
  let conversation =
    list.filter(messages, fn(message) { message.role != System })
    |> list.drop_while(fn(message) { message.role != User })
  let payload =
    json.to_string(
      json.object([
        #("model", json.string(settings.model)),
        #("max_tokens", json.int(max_output_tokens)),
        #("system", json.string(system)),
        #("messages", json.array(conversation, message_json)),
      ]),
    )
  let headers = [
    #("content-type", "application/json"),
    #("x-api-key", settings.api_key),
    #("anthropic-version", "2023-06-01"),
  ]
  use body <- result.try(post(endpoint, headers, payload))
  case json.parse(from: body, using: anthropic_response_decoder()) {
    Ok(text) -> Ok(text)
    Error(_) -> Error(InvalidResponse)
  }
}

fn post(
  endpoint: String,
  headers: List(#(String, String)),
  payload: String,
) -> Result(String, LlmError) {
  use #(status, _, body_bits) <- result.try(
    ffi_request(endpoint, headers, payload)
    |> result.replace_error(HttpFailed("provider request failed")),
  )
  use body <- result.try(case bit_array.to_string(body_bits) {
    Ok(body) -> Ok(body)
    Error(_) -> Error(InvalidResponse)
  })
  case status >= 200 && status < 300 {
    True -> Ok(body)
    False -> Error(HttpFailed("provider status " <> int.to_string(status)))
  }
}

fn message_json(message: ChatMessage) -> json.Json {
  json.object([
    #("role", json.string(role_to_string(message.role))),
    #("content", json.string(message.content)),
  ])
}

fn role_to_string(role: Role) -> String {
  case role {
    System -> "system"
    User -> "user"
    Assistant -> "assistant"
    Tool -> "tool"
  }
}

fn system_prompt(messages: List(ChatMessage)) -> String {
  case
    list.find_map(messages, fn(message) {
      case message.role {
        System -> Ok(message.content)
        _ -> Error(Nil)
      }
    })
  {
    Ok(prompt) -> prompt
    Error(_) ->
      "You are Sentinel's authorized-security-testing assistant. Stay inside the approved project scope; side effects require approvals."
  }
}

fn openai_response_decoder() -> decode.Decoder(String) {
  use choices <- decode.field("choices", decode.list(openai_choice_decoder()))
  case choices {
    [first, ..] -> decode.success(first)
    [] -> decode.failure("", "choice")
  }
}

fn openai_choice_decoder() -> decode.Decoder(String) {
  use message <- decode.field("message", openai_message_decoder())
  decode.success(message)
}

fn openai_message_decoder() -> decode.Decoder(String) {
  use content <- decode.field("content", decode.string)
  decode.success(content)
}

fn anthropic_response_decoder() -> decode.Decoder(String) {
  use parts <- decode.field("content", decode.list(anthropic_text_decoder()))
  decode.success(string.join(parts, ""))
}

fn anthropic_text_decoder() -> decode.Decoder(String) {
  use text <- decode.field("text", decode.string)
  decode.success(text)
}
