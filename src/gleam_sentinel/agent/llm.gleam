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

pub type LlmError {
  NotConfigured
  HttpFailed(reason: String)
  InvalidResponse
  EmptyApiKey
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

pub fn complete(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(String, LlmError) {
  case settings.api_key {
    "" -> Error(EmptyApiKey)
    _ ->
      case settings.provider {
        "anthropic" -> anthropic(settings, messages)
        _ -> openai_compatible(settings, messages)
      }
  }
}

fn openai_compatible(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(String, LlmError) {
  let endpoint = case settings.endpoint {
    "" -> "https://api.openai.com/v1/chat/completions"
    value -> value
  }
  let payload =
    json.to_string(
      json.object([
        #("model", json.string(settings.model)),
        #("messages", json.array(messages, message_json)),
        #("temperature", json.float(0.2)),
      ]),
    )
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

fn anthropic(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(String, LlmError) {
  let endpoint = case settings.endpoint {
    "" -> "https://api.anthropic.com/v1/messages"
    value -> value
  }
  let system = system_prompt(messages)
  let conversation =
    list.filter(messages, fn(message) { message.role != System })
  let payload =
    json.to_string(
      json.object([
        #("model", json.string(settings.model)),
        #("max_tokens", json.int(1600)),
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
    ffi_request("POST", endpoint, headers, payload, "")
    |> result.map_error(HttpFailed),
  )
  use body <- result.try(case bit_array.to_string(body_bits) {
    Ok(body) -> Ok(body)
    Error(_) -> Error(InvalidResponse)
  })
  case status >= 200 && status < 300 {
    True -> Ok(body)
    False ->
      Error(HttpFailed(
        "provider status "
        <> int.to_string(status)
        <> ": "
        <> string.slice(body, 0, 300),
      ))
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
