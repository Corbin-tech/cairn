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
import gleam/option
import gleam/result
import gleam/string
import gleam_sentinel/agent.{
  type ChatMessage, type Role, Assistant, System, Tool, User,
}
import gleam_sentinel/store/llm_usage.{type Usage, Usage}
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

@external(erlang, "sentinel_http_ffi", "monotonic_milliseconds")
fn monotonic_ms() -> Int

pub const max_user_bytes = 8192

const max_input_bytes = 32_768

pub const max_output_tokens = 1024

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

/// Send one completion request. `source` labels the call in the usage
/// ledger ("chat", "task"). Every request that reaches the provider is
/// recorded with the token counts it reported, success or not.
pub fn complete(
  connection: sqlight.Connection,
  settings: ModelSettings,
  messages: List(ChatMessage),
  source: String,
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
  // Freehand-style meter: the model sees what it has used. It goes after
  // the conversation, never into the system prompt, so the cacheable prefix
  // stays the same from one turn to the next.
  let meter = llm_usage.meter_line(connection, max_output_tokens)
  let started = monotonic_ms()
  let outcome = case settings.provider {
    "anthropic" -> anthropic(settings, messages, meter)
    _ -> openai_compatible(settings, with_meter(messages, meter))
  }
  let elapsed = monotonic_ms() - started
  let #(status, usage) = case outcome {
    Ok(#(_, usage)) -> #("ok", usage)
    Error(_) -> #("error", llm_usage.no_usage)
  }
  let _ =
    llm_usage.record(
      connection,
      source,
      settings.provider,
      settings.model,
      status,
      usage,
      elapsed,
    )
  outcome
  |> result.map(fn(reply) {
    string.replace(reply.0, settings.api_key, "[redacted]")
  })
}

/// The meter appended to the last user turn (OpenAI-compatible wire).
fn with_meter(messages: List(ChatMessage), meter: String) -> List(ChatMessage) {
  case list.reverse(messages) {
    [last, ..earlier] if last.role == User ->
      list.reverse([
        agent.ChatMessage(..last, content: last.content <> "\n\n" <> meter),
        ..earlier
      ])
    _ -> messages
  }
}

fn openai_compatible(
  settings: ModelSettings,
  messages: List(ChatMessage),
) -> Result(#(String, Usage), LlmError) {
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
  meter: String,
) -> Result(#(String, Usage), LlmError) {
  let endpoint =
    model_settings.endpoint_url(settings.provider, settings.endpoint)
  let system = system_prompt(messages)
  let conversation =
    list.filter(messages, fn(message) { message.role != System })
    |> list.drop_while(fn(message) { message.role != User })
  let payload =
    anthropic_request_body(settings.model, system, conversation, meter)
    |> json.to_string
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

/// Anthropic request with prompt caching: one breakpoint after the system
/// prompt and one after the newest turn's text, so the next turn reads the
/// whole earlier conversation from cache. The meter is a separate block
/// after the breakpoint, which keeps it out of the cached prefix.
pub fn anthropic_request_body(
  model: String,
  system: String,
  conversation: List(ChatMessage),
  meter: String,
) -> json.Json {
  let last = list.length(conversation) - 1
  let turns =
    list.index_map(conversation, fn(message, index) {
      let text = text_block(message.content, index == last)
      let blocks = case index == last {
        True -> [text, text_block(meter, False)]
        False -> [text]
      }
      json.object([
        #("role", json.string(role_to_string(message.role))),
        #("content", json.preprocessed_array(blocks)),
      ])
    })
  json.object([
    #("model", json.string(model)),
    #("max_tokens", json.int(max_output_tokens)),
    #("system", json.preprocessed_array([text_block(system, True)])),
    #("messages", json.preprocessed_array(turns)),
  ])
}

fn text_block(text: String, cache: Bool) -> json.Json {
  let fields = [#("type", json.string("text")), #("text", json.string(text))]
  case cache {
    True ->
      json.object(
        list.append(fields, [
          #("cache_control", json.object([#("type", json.string("ephemeral"))])),
        ]),
      )
    False -> json.object(fields)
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

/// Reply text plus usage. Input counts include cached tokens on both wires.
pub fn openai_response_decoder() -> decode.Decoder(#(String, Usage)) {
  use choices <- decode.field("choices", decode.list(openai_choice_decoder()))
  use usage <- decode.optional_field(
    "usage",
    llm_usage.no_usage,
    openai_usage_decoder(),
  )
  case choices {
    [first, ..] -> decode.success(#(first, usage))
    [] -> decode.failure(#("", usage), "choice")
  }
}

fn openai_usage_decoder() -> decode.Decoder(Usage) {
  use input <- count("prompt_tokens")
  use output <- count("completion_tokens")
  use cached <- decode.optional_field(
    "prompt_tokens_details",
    0,
    decode.one_of(
      {
        use cached <- count("cached_tokens")
        decode.success(cached)
      },
      [decode.success(0)],
    ),
  )
  decode.success(Usage(input, cached, 0, output))
}

fn anthropic_usage_decoder() -> decode.Decoder(Usage) {
  use input <- count("input_tokens")
  use output <- count("output_tokens")
  use read <- count("cache_read_input_tokens")
  use written <- count("cache_creation_input_tokens")
  decode.success(Usage(input + read + written, read, written, output))
}

/// An optional, possibly null, token count; absent means zero.
fn count(
  name: String,
  next: fn(Int) -> decode.Decoder(a),
) -> decode.Decoder(a) {
  use value <- decode.optional_field(
    name,
    option.None,
    decode.optional(decode.int),
  )
  next(option.unwrap(value, 0))
}

fn openai_choice_decoder() -> decode.Decoder(String) {
  use message <- decode.field("message", openai_message_decoder())
  decode.success(message)
}

fn openai_message_decoder() -> decode.Decoder(String) {
  use content <- decode.field("content", decode.string)
  decode.success(content)
}

pub fn anthropic_response_decoder() -> decode.Decoder(#(String, Usage)) {
  use parts <- decode.field("content", decode.list(anthropic_text_decoder()))
  use usage <- decode.optional_field(
    "usage",
    llm_usage.no_usage,
    anthropic_usage_decoder(),
  )
  decode.success(#(string.join(parts, ""), usage))
}

/// Text blocks only; other block types (tool use, thinking) add nothing.
fn anthropic_text_decoder() -> decode.Decoder(String) {
  use kind <- decode.optional_field("type", "text", decode.string)
  case kind {
    "text" -> {
      use text <- decode.field("text", decode.string)
      decode.success(text)
    }
    _ -> decode.success("")
  }
}
