import gleam/dynamic/decode
import gleam/json
import gleam/option.{None, Some}
import gleam_sentinel/agent/llm
import gleam_sentinel/store/model_settings.{ModelSettings}
import gleeunit/should

pub fn output_cap_uses_the_compatible_field_only_test() {
  let token_fields = {
    use legacy <- decode.optional_field(
      "max_tokens",
      None,
      decode.optional(decode.int),
    )
    use modern <- decode.optional_field(
      "max_completion_tokens",
      None,
      decode.optional(decode.int),
    )
    decode.success(#(legacy, modern))
  }
  let fields_for = fn(endpoint) {
    llm.openai_request_body(ModelSettings("openai", endpoint, "test", ""), [])
    |> json.to_string
    |> json.parse(using: token_fields)
  }
  fields_for("http://127.0.0.1:11434/v1/chat/completions")
  |> should.equal(Ok(#(Some(1024), None)))
  fields_for("") |> should.equal(Ok(#(None, Some(1024))))
  fields_for("https://API.OPENAI.COM:443/v1/chat/completions")
  |> should.equal(Ok(#(None, Some(1024))))
  fields_for("https://resource.openai.azure.com/openai/v1/chat/completions")
  |> should.equal(Ok(#(None, Some(1024))))
  fields_for(
    "https://resource.services.ai.azure.com/openai/v1/chat/completions",
  )
  |> should.equal(Ok(#(None, Some(1024))))
  fields_for(
    "https://resource.openai.azure.com.example.invalid/v1/chat/completions",
  )
  |> should.equal(Ok(#(Some(1024), None)))
}
