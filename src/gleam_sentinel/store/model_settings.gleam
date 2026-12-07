//// Store: LLM provider settings. API keys are write-only over the API and
//// remain inside the per-engagement database trust boundary.

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/store/sql.{nil_decoder}
import sqlight

pub type ModelSettings {
  ModelSettings(
    provider: String,
    endpoint: String,
    model: String,
    api_key: String,
  )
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
       where api_key != '' and model != ''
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
  case
    sqlight.query(
      "insert into model_settings (provider, endpoint, model, api_key, updated_at)
       values (?, ?, ?, ?, datetime('now'))
       on conflict(provider) do update set
         endpoint = excluded.endpoint,
         model = excluded.model,
         api_key = case when excluded.api_key = '' then model_settings.api_key else excluded.api_key end,
         updated_at = datetime('now')",
      on: connection,
      with: [
        sqlight.text(provider),
        sqlight.text(endpoint),
        sqlight.text(model),
        sqlight.text(api_key),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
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
