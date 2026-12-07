//// Store: the provider usage ledger behind the console's meter.
////
//// One row per provider call that was actually sent, with the token counts
//// the provider reported. Input counts include cached tokens, so the cached
//// share is `cached / input`. No cost is stored or estimated: Sentinel does
//// not know the operator's prices, and a wrong cost is worse than none.

import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam_sentinel/store/model_settings
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

/// Token counts as one provider reported them for one call.
pub type Usage {
  Usage(
    input_tokens: Int,
    cached_tokens: Int,
    cache_write_tokens: Int,
    output_tokens: Int,
  )
}

pub const no_usage = Usage(0, 0, 0, 0)

pub type Row {
  Row(
    id: Int,
    created_at: Int,
    source: String,
    provider: String,
    model: String,
    status: String,
    usage: Usage,
    elapsed_ms: Int,
  )
}

/// Totals over one window.
pub type Totals {
  Totals(calls: Int, errors: Int, usage: Usage, elapsed_ms: Int)
}

pub fn record(
  connection: sqlight.Connection,
  source: String,
  provider: String,
  model: String,
  status: String,
  usage: Usage,
  elapsed_ms: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "insert into llm_usage
         (source, provider, model, status, input_tokens, cached_tokens,
          cache_write_tokens, output_tokens, elapsed_ms)
       values (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.text(source),
        sqlight.text(provider),
        sqlight.text(model),
        sqlight.text(status),
        sqlight.int(usage.input_tokens),
        sqlight.int(usage.cached_tokens),
        sqlight.int(usage.cache_write_tokens),
        sqlight.int(usage.output_tokens),
        sqlight.int(elapsed_ms),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Highest row id so far (0 when empty): callers note it before a call and
/// read the rows written after it.
pub fn latest_id(connection: sqlight.Connection) -> Result(Int, sqlight.Error) {
  case
    sqlight.query(
      "select coalesce(max(id), 0) from llm_usage",
      on: connection,
      with: [],
      expecting: int_decoder(),
    )
  {
    Ok([id]) -> Ok(id)
    Ok(_) -> Error(unexpected("max(id) returned no row"))
    Error(error) -> Error(error)
  }
}

/// Rows of one source written after `after_id`, oldest first.
pub fn since(
  connection: sqlight.Connection,
  after_id: Int,
  source: String,
) -> Result(List(Row), sqlight.Error) {
  sqlight.query(
    select_rows <> " where id > ? and source = ? order by id",
    on: connection,
    with: [sqlight.int(after_id), sqlight.text(source)],
    expecting: row_decoder(),
  )
}

pub fn recent(
  connection: sqlight.Connection,
  limit: Int,
) -> Result(List(Row), sqlight.Error) {
  sqlight.query(
    select_rows <> " order by id desc limit ?",
    on: connection,
    with: [sqlight.int(limit)],
    expecting: row_decoder(),
  )
}

/// Totals for calls in the last `seconds` (all time when `seconds` <= 0).
pub fn totals(
  connection: sqlight.Connection,
  seconds: Int,
) -> Result(Totals, sqlight.Error) {
  case
    sqlight.query(
      "select count(*), coalesce(sum(status = 'error'), 0),
              coalesce(sum(input_tokens), 0), coalesce(sum(cached_tokens), 0),
              coalesce(sum(cache_write_tokens), 0),
              coalesce(sum(output_tokens), 0), coalesce(sum(elapsed_ms), 0)
       from llm_usage where ? <= 0 or created_at > unixepoch() - ?",
      on: connection,
      with: [sqlight.int(seconds), sqlight.int(seconds)],
      expecting: totals_decoder(),
    )
  {
    Ok([found]) -> Ok(found)
    Ok(_) -> Error(unexpected("totals query returned no row"))
    Error(error) -> Error(error)
  }
}

/// Calls counted against the budget in the last minute and the last day.
pub fn budget_used(
  connection: sqlight.Connection,
) -> Result(#(Int, Int), sqlight.Error) {
  let decoder = {
    use minute <- decode.field(0, decode.int)
    use day <- decode.field(1, decode.int)
    decode.success(#(minute, day))
  }
  case
    sqlight.query(
      "select coalesce(sum(requested_at > unixepoch() - 60), 0), count(*)
       from llm_requests where requested_at > unixepoch() - 86400",
      on: connection,
      with: [],
      expecting: decoder,
    )
  {
    Ok([found]) -> Ok(found)
    Ok(_) -> Error(unexpected("budget query returned no row"))
    Error(error) -> Error(error)
  }
}

/// The one line the model sees after the conversation, as Freehand's status
/// line does: what it has used, so it can be brief when the budget is low.
pub fn meter_line(connection: sqlight.Connection, max_output: Int) -> String {
  let cap = "replies are capped at " <> int.to_string(max_output) <> " tokens."
  case budget_used(connection) {
    Ok(#(minute, day)) ->
      "[Sentinel meter: "
      <> int.to_string(day)
      <> " of "
      <> int.to_string(model_settings.calls_per_day)
      <> " provider calls used in the last 24h, "
      <> int.to_string(minute)
      <> " of "
      <> int.to_string(model_settings.calls_per_minute)
      <> " this minute; "
      <> cap
      <> "]"
    Error(_) -> "[Sentinel meter unavailable; " <> cap <> "]"
  }
}

pub fn usage_to_json(usage: Usage) -> json.Json {
  json.object([
    #("input_tokens", json.int(usage.input_tokens)),
    #("cached_tokens", json.int(usage.cached_tokens)),
    #("cache_write_tokens", json.int(usage.cache_write_tokens)),
    #("output_tokens", json.int(usage.output_tokens)),
  ])
}

pub fn row_to_json(row: Row) -> json.Json {
  json.object([
    #("id", json.int(row.id)),
    #("created_at", json.int(row.created_at)),
    #("source", json.string(row.source)),
    #("provider", json.string(row.provider)),
    #("model", json.string(row.model)),
    #("status", json.string(row.status)),
    #("usage", usage_to_json(row.usage)),
    #("elapsed_ms", json.int(row.elapsed_ms)),
  ])
}

pub fn totals_to_json(totals: Totals) -> json.Json {
  json.object([
    #("calls", json.int(totals.calls)),
    #("errors", json.int(totals.errors)),
    #("usage", usage_to_json(totals.usage)),
    #("elapsed_ms", json.int(totals.elapsed_ms)),
  ])
}

const select_rows =
  "select id, created_at, source, provider, model, status,
  input_tokens, cached_tokens, cache_write_tokens, output_tokens, elapsed_ms
  from llm_usage"

fn row_decoder() -> decode.Decoder(Row) {
  use id <- decode.field(0, decode.int)
  use created_at <- decode.field(1, decode.int)
  use source <- decode.field(2, decode.string)
  use provider <- decode.field(3, decode.string)
  use model <- decode.field(4, decode.string)
  use status <- decode.field(5, decode.string)
  use input <- decode.field(6, decode.int)
  use cached <- decode.field(7, decode.int)
  use written <- decode.field(8, decode.int)
  use output <- decode.field(9, decode.int)
  use elapsed_ms <- decode.field(10, decode.int)
  decode.success(Row(
    id:,
    created_at:,
    source:,
    provider:,
    model:,
    status:,
    usage: Usage(input, cached, written, output),
    elapsed_ms:,
  ))
}

fn totals_decoder() -> decode.Decoder(Totals) {
  use calls <- decode.field(0, decode.int)
  use errors <- decode.field(1, decode.int)
  use input <- decode.field(2, decode.int)
  use cached <- decode.field(3, decode.int)
  use written <- decode.field(4, decode.int)
  use output <- decode.field(5, decode.int)
  use elapsed_ms <- decode.field(6, decode.int)
  decode.success(Totals(
    calls:,
    errors:,
    usage: Usage(input, cached, written, output),
    elapsed_ms:,
  ))
}
