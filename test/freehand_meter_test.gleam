//// Ideas adapted from microsoft/FreeHand: the usage meter, prompt caching,
//// the command environment policy, and timeouts that stop what they time.

import envoy
import gleam/dynamic/decode
import gleam/json
import gleam/string
import gleam_sentinel/agent.{Assistant, ChatMessage, User}
import gleam_sentinel/agent/llm
import gleam_sentinel/db
import gleam_sentinel/runtime
import gleam_sentinel/store/llm_usage.{Usage}
import gleam_sentinel/store/model_settings
import gleam_sentinel/web/tools
import gleeunit/should
import sqlight

const data_dir = "data/test-freehand-meter"

pub fn command_environment_drops_secrets_test() {
  envoy.set("SENTINEL_TEST_API_TOKEN", "must-not-leak")
  envoy.set("SENTINEL_TEST_PLAIN", "also-dropped")
  let assert Ok(result) = runtime.run_command_in(data_dir, 1, "env", 5000)
  envoy.unset("SENTINEL_TEST_API_TOKEN")
  envoy.unset("SENTINEL_TEST_PLAIN")
  result.exit_code |> should.equal(0)
  string.contains(result.output, "must-not-leak") |> should.be_false
  string.contains(result.output, "SENTINEL_TEST_PLAIN") |> should.be_false
  string.contains(result.output, "PATH=") |> should.be_true
}

pub fn timeout_stops_the_whole_process_tree_test() {
  // The background sleep is a grandchild of the port's shell: closing the
  // port alone would leave it running.
  let assert Error(runtime.TimedOut(output)) =
    runtime.run_command_in(
      data_dir,
      2,
      "sleep 30 & echo $! > child.pid; echo started; wait",
      1000,
    )
  string.contains(output, "started") |> should.be_true
  // Checked from outside the sandbox: inside a different sandbox
  // `kill -0` is refused anyway and would always look "stopped".
  let assert Ok(check) =
    runtime.run_fixed(
      "if kill -0 $(cat child.pid) 2>/dev/null; then echo alive; else echo stopped; fi",
      runtime.workspace_path(data_dir, 2),
      5000,
    )
  string.trim(check.output) |> should.equal("stopped")
}

pub fn output_is_capped_test() {
  let assert Ok(result) =
    runtime.run_command_in(
      data_dir,
      3,
      "head -c 400000 /dev/zero | tr '\\000' a",
      10_000,
    )
  string.contains(result.output, "[output truncated: 262144 of 400000")
  |> should.be_true
  { string.byte_size(result.output) < 262_144 + 200 } |> should.be_true
}

pub fn requested_timeout_is_clamped_to_the_ceiling_test() {
  tools.command_timeout_s(999, 300_000) |> should.equal(300)
  tools.command_timeout_s(0, 300_000) |> should.equal(1)
  tools.command_timeout_s(45, 300_000) |> should.equal(45)
}

pub fn openai_usage_counts_cached_input_test() {
  let body =
    "{\"choices\":[{\"message\":{\"content\":\"hi\"}}],\"usage\":{\"prompt_tokens\":1200,\"completion_tokens\":40,\"prompt_tokens_details\":{\"cached_tokens\":1024}}}"
  json.parse(body, llm.openai_response_decoder())
  |> should.equal(Ok(#("hi", Usage(1200, 1024, 0, 40))))
  // Local servers often send no usage at all.
  json.parse(
    "{\"choices\":[{\"message\":{\"content\":\"hi\"}}]}",
    llm.openai_response_decoder(),
  )
  |> should.equal(Ok(#("hi", llm_usage.no_usage)))
}

pub fn anthropic_usage_includes_cache_reads_in_input_test() {
  let body =
    "{\"content\":[{\"type\":\"text\",\"text\":\"ok\"},{\"type\":\"thinking\",\"thinking\":\"x\"}],\"usage\":{\"input_tokens\":20,\"cache_read_input_tokens\":3000,\"cache_creation_input_tokens\":null,\"output_tokens\":12}}"
  json.parse(body, llm.anthropic_response_decoder())
  |> should.equal(Ok(#("ok", Usage(3020, 3000, 0, 12))))
}

pub fn anthropic_request_caches_prefix_but_not_meter_test() {
  let body =
    llm.anthropic_request_body(
      "model",
      "system prompt",
      [
        ChatMessage(User, "first"),
        ChatMessage(Assistant, "reply"),
        ChatMessage(User, "latest"),
      ],
      "[meter]",
    )
    |> json.to_string
  let block = {
    use text <- decode.field("text", decode.string)
    use cached <- decode.optional_field(
      "cache_control",
      False,
      decode.success(True),
    )
    decode.success(#(text, cached))
  }
  let turn = {
    use content <- decode.field("content", decode.list(block))
    decode.success(content)
  }
  let shape = {
    use system <- decode.field("system", decode.list(block))
    use messages <- decode.field("messages", decode.list(turn))
    decode.success(#(system, messages))
  }
  json.parse(body, shape)
  |> should.equal(
    Ok(
      #([#("system prompt", True)], [
        [#("first", False)],
        [#("reply", False)],
        [#("latest", True), #("[meter]", False)],
      ]),
    ),
  )
}

pub fn usage_ledger_totals_and_meter_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(before) = llm_usage.latest_id(connection)
  let assert Ok(True) = model_settings.reserve_request(connection)
  let assert Ok(Nil) =
    llm_usage.record(
      connection,
      "chat",
      "anthropic",
      "m",
      "ok",
      Usage(100, 60, 0, 10),
      900,
    )
  let assert Ok(Nil) =
    llm_usage.record(
      connection,
      "task",
      "openai",
      "m",
      "error",
      llm_usage.no_usage,
      50,
    )
  let assert Ok(totals) = llm_usage.totals(connection, 3600)
  totals.calls |> should.equal(2)
  totals.errors |> should.equal(1)
  totals.usage |> should.equal(Usage(100, 60, 0, 10))
  let assert Ok([row]) = llm_usage.since(connection, before, "chat")
  row.elapsed_ms |> should.equal(900)
  llm_usage.budget_used(connection) |> should.equal(Ok(#(1, 1)))
  llm_usage.meter_line(connection, 1024)
  |> should.equal(
    "[Sentinel meter: 1 of 100 provider calls used in the last 24h, 1 of 10 this minute; replies are capped at 1024 tokens.]",
  )
}
