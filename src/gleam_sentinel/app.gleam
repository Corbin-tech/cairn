//// Application assembly: starts the database, background actors, and the
//// web console, then parks the main process. One place to see the whole
//// system's supervision shape.

import gleam/bit_array
import gleam/crypto
import gleam/erlang/process
import gleam/int
import gleam/io
import gleam_sentinel/config.{type Config}
import gleam_sentinel/db
import gleam_sentinel/mitm
import gleam_sentinel/orchestrator
import gleam_sentinel/osint/watcher
import gleam_sentinel/sandbox
import gleam_sentinel/version
import gleam_sentinel/web/auth
import gleam_sentinel/web/context.{Context}
import gleam_sentinel/web/router
import mist
import simplifile
import sqlight
import wisp
import wisp/wisp_mist

pub fn serve(config: Config) -> Nil {
  let _ = simplifile.create_directory_all(config.data_dir)
  wisp.configure_logger()

  let connection = case db.open(config.db_path) {
    Ok(connection) -> connection
    Error(error) -> {
      io.println("sentinel: could not open database " <> config.db_path)
      io.println(describe_db_error(error))
      panic as "database unavailable"
    }
  }

  let api_token = case auth.ensure_token(config.data_dir) {
    Ok(token) -> token
    Error(auth.TokenUnavailable) -> {
      io.println(
        "sentinel: could not read or create the API token file "
        <> auth.token_file_path(config.data_dir),
      )
      panic as "api token unavailable"
    }
  }

  let assert Ok(orchestrator_subject) = orchestrator.start(connection)
  let assert Ok(mitm_subject) = mitm.start(connection, api_token)
  let assert Ok(watcher_subject) =
    watcher.start(config.osint_poll_ms, connection)

  let ctx =
    Context(
      db: connection,
      config: config,
      api_token: api_token,
      orchestrator: orchestrator_subject,
      mitm: mitm_subject,
      watcher: watcher_subject,
    )

  let secret = bit_array.base64_encode(crypto.strong_random_bytes(48), False)
  let handler =
    wisp_mist.handler(fn(request) { router.handle(request, ctx) }, secret)

  let assert Ok(_) =
    mist.new(handler)
    |> mist.bind(config.host)
    |> mist.port(config.port)
    |> mist.start

  io.println(banner(config))
  process.sleep_forever()
}

fn banner(config: Config) -> String {
  "  "
  <> version.app_name
  <> " "
  <> version.version
  <> " ("
  <> version.phase
  <> ")\n"
  <> "  console:   http://"
  <> config.host
  <> ":"
  <> int.to_string(config.port)
  <> "\n"
  <> "  database:  "
  <> config.db_path
  <> "\n"
  <> "  osint:     poll every "
  <> int.to_string(config.osint_poll_ms)
  <> "ms (watcher actor)\n"
  <> "  api token: "
  <> auth.token_file_path(config.data_dir)
  <> " (bearer token; see docs/security.md)\n"
  <> "  sandbox:   "
  <> sandbox_line()
  <> "\n"
  <> "  WARNING: authorized targets only - see docs/security.md\n"
}

fn sandbox_line() -> String {
  case sandbox.backend() {
    Ok(sandbox.Unsandboxed) ->
      "OFF (SENTINEL_SANDBOX=off): approved commands can read data/ and your home"
    Ok(backend) ->
      sandbox.backend_name(backend)
      <> " (approved commands cannot reach data/ or your home)"
    Error(reason) ->
      "UNAVAILABLE - approved commands will be refused (" <> reason <> ")"
  }
}

fn describe_db_error(error: sqlight.Error) -> String {
  case error {
    sqlight.SqlightError(_, message, _) -> "  sqlite: " <> message
  }
}
