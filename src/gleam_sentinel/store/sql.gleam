//// Shared helpers for the store layer: write decoders, error
//// construction, and change-count checks. Stores import these instead
//// of reaching into each other's modules.

import gleam/dynamic/decode
import sqlight

/// Parameterised statements return rows through `sqlight.query`, so
/// writes pass a decoder that no row will ever be decoded with.
pub fn nil_decoder() -> decode.Decoder(Nil) {
  decode.success(Nil)
}

/// Positional single-int row decoder (e.g. `last_insert_rowid()`).
pub fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}

/// A `sqlight.Error` carrying a human-readable reason, for states the
/// database engine has no error code for.
pub fn unexpected(reason: String) -> sqlight.Error {
  sqlight.SqlightError(
    code: sqlight.GenericError,
    message: reason,
    offset: -1,
  )
}

/// Did the most recent statement on this connection change any rows?
/// Used to make read-validate-update sequences race-safe: an update
/// guarded by a `where` clause that matched nothing changed 0 rows.
pub fn changed(connection: sqlight.Connection) -> Result(Bool, sqlight.Error) {
  case
    sqlight.query(
      "select changes()",
      on: connection,
      with: [],
      expecting: int_decoder(),
    )
  {
    Ok([count]) -> Ok(count > 0)
    Ok(_) -> Ok(False)
    Error(error) -> Error(error)
  }
}
