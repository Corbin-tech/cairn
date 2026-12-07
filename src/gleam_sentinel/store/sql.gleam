//// Shared helpers for the store layer: write decoders, error
//// construction. Stores import these instead
//// of reaching into each other's modules.

import gleam/dynamic/decode
import sqlight

/// Parameterised statements return rows through `sqlight.query`, so
/// writes pass a decoder that no row will ever be decoded with.
pub fn nil_decoder() -> decode.Decoder(Nil) {
  decode.success(Nil)
}

/// Positional single-int row decoder.
pub fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}

/// A `sqlight.Error` carrying a human-readable reason, for states the
/// database engine has no error code for.
pub fn unexpected(reason: String) -> sqlight.Error {
  sqlight.SqlightError(code: sqlight.GenericError, message: reason, offset: -1)
}
