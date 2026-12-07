//// Store: console users and their session tokens.
////
//// The machine-to-machine static bearer token remains available, but a
//// console operator can bootstrap a first account and sign in. Session
//// tokens are random 256-bit values stored server-side with an expiry.

import gleam/bit_array
import gleam/crypto
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import gleam_sentinel/model/user
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

@external(erlang, "sentinel_crypto_ffi", "pbkdf2_sha256")
fn pbkdf2_sha256(
  password: BitArray,
  salt: BitArray,
  iterations: Int,
  length: Int,
) -> BitArray

@external(erlang, "sentinel_crypto_ffi", "hex_encode")
fn hex_encode(bits: BitArray) -> String

@external(erlang, "sentinel_crypto_ffi", "hex_decode")
fn hex_decode(value: String) -> Result(BitArray, Nil)

pub fn count(connection: sqlight.Connection) -> Result(Int, sqlight.Error) {
  case
    sqlight.query(
      "select count(*) from users",
      on: connection,
      with: [],
      expecting: int_decoder(),
    )
  {
    Ok([count]) -> Ok(count)
    Ok(_) -> Error(unexpected("count query returned no row"))
    Error(error) -> Error(error)
  }
}

pub fn create(
  connection: sqlight.Connection,
  username: String,
  password: String,
) -> Result(user.User, sqlight.Error) {
  let username = string.trim(username)
  case valid_credentials(username, password) {
    False -> Error(unexpected("username or password does not meet policy"))
    True -> {
      let digest = hash_password(password)
      case
        sqlight.query(
          "insert into users (username, password_hash) values (?, ?)",
          on: connection,
          with: [sqlight.text(username), sqlight.text(digest)],
          expecting: nil_decoder(),
        )
      {
        Ok(_) ->
          case get_by_username(connection, username) {
            Ok(Some(user)) -> Ok(user)
            Ok(None) ->
              Error(unexpected("inserted user could not be read back"))
            Error(error) -> Error(error)
          }
        Error(error) -> Error(error)
      }
    }
  }
}

/// Create the first console user atomically. The conditional insert is one
/// SQL statement, so concurrent bootstraps cannot both pass a separate
/// count-then-create eligibility check.
pub fn create_first(
  connection: sqlight.Connection,
  username: String,
  password: String,
) -> Result(Option(user.User), sqlight.Error) {
  let username = string.trim(username)
  case valid_credentials(username, password) {
    False -> Error(unexpected("username or password does not meet policy"))
    True -> {
      let digest = hash_password(password)
      case
        sqlight.query(
          "insert into users (username, password_hash)
           select ?, ?
           where not exists (select 1 from users)
           returning id, username, created_at",
          on: connection,
          with: [sqlight.text(username), sqlight.text(digest)],
          expecting: user.decoder(),
        )
      {
        Ok([]) -> Ok(None)
        Ok([created]) -> Ok(Some(created))
        Ok(_) -> Error(unexpected("first-user insert returned multiple rows"))
        Error(error) -> Error(error)
      }
    }
  }
}

pub fn get_by_username(
  connection: sqlight.Connection,
  username: String,
) -> Result(Option(user.User), sqlight.Error) {
  case
    sqlight.query(
      "select id, username, created_at from users where username = ?",
      on: connection,
      with: [sqlight.text(username)],
      expecting: user.decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn list(
  connection: sqlight.Connection,
) -> Result(List(user.User), sqlight.Error) {
  sqlight.query(
    "select id, username, created_at from users order by username",
    on: connection,
    with: [],
    expecting: user.decoder(),
  )
}

/// Create a session token for a verified user. Tokens expire after 12h by
/// SQLite's clock, so operators do not accumulate permanent credentials.
pub fn create_session(
  connection: sqlight.Connection,
  user_id: Int,
) -> Result(String, sqlight.Error) {
  let token = bit_array.base64_url_encode(crypto.strong_random_bytes(32), False)
  case
    sqlight.query(
      "insert into console_sessions (token, user_id, expires_at)
       values (?, ?, datetime('now', '+12 hours'))",
      on: connection,
      with: [sqlight.text(token), sqlight.int(user_id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(token)
    Error(error) -> Error(error)
  }
}

/// Is this bearer token a live console user session?
pub fn valid_session(
  connection: sqlight.Connection,
  token: String,
) -> Result(Bool, sqlight.Error) {
  case
    sqlight.query(
      "select count(*) from console_sessions
       where token = ? and expires_at > datetime('now')",
      on: connection,
      with: [sqlight.text(token)],
      expecting: int_decoder(),
    )
  {
    Ok([count]) -> Ok(count > 0)
    Ok(_) -> Ok(False)
    Error(error) -> Error(error)
  }
}

pub fn delete_session(
  connection: sqlight.Connection,
  token: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "delete from console_sessions where token = ?",
      on: connection,
      with: [sqlight.text(token)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn verify_password(
  connection: sqlight.Connection,
  username: String,
  password: String,
) -> Result(Option(user.User), sqlight.Error) {
  case
    sqlight.query(
      "select password_hash from users where username = ?",
      on: connection,
      with: [sqlight.text(username)],
      expecting: password_hash_decoder(),
    )
  {
    Ok([stored]) ->
      case check_password(stored, password) {
        True -> get_by_username(connection, username)
        False -> Ok(None)
      }
    Ok(_) -> {
      // Same PBKDF2 work for an unknown username, so response time does
      // not reveal which usernames exist.
      let _ = check_password(dummy_hash, password)
      Ok(None)
    }
    Error(error) -> Error(error)
  }
}

/// A well-formed hash that matches no password, for equal-time misses.
const dummy_hash =
  "00000000000000000000000000000000:210000:0000000000000000000000000000000000000000000000000000000000000000"

/// Failed sign-ins allowed per username, and in total, before login is
/// refused for a while. The machine token keeps working throughout.
pub const max_failures_per_user = 5

pub const failure_window_s = 900

pub const max_failures_total = 30

pub const total_window_s = 60

/// Is login currently refused for this username?
pub fn login_locked(
  connection: sqlight.Connection,
  username: String,
) -> Result(Bool, sqlight.Error) {
  let decoder = {
    use user_failures <- decode.field(0, decode.int)
    use all_failures <- decode.field(1, decode.int)
    decode.success(#(user_failures, all_failures))
  }
  case
    sqlight.query(
      "select
         coalesce(sum(username = ? and at > unixepoch() - ?), 0),
         coalesce(sum(at > unixepoch() - ?), 0)
       from login_failures where at > unixepoch() - ?",
      on: connection,
      with: [
        sqlight.text(string.lowercase(username)),
        sqlight.int(failure_window_s),
        sqlight.int(total_window_s),
        sqlight.int(int.max(failure_window_s, total_window_s)),
      ],
      expecting: decoder,
    )
  {
    Ok([#(user_failures, all_failures)]) ->
      Ok(
        user_failures >= max_failures_per_user
        || all_failures >= max_failures_total,
      )
    Ok(_) -> Error(unexpected("login failure query returned no row"))
    Error(error) -> Error(error)
  }
}

pub fn record_login_failure(
  connection: sqlight.Connection,
  username: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "insert into login_failures (username) values (?)",
      on: connection,
      with: [sqlight.text(string.lowercase(username))],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn clear_login_failures(
  connection: sqlight.Connection,
  username: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "delete from login_failures where username = ?",
      on: connection,
      with: [sqlight.text(string.lowercase(username))],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

fn valid_credentials(username: String, password: String) -> Bool {
  string.length(username) >= 2
  && string.length(username) <= 80
  && string.length(password) >= 12
}

fn hash_password(password: String) -> String {
  let iterations = 210_000
  let salt = crypto.strong_random_bytes(16)
  let digest =
    pbkdf2_sha256(bit_array.from_string(password), salt, iterations, 32)
  hex_encode(salt)
  <> ":"
  <> int.to_string(iterations)
  <> ":"
  <> hex_encode(digest)
}

fn check_password(stored: String, password: String) -> Bool {
  case string.split(stored, ":") {
    [salt_hex, iterations_s, expected_hex] -> {
      case
        hex_decode(salt_hex),
        int.parse(iterations_s),
        hex_decode(expected_hex)
      {
        Ok(salt), Ok(iterations), Ok(expected) -> {
          let actual =
            pbkdf2_sha256(bit_array.from_string(password), salt, iterations, 32)
          crypto.secure_compare(actual, expected)
        }
        _, _, _ -> False
      }
    }
    _ -> False
  }
}

fn password_hash_decoder() -> decode.Decoder(String) {
  use value <- decode.field(0, decode.string)
  decode.success(value)
}

/// Console session tokens expire naturally; this best-effort cleanup keeps
/// the table bounded and can be called on login/bootstrap.
pub fn prune_expired(
  connection: sqlight.Connection,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "delete from console_sessions where expires_at <= datetime('now')",
      on: connection,
      with: [],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Summaries are safe to expose to authenticated operators.
pub fn usernames(users: List(user.User)) -> List(String) {
  list.map(users, fn(user) { user.username })
}
