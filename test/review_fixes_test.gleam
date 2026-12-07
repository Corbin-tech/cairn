//// Fixes from the code review that need no running router.

import gleam/bit_array
import gleam/option.{None, Some}
import gleam_sentinel/db
import gleam_sentinel/mitm
import gleam_sentinel/poc/sync
import gleam_sentinel/store/users
import gleeunit/should
import sqlight

pub fn first_user_creation_is_single_use_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(Some(first)) =
    users.create_first(connection, "first-operator", "correct horse battery")
  first.username |> should.equal("first-operator")
  users.create_first(connection, "second-operator", "correct horse battery")
  |> should.equal(Ok(None))
}

pub fn unknown_username_is_a_plain_miss_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  users.verify_password(connection, "nobody", "correct horse battery")
  |> should.equal(Ok(None))
}

pub fn proxy_accepts_bearer_and_basic_from_headers_only_test() {
  let basic = bit_array.base64_encode(<<"anyone:the-token":utf8>>, True)
  mitm.proxy_bearer(
    "GET http://a.test/ HTTP/1.1\r\nProxy-Authorization: Basic "
    <> basic
    <> "\r\n\r\n",
  )
  |> should.equal(Ok("the-token"))
  mitm.proxy_bearer(
    "GET http://a.test/ HTTP/1.1\r\nproxy-authorization: Bearer t2\r\n\r\n",
  )
  |> should.equal(Ok("t2"))
  // A body line that looks like the header is not a credential.
  mitm.proxy_bearer(
    "POST http://a.test/ HTTP/1.1\r\nContent-Length: 34\r\n\r\nProxy-Authorization: Bearer stolen",
  )
  |> should.equal(Error(Nil))
}

pub fn broad_local_feed_folders_are_refused_test() {
  sync.local_feed_allowed("/") |> should.be_false
  sync.local_feed_allowed("/home") |> should.be_false
  sync.local_feed_allowed("/Users/") |> should.be_false
  sync.local_feed_allowed(".") |> should.be_false
  sync.local_feed_allowed("/opt/../etc/templates") |> should.be_false
  sync.local_feed_allowed("/opt/nuclei-templates") |> should.be_true
  sync.local_feed_allowed("feeds/nuclei") |> should.be_true
}
