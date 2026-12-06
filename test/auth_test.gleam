//// Tests for the API token gate.

import gleam/http/request
import gleam/string
import gleam_sentinel/web/auth
import gleeunit/should
import simplifile

const dir = "tmp-auth-test"

pub fn token_is_created_and_stable_test() {
  let _ = simplifile.delete(dir <> "/sentinel.token")
  let first = auth.ensure_token(dir)
  let second = auth.ensure_token(dir)
  case first, second {
    Ok(a), Ok(b) -> {
      { string.length(a) > 20 } |> should.be_true
      a |> should.equal(b)
    }
    _, _ -> should.fail()
  }
  let _ = simplifile.delete(dir <> "/sentinel.token")
  let _ = simplifile.delete(dir)
  Nil
}

pub fn open_routes_test() {
  auth.is_open_route([]) |> should.be_true
  auth.is_open_route(["api", "health"]) |> should.be_true
  auth.is_open_route(["api", "version"]) |> should.be_true
  auth.is_open_route(["api", "projects"]) |> should.be_false
  auth.is_open_route(["api", "approvals", "1", "decision"]) |> should.be_false
}

pub fn authorised_accepts_valid_bearer_test() {
  let request =
    request.new()
    |> request.set_header("authorization", "Bearer abc123")
  auth.authorised(request, "abc123") |> should.be_true
}

pub fn authorised_rejects_wrong_or_missing_test() {
  let wrong =
    request.new()
    |> request.set_header("authorization", "Bearer abc123")
  auth.authorised(wrong, "def456") |> should.be_false

  let missing = request.new()
  auth.authorised(missing, "def456") |> should.be_false

  let lower_scheme =
    request.new()
    |> request.set_header("authorization", "bearer abc123")
  auth.authorised(lower_scheme, "abc123") |> should.be_true
}

pub fn authorised_fails_closed_on_empty_token_test() {
  let empty_bearer =
    request.new()
    |> request.set_header("authorization", "Bearer ")
  auth.authorised(empty_bearer, "") |> should.be_false

  let plain =
    request.new()
    |> request.set_header("authorization", "Bearer abc123")
  auth.authorised(plain, "") |> should.be_false
}
