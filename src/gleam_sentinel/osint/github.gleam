//// GitHub commit polling for the OSINT watcher.

import envoy
import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/result
import gleam/string
import gleam/uri

pub type Commit {
  Commit(sha: String, message: String)
}

pub type PollError {
  HttpFailed(reason: String)
  DecodeFailed
  InvalidUtf8
}

type HackneyResponse =
  Result(#(Int, List(#(String, String)), BitArray), String)

@external(erlang, "sentinel_http_ffi", "request")
fn ffi_request(
  method: String,
  url: String,
  headers: List(#(String, String)),
  body: String,
  proxy_url: String,
) -> HackneyResponse

/// Fetch the newest commits for `owner/repo` on a branch. GitHub's unauthenticated
/// API is sufficient for public watches; `GITHUB_TOKEN` is used when present.
pub fn commits(
  repo: String,
  branch: String,
  per_page: Int,
) -> Result(List(Commit), PollError) {
  commits_page(repo, branch, per_page, 1)
}

pub fn commits_page(
  repo: String,
  branch: String,
  per_page: Int,
  page: Int,
) -> Result(List(Commit), PollError) {
  let url =
    "https://api.github.com/repos/"
    <> repo
    <> "/commits?sha="
    <> uri.percent_encode(branch)
    <> "&per_page="
    <> int.to_string(per_page)
    <> "&page="
    <> int.to_string(page)
  let auth_headers = case envoy.get("GITHUB_TOKEN") {
    Ok(token) if token != "" -> [#("authorization", "Bearer " <> token)]
    _ -> []
  }
  let headers =
    list.append(
      [
        #("user-agent", "gleam-sentinel/0.1"),
        #("accept", "application/vnd.github+json"),
      ],
      auth_headers,
    )
  use #(status, _, body_bits) <- result.try(
    ffi_request("GET", url, headers, "", "") |> result.map_error(HttpFailed),
  )
  case status >= 200 && status < 300 {
    False ->
      Error(HttpFailed("github returned status " <> int.to_string(status)))
    True ->
      case bit_array.to_string(body_bits) {
        Error(_) -> Error(InvalidUtf8)
        Ok(body) ->
          json.parse(from: body, using: decode.list(commit_decoder()))
          |> result.replace_error(DecodeFailed)
      }
  }
}

fn commit_decoder() -> decode.Decoder(Commit) {
  use sha <- decode.field("sha", decode.string)
  use message <- decode.field("commit", commit_message_decoder())
  decode.success(Commit(sha:, message:))
}

fn commit_message_decoder() -> decode.Decoder(String) {
  use message <- decode.field("message", decode.string)
  decode.success(message)
}

/// Fetch pages of commits until `last_seen` is encountered or a bounded
/// backlog is reached. The result remains newest-first.
pub fn commits_since(
  repo: String,
  branch: String,
  last_seen: String,
) -> Result(List(Commit), PollError) {
  collect_since(repo, branch, last_seen, 1, [])
}

fn collect_since(
  repo: String,
  branch: String,
  last_seen: String,
  page: Int,
  acc: List(Commit),
) -> Result(List(Commit), PollError) {
  use commits <- result.try(commits_page(repo, branch, 100, page))
  let combined = list.unique(list.append(acc, commits))
  let found = list.any(commits, fn(commit) { commit.sha == last_seen })
  case found, list.length(commits), page {
    True, _, _ -> Ok(combined)
    False, 100, 10 -> Ok(combined)
    False, 100, _ -> collect_since(repo, branch, last_seen, page + 1, combined)
    False, _, _ -> Ok(combined)
  }
}

/// Cheap explainable triage hint. It is a hint only; operators make the call.
pub fn verdict(message: String) -> String {
  let lower = string.lowercase(message)
  let security_terms = [
    "security", "vuln", "cve", "xss", "csrf", "ssrf", "rce", "inject",
    "auth bypass", "privilege", "sanitize", "escape", "deserial", "secret",
  ]
  case list.any(security_terms, fn(term) { string.contains(lower, term) }) {
    True -> "security-relevant"
    False -> "informational"
  }
}
