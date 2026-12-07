//// POC feed synchronisation (phase 5).
////
//// Feeds may be local directories or git URLs. Templates are indexed with a
//// deliberately small Nuclei YAML front-matter reader: it understands the
//// common scalar forms (`id`, `name`, `severity`, `tags`) without claiming to
//// be a complete YAML implementation.

import envoy
import gleam/int
import gleam/list
import gleam/option.{Some}
import gleam/result
import gleam/string
import gleam_sentinel/runtime
import gleam_sentinel/store/pocs
import simplifile
import sqlight

pub type SyncError {
  FeedMissing
  FeedDisabled
  CheckoutFailed
  ReadFailed
  /// A local feed named a folder too broad to walk (`/`, a top-level
  /// folder, or the home directory itself).
  DirectoryTooBroad
}

/// Most template files indexed from one feed in one sync.
pub const max_templates = 20_000

pub type SyncSummary {
  SyncSummary(feed_id: Int, indexed: Int, source: String)
}

pub fn sync_feed(
  connection: sqlight.Connection,
  data_dir: String,
  feed_id: Int,
) -> Result(SyncSummary, SyncError) {
  use feed <- result.try(case pocs.get_feed(connection, feed_id) {
    Ok(Some(feed)) -> Ok(feed)
    _ -> Error(FeedMissing)
  })
  let #(_, _, url, enabled) = feed
  case enabled {
    False -> Error(FeedDisabled)
    True -> {
      use source <- result.try(checkout(data_dir, feed_id, url))
      case simplifile.get_files(source) {
        Error(_) -> Error(ReadFailed)
        Ok(files) -> {
          let templates =
            files
            |> list.filter(fn(path) {
              string.ends_with(path, ".yaml") || string.ends_with(path, ".yml")
            })
            |> list.take(max_templates)
          let indexed =
            list.fold(templates, 0, fn(count, path) {
              case index_template(connection, path, feed_id) {
                Ok(_) -> count + 1
                Error(_) -> count
              }
            })
          let _ = pocs.mark_feed_synced(connection, feed_id)
          Ok(SyncSummary(feed_id:, indexed:, source:))
        }
      }
    }
  }
}

fn checkout(
  data_dir: String,
  feed_id: Int,
  url: String,
) -> Result(String, SyncError) {
  case
    string.starts_with(url, "http://")
    || string.starts_with(url, "https://")
    || string.starts_with(url, "git@")
  {
    False ->
      case local_feed_allowed(url) {
        False -> Error(DirectoryTooBroad)
        True ->
          case simplifile.is_directory(url) {
            Ok(True) -> Ok(url)
            _ -> Error(CheckoutFailed)
          }
      }
    True -> {
      let absolute_data_dir = case string.starts_with(data_dir, "/") {
        True -> data_dir
        False ->
          case simplifile.current_directory() {
            Ok(cwd) -> cwd <> "/" <> data_dir
            Error(_) -> data_dir
          }
      }
      let root = absolute_data_dir <> "/poc-feeds/f" <> int.to_string(feed_id)
      let _ = simplifile.create_directory_all(root)
      let checkout = root <> "/repo"
      let command = case simplifile.is_directory(checkout <> "/.git") {
        Ok(True) ->
          "git -C " <> runtime.shell_quote(checkout) <> " pull --ff-only"
        _ ->
          "git clone --depth 1 "
          <> runtime.shell_quote(url)
          <> " "
          <> runtime.shell_quote(checkout)
      }
      // Sentinel's own fixed git command (the URL is shell-quoted), run
      // outside the sandbox because it must write under data/poc-feeds.
      case runtime.run_fixed(command, root, 30_000) {
        Ok(result) if result.exit_code == 0 -> Ok(checkout)
        _ -> Error(CheckoutFailed)
      }
    }
  }
}

/// A local feed must name a templates folder, not a place whose recursive
/// walk would cover the machine: never `/`, a top-level folder such as
/// `/home`, the home directory itself, or `.`/`..`.
pub fn local_feed_allowed(path: String) -> Bool {
  let trimmed = trim_trailing_slashes(string.trim(path))
  let home = trim_trailing_slashes(result.unwrap(envoy.get("HOME"), ""))
  let segments =
    string.split(trimmed, "/") |> list.filter(fn(part) { part != "" })
  let too_broad = case trimmed {
    "" | "." | ".." | "~" | "/" -> True
    _ ->
      { home != "" && trimmed == home }
      || { string.starts_with(trimmed, "/") && list.length(segments) < 2 }
      || list.contains(segments, "..")
  }
  !too_broad
}

fn trim_trailing_slashes(path: String) -> String {
  case path != "/" && string.ends_with(path, "/") {
    True -> trim_trailing_slashes(string.drop_end(path, 1))
    False -> path
  }
}

fn index_template(
  connection: sqlight.Connection,
  path: String,
  feed_id: Int,
) -> Result(Nil, Nil) {
  use content <- result.try(case simplifile.read(path) {
    Ok(content) -> Ok(content)
    Error(_) -> Error(Nil)
  })
  let meta = parse_template_meta(content)
  case meta.id {
    "" -> Error(Nil)
    id ->
      pocs.upsert(
        connection,
        id,
        meta.name,
        meta.severity,
        meta.tags,
        path,
        Some(feed_id),
      )
      |> result.replace_error(Nil)
  }
}

type TemplateMeta {
  TemplateMeta(id: String, name: String, severity: String, tags: List(String))
}

fn parse_template_meta(content: String) -> TemplateMeta {
  let lines = string.split(content, "\n")
  TemplateMeta(
    id: scalar(lines, "id"),
    name: scalar(lines, "name"),
    severity: scalar(lines, "severity"),
    tags: tags_scalar(lines),
  )
}

fn scalar(lines: List(String), key: String) -> String {
  case
    list.find_map(lines, fn(line) {
      let trimmed = string.trim(line)
      case string.starts_with(trimmed, key <> ":") {
        True ->
          Ok(string.trim(string.drop_start(trimmed, string.length(key) + 1)))
        False -> Error(Nil)
      }
    })
  {
    Ok(value) -> strip_yaml_quotes(value)
    Error(_) -> ""
  }
}

fn tags_scalar(lines: List(String)) -> List(String) {
  scalar(lines, "tags")
  |> string.replace("[", "")
  |> string.replace("]", "")
  |> string.split(",")
  |> list.map(string.trim)
  |> list.filter(fn(tag) { tag != "" })
}

fn strip_yaml_quotes(value: String) -> String {
  let value = string.trim(value)
  case string.starts_with(value, "\"") && string.ends_with(value, "\"") {
    True ->
      value
      |> string.drop_start(1)
      |> string.drop_end(1)
    False ->
      case string.starts_with(value, "'") && string.ends_with(value, "'") {
        True ->
          value
          |> string.drop_start(1)
          |> string.drop_end(1)
        False -> value
      }
  }
}
