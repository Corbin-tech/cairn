//// Store: the POC (Nuclei template) library and feed subscriptions.
////
//// The scaffold stores catalog rows; template sync from feeds — cloning a
//// subscription source and indexing its templates — lands in phase 5
//// (see docs/roadmap.md).

import gleam/dynamic/decode
import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/asset
import gleam_sentinel/model/poc
import gleam_sentinel/store/sql.{nil_decoder, unexpected}
import sqlight

pub fn search(
  connection: sqlight.Connection,
  query: String,
) -> Result(List(poc.Poc), sqlight.Error) {
  let pattern = "%" <> query <> "%"
  sqlight.query(
    "select id, template_id, name, severity, tags, path, feed_id, synced_at
     from pocs
     where name like ? or template_id like ? or tags like ?
     order by name asc
     limit 200",
    on: connection,
    with: [sqlight.text(pattern), sqlight.text(pattern), sqlight.text(pattern)],
    expecting: poc.decoder(),
  )
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(poc.Poc), sqlight.Error) {
  case
    sqlight.query(
      "select id, template_id, name, severity, tags, path, feed_id, synced_at
       from pocs where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: poc.decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn create(
  connection: sqlight.Connection,
  template_id: String,
  name: String,
  severity: String,
  tags: List(String),
  path: String,
  feed_id: Option(Int),
) -> Result(poc.Poc, sqlight.Error) {
  case
    sqlight.query(
      "insert into pocs (template_id, name, severity, tags, path, feed_id)
       values (?, ?, ?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.text(template_id),
        sqlight.text(name),
        sqlight.text(severity),
        sqlight.text(asset.encode_tags(tags)),
        sqlight.text(path),
        sqlight.nullable(sqlight.int, feed_id),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last(connection)
    Error(error) -> Error(error)
  }
}

pub fn get_feed(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(#(Int, String, String, Bool)), sqlight.Error) {
  case
    sqlight.query(
      "select id, name, url, enabled from poc_feeds where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: feed_decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([feed]) -> Ok(Some(feed))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

/// Insert or refresh a template catalog row, keyed by template id and feed.
pub fn upsert(
  connection: sqlight.Connection,
  template_id: String,
  name: String,
  severity: String,
  tags: List(String),
  path: String,
  feed_id: Option(Int),
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "insert into pocs (template_id, name, severity, tags, path, feed_id, synced_at)
       values (?, ?, ?, ?, ?, ?, datetime('now'))
       on conflict(template_id) do update set
         name = excluded.name,
         severity = excluded.severity,
         tags = excluded.tags,
         path = excluded.path,
         feed_id = excluded.feed_id,
         synced_at = datetime('now')",
      on: connection,
      with: [
        sqlight.text(template_id),
        sqlight.text(name),
        sqlight.text(severity),
        sqlight.text(asset.encode_tags(tags)),
        sqlight.text(path),
        sqlight.nullable(sqlight.int, feed_id),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn mark_feed_synced(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update poc_feeds set last_synced_at = datetime('now') where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

/// Feed subscription rows.
pub fn list_feeds(
  connection: sqlight.Connection,
) -> Result(List(#(Int, String, String, Bool)), sqlight.Error) {
  sqlight.query(
    "select id, name, url, enabled from poc_feeds order by id",
    on: connection,
    with: [],
    expecting: feed_decoder(),
  )
}

pub fn add_feed(
  connection: sqlight.Connection,
  name: String,
  url: String,
) -> Result(Int, sqlight.Error) {
  case
    sqlight.query(
      "insert into poc_feeds (name, url) values (?, ?)",
      on: connection,
      with: [sqlight.text(name), sqlight.text(url)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) ->
      case
        sqlight.query(
          "select last_insert_rowid()",
          on: connection,
          with: [],
          expecting: int_decoder(),
        )
      {
        Ok([id]) -> Ok(id)
        Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
        Error(error) -> Error(error)
      }
    Error(error) -> Error(error)
  }
}

fn feed_decoder() -> decode.Decoder(#(Int, String, String, Bool)) {
  use id <- decode.field(0, decode.int)
  use name <- decode.field(1, decode.string)
  use url <- decode.field(2, decode.string)
  use enabled <- decode.field(3, sqlight.decode_bool())
  decode.success(#(id, name, url, enabled))
}

fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}

fn fetch_last(
  connection: sqlight.Connection,
) -> Result(poc.Poc, sqlight.Error) {
  case
    sqlight.query(
      "select last_insert_rowid()",
      on: connection,
      with: [],
      expecting: int_decoder(),
    )
  {
    Ok([id]) ->
      case
        sqlight.query(
          "select id, template_id, name, severity, tags, path, feed_id,
                  synced_at
           from pocs where id = ?",
          on: connection,
          with: [sqlight.int(id)],
          expecting: poc.decoder(),
        )
      {
        Ok([found]) -> Ok(found)
        Ok(_) -> Error(unexpected("inserted poc could not be read back"))
        Error(error) -> Error(error)
      }
    Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
    Error(error) -> Error(error)
  }
}
