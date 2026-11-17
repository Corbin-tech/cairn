//// Store: the POC (Nuclei template) library and feed subscriptions.
////
//// The scaffold stores catalog rows; template sync from feeds — cloning a
//// subscription source and indexing its templates — lands in phase 5
//// (see docs/roadmap.md).

import gleam/dynamic/decode
import gleam/option.{type Option}
import gleam_sentinel/model/asset
import gleam_sentinel/model/poc
import gleam_sentinel/store/projects.{nil_decoder, unexpected}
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
