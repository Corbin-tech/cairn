//// Store: the per-project asset library.

import gleam/dynamic/decode
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam_sentinel/model/asset
import gleam_sentinel/store/sql.{nil_decoder, unexpected}
import sqlight

/// Optional filters for the asset listing: exact kind, JSON-array tag
/// membership, and a substring value match.
pub type Filters {
  Filters(kind: Option(String), tag: Option(String), value: Option(String))
}

pub fn no_filters() -> Filters {
  Filters(kind: None, tag: None, value: None)
}

/// List a project's assets with optional filters. The SQL structure is
/// fixed per filter combination and all values are bound parameters.
pub fn search(
  connection: sqlight.Connection,
  project_id: Int,
  filters: Filters,
) -> Result(List(asset.Asset), sqlight.Error) {
  let #(kind_clause, kind_args) = case filters.kind {
    Some(kind) -> #(" and kind = ?", [sqlight.text(kind)])
    None -> #("", [])
  }
  let #(tag_clause, tag_args) = case filters.tag {
    Some(tag) ->
      // Tags are JSON arrays: match a quoted element to avoid
      // substring collisions with other tags.
      #(" and tags like ?", [sqlight.text("%\"" <> tag <> "\"%")])
    None -> #("", [])
  }
  let #(value_clause, value_args) = case filters.value {
    Some(value) -> #(" and value like ?", [sqlight.text("%" <> value <> "%")])
    None -> #("", [])
  }
  sqlight.query(
    "select id, project_id, kind, value, tags, notes, created_at
     from assets where project_id = ?"
    <> kind_clause
    <> tag_clause
    <> value_clause
    <> " order by created_at desc limit 500",
    on: connection,
    with: [
      sqlight.int(project_id),
      ..list.flatten([kind_args, tag_args, value_args])
    ],
    expecting: asset.decoder(),
  )
}

pub fn list_by_project(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(asset.Asset), sqlight.Error) {
  sqlight.query(
    "select id, project_id, kind, value, tags, notes, created_at
     from assets where project_id = ? order by created_at desc",
    on: connection,
    with: [sqlight.int(project_id)],
    expecting: asset.decoder(),
  )
}

pub fn get(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(asset.Asset), sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, kind, value, tags, notes, created_at
       from assets where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: asset.decoder(),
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
  project_id: Int,
  kind: asset.Kind,
  value: String,
  tags: List(String),
  notes: String,
) -> Result(asset.Asset, sqlight.Error) {
  case
    sqlight.query(
      "insert into assets (project_id, kind, value, tags, notes)
       values (?, ?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(project_id),
        sqlight.text(asset.kind_to_string(kind)),
        sqlight.text(value),
        sqlight.text(asset.encode_tags(tags)),
        sqlight.text(notes),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last(connection)
    Error(error) -> Error(error)
  }
}

pub fn delete(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "delete from assets where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

fn fetch_last(
  connection: sqlight.Connection,
) -> Result(asset.Asset, sqlight.Error) {
  case
    sqlight.query(
      "select last_insert_rowid()",
      on: connection,
      with: [],
      expecting: int_decoder(),
    )
  {
    Ok([id]) ->
      case get(connection, id) {
        Ok(Some(found)) -> Ok(found)
        Ok(None) -> Error(unexpected("inserted asset could not be read back"))
        Error(error) -> Error(error)
      }
    Ok(_) -> Error(unexpected("no row for last_insert_rowid()"))
    Error(error) -> Error(error)
  }
}

fn int_decoder() -> decode.Decoder(Int) {
  use id <- decode.field(0, decode.int)
  decode.success(id)
}
