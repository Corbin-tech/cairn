//// Store: captured and sent HTTP flows (MITM + WebFuzz history).

import gleam/option.{type Option}
import gleam_sentinel/model/flow
import gleam_sentinel/store/sql.{unexpected}
import sqlight

pub fn record(
  connection: sqlight.Connection,
  project_id: Option(Int),
  source: flow.Source,
  method: String,
  url: String,
  status_code: Option(Int),
  request_raw: String,
  response_raw: Option(String),
) -> Result(flow.Flow, sqlight.Error) {
  case
    sqlight.query(
      "insert into flows (project_id, source, method, url, status_code,
                          request_raw, response_raw)
       values (?, ?, ?, ?, ?, ?, ?)
       returning id, project_id, source, method, url, status_code, request_raw, response_raw, created_at",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(flow.source_to_string(source)),
        sqlight.text(method),
        sqlight.text(url),
        sqlight.nullable(sqlight.int, status_code),
        sqlight.text(request_raw),
        sqlight.nullable(sqlight.text, response_raw),
      ],
      expecting: flow.decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn list_by_project(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(flow.Flow), sqlight.Error) {
  sqlight.query(
    "select id, project_id, source, method, url, status_code, request_raw,
            response_raw, created_at
     from flows where project_id = ? order by id desc limit 200",
    on: connection,
    with: [sqlight.int(project_id)],
    expecting: flow.decoder(),
  )
}

pub fn list(
  connection: sqlight.Connection,
  limit: Int,
) -> Result(List(flow.Flow), sqlight.Error) {
  sqlight.query(
    "select id, project_id, source, method, url, status_code, request_raw,
            response_raw, created_at
     from flows order by id desc limit ?",
    on: connection,
    with: [sqlight.int(limit)],
    expecting: flow.decoder(),
  )
}
