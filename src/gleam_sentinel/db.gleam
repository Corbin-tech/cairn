//// Database access and schema management.
////
//// A single SQLite file holds all Sentinel state: projects, assets,
//// findings, the POC library, OSINT watches, approvals, the audit trail,
//// captured flows and chat sessions. SQLite is a good fit for a tool that
//// runs on an operator's workstation: no server to babysit, one file to
//// back up per engagement.
////
//// Schema evolution: append new `(version, ddl)` entries to `migrations`;
//// never rewrite an applied migration. Applied versions are recorded in
//// the `schema_migrations` table.

import gleam/dynamic/decode
import gleam/list
import sqlight

/// All (version, DDL) pairs applied in order on startup.
pub const migrations = [
  #(
    1,
    "
    create table if not exists projects (
      id integer primary key autoincrement,
      name text not null unique collate nocase,
      description text not null default '',
      status text not null default 'active',
      created_at text not null default (datetime('now'))
    );

    create table if not exists assets (
      id integer primary key autoincrement,
      project_id integer not null references projects(id) on delete cascade,
      kind text not null,
      value text not null,
      tags text not null default '',
      notes text not null default '',
      created_at text not null default (datetime('now'))
    );
    create index if not exists assets_project on assets(project_id);

    create table if not exists findings (
      id integer primary key autoincrement,
      project_id integer not null references projects(id) on delete cascade,
      asset_id integer references assets(id) on delete set null,
      title text not null,
      severity text not null default 'info',
      cvss real,
      status text not null default 'open',
      evidence text not null default '{}',
      created_at text not null default (datetime('now')),
      updated_at text not null default (datetime('now'))
    );
    create index if not exists findings_project on findings(project_id);

    create table if not exists poc_feeds (
      id integer primary key autoincrement,
      name text not null,
      url text not null,
      enabled integer not null default 1,
      last_synced_at text
    );

    create table if not exists pocs (
      id integer primary key autoincrement,
      template_id text not null,
      name text not null,
      severity text not null default 'info',
      tags text not null default '',
      path text not null,
      feed_id integer references poc_feeds(id) on delete set null,
      synced_at text not null default (datetime('now'))
    );
    create index if not exists pocs_template on pocs(template_id);

    create table if not exists osint_repos (
      id integer primary key autoincrement,
      provider text not null default 'github',
      repo text not null,
      branch text not null default 'main',
      interval_sec integer not null default 3600,
      enabled integer not null default 1,
      last_seen_sha text,
      created_at text not null default (datetime('now'))
    );

    create table if not exists osint_events (
      id integer primary key autoincrement,
      repo_id integer not null references osint_repos(id) on delete cascade,
      sha text not null,
      summary text not null default '',
      verdict text not null default 'unknown',
      created_at text not null default (datetime('now'))
    );
    create index if not exists osint_events_repo on osint_events(repo_id);

    create table if not exists approvals (
      id integer primary key autoincrement,
      project_id integer references projects(id) on delete cascade,
      command text not null,
      reason text not null default '',
      mode text not null default 'manual',
      status text not null default 'pending',
      decided_at text,
      created_at text not null default (datetime('now'))
    );
    create index if not exists approvals_status on approvals(status);

    create table if not exists audit_log (
      id integer primary key autoincrement,
      actor text not null,
      action text not null,
      subject text not null default '',
      detail text not null default '',
      created_at text not null default (datetime('now'))
    );

    create table if not exists tasks (
      id integer primary key autoincrement,
      project_id integer references projects(id) on delete cascade,
      kind text not null default 'test',
      prompt text not null,
      status text not null default 'queued',
      result text,
      created_at text not null default (datetime('now')),
      updated_at text not null default (datetime('now'))
    );

    create table if not exists flows (
      id integer primary key autoincrement,
      project_id integer references projects(id) on delete cascade,
      source text not null,
      method text not null,
      url text not null,
      status_code integer,
      request_raw text not null,
      response_raw text,
      created_at text not null default (datetime('now'))
    );
    create index if not exists flows_project on flows(project_id);

    create table if not exists chat_sessions (
      id integer primary key autoincrement,
      project_id integer references projects(id) on delete cascade,
      title text not null default 'New session',
      mode text not null default 'manual',
      created_at text not null default (datetime('now'))
    );

    create table if not exists chat_messages (
      id integer primary key autoincrement,
      session_id integer not null references chat_sessions(id) on delete cascade,
      role text not null,
      content text not null,
      created_at text not null default (datetime('now'))
    );
    create index if not exists chat_messages_session on chat_messages(session_id);
    ",
  ),
  #(
    2,
    "
    create table if not exists finding_evidence (
      id integer primary key autoincrement,
      finding_id integer not null references findings(id) on delete cascade,
      name text not null,
      stored_as text not null,
      sha256 text not null,
      byte_size integer not null,
      content_type text not null default 'application/octet-stream',
      created_at text not null default (datetime('now'))
    );
    create index if not exists finding_evidence_finding on finding_evidence(finding_id);

    -- Phase 1: asset tags move from comma-separated text to JSON arrays.
    -- The `not like '[%'` guard keeps the conversion idempotent.
    update assets set tags = case
      when tags = '' then '[]'
      else '[\"' || replace(tags, ',', '\",\"') || '\"]'
    end
    where tags not like '[%';
    ",
  ),
]

/// Open (creating if needed) the database and bring its schema up to date.
pub fn open(path: String) -> Result(sqlight.Connection, sqlight.Error) {
  case sqlight.open(path) {
    Error(error) -> Error(error)
    Ok(connection) ->
      case migrate(connection) {
        Ok(_) -> Ok(connection)
        Error(error) -> Error(error)
      }
  }
}

/// Apply pragmas and any pending migrations.
pub fn migrate(connection: sqlight.Connection) -> Result(Nil, sqlight.Error) {
  case sqlight.exec("pragma foreign_keys = on;", on: connection) {
    Error(error) -> Error(error)
    Ok(_) ->
      case sqlight.exec("pragma journal_mode = wal;", on: connection) {
        Error(error) -> Error(error)
        Ok(_) ->
          // Bootstrap the bookkeeping table before anything queries it.
          case
            sqlight.exec(
              "create table if not exists schema_migrations (
                version integer primary key,
                applied_at text not null default (datetime('now'))
              );",
              on: connection,
            )
          {
            Error(error) -> Error(error)
            Ok(_) -> apply_migrations(connection, migrations)
          }
      }
  }
}

fn apply_migrations(
  connection: sqlight.Connection,
  pending: List(#(Int, String)),
) -> Result(Nil, sqlight.Error) {
  case pending {
    [] -> Ok(Nil)
    [#(version, ddl), ..rest] ->
      case is_applied(connection, version) {
        Error(error) -> Error(error)
        Ok(True) -> apply_migrations(connection, rest)
        Ok(False) ->
          case sqlight.exec(ddl, on: connection) {
            Error(error) -> Error(error)
            Ok(_) ->
              case
                sqlight.query(
                  "insert or ignore into schema_migrations (version) values (?)",
                  on: connection,
                  with: [sqlight.int(version)],
                  expecting: count_decoder(),
                )
              {
                Ok(_) -> apply_migrations(connection, rest)
                Error(error) -> Error(error)
              }
          }
      }
  }
}

fn count_decoder() -> decode.Decoder(Int) {
  use count <- decode.field(0, decode.int)
  decode.success(count)
}

/// Has `version` been recorded in `schema_migrations`?
pub fn is_applied(
  connection: sqlight.Connection,
  version: Int,
) -> Result(Bool, sqlight.Error) {
  case
    sqlight.query(
      "select count(*) as n from schema_migrations where version = ?",
      on: connection,
      with: [sqlight.int(version)],
      expecting: count_decoder(),
    )
  {
    Ok([count]) -> Ok(count > 0)
    Ok(_) -> Ok(False)
    Error(error) -> Error(error)
  }
}

/// True when every migration in `migrations` has been applied.
/// Handy in tests.
pub fn all_applied(connection: sqlight.Connection) -> Bool {
  let versions = list.map(migrations, fn(migration) { migration.0 })
  list.all(versions, fn(version) {
    case is_applied(connection, version) {
      Ok(applied) -> applied
      Error(_) -> False
    }
  })
}
