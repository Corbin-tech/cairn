//// Store: campaigns, campaign targets and device inventory.

import gleam/option.{type Option, None, Some}
import gleam/result
import gleam_sentinel/model/campaign
import gleam_sentinel/store/sql.{int_decoder, nil_decoder, unexpected}
import sqlight

pub fn create_campaign(
  connection: sqlight.Connection,
  project_id: Int,
  name: String,
  objective: String,
) -> Result(campaign.Campaign, sqlight.Error) {
  case
    sqlight.query(
      "insert into campaigns (project_id, name, objective) values (?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(project_id),
        sqlight.text(name),
        sqlight.text(objective),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last_campaign(connection)
    Error(error) -> Error(error)
  }
}

pub fn list_campaigns(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(campaign.Campaign), sqlight.Error) {
  sqlight.query(
    "select id, project_id, name, objective, status, created_at
     from campaigns where project_id = ? order by id desc",
    on: connection,
    with: [sqlight.int(project_id)],
    expecting: campaign.campaign_decoder(),
  )
}

pub fn get_campaign(
  connection: sqlight.Connection,
  id: Int,
) -> Result(Option(campaign.Campaign), sqlight.Error) {
  case
    sqlight.query(
      "select id, project_id, name, objective, status, created_at
       from campaigns where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: campaign.campaign_decoder(),
    )
  {
    Ok([]) -> Ok(None)
    Ok([found]) -> Ok(Some(found))
    Ok(_) -> Ok(None)
    Error(error) -> Error(error)
  }
}

pub fn set_campaign_status(
  connection: sqlight.Connection,
  id: Int,
  status: String,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update campaigns set status = ? where id = ?",
      on: connection,
      with: [sqlight.text(status), sqlight.int(id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn add_target(
  connection: sqlight.Connection,
  campaign_id: Int,
  asset_id: Option(Int),
  target: String,
) -> Result(campaign.CampaignTarget, sqlight.Error) {
  case
    sqlight.query(
      "insert into campaign_targets (campaign_id, asset_id, target) values (?, ?, ?)",
      on: connection,
      with: [
        sqlight.int(campaign_id),
        sqlight.nullable(sqlight.int, asset_id),
        sqlight.text(target),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last_target(connection)
    Error(error) -> Error(error)
  }
}

pub fn list_targets(
  connection: sqlight.Connection,
  campaign_id: Int,
) -> Result(List(campaign.CampaignTarget), sqlight.Error) {
  sqlight.query(
    "select id, campaign_id, asset_id, target, status, task_id, created_at
     from campaign_targets where campaign_id = ? order by id",
    on: connection,
    with: [sqlight.int(campaign_id)],
    expecting: campaign.target_decoder(),
  )
}

pub fn attach_task(
  connection: sqlight.Connection,
  target_id: Int,
  task_id: Int,
) -> Result(Nil, sqlight.Error) {
  case
    sqlight.query(
      "update campaign_targets set task_id = ?, status = 'running' where id = ?",
      on: connection,
      with: [sqlight.int(task_id), sqlight.int(target_id)],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> Ok(Nil)
    Error(error) -> Error(error)
  }
}

pub fn create_device(
  connection: sqlight.Connection,
  project_id: Option(Int),
  platform: String,
  serial: String,
  label: String,
) -> Result(campaign.Device, sqlight.Error) {
  case
    sqlight.query(
      "insert into devices (project_id, platform, serial, label) values (?, ?, ?, ?)",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(platform),
        sqlight.text(serial),
        sqlight.text(label),
      ],
      expecting: nil_decoder(),
    )
  {
    Ok(_) -> fetch_last_device(connection)
    Error(error) -> Error(error)
  }
}

pub fn list_devices(
  connection: sqlight.Connection,
) -> Result(List(campaign.Device), sqlight.Error) {
  sqlight.query(
    "select id, project_id, platform, serial, label, status, created_at
     from devices order by platform, serial",
    on: connection,
    with: [],
    expecting: campaign.device_decoder(),
  )
}

fn fetch_last_campaign(
  connection: sqlight.Connection,
) -> Result(campaign.Campaign, sqlight.Error) {
  use id <- result.try(last_id(connection))
  case get_campaign(connection, id) {
    Ok(Some(found)) -> Ok(found)
    Ok(None) -> Error(unexpected("inserted campaign could not be read back"))
    Error(error) -> Error(error)
  }
}

fn fetch_last_target(
  connection: sqlight.Connection,
) -> Result(campaign.CampaignTarget, sqlight.Error) {
  use id <- result.try(last_id(connection))
  case
    sqlight.query(
      "select id, campaign_id, asset_id, target, status, task_id, created_at
       from campaign_targets where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: campaign.target_decoder(),
    )
  {
    Ok([found]) -> Ok(found)
    Ok(_) -> Error(unexpected("inserted target could not be read back"))
    Error(error) -> Error(error)
  }
}

fn fetch_last_device(
  connection: sqlight.Connection,
) -> Result(campaign.Device, sqlight.Error) {
  use id <- result.try(last_id(connection))
  case
    sqlight.query(
      "select id, project_id, platform, serial, label, status, created_at
       from devices where id = ?",
      on: connection,
      with: [sqlight.int(id)],
      expecting: campaign.device_decoder(),
    )
  {
    Ok([found]) -> Ok(found)
    Ok(_) -> Error(unexpected("inserted device could not be read back"))
    Error(error) -> Error(error)
  }
}

fn last_id(connection: sqlight.Connection) -> Result(Int, sqlight.Error) {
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
}
