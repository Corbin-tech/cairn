//// Store: campaigns, campaign targets and device inventory.

import gleam/option.{type Option}
import gleam/result
import gleam_sentinel/model/campaign
import gleam_sentinel/model/task
import gleam_sentinel/store/sql.{int_decoder, unexpected}
import sqlight

pub fn create_campaign(
  connection: sqlight.Connection,
  project_id: Int,
  name: String,
  objective: String,
) -> Result(campaign.Campaign, sqlight.Error) {
  case
    sqlight.query(
      "insert into campaigns (project_id, name, objective) values (?, ?, ?)
       returning id, project_id, name, objective, status, created_at",
      on: connection,
      with: [
        sqlight.int(project_id),
        sqlight.text(name),
        sqlight.text(objective),
      ],
      expecting: campaign.campaign_decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn list_campaigns(
  connection: sqlight.Connection,
  project_id: Int,
) -> Result(List(campaign.Campaign), sqlight.Error) {
  sqlight.query(
    "select id, project_id, name, objective,
       case
         when status = 'draft' then status
         when exists (select 1 from campaign_targets ct left join tasks t on t.id = ct.task_id
                      where ct.campaign_id = campaigns.id and t.status in ('queued', 'running')) then 'running'
         when exists (select 1 from campaign_targets ct left join tasks t on t.id = ct.task_id
                      where ct.campaign_id = campaigns.id and (t.id is null or t.status = 'failed')) then 'failed'
         else 'completed'
       end,
       created_at from campaigns where project_id = ? order by id desc",
    on: connection,
    with: [sqlight.int(project_id)],
    expecting: campaign.campaign_decoder(),
  )
}

pub type LaunchError {
  NotLaunchable
  LaunchStoreError(sqlight.Error)
}

pub const max_targets = 10

pub fn launch(
  connection: sqlight.Connection,
  campaign_id: Int,
) -> Result(List(task.Task), LaunchError) {
  use launched <- result.try(
    sqlight.query(
      "update campaigns set status = 'running'
     where id = ? and status = 'draft'
       and (select count(*) from campaign_targets where campaign_id = campaigns.id) between 1 and ?
     returning id",
      on: connection,
      with: [sqlight.int(campaign_id), sqlight.int(max_targets)],
      expecting: int_decoder(),
    )
    |> result.map_error(LaunchStoreError),
  )
  case launched {
    [_] ->
      sqlight.query(
        "select t.id, t.project_id, t.kind, t.prompt, t.status, t.result, t.created_at
         from tasks t join campaign_targets ct on t.campaign_target_id = ct.id
         where ct.campaign_id = ? order by ct.id",
        on: connection,
        with: [sqlight.int(campaign_id)],
        expecting: task.decoder(),
      )
      |> result.map_error(LaunchStoreError)
    _ -> Error(NotLaunchable)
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
      "insert into campaign_targets (campaign_id, asset_id, target) values (?, ?, ?)
       returning id, campaign_id, asset_id, target, status, task_id, created_at",
      on: connection,
      with: [
        sqlight.int(campaign_id),
        sqlight.nullable(sqlight.int, asset_id),
        sqlight.text(target),
      ],
      expecting: campaign.target_decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
    Error(error) -> Error(error)
  }
}

pub fn list_targets(
  connection: sqlight.Connection,
  campaign_id: Int,
) -> Result(List(campaign.CampaignTarget), sqlight.Error) {
  sqlight.query(
    "select ct.id, ct.campaign_id, ct.asset_id, ct.target,
            coalesce(t.status, ct.status), ct.task_id, ct.created_at
     from campaign_targets ct left join tasks t on t.id = ct.task_id
     where ct.campaign_id = ? order by ct.id",
    on: connection,
    with: [sqlight.int(campaign_id)],
    expecting: campaign.target_decoder(),
  )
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
      "insert into devices (project_id, platform, serial, label) values (?, ?, ?, ?)
       returning id, project_id, platform, serial, label, status, created_at",
      on: connection,
      with: [
        sqlight.nullable(sqlight.int, project_id),
        sqlight.text(platform),
        sqlight.text(serial),
        sqlight.text(label),
      ],
      expecting: campaign.device_decoder(),
    )
  {
    Ok([created]) -> Ok(created)
    Ok(_) -> Error(unexpected("inserted row could not be read back"))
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
