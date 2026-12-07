//// Campaigns and device bridge inventory (phase 8).

import gleam/dynamic/decode
import gleam/json
import gleam/option.{type Option}

pub type Campaign {
  Campaign(
    id: Int,
    project_id: Int,
    name: String,
    objective: String,
    status: String,
    created_at: String,
  )
}

pub type CampaignTarget {
  CampaignTarget(
    id: Int,
    campaign_id: Int,
    asset_id: Option(Int),
    target: String,
    status: String,
    task_id: Option(Int),
    created_at: String,
  )
}

pub type Device {
  Device(
    id: Int,
    project_id: Option(Int),
    platform: String,
    serial: String,
    label: String,
    status: String,
    created_at: String,
  )
}

pub fn campaign_decoder() -> decode.Decoder(Campaign) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.int)
  use name <- decode.field(2, decode.string)
  use objective <- decode.field(3, decode.string)
  use status <- decode.field(4, decode.string)
  use created_at <- decode.field(5, decode.string)
  decode.success(Campaign(
    id:,
    project_id:,
    name:,
    objective:,
    status:,
    created_at:,
  ))
}

pub fn target_decoder() -> decode.Decoder(CampaignTarget) {
  use id <- decode.field(0, decode.int)
  use campaign_id <- decode.field(1, decode.int)
  use asset_id <- decode.field(2, decode.optional(decode.int))
  use target <- decode.field(3, decode.string)
  use status <- decode.field(4, decode.string)
  use task_id <- decode.field(5, decode.optional(decode.int))
  use created_at <- decode.field(6, decode.string)
  decode.success(CampaignTarget(
    id:,
    campaign_id:,
    asset_id:,
    target:,
    status:,
    task_id:,
    created_at:,
  ))
}

pub fn device_decoder() -> decode.Decoder(Device) {
  use id <- decode.field(0, decode.int)
  use project_id <- decode.field(1, decode.optional(decode.int))
  use platform <- decode.field(2, decode.string)
  use serial <- decode.field(3, decode.string)
  use label <- decode.field(4, decode.string)
  use status <- decode.field(5, decode.string)
  use created_at <- decode.field(6, decode.string)
  decode.success(Device(
    id:,
    project_id:,
    platform:,
    serial:,
    label:,
    status:,
    created_at:,
  ))
}

pub fn campaign_to_json(campaign: Campaign) -> json.Json {
  json.object([
    #("id", json.int(campaign.id)),
    #("project_id", json.int(campaign.project_id)),
    #("name", json.string(campaign.name)),
    #("objective", json.string(campaign.objective)),
    #("status", json.string(campaign.status)),
    #("created_at", json.string(campaign.created_at)),
  ])
}

pub fn target_to_json(target: CampaignTarget) -> json.Json {
  json.object([
    #("id", json.int(target.id)),
    #("campaign_id", json.int(target.campaign_id)),
    #("asset_id", json.nullable(target.asset_id, json.int)),
    #("target", json.string(target.target)),
    #("status", json.string(target.status)),
    #("task_id", json.nullable(target.task_id, json.int)),
    #("created_at", json.string(target.created_at)),
  ])
}

pub fn device_to_json(device: Device) -> json.Json {
  json.object([
    #("id", json.int(device.id)),
    #("project_id", json.nullable(device.project_id, json.int)),
    #("platform", json.string(device.platform)),
    #("serial", json.string(device.serial)),
    #("label", json.string(device.label)),
    #("status", json.string(device.status)),
    #("created_at", json.string(device.created_at)),
  ])
}
