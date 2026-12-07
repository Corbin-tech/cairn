//// Request body decoders for the API. One place to see what each route
//// accepts; handlers translate decode failures into 400s.

import gleam/dynamic/decode
import gleam/option.{type Option, None}

pub type CredentialsInput {
  CredentialsInput(username: String, password: String)
}

pub type AssetInput {
  AssetInput(
    project_id: Int,
    kind: String,
    value: String,
    tags: List(String),
    notes: String,
  )
}

pub type FindingInput {
  FindingInput(
    project_id: Int,
    asset_id: Option(Int),
    title: String,
    severity: String,
    cvss: Option(Float),
    evidence: String,
  )
}

pub type ApprovalInput {
  ApprovalInput(
    project_id: Option(Int),
    session_id: Option(Int),
    command: String,
    reason: String,
  )
}

pub type FuzzInput {
  FuzzInput(
    raw: String,
    tls: Bool,
    project_id: Option(Int),
    egress_profile_id: Option(Int),
  )
}

pub type RunCommandInput {
  RunCommandInput(
    project_id: Int,
    session_id: Option(Int),
    command: String,
    reason: String,
    /// Requested wall-clock limit in seconds; clamped to the configured
    /// ceiling before it is recorded.
    timeout_s: Option(Int),
  )
}

pub type EgressInput {
  EgressInput(
    project_id: Int,
    name: String,
    kind: String,
    host: String,
    port: Option(Int),
    username: String,
    password: String,
  )
}

pub type NucleiRunInput {
  NucleiRunInput(
    project_id: Int,
    session_id: Option(Int),
    target: String,
    reason: String,
  )
}

pub type CampaignInput {
  CampaignInput(
    project_id: Int,
    name: String,
    objective: String,
    targets: List(String),
  )
}

pub type DeviceInput {
  DeviceInput(
    project_id: Option(Int),
    platform: String,
    serial: String,
    label: String,
  )
}

pub type MitmStartInput {
  MitmStartInput(project_id: Int, port: Int)
}

pub type ModelSettingsInput {
  ModelSettingsInput(
    provider: String,
    endpoint: Option(String),
    model: String,
    api_key: String,
  )
}

pub type OsintRepoInput {
  OsintRepoInput(repo: String, branch: String, interval_sec: Int)
}

pub type TaskInput {
  TaskInput(project_id: Option(Int), kind: String, prompt: String)
}

pub type SessionInput {
  SessionInput(project_id: Option(Int), title: String)
}

pub type EvidenceInput {
  EvidenceInput(name: String, content_b64: String, content_type: Option(String))
}

pub fn project_input_decoder() -> decode.Decoder(#(String, String)) {
  use name <- decode.field("name", decode.string)
  use description <- decode.optional_field("description", "", decode.string)
  decode.success(#(name, description))
}

pub fn status_input_decoder() -> decode.Decoder(String) {
  use status <- decode.field("status", decode.string)
  decode.success(status)
}

pub fn asset_input_decoder() -> decode.Decoder(AssetInput) {
  use project_id <- decode.field("project_id", decode.int)
  use kind <- decode.field("kind", decode.string)
  use value <- decode.field("value", decode.string)
  use tags <- decode.optional_field("tags", [], decode.list(decode.string))
  use notes <- decode.optional_field("notes", "", decode.string)
  decode.success(AssetInput(project_id:, kind:, value:, tags:, notes:))
}

pub fn finding_input_decoder() -> decode.Decoder(FindingInput) {
  use project_id <- decode.field("project_id", decode.int)
  use asset_id <- decode.optional_field(
    "asset_id",
    option.None,
    decode.optional(decode.int),
  )
  use title <- decode.field("title", decode.string)
  use severity <- decode.optional_field("severity", "info", decode.string)
  use cvss <- decode.optional_field(
    "cvss",
    option.None,
    decode.optional(decode.float),
  )
  use evidence <- decode.optional_field("evidence", "{}", decode.string)
  decode.success(FindingInput(
    project_id:,
    asset_id:,
    title:,
    severity:,
    cvss:,
    evidence:,
  ))
}

pub fn approval_input_decoder() -> decode.Decoder(ApprovalInput) {
  use project_id <- decode.optional_field(
    "project_id",
    option.None,
    decode.optional(decode.int),
  )
  use session_id <- decode.optional_field(
    "session_id",
    option.None,
    decode.optional(decode.int),
  )
  use command <- decode.field("command", decode.string)
  use reason <- decode.optional_field("reason", "", decode.string)
  decode.success(ApprovalInput(project_id:, session_id:, command:, reason:))
}

pub fn decision_input_decoder() -> decode.Decoder(String) {
  use verdict <- decode.field("verdict", decode.string)
  decode.success(verdict)
}

pub fn feed_input_decoder() -> decode.Decoder(#(String, String)) {
  use name <- decode.field("name", decode.string)
  use url <- decode.field("url", decode.string)
  decode.success(#(name, url))
}

pub fn fuzz_input_decoder() -> decode.Decoder(FuzzInput) {
  use raw <- decode.field("raw", decode.string)
  use tls <- decode.optional_field("tls", False, decode.bool)
  use project_id <- decode.optional_field(
    "project_id",
    option.None,
    decode.optional(decode.int),
  )
  use egress_profile_id <- decode.optional_field(
    "egress_profile_id",
    option.None,
    decode.optional(decode.int),
  )
  decode.success(FuzzInput(raw:, tls:, project_id:, egress_profile_id:))
}

pub fn osint_repo_input_decoder() -> decode.Decoder(OsintRepoInput) {
  use repo <- decode.field("repo", decode.string)
  use branch <- decode.optional_field("branch", "main", decode.string)
  use interval_sec <- decode.optional_field("interval_sec", 3600, decode.int)
  decode.success(OsintRepoInput(repo:, branch:, interval_sec:))
}

pub fn task_input_decoder() -> decode.Decoder(TaskInput) {
  use project_id <- decode.optional_field(
    "project_id",
    option.None,
    decode.optional(decode.int),
  )
  use kind <- decode.optional_field("kind", "test", decode.string)
  use prompt <- decode.field("prompt", decode.string)
  decode.success(TaskInput(project_id:, kind:, prompt:))
}

pub fn session_input_decoder() -> decode.Decoder(SessionInput) {
  use project_id <- decode.optional_field(
    "project_id",
    option.None,
    decode.optional(decode.int),
  )
  use title <- decode.optional_field("title", "New session", decode.string)
  decode.success(SessionInput(project_id:, title:))
}

pub fn chat_message_input_decoder() -> decode.Decoder(String) {
  use content <- decode.field("content", decode.string)
  decode.success(content)
}

pub fn evidence_input_decoder() -> decode.Decoder(EvidenceInput) {
  use name <- decode.field("name", decode.string)
  use content_b64 <- decode.field("content_b64", decode.string)
  use content_type <- decode.optional_field(
    "content_type",
    option.None,
    decode.optional(decode.string),
  )
  decode.success(EvidenceInput(name:, content_b64:, content_type:))
}

pub fn session_mode_input_decoder() -> decode.Decoder(String) {
  use mode <- decode.field("mode", decode.string)
  decode.success(mode)
}

pub fn credentials_input_decoder() -> decode.Decoder(CredentialsInput) {
  use username <- decode.field("username", decode.string)
  use password <- decode.field("password", decode.string)
  decode.success(CredentialsInput(username:, password:))
}

pub fn run_command_input_decoder() -> decode.Decoder(RunCommandInput) {
  use project_id <- decode.field("project_id", decode.int)
  use session_id <- decode.optional_field(
    "session_id",
    option.None,
    decode.optional(decode.int),
  )
  use command <- decode.field("command", decode.string)
  use reason <- decode.optional_field("reason", "", decode.string)
  use timeout_s <- decode.optional_field(
    "timeout_s",
    option.None,
    decode.optional(decode.int),
  )
  decode.success(RunCommandInput(
    project_id:,
    session_id:,
    command:,
    reason:,
    timeout_s:,
  ))
}

pub fn egress_input_decoder() -> decode.Decoder(EgressInput) {
  use project_id <- decode.field("project_id", decode.int)
  use name <- decode.field("name", decode.string)
  use kind <- decode.optional_field("kind", "http", decode.string)
  use host <- decode.optional_field("host", "", decode.string)
  use port <- decode.optional_field(
    "port",
    option.None,
    decode.optional(decode.int),
  )
  use username <- decode.optional_field("username", "", decode.string)
  use password <- decode.optional_field("password", "", decode.string)
  decode.success(EgressInput(
    project_id:,
    name:,
    kind:,
    host:,
    port:,
    username:,
    password:,
  ))
}

pub fn nuclei_run_input_decoder() -> decode.Decoder(NucleiRunInput) {
  use project_id <- decode.field("project_id", decode.int)
  use session_id <- decode.optional_field(
    "session_id",
    option.None,
    decode.optional(decode.int),
  )
  use target <- decode.field("target", decode.string)
  use reason <- decode.optional_field("reason", "", decode.string)
  decode.success(NucleiRunInput(project_id:, session_id:, target:, reason:))
}

pub fn campaign_input_decoder() -> decode.Decoder(CampaignInput) {
  use project_id <- decode.field("project_id", decode.int)
  use name <- decode.field("name", decode.string)
  use objective <- decode.optional_field("objective", "", decode.string)
  use targets <- decode.optional_field(
    "targets",
    [],
    decode.list(decode.string),
  )
  decode.success(CampaignInput(project_id:, name:, objective:, targets:))
}

pub fn device_input_decoder() -> decode.Decoder(DeviceInput) {
  use project_id <- decode.optional_field(
    "project_id",
    option.None,
    decode.optional(decode.int),
  )
  use platform <- decode.field("platform", decode.string)
  use serial <- decode.field("serial", decode.string)
  use label <- decode.optional_field("label", "", decode.string)
  decode.success(DeviceInput(project_id:, platform:, serial:, label:))
}

pub fn model_settings_input_decoder() -> decode.Decoder(ModelSettingsInput) {
  use provider <- decode.field("provider", decode.string)
  use endpoint <- decode.optional_field(
    "endpoint",
    None,
    decode.map(decode.string, option.Some),
  )
  use model <- decode.field("model", decode.string)
  use api_key <- decode.optional_field("api_key", "", decode.string)
  decode.success(ModelSettingsInput(provider:, endpoint:, model:, api_key:))
}

pub fn mitm_start_input_decoder() -> decode.Decoder(MitmStartInput) {
  use project_id <- decode.field("project_id", decode.int)
  use port <- decode.optional_field("port", 8080, decode.int)
  decode.success(MitmStartInput(project_id:, port:))
}
