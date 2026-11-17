//// The agent scaffold: the chat-driven test agent the console drives.
////
//// This module fixes the *shape* of the agent contract now so the web
//// layer, store and orchestrator are built against it:
////
//// - messages with roles, mirroring the reference system's chat + tool
////   call transcript,
//// - a declarative tool registry the future LLM runtime will advertise,
//// - every tool execution proposed by the agent flows through the
////   approval store before running (see `model/approval`).
////
//// Phase 6 fills in `run_step`: streaming chat completion from a
//// configured model endpoint, ToolChoice loop, supervision of stuck
//// sessions, and continuation of goals across restarts.

import gleam/json

pub type Role {
  System
  User
  Assistant
  Tool
}

pub type ChatMessage {
  ChatMessage(role: Role, content: String)
}

/// A tool the agent can call. Like the reference system's POC / fuzz /
/// project tools, these are the named capabilities advertised to the
/// model; executions are recorded and approvals requested for anything
/// side-effecting.
pub type ToolSpec {
  ToolSpec(
    name: String,
    description: String,
    parameters_json: String,
    /// Side-effecting tools are gated by the approval workflow before
    /// they may run.
    requires_approval: Bool,
  )
}

pub type AgentError {
  /// The LLM runtime is not wired up yet (phase 6).
  RuntimeNotConfigured
}

/// The tool registry the scaffold ships with. Names are already tied to
/// the modules that will implement them, keeping phase 6 mechanical.
pub fn default_tools() -> List(ToolSpec) {
  [
    ToolSpec(
      name: "list_projects",
      description: "List projects with their run/stat status.",
      parameters_json: "{}",
      requires_approval: False,
    ),
    ToolSpec(
      name: "add_finding",
      description:
        "Record a vulnerability finding for a project with severity and evidence.",
      parameters_json:
        "{\"project_id\": \"int\", \"title\": \"string\", \"severity\": \"string\"}",
      requires_approval: False,
    ),
    ToolSpec(
      name: "search_pocs",
      description: "Search the POC (Nuclei template) library.",
      parameters_json: "{\"query\": \"string\"}",
      requires_approval: False,
    ),
    ToolSpec(
      name: "send_raw_http",
      description: "Send a raw HTTP request from the WebFuzz engine.",
      parameters_json: "{\"raw\": \"string\", \"tls\": \"bool\"}",
      requires_approval: True,
    ),
    ToolSpec(
      name: "run_command",
      description: "Run a shell command inside the project workspace.",
      parameters_json: "{\"command\": \"string\"}",
      requires_approval: True,
    ),
  ]
}

/// One agent turn. With the runtime unwired every session answers with
/// this error, which the API translates into a transparent
/// "agent runtime pending" response rather than a fake answer.
pub fn run_step(messages: List(ChatMessage)) -> Result(ChatMessage, AgentError) {
  // accept messages now so the conversation API is stable when the
  // model runtime arrives in phase 6.
  let _ = messages
  Error(RuntimeNotConfigured)
}

/// JSON shape of a tool spec (for registry endpoints and phase 6 prompt
/// assembly). Parameters stay a string, as OpenAI-style tool schemas are
/// JSON-in-JSON.
pub fn tool_to_json(tool: ToolSpec) -> json.Json {
  json.object([
    #("name", json.string(tool.name)),
    #("description", json.string(tool.description)),
    #("parameters", json.string(tool.parameters_json)),
    #("requires_approval", json.bool(tool.requires_approval)),
  ])
}
