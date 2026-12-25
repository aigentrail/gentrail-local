//! Minimal descriptor-backed gemini_coder.Step subset. Unknown wire fields are skipped.
use serde::Deserialize;

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Step {
    #[prost(int32, tag = "1")]
    pub kind: i32,
    #[prost(int32, tag = "4")]
    pub status: i32,
    #[prost(message, optional, tag = "5")]
    pub metadata: Option<Metadata>,
    #[prost(oneof = "Body", tags = "19, 20, 28, 47, 140")]
    pub body: Option<Body>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub(super) enum Body {
    #[prost(message, tag = "19")]
    UserInput(UserInput),
    #[prost(message, tag = "20")]
    PlannerResponse(PlannerResponse),
    #[prost(message, tag = "28")]
    RunCommand(RunCommand),
    #[prost(message, tag = "47")]
    McpTool(McpTool),
    #[prost(message, tag = "140")]
    Generic(Generic),
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Metadata {
    #[prost(message, optional, tag = "1")]
    pub created_at: Option<Timestamp>,
    #[prost(message, optional, tag = "4")]
    pub tool_call: Option<ToolCall>,
    #[prost(string, tag = "12")]
    pub generation_id: String,
    #[prost(message, optional, tag = "29")]
    pub modified_tool_call: Option<ToolCall>,
}

#[cfg(test)]
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct GenMetadataRow {
    #[prost(message, optional, tag = "1")]
    pub response: Option<GenModelResponse>,
    #[prost(string, tag = "4")]
    pub generation_id: String,
}

#[cfg(test)]
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct GenModelResponse {
    #[prost(message, optional, tag = "4")]
    pub usage: Option<GenModelUsage>,
    #[prost(string, tag = "19")]
    pub model: String,
}

#[cfg(test)]
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct GenModelUsage {
    #[prost(int64, tag = "2")]
    pub input_tokens: i64,
    #[prost(int64, tag = "3")]
    pub output_tokens: i64,
    #[prost(int64, tag = "5")]
    pub cache_read_tokens: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Timestamp {
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct ToolCall {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    #[serde(alias = "arguments_json")]
    pub arguments_json: String,
    #[prost(string, tag = "4")]
    #[serde(alias = "invalid_json_str")]
    pub invalid_json_str: String,
    #[prost(string, tag = "5")]
    #[serde(alias = "invalid_json_err")]
    pub invalid_json_err: String,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct UserInput {
    #[prost(string, tag = "1")]
    pub query: String,
    #[prost(string, tag = "2")]
    #[serde(alias = "user_response")]
    pub user_response: String,
    #[prost(message, repeated, tag = "3")]
    pub items: Vec<TextItem>,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default)]
pub(super) struct TextItem {
    #[prost(oneof = "TextBody", tags = "1, 2")]
    #[serde(flatten)]
    pub body: Option<TextBody>,
}

#[derive(Clone, PartialEq, prost::Oneof, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum TextBody {
    #[prost(string, tag = "1")]
    Text(String),
    #[prost(message, tag = "2")]
    Item(Opaque),
}

// Intentionally no interpretation of structured content or scope items.
#[derive(Clone, PartialEq, prost::Message, Deserialize)]
pub(super) struct Opaque {}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct PlannerResponse {
    #[prost(string, tag = "1")]
    pub response: String,
    #[prost(string, tag = "8")]
    #[serde(alias = "modified_response")]
    pub modified_response: String,
    #[prost(message, repeated, tag = "7")]
    #[serde(alias = "tool_calls")]
    pub tool_calls: Vec<ToolCall>,
    #[prost(message, repeated, tag = "21")]
    pub steps: Vec<Opaque>,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct RunCommand {
    #[prost(int32, optional, tag = "6")]
    #[serde(alias = "exit_code")]
    pub exit_code: Option<i32>,
    #[prost(string, tag = "4")]
    pub stdout: String,
    #[prost(string, tag = "5")]
    pub stderr: String,
    #[prost(message, optional, tag = "19")]
    #[serde(alias = "stdout_output")]
    pub stdout_output: Option<CommandOutput>,
    #[prost(message, optional, tag = "20")]
    #[serde(alias = "stderr_output")]
    pub stderr_output: Option<CommandOutput>,
    #[prost(message, optional, tag = "21")]
    #[serde(alias = "combined_output")]
    pub combined_output: Option<CommandOutput>,
    #[prost(message, optional, tag = "26")]
    #[serde(alias = "combined_output_snapshot")]
    pub combined_output_snapshot: Option<CommandOutput>,
    #[prost(bool, tag = "14")]
    #[serde(alias = "user_rejected")]
    pub user_rejected: bool,
    #[prost(bool, tag = "37")]
    #[serde(alias = "timed_out")]
    pub timed_out: bool,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default)]
pub(super) struct CommandOutput {
    #[prost(string, tag = "1")]
    pub full: String,
    #[prost(string, tag = "2")]
    pub truncated: String,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct McpTool {
    #[prost(message, optional, tag = "2")]
    #[serde(alias = "tool_call")]
    pub tool_call: Option<ToolCall>,
    #[prost(string, optional, tag = "3")]
    #[serde(alias = "result_string")]
    pub result_string: Option<String>,
    #[prost(bool, tag = "7")]
    #[serde(alias = "user_rejected")]
    pub user_rejected: bool,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default)]
pub(super) struct Generic {
    #[prost(message, optional, tag = "2")]
    pub result: Option<GenericResult>,
}

#[derive(Clone, PartialEq, prost::Message, Deserialize)]
#[serde(default)]
pub(super) struct GenericResult {
    #[prost(string, tag = "1")]
    pub result: String,
}
