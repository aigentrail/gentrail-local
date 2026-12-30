//! Data-driven harness registry (`HarnessSpec`): built-in defaults for
//! claude, codex, pi, omp, and agy, plus user-extensible overrides and custom
//! harnesses loaded from `~/.config/gentrail/harnesses.json`.

use crate::report::{ProjectMetrics, Report};
use crate::scope::Scope;
use crate::usage::{Response, Tokens};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionFormat {
    Jsonl,
    Sqlite,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldMap {
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub is_error: Option<String>,
    #[serde(default)]
    pub tokens_in: Option<String>,
    #[serde(default)]
    pub tokens_out: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub is_subagent: Option<String>,
    #[serde(default)]
    pub parent_session_id: Option<String>,
    #[serde(default)]
    pub parent_tool_call_id: Option<String>,
    #[serde(default)]
    pub subagent_tools: Vec<String>,
    #[serde(default)]
    pub subagent_path_segment: Option<String>,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    #[serde(default)]
    pub tool_input: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

/// One JSONL record projected through a custom harness `FieldMap`. Borrowed
/// from the parsed line, so a projection never copies transcript text.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FieldRecord<'a> {
    pub tool_name: Option<&'a str>,
    pub tool_call_id: Option<&'a str>,
    pub tool_input: Option<&'a Value>,
    /// `None` when the record does not say whether a tool failed.
    pub is_error: Option<bool>,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub model: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub is_subagent: bool,
    pub parent_session_id: Option<&'a str>,
    pub parent_tool_call_id: Option<&'a str>,
    pub timestamp: Option<&'a Value>,
}

impl FieldMap {
    pub fn project<'a>(&self, val: &'a Value) -> FieldRecord<'a> {
        let lookup = |expr: &Option<String>| expr.as_deref().and_then(|e| lookup_path(val, e));
        let text = |expr: &Option<String>| {
            lookup(expr)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        let count = |expr: &Option<String>| lookup(expr).and_then(Value::as_u64).unwrap_or(0);
        FieldRecord {
            tool_name: text(&self.tool_name),
            tool_call_id: text(&self.tool_call_id),
            tool_input: lookup(&self.tool_input),
            is_error: lookup(&self.is_error).and_then(Value::as_bool),
            tokens_in: count(&self.tokens_in),
            tokens_out: count(&self.tokens_out),
            model: text(&self.model),
            session_id: text(&self.session_id),
            cwd: text(&self.cwd),
            is_subagent: lookup(&self.is_subagent).and_then(Value::as_bool) == Some(true),
            parent_session_id: text(&self.parent_session_id),
            parent_tool_call_id: text(&self.parent_tool_call_id),
            timestamp: lookup(&self.timestamp).or_else(|| val.get("timestamp")),
        }
    }

    /// Whether `path` lies under the configured subagent directory segment.
    pub fn is_subagent_path(&self, path: &Path) -> bool {
        path_has_subagent_segment(path, self.subagent_path_segment.as_deref())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSpec {
    pub roots: Vec<String>,
    pub format: SessionFormat,
    #[serde(default)]
    pub field_map: FieldMap,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookAdapter {
    JsonCommand,
    JsExtension,
    McpOnly,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookSpec {
    pub adapter: HookAdapter,
    pub config_path: String,
    #[serde(default = "default_event_key")]
    pub event_key: String,
    /// Optional post-tool event key (defaults to `"PostToolUse"` when
    /// `adapter == JsonCommand` and `event_key == "PreToolUse"`). Set to `""`
    /// to disable installing a post-tool hook.
    #[serde(default)]
    pub post_event_key: Option<String>,
}

impl HookSpec {
    pub fn effective_post_event_key(&self) -> Option<&str> {
        match self.post_event_key.as_deref() {
            Some("") => None,
            Some(key) => Some(key),
            None if self.adapter == HookAdapter::JsonCommand && self.event_key == "PreToolUse" => {
                Some("PostToolUse")
            }
            None if self.adapter == HookAdapter::JsExtension && self.event_key == "tool_call" => {
                Some("tool_result")
            }
            None => None,
        }
    }
}

fn default_event_key() -> String {
    "PreToolUse".to_owned()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptVia {
    #[default]
    Arg,
    Stdin,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvokeSpec {
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub prompt_via: PromptVia,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarnessSpec {
    #[serde(default)]
    pub id: String,
    pub label: String,
    pub executable: String,
    pub sessions: SessionSpec,
    #[serde(default)]
    pub hooks: Option<HookSpec>,
    #[serde(default)]
    pub invoke: Option<InvokeSpec>,
    #[serde(skip)]
    pub builtin: bool,
}

impl HarnessSpec {
    /// Build a `Command` to invoke this harness with `prompt` (returning
    /// `(Command, write_prompt_to_stdin)`).
    pub(crate) fn invoke_command(&self, executable: &Path, prompt: &str) -> (Command, bool) {
        let mut cmd = Command::new(executable);
        let Some(invoke) = &self.invoke else {
            cmd.arg(prompt);
            return (cmd, false);
        };
        for (k, v) in &invoke.env {
            cmd.env(k, v);
        }
        for arg in &invoke.args {
            if arg == "{prompt}" {
                cmd.arg(prompt);
            } else {
                cmd.arg(arg);
            }
        }
        (cmd, invoke.prompt_via == PromptVia::Stdin)
    }

    /// Install a Gentrail hook for a custom harness using its declared `HookAdapter`.
    pub fn install_hook(
        &self,
        home: &Path,
        gentrail_bin: &Path,
        mode: &str,
    ) -> Result<PathBuf, String> {
        let Some(hook) = &self.hooks else {
            return Err(format!(
                "harness '{}' has no hook adapter configured",
                self.id
            ));
        };
        let target = home.join(&hook.config_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create hook dir: {e}"))?;
        }
        let command_str = format!("{} hook --scope user --mode {mode}", gentrail_bin.display());
        match hook.adapter {
            HookAdapter::JsonCommand => {
                let mut root: Value = if target.exists() {
                    let raw = fs::read_to_string(&target)
                        .map_err(|e| format!("read {}: {e}", target.display()))?;
                    serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
                } else {
                    json!({})
                };
                let hooks_obj = root
                    .as_object_mut()
                    .ok_or("hook config must be a JSON object")?
                    .entry("hooks")
                    .or_insert_with(|| json!({}));
                let hooks_map = hooks_obj
                    .as_object_mut()
                    .ok_or("hooks field must be a JSON object")?;
                upsert_json_command_event(hooks_map, &hook.event_key, &command_str)?;
                if let Some(post_key) = hook.effective_post_event_key()
                    && post_key != hook.event_key
                {
                    upsert_json_command_event(hooks_map, post_key, &command_str)?;
                }
                let encoded = serde_json::to_string_pretty(&root)
                    .map_err(|e| format!("encode hook config: {e}"))?;
                fs::write(&target, encoded)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
            }
            HookAdapter::JsExtension => {
                let post_block = if let Some(post_event) = hook.effective_post_event_key() {
                    format!(
                        "\n                       api.on({post_event:?}, (ev, ctx) => {{\n\
                         const isErr = ev.isError === true || ev.is_error === true;\n\
                         spawnSync({bin:?}, ['hook', '--scope', 'user', '--mode', {mode:?}], {{\n\
                           input: JSON.stringify({{\n\
                             hook_event_name: isErr ? 'PostToolUseFailure' : 'PostToolUse',\n\
                             session_id: ev.sessionId ?? ev.session_id ?? ctx?.sessionManager?.getSessionId?.(),\n\
                             parent_session_id: ev.parentSessionId ?? ev.parent_session_id,\n\
                             tool_use_id: ev.toolCallId ?? ev.tool_call_id ?? ev.toolUseId,\n\
                             parent_tool_call_id: ev.parentToolCallId ?? ev.parent_tool_call_id,\n\
                             is_subagent: ev.isSubagent ?? ev.is_subagent ?? false,\n\
                             tool_name: ev.toolName ?? ev.tool_name,\n\
                             tool_input: ev.input ?? ev.tool_input ?? {{}},\n\
                             tool_response: ev.result ?? ev.tool_response ?? (isErr ? {{ isError: true }} : {{}})\n\
                           }}),\n\
                           encoding: 'utf8', timeout: 1500\n\
                         }});\n\
                       }});\n",
                        post_event = post_event,
                        bin = gentrail_bin.to_string_lossy(),
                        mode = mode,
                    )
                } else {
                    String::new()
                };
                let js = format!(
                    "import {{ spawnSync }} from 'node:child_process';\n\
                     export default function(api) {{\n\
                       api.on({pre_event:?}, (ev, ctx) => {{\n\
                         const res = spawnSync({bin:?}, ['hook', '--scope', 'user', '--mode', {mode:?}], {{\n\
                           input: JSON.stringify({{\n\
                             hook_event_name: 'PreToolUse',\n\
                             session_id: ev.sessionId ?? ev.session_id ?? ctx?.sessionManager?.getSessionId?.(),\n\
                             parent_session_id: ev.parentSessionId ?? ev.parent_session_id,\n\
                             tool_use_id: ev.toolCallId ?? ev.tool_call_id ?? ev.toolUseId,\n\
                             parent_tool_call_id: ev.parentToolCallId ?? ev.parent_tool_call_id,\n\
                             is_subagent: ev.isSubagent ?? ev.is_subagent ?? false,\n\
                             tool_name: ev.toolName ?? ev.tool_name,\n\
                             tool_input: ev.input ?? ev.tool_input ?? {{}}\n\
                           }}),\n\
                           encoding: 'utf8', timeout: 1500\n\
                         }});\n\
                         if (res.status === 2) return {{ block: true, reason: (res.stderr || '').trim() || 'Blocked by Gentrail' }};\n\
                       }});{post_block}\
                     }}\n",
                    pre_event = hook.event_key,
                    bin = gentrail_bin.to_string_lossy(),
                    mode = mode,
                    post_block = post_block,
                );
                fs::write(&target, js).map_err(|e| format!("write {}: {e}", target.display()))?;
            }
            HookAdapter::McpOnly => {
                let mut root: Value = if target.exists() {
                    let raw = fs::read_to_string(&target)
                        .map_err(|e| format!("read {}: {e}", target.display()))?;
                    serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
                } else {
                    json!({})
                };
                let servers = root
                    .as_object_mut()
                    .ok_or("mcp config must be a JSON object")?
                    .entry("mcpServers")
                    .or_insert_with(|| json!({}));
                if let Some(map) = servers.as_object_mut() {
                    map.insert(
                        "gentrail".to_owned(),
                        json!({
                            "command": gentrail_bin.to_string_lossy(),
                            "args": ["mcp", "--scope", "user"]
                        }),
                    );
                }
                let encoded = serde_json::to_string_pretty(&root)
                    .map_err(|e| format!("encode mcp config: {e}"))?;
                fs::write(&target, encoded)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
            }
        }
        Ok(target)
    }

    /// Scan custom harness JSONL sessions using its declarative `FieldMap`,
    /// merging tool call / error / token / subagent / model counts into `report`.
    /// A narrower `scope` keeps only the sessions whose folders are all in it.
    pub(crate) fn scan_generic_jsonl(&self, home: &Path, scope: &Scope, report: &mut Report) {
        const GENERIC_SCAN_DEPTH_MAX: usize = 4;
        const GENERIC_SCAN_FILES_MAX: usize = 4096;

        if self.sessions.format != SessionFormat::Jsonl {
            return;
        }
        let mut files = Vec::new();
        for rel in &self.sessions.roots {
            let root = home.join(rel);
            collect_jsonl_files(
                &root,
                0,
                GENERIC_SCAN_DEPTH_MAX,
                GENERIC_SCAN_FILES_MAX,
                &mut files,
            );
        }
        for path in files {
            let Ok(file) = fs::File::open(&path) else {
                continue;
            };
            report.coverage.files += 1;
            let mut metrics = ProjectMetrics {
                sessions: 1,
                ..ProjectMetrics::default()
            };
            let field_map = &self.sessions.field_map;
            let mut project_name = self.id.clone();
            let mut last_model: Option<String> = None;
            let mut file_is_subagent = field_map.is_subagent_path(&path);
            let mut subagent_spawns: u32 = 0;
            // `None` until a record names a folder.
            let mut in_scope = matches!(scope, Scope::User).then_some(true);

            for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
                let Ok(line) = line else {
                    continue;
                };
                let Ok(val) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let record = field_map.project(&val);
                match scope.admits_directory(record.cwd) {
                    Ok(None) => {}
                    Ok(Some(true)) => in_scope = Some(true),
                    Ok(Some(false)) | Err(_) => {
                        in_scope = Some(false);
                        break;
                    }
                }
                if let Some(name) = record
                    .cwd
                    .and_then(|cwd| Path::new(cwd).file_name())
                    .and_then(|n| n.to_str())
                {
                    project_name = name.to_owned();
                }
                if let Some(model) = record.model {
                    metrics.add_model(model);
                    last_model = Some(model.to_owned());
                }
                if record.is_subagent
                    || record.parent_session_id.is_some()
                    || record.parent_tool_call_id.is_some()
                {
                    file_is_subagent = true;
                }
                if let Some(tool) = record.tool_name {
                    metrics.tool_calls += 1;
                    if is_subagent_tool_name(tool, &field_map.subagent_tools) {
                        subagent_spawns = subagent_spawns.saturating_add(1);
                    }
                }
                if record.is_error == Some(true) {
                    metrics.failed_tool_calls += 1;
                }
                let tokens = Tokens {
                    input: record.tokens_in,
                    output: record.tokens_out,
                    ..Tokens::default()
                };
                // Many records, such as tool results, have no counts of their own.
                if tokens.total() > 0 {
                    let response = Response {
                        model: last_model.clone(),
                        tokens,
                        // No field says that a record is one call.
                        several_calls: true,
                        ..Response::default()
                    };
                    response.add_to(&mut metrics);
                }
            }
            match in_scope {
                Some(true) => {}
                Some(false) => {
                    report.coverage.outside_scope_files += 1;
                    continue;
                }
                None => {
                    report.coverage.unsupported_files += 1;
                    continue;
                }
            }
            if metrics.usage().tokens.is_none() {
                metrics.sessions_without_usage = 1;
            }
            metrics.sub_agents = subagent_spawns.max(u32::from(file_is_subagent));
            report
                .projects
                .entry(project_name)
                .or_default()
                .merge(&metrics);
        }
    }
}

fn upsert_json_command_event(
    hooks_map: &mut serde_json::Map<String, Value>,
    event_key: &str,
    command_str: &str,
) -> Result<(), String> {
    let entry = json!({
        "matcher": "*",
        "hooks": [{ "type": "command", "command": command_str }]
    });
    let list = hooks_map
        .entry(event_key.to_owned())
        .or_insert_with(|| json!([]));
    let arr = list
        .as_array_mut()
        .ok_or("hook event list must be a JSON array")?;
    arr.retain(|item| !item.to_string().contains("gentrail"));
    arr.push(entry);
    Ok(())
}

fn collect_jsonl_files(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    limit: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > max_depth || out.len() >= limit {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    for path in children {
        if out.len() >= limit {
            break;
        }
        let Ok(child_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if child_meta.file_type().is_symlink() {
            continue;
        }
        if child_meta.is_dir() {
            collect_jsonl_files(&path, depth + 1, max_depth, limit, out);
        } else if child_meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("jsonl")
        {
            out.push(path);
        }
    }
}

fn path_has_subagent_segment(path: &Path, configured: Option<&str>) -> bool {
    let segment = configured
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("subagents");
    path.components()
        .any(|c| c.as_os_str().to_str().is_some_and(|s| s == segment))
}

fn is_subagent_tool_name(tool: &str, custom_tools: &[String]) -> bool {
    let lower = tool.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "task" | "agent" | "subagent" | "invoke_subagent" | "spawn_agent" | "swarm"
    ) || custom_tools
        .iter()
        .any(|candidate| candidate.trim().eq_ignore_ascii_case(&lower))
}

fn lookup_path<'a>(val: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = val;
    for part in dotted.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

#[derive(Clone, Debug)]
pub struct HarnessRegistry {
    specs: crate::structures::SlotMap<HarnessSpec>,
    by_id: BTreeMap<String, crate::structures::SlotKey>,
}

impl HarnessRegistry {
    fn insert_spec(&mut self, spec: HarnessSpec) {
        if let Some(old_key) = self.by_id.remove(&spec.id) {
            let _ = self.specs.remove(old_key);
        }
        let id = spec.id.clone();
        let key = self.specs.insert(spec);
        self.by_id.insert(id, key);
    }

    pub fn builtins() -> Self {
        let mut reg = Self {
            specs: crate::structures::SlotMap::new(),
            by_id: BTreeMap::new(),
        };
        for mut spec in [
            HarnessSpec {
                id: "claude".into(),
                label: "Claude Code".into(),
                executable: "claude".into(),
                sessions: SessionSpec {
                    roots: vec![".claude/projects".into()],
                    format: SessionFormat::Jsonl,
                    field_map: FieldMap::default(),
                },
                hooks: Some(HookSpec {
                    adapter: HookAdapter::JsonCommand,
                    config_path: ".claude/settings.json".into(),
                    event_key: "PreToolUse".into(),
                    post_event_key: Some("PostToolUse".into()),
                }),
                invoke: Some(InvokeSpec {
                    args: vec![
                        "--print".into(),
                        "--no-session-persistence".into(),
                        "{prompt}".into(),
                    ],
                    prompt_via: PromptVia::Arg,
                    env: BTreeMap::new(),
                }),
                builtin: true,
            },
            HarnessSpec {
                id: "codex".into(),
                label: "Codex".into(),
                executable: "codex".into(),
                sessions: SessionSpec {
                    roots: vec![".codex/sessions".into(), ".codex/archived_sessions".into()],
                    format: SessionFormat::Jsonl,
                    field_map: FieldMap::default(),
                },
                hooks: Some(HookSpec {
                    adapter: HookAdapter::JsonCommand,
                    config_path: ".codex/hooks.json".into(),
                    event_key: "PreToolUse".into(),
                    post_event_key: Some("PostToolUse".into()),
                }),
                invoke: Some(InvokeSpec {
                    args: vec![
                        "exec".into(),
                        "--ephemeral".into(),
                        "--skip-git-repo-check".into(),
                        "-".into(),
                    ],
                    prompt_via: PromptVia::Stdin,
                    env: BTreeMap::new(),
                }),
                builtin: true,
            },
            HarnessSpec {
                id: "pi".into(),
                label: "pi".into(),
                executable: "pi".into(),
                sessions: SessionSpec {
                    roots: vec![".config/pi/sessions".into(), ".pi/agent/sessions".into()],
                    format: SessionFormat::Jsonl,
                    field_map: FieldMap::default(),
                },
                hooks: Some(HookSpec {
                    adapter: HookAdapter::JsExtension,
                    config_path: ".pi/agent/extensions/gentrail-local-user.js".into(),
                    event_key: "tool_call".into(),
                    post_event_key: Some("tool_result".into()),
                }),
                invoke: Some(InvokeSpec {
                    args: vec!["-p".into(), "--no-session".into(), "{prompt}".into()],
                    prompt_via: PromptVia::Arg,
                    env: BTreeMap::new(),
                }),
                builtin: true,
            },
            HarnessSpec {
                id: "omp".into(),
                label: "omp".into(),
                executable: "omp".into(),
                sessions: SessionSpec {
                    roots: vec![".omp/agent/sessions".into()],
                    format: SessionFormat::Jsonl,
                    field_map: FieldMap::default(),
                },
                hooks: Some(HookSpec {
                    adapter: HookAdapter::JsExtension,
                    config_path: ".omp/agent/extensions/gentrail-local-user.js".into(),
                    event_key: "tool_call".into(),
                    post_event_key: Some("tool_result".into()),
                }),
                invoke: Some(InvokeSpec {
                    args: vec![
                        "--print".into(),
                        "--no-session".into(),
                        "--no-title".into(),
                        "{prompt}".into(),
                    ],
                    prompt_via: PromptVia::Arg,
                    env: BTreeMap::from([("PI_AUTO_QA".into(), "0".into())]),
                }),
                builtin: true,
            },
            HarnessSpec {
                id: "agy".into(),
                label: "Antigravity".into(),
                executable: "agy".into(),
                sessions: SessionSpec {
                    roots: vec![
                        ".gemini/antigravity-cli/conversations".into(),
                        ".gemini/antigravity/conversations".into(),
                    ],
                    format: SessionFormat::Sqlite,
                    field_map: FieldMap::default(),
                },
                hooks: Some(HookSpec {
                    adapter: HookAdapter::JsonCommand,
                    config_path: ".gemini/config/hooks.json".into(),
                    event_key: "PreToolUse".into(),
                    post_event_key: Some("PostToolUse".into()),
                }),
                invoke: Some(InvokeSpec {
                    args: vec![
                        "--mode".into(),
                        "plan".into(),
                        "-p".into(),
                        "{prompt}".into(),
                    ],
                    prompt_via: PromptVia::Arg,
                    env: BTreeMap::new(),
                }),
                builtin: true,
            },
        ] {
            spec.builtin = true;
            reg.insert_spec(spec);
        }
        reg
    }

    /// Load built-in harnesses and merge user-defined/overridden specs from
    /// `~/.config/gentrail/harnesses.json` if present.
    pub fn load(home: &Path) -> Result<Self, String> {
        let mut reg = Self::builtins();
        let path = home.join(".config/gentrail/harnesses.json");
        if !path.exists() {
            return Ok(reg);
        }
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let overrides: BTreeMap<String, HarnessSpec> =
            serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
        for (id, mut spec) in overrides {
            spec.id = id;
            spec.builtin = false;
            reg.insert_spec(spec);
        }
        Ok(reg)
    }

    pub fn get(&self, id: &str) -> Option<&HarnessSpec> {
        let normalized = if id == "claude-code" { "claude" } else { id };
        self.by_id
            .get(normalized)
            .and_then(|&key| self.specs.get(key))
    }

    pub fn all(&self) -> impl Iterator<Item = &HarnessSpec> {
        self.by_id.values().filter_map(|&key| self.specs.get(key))
    }

    pub fn custom(&self) -> impl Iterator<Item = &HarnessSpec> {
        self.all().filter(|s| !s.builtin)
    }

    /// Return a copy-paste template for `~/.config/gentrail/harnesses.json`
    /// along with the live hook stdin/stdout JSON contract for integrators.
    pub fn schema_document() -> Value {
        json!({
            "config_path": "~/.config/gentrail/harnesses.json",
            "example_harnesses_json": {
                "my-agent": {
                    "label": "My Coding Agent",
                    "executable": "my-agent",
                    "sessions": {
                        "roots": [".local/share/my-agent/sessions"],
                        "format": "jsonl",
                        "field_map": {
                            "tool_name": "tool.name",
                            "tool_call_id": "tool.id",
                            "tool_input": "tool.input",
                            "is_error": "result.error",
                            "timestamp": "ts",
                            "tokens_in": "usage.input",
                            "tokens_out": "usage.output",
                            "cwd": "meta.cwd",
                            "model": "meta.model",
                            "session_id": "meta.session_id",
                            "is_subagent": "meta.is_subagent",
                            "parent_session_id": "meta.parent_session_id",
                            "parent_tool_call_id": "meta.parent_tool_call_id",
                            "subagent_tools": ["spawn_worker"],
                            "subagent_path_segment": "subagents"
                        }
                    },
                    "hooks": {
                        "adapter": "json_command",
                        "config_path": ".config/my-agent/settings.json",
                        "event_key": "PreToolUse",
                        "post_event_key": "PostToolUse"
                    },
                    "invoke": {
                        "args": ["--print", "{prompt}"],
                        "prompt_via": "arg",
                        "env": {}
                    }
                }
            },
            "hook_adapters": ["json_command", "js_extension", "mcp_only"],
            "live_hook_contract": {
                "command": "gentrail hook --scope user --mode observe|enforce",
                "stdin_event": {
                    "hook_event_name": "PreToolUse | PostToolUse | PostToolUseFailure",
                    "session_id": "current-session-id",
                    "parent_session_id": "optional-parent-session-id-for-subagents",
                    "tool_use_id": "native-tool-call-id",
                    "parent_tool_call_id": "optional-parent-tool-call-id-for-subagents",
                    "is_subagent": false,
                    "tool_name": "bash",
                    "tool_input": { "command": "cargo test" },
                    "tool_response": { "isError": false }
                },
                "exit_codes": {
                    "0": "allow or warn (warn prints hookSpecificOutput JSON to stdout)",
                    "2": "block in enforce mode (reason printed to stderr)"
                }
            }
        })
    }
}

#[derive(Serialize)]
pub struct HarnessSummary<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub executable: &'a str,
    pub builtin: bool,
    pub sessions: &'a SessionSpec,
    pub hooks: Option<&'a HookSpec>,
    pub invoke: Option<&'a InvokeSpec>,
}

impl HarnessSpec {
    pub fn summary(&self) -> HarnessSummary<'_> {
        HarnessSummary {
            id: &self.id,
            label: &self.label,
            executable: &self.executable,
            builtin: self.builtin,
            sessions: &self.sessions,
            hooks: self.hooks.as_ref(),
            invoke: self.invoke.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Integration: verifies custom harnesses.json loading, hook installation, and generic JSONL scanning.
    #[test]
    fn custom_harness_loads_installs_hook_and_scans_jsonl() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = TempDir::new()?;
        let home = dir.path();
        fs::create_dir_all(home.join(".config/gentrail"))?;
        fs::write(
            home.join(".config/gentrail/harnesses.json"),
            serde_json::to_string_pretty(&json!({
                "opencode": {
                    "label": "OpenCode",
                    "executable": "opencode",
                    "sessions": {
                        "roots": [".local/share/opencode/sessions"],
                        "format": "jsonl",
                        "field_map": {
                            "tool_name": "tool.name",
                            "is_error": "result.error",
                            "tokens_in": "usage.input",
                            "tokens_out": "usage.output",
                            "cwd": "meta.cwd",
                            "model": "meta.model",
                            "is_subagent": "meta.is_subagent",
                            "parent_session_id": "meta.parent_session_id",
                            "parent_tool_call_id": "meta.parent_tool_call_id",
                            "subagent_tools": ["delegate_worker"],
                            "subagent_path_segment": "subagents"
                        }
                    },
                    "hooks": {
                        "adapter": "json_command",
                        "config_path": ".config/opencode/settings.json"
                    },
                    "invoke": {
                        "args": ["--print", "{prompt}"],
                        "prompt_via": "arg"
                    }
                },
                "custom-js": {
                    "label": "Custom JS Agent",
                    "executable": "custom-js",
                    "sessions": {
                        "roots": [".custom-js/sessions"],
                        "format": "jsonl"
                    },
                    "hooks": {
                        "adapter": "js_extension",
                        "config_path": ".custom-js/extensions/gentrail.js",
                        "event_key": "tool_call"
                    }
                }
            }))?,
        )?;

        let reg = HarnessRegistry::load(home)?;
        let spec = reg.get("opencode").ok_or("missing opencode")?;
        assert_eq!(spec.label, "OpenCode");
        assert!(!spec.builtin);
        assert_eq!(
            reg.get("agy")
                .and_then(|s| s.hooks.as_ref())
                .map(|h| h.config_path.as_str()),
            Some(".gemini/config/hooks.json")
        );

        // Hook install via JsonCommand installs both PreToolUse and PostToolUse
        let installed = spec.install_hook(home, Path::new("/usr/local/bin/gentrail"), "enforce")?;
        let hook_val: Value = serde_json::from_str(&fs::read_to_string(&installed)?)?;
        assert!(
            hook_val["hooks"]["PreToolUse"]
                .to_string()
                .contains("gentrail hook --scope user --mode enforce")
        );
        assert!(
            hook_val["hooks"]["PostToolUse"]
                .to_string()
                .contains("gentrail hook --scope user --mode enforce")
        );

        // Hook install via JsExtension installs tool_call + tool_result with parent_tool_call_id
        let js_spec = reg.get("custom-js").ok_or("missing custom-js")?;
        let js_installed =
            js_spec.install_hook(home, Path::new("/usr/local/bin/gentrail"), "observe")?;
        let js_body = fs::read_to_string(&js_installed)?;
        assert!(js_body.contains("api.on(\"tool_call\""));
        assert!(js_body.contains("api.on(\"tool_result\""));
        assert!(js_body.contains("parent_tool_call_id"));

        // Generic JSONL session scan across nested subagent files + custom subagent tool
        let sess_dir = home.join(".local/share/opencode/sessions");
        let sub_dir = sess_dir.join("parent-1/subagents");
        fs::create_dir_all(&sub_dir)?;
        fs::write(
            sess_dir.join("s1.jsonl"),
            concat!(
                r#"{"meta":{"cwd":"/work/my-app","model":"claude-sonnet-4-6"},"tool":{"name":"delegate_worker"},"result":{"error":true},"usage":{"input":100,"output":50}}"#,
                "\n",
                r#"{"tool":{"name":"read"},"result":{"error":false},"usage":{"input":200,"output":25}}"#,
                "\n"
            ),
        )?;
        fs::write(
            sub_dir.join("worker-1.jsonl"),
            concat!(
                r#"{"meta":{"cwd":"/work/my-app","model":"claude-haiku-4-5","parent_session_id":"parent-1"},"tool":{"name":"bash"},"result":{"error":false},"usage":{"input":400,"output":60}}"#,
                "\n"
            ),
        )?;
        // This can be the total of many calls, so its long prompt has no higher price.
        fs::write(
            sess_dir.join("totals.jsonl"),
            r#"{"meta":{"cwd":"/work/totals","model":"claude-haiku-5-5"},"usage":{"input":200000}}"#,
        )?;
        let end = crate::scan::window_end(None)?;
        let analysis = crate::scan::Selection::new(
            crate::scope::Scope::User,
            end,
            crate::report::Source::ALL.to_vec(),
            None,
        )?
        .analyze(home, &|_| {})?;
        let proj = analysis
            .report
            .projects
            .get("my-app")
            .ok_or("missing my-app project")?;
        assert_eq!(proj.sessions, 2);
        assert_eq!(proj.tool_calls, 3);
        assert_eq!(proj.failed_tool_calls, 1);
        assert_eq!(proj.input_tokens, 700);
        assert_eq!(proj.output_tokens, 135);
        assert_eq!(proj.sub_agents, 2);
        assert!(proj.models.contains("claude-sonnet-4-6"));
        assert!(proj.models.contains("claude-haiku-4-5"));
        // 300 in and 75 out at $3 and $15, 400 in and 60 out at $1 and $5 per 1M.
        assert_eq!(proj.estimated_cost_micros, 2_725);
        let totals = &analysis.report.projects["totals"];
        assert_eq!(totals.estimated_cost_micros, 20_000);

        let schema = HarnessRegistry::schema_document();
        assert_eq!(
            schema["example_harnesses_json"]["my-agent"]["sessions"]["field_map"]["parent_session_id"],
            "meta.parent_session_id"
        );
        Ok(())
    }
}
