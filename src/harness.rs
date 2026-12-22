//! Data-driven harness registry (`HarnessSpec`): built-in defaults for
//! claude, codex, pi, omp, and agy, plus user-extensible overrides and custom
//! harnesses loaded from `~/.config/gentrail/harnesses.json`.

use crate::report::{ProjectMetrics, Report};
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
                let entry = json!({
                    "matcher": "*",
                    "hooks": [{ "type": "command", "command": command_str }]
                });
                let hooks_obj = root
                    .as_object_mut()
                    .ok_or("hook config must be a JSON object")?
                    .entry("hooks")
                    .or_insert_with(|| json!({}));
                let list = hooks_obj
                    .as_object_mut()
                    .ok_or("hooks field must be a JSON object")?
                    .entry(&hook.event_key)
                    .or_insert_with(|| json!([]));
                let arr = list
                    .as_array_mut()
                    .ok_or("hook event list must be a JSON array")?;
                arr.retain(|item| !item.to_string().contains("gentrail"));
                arr.push(entry);
                let encoded = serde_json::to_string_pretty(&root)
                    .map_err(|e| format!("encode hook config: {e}"))?;
                fs::write(&target, encoded)
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
            }
            HookAdapter::JsExtension => {
                let js = format!(
                    "import {{ spawnSync }} from 'node:child_process';\n\
                     export default function(api) {{\n\
                       api.on('tool_call', (ev) => {{\n\
                         const res = spawnSync({bin:?}, ['hook', '--scope', 'user', '--mode', {mode:?}], {{\n\
                           input: JSON.stringify({{ hook_event_name: 'PreToolUse', tool_name: ev.toolName, tool_input: ev.input }}),\n\
                           encoding: 'utf8', timeout: 1500\n\
                         }});\n\
                         if (res.status === 2) return {{ block: true, reason: (res.stderr || '').trim() || 'Blocked by Gentrail' }};\n\
                       }});\n\
                     }}\n",
                    bin = gentrail_bin.to_string_lossy(),
                    mode = mode,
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
    /// merging tool call / error / token counts into `report`.
    pub(crate) fn scan_generic_jsonl(&self, home: &Path, report: &mut Report) {
        if self.sessions.format != SessionFormat::Jsonl {
            return;
        }
        for rel in &self.sessions.roots {
            let root = home.join(rel);
            let Ok(entries) = fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                    continue;
                }
                let Ok(file) = fs::File::open(&path) else {
                    continue;
                };
                report.coverage.files += 1;
                let mut metrics = ProjectMetrics {
                    sessions: 1,
                    ..ProjectMetrics::default()
                };
                let mut project_name = self.id.clone();
                for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
                    let Ok(line) = line else {
                        continue;
                    };
                    let Ok(val) = serde_json::from_str::<Value>(&line) else {
                        continue;
                    };
                    if let Some(path_expr) = &self.sessions.field_map.cwd
                        && let Some(cwd) = lookup_path(&val, path_expr).and_then(Value::as_str)
                        && let Some(name) = Path::new(cwd).file_name().and_then(|n| n.to_str())
                    {
                        project_name = name.to_owned();
                    }
                    if let Some(path_expr) = &self.sessions.field_map.tool_name
                        && lookup_path(&val, path_expr)
                            .and_then(Value::as_str)
                            .is_some()
                    {
                        metrics.tool_calls += 1;
                    }
                    if let Some(path_expr) = &self.sessions.field_map.is_error
                        && lookup_path(&val, path_expr).and_then(Value::as_bool) == Some(true)
                    {
                        metrics.failed_tool_calls += 1;
                    }
                    if let Some(path_expr) = &self.sessions.field_map.tokens_in
                        && let Some(n) = lookup_path(&val, path_expr).and_then(Value::as_u64)
                    {
                        metrics.input_tokens = metrics.input_tokens.saturating_add(n);
                    }
                    if let Some(path_expr) = &self.sessions.field_map.tokens_out
                        && let Some(n) = lookup_path(&val, path_expr).and_then(Value::as_u64)
                    {
                        metrics.output_tokens = metrics.output_tokens.saturating_add(n);
                    }
                }
                report
                    .projects
                    .entry(project_name)
                    .or_default()
                    .merge(&metrics);
            }
        }
    }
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
                    roots: vec![".codex/sessions".into()],
                    format: SessionFormat::Jsonl,
                    field_map: FieldMap::default(),
                },
                hooks: Some(HookSpec {
                    adapter: HookAdapter::JsonCommand,
                    config_path: ".codex/hooks.json".into(),
                    event_key: "PreToolUse".into(),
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
                    config_path: ".gemini/antigravity/settings.json".into(),
                    event_key: "PreToolUse".into(),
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
                            "cwd": "meta.cwd"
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
                }
            }))?,
        )?;

        let reg = HarnessRegistry::load(home)?;
        let spec = reg.get("opencode").ok_or("missing opencode")?;
        assert_eq!(spec.label, "OpenCode");
        assert!(!spec.builtin);

        // Hook install via generic adapter
        let installed = spec.install_hook(home, Path::new("/usr/local/bin/gentrail"), "enforce")?;
        let hook_json = fs::read_to_string(&installed)?;
        assert!(hook_json.contains("gentrail hook --scope user --mode enforce"));

        // Generic JSONL session scan
        let sess_dir = home.join(".local/share/opencode/sessions");
        fs::create_dir_all(&sess_dir)?;
        fs::write(
            sess_dir.join("s1.jsonl"),
            concat!(
                r#"{"meta":{"cwd":"/work/my-app"},"tool":{"name":"bash"},"result":{"error":true},"usage":{"input":100,"output":50}}"#,
                "\n",
                r#"{"tool":{"name":"read"},"result":{"error":false},"usage":{"input":200,"output":25}}"#,
                "\n"
            ),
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
        assert_eq!(proj.tool_calls, 2);
        assert_eq!(proj.failed_tool_calls, 1);
        assert_eq!(proj.input_tokens, 300);
        assert_eq!(proj.output_tokens, 75);
        Ok(())
    }
}
