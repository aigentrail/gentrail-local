//! Native agent configuration only. No account, daemon, downloads, or agent launches.
use crate::scope::{Mode, Scope};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Install,
    Remove,
    Status,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Agent {
    Claude,
    Codex,
    Pi,
    Omp,
    Agy,
}

impl Agent {
    pub const ALL: [Self; 5] = [Self::Claude, Self::Codex, Self::Pi, Self::Omp, Self::Agy];
    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Pi => "pi",
            Self::Omp => "omp",
            Self::Agy => "Antigravity (agy)",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Selection {
    All,
    One(Agent),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Absent,
    Configured,
    Modified,
}

pub(crate) struct Update {
    pub(crate) bytes: Option<Vec<u8>>,
    pub(crate) state: State,
    mode: Option<Mode>,
}

#[derive(Serialize)]
pub struct Status {
    pub agent: Agent,
    pub scope: &'static str,
    pub state: State,
    pub mode: Option<Mode>,
}

pub fn run(
    action: Action,
    selection: Selection,
    scope: &Scope,
    mode: Mode,
    home: Option<&Path>,
) -> Result<Vec<Status>, String> {
    #[cfg(unix)]
    {
        run_unix(action, selection, scope, mode, home, None, || Ok(()))
    }
    #[cfg(not(unix))]
    {
        let _ = (action, selection, scope, mode, home);
        Err("hook installation currently requires Unix".into())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activation {
    Keep,
    Install(Mode),
    Promote,
}
impl Activation {
    pub fn plan(
        agent: Agent,
        scope: &Scope,
        home: Option<&Path>,
        required: Mode,
    ) -> Result<Self, String> {
        let rows = run(Action::Status, Selection::One(agent), scope, required, home)?;
        match rows.first().map(|row| (row.state, row.mode)) {
            Some((State::Absent, _)) => Ok(Self::Install(required)),
            Some((State::Configured, Some(Mode::Observe))) if required == Mode::Enforce => {
                Ok(Self::Promote)
            }
            Some((State::Configured, Some(_))) => Ok(Self::Keep),
            _ => Err("Review modified settings in Agent hooks before activating this rule.".into()),
        }
    }
    pub fn apply(
        self,
        agent: Agent,
        scope: &Scope,
        home: Option<&Path>,
        finish: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let (mode, previous) = match self {
            Self::Keep => return finish(),
            Self::Install(mode) => (mode, None),
            Self::Promote => (Mode::Enforce, Some(Mode::Observe)),
        };
        #[cfg(unix)]
        {
            run_unix(
                Action::Install,
                Selection::One(agent),
                scope,
                mode,
                home,
                Some(previous),
                finish,
            )
            .map(drop)
        }
        #[cfg(not(unix))]
        {
            let _ = (agent, scope, home, mode, previous);
            Err("Hook installation requires Unix".into())
        }
    }
}
#[cfg(unix)]
fn run_unix(
    action: Action,
    selection: Selection,
    scope: &Scope,
    mode: Mode,
    home_override: Option<&Path>,
    expected: Option<Option<Mode>>,
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<Vec<Status>, String> {
    let home = home_override
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or("cannot resolve hook home")?;
    validate_path(&home)?;
    let root = match scope {
        Scope::User => &home,
        Scope::Repo(root) | Scope::Dir(root) => root,
    };
    validate_path(root)?;
    let executable = std::env::current_exe().map_err(|_| "cannot resolve Gentrail executable")?;
    validate_path(&executable)?;
    let agents: &[Agent] = match &selection {
        Selection::All => &Agent::ALL,
        Selection::One(agent) => std::slice::from_ref(agent),
    };
    let mut plans = Vec::new();
    let mut statuses: Vec<Status> = Vec::new();
    for &agent in agents {
        let path = target(agent, scope, root, home_override.is_none())?;
        // Both extension hosts honor PI_CODING_AGENT_DIR. In a shared directory
        // the same generated file covers both, so only acquire the lock once.
        if agent == Agent::Omp
            && matches!(selection, Selection::All)
            && path == target(Agent::Pi, scope, root, home_override.is_none())?
        {
            let pi = statuses
                .iter()
                .find(|s| s.agent == Agent::Pi)
                .ok_or("missing pi hook plan")?;
            statuses.push(Status {
                agent,
                scope: scope.name(),
                state: pi.state,
                mode: pi.mode,
            });
            continue;
        }
        let target = crate::hook_files::Target::open(
            &path,
            action == Action::Install,
            action != Action::Status,
        )?;
        let before = target
            .as_ref()
            .map(|target| target.read())
            .transpose()?
            .flatten();
        let marker = format!("gentrail-local-hooks-v1:{}", scope.name());
        let observe = binding(
            agent,
            scope,
            Mode::Observe,
            &executable,
            root,
            &home,
            &marker,
        )?;
        let enforce = binding(
            agent,
            scope,
            Mode::Enforce,
            &executable,
            root,
            &home,
            &marker,
        )?;
        let desired = match mode {
            Mode::Observe => &observe,
            Mode::Enforce => &enforce,
        };
        let update = if matches!(agent, Agent::Pi | Agent::Omp) {
            let original = before.as_deref();
            if let Some(bytes) = original
                && !bytes.starts_with(format!("// {marker}\n").as_bytes())
            {
                return Err("Pi hook filename is occupied by an unowned extension".into());
            }
            let installed_mode =
                original.and_then(|bytes| pi_mode(bytes, scope, root, &home, &marker));
            let state = if original.is_none() {
                State::Absent
            } else if installed_mode.is_some() {
                State::Configured
            } else {
                State::Modified
            };
            // Do not discard edits to an owned extension either.
            if state == State::Modified && action != Action::Status {
                return Err("Pi extension differs from the generated hook. Preserve edits before replacing or removing it".into());
            }
            let after = match action {
                Action::Install => Some(desired.as_bytes().to_vec()),
                Action::Remove => None,
                Action::Status => before.clone(),
            };
            Update {
                bytes: after,
                state,
                mode: installed_mode,
            }
        } else if agent == Agent::Agy {
            let entry = |command: &str| json!({"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":command,"timeout":2}]}]});
            agy_settings(
                before.as_deref(),
                action,
                &marker,
                &entry(desired),
                &[
                    (entry(&observe), Mode::Observe),
                    (entry(&enforce), Mode::Enforce),
                ],
            )?
        } else {
            rewrite(
                before.as_deref(),
                action,
                desired,
                &observe,
                &enforce,
                &marker,
            )?
        };
        if let Some(previous) = expected
            && (update.state == State::Modified || previous != update.mode)
        {
            return Err("Hook changed. Review this change again.".into());
        }
        statuses.push(Status {
            agent,
            scope: scope.name(),
            state: if action == Action::Install {
                State::Configured
            } else if action == Action::Remove {
                State::Absent
            } else {
                update.state
            },
            mode: if action == Action::Install {
                Some(mode)
            } else if action == Action::Remove {
                None
            } else {
                update.mode
            },
        });
        if update
            .bytes
            .as_ref()
            .is_some_and(|bytes| bytes.len() > 1 << 20)
        {
            return Err("updated hook settings exceed one MiB".into());
        }
        if let Some(target) = target {
            plans.push((target, before, update.bytes));
        }
    }
    if action != Action::Status {
        // Admit every document before changing any. Roll back only bytes still
        // equal to our update, never a concurrent writer's settings.
        let mut changed = 0;
        let result = plans
            .iter()
            .try_for_each(|(target, before, after)| {
                changed += 1;
                target.replace(before, after)
            })
            .and_then(|()| finish());
        if let Err(error) = result {
            let mut restored = true;
            for (target, before, after) in plans[..changed].iter().rev() {
                match target.read() {
                    Ok(current) if &current == after => {
                        restored &= target.replace(after, before).is_ok();
                    }
                    Ok(current) if &current == before => {}
                    _ => restored = false,
                }
            }
            return Err(if restored {
                error
            } else {
                "hook update incomplete. Run hooks status before retrying".into()
            });
        }
    }
    Ok(statuses)
}

pub(super) fn validate_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path.as_os_str().len() > 4096
        || path
            .to_str()
            .is_none_or(|text| text.chars().any(char::is_control))
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("hook paths must be absolute UTF-8 paths without control characters or parent traversal".into());
    }
    Ok(())
}

pub(crate) fn target(
    agent: Agent,
    scope: &Scope,
    root: &Path,
    custom_home: bool,
) -> Result<PathBuf, String> {
    let user = matches!(scope, Scope::User);
    let (directory, variable, name) = match agent {
        Agent::Claude => (
            ".claude",
            "CLAUDE_CONFIG_DIR",
            if user {
                "settings.json"
            } else {
                "settings.local.json"
            },
        ),
        Agent::Codex => (".codex", "CODEX_HOME", "hooks.json"),
        Agent::Agy => (
            if user { ".gemini/config" } else { ".agents" },
            "",
            "hooks.json",
        ),
        Agent::Omp => (
            if user { ".omp/agent" } else { ".omp" },
            "PI_CODING_AGENT_DIR",
            "",
        ),
        Agent::Pi => (
            if user { ".pi/agent" } else { ".pi" },
            "PI_CODING_AGENT_DIR",
            "",
        ),
    };
    let directory = if user && custom_home && !variable.is_empty() {
        std::env::var_os(variable)
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join(directory))
    } else {
        root.join(directory)
    };
    validate_path(&directory)?;
    Ok(if matches!(agent, Agent::Pi | Agent::Omp) {
        directory
            .join("extensions")
            .join(format!("gentrail-local-{}.js", scope.name()))
    } else {
        directory.join(name)
    })
}

fn pi_mode(bytes: &[u8], scope: &Scope, root: &Path, home: &Path, marker: &str) -> Option<Mode> {
    let text = std::str::from_utf8(bytes).ok()?;
    let original = PI_ADAPTER.replace("(event, context)", "(event)").replace(
        "session_id: context?.sessionManager?.getSessionId?.(), ",
        "",
    );
    let adapter = if text.ends_with(PI_ADAPTER) {
        PI_ADAPTER
    } else {
        &original
    };
    let configuration = text
        .strip_prefix(&format!("// {marker}\nconst configuration = "))?
        .strip_suffix(adapter)?
        .strip_suffix(";\n")?;
    let configuration: Value = serde_json::from_str(configuration).ok()?;
    let executable = Path::new(configuration["executable"].as_str()?);
    validate_path(executable).ok()?;
    let mode = if configuration["enforce"].as_bool()? {
        Mode::Enforce
    } else {
        Mode::Observe
    };
    (binding(Agent::Pi, scope, mode, executable, root, home, marker)
        .ok()?
        .replace(PI_ADAPTER, adapter)
        .as_bytes()
        == bytes)
        .then_some(mode)
}

pub(super) fn quote(path: &Path) -> Result<String, String> {
    let path = path.to_str().ok_or("hook path must be UTF-8")?;
    Ok(format!("'{}'", path.replace('\'', "'\\''")))
}

fn binding(
    agent: Agent,
    scope: &Scope,
    mode: Mode,
    executable: &Path,
    root: &Path,
    home: &Path,
    marker: &str,
) -> Result<String, String> {
    if !matches!(agent, Agent::Pi | Agent::Omp) {
        return Ok(format!(
            "cd {} && exec {} hook {}--scope {} --mode {} --home {} # {marker}",
            quote(root)?,
            quote(executable)?,
            if agent == Agent::Agy { "--agy " } else { "" },
            scope.name(),
            mode.name(),
            quote(home)?
        ));
    }
    let configuration = json!({"executable":executable,"root":root,"arguments":["hook","--scope",scope.name(),"--mode",mode.name(),"--home",home],"enforce":mode == Mode::Enforce});
    Ok(format!(
        "// {marker}\nconst configuration = {configuration};\n{}",
        PI_ADAPTER
    ))
}

// Pi's native extension boundary needs this small, dependency-free adapter.
// Policy, PII analysis, mode semantics and audit storage remain in Rust.
const PI_ADAPTER: &str = r#"import { spawnSync } from "node:child_process";
export default function (pi) {
  pi.on("tool_call", (event, context) => {
    try {
      const input = JSON.stringify({ session_id: context?.sessionManager?.getSessionId?.(), hook_event_name: "PreToolUse", tool_name: event.toolName, tool_input: event.input });
      if (Buffer.byteLength(input) > 1048576) return;
      const result = spawnSync(configuration.executable, configuration.arguments, {
        cwd: configuration.root, input, encoding: "utf8", timeout: 1500,
        maxBuffer: 65536, killSignal: "SIGKILL",
      });
      if (!configuration.enforce || result.error || result.signal) return;
      if (result.status === 2) return { block: true, reason: result.stderr.trim() || "Blocked by Gentrail policy" };
      if (result.status === 0 && result.stdout) {
        const warning = JSON.parse(result.stdout).hookSpecificOutput?.additionalContext;
        if (typeof warning === "string") pi.sendMessage({ customType: "gentrail-warning", content: warning, display: true }, { triggerTurn: false });
      }
    } catch {
      // Observe and operational failures must never block a tool call.
    }
  });
}
"#;

// Antigravity uses named top-level hook definitions rather than a shared event list.
pub(crate) fn agy_settings(
    before: Option<&[u8]>,
    action: Action,
    key: &str,
    desired: &Value,
    known: &[(Value, Mode)],
) -> Result<Update, String> {
    let mut root: Value = match before {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| "invalid agy hooks JSON")?,
        None => json!({}),
    };
    let object = root.as_object_mut().ok_or("invalid agy hooks")?;
    let previous = object.get(key);
    let mode = known
        .iter()
        .find_map(|(entry, mode)| (Some(entry) == previous).then_some(*mode));
    let state = match previous {
        None => State::Absent,
        Some(entry) if entry == desired || mode.is_some() => State::Configured,
        _ => State::Modified,
    };
    if action == Action::Status
        || (action == Action::Remove && previous.is_none())
        || (action == Action::Install && previous == Some(desired))
    {
        return Ok(Update {
            bytes: before.map(<[u8]>::to_vec),
            state,
            mode,
        });
    }
    if state == State::Modified {
        return Err("Review modified Gentrail hooks in agy before changing them".into());
    }
    if action == Action::Install {
        object.insert(key.into(), desired.clone());
    } else {
        object.remove(key);
    }
    let mut bytes = serde_json::to_vec_pretty(&root).map_err(|_| "cannot encode agy hooks")?;
    bytes.push(b'\n');
    Ok(Update {
        bytes: Some(bytes),
        state,
        mode,
    })
}

fn rewrite(
    before: Option<&[u8]>,
    action: Action,
    desired: &str,
    observe: &str,
    enforce: &str,
    marker: &str,
) -> Result<Update, String> {
    let mut root: Value = match before {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|_| "invalid agent settings JSON")?,
        None => json!({}),
    };
    let original = root.clone();
    let object = root
        .as_object_mut()
        .ok_or("agent settings must be an object")?;
    if action == Action::Install && object.get("disableAllHooks") == Some(&json!(true)) {
        return Err("agent hooks are disabled. Enable them explicitly before installing".into());
    }
    let mut owned = 0;
    let mut installed_mode = None;
    let suffix = format!(" # {marker}");
    if let Some(hooks) = object.get_mut("hooks") {
        let hooks = hooks
            .as_object_mut()
            .ok_or("agent hooks must be an object")?;
        if let Some(groups) = hooks.get_mut("PreToolUse") {
            let groups = groups.as_array_mut().ok_or("PreToolUse must be an array")?;
            let mut emptied = Vec::new();
            for (index, group) in groups.iter_mut().enumerate() {
                let group = group
                    .as_object_mut()
                    .ok_or("hook group must be an object")?;
                let handlers = group
                    .get_mut("hooks")
                    .and_then(Value::as_array_mut)
                    .ok_or("hook group must contain an array")?;
                let mut kept = Vec::new();
                for handler in handlers.iter() {
                    let fields = handler
                        .as_object()
                        .ok_or("hook handler must be an object")?;
                    let command = fields.get("command").and_then(Value::as_str);
                    if fields.get("type").and_then(Value::as_str) == Some("command")
                        && command.is_some_and(|command| command.ends_with(&suffix))
                    {
                        owned += 1;
                        installed_mode = if command == Some(observe) {
                            Some(Mode::Observe)
                        } else if command == Some(enforce) {
                            Some(Mode::Enforce)
                        } else {
                            None
                        };
                    } else {
                        kept.push(handler.clone());
                    }
                }
                let removed = kept.len() != handlers.len();
                *handlers = kept;
                if removed
                    && group["hooks"] == json!([])
                    && group.len() == 2
                    && group.get("matcher") == Some(&json!("*"))
                {
                    emptied.push(index);
                }
            }
            if owned > 0 {
                let mut index = 0;
                groups.retain(|_| {
                    let keep = emptied.binary_search(&index).is_err();
                    index += 1;
                    keep
                });
                if groups.is_empty() {
                    hooks.remove("PreToolUse");
                }
                if hooks.is_empty() {
                    object.remove("hooks");
                }
            }
        }
    }
    let state = if owned == 0 {
        State::Absent
    } else if owned == 1 && installed_mode.is_some() {
        State::Configured
    } else {
        State::Modified
    };
    if action == Action::Status {
        return Ok(Update {
            bytes: before.map(<[u8]>::to_vec),
            state,
            mode: if owned == 1 { installed_mode } else { None },
        });
    }
    if action == Action::Install {
        let hooks = object
            .entry("hooks")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("agent hooks must be an object")?;
        let groups = hooks
            .entry("PreToolUse")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("PreToolUse must be an array")?;
        groups.push(
            json!({"matcher":"*","hooks":[{"type":"command","command":desired,"timeout":2}]}),
        );
    }
    if root == original {
        return Ok(Update {
            bytes: before.map(<[u8]>::to_vec),
            state,
            mode: installed_mode,
        });
    }
    let mut bytes = serde_json::to_vec_pretty(&root).map_err(|_| "cannot encode agent settings")?;
    bytes.push(b'\n');
    Ok(Update {
        bytes: Some(bytes),
        state,
        mode: installed_mode,
    })
}
