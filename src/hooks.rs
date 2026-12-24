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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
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
    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Omp => "omp",
            Self::Agy => "agy",
        }
    }
    pub fn parse(value: &str) -> Result<Self, String> {
        if value == "claude-code" {
            return Ok(Self::Claude);
        }
        Self::ALL
            .into_iter()
            .find(|agent| agent.name() == value)
            .ok_or_else(|| "invalid hook agent".into())
    }
    pub fn source(self) -> crate::report::Source {
        match self {
            Self::Claude => crate::report::Source::Claude,
            Self::Codex => crate::report::Source::Codex,
            Self::Pi => crate::report::Source::Pi,
            Self::Omp => crate::report::Source::Omp,
            Self::Agy => crate::report::Source::Agy,
        }
    }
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

/// Local installs never upload merely because an account is added.
/// Only explicit SaaS setup creates a connected hook in the selected scope.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    Local(Mode),
    Saas(Mode),
}

impl Binding {
    fn mode(self) -> Mode {
        match self {
            Self::Local(mode) | Self::Saas(mode) => mode,
        }
    }

    fn is_saas(self) -> bool {
        matches!(self, Self::Saas(_))
    }

    fn timeout_seconds(self) -> u32 {
        if self.is_saas() { 12 } else { 2 }
    }
}

pub(crate) struct Update {
    pub(crate) bytes: Option<Vec<u8>>,
    pub(crate) state: State,
    mode: Option<Binding>,
}

#[derive(Serialize)]
pub struct Status {
    pub agent: Agent,
    pub scope: &'static str,
    pub state: State,
    pub mode: Option<Mode>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub saas: bool,
}

pub fn install_saas(
    agent: Agent,
    scope: &Scope,
    mode: Mode,
    home: Option<&Path>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        run_unix(
            Action::Install,
            Selection::One(agent),
            scope,
            Binding::Saas(mode),
            home,
            None,
            || Ok(()),
        )
        .map(drop)
    }
    #[cfg(not(unix))]
    {
        let _ = (agent, scope, mode, home);
        Err("SaaS hook installation currently requires Unix".into())
    }
}

/// This is a local configuration check, not a network health probe.
pub fn saas_status(agent: Agent, home: Option<&Path>) -> &'static str {
    match run(
        Action::Status,
        Selection::One(agent),
        &Scope::User,
        Mode::Enforce,
        home,
    )
    .ok()
    .and_then(|rows| rows.into_iter().next())
    {
        Some(row) if row.saas && row.mode == Some(Mode::Observe) => "configured (observe)",
        Some(row) if row.saas => "configured (enforce)",
        Some(row) if row.state == State::Configured => "local only",
        Some(row) if row.state == State::Absent => "not installed",
        Some(_) => "modified",
        None => "unavailable",
    }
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
        run_unix(
            action,
            selection,
            scope,
            Binding::Local(mode),
            home,
            None,
            || Ok(()),
        )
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
                Binding::Local(mode),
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
    requested: Binding,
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
    let executable = executable_path()?;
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
                saas: false,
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
        let render = |kind| binding(agent, scope, kind, &executable, root, &home, &marker);
        let observe = Binding::Local(Mode::Observe);
        let enforce = Binding::Local(Mode::Enforce);
        let mut known = vec![(render(observe)?, observe), (render(enforce)?, enforce)];
        for kind in [Binding::Saas(Mode::Enforce), Binding::Saas(Mode::Observe)] {
            known.push((render(kind)?, kind));
        }
        let desired = known
            .iter()
            .find(|(_, kind)| *kind == requested)
            .map(|(command, _)| command.as_str())
            .ok_or("unsupported hook configuration")?;
        let update = if matches!(agent, Agent::Pi | Agent::Omp) {
            let original = before.as_deref();
            if let Some(bytes) = original
                && !bytes.starts_with(format!("// {marker}\n").as_bytes())
            {
                return Err("Pi hook filename is occupied by an unowned extension".into());
            }
            let installed_mode =
                original.and_then(|bytes| pi_mode(bytes, agent, scope, root, &home, &marker));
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
            let entry = |command: &str, kind: Binding| {
                let group = json!([{"matcher":"*","hooks":[{"type":"command","command":command,"timeout":kind.timeout_seconds()}]}]);
                json!({"PreToolUse": group, "PostToolUse": group})
            };
            let legacy_entry = |command: &str, kind: Binding| {
                let group = json!([{"matcher":"*","hooks":[{"type":"command","command":command,"timeout":kind.timeout_seconds()}]}]);
                json!({"PreToolUse": group})
            };
            let mut known_entries: Vec<_> = known
                .iter()
                .map(|(command, kind)| (entry(command, *kind), *kind))
                .collect();
            for (command, kind) in &known {
                if !kind.is_saas() {
                    known_entries.push((legacy_entry(command, *kind), *kind));
                }
            }
            agy_settings(
                before.as_deref(),
                action,
                &marker,
                &entry(desired, requested),
                &known_entries,
            )?
        } else {
            // An earlier binary at this path left hooks this one cannot run.
            let cleaned = before
                .as_deref()
                .filter(|_| action != Action::Status)
                .and_then(|bytes| crate::legacy::without_hooks(bytes, &executable));
            let mut plan = rewrite(
                cleaned.as_deref().or(before.as_deref()),
                action,
                desired,
                requested,
                &known,
                &marker,
                "PreToolUse",
            )?;
            let events: &[&str] = if agent == Agent::Claude {
                &["PostToolUse", "PostToolUseFailure"]
            } else {
                &["PostToolUse"]
            };
            for event in events {
                let post = rewrite(
                    plan.bytes.as_deref(),
                    action,
                    desired,
                    requested,
                    &known,
                    &marker,
                    event,
                )?;
                if action == Action::Status
                    && post.mode != plan.mode
                    && !(post.state == State::Absent && plan.mode.is_some_and(|m| !m.is_saas()))
                {
                    plan.state = State::Modified;
                }
                plan.bytes = post.bytes;
            }
            plan
        };
        if let Some(previous) = expected
            && (update.state == State::Modified || previous != update.mode.map(Binding::mode))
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
                Some(requested.mode())
            } else if action == Action::Remove {
                None
            } else {
                update.mode.map(Binding::mode)
            },
            saas: match action {
                Action::Install => requested.is_saas(),
                Action::Remove => false,
                Action::Status => {
                    update.state == State::Configured && update.mode.is_some_and(Binding::is_saas)
                }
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
        crate::hook_files::commit(&plans, finish)?;
    }
    Ok(statuses)
}

pub(crate) fn executable_path() -> Result<PathBuf, String> {
    let path = std::env::current_exe().map_err(|_| "cannot resolve Gentrail executable")?;
    validate_path(&path)?;
    // On Linux a running process can outlive its unlinked executable.
    if !path.is_file() {
        return Err(
            "Gentrail moved or was replaced. Restart Gentrail before changing hooks.".into(),
        );
    }
    Ok(path)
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

fn pi_mode(
    bytes: &[u8],
    agent: Agent,
    scope: &Scope,
    root: &Path,
    home: &Path,
    marker: &str,
) -> Option<Binding> {
    let text = std::str::from_utf8(bytes).ok()?;
    let (configuration, adapter) = text
        .strip_prefix(&format!("// {marker}\nconst configuration = "))?
        .split_once(";\n")?;
    let configuration: Value = serde_json::from_str(configuration).ok()?;
    let executable = Path::new(configuration["executable"].as_str()?);
    validate_path(executable).ok()?;
    let mode = if configuration["enforce"].as_bool()? {
        Mode::Enforce
    } else {
        Mode::Observe
    };
    let kind = if configuration["arguments"]
        .as_array()?
        .iter()
        .any(|arg| arg == "--agent")
    {
        Binding::Saas(mode)
    } else {
        Binding::Local(mode)
    };
    let expected = binding(agent, scope, kind, executable, root, home, marker).ok()?;
    if expected == text {
        return Some(kind);
    }
    // Exact legacy adapters (both local and prior SaaS) may be upgraded. Never discard user edits.
    let with_results = PI_ADAPTER
        .strip_suffix("}\n")
        .map(|body| format!("{body}{PI_RESULTS}"))?;
    let prior_results = with_results.replace(
        "        parent_tool_call_id: event.parentToolCallId ?? event.parent_tool_call_id,\n",
        "",
    );
    if adapter == prior_results && expected.replace(&with_results, adapter) == text {
        return Some(kind);
    }
    if kind.is_saas() {
        return None;
    }
    let previous = PI_ADAPTER
        .replace(
            "tool_use_id: event.toolCallId ?? event.tool_call_id ?? event.toolUseId, ",
            "",
        )
        .replace("configuration.timeout ?? 1500", "1500");
    let previous_with_results = prior_results
        .replace(
            "tool_use_id: event.toolCallId ?? event.tool_call_id ?? event.toolUseId, ",
            "",
        )
        .replace("configuration.timeout ?? 1500", "1500");
    let previous_current_results = with_results
        .replace(
            "tool_use_id: event.toolCallId ?? event.tool_call_id ?? event.toolUseId, ",
            "",
        )
        .replace("configuration.timeout ?? 1500", "1500");
    let original = previous.replace("(event, context)", "(event)").replace(
        "session_id: context?.sessionManager?.getSessionId?.(), ",
        "",
    );
    ((adapter == PI_ADAPTER
        || adapter == previous
        || adapter == previous_with_results
        || adapter == previous_current_results
        || adapter == original)
        && expected.replace(&with_results, adapter) == text)
        .then_some(kind)
}

pub(super) fn quote(path: &Path) -> Result<String, String> {
    let path = path.to_str().ok_or("hook path must be UTF-8")?;
    Ok(format!("'{}'", path.replace('\'', "'\\''")))
}

fn binding(
    agent: Agent,
    scope: &Scope,
    kind: Binding,
    executable: &Path,
    root: &Path,
    home: &Path,
    marker: &str,
) -> Result<String, String> {
    let mode = kind.mode();
    if !matches!(agent, Agent::Pi | Agent::Omp) {
        let target = if kind.is_saas() {
            format!("--agent {} ", agent.name())
        } else {
            String::new()
        };
        return Ok(format!(
            "cd {} && exec {} hook {}{target}--scope {} --mode {} --home {} # {marker}",
            quote(root)?,
            quote(executable)?,
            if agent == Agent::Agy { "--agy " } else { "" },
            scope.name(),
            mode.name(),
            quote(home)?
        ));
    }
    let mut args = vec![
        "hook",
        "--scope",
        scope.name(),
        "--mode",
        mode.name(),
        "--home",
        home.to_str().ok_or("invalid hook home")?,
    ];
    if kind.is_saas() {
        args.extend(["--agent", agent.name()]);
    }
    let mut configuration = json!({"executable":executable,"root":root,"arguments":args,"enforce":mode == Mode::Enforce});
    if kind.is_saas() {
        configuration["timeout"] = json!(kind.timeout_seconds() * 1000);
    }
    let body = PI_ADAPTER
        .strip_suffix("}\n")
        .ok_or("invalid extension template")?;
    let adapter = format!("{body}{PI_RESULTS}");
    Ok(format!(
        "// {marker}\nconst configuration = {configuration};\n{adapter}"
    ))
}

// Pi's native extension boundary needs this small, dependency-free adapter.
// Policy, PII analysis, mode semantics and audit storage remain in Rust.
const PI_ADAPTER: &str = r#"import { spawnSync } from "node:child_process";
export default function (pi) {
  pi.on("tool_call", (event, context) => {
    try {
      const input = JSON.stringify({ session_id: context?.sessionManager?.getSessionId?.(), tool_use_id: event.toolCallId ?? event.tool_call_id ?? event.toolUseId, hook_event_name: "PreToolUse", tool_name: event.toolName, tool_input: event.input });
      if (Buffer.byteLength(input) > 1048576) return;
      const result = spawnSync(configuration.executable, configuration.arguments, {
        cwd: configuration.root, input, encoding: "utf8", timeout: configuration.timeout ?? 1500,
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

// Result content can contain arbitrary private text. Forward only identity,
// parameters and an explicit outcome. Result hooks cannot change a decision.
const PI_RESULTS: &str = r#"  pi.on("tool_result", (event, context) => {
    try {
      const input = JSON.stringify({
        session_id: context?.sessionManager?.getSessionId?.(),
        tool_use_id: event.toolCallId ?? event.tool_call_id ?? event.toolUseId,
        parent_tool_call_id: event.parentToolCallId ?? event.parent_tool_call_id,
        hook_event_name: event.isError ? "PostToolUseFailure" : "PostToolUse",
        tool_name: event.toolName, tool_input: event.input,
      });
      if (Buffer.byteLength(input) > 1048576) return;
      spawnSync(configuration.executable, configuration.arguments, {
        cwd: configuration.root, input, encoding: "utf8", timeout: 1500,
        maxBuffer: 65536, killSignal: "SIGKILL",
      });
    } catch {
      // A reporting failure must never change a tool's result.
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
    known: &[(Value, Binding)],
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
    requested: Binding,
    known: &[(String, Binding)],
    marker: &str,
    event: &str,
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
        if let Some(groups) = hooks.get_mut(event) {
            let groups = groups.as_array_mut().ok_or("hook event must be an array")?;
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
                        installed_mode = known.iter().find_map(|(candidate, kind)| {
                            (handler == &json!({"type":"command","command":candidate,"timeout":kind.timeout_seconds()})).then_some(*kind)
                        });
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
                    hooks.remove(event);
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
    if state == State::Modified {
        return Err("Review modified Gentrail hook settings before changing them".into());
    }
    if action == Action::Install {
        let hooks = object
            .entry("hooks")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("agent hooks must be an object")?;
        let groups = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("hook event must be an array")?;
        groups.push(
            json!({"matcher":"*","hooks":[{"type":"command","command":desired,"timeout":requested.timeout_seconds()}]}),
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
