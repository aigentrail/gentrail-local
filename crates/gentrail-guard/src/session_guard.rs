//! Live per-session proof-of-work verification gate and thrash / retry-loop tracker.
//! Stores only SHA-256 digests and bounded counters in 0600 local state. Never persists
//! raw file paths, shell commands, session IDs, tool output, or PII.
use crate::check_result::{self, Finished, Outcome};
use gentrail_core::scope::Scope;
pub(crate) use gentrail_core::shell::shell_command;
pub use gentrail_core::shell::{is_edit_tool, is_shipping_command, is_verify_command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const STATE_FILE: &str = ".config/gentrail/session-guard-v1.json";
const SCHEMA_VERSION: u32 = 1;
const SESSIONS_MAX: usize = 32;
const FILES_PER_SESSION_MAX: usize = 64;
const SESSION_TTL_SECS: i64 = 24 * 60 * 60;

pub const RULE_REQUIRE_VERIFICATION: &str = "gentrail:require-verification-before-ship";
pub const RULE_BREAK_RETRY_LOOP: &str = "gentrail:break-identical-retry-loop";
pub const RULE_STOP_THRASH: &str = "gentrail:stop-edit-thrash-and-context-rot";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SessionSnapshot {
    pub unverified_edits: bool,
    pub edits_since_verify: u32,
    pub same_file_edit_churn: u32,
    pub consecutive_failures: u32,
    pub identical_retry_streak: u32,
    pub is_edit_tool: bool,
    pub is_verify_command: bool,
    pub is_shipping_command: bool,
}

impl SessionSnapshot {
    pub fn to_json(self) -> Value {
        json!({
            "unverified_edits": self.unverified_edits,
            "edits_since_verify": self.edits_since_verify,
            "same_file_edit_churn": self.same_file_edit_churn,
            "consecutive_failures": self.consecutive_failures,
            "identical_retry_streak": self.identical_retry_streak,
            "is_edit_tool": self.is_edit_tool,
            "is_verify_command": self.is_verify_command,
            "is_shipping_command": self.is_shipping_command,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    schema_version: u32,
    sessions: BTreeMap<String, SessionState>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionState {
    last_seen_epoch: i64,
    unverified_edits: bool,
    edits_since_verify: u32,
    #[serde(default)]
    file_edits: BTreeMap<String, u32>,
    consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_failed_sig: Option<String>,
    last_failed_streak: u32,
}

impl SessionState {
    fn observe_pre_in_memory(
        &mut self,
        now_epoch: i64,
        tool_name: &str,
        tool_input: &Value,
    ) -> SessionSnapshot {
        self.last_seen_epoch = now_epoch;
        let is_edit_tool = is_edit_tool(tool_name, tool_input);
        let is_shipping_command = is_shipping_command(tool_name, tool_input);
        let is_verify_command = !is_shipping_command && is_verify_command(tool_name, tool_input);
        let sig = call_signature_hash(tool_name, tool_input);

        let same_file_edit_churn = if is_edit_tool {
            self.unverified_edits = true;
            self.edits_since_verify = self.edits_since_verify.saturating_add(1);
            if let Some(file_hash) = edited_file_hash(tool_input) {
                if !self.file_edits.contains_key(&file_hash)
                    && self.file_edits.len() >= FILES_PER_SESSION_MAX
                    && let Some(evict) = self
                        .file_edits
                        .iter()
                        .min_by_key(|(k, v)| (**v, (*k).as_str()))
                        .map(|(k, _)| k.clone())
                {
                    self.file_edits.remove(&evict);
                }
                let entry = self.file_edits.entry(file_hash).or_insert(0);
                *entry = entry.saturating_add(1);
                *entry
            } else {
                self.file_edits.values().copied().max().unwrap_or(1)
            }
        } else {
            self.file_edits.values().copied().max().unwrap_or(0)
        };

        let identical_retry_streak = if self.last_failed_sig.as_deref() == Some(sig.as_str()) {
            self.last_failed_streak
        } else {
            0
        };

        SessionSnapshot {
            unverified_edits: self.unverified_edits,
            edits_since_verify: self.edits_since_verify,
            same_file_edit_churn,
            consecutive_failures: self.consecutive_failures,
            identical_retry_streak,
            is_edit_tool,
            is_verify_command,
            is_shipping_command,
        }
    }

    fn observe_post_in_memory(
        &mut self,
        now_epoch: i64,
        tool_name: &str,
        tool_input: &Value,
        finished: &Finished,
    ) {
        self.last_seen_epoch = now_epoch;
        let is_shipping = is_shipping_command(tool_name, tool_input);
        let is_verify = !is_shipping && is_verify_command(tool_name, tool_input);
        let sig = call_signature_hash(tool_name, tool_input);
        // Exit status 0 isn't the check's result when another command set it.
        let outcome = match shell_command(tool_name, tool_input) {
            Some(command) if is_verify => check_result::outcome(command, finished),
            _ if finished.failed() => Outcome::Failed,
            _ => Outcome::Unknown,
        };

        if outcome == Outcome::Failed {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            if self.last_failed_sig.as_deref() == Some(sig.as_str()) {
                self.last_failed_streak = self.last_failed_streak.saturating_add(1);
            } else {
                self.last_failed_sig = Some(sig);
                self.last_failed_streak = 1;
            }
        } else {
            self.consecutive_failures = 0;
            self.last_failed_sig = None;
            self.last_failed_streak = 0;
            if outcome == Outcome::Passed {
                self.unverified_edits = false;
                self.edits_since_verify = 0;
                self.file_edits.clear();
            }
        }
    }
}

/// Inspect and update per-session state before a tool call executes.
/// Fails open to a pure stateless snapshot if storage is unavailable or invalid.
pub fn observe_pre(
    home: Option<&Path>,
    session_id: Option<&str>,
    tool_name: &str,
    tool_input: &Value,
) -> SessionSnapshot {
    let now = now_epoch();
    let Some(home) = home else {
        return stateless_snapshot(tool_name, tool_input);
    };
    let key = session_key(session_id);
    update_store(home, now, &key, |state| {
        state.observe_pre_in_memory(now, tool_name, tool_input)
    })
    .unwrap_or_else(|_| stateless_snapshot(tool_name, tool_input))
}

/// Update per-session state after a tool call finishes. Fails open silently on any error.
pub fn observe_post(
    home: Option<&Path>,
    session_id: Option<&str>,
    tool_name: &str,
    tool_input: &Value,
    finished: &Finished,
) {
    let Some(home) = home else {
        return;
    };
    let now = now_epoch();
    let key = session_key(session_id);
    let _ = update_store(home, now, &key, |state| {
        state.observe_post_in_memory(now, tool_name, tool_input, finished);
    });
}

fn stateless_snapshot(tool_name: &str, tool_input: &Value) -> SessionSnapshot {
    let is_edit = is_edit_tool(tool_name, tool_input);
    let is_shipping = is_shipping_command(tool_name, tool_input);
    let is_verify = !is_shipping && is_verify_command(tool_name, tool_input);
    SessionSnapshot {
        unverified_edits: false,
        edits_since_verify: 0,
        same_file_edit_churn: 0,
        consecutive_failures: 0,
        identical_retry_streak: 0,
        is_edit_tool: is_edit,
        is_verify_command: is_verify,
        is_shipping_command: is_shipping,
    }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn short_hash(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn session_key(session_id: Option<&str>) -> String {
    let raw = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .unwrap_or("default-session");
    short_hash(&["session", raw])
}

fn edited_file_hash(tool_input: &Value) -> Option<String> {
    let path = [
        "file_path",
        "path",
        "TargetFile",
        "Path",
        "file",
        "filename",
        "notebook_path",
    ]
    .iter()
    .find_map(|key| tool_input.get(*key).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
    Some(short_hash(&["file", path]))
}

fn call_signature_hash(tool_name: &str, tool_input: &Value) -> String {
    let lower_tool = tool_name.trim().to_ascii_lowercase();
    if let Some(cmd) = shell_command(tool_name, tool_input) {
        let normalized: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
        return short_hash(&["call", &lower_tool, "cmd", &normalized]);
    }
    if let Some(file_hash) = edited_file_hash(tool_input) {
        return short_hash(&["call", &lower_tool, "file", &file_hash]);
    }
    let canonical = serde_json::to_string(tool_input).unwrap_or_default();
    short_hash(&["call", &lower_tool, "args", &canonical])
}

fn update_store<R>(
    home: &Path,
    now_epoch: i64,
    session_key: &str,
    apply: impl FnOnce(&mut SessionState) -> R,
) -> Result<R, String> {
    let home = crate::hooks::canonicalize(home).map_err(|_| "cannot resolve home")?;
    let target = gentrail_core::hook_files::Target::open(&home.join(STATE_FILE), true, true)?
        .ok_or("cannot open session guard state")?;
    let before = target.read()?;
    let mut store: Store = match before.as_deref() {
        Some(bytes) => serde_json::from_slice(bytes).unwrap_or_else(|_| Store {
            schema_version: SCHEMA_VERSION,
            sessions: BTreeMap::new(),
        }),
        None => Store {
            schema_version: SCHEMA_VERSION,
            sessions: BTreeMap::new(),
        },
    };
    store.schema_version = SCHEMA_VERSION;
    store
        .sessions
        .retain(|_, s| now_epoch.saturating_sub(s.last_seen_epoch) <= SESSION_TTL_SECS);
    if !store.sessions.contains_key(session_key)
        && store.sessions.len() >= SESSIONS_MAX
        && let Some(oldest) = store
            .sessions
            .iter()
            .min_by_key(|(k, s)| (s.last_seen_epoch, (*k).as_str()))
            .map(|(k, _)| k.clone())
    {
        store.sessions.remove(&oldest);
    }
    let state = store.sessions.entry(session_key.to_owned()).or_default();
    let result = apply(state);
    let encoded = serde_json::to_vec(&store).map_err(|_| "cannot encode session guard state")?;
    target.replace(&before, &Some(encoded))?;
    Ok(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RulePack {
    Trust,
    Verification,
    Thrash,
}

impl RulePack {
    pub const ALL: [Self; 3] = [Self::Trust, Self::Verification, Self::Thrash];

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "trust" => Ok(Self::Trust),
            "verification" | "verify" => Ok(Self::Verification),
            "thrash" | "retry" => Ok(Self::Thrash),
            _ => Err("--pack must be trust, verification, or thrash".into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Trust => "trust",
            Self::Verification => "verification",
            Self::Thrash => "thrash",
        }
    }

    /// A pack counts as installed only when every one of its rules is present and enabled.
    pub fn installed(self, rules: &[RuleSummary]) -> bool {
        self.rule_names().iter().all(|name| {
            rules
                .iter()
                .any(|rule| rule.name == *name && rule.enabled && rule.error.is_none())
        })
    }

    fn rules(self, action_override: Option<PackAction>) -> Vec<Value> {
        let mut out = Vec::new();
        if matches!(self, Self::Trust | Self::Verification) {
            let action = action_override.unwrap_or(PackAction::Block).as_str();
            out.push(json!({
                "name": RULE_REQUIRE_VERIFICATION,
                "action": action,
                "enabled": true,
                "message": "Unverified edits detected in this session. Run your tests, typecheck, or linter and confirm it passes before committing, pushing, or shipping. Run it alone, without a pipe or a command after it, so that its result can be seen.",
                "condition": {
                    "cel": "e.session.is_shipping_command == true && e.session.unverified_edits == true"
                }
            }));
        }
        if matches!(self, Self::Trust | Self::Thrash) {
            let action = action_override.unwrap_or(PackAction::Warn).as_str();
            out.push(json!({
                "name": RULE_BREAK_RETRY_LOOP,
                "action": action,
                "enabled": true,
                "message": "This exact tool call already failed twice in a row. Stop retrying the same command, inspect the error output, and change your approach.",
                "condition": {
                    "cel": "e.session.identical_retry_streak >= 2"
                }
            }));
            out.push(json!({
                "name": RULE_STOP_THRASH,
                "action": action,
                "enabled": true,
                "message": "High edit churn or failure streak detected. Pause, re-read the relevant files from first principles, run a focused check, or split the task into a fresh subagent.",
                "condition": {
                    "cel": "(e.session.is_edit_tool == true && e.session.same_file_edit_churn >= 5) || e.session.consecutive_failures >= 4"
                }
            }));
        }
        out
    }

    fn rule_names(self) -> &'static [&'static str] {
        match self {
            Self::Trust => &[
                RULE_REQUIRE_VERIFICATION,
                RULE_BREAK_RETRY_LOOP,
                RULE_STOP_THRASH,
            ],
            Self::Verification => &[RULE_REQUIRE_VERIFICATION],
            Self::Thrash => &[RULE_BREAK_RETRY_LOOP, RULE_STOP_THRASH],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackAction {
    Block,
    Warn,
}

impl PackAction {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "block" => Ok(Self::Block),
            "warn" => Ok(Self::Warn),
            _ => Err("--action must be block or warn".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Warn => "WARN",
        }
    }
}

/// One executable rule proposed outside the starter packs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRule {
    pub name: String,
    pub action: PackAction,
    pub message: String,
    pub expression: String,
}

impl LocalRule {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "action": self.action.as_str(),
            "enabled": true,
            "message": self.message,
            "condition": {"cel": self.expression},
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleInstall {
    Installed {
        path: PathBuf,
        total_rules: usize,
    },
    /// An identical rule, or an enabled rule with the same condition, already exists.
    Present {
        path: PathBuf,
        name: String,
    },
}

/// Rebuilds live session counters from recorded history, so replayed rules
/// observe the same `e.session` fields as the hook.
#[derive(Debug, Default)]
pub struct ReplaySession {
    state: SessionState,
}

impl ReplaySession {
    pub fn pre(&mut self, tool_name: &str, tool_input: &Value) -> SessionSnapshot {
        self.state.observe_pre_in_memory(0, tool_name, tool_input)
    }

    pub fn post(&mut self, tool_name: &str, tool_input: &Value, finished: &Finished) {
        self.state
            .observe_post_in_memory(0, tool_name, tool_input, finished);
    }
}

#[derive(Debug, Serialize)]
pub struct PackInstallReport {
    pub path: String,
    pub scope: &'static str,
    pub pack: &'static str,
    pub installed: Vec<String>,
    pub updated: Vec<String>,
    pub total_rules: usize,
}

#[derive(Debug, Serialize)]
pub struct PackRemoveReport {
    pub path: String,
    pub scope: &'static str,
    pub pack: &'static str,
    pub removed: Vec<String>,
    pub total_rules: usize,
}

#[derive(Debug, Serialize)]
pub struct RuleSummary {
    pub name: String,
    pub action: String,
    pub enabled: bool,
    pub condition: Value,
    pub message: String,
    /// Why the hook can't read this rule. It applies the others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn rules_path(home: &Path, scope: &Scope) -> PathBuf {
    match scope {
        Scope::User => home.join(".config/gentrail/rules.json"),
        Scope::Repo(root) | Scope::Dir(root) => root.join(".gentrail/rules.json"),
    }
}

fn canonical_rules_path(home: &Path, scope: &Scope) -> Result<PathBuf, String> {
    let (root, suffix) = match scope {
        Scope::User => (home, ".config/gentrail/rules.json"),
        Scope::Repo(root) | Scope::Dir(root) => (root.as_path(), ".gentrail/rules.json"),
    };
    let root = crate::hooks::canonicalize(root).map_err(|_| "cannot resolve rules root")?;
    Ok(root.join(suffix))
}

/// Reads, edits, validates and atomically replaces rules.json. `edit` returns
/// whether it changed the rules, so unchanged files are never rewritten.
fn edit_rules<R>(
    home: &Path,
    scope: &Scope,
    create: bool,
    edit: impl FnOnce(&mut Vec<Value>) -> Result<(R, bool), String>,
) -> Result<(PathBuf, R, usize), String> {
    let path = canonical_rules_path(home, scope)?;
    let target = gentrail_core::hook_files::Target::open(&path, create, true)?;
    let before = match &target {
        Some(target) => target.read()?,
        None => None,
    };
    let mut document: Value = match before.as_deref() {
        Some(bytes) => {
            crate::rule_engine::validate(bytes)?;
            serde_json::from_slice(bytes).map_err(|_| "invalid rules.json")?
        }
        None => json!({"rules": []}),
    };
    let rules = document
        .get_mut("rules")
        .and_then(Value::as_array_mut)
        .ok_or("rules.json is missing a rules array")?;
    let (result, changed) = edit(rules)?;
    let total_rules = rules.len();
    if changed {
        let target = target.ok_or("cannot open rules.json")?;
        let mut encoded =
            serde_json::to_vec_pretty(&document).map_err(|_| "cannot encode rules")?;
        encoded.push(b'\n');
        crate::rule_engine::validate(&encoded)?;
        target.replace(&before, &Some(encoded))?;
    }
    Ok((path, result, total_rules))
}

pub fn install_pack(
    home: &Path,
    scope: &Scope,
    pack: RulePack,
    action_override: Option<PackAction>,
) -> Result<PackInstallReport, String> {
    let (path, (installed, updated), total_rules) = edit_rules(home, scope, true, |rules| {
        let mut installed = Vec::new();
        let mut updated = Vec::new();
        for rule in pack.rules(action_override) {
            let name = rule["name"].as_str().unwrap_or_default().to_owned();
            if let Some(existing) = rules
                .iter_mut()
                .find(|item| item["name"].as_str() == Some(name.as_str()))
            {
                *existing = rule;
                updated.push(name);
            } else {
                rules.push(rule);
                installed.push(name);
            }
        }
        Ok(((installed, updated), true))
    })?;
    Ok(PackInstallReport {
        path: path.display().to_string(),
        scope: scope.name(),
        pack: pack.name(),
        installed,
        updated,
        total_rules,
    })
}

pub fn remove_pack(home: &Path, scope: &Scope, pack: RulePack) -> Result<PackRemoveReport, String> {
    let (path, removed, total_rules) = edit_rules(home, scope, false, |rules| {
        let names = pack.rule_names();
        let mut removed = Vec::new();
        rules.retain(|item| {
            if let Some(name) = item["name"].as_str()
                && names.contains(&name)
            {
                removed.push(name.to_owned());
                false
            } else {
                true
            }
        });
        let changed = !removed.is_empty();
        Ok((removed, changed))
    })?;
    Ok(PackRemoveReport {
        path: path.display().to_string(),
        scope: scope.name(),
        pack: pack.name(),
        removed,
        total_rules,
    })
}

/// Appends `rule` to rules.json without replacing any existing rule. A rule
/// with the same name but different content is a conflict, never an overwrite.
pub fn install_rule(home: &Path, scope: &Scope, rule: &LocalRule) -> Result<RuleInstall, String> {
    let candidate = rule.to_json();
    let (path, present, total_rules) = edit_rules(home, scope, true, |rules| {
        if let Some(existing) = rules
            .iter()
            .find(|item| item["name"].as_str() == Some(rule.name.as_str()))
        {
            if *existing != candidate {
                return Err(format!(
                    "A different rule named {} already exists. Remove it before adding this one.",
                    rule.name
                ));
            }
            return Ok((Some(rule.name.clone()), false));
        }
        if let Some(covering) = rules.iter().find(|item| {
            item["enabled"].as_bool() != Some(false)
                && item["condition"]["cel"].as_str() == Some(rule.expression.as_str())
        }) {
            let name = covering["name"].as_str().unwrap_or("an unnamed rule");
            return Ok((Some(name.to_owned()), false));
        }
        rules.push(candidate.clone());
        Ok((None, true))
    })?;
    Ok(match present {
        Some(name) => RuleInstall::Present { path, name },
        None => RuleInstall::Installed { path, total_rules },
    })
}

/// Lists every rule, also those that the hook can't read.
pub fn list_rules(home: &Path, scope: &Scope) -> Result<(PathBuf, Vec<RuleSummary>), String> {
    let path = canonical_rules_path(home, scope)?;
    let Some(target) = gentrail_core::hook_files::Target::open(&path, false, false)? else {
        return Ok((path, Vec::new()));
    };
    let Some(bytes) = target.read()? else {
        return Ok((path, Vec::new()));
    };
    let errors = crate::rule_engine::unreadable(&bytes)?;
    let document: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid rules.json")?;
    let rules = document["rules"]
        .as_array()
        .ok_or("rules.json is missing a rules array")?;
    let summaries = rules
        .iter()
        .zip(errors)
        .map(|(item, error)| RuleSummary {
            name: item["name"].as_str().unwrap_or_default().to_owned(),
            action: item["action"].as_str().unwrap_or_default().to_owned(),
            enabled: item["enabled"].as_bool().unwrap_or(true),
            condition: item["condition"].clone(),
            message: item["message"].as_str().unwrap_or_default().to_owned(),
            error,
        })
        .collect();
    Ok((path, summaries))
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hegel::{TestCase, generators as gs};

    #[hegel::test]
    fn proof_of_work_state_machine_matches_reference_model(tc: TestCase) {
        #[derive(Clone, Copy, Debug)]
        enum Step {
            EditA,
            EditB,
            VerifyPass,
            VerifyFail,
            Ship,
            OtherFail,
            OtherPass,
        }
        let steps = tc.draw(
            gs::vecs(gs::sampled_from(vec![
                Step::EditA,
                Step::EditB,
                Step::VerifyPass,
                Step::VerifyFail,
                Step::Ship,
                Step::OtherFail,
                Step::OtherPass,
            ]))
            .min_size(1)
            .max_size(40),
        );
        let mut state = SessionState::default();
        let mut expected_unverified = false;
        let mut expected_edits = 0_u32;
        let mut expected_a = 0_u32;
        let mut expected_b = 0_u32;
        let mut expected_fail_streak = 0_u32;
        let mut last_failed_kind: Option<u8> = None;
        let mut expected_retry = 0_u32;

        for (i, step) in steps.into_iter().enumerate() {
            let now = 1_700_000_000 + i as i64;
            let (tool, input, failed, kind) = match step {
                Step::EditA => ("Edit", json!({"file_path": "/repo/src/a.rs"}), false, 1),
                Step::EditB => ("Write", json!({"path": "/repo/src/b.rs"}), false, 2),
                Step::VerifyPass => (
                    "Bash",
                    json!({"command": "nix develop --command bash -c 'cargo test'"}),
                    false,
                    3,
                ),
                Step::VerifyFail => ("Bash", json!({"command": "cargo test"}), true, 4),
                Step::Ship => ("Bash", json!({"command": "git push origin main"}), false, 5),
                Step::OtherFail => (
                    "Bash",
                    json!({"command": "curl https://example.test"}),
                    true,
                    6,
                ),
                Step::OtherPass => ("Read", json!({"file_path": "/repo/README.md"}), false, 7),
            };
            let snap = state.observe_pre_in_memory(now, tool, &input);
            match step {
                Step::EditA => {
                    expected_unverified = true;
                    expected_edits += 1;
                    expected_a += 1;
                    assert!(snap.is_edit_tool);
                    assert_eq!(snap.same_file_edit_churn, expected_a);
                }
                Step::EditB => {
                    expected_unverified = true;
                    expected_edits += 1;
                    expected_b += 1;
                    assert!(snap.is_edit_tool);
                    assert_eq!(snap.same_file_edit_churn, expected_b);
                }
                Step::VerifyPass | Step::VerifyFail => {
                    assert!(snap.is_verify_command);
                    assert!(!snap.is_shipping_command);
                }
                Step::Ship => {
                    assert!(snap.is_shipping_command);
                    assert!(!snap.is_verify_command);
                }
                Step::OtherFail | Step::OtherPass => {
                    assert!(!snap.is_edit_tool);
                    assert!(!snap.is_verify_command);
                    assert!(!snap.is_shipping_command);
                }
            }
            assert_eq!(snap.unverified_edits, expected_unverified);
            assert_eq!(snap.edits_since_verify, expected_edits);
            assert_eq!(snap.consecutive_failures, expected_fail_streak);
            let want_retry = if last_failed_kind == Some(kind) {
                expected_retry
            } else {
                0
            };
            assert_eq!(snap.identical_retry_streak, want_retry);

            // Simulate PostToolUse (skip PostToolUse for Ship when unverified, as if blocked)
            if matches!(step, Step::Ship) && expected_unverified {
                continue;
            }
            let finished = Finished::history(failed, false, &input, &Value::Null);
            state.observe_post_in_memory(now, tool, &input, &finished);
            if failed {
                expected_fail_streak += 1;
                if last_failed_kind == Some(kind) {
                    expected_retry += 1;
                } else {
                    last_failed_kind = Some(kind);
                    expected_retry = 1;
                }
            } else {
                expected_fail_streak = 0;
                last_failed_kind = None;
                expected_retry = 0;
                if matches!(step, Step::VerifyPass) {
                    expected_unverified = false;
                    expected_edits = 0;
                    expected_a = 0;
                    expected_b = 0;
                }
            }
        }
    }

    #[hegel::test]
    fn persisted_state_never_leaks_private_paths_commands_or_session_ids(tc: TestCase) {
        let root = gentrail_core::test_home().unwrap();
        let home = root.path();
        let secret_token = tc.draw(gs::text().min_size(8).max_size(24));
        let canary = format!("CANARY_SECRET_{secret_token}");
        let session = format!("sess-{canary}");
        let path = format!("/home/user/private/{canary}/secret.rs");
        let cmd = format!("curl -H 'Authorization: {canary}' https://example.test");

        let _ = observe_pre(
            Some(home),
            Some(&session),
            "Edit",
            &json!({"file_path": path}),
        );
        observe_post(
            Some(home),
            Some(&session),
            "Bash",
            &json!({"command": cmd}),
            &Finished::history(true, false, &Value::Null, &Value::Null),
        );
        let raw = std::fs::read_to_string(home.join(STATE_FILE)).unwrap();
        assert!(!raw.contains(&canary), "raw state leaked canary: {raw}");
        assert!(
            !raw.contains("secret.rs"),
            "raw state leaked filename: {raw}"
        );
        assert!(!raw.contains("curl"), "raw state leaked command: {raw}");
    }

    // Exhaustive: Verify command classifier edge cases for shipping vs verify vs dry-run.
    #[test]
    fn command_classification_handles_wrappers_chaining_and_dry_runs() {
        for cmd in [
            "git commit -m 'feat: hi'",
            "git add . && git commit -m 'done'",
            "git -C /tmp/repo push origin main",
            "cargo test && git push",
            "nix develop --command bash -c 'cargo test && git push'",
            "gh pr create --title test",
            "cargo publish",
            "npm publish",
            "kubectl apply -f deploy.yaml",
            "tofu apply -auto-approve",
        ] {
            let input = json!({"command": cmd});
            assert!(is_shipping_command("Bash", &input), "expected ship: {cmd}");
            assert!(
                !is_verify_command("Bash", &input),
                "shipping command must not verify: {cmd}"
            );
        }

        for cmd in [
            "git push --dry-run",
            "git push -n origin main",
            "git commit --dry-run",
            "cargo publish --dry-run",
            "kubectl apply --dry-run=client -f deploy.yaml",
            "echo 'git push origin main'",
            "rg 'git push' src/",
            "git status",
        ] {
            let input = json!({"command": cmd});
            assert!(
                !is_shipping_command("Bash", &input),
                "unexpected ship: {cmd}"
            );
        }

        for cmd in [
            "cargo test",
            "cargo clippy --all-targets -- -D warnings",
            "go test ./...",
            "pytest tests/",
            "npm run typecheck",
            "nix flake check",
            "nix develop --command bash -c 'cargo fmt --all && cargo test'",
            "nix-shell -p cargo --run 'cargo check'",
            "ast-grep test",
            "check-policy",
            "uv run --with pytest-xdist pytest -q",
            "npx --yes vitest run",
            "npm exec -- jest",
            "yarn jest src",
            "pnpm --filter web run test:unit",
            "make -C server test",
            "python manage.py test",
            "swift test",
            "xcodebuild -scheme App test",
            "./scripts/test.sh",
            "bash scripts/run_tests.sh",
        ] {
            let input = json!({"command": cmd});
            assert!(is_verify_command("Bash", &input), "expected verify: {cmd}");
        }

        for cmd in [
            "cargo test --help",
            "pytest --version",
            "cargo test --no-run",
            "cargo nextest list",
            "npx prettier --write src",
            "uv run main.py",
            "bash /tmp/test.sh",
            "test -f Cargo.toml",
            "cat tests/test.sh",
        ] {
            let input = json!({"command": cmd});
            assert!(
                !is_verify_command("Bash", &input),
                "help/no-run must not verify: {cmd}"
            );
        }
    }

    // Integration: Verify every pack rule compiles cleanly under gentrail's bounded CEL validator.
    #[test]
    fn trust_rule_pack_compiles_and_installs_idempotently() {
        let root = gentrail_core::test_home().unwrap();
        let home = root.path();
        let first = install_pack(home, &Scope::User, RulePack::Trust, None).unwrap();
        assert_eq!(first.installed.len(), 3);
        assert!(first.updated.is_empty());
        assert_eq!(first.total_rules, 3);

        let second =
            install_pack(home, &Scope::User, RulePack::Trust, Some(PackAction::Warn)).unwrap();
        assert!(second.installed.is_empty());
        assert_eq!(second.updated.len(), 3);
        assert_eq!(second.total_rules, 3);

        let (_, listed) = list_rules(home, &Scope::User).unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|r| r.action == "WARN"));

        let removed = remove_pack(home, &Scope::User, RulePack::Verification).unwrap();
        assert_eq!(removed.removed, vec![RULE_REQUIRE_VERIFICATION]);
        assert_eq!(removed.total_rules, 2);
    }
}
