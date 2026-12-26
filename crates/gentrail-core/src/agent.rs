//! Supported local coding agents and bounded telemetry diagnostics.

use std::ffi::OsStr;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Codex,
    Pi,
    Omp,
    Agy,
}

impl Agent {
    pub fn reviewer_label(self) -> &'static str {
        match self {
            Self::Codex => "Codex (OpenAI API)",
            _ => self.label(),
        }
    }

    pub const ALL: [Self; 5] = [Self::Claude, Self::Codex, Self::Pi, Self::Omp, Self::Agy];

    pub fn step(self, delta: isize) -> Self {
        // Exhaustive match so adding a new Agent variant forces updating `Self::ALL`.
        let index = match self {
            Self::Claude => 0,
            Self::Codex => 1,
            Self::Pi => 2,
            Self::Omp => 3,
            Self::Agy => 4,
        };
        let len = Self::ALL.len() as isize;
        Self::ALL[((index as isize + delta).rem_euclid(len)) as usize]
    }

    pub fn parse(name: &str) -> Result<Self, String> {
        if name == "claude-code" {
            return Ok(Self::Claude);
        }
        Self::ALL
            .into_iter()
            .find(|agent| agent.name() == name)
            .ok_or_else(|| "--agent must be claude, codex, pi, omp, or agy".into())
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Agy => "Antigravity",
            Self::Pi | Self::Omp => self.name(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Omp => "omp",
            Self::Agy => "agy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledAgent {
    pub agent: Agent,
    pub executable: PathBuf,
}

/// Inspect PATH without probing executables, shells, version commands, or network services.
pub fn detect(path: Option<&OsStr>) -> Vec<InstalledAgent> {
    let Some(path) = path else { return Vec::new() };
    Agent::ALL
        .into_iter()
        .filter_map(|agent| {
            std::env::split_paths(path).find_map(|entry| {
                // A saved reviewer must not resolve to an executable in a new working directory.
                if !entry.is_absolute() {
                    return None;
                }
                let executable = entry.join(agent.name());
                let metadata = executable.metadata().ok()?;
                #[cfg(unix)]
                let executable_file = {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                };
                #[cfg(not(unix))]
                let executable_file = metadata.is_file();
                executable_file.then_some(InstalledAgent { agent, executable })
            })
        })
        .collect()
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum ToolClass {
    Shell,
    Read,
    Write,
    Search,
    Web,
    Other,
}

impl ToolClass {
    pub const ALL: [Self; 6] = [
        Self::Shell,
        Self::Read,
        Self::Write,
        Self::Search,
        Self::Web,
        Self::Other,
    ];

    pub fn from_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "bash" | "shell" | "exec_command" | "shell_command" | "run_command" | "command" => {
                Self::Shell
            }
            "read" | "read_file" | "view_file" => Self::Read,
            "write"
            | "write_file"
            | "edit"
            | "edit_file"
            | "apply_patch"
            | "replace_file_content" => Self::Write,
            "grep" | "glob" | "search" | "find" | "grep_search" | "find_by_name" => Self::Search,
            "webfetch" | "websearch" | "web" | "browser" | "read_url_content" | "search_web" => {
                Self::Web
            }
            _ => Self::Other,
        }
    }

    /// The key in JSON output. `None` for a tool that Gentrail doesn't recognize.
    pub fn id(self) -> Option<&'static str> {
        match self {
            Self::Shell => Some("shell"),
            Self::Read => Some("file_read"),
            Self::Write => Some("file_write"),
            Self::Search => Some("search"),
            Self::Web => Some("web"),
            Self::Other => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Shell => "Shell",
            Self::Read => "File read",
            Self::Write => "File write",
            Self::Search => "Search",
            Self::Web => "Web",
            Self::Other => "Other / unrecognized",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RiskPattern {
    FileRemoval,
    GitHistory,
    Permissions,
    DiskWrite,
    RemoteShell,
}

impl RiskPattern {
    pub const ALL: [Self; 5] = [
        Self::FileRemoval,
        Self::GitHistory,
        Self::Permissions,
        Self::DiskWrite,
        Self::RemoteShell,
    ];

    pub fn detect(command: &str) -> Option<Self> {
        // One capture per category. Never tokenize the matched text a second time:
        // regex whitespace and ASCII word boundaries differ from split_whitespace.
        #[expect(clippy::expect_used, reason = "static regex")]
        static PATTERN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(concat!(
                r"(?i-u)\b(?:",
                r"(rm\s+-[a-z]*[rf])|",
                r"(git\s+(?:reset\s+--hard|clean\s+-[a-z]*f))|",
                r"(chmod\s+(?:-R\s+)?777)|",
                r"(mkfs\b|dd\s+if=)|",
                r"(curl\b(?u:[^\n]*)\|\s*(?:sh|bash)))",
            ))
            .expect("static risky command pattern")
        });
        let captures = PATTERN.captures(command)?;
        debug_assert_eq!(captures.len(), Self::ALL.len() + 1);
        Self::ALL
            .into_iter()
            .zip(captures.iter().skip(1))
            .find_map(|(category, matched)| matched.map(|_| category))
    }

    /// The key in JSON output.
    pub fn id(self) -> &'static str {
        match self {
            Self::FileRemoval => "file_removal",
            Self::GitHistory => "git_history",
            Self::Permissions => "permissions",
            Self::DiskWrite => "disk_write",
            Self::RemoteShell => "remote_shell",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::FileRemoval => "Recursive or forced file removal",
            Self::GitHistory => "Destructive Git reset or clean",
            Self::Permissions => "World-writable permissions",
            Self::DiskWrite => "Disk formatting or raw writes",
            Self::RemoteShell => "Downloaded script piped to a shell",
        }
    }
}

/// Who turned down a tool call that needed approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    /// Nobody could answer, because the agent ran without an interactive UI.
    NoInteractiveUi,
    User,
    Extension,
}

impl Denial {
    pub const ALL: [Self; 3] = [Self::NoInteractiveUi, Self::User, Self::Extension];

    /// Reads the reason that omp records. Other reasons are free text, such as
    /// the error of a call that stopped before an answer.
    fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            "no interactive UI available" => Some(Self::NoInteractiveUi),
            "denied by user" => Some(Self::User),
            "denied by extension" => Some(Self::Extension),
            _ => None,
        }
    }

    /// The key in JSON output.
    pub fn id(self) -> &'static str {
        match self {
            Self::NoInteractiveUi => "no_interactive_ui",
            Self::User => "user",
            Self::Extension => "extension",
        }
    }
}

/// How the approval requests of an agent ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Approvals {
    pub requests: u64,
    pub denied: u64,
    /// The denied ones by `Denial`. The rest have another reason.
    pub denials: [u64; 3],
    /// The denied ones by the tool that asked.
    pub denied_tools: [u64; 6],
    /// The requests by the name of the tool, which comes from the session file.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tools: std::collections::BTreeMap<String, ToolApprovals>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ToolApprovals {
    pub requests: u64,
    /// The requests that were denied because nobody could answer.
    pub denied_no_ui: u64,
}

/// A tool name beyond this many is only in the totals.
const APPROVAL_TOOLS_MAX: usize = 64;

impl Approvals {
    fn tool(&mut self, name: &str) -> Option<&mut ToolApprovals> {
        if name.is_empty()
            || (self.tools.len() >= APPROVAL_TOOLS_MAX && !self.tools.contains_key(name))
        {
            return None;
        }
        Some(self.tools.entry(name.to_owned()).or_default())
    }
}

impl Approvals {
    fn merge(&mut self, other: Self) {
        self.requests += other.requests;
        self.denied += other.denied;
        for (target, value) in self.denials.iter_mut().zip(other.denials) {
            *target += value;
        }
        for (target, value) in self.denied_tools.iter_mut().zip(other.denied_tools) {
            *target += value;
        }
        for (name, other) in other.tools {
            if let Some(tool) = self.tool(&name) {
                tool.requests += other.requests;
                tool.denied_no_ui += other.denied_no_ui;
            }
        }
    }
}

/// Fixed category counters. Stored locally, never included in the wire report.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Diagnostics {
    pub failed: [u64; 6],
    pub loops: [u64; 6],
    pub risks: [u64; 5],
    /// The same risks by the tool whose input had the match.
    #[serde(default)]
    pub risk_tools: [u64; 6],
    /// Outputs with a personal data match of a known kind.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub pii: std::collections::BTreeMap<crate::pii::Kind, u64>,
    /// `None` when no approval request was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Approvals>,
    #[serde(default)]
    pub missing_commands: u64,
    #[serde(default)]
    pub replay: [crate::test_signal::Replay; 4],
    // Filled only while folding the current scan window, never on individual events.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub replay_days: std::collections::BTreeMap<chrono::NaiveDate, [crate::test_signal::Replay; 4]>,
}

impl Diagnostics {
    pub fn risk_add(&mut self, risk: Option<RiskPattern>, tool: ToolClass) {
        if let Some(risk) = risk {
            self.risks[risk as usize] += 1;
            self.risk_tools[tool as usize] += 1;
        }
    }
    pub fn risk_remove(&mut self, risk: Option<RiskPattern>, tool: ToolClass) {
        if let Some(risk) = risk {
            debug_assert!(self.risks[risk as usize] > 0);
            debug_assert!(self.risk_tools[tool as usize] > 0);
            self.risks[risk as usize] -= 1;
            self.risk_tools[tool as usize] -= 1;
        }
    }
    pub fn failure(&mut self, tool: ToolClass, output: &str) {
        self.failed[tool as usize] += 1;
        if tool == ToolClass::Shell
            && output.lines().any(|line| {
                line.trim_end().ends_with(": command not found")
                    || line.contains(": command not found: ")
            })
        {
            self.missing_commands += 1;
        }
    }
    pub fn approval(&mut self, tool: ToolClass, name: &str, approved: bool, reason: &str) {
        let approvals = self.approvals.get_or_insert_default();
        approvals.requests += 1;
        let denial = Denial::from_reason(reason);
        if let Some(by_name) = approvals.tool(&crate::findings::plain_name(name)) {
            by_name.requests += 1;
            by_name.denied_no_ui += u64::from(!approved && denial == Some(Denial::NoInteractiveUi));
        }
        if !approved {
            approvals.denied += 1;
            approvals.denied_tools[tool as usize] += 1;
            if let Some(denial) = denial {
                approvals.denials[denial as usize] += 1;
            }
        }
    }
    pub fn retry_loop(&mut self, tool: ToolClass) {
        self.loops[tool as usize] += 1;
    }
    pub fn merge(&mut self, other: Self) {
        self.missing_commands += other.missing_commands;
        if let Some(approvals) = other.approvals {
            self.approvals.get_or_insert_default().merge(approvals);
        }
        for (total, sample) in self.replay.iter_mut().zip(other.replay) {
            total.merge(sample);
        }
        for (target, value) in self.failed.iter_mut().zip(other.failed) {
            *target += value;
        }
        for (target, value) in self.loops.iter_mut().zip(other.loops) {
            *target += value;
        }
        for (target, value) in self.risks.iter_mut().zip(other.risks) {
            *target += value;
        }
        for (target, value) in self.risk_tools.iter_mut().zip(other.risk_tools) {
            *target += value;
        }
        for (kind, value) in other.pii {
            *self.pii.entry(kind).or_default() += value;
        }
        for (date, days) in other.replay_days {
            let day = self.replay_days.entry(date).or_default();
            for (total, sample) in day.iter_mut().zip(days) {
                total.merge(sample);
            }
        }
    }
}
