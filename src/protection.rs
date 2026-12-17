//! Pi and omp data protection is independent of scan consent and PreToolUse enforcement.
use crate::{hook_files::Target, hooks, scope::Scope};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    #[default]
    Off,
    Warn,
    Block,
    Ask,
    Redact,
    Tokenize,
}

impl Mode {
    pub const ALL: [Self; 6] = [
        Self::Off,
        Self::Warn,
        Self::Block,
        Self::Redact,
        Self::Tokenize,
        Self::Ask,
    ];

    pub fn supported_by(self, agent: hooks::Agent) -> bool {
        use hooks::Agent;
        match self {
            Self::Off | Self::Block => true,
            Self::Ask => agent != Agent::Codex,
            Self::Warn | Self::Redact => agent == Agent::Pi,
            Self::Tokenize => matches!(agent, Agent::Pi | Agent::Omp),
        }
    }

    pub fn cycle(self, agent: hooks::Agent, backwards: bool) -> Self {
        use Mode::*;
        let mut modes = [Off, Block, Ask, Tokenize, Redact, Warn];
        if backwards {
            modes.reverse();
        }
        modes
            .into_iter()
            .cycle()
            .take(modes.len() * 2)
            .skip_while(|&m| m != self)
            .skip(1)
            .find(|m| m.supported_by(agent))
            .unwrap_or(Off)
    }

    pub fn agent_label(self, agent: hooks::Agent) -> String {
        let label = match self {
            Self::Ask if matches!(agent, hooks::Agent::Claude | hooks::Agent::Agy) => {
                "Ask on tool calls"
            }
            Self::Ask => "Ask before sharing",
            _ => self.label(),
        };
        format!("{}: {label}", agent.label())
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Warn => "Warn (send unchanged)",
            Self::Block => "Block sensitive text",
            Self::Ask => "Ask before sharing (interactive)",
            Self::Redact => "Redact (irreversible)",
            Self::Tokenize => "Tokenize (session only)",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LegacyConfigV1 {
    mode: Mode,
    executable: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    home: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct ConfigV2 {
    agent: String,
    mode: Mode,
    executable: PathBuf,
    home: PathBuf,
}

fn agent_key(agent: hooks::Agent) -> Result<&'static str, String> {
    match agent {
        hooks::Agent::Pi => Ok("pi"),
        hooks::Agent::Omp => Ok("omp"),
        _ => Err("Session protection is only supported for pi and omp.".into()),
    }
}

fn canonical_home(home: &Path) -> Result<PathBuf, String> {
    home.canonicalize()
        .map_err(|_| "Cannot locate protection home.".into())
}

fn agent_path(agent: hooks::Agent, home: &Path, native: bool) -> Result<PathBuf, String> {
    agent_key(agent)?;
    let home = canonical_home(home)?;
    Ok(hooks::target(agent, &Scope::User, &home, native)?.with_file_name("gentrail-protection.js"))
}

fn path(home: &Path) -> Result<PathBuf, String> {
    let native = std::env::var_os("HOME").as_deref() == Some(home.as_os_str());
    agent_path(hooks::Agent::Pi, home, native)
}

const HEADER_V1: &str = "// Gentrail Local pi protection v1\nconst config = ";
const HEADER_V2: &str = "// Gentrail Local session protection v2\nconst config = ";
const MODIFIED: &str =
    "Check gentrail-protection.js in agent extensions. Gentrail won't overwrite a modified file.";

fn extension_v1(config: &LegacyConfigV1) -> Result<Vec<u8>, String> {
    let json =
        serde_json::to_string(config).map_err(|_| "Cannot encode pi protection settings.")?;
    let adapter = if config.home.is_some() {
        BLOCK_ADAPTER_V1
    } else {
        ADAPTER_V1
    };
    Ok(format!("{HEADER_V1}{json};\n{adapter}").into_bytes())
}

fn extension_v2(config: &ConfigV2) -> Result<Vec<u8>, String> {
    let json =
        serde_json::to_string(config).map_err(|_| "Cannot encode session protection settings.")?;
    let adapter = match config.mode {
        Mode::Ask => ASK_ADAPTER,
        Mode::Block => BLOCK_ADAPTER_V2,
        _ => ADAPTER_V2,
    };
    Ok(format!("{HEADER_V2}{json};\n{adapter}").into_bytes())
}

fn config_v2(bytes: &[u8]) -> Option<ConfigV2> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.strip_prefix(HEADER_V2))
        .and_then(|rest| rest.split_once(";\n"))
        .and_then(|(config, _)| serde_json::from_str::<ConfigV2>(config).ok())
}

pub(crate) fn tracks(bytes: &[u8], agent: hooks::Agent) -> bool {
    config_v2(bytes).is_some_and(|config| config.agent == agent.name())
}
fn installed(bytes: Option<&[u8]>) -> Result<Mode, String> {
    let Some(bytes) = bytes else {
        return Ok(Mode::Off);
    };
    let text = std::str::from_utf8(bytes).map_err(|_| MODIFIED)?;
    if let Some(config) = config_v2(bytes) {
        if config.mode == Mode::Off
            || !matches!(config.agent.as_str(), "pi" | "omp")
            || !config.executable.is_absolute()
            || !config.home.is_absolute()
            || extension_v2(&config)? != bytes
        {
            return Err(MODIFIED.into());
        }
        return Ok(config.mode);
    }
    if let Some(rest) = text.strip_prefix(HEADER_V1) {
        let json = rest.split_once(";\n").ok_or(MODIFIED)?.0;
        let config: LegacyConfigV1 = serde_json::from_str(json).map_err(|_| MODIFIED)?;
        if matches!(config.mode, Mode::Off | Mode::Ask)
            || !config.executable.is_absolute()
            || (config.home.is_some() && config.mode != Mode::Block)
            || extension_v1(&config)? != bytes
        {
            return Err(MODIFIED.into());
        }
        return Ok(config.mode);
    }
    Err(MODIFIED.into())
}

pub(crate) fn rebind(bytes: &[u8], agent: hooks::Agent, home: &Path) -> Result<Vec<u8>, String> {
    // Only rewrite a complete, byte-identical generated adapter for this profile.
    let mode = installed(Some(bytes))?;
    let mut config = config_v2(bytes).ok_or(MODIFIED)?;
    if config.home != home || config.agent != agent.name() || !mode.supported_by(agent) {
        return Err(MODIFIED.into());
    }
    config.executable = hooks::executable_path()?;
    extension_v2(&config)
}

pub(crate) fn verified_mode(bytes: &[u8], home: &Path) -> Result<Mode, String> {
    let mode = installed(Some(bytes))?;
    let executable = hooks::executable_path()?;
    let canon = canonical_home(home)?;
    for agent in ["pi", "omp"] {
        let expected_v2 = extension_v2(&ConfigV2 {
            agent: agent.to_owned(),
            mode,
            executable: executable.clone(),
            home: canon.clone(),
        })?;
        if expected_v2 == bytes {
            return Ok(mode);
        }
    }
    let expected_v1 = extension_v1(&LegacyConfigV1 {
        mode,
        executable,
        home: (mode == Mode::Block).then(|| home.to_owned()),
    })?;
    if expected_v1 == bytes {
        return Ok(mode);
    }
    Err(MODIFIED.into())
}

pub(crate) fn update(
    before: Option<&[u8]>,
    agent: hooks::Agent,
    action: hooks::Action,
    requested: Mode,
    home: &Path,
) -> Result<(hooks::State, Option<Vec<u8>>), String> {
    use hooks::{Action, State};
    let agent_name = agent_key(agent)?;
    let mode = installed(before)?;
    if action == Action::Status {
        return Ok((
            if mode == Mode::Off {
                State::Absent
            } else {
                State::Configured
            },
            None,
        ));
    }
    if action == Action::Install
        && requested == Mode::Block
        && !matches!(mode, Mode::Off | Mode::Block)
    {
        return Err(
            "Agent already has another protection mode. Remove protection before switching to block mode."
                .into(),
        );
    }
    let after = if action == Action::Install {
        Some(extension_v2(&ConfigV2 {
            agent: agent_name.to_owned(),
            mode: requested,
            home: canonical_home(home)?,
            executable: hooks::executable_path()?,
        })?)
    } else {
        None
    };
    Ok((
        if after.is_some() {
            State::Configured
        } else {
            State::Absent
        },
        after,
    ))
}

pub(crate) fn set_mode(
    agent: hooks::Agent,
    home: &Path,
    native: bool,
    mode: Mode,
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let enabled = mode != Mode::Off;
    let Some(target) = Target::open(&agent_path(agent, home, native)?, enabled, true)? else {
        return finish();
    };
    let before = target.read()?;
    installed(before.as_deref())?;
    let after = if enabled {
        Some(extension_v2(&ConfigV2 {
            agent: agent.name().to_owned(),
            mode,
            home: canonical_home(home)?,
            executable: hooks::executable_path()?,
        })?)
    } else {
        None
    };
    crate::hook_files::commit(&[(target, before, after)], finish)
}

pub(crate) fn load(home: &Path) -> Result<Mode, String> {
    let Some(target) = Target::open(&path(home)?, false, false)? else {
        return Ok(Mode::Off);
    };
    installed(target.read()?.as_deref())
}

pub(crate) fn save(
    home: &Path,
    mode: Mode,
    finish: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    set_mode(
        hooks::Agent::Pi,
        home,
        std::env::var_os("HOME").as_deref() == Some(home.as_os_str()),
        mode,
        finish,
    )
}

// Legacy v1 adapters retained strictly to recognize, remove, or upgrade
// previously installed v1 extensions without clobbering user-modified files.
const BLOCK_ADAPTER_V1: &str = r#"import { spawnSync } from "node:child_process";
export default function (pi) {
  const reason = "Gentrail withheld sensitive or uncheckable text.";
  function allowed(check, payload) {
    try {
      const input = JSON.stringify(payload);
      if (Buffer.byteLength(input) > 1048576) return false;
      const r = spawnSync(config.executable, ["guard", check, config.home], {
        input, encoding: "utf8", env: {}, timeout: 1500, killSignal: "SIGKILL", maxBuffer: 65536,
      });
      return !r.error && !r.signal && r.status === 0 && !r.stdout;
    } catch { return false; }
  }
  const textOf = content => typeof content === "string" ? content :
    content.filter(part => part.type === "text").map(part => part.text).join("");
  const safePrompt = prompt => allowed("prompt", { hook_event_name: "UserPromptSubmit", prompt });
  pi.on("input", (event, ctx) => {
    if (safePrompt(event.text)) return;
    if (ctx.hasUI) ctx.ui.notify(reason, "error");
    else console.error(reason);
    return { action: "handled", handled: true };
  });
  pi.on("tool_call", event => {
    if (!allowed("input", { hook_event_name: "PreToolUse", tool_input: event.input })) {
      return { block: true, reason };
    }
  });
  pi.on("tool_result", event => {
    const text = textOf(event.content);
    if (!allowed("output", { hook_event_name: "PostToolUse", tool_response: text })) {
      return { content: [{ type: "text", text: reason }], details: null, isError: true };
    }
  });
  // omp print mode skips input. Replace sensitive user text in the model-facing context.
  pi.on("context", event => {
    const messages = event.messages.slice();
    for (let i = messages.length - 1; i >= 0; i--) {
      const message = messages[i];
      if (message.role !== "user") continue;
      const text = textOf(message.content);
      if (safePrompt(text)) return;
      messages[i] = { ...message, content: [{type: "text", text: reason}] };
      return { messages };
    }
  });
}
"#;

const ADAPTER_V1: &str = r#"import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";

export default function (pi) {
  const limit = 1048576;
  const tokens = new Map();
  const originals = new Map();
  let stored = 0;
  const clear = () => { tokens.clear(); originals.clear(); stored = 0; };
  pi.on("session_shutdown", clear);
  pi.on("session_start", (_, ctx) => {
    clear();
    if (ctx.mode === "tui") ctx.ui.setStatus("gentrail", "Gentrail: " + config.mode);
  });

  function check(text, ctx) {
    if (typeof text !== "string" || Buffer.byteLength(text) > limit) throw Error();
    const redact = config.mode === "redact";
    const result = spawnSync(config.executable, [redact ? "redact" : "pii", "-"], {
      input: text, encoding: "utf8", env: {}, timeout: 1500, killSignal: "SIGKILL", maxBuffer: limit,
    });
    if (result.error || result.signal || result.status !== 0) throw Error();
    if (redact) return result.stdout;
    const findings = JSON.parse(result.stdout).findings.filter(f => f.kind !== "placeholder");
    if (!findings.length) return text;
    if (config.mode === "warn") {
      const warning = "Gentrail: possible sensitive data. Sending unchanged.";
      if (ctx.hasUI) ctx.ui.notify(warning, "warning");
      else console.error(warning);
      return text;
    }
    if (config.mode !== "tokenize") throw Error();
    const bytes = Buffer.from(text);
    let cursor = 0, output = "";
    for (const { start_byte: start, end_byte: end } of findings) {
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < cursor || end <= start || end > bytes.length) throw Error();
      const value = bytes.toString("utf8", start, end);
      if (!tokens.has(value)) {
        if (stored + end - start > limit || tokens.size >= 4096) throw Error();
        const token = "[GT_" + randomBytes(16).toString("hex") + "]";
        if (originals.has(token)) throw Error();
        tokens.set(value, token);
        originals.set(token, value);
        stored += end - start;
      }
      output += bytes.toString("utf8", cursor, start) + tokens.get(value);
      cursor = end;
    }
    output += bytes.toString("utf8", cursor);
    if (Buffer.byteLength(output) > limit) throw Error();
    return output;
  }

  const blocked = "Gentrail withheld sensitive or uncheckable text.";
  pi.on("input", (event, ctx) => {
    try {
      const text = check(event.text, ctx);
      return text === event.text ? { action: "continue" } : { action: "transform", text };
    } catch {
      if (ctx.hasUI) ctx.ui.notify(blocked, "error");
      else console.error(blocked);
      return { action: "handled" };
    }
  });
  pi.on("tool_result", (event, ctx) => {
    try {
      const blocks = event.content.filter(part => part.type === "text");
      if (!blocks.length) return;
      if (blocks.some(part => typeof part.text !== "string")) throw Error();
      const raw = blocks.map(part => part.text).join("");
      const text = check(raw, ctx);
      if (raw === text) return;
      return { content: [{ type: "text", text }, ...event.content.filter(part => part.type !== "text")], details: null };
    } catch {
      return { content: [{ type: "text", text: blocked }], details: null, isError: true };
    }
  });
  if (config.mode === "tokenize") pi.registerCommand("gentrail-reveal", {
    description: "Show one session token locally without sending it to the model",
    handler: async (args, ctx) => {
      if (ctx.mode !== "tui") return;
      const value = originals.get(args.trim());
      if (!value) return ctx.ui.notify("Unknown session token", "warning");
      if (await ctx.ui.confirm("Gentrail", "Reveal the original value on this terminal?")) {
        await ctx.ui.select("Original value", [JSON.stringify(value)]);
      }
    },
  });
}
"#;

// Pi and omp expose these events only to a native extension. Never put original values
// in a session message, argument, environment variable or settings file.
const BLOCK_ADAPTER_V2: &str = r#"import { spawnSync } from "node:child_process";
export default function (pi) {
  const reason = "Gentrail withheld sensitive or uncheckable text.";
  function allowed(check, payload) {
    try {
      const input = JSON.stringify(payload);
      if (Buffer.byteLength(input) > 1048576) return false;
      const r = spawnSync(config.executable, ["guard", config.agent + ":" + check, config.home], {
        input, encoding: "utf8", env: {}, timeout: 1500, killSignal: "SIGKILL", maxBuffer: 65536,
      });
      return !r.error && !r.signal && r.status === 0 && !r.stdout;
    } catch { return false; }
  }
  const textOf = content => typeof content === "string" ? content :
    content.filter(part => part.type === "text").map(part => part.text).join("");
  const safePrompt = prompt => allowed("prompt", { hook_event_name: "UserPromptSubmit", prompt });
  pi.on("input", (event, ctx) => {
    if (safePrompt(event.text)) return;
    if (ctx.hasUI) ctx.ui.notify(reason, "error");
    else console.error(reason);
    return { action: "handled", handled: true };
  });
  pi.on("tool_call", event => {
    if (!allowed("input", { hook_event_name: "PreToolUse", tool_input: event.input })) {
      return { block: true, reason };
    }
  });
  pi.on("tool_result", event => {
    const text = textOf(event.content);
    if (!allowed("output", { hook_event_name: "PostToolUse", tool_response: text })) {
      return { content: [{ type: "text", text: reason }], details: null, isError: true };
    }
  });
  // omp print mode skips input. Replace sensitive user text in the model-facing context.
  pi.on("context", event => {
    const messages = event.messages.slice();
    for (let i = messages.length - 1; i >= 0; i--) {
      const message = messages[i];
      if (message.role !== "user") continue;
      const text = textOf(message.content);
      if (safePrompt(text)) return;
      messages[i] = { ...message, content: [{type: "text", text: reason}] };
      return { messages };
    }
  });
}
"#;

const ASK_ADAPTER: &str = r#"import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
export default function (pi) {
  let accepted;
  const digest = text => createHash("sha256").update(text).digest("hex");
  pi.on("session_start", () => { accepted = undefined; });
  pi.on("session_shutdown", () => { accepted = undefined; });
  const reason = "Gentrail withheld sensitive or uncheckable text.";
  const textOf = content => typeof content === "string" ? content :
    content.filter(part => part.type === "text").map(part => {
      if (typeof part.text !== "string") throw Error();
      return part.text;
    }).join("");
  async function allowed(check, payload, ctx, question) {
    try {
      const input = JSON.stringify(payload);
      if (Buffer.byteLength(input) > 1048576) return false;
      const interactive = ctx?.mode === "tui" && ctx.hasUI;
      const event = config.agent + ":" + (interactive ? "ask-" : "") + check;
      const result = spawnSync(config.executable, ["guard", event, config.home], {
        input, encoding: "utf8", env: {}, timeout: 1500, killSignal: "SIGKILL", maxBuffer: 65536,
      });
      if (result.error || result.signal || result.status !== 0) return false;
      if (!result.stdout) return true;
      if (!interactive || JSON.parse(result.stdout).decision !== "ask") return false;
      const choice = await ctx.ui.select("Gentrail: sensitive data. " + question, ["Withhold", "Allow once"]);
      return choice === "Allow once";
    } catch { return false; }
  }
  const prompt = (text, ctx) => allowed("prompt", { hook_event_name: "UserPromptSubmit", prompt: text }, ctx,
    "Send this prompt unchanged? It can stay in history.");
  pi.on("input", async (event, ctx) => {
    accepted = undefined;
    if (typeof event.text === "string" && await prompt(event.text, ctx)) {
      accepted = digest(event.text);
      return;
    }
    if (ctx.hasUI) ctx.ui.notify(reason, "warning");
    else console.error(reason);
    return { action: "handled", handled: true };
  });
  // Some paths skip input. Recheck changed text, but don't ask twice for the same turn.
  pi.on("context", async (event, ctx) => {
    const messages = event.messages.slice();
    for (let i = messages.length - 1; i >= 0; i--) {
      const message = messages[i];
      if (message.role !== "user") continue;
      try {
        const text = textOf(message.content);
        if (accepted === digest(text) || await prompt(text, ctx)) return;
      } catch {}
      messages[i] = { ...message, content: [{type: "text", text: reason}] };
      return { messages };
    }
  });
  pi.on("tool_call", async (event, ctx) => {
    if (!await allowed("input", { hook_event_name: "PreToolUse", tool_input: event.input }, ctx,
      "Let this tool run with sensitive arguments this time?")) return { block: true, reason };
  });
  pi.on("tool_result", async (event, ctx) => {
    try {
      if (await allowed("output", { hook_event_name: "PostToolUse", tool_response: textOf(event.content) }, ctx,
        "Send this result unchanged? It can stay in history.")) return;
    } catch {}
    return { content: [{ type: "text", text: reason }], details: null, isError: true };
  });
}
"#;

const ADAPTER_V2: &str = r#"import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";

export default function (pi) {
  const limit = 1048576;
  const tokens = new Map();
  const originals = new Map();
  let seenPrompt;
  let stored = 0;
  const clear = () => { tokens.clear(); originals.clear(); seenPrompt = undefined; stored = 0; };
  pi.on("session_shutdown", clear);
  pi.on("session_start", (_, ctx) => {
    clear();
    if (ctx.mode === "tui") ctx.ui.setStatus("gentrail", "Gentrail: " + config.mode);
  });

  function check(text, eventName, ctx) {
    if (typeof text !== "string" || Buffer.byteLength(text) > limit) throw Error();
    const redact = config.mode === "redact";
    const result = spawnSync(
      config.executable,
      ["protect-text", config.agent, config.mode, eventName, config.home],
      {
        input: text, encoding: "utf8", env: {}, timeout: 1500, killSignal: "SIGKILL", maxBuffer: limit,
      },
    );
    if (result.error || result.signal || result.status !== 0) throw Error();
    if (redact) return result.stdout;
    const findings = JSON.parse(result.stdout).findings.filter(f => f.kind !== "placeholder");
    if (!findings.length) return text;
    if (config.mode === "warn") {
      const warning = "Gentrail: possible sensitive data. Sending unchanged.";
      if (ctx && ctx.hasUI) ctx.ui.notify(warning, "warning");
      else console.error(warning);
      return text;
    }
    if (config.mode !== "tokenize") throw Error();
    const bytes = Buffer.from(text);
    let cursor = 0, output = "";
    for (const { start_byte: start, end_byte: end } of findings) {
      if (!Number.isInteger(start) || !Number.isInteger(end) || start < cursor || end <= start || end > bytes.length) throw Error();
      const value = bytes.toString("utf8", start, end);
      if (!tokens.has(value)) {
        if (stored + end - start > limit || tokens.size >= 4096) throw Error();
        const token = "[GT_" + randomBytes(16).toString("hex") + "]";
        if (originals.has(token)) throw Error();
        tokens.set(value, token);
        originals.set(token, value);
        stored += end - start;
      }
      output += bytes.toString("utf8", cursor, start) + tokens.get(value);
      cursor = end;
    }
    output += bytes.toString("utf8", cursor);
    if (Buffer.byteLength(output) > limit) throw Error();
    return output;
  }

  const textOf = content => typeof content === "string" ? content :
    content.filter(part => part.type === "text").map(part => part.text).join("");
  const recordSeen = text => {
    seenPrompt = text;
  };
  const blocked = "Gentrail withheld sensitive or uncheckable text.";
  pi.on("input", (event, ctx) => {
    try {
      const text = check(event.text, "prompt", ctx);
      recordSeen(text);
      return text === event.text ? { action: "continue" } : { action: "transform", text };
    } catch {
      if (ctx && ctx.hasUI) ctx.ui.notify(blocked, "error");
      else console.error(blocked);
      return { action: "handled", handled: true };
    }
  });
  // omp print mode skips input. Transform or withhold sensitive user text in model-facing context
  // without double-transforming prompts already handled by input.
  pi.on("context", (event, ctx) => {
    const messages = event.messages.slice();
    for (let i = messages.length - 1; i >= 0; i--) {
      const message = messages[i];
      if (message.role !== "user") continue;
      try {
        const raw = textOf(message.content);
        if (seenPrompt === raw) return;
        const text = check(raw, "prompt", ctx);
        recordSeen(text);
        if (raw === text) return;
        messages[i] = { ...message, content: [{ type: "text", text }] };
        return { messages };
      } catch {
        messages[i] = { ...message, content: [{ type: "text", text: blocked }] };
        return { messages };
      }
    }
  });
  pi.on("tool_result", (event, ctx) => {
    try {
      const blocks = event.content.filter(part => part.type === "text");
      if (!blocks.length) return;
      if (blocks.some(part => typeof part.text !== "string")) throw Error();
      const raw = blocks.map(part => part.text).join("");
      const text = check(raw, "output", ctx);
      if (raw === text) return;
      return { content: [{ type: "text", text }, ...event.content.filter(part => part.type !== "text")], details: null };
    } catch {
      return { content: [{ type: "text", text: blocked }], details: null, isError: true };
    }
  });
  if (config.mode === "tokenize") pi.registerCommand("gentrail-reveal", {
    description: "Show one session token locally without sending it to the model",
    handler: async (args, ctx) => {
      if (!ctx || !ctx.hasUI || ctx.mode !== "tui") return;
      const value = originals.get(args.trim());
      if (!value) return ctx.ui.notify("Unknown session token", "warning");
      if (await ctx.ui.confirm("Gentrail", "Reveal the original value on this terminal?")) {
        await ctx.ui.select("Original value", [JSON.stringify(value)]);
      }
    },
  });
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum Operation {
        Save(Mode),
        FailSave(Mode),
        Reload,
    }

    #[allow(clippy::unwrap_used)]
    fn replay(steps: &[Operation]) {
        let home = crate::test_home().unwrap();
        let home = home.path();
        let file = path(home).unwrap();
        let mut committed = Mode::Off;
        for (index, &step) in steps.iter().enumerate() {
            let trace = &steps[..=index];
            let unchanged = !matches!(step, Operation::Save(_)) && committed != Mode::Off;
            let before = unchanged.then(|| std::fs::read(&file).unwrap());
            match step {
                Operation::Save(mode) => {
                    assert_eq!(
                        save(home, mode, || Ok(())),
                        Ok(()),
                        "step {index}: {trace:?}"
                    );
                    committed = mode;
                }
                Operation::FailSave(mode) => {
                    let result = save(home, mode, || Err("profile failed".into()));
                    assert_eq!(
                        result,
                        Err("profile failed".into()),
                        "step {index}: {trace:?}"
                    );
                }
                Operation::Reload => {}
            }
            assert_eq!(
                file.try_exists().unwrap(),
                committed != Mode::Off,
                "step {index}: {trace:?}"
            );
            assert_eq!(load(home), Ok(committed), "step {index}: {trace:?}");
            if let Some(bytes) = before {
                assert!(
                    std::fs::read(&file).is_ok_and(|after| after == bytes),
                    "extension bytes changed at step {index}: {trace:?}"
                );
            }
        }
    }

    #[test]
    fn every_mode_change_can_be_retried_after_repeated_failures() {
        use Operation::{FailSave, Reload, Save};
        for from in Mode::ALL {
            for to in Mode::ALL {
                replay(&[Save(from), FailSave(to), FailSave(to), Save(to), Reload]);
            }
        }
    }

    #[hegel::test]
    fn protection_lifecycle(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let mut operations = vec![Operation::Reload];
        for mode in Mode::ALL {
            operations.extend([Operation::Save(mode), Operation::FailSave(mode)]);
        }
        let steps = tc.draw(
            gs::vecs(gs::sampled_from(operations))
                .min_size(1)
                .max_size(32),
        );
        replay(&steps);
    }

    #[test]
    fn changes_preserve_user_edits_and_roll_back_failed_saves()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = crate::test_home()?;
        let home = home.path();
        let file = path(home)?;
        assert_eq!(load(home)?, Mode::Off);
        assert!(!file.exists());
        for mode in Mode::ALL {
            save(home, mode, || Ok(()))?;
            assert_eq!(load(home)?, mode);
        }
        let installed = std::fs::read(&file)?;
        assert!(save(home, Mode::Off, || Err("profile failed".into())).is_err());
        assert_eq!(std::fs::read(&file)?, installed);
        save(home, Mode::Off, || Ok(()))?;
        assert!(!file.exists());
        std::fs::write(&file, b"my extension")?;
        assert!(save(home, Mode::Warn, || Ok(())).is_err());
        assert_eq!(std::fs::read(file)?, b"my extension");
        Ok(())
    }

    #[test]
    fn recognizes_upgrades_and_removes_legacy_v1_extensions()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = crate::test_home()?;
        let home = home.path();
        let file = path(home)?;
        let exe = std::env::current_exe()?;
        std::fs::create_dir_all(file.parent().ok_or("missing parent")?)?;

        for (mode, with_home) in [(Mode::Tokenize, false), (Mode::Block, true)] {
            let v1 = extension_v1(&LegacyConfigV1 {
                mode,
                executable: exe.clone(),
                home: with_home.then(|| home.to_owned()),
            })?;
            std::fs::write(&file, &v1)?;
            assert_eq!(load(home)?, mode);
            assert_eq!(verified_mode(&v1, home)?, mode);
            // Upgrade v1 -> v2
            save(home, Mode::Redact, || Ok(()))?;
            let upgraded = std::fs::read_to_string(&file)?;
            assert!(upgraded.starts_with(HEADER_V2));
            assert!(upgraded.contains("protect-text"));
            // Remove
            save(home, Mode::Off, || Ok(()))?;
            assert!(!file.exists());
        }
        Ok(())
    }

    #[test]
    fn set_mode_supports_pi_and_omp_with_canonical_home_and_rejects_other_agents()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = crate::test_home()?;
        let home = home.path();
        let canon = canonical_home(home)?;

        for agent in [hooks::Agent::Pi, hooks::Agent::Omp] {
            let expected_agent = agent_key(agent)?;
            // Tokenize uses protect-text + canonical home + context fallback
            set_mode(agent, home, false, Mode::Tokenize, || Ok(()))?;
            let target = agent_path(agent, home, false)?;
            let content = std::fs::read_to_string(&target)?;
            assert!(content.starts_with(HEADER_V2));
            assert!(content.contains(&format!("\"agent\":\"{expected_agent}\"")));
            assert!(content.contains("\"mode\":\"tokenize\""));
            assert!(content.contains(&canon.to_string_lossy().to_string()));
            assert!(content.contains("\"protect-text\""));
            assert!(content.contains("pi.on(\"context\""));
            assert!(content.contains("gentrail-reveal"));

            // Block uses guard AGENT:CHECK + canonical home
            set_mode(agent, home, false, Mode::Block, || Ok(()))?;
            let block_content = std::fs::read_to_string(&target)?;
            assert!(block_content.contains("config.agent + \":\" + check"));
            assert!(block_content.contains(&format!("\"agent\":\"{expected_agent}\"")));

            // Remove
            set_mode(agent, home, false, Mode::Off, || Ok(()))?;
            assert!(!target.exists());
        }

        for unsupported in [hooks::Agent::Claude, hooks::Agent::Codex, hooks::Agent::Agy] {
            assert!(set_mode(unsupported, home, false, Mode::Tokenize, || Ok(())).is_err());
        }
        Ok(())
    }
}
