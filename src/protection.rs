//! Pi data protection is independent of scan consent and PreToolUse enforcement.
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
    Redact,
    Tokenize,
}

impl Mode {
    pub const ALL: [Self; 5] = [
        Self::Off,
        Self::Warn,
        Self::Block,
        Self::Redact,
        Self::Tokenize,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Warn => "Warn (send unchanged)",
            Self::Block => "Block sensitive text",
            Self::Redact => "Redact (irreversible)",
            Self::Tokenize => "Tokenize (session only)",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Config {
    mode: Mode,
    executable: PathBuf,
}

fn path(home: &Path) -> Result<PathBuf, String> {
    let native = std::env::var_os("HOME").as_deref() == Some(home.as_os_str());
    let home = home
        .canonicalize()
        .map_err(|_| "Cannot locate protection home.")?;
    Ok(
        hooks::target(hooks::Agent::Pi, &Scope::User, &home, native)?
            .with_file_name("gentrail-protection.js"),
    )
}

const HEADER: &str = "// Gentrail Local pi protection v1\nconst config = ";
const MODIFIED: &str =
    "Check gentrail-protection.js in pi extensions. Gentrail won't overwrite a modified file.";

fn extension(config: &Config) -> Result<Vec<u8>, String> {
    let json =
        serde_json::to_string(config).map_err(|_| "Cannot encode pi protection settings.")?;
    Ok(format!("{HEADER}{json};\n{ADAPTER}").into_bytes())
}

fn installed(bytes: Option<&[u8]>) -> Result<Mode, String> {
    let Some(bytes) = bytes else {
        return Ok(Mode::Off);
    };
    let json = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.strip_prefix(HEADER))
        .and_then(|s| s.split_once(";\n"))
        .ok_or(MODIFIED)?
        .0;
    let config: Config = serde_json::from_str(json).map_err(|_| MODIFIED)?;
    if config.mode == Mode::Off || !config.executable.is_absolute() || extension(&config)? != bytes
    {
        return Err(MODIFIED.into());
    }
    Ok(config.mode)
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
    let enabled = mode != Mode::Off;
    let Some(target) = Target::open(&path(home)?, enabled, true)? else {
        return finish();
    };
    let before = target.read()?;
    installed(before.as_deref())?;
    let after = if enabled {
        Some(extension(&Config {
            mode,
            executable: std::env::current_exe().map_err(|_| "Cannot locate Gentrail.")?,
        })?)
    } else {
        None
    };
    target.replace(&before, &after)?;
    if let Err(error) = finish() {
        target
            .replace(&after, &before)
            .map_err(|_| "Settings failed. Check pi protection before restarting pi.")?;
        return Err(error);
    }
    Ok(())
}

// Pi exposes these events only to a native extension. Never put original values
// in a session message, argument, environment variable or settings file.
const ADAPTER: &str = r#"import { spawnSync } from "node:child_process";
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
