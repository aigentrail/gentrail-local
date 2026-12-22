<p align="center">
  <img src="docs/banner.svg" width="360" alt="Gentrail Local">
</p>

<p align="center">Find repeated failures, wasted work and possible sensitive data in your coding sessions. Review a fix before changing anything.</p>

<p align="center">
  <a href="https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/aigentrail/gentrail-local/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/aigentrail/gentrail-local"></a>
  <br>
  <a href="#install">Install</a> · <a href="docs/guide.md">User guide</a> · <a href="docs/protection.md">Data protection</a> · <a href="CONTRIBUTING.md">Contribute</a>
</p>

<p align="center">
  <img src="docs/gentrail.gif" width="620" alt="Gentrail finds nine failed commands, suggests a dependency check in CLAUDE.md and shows how to undo it. Sample sessions and simulated pi reply.">
</p>

## Install

macOS and Linux · [Installation guide](INSTALL.md) ·
[Switch from Homebrew](INSTALL.md#switch-from-homebrew)

**Already installed with this script?** Run `~/.local/bin/gentrail update`, then
open `~/.local/bin/gentrail` from your project. The installer won't overwrite a
different binary.

**New installation:**

```sh
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh
~/.local/bin/gentrail
```

Pick your scope and detected agents, then scan. The first scan runs offline with
no account, telemetry or hook installation. Press `p` anytime to switch folders
or scan all projects, or `t` during setup to try a sample without reading your
sessions.

## Agent-led CLI workflow

Paste this prompt into any coding agent (`claude`, `codex`, `pi`, `omp`, `agy`) to install or upgrade Gentrail and audit your last 30 days:

```text
Follow https://raw.githubusercontent.com/aigentrail/gentrail-local/main/docs/agent-setup.md to install (or upgrade) Gentrail and run a 30-day scan across all my agent sessions. Summarize my activity, token usage and spend, friction, and the highest-leverage improvements to my harness, tools, AGENTS.md, skills, or hooks with concrete diffs I can apply.
```

Or run the commands directly:

```sh
# 1. Install
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh

# 2. Scan last 30 days and print PII-redacted evidence, project token/cost breakdown,
#    tool failure signatures, and recurring cross-session user prompts
~/.local/bin/gentrail fix --dry-run --scope user

# 3. Install optional protection hooks after reviewing findings
~/.local/bin/gentrail hooks install --protection --agent pi
```

When an agent runs `gentrail fix --dry-run --scope user`, it receives objective
telemetry (per-project tokens, estimated cost, models, duration, sub-agents,
tool-call vs provider PII counts, and normalized error signatures) without
reading raw transcripts. Lead with the top 3 concrete findings, their evidence,
and the exact destination (`AGENTS.md`, `Skill`, or `Gentrail rule`) before
proposing edits.

## What it does

- [**See**](docs/guide.md#scan-and-review) — Scan local transcripts in parallel
  across Claude Code, Codex, pi, omp and Antigravity for tool failure rates,
  failure streaks, rapid aborts, corrections, project token/cost/duration
  breakdowns, and tool-call vs provider PII exposure.
- [**Optimize**](docs/guide.md#approve-changes-individually) — Turn recurring
  patterns into reviewed edits to instructions, skills and rules. Preview each
  diff before applying it.
- [**Control**](docs/protection.md) — Simulate and install optional local hooks
  that block or ask before sensitive data or risky commands run.

Local analysis works offline. No account or telemetry.
[Privacy](docs/guide.md#what-can-leave-your-machine) · [Security](SECURITY.md) ·
[License](LICENSE)
