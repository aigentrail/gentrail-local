<p align="center">
  <img src="docs/banner.svg" width="360" alt="Gentrail Local">
</p>

<p align="center">Find repeated failures, wasted spend, and sensitive data exposure in your coding agent sessions. Review every fix before changing anything.</p>

<p align="center">
  <a href="https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/aigentrail/gentrail-local/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/aigentrail/gentrail-local"></a>
  <br>
  <a href="#install">Install</a> | <a href="docs/agent-setup.md">Agent setup</a> | <a href="docs/guide.md">User guide</a> | <a href="docs/protection.md">Data protection</a> | <a href="CONTRIBUTING.md">Contribute</a>
</p>

<p align="center">
  <img src="docs/gentrail.gif" width="720" alt="Gentrail Local TUI: inline scope finder, 30-day scan, top findings on 1 See, and jumping directly into 2 Optimize.">
</p>

## Install

macOS and Linux. See the [installation guide](INSTALL.md) or
[switch from Homebrew](INSTALL.md#switch-from-homebrew).

Already installed with this script? Run `~/.local/bin/gentrail update`, then
`~/.local/bin/gentrail doctor` to check that your agent hooks are current, and
launch `~/.local/bin/gentrail` from your project. The installer will not
overwrite a different binary.

New installation:

```sh
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh
~/.local/bin/gentrail
```

Pick your scope and detected agents, then run a scan. Press `p` anytime to
switch folders or scan all projects, or `t` during setup to try a sample without
reading your sessions.

## Agent-led CLI workflow

Paste this prompt into any coding agent (`claude`, `codex`, `pi`, `omp`, or
`agy`) to install or upgrade Gentrail and audit your last 30 days:

```text
Follow https://raw.githubusercontent.com/aigentrail/gentrail-local/main/docs/agent-setup.md to install (or upgrade) Gentrail and run a 30-day scan across all my agent sessions. Summarize my activity, token usage and spend, friction, and the highest-leverage improvements to my harness, tools, AGENTS.md, skills, or hooks with concrete diffs I can apply.
```

Or run the commands directly:

```sh
# 1. Install
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh

# 2. Scan the last 30 days (JSON with summary, diagnostics, and recommendations)
~/.local/bin/gentrail scan --scope user --json --recommendations

# 3. Install optional protection hooks after reviewing findings
~/.local/bin/gentrail hooks install --protection --agent pi
```

## What it does

- **[See](docs/guide.md#scan-and-review):** Scans local transcripts in parallel
  across Claude Code, Codex, pi, omp, and Antigravity for tool failure rates,
  failure streaks, rapid aborts, messages after a failed call, per-project
  token/cost/duration breakdowns, and PII exposure.
- **[Optimize](docs/guide.md#approve-changes-individually):** Turns recurring
  patterns into reviewed edits to `AGENTS.md`, `CLAUDE.md`, skills, and rules.
  Preview every diff before applying it.
- **[Control](docs/protection.md):** Simulates and installs optional local hooks
  that block or prompt before sensitive data or risky commands run.

## Extensibility and MCP

- **MCP server (`gentrail mcp`):** Exposes `run_scan`, `latest_findings`,
  `check_pii`, `redact_pii`, and `evaluate_cel` so any coding agent can query
  Gentrail directly.
- **Custom harnesses (`~/.config/gentrail/harnesses.json`):** Add new agents or
  override session roots, hook adapters (`json_command`, `js_extension`,
  `mcp_only`), and invocation flags without code changes.
- **Custom error rules (`~/.config/gentrail/error_rules.json`):** Extend the
  built-in failure categories (`schema_invalid`, `stale_edit`, `missing_env`,
  `timeout`, `permission`, `provider_or_quota`) with your own patterns.
- **Optional workspace sync.** Use
  `gentrail saas login --agent omp --url <SERVER_URL>` to save credentials only.
  See [Workspace sync](docs/guide.md#workspace-sync) for separate choices about
  live hooks and history imports. `gentrail doctor --online` shows whether live
  reporting and enforcement are on.

Local analysis works offline with no account or telemetry.
[Privacy](docs/guide.md#what-can-leave-your-machine) | [Security](SECURITY.md) |
[License](LICENSE)
