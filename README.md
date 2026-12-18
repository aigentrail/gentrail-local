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

Pick what you want to improve, review your detected agents and scope, then scan.
The first scan runs offline with no account, telemetry or hook installation.
Press `p` anytime to switch folders or scan all projects, or `t` during setup to
try a sample without reading your sessions.

## What it does

- [**See**](docs/guide.md#scan-and-review) — Scan local transcripts in parallel
  across Claude Code, Codex, pi, omp and Antigravity for tool failure rates,
  failure streaks, rapid aborts, corrections and potential PII or risky
  commands.
- [**Optimise**](docs/guide.md#approve-changes-individually) — Turn recurring
  patterns into reviewed edits to instructions, skills and rules. Preview each
  diff before applying it.
- [**Control**](docs/protection.md) — Simulate and install optional local hooks
  that block or ask before sensitive data or risky commands run.

Local analysis works offline. No account or telemetry.
[Privacy](docs/guide.md#what-can-leave-your-machine) · [Security](SECURITY.md) ·
[License](LICENSE)
