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

Choose a question, then review the sources, project and dates before scanning.
The first scan runs offline. No account, telemetry or hook installation. Press
`t` on the second screen to see a sample without reading your sessions.

## What it does

- [**Scan sessions**](docs/guide.md#scan-and-review) for repeated failures and
  corrections in Claude Code, Codex, pi, omp and Antigravity.
- [**Review fixes**](docs/guide.md#approve-changes-individually) to
  instructions, skills and rules. Preview each edit before applying it.
- [**Protect sensitive data**](docs/protection.md) with optional hooks that
  check prompts and tool calls for personal data and secrets.

Local analysis works offline. No account or telemetry.
[Privacy](docs/guide.md#what-can-leave-your-machine) · [Security](SECURITY.md) ·
[License](LICENSE)
