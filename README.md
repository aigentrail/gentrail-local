<h1 align="center">Gentrail Local</h1>

<p align="center">
  Find recurring problems in your coding agent sessions and review fixes in your terminal.
</p>

<p align="center">
  <a href="https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/aigentrail/gentrail-local/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/aigentrail/gentrail-local"></a>
</p>

<p align="center">
  <a href="#install">Install</a> · <a href="docs/guide.md">User guide</a> · <a href="docs/protection.md">Data protection</a> · <a href="CONTRIBUTING.md">Contribute</a>
</p>

Gentrail reads the last 30 days of local sessions from **Claude Code, Codex, pi, omp and Antigravity**. Local analysis works offline without an account.

- [**Find patterns**](docs/guide.md#scan-and-review) in failed commands, repeated corrections and tool output across sessions.
- [**Review fixes**](docs/guide.md#approve-changes-individually) to agent instructions, skills and rules. Inspect each diff before applying it and track what happens on later scans.
- [**Protect sensitive data**](docs/protection.md) with optional hooks that check prompts, tool calls and results for personal data and secrets.

## Install

On macOS or Linux, install Gentrail Local in `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh
~/.local/bin/gentrail
```

The [installer](install.sh) verifies the download and won’t overwrite an existing executable. With `~/.local/bin` on your `PATH`, run `gentrail` or use `gentrail-local` to distinguish it from the older CLI.

[Verify the release](INSTALL.md) · [Switch from Homebrew](INSTALL.md#switch-from-homebrew) · [Build from source](CONTRIBUTING.md) · [Seeing the old CLI?](docs/guide.md#which-gentrail-is-running)

## Your first scan

Run `gentrail` in a project. Choose **Local analysis** and leave protection set to **No changes** to scan without installing hooks. Open a suggestion and press `Ctrl+D` to inspect the evidence and proposed edit.

![Gentrail Local onboarding, local scan, discussion with pi, approval of a Claude Code instruction and undo](docs/gentrail.gif)

*In these sample sessions, nine commands failed because a tool was missing. Gentrail suggests adding a dependency check to `CLAUDE.md`. The reply from pi is simulated.*

For a text report across all projects, run `gentrail scan --text`. Add `--scope repo` to limit it to the current Git repository.

## Privacy and security

Gentrail leaves session logs untouched and stores summaries locally. There’s no telemetry. AI review, summary uploads and Presidio checks are opt-in. [See what can leave your machine](docs/guide.md#what-can-leave-your-machine).

[Report a vulnerability](SECURITY.md) · [Elastic License 2.0](LICENSE)
