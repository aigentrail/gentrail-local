# Gentrail Local

[![CI](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg)](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/aigentrail/gentrail-local)](https://github.com/aigentrail/gentrail-local/releases/latest)

Gentrail Local scans the last 30 days of coding agent sessions for recurring problems and suggests changes you can review before applying. It works with **Claude Code, Codex, pi, omp and Antigravity**.

Local analysis runs offline without an account. Gentrail leaves session logs untouched and stores summaries on your machine. There’s no telemetry.

## Install

On macOS or Linux with [Homebrew](https://brew.sh):

```sh
brew install aigentrail/tap/gentrail
gentrail
```

Homebrew may ask you to trust the [Gentrail install recipe](https://github.com/aigentrail/homebrew-tap/blob/main/Formula/gentrail.rb). It comes from our own package repository, called a [tap](https://docs.brew.sh/Tap-Trust). The command above trusts only this recipe, not the entire tap.

**Without Homebrew**, install the verified release in `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh
~/.local/bin/gentrail
```

[Inspect the installer](install.sh) · [Verify the release](INSTALL.md) · [Build from source](CONTRIBUTING.md) · [Seeing the old CLI?](docs/guide.md#which-gentrail-is-running)

## Your first scan

1. Run `gentrail` in a project. Choose **Local analysis** and leave protection set to **No changes** to scan without installing hooks.
2. Open a suggestion and press `Ctrl+D` to inspect the evidence and proposed edit. Approve only the changes you want.
3. Open **Tracked changes** to review what you applied or undo an unchanged Gentrail edit.

In this demo, nine commands failed because a tool was missing. Gentrail suggests a dependency check for `CLAUDE.md`. The sessions and the reply from pi are simulated.

![Gentrail Local onboarding, local scan, discussion with pi, approval of a Claude Code instruction and undo](docs/gentrail.gif)

For a text report across all projects, run `gentrail scan --text`. Add `--scope repo` to limit it to the current Git repository.

## Learn more

- [User guide](docs/guide.md): scan coverage, AI review, settings, backups and MCP tools.
- [Sensitive data](docs/protection.md): check prompts and tool calls, mask personal data and manage hooks.
- [What can leave your machine?](docs/guide.md#what-can-leave-your-machine) AI review, summary uploads and Presidio checks are opt-in.

[Report a vulnerability](SECURITY.md) · [Elastic License 2.0](LICENSE)
