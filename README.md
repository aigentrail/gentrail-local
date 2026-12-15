# Gentrail Local

[![CI](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg)](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/aigentrail/gentrail-local)](https://github.com/aigentrail/gentrail-local/releases/latest)

See where your coding agents get stuck. Gentrail scans the last 30 days of Claude Code, Codex, pi, omp, and Antigravity sessions for failed tool calls, retry loops, and signs of sensitive data in tool output.

**Scans stay on your machine.** No account is required. Gentrail reads your logs without changing them or sending telemetry.

![Gentrail scanning sample sessions and showing failed tool calls, retry loops, and scan coverage](https://raw.githubusercontent.com/aigentrail/gentrail-local/main/docs/gentrail.gif)

## Install

On macOS or Linux with [Homebrew](https://brew.sh):

```sh
brew install aigentrail/tap/gentrail
```

Homebrew checks the download against the SHA-256 digest for your platform. To update, use `brew upgrade gentrail`.

Without Homebrew, [install a verified binary](https://github.com/aigentrail/gentrail-local/blob/main/INSTALL.md) for Apple Silicon, Intel Mac, Linux ARM64, or Linux x86-64. You can also [build from source](https://github.com/aigentrail/gentrail-local/blob/main/CONTRIBUTING.md).

## Your first scan

```sh
gentrail
```

Press `r` to scan, `Tab` to switch views, and `q` to quit. For a plain-text report, run `gentrail scan --text`.

In the demo, Claude Code made four tool calls in one task. Three calls failed and Gentrail detected one retry loop. That doesn’t tell you whether the task eventually succeeded. Check **Coverage** for missing or unreadable logs.

| Task                                                  | Command                            |
| ----------------------------------------------------- | ---------------------------------- |
| Scan just the current Git repository                  | `gentrail scan --scope repo`       |
| Save the counts as JSON                               | `gentrail scan --json > scan.json` |
| Mask supported personal data without editing the file | `gentrail redact notes.txt`        |
| Check which hooks are installed                       | `gentrail hooks status`            |

Gentrail supports a subset of Antigravity records and can’t attribute them to a repository, so they only appear in user-wide scans. Risk and PII flags are potential matches. Review redacted text before sharing it.

## Observe tool calls as they happen

Optional hooks work with Claude Code, Codex, and pi. For example, to log Claude Code tool calls locally without blocking them:

```sh
gentrail hooks install --agent claude --scope user --mode observe
```

Restart Claude Code and review its trust prompt. To undo the change, run `gentrail hooks remove --agent claude --scope user` and restart it again. Enforcement requires your own rules. Hooks fail open on errors and aren’t a sandbox.

## What leaves your machine?

Scans, hooks, redaction, and rule evaluation run offline. Only two commands use the network:

- **`gentrail connect`** can send aggregate counts and coverage to an HTTPS endpoint you choose. Preview the exact payload locally with `gentrail connect --dry-run --output summary.json`. This writes a file but sends nothing.
- **`gentrail update`** contacts GitHub for releases. Use `gentrail update --check` to check without installing.

Run `gentrail --help` for all commands. See [Contributing](https://github.com/aigentrail/gentrail-local/blob/main/CONTRIBUTING.md) for Nix builds and tests or [Security](https://github.com/aigentrail/gentrail-local/blob/main/SECURITY.md) to report a vulnerability privately.

Gentrail Local is source-available under the [Elastic License 2.0](LICENSE).
