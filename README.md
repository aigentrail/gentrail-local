# Gentrail Local

[![CI](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg)](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/aigentrail/gentrail-local)](https://github.com/aigentrail/gentrail-local/releases/latest)

Find recurring problems in your coding-agent sessions and review changes to prevent them. Gentrail Local v0.3.0 scans the last 30 days of Claude Code, Codex, pi, omp, and Antigravity logs for failed tool calls, retry loops, repeated corrections, and potential sensitive data in tool output.

**Local analysis needs no account or AI provider.** Gentrail reads your logs without editing them and stores summaries and settings locally. There is no telemetry or background update check. Agent-assisted analysis is optional and may contact the agent’s provider.

![Gentrail finds repeated failures in sample sessions and previews a change to Claude Code instructions](https://raw.githubusercontent.com/aigentrail/gentrail-local/main/docs/gentrail.gif)

## Install

On macOS or Linux with [Homebrew](https://brew.sh):

```sh
brew install aigentrail/tap/gentrail
```

Update with `brew upgrade gentrail`. Without Homebrew, [install a verified binary](https://github.com/aigentrail/gentrail-local/blob/main/INSTALL.md) for Apple Silicon, Intel Mac, Linux ARM64, or Linux x86-64. You can also [build from source](https://github.com/aigentrail/gentrail-local/blob/main/CONTRIBUTING.md).

## Scan and review

```sh
gentrail
```

On first launch, choose your work, priorities, and analysis method. **Local analysis** is the default. It uses no AI provider. Choose an available [reviewer](#ai-reviewers) to send aggregate summaries to its provider on subsequent scans. Gentrail never switches to another reviewer automatically. **Scan later** saves your choices without scanning.

The terminal interface defaults to the nearest Git worktree, or the current directory outside Git. Use `gentrail tui --scope user` to review all projects together.

- **Home:** Select an action with ↑/↓ and Enter. **View suggestions** reopens saved results without rescanning. Press `r` for a fresh scan.
- **Scan tabs:** Use ←/→ or `1` for **Suggestions**, `2` for **Scan details**, and `3` for **Tracked changes** when changes are tracked. Tab and Shift+Tab move focus between controls. Scan details includes counts and coverage gaps.
- **Suggestions:** Press Enter to review a proposed change, or `Ctrl+D` for evidence and secondary actions. Space checks a suggestion, `a` selects or clears all open suggestions, and `i` reviews the checked items.
- **Navigation:** Esc goes back. `?` or `Ctrl+K` opens commands on Home or a scan tab. `q` quits outside text entry.

Failed tool calls are not failed tasks. Risk and PII flags are potential matches, not proof of a violation or complete detection. Antigravity support covers a subset of records and is available only in user-wide scans. Check coverage before drawing conclusions.

## AI reviewers

**Inline discussion uses your installed CLI.** Sign in as usual with Claude Code (`claude`), Codex (`codex`), pi, omp, or Antigravity (`agy`). No separate SDK or Gentrail API key is needed. You can discuss a suggestion with a different agent from the one that produced the session. Your provider’s usual usage limits and charges apply.

**Background review is separate and off by default.** Choose a reviewer in **Settings → Analysis** to send aggregate findings on future scans. Gentrail runs the reviewer in a temporary directory with tools and project instructions disabled. If it can’t start that way, Gentrail keeps the local suggestions and never switches agents or starts an interactive session.

| Agent | Background review |
| --- | --- |
| Claude Code | Configured provider and `--safe-mode` support (tested with 2.1.348) |
| Codex | `CODEX_API_KEY` (tested with 0.175.0). An isolated Codex home excludes global instructions and your ChatGPT login. |
| pi | Configured provider (tested with 1.10.0) |
| omp | Configured provider and tool-free print mode (tested with 19.7.0) |
| Antigravity | Unavailable. `agy` doesn’t offer a tool-free mode. Use inline discussion instead. |

## Approve changes individually

Gentrail previews an instructions update, a skill, or an eligible Gentrail rule. Direct instruction and skill changes support Claude Code, Codex, and pi. Review the destination and full diff with `Ctrl+D`, then scroll to the end before approving. **Approve change** applies only the displayed change. Each target in a batch needs separate approval. Skipping or cancelling does not approve the rest.

Where available, `Ctrl+G` switches between guidance and a rule. Rules offer **Remind agent**, **Block command**, or **Track only**. Enabling enforcement activates all enabled rules for that agent in the selected scope, not just the new rule. Restart the agent after hook installation or mode changes.

Opening a preview does not launch an agent. **Message agent** lets you discuss or revise the proposal. Press `Ctrl+R` in the message field to choose a reviewer before your first message, then Enter to send. This choice does not enable background review. The CLI runs in the selected project (the current directory for user scope). It can load instructions and skills and send project context, your proposal, evidence and conversation to its provider. Use only trusted projects and don’t paste secrets. Gentrail requests read-only discussion and does not approve commands or MCP actions. `Ctrl+C` stops the conversation but does not undo approved edits.

Verified changes appear in **Tracked changes**. Rescan to compare later observations. A lower match rate alone does not prove that a change caused an improvement.

**Undo is limited to Gentrail-owned changes.** Gentrail can remove its unchanged instruction blocks and skill files, and tracked rules can be disabled or removed. Removing a rule does not uninstall hooks or restore their previous mode. Edited blocks, occupied skill files, symlinks, and files changed after preview require manual review. Undo is not a rollback of arbitrary agent edits or commands. In suggestion details, `s` saves a draft without installing it.

## Settings

Open **Settings** on Home, or press `s` on a scan tab outside suggestion details. Edit **Work**, **Priorities**, **Analysis**, or **PII detection**, then choose **Save changes**. **Cancel**, or Esc from the Settings overview, discards unsaved changes. Work and priorities affect ranking without hiding suggestions. The saved analysis choice controls agent-assisted review on future scans.

Settings stay in `~/.gentrail/history.db` alongside local scan summaries and tracking. Use `--home DIRECTORY` for a separate Gentrail home. Theme is an invocation option: `gentrail tui --theme auto|dark|light`.

### Optional Presidio detection

The built-in detector runs offline without setup. To add an English-language Presidio Analyzer you operate, open **Settings → PII detection**. Enter its loopback origin (for example, `http://127.0.0.1:5002`). **Test connection** sends a fixed sample, not your data. Select the uses you trust the service with, then choose **Done → Save changes**. All three are off by default and independent of AI review.

- **Session scans** can send full assistant and tool outputs within the selected scope and 30-day window. This also applies to scans run by other commands, including `fix` and `connect`. Changing scan detection or the active endpoint invalidates saved scan results. Press `r` to rescan.
- **Text checks and redaction** send the complete selected text from the TUI, `gentrail pii`, or `gentrail redact`. An explicit `--presidio-url` overrides the saved endpoint for that command only.
- **Real-time hooks** can send complete tool inputs, even in observe mode. If Presidio fails or exceeds the 250 ms request timeout, Gentrail warns on stderr and still evaluates the hook rules with built-in detection.

Scans and hooks skip the request when built-in detection already flagged that output or input. If a required Presidio check fails, scans and text commands report an error instead of returning incomplete results. Uncheck a use and save to stop future requests for it.

## Command-line tools

CLI scans default to user-wide logs, unlike the terminal interface.

| Task                                                  | Command                             |
| ----------------------------------------------------- | ----------------------------------- |
| Print a local report                                  | `gentrail scan --text`              |
| Scan the current Git repository                       | `gentrail scan --scope repo --text` |
| Save aggregate counts as JSON                         | `gentrail scan --json > scan.json`  |
| Preview an agent handoff without launching it         | `gentrail fix --dry-run`            |
| Mask supported personal data without editing the file | `gentrail redact notes.txt`         |
| Check installed hooks                                 | `gentrail hooks status`             |

Optional hooks observe Claude Code, Codex, and pi tool calls locally:

```sh
gentrail hooks install --agent claude --scope user --mode observe
```

Restart the agent and review its native trust prompt. Remove with `gentrail hooks remove --agent claude --scope user`, then restart again. Observe mode does not block calls. Enforcement requires rules, fails open on operational errors, and is not a sandbox.

## What can leave your machine?

Gentrail runs offline by default. These actions have separate opt-in boundaries:

- **Saved background review:** Gentrail sends aggregate findings, not raw transcripts. Reviewers run with tools disabled and without project context files. Organization-managed policies may still apply. Choose **Local analysis** in Settings to turn off future reviews.
- **Interactive agent handoff:** Explicitly requesting a native agent review or launching `gentrail fix` is separate from the saved background choice. Handoffs use aggregate evidence rather than raw transcripts. The interactive harness still has its own permissions and may read files or contact its provider. Inline discussion uses the native CLI with restricted permissions instead.
- **Summary upload:** `gentrail connect` saves and previews aggregate JSON locally. Upload requires an explicit HTTPS endpoint and confirmation, or `--yes`. `gentrail connect --dry-run --output summary.json` writes a preview without sending it. There is no default receiver or background sync.
- **Updates:** `gentrail update --check` contacts GitHub without installing. `gentrail update` downloads and verifies a release before replacing the executable. Use Homebrew for Homebrew installations. The TUI’s confirmed update check does not install anything.
- **Presidio:** Only [enabled uses](#optional-presidio-detection) or a one-time `--presidio-url` send text to your loopback analyzer. The text is not redacted before it reaches that service.

Review redacted output before sharing it. The built-in detector does not cover every kind of personal data or secret, and zero matches do not prove safety.

Run `gentrail --help` for all commands. See [Contributing](https://github.com/aigentrail/gentrail-local/blob/main/CONTRIBUTING.md) for builds and tests or [Security](https://github.com/aigentrail/gentrail-local/blob/main/SECURITY.md) to report a vulnerability privately.

Gentrail Local is source-available under the [Elastic License 2.0](LICENSE).
