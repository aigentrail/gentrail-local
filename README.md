# Gentrail Local

[![CI](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml/badge.svg)](https://github.com/aigentrail/gentrail-local/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/aigentrail/gentrail-local)](https://github.com/aigentrail/gentrail-local/releases/latest)

Gentrail Local finds recurring problems in your coding agents’ sessions and suggests changes you can review, apply, and undo. It scans the last 30 days of **Claude Code, Codex, pi, omp, and Antigravity** sessions on your machine.

In the demo, nine Claude Code commands failed because a tool was missing. Gentrail suggests adding a dependency check to `CLAUDE.md`. You can ask pi why, approve the exact edit, then remove it from **Tracked changes**.

![Gentrail Local onboarding, local scan, discussion with pi, approval of a Claude Code instruction and undo](docs/gentrail.gif)

*Recorded in the terminal with sample sessions and a simulated provider reply.*

**Local analysis works offline without an account.** Gentrail leaves session logs unchanged and saves summaries and preferences locally. There’s no telemetry or automatic update check.

## Install

On macOS or Linux with [Homebrew](https://brew.sh):

```sh
brew install aigentrail/tap/gentrail
gentrail
```

Update with `brew upgrade gentrail`. Without Homebrew, [install a verified binary](https://github.com/aigentrail/gentrail-local/blob/main/INSTALL.md) for Apple Silicon, Intel Mac, Linux ARM64, or Linux x86-64. You can also [build from source](https://github.com/aigentrail/gentrail-local/blob/main/CONTRIBUTING.md).

## Scan and review

On first launch, choose your work and priorities, then select **Local analysis**. On **Protect sensitive data?**, leave **No changes** selected or press ↓ then Enter to enable [blocking](#agent-protection-hooks) for every listed agent and start scanning. You can also choose one agent or use [session tokens in pi or omp](#session-tokens-in-pi-and-omp). Restart protected agents and review their hook trust prompts. **Scan later** saves your choices without reading sessions.

| Choice | What happens |
| --- | --- |
| Local analysis (default) | Gentrail finds patterns such as repeated failed commands, recurring corrections and possible personal data in tool output. No AI provider is involved. |
| Message agent | You choose an installed CLI to discuss one proposal. Its provider can receive your message, the evidence and project context. This doesn’t enable future reviews. |
| Local analysis + [reviewer](#ai-reviewers) | Each subsequent scan sends aggregate findings to that reviewer’s provider with tools disabled. Switch back to **Local analysis** in Settings to stop. |

[Presidio](#optional-presidio-detection) is a separate option for detecting personal data. You can enable it independently for scans, text checks and hooks. It receives the full text it checks, not just counts.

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

Open **Settings** on Home, or press `s` on a scan tab outside suggestion details. Edit **Work**, **Priorities**, **Analysis**, **Pi protection**, or **PII detection**, then choose **Save changes**. **Cancel**, or Esc from the Settings overview, discards unsaved changes. Work and priorities affect ranking without hiding suggestions. The saved analysis choice controls agent-assisted review on future scans.

Protection lives in each agent’s configuration. Other settings stay in `~/.gentrail/history.db` alongside local scan summaries and tracking. Use `--home DIRECTORY` for a separate Gentrail home. Theme is an invocation option: `gentrail tui --theme auto|dark|light`.

### Optional Presidio detection

The built-in detector runs offline without setup. To add an English-language Presidio Analyzer you operate, open **Settings → PII detection**. Enter its loopback origin (for example, `http://127.0.0.1:5002`). **Test connection** sends a fixed sample, not your data. Select the uses you trust the service with, then choose **Done → Save changes**. All three are off by default and independent of AI review.

- **Session scans** can send full assistant and tool outputs within the selected scope and 30-day window. This also applies to scans run by other commands, including `fix` and `connect`. Changing scan detection or the active endpoint invalidates saved scan results. Press `r` to rescan.
- **Text checks and redaction** send the complete selected text from the TUI, `gentrail pii`, or `gentrail redact`. An explicit `--presidio-url` overrides the saved endpoint for that command only.
- **Hooks** can send complete tool inputs, even in observe mode. Block and Ask protection hooks can also send prompt text and tool results. If Presidio fails or exceeds the 250 ms request timeout, rule hooks warn and continue with built-in detection. Protection hooks withhold the event instead. Pi’s Warn, Redact and Tokenize modes use only built-in detection.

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
| Check installed rule hooks                            | `gentrail hooks status`             |
| Test configured protection hooks                      | `gentrail verify`                   |

Rule hooks observe Claude Code, Codex, pi, omp and Antigravity (agy) tool calls locally. Choose one agent or use `--agent all` for all five:

```sh
gentrail hooks install --agent claude --scope user --mode observe
```

Restart the agent and review its native trust prompt. Remove with `gentrail hooks remove --agent claude --scope user`, then restart again. Observe mode does not block calls. Enforcement requires rules, fails open on operational errors, and is not a sandbox.

## Agent protection hooks

Open **Agent hooks** on Home, select the agent’s **protection** option, and confirm. Protection is off by default. It applies to all projects for that agent, independently of rule hooks, the selected project scope, and AI review. Select the same option again to remove it.

```sh
gentrail hooks install --protection --agent claude
gentrail hooks install --protection --agent codex
gentrail hooks install --protection --agent pi
gentrail hooks install --protection --agent omp
gentrail hooks install --protection --agent agy
gentrail hooks status --protection --agent codex
gentrail hooks remove --protection --agent codex
```

Run `gentrail verify` to check all configured protection hooks or `gentrail verify --agent pi` to require one. It checks the installed configuration against this executable and sends clean and synthetic sensitive samples through the local CLI. Block and Ask modes exercise prompt, tool input and result checks, including your hook Presidio setting. Other pi modes test the detector or redactor, not the in-session token map. Exit 1 means a check failed or nothing was installed. It doesn’t launch agents or run extension code.

Restart the agent after changes. Review the commands in its hooks menu (`/hooks` in Codex) and trust only the ones you intend to run. **Configured** means the entries are present, not that the agent trusts or runs them. Test with a synthetic prompt like `Email test@example.com` before relying on the hooks.

Block mode denies tool calls with sensitive arguments. How it handles matching prompts and results depends on the agent:

| Agent | Prompt | Tool result |
| --- | --- | --- |
| Claude Code | Reject submission | Replace Bash and Read results with a notice |
| Codex | Reject submission | Withhold results for calls that fire PostToolUse |
| pi | Reject submission | Replace text results with a notice |
| omp | Reject interactive input. Print mode can send a notice instead of the prompt | Replace text results with a notice |
| Antigravity (agy) | Stop before model invocation | Replace the result text using PostToolUse (CLI 1.5.22 or newer) |

Antigravity uses named hooks in `~/.gemini/config/hooks.json`, which other Antigravity clients may also load. Project rule hooks use `.agents/hooks.json`. In enforce mode an agy warning requests approval. The pi and omp extensions normally live under `~/.pi/agent/extensions` and `~/.omp/agent/extensions`. Both read `PI_CODING_AGENT_DIR`, so a shared override also shares the installed hooks. These paths target the default profile. Use [pi settings](#pi-data-protection) to change an existing pi mode.

The default protection mode **blocks rather than tokenizes**. To send a masked prompt instead, use `gentrail redact` or [tokenize it locally](#reversible-local-tokenization) before pasting. The hooks never approve a tool call. Denying a call stops execution, but the model may already have generated its arguments and the agent can repeat them in later requests. Withholding output doesn’t undo tool side effects or remove originals from local logs, history or the terminal.

Gentrail checks for personal data and secrets and treats malformed events or events over 1 MiB as blocked. Detection can miss values. Older agents, disabled hooks, execution failures, timeouts and context outside these events can bypass protection. Tested with Claude Code 2.1.348 and Codex 0.175.0 against a local provider.

## Ask before sharing

Choose **Ask** during onboarding or **Protection activity → Ask before sharing**, or run one of these commands and restart the agent:

```sh
gentrail hooks install --agent pi --protection --ask
gentrail hooks install --agent omp --protection --ask
gentrail hooks install --agent claude --protection --ask
gentrail hooks install --agent agy --protection --ask
```

Ask replaces the selected agent’s protection mode across projects. **Allow once** shares the original text, which can remain in history and later model requests. It doesn’t turn off detection or override rule hooks.

- **pi and omp:** Interactive sessions offer **Withhold** (the default) or **Allow once** for each matching prompt, tool call and text result. Esc withholds. Without an interactive UI, matches stay blocked.
- **Claude Code and agy:** Gentrail requests native approval for sensitive tool calls. Claude Code must report default, accept-edits or plan mode. agy uses `force_ask` to ignore cached grants. The harness controls the final decision. Matching prompts and supported results stay blocked.
- **Codex:** Use Block. [Codex doesn’t support an Ask decision for PreToolUse](https://developers.openai.com/codex/hooks/) and can continue the call instead, so Gentrail rejects `--ask`.

Failed checks don’t offer an override. To return to blocking, remove protection in **Agent hooks**, enable it again and restart.

## Protection activity

Open **Protection activity** on Home (`6`) or run `gentrail activity` for JSON. The screen shows seven UTC calendar days across all projects, including today. Choose **Refresh activity** after using an agent. No scan or background service is needed.

- **Mode** describes the current configuration. **Last check** means a protection hook reached Gentrail, not that every request is protected. A dash means no checks were recorded in this window. **Verify protection** runs synthetic checks separately and doesn't advance the timestamp.
- **Review** means the configuration needs attention. For **Reinstall**, reapply the intended mode to upgrade older hooks. If pi and omp share `PI_CODING_AGENT_DIR`, one extension handles both and checks are attributed to the installed agent. Use separate profiles for separate counts.
- Checks count hook invocations, not unique prompts or model requests. Context checks can repeat. Approval requests count gates requested, not approvals granted. Token matches count checks with detected values, not confirmed delivery. Rule blocks count enforced denials separately from sensitive-data blocks. Errors include malformed or uncheckable events.

Counters and the latest check time per agent per day stay in `~/.config/gentrail/protection-activity-v1.json`. Gentrail doesn't put prompt text, arguments, results, token values or session IDs in this file. It prunes old days on the next write. Delete the file while agents are stopped to clear it. The counters aren't included in backups or uploads. Busy or unwritable storage can drop counts without changing protection decisions.

## Session tokens in pi and omp

Choose **Tokenize** during onboarding or open **Protection activity** and select the agent. From the CLI:

```sh
gentrail hooks install --agent pi --protection --tokenize
gentrail hooks install --agent omp --protection --tokenize
```

Restart the selected agent. This **replaces block mode** for that agent. The extension masks matching user prompt and tool result text with random tokens. It doesn't block or rewrite tool arguments. Keep rule hooks for tool-call restrictions. Tokenization uses built-in detection, not Presidio. In omp print mode, the extension checks the latest user message in model context because the normal input hook can be skipped.

In an interactive session, run `/gentrail-reveal [GT_…]` with one exact token and confirm to see its value locally. The map lives only in memory. Changing sessions or restarting loses it. Gentrail never automatically restores values into tools or model messages. To switch back, remove protection in **Agent hooks**, enable blocking and restart.

## Pi data protection

Choose a mode during setup or in **Settings → Pi protection**, save, then restart pi. This installs a user-wide extension, normally in `~/.pi/agent/extensions/gentrail-protection.js`. It doesn’t enable AI review or change tool-call rules. Select **Off** and restart pi to remove protection.

| Mode | What pi sends to the model |
| --- | --- |
| Off (default) | No changes. Gentrail installs nothing. |
| Warn | The original text, even when Gentrail warns you. |
| Block | Reject matching prompts and tool calls. A notice replaces a matching tool result. |
| Ask | Withhold matching text unless you approve it in the interactive session. |
| Redact | Labels such as `[EMAIL]` instead of matched values. |
| Tokenize | A random token for each distinct value, reused within the session. |

All modes use built-in personal data and secret detection on prompts and tool text. Block and Ask also honor the optional Presidio hook setting. If a check fails or the text exceeds 1 MiB, it withholds that prompt or result. Detection can miss sensitive data. This isn’t a filter on every provider request. It doesn’t cover images, prior history, project instructions, command or template expansion, other extensions, or other agents. Local input history may still contain originals.

## Reversible local tokenization

Use `redact` when you never need the original values back. Use `tokenize` when you want to restore detected values in a reply. Both token commands run locally with no provider or Presidio requests. Tokenization uses only the built-in detector, even when you’ve enabled Presidio for text checks.

```sh
umask 077
private=$(mktemp -d)
gentrail tokenize --map "$private/map.json" notes.txt > "$private/masked.txt"
# Review masked.txt before sharing it. Save the reply as reply.txt.
gentrail detokenize --map "$private/map.json" reply.txt > "$private/restored.txt"
```

**The map contains the original values in plaintext.** Gentrail creates a new owner-only file and won’t overwrite an existing map. Keep it outside your project and out of agent context. Never upload it. Delete it when you no longer need to restore values.

Repeated values get the same random token within one invocation. Each new invocation creates different tokens. Only intact tokens from the matching map are restored. A malformed or unknown `[GT_` token stops restoration before any output is written. Treat restored text as sensitive and review where the reply placed each value.

## Back up and restore Local

Close the TUI first. Back up to a **new file** in a private directory:

```sh
gentrail backup local.gt
# On the destination machine, using a trusted copy of the file:
chmod 600 local.gt
gentrail restore local.gt
```

The file includes local history summaries, saved findings, work and priority preferences, recommendation tracking and user rules (`~/.config/gentrail/rules.json`). It is **not encrypted**. Rules can contain private text. The checksum detects corruption, not malicious changes. Only restore your own trusted files (up to 512 MiB). This format is separate from Go deployment snapshots.

Restore refuses to overwrite local data by default. Back up the destination before using `gentrail restore local.gt --replace`. This replaces the covered data rather than merging it, including removing user rules if the backup has none. Existing user hooks can apply restored rules immediately. Upload cursors reset. Project histories use path-based keys, so a moved repository may need a fresh scan.

Transcripts, project files and rules, token maps, hook installations, AI review consent and Presidio settings don’t transfer. Check **Settings** and **Agent hooks** on the destination. Run `gentrail verify` after installing protection.

## Local MCP tools

Run `gentrail scan --recommendations` once, then add this stdio server to an MCP client that uses `mcpServers`:

```json
{
  "mcpServers": {
    "gentrail": { "command": "gentrail", "args": ["mcp", "--scope", "user"] }
  }
}
```

- `latest_findings` reads the last saved aggregate report and recommendations. It omits session evidence and never starts a scan. Use `--scope repo` or `--scope dir` on **both** commands to limit results to the working tree or directory where the client starts Gentrail.
- `check_pii` returns match types and byte ranges. `redact_pii` returns masked text. Both use built-in detection only.
- `evaluate_cel` tests a supplied expression against a supplied JSON event. It doesn't run tools or change rules.

The server uses stdin and stdout, not a network port. It doesn't contact providers or Presidio. **Your MCP client may share tool arguments and results with its model.** Don't give a model a secret to have it call the redactor. Use `gentrail redact` before pasting instead.

## Moving from the Go CLI

Both programs use the name `gentrail`. Check `gentrail --help` before reusing scripts. Local handles standalone scans and common PII masking. It does not host a network service or manage deployments.

- Use `gentrail scan --json` for machine-readable output. The old `connect --send --approve-sha256` flags don’t carry over. Use `gentrail connect --dry-run` to review the payload before choosing an endpoint.
- Local `pii` reports matches and `redact` masks them. The built-in detector checks common personal data and uses 217 Gitleaks rules for secrets including AWS access keys, GitHub tokens, private keys and API key assignments. Example values and low-entropy strings can be excluded. Review the result before sharing it.
- The Go CLI’s connected token references and enterprise PII documents are not interchangeable with local token maps.
- Local hooks evaluate rules on this machine. They don’t replace a connected agent’s server policy checks.
- Keep the Go CLI for `serve`, snapshots, account setup and deployment management. Local `update` updates the executable, not a deployment.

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
