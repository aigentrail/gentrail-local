# Protect sensitive data

[Install hooks](#agent-protection-hooks) ·
[Ask before sharing](#ask-before-sharing) · [Activity](#protection-activity) ·
[Session tokens](#session-tokens-in-pi-and-omp) ·
[Mask files](#reversible-local-tokenization) ·
[Presidio](guide.md#optional-presidio-detection)

Ask mode, protection activity and the `--tokenize` hook option require v0.5.0 or
later. After upgrading, reinstall older protection hooks to record activity and
restart the affected agents.

## After an upgrade

Protection hooks store the full path to Gentrail. A Nix profile upgrade can
change that path. Run `gentrail verify` with the new installation. It won’t
change your hooks.

If the executable changed, open **Protection activity** and confirm **Repair**
for the affected agent. Or repair and check one agent from the CLI:

```sh
gentrail verify --repair --agent pi
```

Repair keeps the current mode and only updates recognized protection hooks for
that agent. It doesn’t change rule hooks. If Gentrail reports modified settings,
review them manually. Restart the agent and review its trust prompt. Send a
synthetic sample such as `Email test@example.com` to check that the agent
actually loaded the hook.

## Agent protection hooks

Open **Agent hooks → Protect sensitive data**. Choose a detected or protected
agent with ↑/↓ and a supported mode with ←/→. Press Enter to review the
configuration path and behavior. Select **Apply mode** to confirm, or press Esc
to cancel. Choose **Off** to remove protection. Protection is off by default and
applies across projects, independently of rule hooks and AI review. Restart the
agent and review its hook trust prompt.

```sh
gentrail hooks install --protection --agent claude
gentrail hooks install --protection --agent codex
gentrail hooks install --protection --agent pi
gentrail hooks install --protection --agent omp
gentrail hooks install --protection --agent agy
gentrail hooks status --protection --agent codex
gentrail hooks remove --protection --agent codex
```

Run `gentrail verify` to check all configured protection hooks or
`gentrail verify --agent pi` to require one. It checks the installed
configuration against this executable and sends clean and synthetic sensitive
samples through the local CLI. Block and Ask modes exercise prompt, tool input
and result checks, including your hook Presidio setting. Other pi modes test the
detector or redactor, not the in-session token map. Exit 1 means a check failed
or nothing was installed. It doesn’t launch agents or run extension code.

Restart the agent after changes. Review the commands in its hooks menu (`/hooks`
in Codex) and trust only the ones you intend to run. **Configured** means the
entries are present, not that the agent trusts or runs them. Test with a
synthetic prompt like `Email test@example.com` before relying on the hooks.

Block mode denies tool calls with sensitive arguments. How it handles matching
prompts and results depends on the agent:

| Agent             | Prompt                                                                       | Tool result                                                     |
| ----------------- | ---------------------------------------------------------------------------- | --------------------------------------------------------------- |
| Claude Code       | Reject submission                                                            | Replace Bash and Read results with a notice                     |
| Codex             | Reject submission                                                            | Withhold results for calls that fire PostToolUse                |
| pi                | Reject submission                                                            | Replace text results with a notice                              |
| omp               | Reject interactive input. Print mode can send a notice instead of the prompt | Replace text results with a notice                              |
| Antigravity (agy) | Stop before model invocation                                                 | Replace the result text using PostToolUse (CLI 1.5.22 or newer) |

Antigravity uses named hooks in `~/.gemini/config/hooks.json`, which other
Antigravity clients may also load. Project rule hooks use `.agents/hooks.json`.
In enforce mode an agy warning requests approval. The pi and omp extensions
normally live under `~/.pi/agent/extensions` and `~/.omp/agent/extensions`. Both
read `PI_CODING_AGENT_DIR`, so a shared override also shares the installed
hooks. These paths target the default profile. Use
[pi settings](#pi-data-protection) to change an existing pi mode.

The default protection mode **blocks rather than tokenizes**. To send a masked
prompt instead, use `gentrail redact` or
[tokenize it locally](#reversible-local-tokenization) before pasting. The hooks
never approve a tool call. Denying a call stops execution, but the model may
already have generated its arguments and the agent can repeat them in later
requests. Withholding output doesn’t undo tool side effects or remove originals
from local logs, history or the terminal.

Gentrail checks for personal data and secrets and treats malformed events or
events over 1 MiB as blocked. Detection can miss values. Older agents, disabled
hooks, execution failures, timeouts and context outside these events can bypass
protection. Tested with Claude Code 2.1.348 and Codex 0.175.0 against a local
provider.

## Ask before sharing

Choose **Customize by agent → Ask** during onboarding or **Protection activity →
Change protection modes → Ask**, or run one of these commands and restart the
agent:

```sh
gentrail hooks install --agent pi --protection --ask
gentrail hooks install --agent omp --protection --ask
gentrail hooks install --agent claude --protection --ask
gentrail hooks install --agent agy --protection --ask
```

Ask replaces the selected agent’s protection mode across projects. **Allow
once** shares the original text, which can remain in history and later model
requests. It doesn’t turn off detection or override rule hooks.

- **pi and omp:** Interactive sessions offer **Withhold** (the default) or
  **Allow once** for each matching prompt, tool call and text result. Esc
  withholds. Without an interactive UI, matches stay blocked.
- **Claude Code and agy:** Gentrail requests native approval for sensitive tool
  calls. Claude Code must report default, accept-edits or plan mode. agy uses
  `force_ask` to ignore cached grants. The harness controls the final decision.
  Matching prompts and supported results stay blocked.
- **Codex:** Use Block.
  [Codex doesn’t support an Ask decision for PreToolUse](https://developers.openai.com/codex/hooks/)
  and can continue the call instead, so Gentrail rejects `--ask`.

Failed checks don’t offer an override. To return to blocking, choose **Block**
in **Change protection modes** and restart the agent.

## Protection activity

Open **Protection activity** on Home (`a` or `6`) or run `gentrail activity` for
JSON. The screen shows seven UTC calendar days across all projects, including
today. The daily bars run from oldest to newest, with today on the right. A dot
means no checks were recorded for that day. The table hides agents that are off
and have no recent activity. Choose **Refresh activity** after using an agent.
No scan or background service is needed.

Choose **Change protection modes** to edit an installed or configured agent. Use
↑/↓ to select the agent and ←/→ to cycle through its supported modes. Press
Enter to review the change, then choose **Apply mode** to save just that agent.
Restart it and review hook trust. Choose **Off** to remove protection without
removing rule hooks.

- **Mode** describes the current configuration. **Last check** means a
  protection hook reached Gentrail, not that every request is protected. A dash
  means no checks were recorded in this window. **Verify protection** runs
  synthetic checks separately and doesn't advance the timestamp.
- **Review** means the configuration needs attention. For **Reinstall**, reapply
  the intended mode to upgrade older hooks. If pi and omp share
  `PI_CODING_AGENT_DIR`, one extension handles both and checks are attributed to
  the installed agent. Use separate profiles for separate counts.
- Checks count hook invocations, not unique prompts or model requests. Context
  checks can repeat. Approval requests count gates requested, not approvals
  granted. Token matches count checks with detected values, not confirmed
  delivery. Rule blocks count enforced denials separately from sensitive-data
  blocks. Errors include malformed or uncheckable events.

Counters and the latest check time per agent per day stay in
`~/.config/gentrail/protection-activity-v1.json`. Gentrail doesn't put prompt
text, arguments, results, token values or session IDs in this file. It prunes
old days on the next write. Delete the file while agents are stopped to clear
it. The counters aren't included in backups or uploads. Busy or unwritable
storage can drop counts without changing protection decisions.

## Session tokens in pi and omp

Choose **Tokenize** during onboarding or in **Protection activity → Change
protection modes**. From the CLI:

```sh
gentrail hooks install --agent pi --protection --tokenize
gentrail hooks install --agent omp --protection --tokenize
```

Restart the selected agent. This **replaces block mode** for that agent. The
extension masks matching user prompt and tool result text with random tokens. It
doesn't block or rewrite tool arguments. Keep rule hooks for tool-call
restrictions. Tokenization uses built-in detection, not Presidio. In omp print
mode, the extension checks the latest user message in model context because the
normal input hook can be skipped.

In an interactive session, run `/gentrail-reveal [GT_…]` with one exact token
and confirm to see its value locally. The map lives only in memory. Changing
sessions or restarting loses it. Gentrail never automatically restores values
into tools or model messages. To switch back, select **Block** in **Change
protection modes** and restart.

## Pi data protection

Choose a mode during setup or in **Settings → Pi protection**, save, then
restart pi. This installs a user-wide extension, normally in
`~/.pi/agent/extensions/gentrail-protection.js`. It doesn’t enable AI review or
change tool-call rules. Select **Off** and restart pi to remove protection.

| Mode          | What pi sends to the model                                                        |
| ------------- | --------------------------------------------------------------------------------- |
| Off (default) | No changes. Gentrail installs nothing.                                            |
| Warn          | The original text, even when Gentrail warns you.                                  |
| Block         | Reject matching prompts and tool calls. A notice replaces a matching tool result. |
| Ask           | Withhold matching text unless you approve it in the interactive session.          |
| Redact        | Labels such as `[EMAIL]` instead of matched values.                               |
| Tokenize      | A random token for each distinct value, reused within the session.                |

All modes use built-in personal data and secret detection on prompts and tool
text. Block and Ask also honor the optional Presidio hook setting. If a check
fails or the text exceeds 1 MiB, it withholds that prompt or result. Detection
can miss sensitive data. This isn’t a filter on every provider request. It
doesn’t cover images, prior history, project instructions, command or template
expansion, other extensions, or other agents. Local input history may still
contain originals.

## Reversible local tokenization

Use `redact` when you never need the original values back. Use `tokenize` when
you want to restore detected values in a reply. Both token commands run locally
with no provider or Presidio requests. Tokenization uses only the built-in
detector, even when you’ve enabled Presidio for text checks.

```sh
umask 077
private=$(mktemp -d)
gentrail tokenize --map "$private/map.json" notes.txt > "$private/masked.txt"
# Review masked.txt before sharing it. Save the reply as reply.txt.
gentrail detokenize --map "$private/map.json" reply.txt > "$private/restored.txt"
```

**The map contains the original values in plaintext.** Gentrail creates a new
owner-only file and won’t overwrite an existing map. Keep it outside your
project and out of agent context. Never upload it. Delete it when you no longer
need to restore values.

Repeated values get the same random token within one invocation. Each new
invocation creates different tokens. Only intact tokens from the matching map
are restored. A malformed or unknown `[GT_` token stops restoration before any
output is written. Treat restored text as sensitive and review where the reply
placed each value.
