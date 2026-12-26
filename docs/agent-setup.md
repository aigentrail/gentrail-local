# Gentrail Agent Setup Guide

Hand this document to your coding agent (Claude Code, Codex, pi, omp, or
Antigravity) to install or upgrade Gentrail, run a 30-day local scan, and
optionally connect to a Gentrail workspace.

## 1. Install or upgrade `gentrail`

Check if `gentrail` is already installed:

```sh
command -v gentrail && gentrail --version
```

- **If already installed and older than the latest release**, upgrade in place:
  ```sh
  gentrail update
  ```
- **If not installed** (or if `gentrail update` is unavailable on an older
  build), install the latest `gentrail-local` release:
  ```sh
  curl -LsSf https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh | sh
  ```
- Verify the installed version:
  ```sh
  gentrail --version
  ```
- After an upgrade, check the agent hooks. Replacing the executable leaves them
  unchanged, so a hook from an older release can miss live reporting. If a
  `live_reporting` line in `gentrail doctor` has a fix command, show it to the
  user. Run it only with their approval, then ask them to restart that agent:
  ```sh
  gentrail doctor
  ```

## 2. Run a local 30-day scan (offline, source logs read-only)

Run a local scan across all agent sessions from the last 30 days (reads source
logs read-only and caches redacted aggregates in `~/.gentrail/history.db`):

```sh
gentrail scan --scope user --text
```

For structured JSON output (including ranked recommendations):

```sh
gentrail scan --scope user --json --recommendations
```

Or launch the interactive TUI:

```sh
gentrail --scope user
```

## 3. Optional workspace connection

Ask which agent and workspace to connect. Check `gentrail setup --help` for
`--mode` and `--import` before using the setup commands below. Older releases
can install enforcing hooks and start a history upload automatically.

To save credentials without installing hooks or uploading history, open the
approval link printed by the first command and approve it in your browser.
Replace the agent name and server URL with your own.

```sh
gentrail saas login --agent omp --url <SERVER_URL>
gentrail saas status --agent omp
```

`saas status` checks local configuration. It lists saved credentials and the
user-level hook state separately. Existing hooks keep their configuration when
you sign in. If a connected hook is already installed, it can use the new
credentials.

Only install a live hook when explicitly requested. To report future tool
results for the current Git repository while keeping enforcement off, run

```sh
gentrail setup --agent omp --url <SERVER_URL> --scope repo --mode observe --import no
```

Setup prints how to restart the agent and the command that checks the result:

```sh
gentrail doctor --online --scope repo
```

- The `live_reporting` line says whether live reporting is on for each connected
  agent, and whether its hook is in enforce or observe mode. Enforce mode
  applies policies only when there are any. `--online` also asks the server to
  accept the saved credentials for policy checks and live reports. It sends no
  activity. The check reads the hook configuration. It cannot see whether a
  running agent has loaded the hook.
- The `local_rules` line counts the rules on this machine in the checked scope.
  It doesn't list policies from the web app. Each `protection` line says whether
  sensitive-data protection is set up for an agent, with or without rules.
  Having no local rules, or protection off, is not an error.
- Choose `claude` (also `claude-code`), `codex`, `pi`, `omp` or `agy`. Restart
  the agent and review its trust prompt. In Codex, type `/hooks` and trust the
  Gentrail hooks before restarting. Setup can start browser approval if there
  are no saved credentials.
- `--scope user` is the default. Use `--scope dir` for the current directory or
  `--scope repo` for its Git repository. Scope also limits the history import.
  Check project configuration before sharing it.
- Without `--mode`, setup keeps the mode of a hook already installed in that
  scope. A new hook defaults to `--mode enforce`, which can block tool calls.
  `--mode observe` reports identifiable results and skips online decisions.
  Reports can include masked tool arguments, such as commands and paths.
- `--import no` skips reading history. Omitting this flag previews the last 30
  days locally. Use `--import yes` only with explicit approval to upload model
  usage, tool names, outcomes and masked arguments. For a history import without
  hooks or with arguments removed, see
  [Workspace sync](guide.md#workspace-sync).
- Review the final setup status. `needs-import-answer` leaves history local. If
  an upload fails, check the receipt before retrying. The hook may already be
  installed.

## 4. Optional: install local hooks (offline)

To install observe-mode or enforce-mode hooks locally without any SaaS
connection:

```sh
gentrail hooks install --agent <claude|codex|pi|omp|agy> --scope user --mode observe
gentrail hooks status --agent <claude|codex|pi|omp|agy> --scope user
```

If `gentrail setup` already connected the hook, this changes its mode and keeps
the connection. To make it local only, run
`gentrail hooks remove --agent <claude|codex|pi|omp|agy> --scope user` first.

## 5. Presenting findings to the user

Keep the report **tight and scannable** (no walls of text or half-page dumps):

- **Compact summary first:** One short block with sessions, tool calls, failure
  rate, token usage and spend, and an explicit security status (if no security
  or PII violations were found, say so clearly).
- **Problem and impact first, evidence second:** For each finding, lead with one
  plain sentence stating what the agent did, how often it happened, and why it
  hurts (for example: *"Your agent repeated failing commands 52 times across 13
  sessions."*). Put supporting evidence and the concrete diff underneath.
- **Priority order:** Rank findings **Safety / PII -> Cost -> Efficiency**. Use
  "Top priority" rather than "strongest thing we found".
- **Use your harness's best visual format:** If your harness supports visual
  widgets, tables, or SVGs, use them to present the summary and findings
  clearly.
- **End with a clear next step:** Ask *"Which of these do you want to address
  first, or should I address all of them?"*

## 6. Verification checklist

Report back to the user with:

1. Installed `gentrail --version` and binary path (`command -v gentrail`).
2. Scan summary (sessions, tool calls, failed calls, and top 3 recommendations).
3. If a workspace connection was requested, report the `live_reporting`,
   `local_rules`, `protection` and `saas` lines of `gentrail doctor --online`
   for the selected scope. Include the final setup status and import counts if
   applicable.
4. Any errors, with credentials and approval links removed.
