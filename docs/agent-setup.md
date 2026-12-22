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

## 3. Optional: connect to a Gentrail workspace

If the user provides a Gentrail server URL (such as `https://dev.gentrail.ai`):

```sh
gentrail setup --agent <claude|claude-code|codex|pi|omp|agy> --url <SERVER_URL>
```

- This starts a browser device-approval flow, prints an approval URL, saves the
  connection locally with `0600` permissions, installs observe-mode hooks, and
  syncs the org policy bundle.
- If the user provides an API key directly instead of browser approval:
  ```sh
  gentrail saas connect --agent <agent> --url <SERVER_URL> --api-key <API_KEY>
  ```
- Verify the connection status without printing any secrets:
  ```sh
  gentrail saas status --agent <agent>
  ```

## 4. Optional: install local hooks (offline)

To install observe-mode or enforce-mode hooks locally without any SaaS
connection:

```sh
gentrail hooks install --agent <claude|codex|pi|omp|agy> --scope user --mode observe
gentrail hooks status --agent <claude|codex|pi|omp|agy> --scope user
```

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
3. If SaaS setup was requested: `gentrail saas status --agent <agent>` output
   (never print API keys or tokens).
4. Any errors encountered verbatim.
