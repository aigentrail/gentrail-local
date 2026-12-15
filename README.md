# Gentrail Local

See where your coding agents get stuck. Gentrail scans the last 30 days of Claude Code, Codex, pi, omp, and Antigravity sessions for failed tool calls, retry loops, and signs of sensitive data in tool output.

**Scans stay on your machine.** No account is required. Gentrail reads your logs without changing them or sending telemetry.

## What a scan looks like

```text
$ gentrail scan --text

gentrail / local scan
2026-01-02 — 2026-02-01 · UTC, end exclusive
Scope: user · last 30 days · read-only

Agent        Tasks  Calls  Failed  Loops  Risky  PII
───────────  ─────  ─────  ──────  ─────  ─────  ───
Claude Code      1      4       3      1      3    2
Codex            1      1       1      0      0    2
pi               0      0       0      0      0    0
omp              0      0       0      0      0    0
Antigravity      0      0       0      0      0    0

Total            2      5       4      1      3    4
```

In this sample, Claude Code made four tool calls in one task. Three calls failed and Gentrail detected one retry loop. The counts don’t tell you whether the task eventually succeeded. Check the coverage lines below the table for missing or unreadable logs.

## Try it

With Rust 1.99.1, Cargo, and a C compiler installed:

```sh
git clone https://github.com/aigentrail/gentrail-local.git
cd gentrail-local
cargo install --locked --path .
gentrail scan --text
```

Run **`gentrail`** in a terminal to explore the results interactively. Press `r` to scan, `Tab` to switch views, and `q` to quit.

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
