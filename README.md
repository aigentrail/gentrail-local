# Gentrail Local

A Rust CLI and terminal UI for inspecting local coding-agent sessions and installing optional tool-use hooks. Scanning supports Claude Code, Codex, pi, omp, and a subset of Antigravity records. No account or service is required.

## Build and verify

From this standalone repository, use Rust 1.99.1, Cargo, and a native C compiler (SQLite is built from bundled source):

```sh
cargo build --release --locked -j 8
./target/release/gentrail --version
./target/release/gentrail --help
cargo test --locked -j 8
```

For reproducible builds on Nix, use a clean checkout and the pinned development shell:

```sh
nix develop "path:$PWD" -c check
nix build "path:$PWD"
```

Use `path:` because libgit2 cannot read this repository's SHA-256 Git format. Start from a clean working tree and keep local binaries, logs, and other build artifacts outside the source tree, since a path flake can include untracked files. The flake allows the ELv2 license only for Gentrail Local. Build tools may download dependencies. Building from source does not assume a published release exists.

## Use

Run the built binary directly, or put it on your `PATH` as `gentrail`:

```sh
gentrail tui
gentrail scan --text
gentrail scan --json
gentrail status
```

With no arguments, interactive stdin and stdout open the TUI. Otherwise, help is printed. The TUI starts on Home without scanning. Use `1`–`4` to select Home actions, `Enter` to activate, `Tab` to switch views, `r` to scan, and `q` to quit. `Esc` returns from action screens and `Ctrl-C` quits. Use `gentrail tui --theme light` or `--theme dark` to override automatic theme selection.

Scans read the last 30 days and report aggregate task, tool-call, failure, retry-loop, potential-risk, and potential-PII counters. `--scope user` is the default, `--scope repo` selects the nearest Git worktree, and `--scope dir` selects the current subtree. `--home /absolute/path` selects an alternate scan home. `--as-of RFC3339` fixes the exclusive window end. Output defaults to text on terminals and JSON in pipes.

Review coverage alongside counters. Unsupported, unreadable, invalid, or capacity-limited input can produce incomplete totals. Antigravity has no repo/directory attribution. Failed tool calls are not failed tasks, and potential-risk or PII matches are signals, not proof of harm or complete detection.

## Optional agent hooks

Hook installation modifies the selected agents' local settings or extension files. Review the scope before installing:

```sh
gentrail hooks install --scope user --mode observe
gentrail hooks status --scope user
gentrail hooks remove --scope user
```

Use `--agent claude|codex|pi` to select one supported agent. Hook installation is not available for omp or Antigravity. Restart agents after install/remove and review their native trust prompts. Installed entries do not prove a running agent has loaded them.

Observe mode records local hook audit metadata without blocking. Enforcement requires an explicit `--mode enforce` install and local rules in `~/.config/gentrail/rules.json` for user scope or `.gentrail/rules.json` for repo/directory scope. No blocking rules are created automatically. Enforce hooks can block, warn, or log. Operational errors fail open, so hooks are not a security sandbox.

For standalone CEL evaluation, bind an event JSON object to `e`:

```sh
gentrail eval --expression 'e.tool_name == "Bash"' --event event.json
```

Default evaluation reports a match without enforcing. `--mode enforce` exits 1 on a match and 0 on a non-match. See `gentrail --help` for options.

## Local PII checks and redaction

```sh
gentrail pii document.txt
gentrail redact document.txt
printf '%s' 'a@example.com' | gentrail redact
```

`pii` prints types and byte offsets, not matched values. `redact` prints masked text without editing the input file. Omit the file or use `-` for stdin. Input must be UTF-8 and at most one MiB. Candidate matches are bounded at 4,096. Errors exit 2 without partial output.

Coverage is limited to ASCII email addresses, valid dashed SSNs, Luhn-valid payment-card groups, and known typed placeholders. It does not cover all personal data or secrets. Redacted output can still contain sensitive material.

## Networking and privacy

Scanning, CEL evaluation, hooks, status, and PII tools operate locally. There is no telemetry or automatic update check. Networking is explicitly opt-in through these paths:

- **Summary upload:** `connect` scans, saves a local aggregate JSON file, and prints the exact payload. Without `--endpoint`, it sends nothing. Upload requires an explicit HTTPS endpoint plus confirmation, or `--yes`. `--dry-run` never uploads, even with `--yes`. Declining or EOF sends nothing. Uploads do not follow redirects or retry automatically, and do not enable persistent sync.
- **Updates:** `update --check` contacts GitHub for release metadata. `update` can download and replace the executable when a newer supported release exists. The TUI's update action requires confirmation and only checks metadata, without installing anything. Release availability is not guaranteed.

Preview a summary locally before choosing whether to share it:

```sh
gentrail connect --dry-run --output summary.json
```

To upload, supply `--endpoint https://your-receiver.example/reports` and review the prompt. Endpoints cannot contain embedded credentials, a query, or a fragment. Existing summary files are not overwritten. The payload contains counters, coverage, and timestamps, not transcript text, paths, identifiers, or credentials. Aggregates can still disclose activity. A receiver sees network metadata such as your IP address, and controls retention after upload.

Updates use GitHub Releases for `aigentrail/gentrail-local` and may follow HTTPS asset redirects. Planned release targets are static Linux x86_64 and aarch64, plus macOS arm64 and x86_64. Archives such as `gentrail-linux-aarch64.tar.gz` contain a single `gentrail` file. Availability depends on the updater and published assets for your target, not this target list alone. Archives must match the release's `SHA256SUMS`. This detects corruption but is not independent publisher authentication. Managed installations should use their package manager. Do not run update commands if you want to remain offline.

Local-first does not mean no local writes. Hook setup changes configuration, hooks write audit records, and `connect` saves a summary even in dry-run mode. Transcript inputs and remaining unmasked text may contain secrets. Protect inputs, outputs, and terminal captures accordingly.

## Security, contributions, and license

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) for development checks.

Gentrail Local is source-available under the [Elastic License 2.0 (ELv2)](LICENSE). ELv2 is not an OSI-approved open-source license. See the [ELv2 terms](https://www.elastic.co/licensing/elastic-license) for permissions and restrictions, including limits on providing the software as a hosted or managed service. This summary does not replace the license terms.
