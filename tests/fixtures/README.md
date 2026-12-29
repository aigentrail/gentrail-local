# Vendored conformance data

The standalone tests use synthetic inputs and reviewed reference results. They
do not require a Go checkout. The CEL and regex corpora capture reference
behavior, and the Claude and Codex logs have matching scan expectations. The PII
corpus omits the AWS access key, GitHub token, and private key block cases to
avoid distributing credential-shaped samples.

The CEL corpus includes all 48 per-event cases. PII tests select all 38
non-secret cases (40 fields) from the 46-case corpus. The regex corpus checks
boolean matching semantics, not capture extraction or full RE2 syntax support.

`pii_non_secret_reference.json` records raw byte spans from Go `pii.Detect` and
masked output from Go `pii.Redact` at base `2e3adecce`. It excludes the eight
credential/secret-related cases, including the opaque AWS placeholder case.
Tests check exact classes from the shared corpus, raw spans and redaction from
this independent reference, and redaction idempotence. Existing placeholder
recognition remains separately covered. Secret tests construct synthetic keys
and private key blocks at runtime. The local detector uses the 217 Gitleaks
v8.30.1 rules in `src/gitleaks_rules.json` (MIT notice in `LICENSE`). Four
allowlist patterns escape literal opening braces for Rust regex syntax.

`iban_registry.json` is an exact copy of
`product/common/ruledsl/pii/iban_registry.json` at that base. It retains release
`202402r96` and upstream source provenance. The Rust binary embeds it, so
neither test nor runtime performs a registry lookup. Refresh these two fixtures
against the Go implementation, never by accepting the Rust detector's own
output.

When refreshing the shared corpora, preserve the exclusions above and review
both inputs and expected results. For scan fixtures, compare raw log bytes and
expected JSON. Run the crate tests after reviewing the differences. For regex
cases, verify each expected boolean with Go's `regexp.MatchString` before adding
it. Go is a maintainer reference for refreshes, not a Cargo build/test
dependency.

## Additional agent fixtures

All new sessions are synthetic, with deliberately private canary text. No real
session, conversation, credential, auth or settings file was opened for format
research or fixture creation.

- `codex.jsonl.zst` is `codex.jsonl` after `zstd -3 --no-check`, the format that
  Codex uses for older sessions.
- `pi.jsonl` follows the installed pi 1.9.0 session-manager/type definitions:
  outer `message` entries with ISO timestamps, role-based messages, `toolCall`
  blocks and `toolResult` correlation. Both allowed pi root layouts are tested.
- `omp.jsonl` follows oh-my-pi's `SessionMessageEntry` in `can1357/oh-my-pi`'s
  `packages/coding-agent/src/session/session-entries.ts`. The inspected session
  manager persists JSONL entries. Both allowed omp root layouts are tested
  without reading that application's configuration or auth.
- `agy.jsonl` follows the native Step schema recovered through static public
  protobuf descriptors and persistence code in installed Antigravity CLI 1.5.27.
  `agy_snake.jsonl` is the equivalent original-field-name ProtoJSON spelling.
  The represented records cover prompt, legacy planner text/request, command
  result, MCP result, generic result and the exclusive window boundary.
- `agy.sql` contains synthetic serialized complete `gemini_coder.Step` payloads
  for the same records, using actual descriptor field numbers. It is not a fake
  SQLite table of chat JSON. Tests create both checkpointed and live WAL-mode
  databases from it. The minimal logical `steps(idx, step_payload)` schema
  follows the application's complete-payload read query, not an assertion that
  every native GORM metadata/index declaration is reproduced.
- `omp_extensions.json` holds the lines of the omp extension that the official
  v0.8.5 and v0.8.10 binaries, builds of v0.8.12 and v0.8.13, and a build of
  commit b658e85 wrote during `gentrail setup` against a loopback server.
  `{HOME}` and `{EXECUTABLE}` replace the two paths. Add a release here, never
  edit one.
- `record_ids.json` holds the session and the number or ID by which the official
  v0.8.16 binary named each call in the `record_ids_*` files, which have a good
  call after each odd line. The IDs that workspaces know come from them. Calls
  that a later release reads as well don't belong here. Never change an entry to
  make a test pass: every call below it would count twice after an update.
- `scan_extended.json` preserves the original Go fixture's Claude/Codex counters
  and adds zero new-agent counters, new coverage fields, and five extra missing
  roots. The original `scan.json` remains unchanged as the Go reference.

Antigravity schemas are intentionally a small supported subset. Unknown bodies
and structured-only genai content are covered as unsupported records, not
treated as plain text extracted from arbitrary protobuf bytes. See the crate
README for the exact interpretation and limitations.
