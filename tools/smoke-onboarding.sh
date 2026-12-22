#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./gentrail}"
BIN="$(cd "$(dirname "$BIN")" && pwd -P)/$(basename "$BIN")"
test -x "$BIN"

# macOS can put TMPDIR under /var, a symlink to /private/var.
home=$(mktemp -d)
home=$(cd "$home" && pwd -P)
pane() { tmux -u -L "gentrail-$$" -f /dev/null "$@"; }
trap 'pane kill-server 2>/dev/null || true; rm -rf "$home"' EXIT

mkdir -p "$home/.claude/projects/demo" "$home/.pi/agent"
cp tests/fixtures/claude.jsonl "$home/.claude/projects/demo/session.jsonl"

cli() {
  env -i HOME="$home" PATH="$PATH" PI_CODING_AGENT_DIR="$home/.pi/agent" "$BIN" "$@"
}

if [[ -n "${VERSION:-}" ]]; then
  test "$(cli --version)" = "gentrail $VERSION"
else
  cli --version | grep -Eq '^gentrail [0-9]+\.[0-9]+\.[0-9]+'
fi
test "$(printf hello | cli redact -)" = hello
test "$(printf demo@example.com | cli redact -)" = '[EMAIL]'

# Use a private tmux server so only fixture history is visible to the TUI.
pane new-session -d -x 100 -y 30 -s onboarding \
  env -i HOME="$home" PATH="$PATH" TERM=xterm-256color \
  "$BIN" tui --scope user --as-of 2026-02-01T00:00:00Z --theme dark

screen() {
  for ((attempt = 0; attempt < 100; attempt++)); do
    if pane capture-pane -p | grep -Fq "$1"; then return 0; fi
    sleep 0.1
  done
  pane capture-pane -p
  return 1
}

screen 'Scan with'
pane send-keys Escape
pane send-keys t
screen 'Sample only'
# The sample must not import any local sessions before approval.
sessions() { sqlite3 -readonly "$home/.gentrail/history.db" 'SELECT count(*) FROM sessions'; }
test "$(sessions)" = 0
pane send-keys Enter
screen 'Scan with'
pane send-keys Up
pane send-keys Enter
screen '1 See'
pane send-keys q
for ((attempt = 0; attempt < 100; attempt++)); do
  if ! pane has-session -t onboarding 2>/dev/null; then break; fi
  sleep 0.1
done
if pane has-session -t onboarding 2>/dev/null; then exit 1; fi
test "$(sessions)" = 1

scan=(scan --scope user --as-of 2026-02-01T00:00:00Z --json)
cli "${scan[@]}" > "$home/report.json"
jq -e '.claude | .tasks == 1 and .tool_calls == 4 and .failed_tool_calls == 3
  and .retry_loops == 1 and .potential_pii_outputs == 2' "$home/report.json" >/dev/null
if grep -Eq 'private-canary|jane@example.com|123-45-6789' "$home/report.json"; then
  echo 'Private fixture data appeared in the scan report' >&2
  exit 1
fi
