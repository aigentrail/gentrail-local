#!/usr/bin/env bash
# Install the stable release with the real installer, put the candidate in its
# place, and check that the hooks of every agent still stop a call.
# Usage: tools/smoke-upgrade-hooks.sh ./gentrail
set -euo pipefail

candidate="$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")"
test -x "$candidate"
root=$(mktemp -d)
root=$(cd "$root" && pwd -P)
trap 'rm -rf "$root"' EXIT
agents=(claude codex pi omp agy)

# Run a command in one of the temporary homes, and never in the user's keychain.
in_home() {
  local home=$1
  shift
  env -i HOME="$home" PATH="$PATH" GENTRAIL_CREDSTORE=file "$@"
}

new_home() {
  mkdir -p "$1/.config/gentrail"
  cat > "$1/.config/gentrail/rules.json" <<'JSON'
{"rules": [{"name": "Stop the test tool", "action": "BLOCK", "message": "Stopped.",
  "condition": {"cel": "e.tool_name == 'DangerousTool'"}}]}
JSON
}

install_hooks() {
  local home=$1 bin=$2 agent
  for agent in "${agents[@]}"; do
    in_home "$home" "$bin" hooks install --agent "$agent" --scope user --mode enforce >/dev/null
  done
}

check_hooks() {
  local home=$1 bin=$2 agent status
  for agent in "${agents[@]}"; do
    in_home "$home" "$bin" hooks status --agent "$agent" --scope user |
      jq -e 'length == 1 and .[0].state == "configured" and .[0].mode == "enforce"' >/dev/null ||
      { echo "$agent: hooks are not configured" >&2; return 1; }
  done
  status=0
  printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"DangerousTool","tool_input":{"command":"x"}}' |
    in_home "$home" "$bin" hook --scope user --mode enforce >/dev/null 2>&1 || status=$?
  test "$status" = 2 || { echo "hook: expected exit 2, got $status" >&2; return 1; }
  printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"x"}}' |
    in_home "$home" "$bin" hook --scope user --mode enforce >/dev/null
  # pi and omp load a JavaScript extension that starts the installed program.
  for agent in pi omp; do
    in_home "$home" node --input-type=module -e '
      const { default: register } = await import("file://" + process.argv[1]);
      let call;
      register({ on(event, run) { if (event === "tool_call") call = run; } });
      const stopped = await call({ toolName: "DangerousTool", input: { command: "x" } });
      if (stopped?.block !== true) throw new Error("the call was not stopped");
      const ran = await call({ toolName: "SafeTool", input: { command: "echo ok" } });
      if (ran?.block === true) throw new Error("a safe call was stopped");
    ' "$home/.$agent/agent/extensions/gentrail-local-user.js" ||
      { echo "$agent: the extension does not work" >&2; return 1; }
  done
}

echo 'Fresh install of the stable release'
upgrade="$root/upgrade"
new_home "$upgrade"
in_home "$upgrade" sh install.sh
bin="$upgrade/.local/bin/gentrail"
install_hooks "$upgrade" "$bin"
check_hooks "$upgrade" "$bin"

echo 'Upgrade to the candidate, with the hooks as they are'
# Replace the file the way install.sh does.
cp "$candidate" "$upgrade/.local/bin/.candidate"
mv -f "$upgrade/.local/bin/.candidate" "$bin"
test "$(in_home "$upgrade" "$bin" --version)" = "$("$candidate" --version)"
check_hooks "$upgrade" "$bin"

echo 'Fresh hooks of the candidate, then remove them'
fresh="$root/fresh"
new_home "$fresh"
install_hooks "$fresh" "$candidate"
check_hooks "$fresh" "$candidate"
for agent in "${agents[@]}"; do
  in_home "$fresh" "$candidate" hooks remove --agent "$agent" --scope user >/dev/null
  in_home "$fresh" "$candidate" hooks status --agent "$agent" --scope user |
    jq -e '.[0].state != "configured"' >/dev/null
done
echo 'All checks passed'
