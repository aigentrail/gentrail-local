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

# Send one call to the hook command that is in the settings of an agent.
run_installed() {
  local home=$1 agent=$2 tool=$3 file query call command
  query='.hooks.PreToolUse[0].hooks[0].command'
  call='{"hook_event_name":"PreToolUse","session_id":"smoke","tool_name":"%s","tool_input":{"command":"x"}}'
  case "$agent" in
    claude) file=.claude/settings.json ;;
    codex) file=.codex/hooks.json ;;
    agy)
      file=.gemini/config/hooks.json
      query='.[].PreToolUse[0].hooks[0].command'
      call='{"hookEventName":"PreToolUse","conversationId":"smoke","toolCall":{"name":"%s","args":{"command":"x"}}}'
      ;;
  esac
  command=$(jq -er "$query" "$home/$file")
  # shellcheck disable=SC2059 # the format is one of the two lines above
  printf "$call" "$tool" | in_home "$home" sh -c "$command"
}

check_hooks() {
  local home=$1 bin=$2 agent
  for agent in "${agents[@]}"; do
    in_home "$home" "$bin" hooks status --agent "$agent" --scope user |
      jq -e 'length == 1 and .[0].state == "configured" and .[0].mode == "enforce"' >/dev/null ||
      { echo "$agent: hooks are not configured" >&2; return 1; }
  done
  # Claude Code, Codex and Antigravity run the command in their own settings.
  for agent in claude codex agy; do
    run_installed "$home" "$agent" DangerousTool > "$home/out" 2>&1 || true
    grep -Fq 'Stopped.' "$home/out" ||
      { echo "$agent: the installed hook did not stop the call" >&2; cat "$home/out" >&2; return 1; }
    run_installed "$home" "$agent" SafeTool > "$home/out" 2>&1 ||
      { echo "$agent: the installed hook failed for a safe call" >&2; cat "$home/out" >&2; return 1; }
    if grep -Eq 'Stopped\.|"(deny|ask|block)"' "$home/out"; then
      echo "$agent: the installed hook stopped a safe call" >&2
      return 1
    fi
  done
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
