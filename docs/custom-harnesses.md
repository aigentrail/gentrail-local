# Custom Harnesses and Subagent Attribution

Gentrail ships with built-in adapters for five primary coding agents and loads
additional or overridden harness definitions from
`~/.config/gentrail/harnesses.json`.

## Built-in harnesses

| Harness ID | Session roots                                                                | Subagent detection                                                                                                  | Live hook target                                                                |
| ---------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `claude`   | `.claude/projects`                                                           | `<parent>/subagents/*.jsonl`, `isSidechain`, `Task`/`Agent` tools                                                   | `.claude/settings.json` (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`)     |
| `codex`    | `.codex/sessions`                                                            | `session_meta.payload.source.subagent.thread_spawn.parent_thread_id`, `spawn_agent`                                 | `.codex/hooks.json` (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`)         |
| `pi`       | `.config/pi/sessions`, `.pi/agent/sessions`                                  | Session header `parentSession`, `isSubagent`, inline `parentToolCallId`                                             | `.pi/agent/extensions/gentrail-local-user.js` (`tool_call`, `tool_result`)      |
| `omp`      | `.omp/agent/sessions`                                                        | Session header `parentSession`, `isSubagent`, inline `parentToolCallId`                                             | `.omp/agent/extensions/gentrail-local-user.js` (`tool_call`, `tool_result`)     |
| `agy`      | `.gemini/antigravity-cli/conversations`, `.gemini/antigravity/conversations` | Sibling `brain/<parent>/.system_generated/{subagents,swarm}`, SQLite `parent_references`, `invoke_subagent`/`swarm` | `.gemini/config/hooks.json` (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`) |

Connected `pi` and `omp` hooks also handle `message_end`, to report token usage.

When exporting to a Gentrail workspace, child subagent sessions fold into their
parent `session.id` while preserving `gentrail.usage.subagent = "true"`,
`gentrail.subagent = "true"`, `gentrail.parent_session_id`,
`gentrail.child_session_id`, and `gentrail.parent_tool_call_id` (when present)
on both usage and tool spans.

## Inspecting harnesses and generating a template

List all built-in and custom harnesses currently active for your home directory:

```sh
gentrail harnesses list
gentrail harnesses list --json
```

Print a copy-paste template for `~/.config/gentrail/harnesses.json` along with
the live hook JSON contract:

```sh
gentrail harnesses schema
```

## Adding a custom harness

Create `~/.config/gentrail/harnesses.json` keyed by your harness ID. Every field
in `field_map` is optional and uses dot-separated JSON paths:

```json
{
  "my-agent": {
    "label": "My Coding Agent",
    "executable": "my-agent",
    "sessions": {
      "roots": [".local/share/my-agent/sessions"],
      "format": "jsonl",
      "field_map": {
        "tool_name": "tool.name",
        "tool_call_id": "tool.id",
        "tool_input": "tool.input",
        "is_error": "result.error",
        "timestamp": "ts",
        "tokens_in": "usage.input",
        "tokens_out": "usage.output",
        "cwd": "meta.cwd",
        "model": "meta.model",
        "session_id": "meta.session_id",
        "is_subagent": "meta.is_subagent",
        "parent_session_id": "meta.parent_session_id",
        "parent_tool_call_id": "meta.parent_tool_call_id",
        "subagent_tools": ["spawn_worker"],
        "subagent_path_segment": "subagents"
      }
    },
    "hooks": {
      "adapter": "json_command",
      "config_path": ".config/my-agent/settings.json",
      "event_key": "PreToolUse",
      "post_event_key": "PostToolUse"
    },
    "invoke": {
      "args": ["--print", "{prompt}"],
      "prompt_via": "arg",
      "env": {}
    }
  }
}
```

Gentrail automatically includes custom JSONL harnesses in `gentrail scan`,
`gentrail doctor`, `gentrail replay`, and the TUI. Nested session directories
(such as date trees or `<parent>/subagents/`) are traversed up to four levels
deep without following symlinks. `--scope repo` and `--scope dir` need `cwd` in
the `field_map`, because they read only sessions whose folders are all in the
scope.

## Exporting custom harness history over OTLP

Custom JSONL harnesses can upload historical tool calls and token usage through
the same redacted, bounded, resumable OTLP uploader used by built-in harnesses
(`gentrail_local::saas::import_custom_history_in_scope`):

- **Tool observation spans:** Records with `tool_name` emit paired
  `invoke_agent` and `TOOL` (`execute_tool`) spans carrying `source = <id>`.
  Optional `tool_call_id` and `tool_input` paths correlate later result records
  (`is_error`) and mask tool arguments through the shared PII and secret
  redactor before upload.
- **Usage record spans:** Records with token counts (`tokens_in`, `tokens_out`)
  and a known `model` emit `gentrail.usage.record = "true"` spans with
  `gentrail.usage.subagent = "true"` on child sessions.
- **Subagent folding:** Child sessions identified by `is_subagent`,
  `parent_session_id`, `parent_tool_call_id`, or `subagent_path_segment` fold
  into the parent `session.id` while retaining `gentrail.subagent`,
  `gentrail.parent_session_id`, `gentrail.child_session_id`, and
  `gentrail.parent_tool_call_id`.
- **Resumable checkpoints:** Imported files checkpoint against the server's
  attested trace epoch and the harness `sessions` schema so editing `field_map`
  automatically re-imports affected files.
- **Wire formats:** `ImportOptions::wire_format` supports both gzipped OTLP/HTTP
  JSON (`OtlpWireFormat::Json`, `Content-Type: application/json`) and gzipped
  binary OTLP/HTTP protobuf (`OtlpWireFormat::Protobuf`,
  `Content-Type: application/x-protobuf`) with identical span attributes, IDs,
  and timestamps.

### Installing a custom harness hook

Once your entry is in `~/.config/gentrail/harnesses.json`, install its hook:

```sh
gentrail harnesses install-hook --id my-agent --mode observe
```

Three hook adapters are supported:

1. `json_command` writes `PreToolUse` and `PostToolUse` command entries into a
   JSON settings file. Set `"post_event_key": ""` to opt out of post-tool hooks.
2. `js_extension` writes an ES module exporting `default function(api)` wired to
   `tool_call` and `tool_result`, forwarding `session_id`, `parent_session_id`,
   `tool_use_id`, `parent_tool_call_id`, and `is_subagent`.
3. `mcp_only` registers `gentrail mcp --scope user` under `mcpServers`.

## Live hook JSON contract

Any harness can invoke `gentrail hook --scope user --mode observe|enforce`
directly by piping one JSON object on stdin:

```json
{
  "hook_event_name": "PostToolUse",
  "session_id": "child-session-1",
  "parent_session_id": "parent-session-1",
  "tool_use_id": "call-42",
  "parent_tool_call_id": "parent-call-7",
  "is_subagent": true,
  "tool_name": "bash",
  "tool_input": { "command": "cargo test" },
  "tool_response": { "isError": false }
}
```

Exit codes are `0` for allow or warn (warnings write `hookSpecificOutput` JSON
to stdout) and `2` for block in enforce mode (reason written to stderr). Hook
errors always fail open so an agent session is never wedged.
