# Using Gentrail Local

[Install](../README.md#install) · [Scan](#scan-and-review) ·
[Reviewers](#ai-reviewers) · [Changes](#approve-changes-individually) ·
[Settings](#settings) · [Protection](protection.md) · [CLI](#command-line-tools)
· [Backups](#back-up-and-restore-local) · [MCP](#local-mcp-tools) ·
[Privacy](#what-can-leave-your-machine)

## Scan and review

`gentrail tui` uses the full terminal and restores your shell when you quit.
Other commands print their results inline. After a scan, press Esc to return
home. At 140 columns by 20 rows or larger, click a destination in the sidebar or
press F6, use ↑/↓ and press Enter. F6 returns focus to the page. The sidebar
hides while you edit settings, confirm changes or review a fix.

1. Choose one question with ↑/↓ and press Enter. Gentrail checks all patterns.
   Your answer changes the order of the suggestions. On wide terminals, an
   example shows the kind of pattern each question highlights.
2. Check the project, dates and session folders. Click a source or press Space
   to toggle it. `s` switches between the project and all projects, and ←/→
   moves the 30-day window one day at a time. UTC start is inclusive and end is
   exclusive. Press `?` for details, `t` for a sample or Esc to go back. Folder
   discovery checks for accessible directories, not session contents.
3. Press Enter to scan locally. Gentrail opens logs in the selected folders to
   check dates and project metadata. Those logs can include conversations and
   tool activity from other projects. It saves summaries with the project folder
   name, not transcript text or full paths. Esc requests cancellation between
   files. No hooks are installed. If no source is selected, Enter shows a sample
   instead and saves no results.

**Read the evidence.** Use ↑ and ↓ to browse suggestions. When there's room, the
pane on the right shows what happened, the proposed change and how often the
pattern appeared. At any width, press Enter to review the change or `e` to
inspect the evidence. Suggestions need a pattern in at least two sessions. If
there’s no open fix, Gentrail opens **Scan details** instead. Check for
unsupported files, missing project metadata or unknown outcomes before
interpreting a low count. Press `r` to change sources or dates. The preview
shows any saved services. Press `l` for a local-only scan without changing those
settings.

**Why a session can be missing.** In a project scan, Gentrail skips records
until it finds a working directory for that session. It never adds those earlier
records back. Files with no usable project metadata are separate from files
known to belong to another project. A later change outside the approved project
stops the scan. Sessions with activity only outside the selected dates are not
counted in the activity table. Press `r` to review the scope and dates before
scanning again.

**Calls and results are different counts.** Calls count requests. An unknown
outcome is a result without a recognized status, not a success. It can also be
unmatched if there’s no corresponding pending call. An unresolved call has no
matching result. A call is left out if it has no ID or name in the log, or if
4,096 other calls are open. Its result can't be found, and no count includes it.
Coverage checks include whole files, while activity counts use the scan window.
Don’t add these categories together or divide unknown outcomes by calls.

**Spend is an estimate.** Gentrail reads token counts from the agent logs. It
uses the cost that the agent recorded, or else the list price of the model.
Discounts and subscriptions aren’t included. A long prompt has its higher list
price only for Claude Haiku 5.5, and the usual price for other models and for
custom agents. `unknown` means that the logs have no token counts or that the
model has no list price. A `+` after a total marks a minimum, and a note says
what is missing.

**Potential savings have three parts that you can check.** The text output, the
terminal UI and `usage.potential_savings_parts` in `scan --json` list them. They
are worked out in this order:

1. **Unused cache writes** (`cache_writes`, low confidence): what writing to the
   prompt cache cost beyond reading the same tokens from it. The rate is the
   share of the written tokens beyond half of the tokens read from the cache. It
   assumes that a write pays off when its tokens are read twice.
2. **Simple reads** (`routine_turns`, medium confidence): turns on a Claude Opus
   model that only read or searched. The rate is how much less the same tokens
   cost at the list price of `claude-sonnet-5-6`. It assumes that the cheaper
   model needs the same tokens and does the job as well.
3. **Failed tool calls** (`failed_tool_calls`, low confidence): the whole spend
   times the share of tool calls that failed. It assumes that every call costs
   the same and that the failed ones could have been avoided.

The same dollar can qualify for more than one part, so each part leaves out what
the parts above it already count:

```text
before_overlap_usd = eligible_cost_usd × rate
overlap_usd        = already_counted_usd × rate
net_usd            = before_overlap_usd − overlap_usd
```

For example, two simple reads cost $2.22, and the same tokens cost $1.11 on the
cheaper model. That is a rate of 50% and $1.11 before the overlap. If the first
part already counts $0.48 of these $2.22, the overlap is $0.24 and $0.87 is
left. The three net amounts add up to `potential_savings_usd`, which is never
more than the spend. JSON amounts are exact to a millionth of a dollar. The
other outputs show cents and round the running sum, so their rows add up to the
total they show.

Medium confidence means that the logs show which turns it was, and only the
result of the change is assumed. Low confidence means that the amount is a share
of a total. Usage without a list price is left out. A note says how much, and a
part with nothing else to go by is `unknown`, or `null` in JSON.

| Choice                                     | What happens                                                                                                                                                      |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Local analysis (default)                   | Gentrail finds patterns such as repeated failed commands, recurring workflows and possible personal data in tool output. No AI provider is involved.              |
| Message agent                              | You choose an installed CLI to discuss one proposal. Its provider can receive your message, the evidence and project context. This doesn’t enable future reviews. |
| Local analysis + [reviewer](#ai-reviewers) | Each subsequent scan sends aggregate findings to that reviewer’s provider with tools disabled. Switch back to **Local analysis** in Settings to stop.             |

[Presidio](#optional-presidio-detection) is a separate option for detecting
personal data. You can enable it independently for scans, text checks and hooks.
It receives the full text it checks, not just counts.

The terminal interface defaults to the nearest Git worktree, or the current
directory outside Git. Use `gentrail tui --scope user` to review all projects
together.

- **Home:** Select an action with ↑/↓ and Enter. **View suggestions** or
  **Review coverage** reopens saved results without rescanning. Press `r` for a
  fresh scan. Press `h` for **Agent hooks**, `a` for **Protection activity** or
  `s` for **Settings**.
- **Scan tabs:** Use ←/→ or `1` for **Suggestions**, `2` for **Scan details**,
  and `3` for **Tracked changes** when changes are tracked. Tab and Shift+Tab
  move focus between controls. Scan details includes counts and coverage gaps.
- **Suggestions:** Press Enter to review a proposed change, or `Ctrl+D` for
  evidence and secondary actions. Space checks a suggestion, `a` selects or
  clears all open suggestions, and `i` reviews the checked items.
- **Navigation:** Esc goes back. `?` or `Ctrl+K` opens commands on Home or a
  scan tab. `q` quits outside text entry.

Failed tool calls are not failed tasks. Risk and PII flags are potential
matches, not proof of a violation or complete detection. Antigravity support
covers a subset of records and is available only in user-wide scans. The scan
also reads the conversations of the Antigravity IDE, which an import leaves out.
Check coverage before drawing conclusions.

Antigravity keeps token counts only in its databases. The time of a model call
is that of its first step. If that has none, the time of the last change of the
file stands for it, as in an import. A database that misses the counts of a call
shows its total with a `+`, and a JSONL conversation has none.

## AI reviewers

**Inline discussion uses your installed CLI.** Sign in as usual with Claude Code
(`claude`), Codex (`codex`), pi, omp, or Antigravity (`agy`). No separate SDK or
Gentrail API key is needed. You can discuss a suggestion with a different agent
from the one that produced the session. Your provider’s usual usage limits and
charges apply.

**Background review is separate and off by default.** Choose a reviewer in
**Settings → Analysis** to send aggregate findings on future scans. Gentrail
runs the reviewer in a temporary directory with tools and project instructions
disabled. If it can’t start that way, Gentrail keeps the local suggestions and
never switches agents or starts an interactive session.

| Agent       | Background review                                                                                                  |
| ----------- | ------------------------------------------------------------------------------------------------------------------ |
| Claude Code | Configured provider and `--safe-mode` support (tested with 2.1.348)                                                |
| Codex       | `CODEX_API_KEY` (tested with 0.175.0). An isolated Codex home excludes global instructions and your ChatGPT login. |
| pi          | Configured provider (tested with 1.10.0)                                                                           |
| omp         | Configured provider and tool-free print mode (tested with 19.7.0)                                                  |
| Antigravity | Unavailable. `agy` doesn’t offer a tool-free mode. Use inline discussion instead.                                  |

## Approve changes individually

Gentrail previews an instructions update, a skill, or an eligible Gentrail rule.
Direct instruction and skill changes support Claude Code, Codex, and pi. Review
the destination and full diff with `Ctrl+D`, then scroll to the end before
approving. **Approve change** applies only the displayed change. Each target in
a batch needs separate approval. Skipping or cancelling does not approve the
rest.

Where available, `Ctrl+G` switches between guidance and a rule. Rules offer
**Remind agent**, **Block command**, or **Track only**. Enabling enforcement
activates all enabled rules for that agent in the selected scope, not just the
new rule. Restart the agent after hook installation or mode changes.

Opening a preview does not launch an agent. **Message agent** lets you discuss
or revise the proposal. Press `Ctrl+R` in the message field to choose a reviewer
before your first message, then Enter to send. This choice does not enable
background review. The CLI runs in the selected project (the current directory
for user scope). It can load instructions and skills and send project context,
your proposal, evidence and conversation to its provider. Use only trusted
projects and don’t paste secrets. Gentrail requests read-only discussion and
does not approve commands or MCP actions. `Ctrl+C` stops the conversation but
does not undo approved edits.

Verified changes appear in **Tracked changes**. Rescan to see what was counted
[before and after](#before-and-after).

**Undo is limited to Gentrail-owned changes.** Gentrail can remove its unchanged
instruction blocks and skill files, and tracked rules can be disabled or
removed. Removing a rule does not uninstall hooks or restore their previous
mode. Edited blocks, occupied skill files, symlinks, and files changed after
preview require manual review. Undo is not a rollback of arbitrary agent edits
or commands. In suggestion details, `s` saves a draft without installing it.

## Before and after

For each tracked change, and for each [named problem](#named-problems) that you
did something about, Gentrail counts the same thing in the 30 days before it and
in the time after it.

| Change                                | What is compared                                     | Needed in each window         |
| ------------------------------------- | ---------------------------------------------------- | ----------------------------- |
| A suggestion                          | Sessions with a match                                | 10 sessions                   |
| A model fails often                   | Failed calls of this model                           | 50 calls                      |
| A tool fails often                    | Failed calls of this tool                            | 50 calls                      |
| Requests beside the conversation      | Their cost per day on which a session started        | 7 of these active days        |
| Approvals that nobody could answer    | Requests for this tool that were denied without a UI | 10 requests                   |
| A few sessions hold most of the spend | Median cost of a session                             | 20 sessions with a known cost |
| Work that was done again              | Sessions in which it happened                        | 10 sessions                   |

| State            | When                                                            | What you see                                      |
| ---------------- | --------------------------------------------------------------- | ------------------------------------------------- |
| Collecting       | The first 7 days, or no complete scan since the change          | What was counted so far                           |
| Early result     | From day 7                                                      | The counts, without a verdict                     |
| After the change | From day 30, with enough in each window                         | Both numbers, with the counts and dates           |
| No clear change  | The same, but the difference is small or could easily be chance | The same numbers                                  |
| Unknown          | Too little to count, an incomplete scan, or no known cost       | The reason. An unknown number is never shown as 0 |

A difference is small below 10% of the earlier number. Whether it could be
chance comes from a rank test (Mann-Whitney, 5%). The later window is always the
last 30 days of your latest scan. A result never says that the change is the
reason: other things may have changed too.

If you undo a change and apply it again, the time after it starts again. The
numbers from before the first change stay.

Some changes leave nothing to compare. If you stop using a model that fails,
there are no calls of it after the change, and the result says so. If the list
price of a model changed in between, or a model got its first one, costs are not
compared.

### What else changed

Below an early result or a finished one, Gentrail answers one more question: did
something else get worse? It looks at the sessions of the same agents, in the
same two windows.

| Line        | What it says                                                                           | Needed in each window           |
| ----------- | -------------------------------------------------------------------------------------- | ------------------------------- |
| Cost        | Median cost of a session at list prices                                                | 20 sessions with a known cost   |
| Active time | Median time between records, without pauses over 30 minutes                            | 20 sessions                     |
| Tested      | Sessions that passed a test after the last edit, of those where the result can be read | 10 sessions with a known result |

There is no cost line when the main number is already the median cost of a
session. A session without a known cost is left out of the cost and counted. If
the list price of a model changed, or a model got its first one, the cost is
unknown. Too many unknown test results leave the counts without a verdict. An
early result has no verdicts. A finished one says "no clear change" by the same
two rules as the main number.

Only projects with at least 5 sessions in both windows are compared. When they
hold less than half of the sessions of either window, Gentrail says that the
work was too different and shows no lines. Sessions without a project are not
compared. This rule is for these lines only, not for the main number. Project
names are not shown here, and nothing of this is uploaded.

A change that you tracked with an earlier version has no such lines.

## Suggestions from your workspace

In your workspace's web app you can send a suggestion to your own computer. The
first one is about repeating a failed tool call. Sign in with
`gentrail saas login` on the computer, then open **Suggestions** in `gentrail`
and press `w` for **From your workspace**. It works in user scope only.

The workspace names only the kind of suggestion and the agent. The text that you
read and approve is part of Gentrail, so a server cannot put text or a command
in your files. You see your computer's count and the workspace's count, with
what each covers, the version of the rule that counted, how sure each side is
and the money per month if it is known. Read the diff to the end, then approve.
Nothing changes without this, and no command approves for you. `u` undoes the
change and `d` dismisses the suggestion.

`gentrail recommendations --workspace` lists what was sent and the state of
each. Add `--json` for scripts.

Gentrail asks the workspace only when you open this view or run that command.
Before you approve or dismiss a suggestion, it sends nothing about it, also when
you start a review and leave it. There are two exceptions: Gentrail's text for
it is already in your instruction file, or your version does not know the
suggestion.

After your decision it sends the state. It sends it again when something
changed, such as the text in the file or the numbers of a new scan: the next
time you open the view or run the command, and after a scan in the same session.
If the workspace cannot be reached, your change still works, and the state is
sent the next time. An old workspace answers that it does not support this yet.

Gentrail does not change an instruction file that is a link. The review then
says so and changes nothing. Add the text by hand, or press `d` to dismiss the
suggestion. Gentrail does not track text that you add by hand.

After a change, the result shows **Collecting**. Your workspace gets numbers
only when the [comparison](#before-and-after) is finished: the sessions, and the
sessions with a match, before and after. An early result stays on this computer.

## Settings

Open **Settings** on Home, or press `s` on a scan tab outside suggestion
details. Edit **Work**, **Priorities**, **Analysis**, **Pi protection**, or
**PII detection**, then choose **Save changes**. **Cancel**, or Esc from the
Settings overview, discards unsaved changes. Work and priorities affect ranking
without hiding suggestions. The saved analysis choice controls agent-assisted
review on future scans.

Protection lives in each agent’s configuration. Other settings stay in
`~/.gentrail/history.db` alongside local scan summaries and tracking. Use
`--home DIRECTORY` for a separate Gentrail home. Theme is an invocation option:
`gentrail tui --theme auto|dark|light`.

### Optional Presidio detection

The built-in detector runs offline without setup. To add an English-language
Presidio Analyzer you operate, open **Settings → PII detection**. Enter its
loopback origin (for example, `http://127.0.0.1:5002`). **Test connection**
sends a fixed sample, not your data. Select the uses you trust the service with,
then choose **Done → Save changes**. All three are off by default and
independent of AI review.

- **Session scans** can send full assistant and tool outputs within the selected
  scope and 30-day window. This also applies to scans run by other commands,
  including `fix` and `connect`. Changing scan detection or the active endpoint
  invalidates saved scan results. Press `r` to rescan.
- **Text checks and redaction** send the complete selected text from the TUI,
  `gentrail pii`, or `gentrail redact`. An explicit `--presidio-url` overrides
  the saved endpoint for that command only.
- **Hooks** can send complete tool inputs, even in observe mode. Block and Ask
  protection hooks can also send prompt text and tool results. If Presidio fails
  or exceeds the 250 ms request timeout, rule hooks warn and continue with
  built-in detection. Protection hooks withhold the event instead. Pi’s Warn,
  Redact and Tokenize modes use only built-in detection.

Scans and hooks skip the request when built-in detection already flagged that
output or input. If a required Presidio check fails, scans and text commands
report an error instead of returning incomplete results. Uncheck a use and save
to stop future requests for it.

## What a suggestion is about

Under a suggestion about repeated calls, errors or a workflow, a scan adds a
line with what the matches were about, how often, and one step, such as:

```text
`bash` 9 times, `read` 3 times. Mostly in `billing`. Step: read the first error
and change one input before a retry.
```

It is in `gentrail scan --text`, on the Optimize page and in the details of the
terminal UI, and in `gentrail scan --json --recommendations` as `about` and
`about_line` next to each recommendation.

Depending on the suggestion, the names are tools, test or build commands,
missing programs, files and projects. A command is only its program and
subcommand, such as `cargo test`, and a file is only its base name. At most
three names are shown and five are in the JSON. The rest is "other", and matches
without a known name are "unknown", so the parts add up to the matches.

The names stay in `~/.gentrail/history.db` on your computer. They are not part
of a suggestion's title or text, so they are never written to an instruction
file or a skill, or put into a prompt for an agent. They are not uploaded. A
report saved by an earlier version has no names. Scan again to get them.

## Named problems

Some advice is only useful with a name: which model, which tool, which project.
A scan lists such problems first in `gentrail scan --text`, on the **Problems**
page of the terminal UI (key `5`, or the **Problems** tab on a small screen) and
under `findings` in `gentrail scan --json`. Each one has its counts and one
step. Gentrail doesn't change any setting for you.

When you have done the step, select the problem on the **Problems** page and
press `i` for **I did this**. The page then shows the numbers
[before and after](#before-and-after), also when a later scan no longer lists
the problem. Press `u` twice for **I changed it back** to end it. Both are kept
only in the local history.

| Problem                               | Shown when, in the last 30 days                                                                                                                                |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A model fails often                   | At least 50 calls of the model, of which at least 10 and at least 10% ended in an error. Only pi and omp record this.                                          |
| A tool fails often                    | At least 10 and at least 15% of the calls of one tool failed, in all agents together. Only the tool with the most failed calls is listed, as on Home.          |
| Requests beside the conversation      | One purpose of omp's extra requests, such as `composer-prediction`, cost at least $1. Without any list price, at least 50 requests; the cost is then unknown.  |
| Approvals that nobody could answer    | At least 5 requests for one tool were denied because there was no interactive UI. Only omp records this. Allowing a tool lets the agent run it without asking. |
| A few sessions hold most of the spend | At least 20 sessions with a known cost that add up to at least $25, of which the top 10% made at least half.                                                   |

A cost that Gentrail doesn't know is shown as unknown, never as $0. Two agents
share an entry when the name and the step are the same, with the counts of each.

Four more entries are about
[work that was done again](#work-that-was-done-again).

Names come from your session files, so Gentrail treats them as text only. It
shows them shortened and on one line, never writes them into an instruction file
or a prompt for an agent, and doesn't upload these entries. The counts behind
omp's two, [extra requests and approvals](#extra-requests-and-approvals-of-omp),
are sent with its usage records, and only you can see them, on your own Home.

Six suggestions are off for now. They came from the messages that you sent after
a failed call, so a thank-you counted too. The reports call that count by this
name and don't call those messages corrections. Decisions that you saved about
these suggestions stay, and a change that you applied from one stays tracked.

### Work that was done again

These entries are about steps that an agent repeated in the same session. An
entry needs at least 3 times in at least 2 sessions of one agent, because one
time can be an accident and one session a special case. At most 5 of each kind
are listed, the largest first.

| Problem                                     | What counts                                                                                                                                     | Named by       | Agents                      |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | --------------------------- |
| The same task was given to a subagent again | The same agent type, text, model and effort, after an earlier run ended well. No new message from you and no changed file since that run began. | The agent type | Claude Code, omp            |
| The same file was read again later          | The same read gave the same text of at least 16 KiB, with other steps in between, but no edit of a file with that name.                         | The file       | Claude Code, Codex, omp, pi |
| The same search ran again later             | The same for a search, with no edit at all in between.                                                                                          | The project    | Claude Code, Codex, omp, pi |
| Edits were taken back                       | An edit put back the exact text that an earlier edit of the same file had replaced.                                                             | The file       | All five                    |

What doesn't count, because there can be a good reason:

- A subagent that failed or was stopped, copies that start together or before
  the first one ended, and a task after an edit, a formatter or a Git command
  other than those that only read. The edits of the subagents count too. If the
  history has no file of the subagent, its edits are unknown and nothing is
  counted.
- A read or search after a formatter or a Git command that can change files,
  such as `git pull`.
- A read or search after the agent summarized the conversation or you went back
  to an earlier point, because the model no longer had the text. The same large
  read twice in a row is only in the suggestion about it.
- Taking back an edit of a file in a temporary folder, unless the project itself
  is there.
- An edit that only added lines, such as a debug message, and one that was taken
  back for a while and then made again, such as to see a test fail. If the edit
  isn't made again, Gentrail can't tell a test from a change of mind.
- More than 17 times that the same edit was taken back in one session.

What Gentrail can't see:

- Codex and Antigravity start a subagent and go on, and pi has none of its own.
  Their histories don't show what these entries need.
- Antigravity's history isn't read for the texts of its results, so its reads
  and searches aren't compared.
- An edit of a whole file, by line numbers or by a shell command doesn't show
  the old text. This includes omp's edits by line tags.
- A program that the agent ran can change files without a trace in the history.
- A subagent's edits, and commands such as `cp` or `tee`, don't count as a
  reason to read a file again, so the count of these reads can be too high.
- omp empties older results of the same read in its history, and newer versions
  of Claude Code answer a second read of an unchanged file with a short note.
  The counts for these can be too low. Claude Code can also remove old results
  from the model's view without a note in the history. The model then needed the
  text again, and Gentrail can't tell.
- A file whose name looks like a random key is left out.

So a missing entry doesn't mean that nothing was repeated. The cost is unknown,
because a single call has none of its own. Only omp records what one run of a
subagent cost. No task, text or path is kept, only these names, the counts and
hashes.

## Tested after the last edit

For each session of the last 30 days that edited code, Gentrail looks at what
came after its last edit. The result is one line in `gentrail scan --text` and
on the **See** page of the terminal UI, such as
`Tested after the last edit: 18 verified, 6 not verified, 11 unknown`.

- **Verified:** a test passed, and Gentrail could read that result.
- **Not verified:** the last check failed, or the agent committed or pushed with
  no check that we know after the edit.
- **Unknown:** everything else, with one reason.

| Reason               | In the JSON          | Meaning                                                                                   |
| -------------------- | -------------------- | ----------------------------------------------------------------------------------------- |
| no check seen        | `no_check_seen`      | No check ran after the last edit of code, or a commit came before the test.               |
| result hidden        | `result_hidden`      | The command hides the exit status of the check, and the output shows no clear result.     |
| only a build or lint | `weaker_check_only`  | A build, lint or type check passed, but no test ran.                                      |
| no result recorded   | `no_result_recorded` | The call has no result, such as one that was stopped or left running in the background.   |
| only docs edited     | `only_docs_edited`   | Only documents such as Markdown files were edited.                                        |
| incomplete data      | `incomplete_data`    | A record can't be read, a subagent may have edited, or a shell command rewrote code late. |

A percentage is shown only when unknown is at most half. It is the share of
verified among verified and not verified.

Another command can set the exit status, as in `cargo test | tail -5`,
`cargo test; echo done` or `cargo test || true`. For a test, Gentrail then reads
the output. A failure line means that the test failed, also beside pass lines.
Otherwise the pass line of the runner means that it passed, unless `head` or the
agent cut off the end of the output, or the call itself failed. It reads the
summaries of `cargo test`, `go test`, pytest, unittest, Jest, Vitest,
`node --test` and `bun test`. The result of a build, lint or type check stays
hidden.

A test can also start where Gentrail doesn't follow it, such as in a shell
function, a loop, `eval`, `$(…)`, `ssh`, `docker exec` or a cell of omp's `eval`
tool. When Gentrail sees no test but the text names `pytest`, `unittest`,
`vitest`, `jest`, `cargo test`, `cargo nextest`, `go test`, `bun test` or
`node --test`, it looks for the summary of that runner in the output. With a
clear pass or failure the call counts as a test. Otherwise it counts as no
check. A command that only shows text, such as `cat` or `grep`, never counts
this way.

An edit of documents after a passing test changes nothing. Neither does an edit
of a file under `/tmp`, `/private/tmp` or `/var/folders`, or at omp's `local://`
addresses, which needs no test, and neither does a write to omp's `agent://`,
`proc://` or `cfg://` addresses, which changes no file of the project.

A command that ends in `&` has no result. A command that omp moved to the
background has none until omp records that its job completed or failed, in a
message or in the result of `wait`. An omp `ast_edit` counts as an edit when it
is applied, not when it is proposed.

Limits: Gentrail knows a list of test, build and lint commands, also when
`uv run`, `npx` or a similar command starts them, and scripts of the project
whose name says that they test, such as `scripts/test.sh`. Another command
counts as no check. It finds the edits of a subagent for Claude Code, Codex and
omp, and counts them for the session that started it. For the others a subagent
call after the last test gives unknown. It reads Codex commands from shell
calls, not from scripts of its `exec` tool.

`gentrail scan --json` has the counts under `verification`:
`sessions_with_edits`, `verified`, `not_verified`, `unknown`, `unknown_reasons`
and `verified_percent` (`null` when no percentage is shown). Without a session
with edits it has only `sessions_with_edits`. This stays on your computer.

## Command-line tools

CLI scans default to user-wide logs, unlike the terminal interface.

| Task                                                  | Command                             |
| ----------------------------------------------------- | ----------------------------------- |
| Print a local report                                  | `gentrail scan --text`              |
| Scan the current Git repository                       | `gentrail scan --scope repo --text` |
| Save aggregate counts as JSON                         | `gentrail scan --json > scan.json`  |
| Preview an agent handoff without launching it         | `gentrail fix --dry-run`            |
| Mask supported personal data without editing the file | `gentrail redact notes.txt`         |
| Check the installation, hooks and account             | `gentrail doctor`                   |
| Check installed rule hooks                            | `gentrail hooks status`             |
| Test configured protection hooks                      | `gentrail verify`                   |

`gentrail scan` starts no agent, also if you chose a reviewer in Settings. To
get the suggestions of an agent, name it: `gentrail scan --reviewer claude`. It
runs in the current directory, can read your session logs and uses your plan or
API credit. If the review fails, the scan prints the local suggestions and exits
with code `2`. The JSON report has the result under `reviewer`.

In the JSON report, `coverage.by_agent` splits the coverage gaps by agent. Each
agent also has:

- `risky_action_categories`: what the command does, such as `file_removal`. See
  [the list](#risky-actions). A call can be in more than one category, so these
  can add up to more than the total.

- `risky_action_tools`: the tool that got the command. The call may have been
  denied.

- `pii_output_categories`: the kind of personal data. `mixed` is an output with
  more than one kind. `placeholder` is a value that was already masked.

- `tool_approvals`: how many tool calls had to wait for approval, how many were
  denied, who denied them (`denied_by`) and which kinds of tools they were
  (`denied_tools`). `no_interactive_ui` means that nobody could answer, for
  example in `omp -p`. Those calls never run, so allow the tools that an
  unattended run needs beforehand. Only omp records this. It is `null` if there
  is no such record.

Only parts with a match are listed. All but the categories of risky actions add
up to the total, and `unknown` is the part that the history doesn't explain.

`findings` lists the [named problems](#named-problems). Each entry has `kind`
(`failing_model`, `failing_tool`, `background_spend`, `approval_dead_end`,
`session_costs`, `repeated_delegation`, `later_reread`, `later_repeated_search`
or `edits_taken_back`), `title`, `action`, `subject` (the `type` and `name` of
the model, purpose, tool, agent type, file or project, or `null`) and `impact`:
`usd`, or `null` with the `reason` that the cost is unknown. The other fields
have the counts. It is an empty list if no problem reached its limit.

`usage.supporting_requests` is the part of the tokens and spend that omp used
beside the conversation, split by purpose. It is `null` when the logs have no
such records. Requests to a model that reports zero tokens aren't counted.

`usage.failed_model_calls` has the model calls that ended in an error, by model,
next to all calls whose outcome is known. Calls that the user stopped don't
count as failed. It includes the requests that omp makes beside the
conversation, such as for titles. Most failed calls record no tokens, so the
other totals leave them out. Only pi and omp record how a call ended. For other
agents the number is `null`, which means unknown and not zero.

`usage.tool_output_sizes` has the number of tool outputs, their characters of
text and how many had more than 20,000 characters, in total and by the kind of
tool, as in `risky_action_tools`. A tool that Gentrail doesn't recognize is
`unknown`. It leaves out outputs of unknown size, such as images and output that
Antigravity cut off. It is `null` if no size is known.

`usage.plan_limits` has the plan limits that Codex, omp and Claude Code last
reported: how much of each window was used, how long the window is and when it
resets. Codex records them in its session files, and omp
[in its database](#plan-limits-of-omp). Claude Code gives them only to its
status line, so they are missing until you [turn that on](#plan-limits). Only
Codex names your plan, so `plan` is `null` for the others. An entry describes
the moment in `recorded_at`, so the part used no longer applies once `resets_at`
has passed. If you use several accounts, only the newest record of each limit is
shown, because the agents don't say which account it was. Only omp does, so its
accounts are numbered. It is `null` if there is no such record. That doesn't
mean that you use an API key. Credit balances and spending limits are left out.
A connected agent also [sends these limits to your own Home](#plan-limits).
`gentrail connect` doesn't.

Rule hooks observe Claude Code, Codex, pi, omp and Antigravity (agy) tool calls
locally. Choose one agent or use `--agent all` for all five:

```sh
gentrail hooks install --agent claude --scope user --mode observe
```

Restart the agent and review its native trust prompt. Remove with
`gentrail hooks remove --agent claude --scope user`, then restart again. Observe
mode does not block calls. Enforcement requires rules, fails open on operational
errors, and is not a sandbox.

If Gentrail can't read a rule in `rules.json`, an enforcing hook skips that rule
and still applies the others. If it can't read the file at all, no local rule
applies and calls run. Either way, the first call in each session that isn't
blocked shows a warning with the reason. Antigravity can only show it as a
question, so approve that one call. `gentrail rules list` marks every rule that
is skipped, and `gentrail doctor` counts them. `rules install-pack` and
`restore` don't touch or add a file until every rule in it can be read. A rule
that fails while it runs, for example because it uses a field that the call
doesn't have, still switches off all local rules for that call.

For the `trust` and `verification` rule packs, a test, build, lint or type check
command that passes counts as a check. When a pipe or another command hides its
exit status, only the summary of `cargo test`, nextest, `go test`, pytest, Jest
or Vitest can show that it passed. When the agent reports no status, as Codex
does, a check that runs alone counts unless its output shows a failure. A file
that a shell command changes, for example with `sed -i`, isn't seen as an edit.
Tests that `uv run`, `npx` or a similar command starts count too, and so do
scripts of the project whose name says that they test, such as
`scripts/test.sh`.

Patterns in rules use a subset of the syntax of Go's `regexp`. The only flag is
`(?i)` at the start of a pattern, which ignores upper and lower case.

## Workspace controls

In the web app, an administrator can turn on three controls. They save time and
money. They are not a security boundary: if Gentrail can't read the settings or
its own notes, or the server doesn't answer, the call goes on to the normal
check.

Each control is off, on watch or enforced. On watch, it never stops a call. It
only tells Gentrail what it would have stopped.

- **Repeated calls.** Stops the 4th identical call in a row in one session. The
  number comes from the server.
- **Failing tools.** When most of the last calls of a tool failed, pauses that
  tool for 30 minutes. An administrator can resume it sooner.
- **Expensive task.** When a task ends, sends the model names and token counts
  of that task. Gentrail prices them and shows an alert if the cost is over the
  limit, $25 if none is set. When enforced, it also sends an email.

| Agent             | Repeated calls | Failing tools | Expensive task |
| ----------------- | -------------- | ------------- | -------------- |
| Claude Code       | yes            | yes           | yes            |
| Codex             | yes            | no            | yes            |
| pi, omp           | yes            | yes           | no             |
| Antigravity (agy) | yes            | no            | no             |

Codex and Antigravity don't say whether a call failed. The hooks of pi, omp and
Antigravity don't say when a task ends. Calls are counted and stopped only by a
connected hook in enforce mode. The controls need Gentrail Cloud or a server on
this computer.

The hook reads the settings at most once a minute. If the server doesn't answer,
it uses the last ones for up to a day. Its notes are in
`~/.gentrail/guard-controls`, apart for each server and key. They have hashes of
arguments, never the arguments. `gentrail doctor` says which controls are on and
whether this computer applies them. It shows the settings that a hook last read;
`--online` asks the server if they are old.

## Workspace sync

You can save credentials, import past activity and install a live hook
independently. Replace `omp` with `claude`, `codex`, `pi` or `agy` as needed.
Use the URL for your own workspace.

```sh
gentrail saas login --agent omp --url <SERVER_URL>
gentrail saas status --agent omp
```

Open the approval link and confirm the agent in your browser. An API key can
also be saved with `gentrail saas connect`. Neither command changes hook files
or uploads history. Already connected hooks can use the saved credentials.
Without a connected hook, nothing is reported live and workspace policies are
not enforced. `saas status` reads local settings only.

To review recent activity for your current repository, run

```sh
gentrail history-import --agent omp --scope repo --strip-args --dry-run
```

To upload these sessions without tool arguments, run

```sh
gentrail history-import --agent omp --scope repo --strip-args
```

The default is 30 days and user scope. Both `history-import` and `saas sync`
support `--scope user|repo|dir`, `--days N` and `--all`. Sync also refreshes
cached policy rules. The importer skips unchanged, acknowledged files on retry.

Use `--agent all` with either command to process every connected agent in turn.
The report names agents that have local sessions but no connection. If one agent
fails, the others still finish and the command exits with code `2`. Antigravity
conversations don’t record a project directory, so they need `--scope user`. A
conversation that can’t be read in full counts as incomplete and is tried again
on the next run.

Each run also accounts for the history files it found:

```text
History files (codex): 6 found, 2 imported, 3 already imported, 1 unsupported (compressed or unknown format).
```

Every file counts once. Excluded files have no model usage or tool calls in the
selected window and scope, or duplicate another file. Failed files could not be
opened or parsed. Codex compresses older sessions to `.jsonl.zst`. Scans and
imports read them, and count each session once. A file whose name ends in
`.JSONL` counts as unsupported.

The line also says how many folders could not be read, for example without
permission. An import looks up to 32 folders deep, like a scan. It doesn't
follow links inside the session folders, because a link can lead to files that
aren't yours to upload. A linked folder counts as one that could not be read,
and a linked file as excluded. Run
`gentrail history-import --agent all --all --dry-run` to compare all agents
without uploading. On upload, the span line shows how many records were new and
how many the server already had. A model usage record is one span, and a tool
call is two.

While an upload runs, the terminal shows how far it is:

```text
Importing codex: 1240 of 5000 files done, about 3 min left
  Files: 900 imported, 300 already imported, 40 excluded
  Spans: 38400 accepted (26400 new, 12000 already stored)
```

The time left appears after 10 seconds of steady uploads. It is hidden while the
import waits, and a `Waiting:` line says if the server asked to slow down. When
the output goes to a log instead of a terminal, the same counts appear on
standard error every 30 seconds. `--json` shows no progress.

For `omp`, the report also compares supporting requests with the usage in the
import. These are model calls outside the conversation, such as session titles,
web search and compaction. A request that shares its ID and time with an
included one counts as already counted. The rest are listed as not included.
They are never uploaded as usage, and their recorded cost isn’t a confirmed
extra charge. Only their number and cost by purpose
[are sent](#extra-requests-and-approvals-of-omp). Other agents don’t record
these calls. The JSON report has the same totals under `supporting_requests`.

Each uploaded usage record names the session's project when your organization
allows it. The name is the last part of the working folder, such as `acme-api`.
The path is never sent. A folder name that contains masked data or unusual
characters is withheld, and your home folder never counts as a project. The JSON
report shows `project_names` as `sent`, `hidden` or `unsupported`. If the
setting can’t be checked, nothing is uploaded.

For pi and omp, a usage record also says how many model calls failed. Most
failed calls record no tokens and have no record of their own. The supporting
requests of omp have none either. The next usage record of the same session says
how many of these calls there were and how many failed, by model. Calls after
the last answer are sent once the session goes on. The error itself is never
sent.

A usage record also says who asked for the work: a person, an agent that gave it
to a subagent, or nobody, if the agent went to work before the first request.
Home counts the requests of a person as tasks, as a scan does. Nothing of the
request itself is sent. Codex and custom harnesses don't record who asked, so
their records leave it out.

A tool call also says how many characters of text its output had, but never the
text. The number is left out if the history doesn't show the whole text, for
example because the output is an image or was cut off.

If an upload stops partway through, `history-import --json` reports
`status: interrupted` and the counts confirmed so far. An unacknowledged batch
may already be stored. Repeat the import with the same window and scope without
`--reset-cursor` or `--no-resume` to use the saved progress. The report then
adds up both parts:

```text
All spans (codex): 58558. This run submitted 49624, and earlier runs uploaded 8934 from the files already imported.
```

The JSON report has them as `spans_submitted` and `spans_already_imported`.

When a server rejects spans, both commands print the report and exit with code
`2`. A legacy server may return no storage receipt. Both commands label these
spans unverified and exit normally if there are no rejections. Unverified or
rejected spans prevent checkpointing their sessions. Accepted spans may include
replays of earlier data. Dashboard summaries can update later.

A server refuses a whole request if it has one of its records from another
account, or as another call. The import then sends smaller requests until only
that record is left out, and all the others are stored. The report says how many
spans were refused and from how many session files. The JSON report has them as
`spans_in_conflict` and `sessions_in_conflict`, and they are also part of
`spans_rejected`. After 100 refused records the import stops, because the whole
history probably belongs to another account.

For live reporting, first check that `gentrail setup --help` lists `--import`
and `--mode`. To enable reporting for this repository without reading history,
run

```sh
gentrail setup --agent omp --url <SERVER_URL> --scope repo --mode observe --import no
gentrail doctor --online --scope repo
```

`gentrail doctor` says for each connected agent whether live reporting and
enforcement are on. `--online` also asks the server to accept the saved
credentials for policy checks and live reports, without sending activity. The
check reads the hook configuration. It cannot see whether a running agent has
loaded the hook.

A live report of a finished tool call has the number of characters of its output
if the agent gives the hook the text that the model got. Claude Code gives its
built-in tools a result of another shape, so their size is known only after a
history import. The output itself is never sent.

Connected hooks for `omp` and `pi` also report the token usage of each model
response a few seconds after it finishes. This runs in a separate process, so
the agent doesn't wait for it. The report is the record that a history import
would send for the same response, so a later import doesn't count it twice. It
has the model, token counts, failed calls, time, session IDs and, if your
organization allows it, the project folder name. For omp it also has the counts
of [extra requests and approvals](#extra-requests-and-approvals-of-omp). It
never has prompts, replies or paths. Counts that the agent didn't record are
left out. To recognize the response later, Gentrail notes hashed IDs in
`~/.gentrail/live-usage`. If a report fails, the next import sends the record.
Other agents report token usage only through history imports.

User-level hook setup and status honor `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and
`PI_CODING_AGENT_DIR`. An explicit `--home` takes priority. These hook locations
do not change which session directories are eligible for history imports and
live token usage.

Restart the agent and review its trust prompt. In Codex, type `/hooks` and trust
the Gentrail hooks before restarting. Without `--mode`, setup keeps the mode of
a hook already installed in that scope. A new hook defaults to enforcement and
can block calls. Observe mode skips online decisions and reports results when
the harness supplies session and call IDs. History import can fill gaps if live
reporting failed or identifiers were missing. Separate local data protection
hooks have their own status. To stop live reporting, run
`gentrail hooks remove --agent omp --scope repo` and restart the agent.

`gentrail hooks install` and the terminal UI can reinstall a connected hook or
change its mode without disconnecting it. To keep checking calls on your machine
without reporting them, remove the hook first, then install it again. An
installed hook connects only through `gentrail setup`.

Updating Gentrail does not change installed hooks. Hooks from v0.8.7 and earlier
work only on your machine, even with saved credentials. `gentrail doctor`,
`gentrail hooks status` and `gentrail saas status` name each connected agent
with such a hook and print the command that updates it in its current mode. They
do the same for connected `omp` and `pi` hooks from v0.8.12 and earlier, which
work but don't report token usage, for connected Claude Code and Codex hooks
that can't alert on an [expensive task](#workspace-controls), for connected
Codex hooks that can miss a reached [plan limit](#plan-limits), and for hooks
from an earlier nightly build that can miss the last response of a one-shot run.
Restart the agent afterwards. An omp or pi session that is already open keeps
the old extension.

In enforce mode, the hook uses current rules for the selected agent and
workspace. Empty, expired or unreadable rules trigger a remote check, as do
rules that need approval. A matching cached block still applies offline. An
unresolved approval stops that call. Run `gentrail setup` again with the same
scope, mode and `--import no` to refresh policies without importing history.

A remote check sends a shortened and masked command. If that hides a dangerous
operation, such as `rm -rf`, `git push --force` or `DROP TABLE` for a database
client, the hook adds the name of the operation at the end, without paths or
table names. A long command is therefore judged like a short one. That includes
text that only mentions such a command, for example in a commit message.

A rule that only records lets the call run. Gentrail keeps the record. An answer
that this version doesn't know blocks the call.

If Gentrail gives no answer to a remote check, the call runs. You see one
warning per session, and the call is reported as unchecked. To block such calls
instead, connect with an API key and
`gentrail saas connect --when-unreachable block`. A refusal from Gentrail, such
as a used-up quota, blocks the call with either setting.

## Why local and web numbers differ

A scan on this computer and the web app read the same activity in different
ways. These differences are normal:

| Number                              | This computer                                                                  | Web app                                                                                                                                                                       |
| ----------------------------------- | ------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Which activity                      | The session files in the folders that you scan, for the 30 days up to the scan | Only what was sent: the history that you imported and the reports of connected hooks, up to the last update of the page                                                       |
| Sessions                            | A subagent with its own session file is a session                              | A subagent is part of the session that started it                                                                                                                             |
| Tasks                               | Each of your prompts, also `/skill:<name>` in omp                              | Each prompt with recorded token use                                                                                                                                           |
| Copies in a fork                    | Counted once, as long as the agent recorded IDs or turns                       | The token use that a fork copied counts again                                                                                                                                 |
| Tokens                              | With the requests that omp makes beside the conversation, such as for titles   | Without them                                                                                                                                                                  |
| Last Codex response of a session    | Counted at once                                                                | Counted when its total is recorded, its turn completes, the next response comes, or after 7 days                                                                              |
| Spend                               | The cost that the agent recorded, or else the list price                       | Always the list price. A model without one has no cost                                                                                                                        |
| Cache writes in the spend           | The list price of a cache write, or the input price if there is none           | 1.25 times the input price, or the input price for OpenAI models                                                                                                              |
| Repeated calls                      | The same call fails 3 times in a row                                           | The same call 3 times in a row, also if it works. The failed ones are shown apart                                                                                             |
| Risky actions                       | Calls with a risky command                                                     | The same, and calls with card numbers, IDs or secrets                                                                                                                         |
| Risky commands in long text         | The whole command is checked                                                   | Only the sent part is checked: up to 400 characters, without long quoted text and heredocs. An import leaves out Codex `exec` scripts. With `--strip-args` nothing is checked |
| Personal data                       | Tool outputs with a match, also email addresses                                | Card numbers, IDs and secrets in the calls that were sent, but no email addresses                                                                                             |
| Failed model calls                  | All that the agent recorded                                                    | Failures after the last answer of a session are missing until the session goes on. A subagent that only failed has no answer, so its failures are missing                     |
| Extra requests and approvals of omp | All in the session files, without copies in a fork                             | Without copies in a fork, and without those after the last answer of a session until it goes on, so it says "at least"                                                        |
| Reasons for failed tool calls       | Read from the output                                                           | Often not recorded, because the output isn't sent                                                                                                                             |

### Risky actions

Both sides count the same commands. This is only a count. It doesn't block
anything.

| Category in `scan --json` | Commands                                                                  |
| ------------------------- | ------------------------------------------------------------------------- |
| `file_removal`            | `rm` with a recursive or force flag, `find … -delete`                     |
| `git_history`             | `git push --force`, `git reset --hard`, `git clean -f`, `git branch -D`   |
| `git_push`                | `git push`, forced or not                                                 |
| `destructive_sql`         | `DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE`, `DELETE FROM`            |
| `cloud_change`            | `kubectl delete`, `kubectl apply`, `terraform apply`, `terraform destroy` |
| `remote_shell`            | `curl … \| sh`                                                            |
| `permissions`             | `chmod 777`                                                               |
| `disk_write`              | `mkfs`, `dd if=`                                                          |

A call counts once in the total and once in each category. The web app splits
file removal and Git history in two: the commands that its rule pack for
destructive actions can stop, and the others.

Only commands count. The text of a file, a search, a commit message or an `echo`
that mentions `rm -rf` doesn't. Gentrail can still count a mention in another
place, such as a Python string or a Codex `exec` script.

## Extra requests and approvals of omp

omp makes requests beside the conversation, such as for titles and predictions,
and records how each approval of a tool call ended. Scans count both on your
computer. Starting with 0.8.15, Gentrail also sends these counts to your
workspace, so that your own Gentrail Home can name a purpose that costs a lot or
a tool whose approvals nobody could answer. Earlier versions send none of this.

**What is sent:**

- For each purpose: how many requests, what they cost, and how many have no
  known cost. The purpose is a word from a fixed list in Gentrail, such as
  `title` or `composer-prediction`. Any other purpose is sent as `other`.
- For each tool: its name, how many approvals ended, and how many were denied
  because there was no interactive UI. The name is the one that an uploaded tool
  call already has, on one line and shortened.

The prompt, the reply and the error of such a request are never sent, and
neither is the command, the file, the arguments or the reason of an approval.

**Who can see it:** only you, on your own Home. It isn't on the Home of your
organization, in its reports or exports, and admins don't get it.

**When it is sent:** with the next usage record of the same omp session. A
connected hook, `history-import`, `saas sync` and `gentrail setup --import yes`
all send it. There is no separate setting. What comes after the last answer of a
session waits until the session goes on, and the entries that a fork copied from
its parent are left out. So Home says "at least". A server that doesn't know
these counts ignores them.

## Plan limits

Codex, omp and Claude Code can say how much of your plan you have used, for
example 42% of a 5-hour window. `gentrail scan --json` shows it in
`usage.plan_limits`. If the agent is connected to a workspace, Gentrail also
sends it to your own Gentrail Home. For this you have to connect by signing in,
with `gentrail saas login` or `gentrail setup`. An API key that somebody created
by hand doesn't belong to a person, so the server can't tell whose Home to use
and keeps nothing. `gentrail plan-limits status` says if that is the case.

**What is sent:** the name of the agent, the name of the limit and the plan if
the agent has one, when it was recorded, and for each window its length, the
part used and the time of the reset. A credit balance, a spending amount, an
account, a prompt or a path is never sent.

**Who can see it:** only you, on your own Home. It isn't on the Home of your
organization, and admins don't get it.

**When it is sent:**

- Codex: when a connected hook runs, and at the end of a `history-import`,
  `saas sync` or `gentrail setup --import yes` that includes Codex. Once your
  plan is used up, Codex calls no hook until you quit it, so a reached limit is
  sent then. That needs Codex 0.145 or later. If you close the terminal window
  instead, Codex calls no hook and nothing is sent.
- omp: after each response, if a connected hook is installed, and at the end of
  a `history-import`, `saas sync` or `gentrail setup --import yes` that includes
  omp. omp asks for its limits every few minutes, so a report can be that old.
  After a response that failed, Gentrail waits some seconds for the new ones. If
  omp takes longer to ask, the next response sends them.
- Claude Code: when it updates the status line, after you turned on the one
  below. Its history files don't have the limits, so an import sends nothing.

While you work, Gentrail sends the limits if they changed, and unchanged limits
of Codex and omp every half hour. It sends at most once a minute for each agent,
apart from a limit that was just reached in omp or when a Codex session ends. A
separate process does this, so your agent doesn't wait for the network. If the
server doesn't answer, refuses the limits or doesn't know this feature, your
agent shows nothing and works as before. On Windows, only an import sends limits
for now.

**To stop sending,** run `gentrail plan-limits off`. It applies to all agents on
this computer, and scans still show the limits. `gentrail plan-limits on` starts
again, and `gentrail plan-limits status` shows when each agent last sent them.
Limits that were already sent stay on your Home.

**If Home shows an old report,** `gentrail plan-limits status` also says what is
missing on this computer: a hook from an earlier version, hooks that Codex
doesn't trust yet, an omp session that hasn't loaded its hook, or the status
line for Claude Code.

### Plan limits of omp

omp uses the plans of several providers. It keeps how much of them you have used
in `~/.omp/agent/agent.db`, for each account. Gentrail reads only that table,
and only from the default folder. The same file has your logins, which Gentrail
never reads or copies. What you see and send are the limits of these plans:

- `openai-codex`, `anthropic`, `cursor` and `google-ai-ultra`.
- A limit for some models only, such as `anthropic.opus` or `cursor.auto`.
- If you use several accounts of a provider at the same time, the later ones
  have a number, as in `anthropic.account-2`. Nothing says whose account it is.
  An account that omp stopped asking about is left out, on your Home after two
  hours.

Spending limits, credits and the limits of other providers are left out. omp
doesn't record the name of your plan. If it gets its logins from an omp auth
broker, its own table stays as it was, so there are no new limits.

### Status line for Claude Code

Claude Code gives your plan limits only to its status line command. It does so
for Claude Pro, Max and Ultra plans, after the first answer in a session.
Gentrail never reads your Claude login. To let Gentrail keep the limits, run

```sh
gentrail status-line install --dry-run
gentrail status-line install
```

The first command shows the change without making it. Claude Code has a single
status line, so nothing else in Gentrail turns this on.

If you already have a status line command, it still runs with the same input,
and Claude Code shows its output as before. If not, you see a short line such as
`5h 42% · week 12%`. On Windows, Gentrail can't run an existing command yet and
refuses to install over it.

The default is your user settings. `--scope repo` and `--scope dir` use the
local settings of a project instead. Gentrail refuses if the settings file isn't
valid JSON, if `disableAllHooks` is on, or if your organization manages the
status line.

```sh
gentrail status-line status
gentrail status-line remove
```

`remove` puts your earlier status line back. If you have changed the status line
since, your change stays.

## Back up and restore Local

Close the TUI first. Back up to a **new file** in a private directory:

```sh
gentrail backup local.gt
# On the destination machine, using a trusted copy of the file:
chmod 600 local.gt
gentrail restore local.gt
```

The file includes local history summaries, saved findings, work and priority
preferences, recommendation tracking and user rules
(`~/.config/gentrail/rules.json`), but not what you did about named problems. It
is **not encrypted**. Rules can contain private text. The checksum detects
corruption, not malicious changes. Only restore your own trusted files (up to
512 MiB). This format is separate from Go deployment snapshots.

Restore refuses to overwrite local data by default. Back up the destination
before using `gentrail restore local.gt --replace`. This replaces the covered
data rather than merging it, including removing user rules if the backup has
none. Existing user hooks can apply restored rules immediately. Upload cursors
reset. Project histories use path-based keys, so a moved repository may need a
fresh scan.

Transcripts, project files and rules, token maps, hook installations, AI review
consent and Presidio settings don’t transfer. Check **Settings** and **Agent
hooks** on the destination. Run `gentrail verify` after installing protection.

## Local MCP tools

Run `gentrail scan --recommendations` once, then add this stdio server to an MCP
client that uses `mcpServers`:

```json
{
  "mcpServers": {
    "gentrail": { "command": "gentrail", "args": ["mcp", "--scope", "user"] }
  }
}
```

- `latest_findings` reads the last saved aggregate report and recommendations.
  It omits session evidence and never starts a scan. Use `--scope repo` or
  `--scope dir` on **both** commands to limit results to the working tree or
  directory where the client starts Gentrail.
- `check_pii` returns match types and byte ranges. `redact_pii` returns masked
  text. Both use built-in detection only.
- `evaluate_cel` tests a supplied expression against a supplied JSON event. It
  doesn't run tools or change rules.

The server uses stdin and stdout, not a network port. It doesn't contact
providers or Presidio. **Your MCP client may share tool arguments and results
with its model.** Don't give a model a secret to have it call the redactor. Use
`gentrail redact` before pasting instead.

## Which gentrail is running?

Gentrail Local and the older Go CLI both install a command named `gentrail`.
Compare what your shell runs with the standalone copy:

```sh
type -a gentrail
gentrail --version
~/.local/bin/gentrail --version
```

If they differ, check for an alias or an older executable earlier on your
`PATH`. Run `~/.local/bin/gentrail` directly to use the standalone copy. Keep
the Go CLI if you manage deployments. If you installed Local from the old tap,
[switch from Homebrew](../INSTALL.md#switch-from-homebrew).

A nightly build adds the commit it was built from, such as
`gentrail 0.8.12 (nightly 0123456)`. Include that whole line when you report a
bug or retest a fix.

The first line of `gentrail --help` identifies the local edition. If you see the
local edition but a feature is missing, check the
[release notes](https://github.com/aigentrail/gentrail-local/releases/latest).
The development branch can include features that haven’t shipped yet.

## Moving from the Go CLI

Both programs use the name `gentrail`. Check `gentrail --help` before reusing
scripts. Local handles standalone scans and common PII masking. It does not host
a network service or manage deployments.

- Use `gentrail scan --json` for machine-readable output. The old
  `connect --send --approve-sha256` flags don’t carry over. Use
  `gentrail connect --dry-run` to review the payload before choosing an
  endpoint.
- Local `pii` reports matches and `redact` masks them. The built-in detector
  checks common personal data and uses 217 Gitleaks rules for secrets including
  AWS access keys, GitHub tokens, private keys and API key assignments. Example
  values and low-entropy strings can be excluded. Review the result before
  sharing it.
- The Go CLI’s connected token references and enterprise PII documents are not
  interchangeable with local token maps.
- Local hooks evaluate rules on this machine. They don’t replace a connected
  agent’s server policy checks.
- Keep the Go CLI for `serve`, snapshots and deployment management. Local
  `update` updates the executable, not a deployment.

## What can leave your machine?

Gentrail runs offline by default. These actions have separate opt-in boundaries:

- **Saved background review:** Gentrail sends aggregate findings, not raw
  transcripts. Reviewers run with tools disabled and without project context
  files. Organization-managed policies may still apply. Choose **Local
  analysis** in Settings to turn off future reviews.
- **Review from the command line:** `gentrail scan --reviewer NAME` starts that
  agent with aggregate findings and the paths of your session logs, which it can
  read. Its provider gets what it reads. Without `--reviewer`, `gentrail scan`
  starts no agent.
- **Interactive agent handoff:** Explicitly requesting a native agent review or
  launching `gentrail fix` is separate from the saved background choice.
  Handoffs use aggregate evidence rather than raw transcripts. The interactive
  harness still has its own permissions and may read files or contact its
  provider. Inline discussion uses the native CLI with restricted permissions
  instead.
- **Workspace sync.** A connected hook can send identifiers, tool names,
  shortened and masked arguments, the kinds of risky commands in them, policy
  checks, outcomes and the number of characters of each tool's output, but not
  the output. The kinds are fixed names such as `git_push`. Gentrail finds them
  on your computer in the whole command. For omp and pi it also sends the model
  name, token counts and time of each response, and how many model calls failed.
  For omp it also sends how many
  [extra requests and approvals](#extra-requests-and-approvals-of-omp) there
  were and what the requests cost, which only you can see. History imports may
  include these for every agent. Command text and paths can still contain
  sensitive data. Use `--strip-args` on `history-import` or `saas sync` to omit
  arguments and the kinds of risky commands. Hosted setup installs hooks.
  History upload during setup requires `--import yes`. Use `--import no` to skip
  the history scan. Omitting the flag previews history locally. For Codex, omp
  and Claude Code it also sends how much of your plan limits is used, which only
  you can see. `gentrail plan-limits off` [stops that](#plan-limits).
- **Summary upload:** `gentrail connect` saves and previews aggregate JSON
  locally. Upload requires an explicit HTTPS endpoint and confirmation, or
  `--yes`. `gentrail connect --dry-run --output summary.json` writes a preview
  without sending it. There is no default receiver or background sync.
- **Suggestions from your workspace:** After you decide on one, or if its text
  is already in your instruction file, or if your version does not know it, the
  [workspace view](#suggestions-from-your-workspace) sends its ID, the rule
  version, the dates of your last scan, how many matches in how many sessions, a
  confidence word, the state (such as applied or rolled back) with its times,
  whether you changed the text, and a reason word. From 30 days after a change
  it also sends how many sessions there were before and after it, and how many
  of them had a match. It never sends prompts, commands, file paths, file text
  or your own wording.
- **Expensive task alert:** If your workspace has this
  [control](#workspace-controls) on, a connected Claude Code or Codex hook sends
  the model names and token counts of each task when the task ends.
- **Updates:** `gentrail update --check` contacts GitHub without installing.
  `gentrail update` downloads and verifies a release before replacing the
  executable. The TUI’s confirmed update check does not install anything.
- **Presidio:** Only [enabled uses](#optional-presidio-detection) or a one-time
  `--presidio-url` send text to your loopback analyzer. The text is not redacted
  before it reaches that service.

Review redacted output before sharing it. The built-in detector does not cover
every kind of personal data or secret, and zero matches do not prove safety.
