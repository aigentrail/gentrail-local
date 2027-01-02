# Changelog

All notable changes to `gentrail-local` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Plan limits of omp: a scan shows them in `usage.plan_limits`, and a connected
  omp sends them to your own Home, as Codex and Claude Code do. They cover plans
  of OpenAI, Anthropic, Cursor and Google AI Ultra, with the part used and the
  reset of each window. Gentrail reads them from the database that omp keeps,
  and never its logins. No account, e-mail address or spending amount is sent.
  `gentrail plan-limits off` stops it. See
  [Plan limits of omp](docs/guide.md#plan-limits-of-omp).
- `gentrail scan --reviewer NAME` asks an agent for its suggestions, as the
  terminal UI can. The agent can read your session logs and uses your plan or
  API credit, so a scan starts one only with this option, never because of the
  reviewer that you chose in the terminal UI. If the review fails, the scan
  prints the local suggestions and exits with code `2`.
- `gentrail scan --progress` shows on stderr which history is being read.
- `gentrail doctor` also checks the hooks that Claude Code, Codex, pi and omp
  have in `~/.config` for temporary paths and debug builds. It looks only at the
  commands of the hooks, so a permission rule with such a path is no longer
  reported.
- A suggestion from your workspace shows the version of its rule, the confidence
  of your computer and of the workspace, and its impact in money, in the
  terminal UI and in `gentrail recommendations --workspace`. What is not known
  says so.
- A scan names the tool that fails most, with the failed calls of each agent and
  one step to take, if at least 10 and at least 15% of its calls failed. Home
  had this advice, but a scan of the same sessions had none. See
  [Named problems](docs/guide.md#named-problems).

### Changed

- A report to a workspace now says which kinds of risky commands a tool call
  has, such as a forced deletion or a Git push. The CLI looks for them in the
  whole command on your computer and sends only fixed names. An upload shortens
  long commands and leaves out the scripts of Codex, so the workspace missed
  some of them. The command itself is shortened and masked as before.
  `--strip-args` leaves the names out too. To add them to calls that were
  uploaded before, run `gentrail history-import --agent all --no-resume`.

### Fixed

- Home kept an old percentage after you reached a plan limit of Codex, because
  Codex calls no hook at the end of a turn that failed. A connected hook now
  also runs when a Codex session ends and reports the limit. Updating Gentrail
  does not change installed hooks, so run the command that
  `gentrail hooks status` prints, then trust the new hook in Codex. See
  [Plan limits](docs/guide.md#plan-limits).
- Home showed plan limits of Codex as old while you worked, because Gentrail
  sent them only if they changed. It now also sends unchanged limits every half
  hour. Two limits that Codex recorded in the same second no longer hide each
  other.
- Installing a hook again no longer moves it behind your own hooks in the same
  file. Codex trusts hooks by position, so it asked again for yours too.
- `gentrail plan-limits status` says what is missing if an agent sent nothing:
  an earlier version of a hook, hooks that Codex doesn't trust, or the status
  line for Claude Code.
- Home counted other tasks than a scan of the same sessions. Each model call
  before the first request was a task of its own, and a message that you wrote
  to an omp subagent was none. An import and a live report now say who asked for
  a call: a person, an agent or nobody. The text of the request is not sent. The
  next import also corrects calls that an earlier version sent, for example
  after a skill that you started in omp, if their files are still there. See
  [Workspace sync](docs/guide.md#workspace-sync).
- A scan did not count a request to Antigravity that has only an image, or only
  a mention of a file. Home counted it if its token use was recorded. The next
  scan reads your sessions again, so the number of tasks can be higher with no
  new activity.
- `--scope repo` and `--scope dir` leave out the sessions of a custom agent in
  other folders. A scan added their tokens and cost to those of your folder.
- `gentrail doctor --scope repo` and `--scope dir` count only the session files
  of that folder, and say how many belong to other folders. Before, they counted
  all files, and called every Antigravity session corrupt or oversized.
- An import after an update reads all files again if the update changed how
  risky commands are named, how compressed or Antigravity files are read, or how
  personal data is found. Before, files without new lines were skipped in this
  case, so their older calls kept what the earlier version had sent.
- Reviewing a suggestion from your workspace no longer tells the workspace that
  the change failed, if your instruction file is a link or cannot be read. You
  had not approved anything at that point. The terminal UI now says what is
  wrong and sends nothing. A new sign-in also no longer sends an old dismissal
  for a request that came after it.
- A scan with a review could wait for five minutes and then fail, if the agent
  wrote a long answer. The scan read the answer only after the agent had ended,
  and the agent waited for the scan to read it.
- `gentrail fix` said that a suggestion of a reviewer does not exist. It now
  says that these suggestions are not saved, and which IDs it takes.
- A scan left out a pi or omp subagent whose first model call failed before it
  wrote anything, so its failed calls were missing from the count of the model
  and from the advice about a model that fails often. The next scan reads your
  sessions again, so the number of sessions and of failed calls can be higher
  with no new activity. Tokens and spend stay the same.
- If the review of a scan failed in the terminal UI, the local suggestions were
  gone and the same agent could start again. They now stay, and a message says
  that the review failed.
- The overview of `gentrail tui` could show more retry loops than the table of a
  scan and the suggestion about repeated failures. It also counted a tool that
  failed three times in a row with different input. It now shows the same number
  of retry loops as they do.
- The history import gave each model call of an OMP advisor a request of its
  own. The number of that request came from the path of the file, so a moved or
  copied session could count the calls again in a workspace. The calls of one
  review have one number again, as in 0.8.16, and a copy that this version sends
  has the same. The IDs of the calls don't change.
- Some model names had no price, so their usage was missing from the spend. A
  name that ends in a thinking level, such as `claude-opus-5-5-high` or
  `gemini-helium-xhigh`, now has the price of the model. The level changes how
  much a model thinks, not what a token costs. `gemini-4-helium` has the price
  of `gemini-helium`. Prices are also new for Grok 4.7 Fast, Kimi K3.2 Flash,
  Claude Mythos 5, 5.1 and 5.2, and Macaron V1.1 Venti Max and Ultra. Each name
  stays on a row of its own. A name with `-tiered`, such as
  `gemini-4-hydrogen-tiered-high`, has no price, because Google doesn't say what
  it means. The next scan reads your sessions again, so older usage gets its
  price too. A comparison of costs before and after a change says that it is
  unknown when a model that you used got its price in between. After an update
  with other list prices, a scan now reads all sessions again.
- Codex sessions with paginated history showed 0 tasks. Codex uses it for new
  sessions of the terminal since 0.147, of `codex exec` since 0.148 and of the
  app since 0.151, and records your prompts there in another form. The scan now
  reads both forms, and a prompt that a session has in both counts once.
  Corrections, repeated prompts and rapid aborts were missing for these sessions
  too, and a new prompt didn't end a run of failed calls, so their retry loops
  can be lower now. The next scan reads your sessions again. The cost warning
  for a finished task could have the spend of several tasks. The import already
  took the tasks from the turns of Codex, so the web app shows the same numbers
  as before.
- Token use and spend of Codex 0.153 and later were wrong, mostly too low. Codex
  records the tokens of each response in a line of its own, and Gentrail read
  only the session totals that can follow it. No total follows a remote
  compaction, and often none follows a call that you interrupted, so their
  tokens were missing, or `unknown` for a session without any total. An
  incomplete response counted with the tokens of the one before. The scan, the
  history import and the cost warning for a running task now count each response
  once, from either line. The next scan reads your Codex sessions again, and its
  tokens and spend can change with no new activity. The next import adds the
  missing calls of the last 30 days. Calls that a workspace already has keep
  their IDs and their numbers. For older calls, run
  `gentrail history-import --agent codex --all --no-resume`. If a session stops
  before the total of its last response, the import waits for it for up to 7
  days, so an import with fewer `--days` can miss that response. A fork doesn't
  send the copy of a response without a total.
- A suggestion from a workspace could say `Not known` for this computer although
  the last scan of the agent had matches. A scan of another agent, or a file of
  another agent that could not be read, no longer changes the number. It keeps
  the dates of the scan that counted it. If a number isn't known, the text now
  says why, for example that some records could not be checked.
- The suggestion about repeated failures missed some of them. A line without a
  date that Claude Code writes for itself, such as the title of a session, no
  longer ends the run, and it no longer counts as a record without a date. A
  command is also the same if only its description changed, or in Codex the
  reason for it, and an omp call if only its intent changed. The next scan reads
  your sessions again. Its retry loops, suggestions and streaks can be higher
  than before, with no new failures. A suggestion to keep a fix can disappear if
  the command that worked was the same one with another description. A
  comparison for such a suggestion says that the numbers from before the change
  were counted in another way, unless this version counted both.
- The table of a scan could count retry loops that the suggestion about them
  missed, or the other way round. Both now come from one count. Another call, a
  success, or a result that doesn't say how the call ended still ends a run of
  failures. A line that can't be read or has no date doesn't, and neither does a
  request that another session file has too. So a retry loop can count that
  wasn't counted before.
- `gentrail scan --json` now also stores its numbers for the suggestions and
  their comparisons, as `gentrail scan` does, and the terminal UI shows them. It
  prints its counts even if they can't be stored, and stores none for a future
  `--as-of`. After an update, a suggestion about repeated calls for which
  nothing was found before says `Not known yet: run a new scan`.
- A tool call that a workspace allows was blocked with "Gentrail could not
  confirm authorization for this attempt" if somebody changed a rule of the
  workspace while the call was checked. The hook now asks for one new decision,
  which the current rules make, within the same time limit. This needs a server
  that names the rule change. Older servers still block the call.
- An import stopped with `HTTP 409` and stored nothing if a session and its fork
  had the same subagent files, as omp makes them for a fork. Each call of the
  subagent now counts once, and the rest of the history is imported too. This
  goes for omp, pi, Claude Code and custom agents, and for `gentrail saas sync`.
- One record that a server refuses, because it has it from another account or as
  another call, no longer keeps the rest of the history out. The report says how
  many spans were refused and from how many session files, and the command exits
  with code `2`. After 100 refused records the import stops.
- A local rule or a synced workspace rule that compared a field with a text,
  such as `{"eq": "make clean"}`, never matched that text and matched every
  number instead. `eq` now compares the whole value, where case and spaces
  count. A number, `true` or `false` also equals the same word written as text,
  and two fields can be equal as numbers, texts or booleans. Stored rules with
  `eq` and a text, `true`, `false` or a number change what they match.
  Comparisons that still cannot work, such as `{"gt": "5"}`, match as before.
- `gentrail scan` counted every message that omp, Codex or Antigravity sent to a
  subagent as a task, so one request with four such messages counted as five
  tasks. These messages, and those that omp writes itself, are no longer counted
  as tasks, corrections or repeated prompts. A message that you write to an omp
  subagent yourself still counts. Workspaces also no longer start a new task for
  a message that omp writes itself.
- `gentrail scan` counted work again when an agent copied it into a new session
  file, as omp, pi, Codex and Claude Code do for a fork. A copied record now
  counts once in tasks, tool calls, model calls, tokens, costs, repeated prompts
  and findings, if its ID shows that it is a copy. What you ask in the fork
  still counts. Gentrail compares the IDs of the records, never their text.
  Copies without such an ID still count again, for example from older versions
  of Codex. To find copies, the local store keeps hashes of some record and
  session IDs. The next scan reads your sessions again. Workspaces still count
  the token use of the copies again.
- A Codex fork of a session with a subagent's header counted none of your
  requests in it. The first header in the file now decides whose session it is.
- `gentrail scan --scope repo` and `--scope dir` stopped with an error when a
  Codex or Claude Code fork in the project had copied records from another
  directory. The fork now belongs to the project by its own directory, and its
  records from elsewhere are left out. If Gentrail can't tell whether a record
  is a copy from elsewhere or your work in the fork, the coverage shows it.
- The list price of a Claude Haiku 5.5 call with more than 100,000 prompt tokens
  was too low, because the scan used the price for short prompts. Such calls now
  cost what they cost in workspaces. The same goes for the cost that omp's
  uploaded reports give for requests beside the conversation. A custom agent
  doesn't say how many calls a count is for, so it keeps the price for short
  prompts.
- A request that starts with `/skill:<name>` in omp was not counted as a task,
  and neither was one from a guest of a shared session or from a side question.
  Each now counts as one task, in the scan and in workspaces.
- Workspaces counted a tool call of Antigravity twice if its live report and
  `gentrail history-import` both sent it, because they named the session in
  different ways. The live report now uses the ID that the history has. It names
  the session that a subagent belongs to, and says that a call failed if
  Antigravity gives an error or a command's exit code isn't 0. Which calls are
  allowed doesn't change. If the conversation can't be read at once, the report
  names the session as before. Reports that were sent before this version keep
  their old ID, so importing the same calls can count them twice.
- The live report of a tool call that a Codex subagent made now names the
  subagent's own session, as `gentrail history-import` does. Workspaces counted
  such a call twice if both sent it.
- One tool call without an ID or a name stopped `gentrail scan`, or left out the
  whole conversation of Antigravity. The scan now leaves out only this call and
  says how many there are, as `left_out_calls` under `coverage` in the JSON
  report. An Antigravity call with arguments that can't be read counts, and a
  damaged file beside a conversation leaves out only this conversation.
- `gentrail scan` left out an Antigravity conversation if one text in it wasn't
  valid UTF-8. A conversation that the scan does leave out no longer adds some
  of its calls to the totals.
- An enforcing Antigravity hook skipped the check of the workspace if the ID of
  the conversation or call above wasn't a text. It now ignores such an ID.
- `gentrail scan` left out an Antigravity conversation with a rollback journal.
  The scan and the import now read it as it was before the open transaction, in
  a private copy, and change none of Antigravity's files.
- `gentrail scan` counted the work of an Antigravity fork again, and that of a
  conversation that is in the folders of two apps. A step with the same calls
  and the same time now counts once. A result that is written twice no longer
  adds a call.
- `gentrail scan` now reads the conversations of the Antigravity IDE in
  `~/.gemini/antigravity-ide`. They aren't uploaded: `gentrail history-import`
  and `gentrail saas sync` don't read this folder.
- `gentrail scan` missed some work that an agent did again, and counted some
  reads that had a reason. The next scan reads your sessions again. See
  [Work that was done again](docs/guide.md#work-that-was-done-again).
  - Edits were ignored if the project is in a temporary folder such as `/tmp`.
    So no edit there was taken back, and a file that was read again after an
    edit counted. Such edits now count as work on the project, also for whether
    a session was tested after its last edit.
  - A file in a temporary folder beside the project no longer counts as read
    again after an edit of that file.
  - A Git command that only shows something, but wasn't one of the few that
    Gentrail knew, counted as a change of files. Examples are
    `git -C <folder> log`, `git remote -v` and `git stash list`. The same goes
    for some formatters that only check, such as `gofmt -l`. So the same task,
    read or search after such a command was missed.
  - The same task for a subagent was missed if a file changed within a minute
    before the first run and within a minute after the second, but not in
    between.
  - The same task for a subagent of Claude Code in the background was missed if
    the history has the message about its end inside a `<system-reminder>` or
    below a note that nobody typed it.
  - `sed -i` or a formatter behind `xargs` now counts as a change of files.
  - A change that was made and taken back more than once in one session counted
    once. It now counts each time, up to 17 times.
- `gentrail history-import` and `gentrail saas sync` left out the subagents of
  Claude Code that have their files more than one folder below `subagents`, as
  those of a workflow do. A file one folder below was read, but its calls had
  that folder as their session. Both now belong to the session that started
  them, as in live reports. Calls that were uploaded before keep the session
  that they have, and aren't counted again. An import now looks 32 folders deep
  for every agent, like a scan.
- An import said nothing about a linked folder or a file that ends in `.JSONL`
  among the sessions. It still doesn't read them, but now counts them in the
  line about the history files.
- An import left out a model call of Claude Code, pi or omp if `cache_creation`
  was a number, if `metadata` was a text, or if a text in its line was cut in
  the middle of an emoji. Such calls now count. The other calls of a session
  keep the IDs that they had in version 0.8.16, so importing them again doesn't
  count them twice. Only a few kinds of damaged lines that no agent is known to
  write can still change the IDs below them. A nightly build of December 27 or
  28 gave other IDs to the calls below some lines, also in sessions of Codex:
  below a line with half an emoji or with the same field twice, for example. If
  you imported with one, the next import can count them again.
- `gentrail scan` showed no tokens and no cost for Antigravity, although a
  history import sent them. It now reads the same table of a conversation with
  the same prices, and counts a model call that a fork copied once. A `+` marks
  a total if a conversation misses the counts of a call. The first scan after
  the update reads all session files again.

## [0.8.16] - 2026-12-27

### Added

- A scan now names work that an agent did again in the same session: the same
  task for a subagent, the same large file or search read again after other
  steps, and edits that were taken back. Each entry says how often, in how many
  sessions, and one step. They are in `gentrail scan --text`, on the
  **Problems** page and under `findings` in `gentrail scan --json`. They stay on
  your computer, and nothing new is uploaded. The next scan reads your sessions
  again. Not every agent records enough for each of them. See
  [Work that was done again](docs/guide.md#work-that-was-done-again).

### Changed

- The downloads for macOS and Windows are built with a new toolchain. Installing
  and updating work as before.

## [0.8.15] - 2026-12-26

### Added

- **New data is uploaded for omp.** If omp is connected to a workspace, its live
  reports, `gentrail history-import` and `gentrail saas sync` now also send how
  many requests omp made beside the conversation, by purpose, and what they
  cost, and how many approvals of each tool there were and how many nobody could
  answer. Only you can see these numbers, on your own Gentrail Home: not your
  organization and not its admins. The purpose is a word from a fixed list, and
  anything else is sent as `other`. Prompts, replies, commands, file names and
  error texts are never part of it. Until now, these counts stayed on your
  computer. See
  [Extra requests and approvals of omp](docs/guide.md#extra-requests-and-approvals-of-omp).

## [0.8.14] - 2026-12-26

### Added

- Below a result before and after a change, the terminal UI now shows what else
  changed in the same sessions: median cost, median active time, and how often a
  test passed after the last edit. Only similar work is compared, and nothing of
  it is uploaded. The next scan reads your sessions again. See
  [What else changed](docs/guide.md#what-else-changed).
- Suggestions about repeated calls, missing tools, recoveries and workflows say
  which tool, command, file or project they are about, how often, and one step.
  The names stay on your computer. The next scan reads your sessions again. A
  report saved by an earlier version has no names until you scan again. See
  [What a suggestion is about](docs/guide.md#what-a-suggestion-is-about).
- The savings from failed calls name the tool that failed most, in
  `gentrail scan --text` and the terminal UI. The name never goes into a prompt
  for an agent.
- The scorer summaries say what they counted, such as "You stopped the agent
  within 10 seconds: 2 times" instead of "2 occurrences".
- Scans show how often a test passed after the last edit of a session:
  `gentrail scan --text`, `scan --json` (`verification`) and the See page of the
  terminal UI. See
  [Tested after the last edit](docs/guide.md#tested-after-the-last-edit). The
  next scan reads your sessions again. Nothing of this is uploaded.
- On the **Problems** page of the terminal UI, press `i` for "I did this" when
  you have done something about a named problem, and `u` twice for "I changed it
  back". Later scans show the failed calls, the cost, the denied requests or the
  median cost of a session before and after. No setting of an agent changes, and
  nothing of this is uploaded. See
  [Before and after](docs/guide.md#before-and-after).
- 30 days after you apply a suggestion that your workspace sent, the workspace
  gets the number of sessions before and after, and how many had a match.
- A scan now names what to look at: a model whose calls often fail, what omp
  spends on requests beside the conversation, a tool whose approvals nobody
  could answer, and the sessions that hold most of the spend. Each has its
  counts and one step. See them in `gentrail scan --text`, on the **Problems**
  page of the terminal UI, and under `findings` in `gentrail scan --json`. They
  stay on your computer. See [Named problems](docs/guide.md#named-problems).
- A suggestion that you send from your workspace's web app now shows in the
  terminal UI under **Suggestions**, key `w`. You approve it on your computer,
  with the same ID on both sides, and the web app sees that it is applied,
  rolled back or dismissed. `gentrail recommendations --workspace` lists them.
  See
  [Suggestions from your workspace](docs/guide.md#suggestions-from-your-workspace).
- The scan now explains the potential savings. `scan --text`, the prompt of
  `fix` and the terminal UI show the rate, the cost it applies to, the overlap
  and the confidence of each part. `scan --json` also has the usage, prices and
  assumptions behind it in `usage.potential_savings_parts`, so you can work out
  the total yourself.
- `scan --json` now has `coverage.by_agent`, with the coverage gaps of each
  scanned agent. Files of custom harnesses are under `custom`. The `connect`
  upload is unchanged.
- `scan --json` now splits risky actions by category and by the tool whose input
  had the match, and personal data matches by kind. The parts add up to the
  totals, with `unknown` for what the history doesn't show. Sessions already
  scanned are scanned again.
- `scan --json` now has `usage.supporting_requests`, the part of the tokens and
  spend that omp used beside the conversation, such as for titles and recaps. It
  is split by the purpose that omp recorded and was already in the totals.
- `scan --json` now has `usage.failed_model_calls`, the model calls of pi and
  omp that ended in an error, by model. The requests that omp makes beside the
  conversation, such as for titles, count too. It is `null` for agents that
  don't record how a call ended. The other totals are unchanged. Sessions
  already scanned are scanned again.
- `history-import` and the usage reports of the pi and omp extension now also
  say how many model calls failed, including those beside the conversation. Only
  the model name and the counts are sent, never the error. The next usage record
  of the session carries them, so failures after the last answer are sent once
  the session goes on. Importing again fills in sessions that were already
  imported and counts nothing twice.
- `scan --json` now has `usage.tool_output_sizes`, the number of tool outputs
  with a known size, their characters and how many had more than 20,000
  characters, in total and by the kind of tool. The other totals are unchanged.
- `scan --json` now has `tool_approvals` for each agent: how many tool calls of
  omp waited for approval, how many were denied, by whom and for which kind of
  tool. It shows runs without an interactive UI, where nobody could approve. It
  is `null` for agents that don't record approvals.
- `scan --json` now has `usage.plan_limits`, the plan and the limits that Codex
  last recorded in its session files, with the part used and the time of the
  reset. It is `null` if Codex recorded none.
- A connected Codex or Claude Code now also sends how much of your plan limits
  is used, so that you see it on your own Home. Nobody else can see it. It never
  sends a credit balance, an account or a prompt. `gentrail plan-limits off`
  stops it, and `gentrail plan-limits status` shows when it was last sent.
- `gentrail status-line install` lets Claude Code give your plan limits to
  Gentrail, which then also shows them in `usage.plan_limits`. Your own status
  line command keeps running, and `gentrail status-line remove` puts it back.
  Nothing else in Gentrail turns this on.
- `history-import` and connected hooks now also send how many characters of text
  a tool's output had, never the text. The size is left out if the history or
  the hook doesn't show the whole text that the model got. Importing again fills
  in the size of tool calls that were already imported. Run `gentrail setup`
  again for pi and omp to report sizes live.

### Changed

- **Tracked changes** says more clearly whether something changed: Collecting,
  Early result from day 7, a comparison from day 30, No clear change, or Unknown
  with the reason. It now needs 10 sessions in each window instead of 2, and a
  difference that is small or could easily be chance is no clear change. See
  [Before and after](docs/guide.md#before-and-after).
- `gentrail scan --text` shows one entry when two agents get the same advice,
  with the counts of each.
- "Correction turns" is now called "Messages after a failed call", which is what
  it counts. The six suggestions that came from it are off until the count is
  right. Saved decisions about them stay.
- Scans and the web app now count the same risky commands. New in scans are
  `git push`, `git branch -D`, `find … -delete`, SQL such as `DROP TABLE`, and
  `kubectl` and `terraform` changes. A call counts once in the total and once in
  each category, so `risky_action_categories` in `scan --json` can add up to
  more than the total. The next scan reads your sessions again, so the counts
  can change. This is only a count. No rule blocks more or less. See
  [Risky actions](docs/guide.md#risky-actions).
- The guide explains
  [why local and web numbers differ](docs/guide.md#why-local-and-web-numbers-differ).
- The scorer summary, the AI reviewer packet and the fix prompt give that count
  as "your messages after a failed call", and no text calls those messages
  corrections.

### Fixed

- Rules in the hooks no longer stop working when the local record of hook events
  (`hook-events.jsonl`) reaches 8 MB. The full file becomes
  `hook-events.old.jsonl` and a new one starts. A rule also no longer misses a
  call when many hooks run at the same moment.
- "Tested after the last edit" finds more test runs. It and the hooks now know
  `node --test`, `tsx --test`, `node node_modules/vitest/vitest.mjs`,
  `python3.12` and the like, and flags of Python before `-m`, and they read the
  summaries of unittest and `node --test`. When the scan can't follow how a test
  was started, as with `ssh` or a shell function, a clear summary of the runner
  that the command names now counts. The next scan reads your sessions again.
- "Tested after the last edit" now reads the output of a test when another
  command sets the exit status, such as `cargo test | tail`, instead of saying
  "result hidden". It and the hooks now also read the summary of `bun test`. The
  next scan reads your sessions again.
- "Tested after the last edit" reads omp sessions better: it finds the files
  inside an edit, so edits of documents count as such, and applied `ast_edit`
  changes count. For all agents, a command that still runs in the background,
  such as `cargo test &`, no longer counts as a passed test, and an edit of a
  scratch file in a temporary folder needs no test. The next scan reads your
  sessions again.
- "Tested after the last edit" counts the edits and tests of omp subagents for
  the session that started them. Each subagent counted as a session of its own,
  so its edits showed as unknown even when the main session tested them. The
  next scan reads your sessions again.
- The percentages of named problems are rounded. 69.95% was shown as 69%.
- Only commands count as risky actions. The text of a file, a search or a commit
  message that mentions `rm -rf` no longer counts, and neither does
  `curl … | shasum`.
- A suggestion that you undo and apply again gets a new start date. It kept the
  first one, so sessions without the change counted as sessions after it, and
  the workspace could only show "applied again".
- The rule that stops a commit or push after unchecked edits now knows tests
  that `uv run`, `npx`, `poetry run`, `pnpm exec` and similar commands start,
  more test programs such as `swift test`, and scripts such as
  `scripts/test.sh`.
- The rule that stops a commit or push after unchecked edits no longer takes a
  failed test for a passed one when the command hides its exit status, such as
  `cargo test | tail -5`, `cargo test || true` or `cargo test; echo done`.
  Gentrail then reads the summary of the test runner. If the output doesn't show
  a pass, the edits stay unverified: run the check alone, without a pipe or a
  command after it. A build or lint behind a pipe no longer counts. Codex gives
  no exit status, so Gentrail now also reads its output for failures. Run
  `gentrail rules install-pack` again to get the new block message.
- The suggestion about repeating unchanged inputs now counts only failures in a
  row. A successful call ends the run, also a read or an edit between two failed
  commands. A new request no longer ends it. Scans read your sessions again, so
  its counts can change.
- Connected hooks now apply the three controls that you turn on in the web app:
  stop the 4th identical call in a row, pause a tool that keeps failing, and
  alert when a task costs more than the limit. Before, `gentrail` ignored them.
  A control in watch mode never stops a call. For the alert, Claude Code and
  Codex need a new hook: run `gentrail setup` again, as `gentrail doctor` says.
  See [Workspace controls](docs/guide.md#workspace-controls) for what works with
  which agent.
- Scans, `history-import` and `saas sync` now read the sessions that Codex has
  compressed. Codex turns a session into a `.jsonl.zst` file a week after its
  last change. Scans left these out without saying so, and imports listed them
  as unsupported, so most older Codex usage was missing. A session keeps its
  identity when it is compressed, so importing it again counts nothing twice. A
  damaged compressed file is skipped and reported.
- `replay`, the rule preview in the terminal UI and the MCP tool `replay_rule`
  now read Codex history. They found no Codex calls before, so every rule showed
  0 matches there. Calls have the names and inputs that Codex gives its hooks,
  such as `Bash` for shell commands. Compressed sessions are read too.
- Local rules that read `e.tool_input` now work in a hook. They showed matches
  in a preview but never matched a live call, because hooks only had the input
  as `e.tool_args`. This includes the generated rules for destructive commands
  and for tests outside `nix develop`. Both names now work everywhere. **If you
  wrote such a rule with the action `BLOCK`, it starts to block calls.** Check
  your `rules.json` before you update.
- The generated rule for tests that Codex runs outside `nix develop` now
  matches. It had the tool name from the Codex history, not the one that Codex
  gives its hooks. A rule that is already installed works without a change.
- `history-import` and `saas sync` no longer fail when there is nothing to send
  and Gentrail can't say whether your organization allows folder names. If there
  is something to send, they still stop before uploading anything.
- `scan --json` now shows `repeated_tool_approaches` next to `retry_loops`. It
  counts the same tool failing three times in a row with different input, which
  `retry_loops` leaves out. The `connect` upload is unchanged.
- `doctor` no longer says enforcement is on when it has only checked that the
  hook is in enforce mode. It now reports the hook mode, the number of local
  rules and each agent's sensitive-data protection separately.
- A model used through Amazon Bedrock, Google Vertex AI, OpenRouter, Azure or a
  coding agent's provider prefix now has the list price of that same model. Most
  of these names had no price. Sessions already scanned are scanned again, so
  their spend is corrected too. The list price doesn't include what a route adds
  or takes off, such as the higher price of a Bedrock region.
- Free, fast and other variants with their own price don't get the price of the
  plain model. A model that only its own vendor offers for free now shows no
  list price instead of $0, because other hosts charge for it.
- Gemini image and Live models no longer show a list price that is too low. They
  bill image or audio output at several times the text rate, and Gentrail
  records only one output count, so their tokens now count as having no list
  price. `gemini-3-pro-preview` now has the price of `gemini-3.1-pro-preview`,
  the model that Google says it points to.
- Potential savings no longer count the same dollar twice. The three parts of
  the estimate overlapped, so the total could be too high. Each part now leaves
  out what the parts before it already count, and they add up to the total.
- Potential savings for simple reads on an expensive model now use the list
  price of a named cheaper model for the same tokens, instead of a flat 70% for
  every model. Turns without a model to compare with are left out, and a note
  says so. Sessions already scanned are scanned again.
- Amounts of exactly half a cent now always round up.
- Rules of a workspace that only record a call no longer block it. The hook took
  the server's record-only answer for an unknown one. The call now runs through
  the same checks as an allowed call, and the report still names the rule.
- Workspace rules now see a dangerous command in the part that shortening
  removes: after the first 400 characters, in a long quoted text or in a
  heredoc. The hook reads the whole command on your machine and adds only the
  name of the operation, such as `rm -rf` or `DROP TABLE`, to the request for a
  decision. It adds no path, table name or other text. A cut command now ends
  with `…`, so that half of a `DELETE` with a condition no longer looks like one
  without. A long text that only mentions such a command, such as a commit
  message, is now judged like a short one. Imported history doesn't change.
- One rule that Gentrail can't read no longer switches off all rules in
  `rules.json` without a word. An enforcing hook skips only that rule and shows
  a warning once in each session. It also shows one if it can't read the whole
  file, in which case calls still run. `gentrail rules list` marks the skipped
  rules with the reason, `rules list --json` has it as `error`, and `doctor`
  counts them. **If your file has such a rule, its other rules start to apply
  again.**
- A pattern in a local rule or in `eval` can now start with `(?i)` to ignore
  upper and lower case, as in Go's `regexp`. Gentrail rejected it before. Other
  flags, and `(?i)` further into a pattern, are still rejected.
- Antigravity tool calls no longer count twice in the project totals.
  Antigravity records a call when the model proposes it and again when it runs,
  and only the totals of each agent counted it once. The share of failed calls
  behind the potential savings, the calls of each tool and the number of
  subagents were affected too. Sessions already scanned are scanned again.

## [0.8.13] - 2026-12-24

### Added

- Native Windows support (`x86_64-pc-windows-msvc`), including local SQLite
  history storage and a PowerShell installer (`install.ps1`).

- Custom harness OTLP history import, binary protobuf wire format for faster
  uploads, zero-DOM JSONL parsing with incremental tail cursors, and a fast hook
  PII skip path.

- Local guardrails and replay-verified fix rules in the terminal UI.

- Progress for `history-import`, `saas sync` and `setup --import yes` shows how
  many history files were found and how many are done, with the same outcomes as
  the final report. It also counts new, already stored and rejected spans. The
  time left appears only after enough steady uploads to measure it. When the
  output goes to a log, the same counts appear every 30 seconds.

- After a resumed import, the report adds the spans from earlier runs to those
  of this run, so the total matches what the server stored. The JSON report has
  the earlier part as `spans_already_imported`. `setup --import yes` also
  accounts for every history file.

- Live reporting for omp and pi includes token usage. A few seconds after a
  model response finishes, the hook sends the same usage record that a history
  import would send, so a later import doesn't count it twice. Until now, live
  sessions showed 0 tokens and no cost before an import. The agent never waits
  for this, and prompts, replies and paths are not sent. Installed hooks keep
  working without it. `gentrail doctor` prints the command that updates them.

### Fixed

- `--when-unreachable allow`, the default, now covers all three requests of a
  policy check. If the decision arrived but one of the two requests that confirm
  it got no answer, the call was blocked. The call now runs, the agent sees a
  warning once per session, and the call is reported as unchecked. A refusal,
  such as a used-up quota, still blocks the call, and so does a missing
  approval. Nothing changes with `--when-unreachable block`.
- A one-shot run such as `omp -p` could exit before its last response was
  reported, which left that response out until a history import. Connected omp
  and pi hooks now hand it over as they start the reporting process. Hooks from
  an earlier nightly build keep working, and `gentrail doctor` prints the
  command that updates them.
- Token and spend totals match the agent logs, and they are the same in the
  terminal, `scan --text`, `scan --json` and `fix`. Codex sessions used to show
  no tokens. Claude Code repeats a response in its log while it streams, and
  each copy was counted. Totals now include cache writes and the extra requests
  that omp makes, such as for titles.
- A total that Gentrail can't know says `unknown` with the reason, not 0. A `+`
  marks a minimum, for example when one session has no token counts. Models
  without a list price used to get a made-up price. They now show their tokens
  with `unknown` spend. Potential savings use the price of each model.
- `scan --json` has a new `usage` object with tokens, estimated spend and
  potential savings. Unknown totals are `null`, and `notes` has the reasons. The
  summary that `gentrail connect` uploads doesn't include it.
- The See page always shows projects, estimated spend and potential savings. A
  scan used to drop these totals, so the section disappeared. Without token
  counts in the logs, the page says `unknown` and gives the reason. Smaller
  terminals show the totals too, and `scan --json --recommendations` has the
  same numbers, with `null` for unknown. Tool counts now leave out activity from
  before the scan window, so they add up to the number of calls. For this, the
  local `history.db` now keeps each session's project folder name, without the
  path. The first scan after the update reads all history files again.
- Suggestions show the same matches and sessions on every page. The preview used
  to add up only the five busiest sessions, so 9 matches across 8 sessions read
  as 6 events across 5 sessions. Suggestions now list every matched session, in
  `scan --json --recommendations` too. When a list is cut to fit, it says how
  many sessions are left and which key shows them.
- Import progress shows files from an earlier run while the import runs. They
  used to appear only at the end, and the total was unknown until the last
  uploads.
- Import progress says when the server asked to slow down, and counts down to
  the next try. A server that stops answering is reported too. The line used to
  freeze, and it kept saying `[retrying]` after a single retry.
- Import progress no longer fills an 80-column terminal with repeated lines
  after a retry.
- Nightly builds show the commit they were built from, such as
  `gentrail 0.8.12 (nightly 0123456)`. Two nightlies used to show the same
  version. `gentrail doctor`, `gentrail update` and the feedback bundle show it
  too.
- Aligned setup, sign-in and help on one last step, `gentrail doctor --online`.
  `gentrail doctor` was missing from `--help` and reported a connected agent
  without a hook as healthy. It now says for each connected agent whether live
  reporting and enforcement are on, with the command that turns them on.
  `--online` also checks that the server accepts live reports. The sign-in
  commands that `scan` and `doctor` print now run as shown.
- Imported usage records for Claude Code, omp and pi leave out token counts that
  the agent didn't record. They used to be sent as 0.

## [0.8.12] - 2026-12-24

### Added

- `history-import` and `saas sync` account for every history file they find.
  Each file counts once as imported, already imported, excluded, unsupported or
  failed. The JSON report has the same counts under `coverage`. Codex sessions
  that Codex has compressed (`.jsonl.zst`) show as unsupported instead of being
  skipped silently.
- Codex sessions in `~/.codex/archived_sessions` are included in history
  imports, replay and AI review. Archiving a session after it was imported
  doesn't count its usage again.
- `omp` imports report the model requests made outside the conversation, such as
  titles, web search and compaction. They are matched by request ID and time
  against the usage in the same import, then shown as already counted or not
  included, with tokens and the cost that `omp` recorded. They are not added to
  the uploaded usage. The report also counts requests that a forked session
  repeats.

### Fixed

- Stopped blocking every tool call after this CLI replaced an earlier
  `gentrail-cli` binary at the same path. Its leftover
  `gentrail guard hook --config` hooks now let calls continue and show one
  reconnect notice per session. A saved choice to block unchecked calls still
  blocks, with the command that reconnects.
- Removed those leftover hooks from Claude Code and Codex settings during
  `gentrail setup`, `gentrail hooks install`, and `gentrail hooks uninstall`.
  Hooks that run another installed binary are kept.
- Named the hooks that an update leaves behind. Hooks from v0.8.7 and earlier
  check calls only on your machine, so a connected omp, pi or other agent kept
  running without live reporting. `gentrail doctor`, `gentrail hooks status`,
  `gentrail saas status` and `gentrail update` now say so, with the command that
  fixes it and a reminder to restart the agent. Updating still never changes
  hooks by itself.
- Kept the installed observe or enforce mode when `gentrail setup` runs again
  without `--mode`. It used to switch an observe hook to enforce.
- Kept connected hooks connected when `gentrail hooks install`, **Agent hooks**
  in the terminal UI or an approved rule reinstalls them or changes their mode.
  They used to become local and stop live reporting without a message. Hooks
  that `gentrail setup` never connected stay local. To make a connected hook
  local only, remove it and install it again.
- Subagent attribution for `omp` history follows the session folder layout, so
  subagent and advisor sessions join the session that started them. Rewound,
  forked and cloned `omp` and `pi` sessions no longer count as subagents. Every
  imported model usage record now states whether a subagent made the call.
- Imports keep the trace IDs used up to 0.8.10 when a subagent joins its parent
  session. In 0.8.11 the ID changed with the parent, so importing the same Codex
  subagent history again could count it twice.
- `history-import` and `saas sync` send each session's project with its model
  usage, so spend can be grouped by project. Only the name of the working folder
  is sent, never its path, and only when the organization's settings allow it.
  Records without a name say whether the organization hides names, no folder was
  recorded, or the name was withheld because it could identify someone.
- One request in imported history is one task. A message that Claude Code adds
  itself no longer starts another, and an edited or forked `omp` session keeps
  its request. When a Claude Code session file also holds a subagent's records,
  the main agent's later calls are no longer attributed to the subagent.

## [0.8.11] - 2026-12-24

### Added

- Cross-harness subagent spend and tool lineage attribution across all five
  primary harnesses (`claude`, `codex`, `pi`, `omp`, and `agy`), folding child
  subagent and swarm sessions into their parent `session.id` with
  `gentrail.usage.subagent`, `gentrail.subagent`, `gentrail.parent_session_id`,
  `gentrail.child_session_id`, and `gentrail.parent_tool_call_id` attributes on
  both historical imports and live hooks.
- Custom harness CLI and documentation (`gentrail harnesses list`,
  `gentrail harnesses schema`, `gentrail harnesses install-hook`, and
  `docs/custom-harnesses.md`) with declarative subagent `FieldMap` support,
  bounded recursive JSONL scanning, and `PreToolUse` plus `PostToolUse` /
  `tool_result` hook installation.
- Resumable browser device-code login (`~/.gentrail/pending_logins.json` and
  `setup --login-timeout`), `setup --agent all` multi-agent discovery,
  `setup --strip-args`, live `session_guard` proof-of-work and thrash tracking,
  and built-in local CEL rule packs
  (`gentrail rules install-pack|remove-pack|list`).
- Streaming Antigravity SQLite page reader, streaming protobuf blob decoder, and
  incremental span batching with no fixed per-file or per-session caps.

### Fixed

- Atomically replaced existing binaries in `install.sh` on upgrade instead of
  exiting with a hard stop, preserving the current binary on failed checksum
  verification and never clobbering symlink targets.
- Canonicalized local rules root paths for symlinked macOS `/var` ancestors and
  kept `pi` and `omp` extension upgrades backward-compatible across versions.

## [0.8.10] - 2026-12-23

### Added

- Support for `--agent claude|claude-code|codex|pi|omp|agy|all` on
  `gentrail scan`, matching the dashboard first-run flow.
- `gentrail hooks uninstall` alias for `gentrail hooks remove` and `claude-code`
  agent alias across `hooks`, `verify`, and `scan`.

### Fixed

- Emitted `gentrail setup status: approval-pending` when browser approval times
  out during `gentrail setup`, and included the explicit Codex `/hooks` Trust
  reminder after configuring Codex hooks.

## [0.8.9] - 2026-12-23

### Added

- Automatic history-import cursor invalidation across server org resets
  (`Gentrail-Trace-Epoch`), parser or emitter upgrades (compile-time collector
  source hash), and in-place file rewrites (bounded head and tail content
  hashes, including Antigravity `.db-wal` files).

### Fixed

- Disabled local skip caching whenever an ingest endpoint omits
  `Gentrail-Trace-Epoch`, and aborted immediately with clear retry guidance when
  an org reset happens mid-import.

## [0.8.8] - 2026-12-23

### Added

- Fast gzipped, concurrent, throttled, and resumable bulk history upload with
  per-session streaming, server storage-receipt verification before
  checkpointing, `--all`, `--strip-args`, `--scope`, `--end`, and
  `--reset-cursor`.
- History import support for Antigravity SQLite databases (including active WAL
  and `gen_metadata` usage), Codex JSONL rollouts, and `--agent all`, plus
  zero-session hints pointing to detected harnesses.
- Full CLI-to-TUI parity across SaaS login/disconnect/import/feedback, in-app
  self-update, online/offline doctor checks, `--fault-suite` replay, and custom
  CEL rule editing.
- Automated 200-model pricing table synced from `models.dev`.
- `--nightly`, `--version`, and `--checksums-sha256` flags in `install.sh`.

### Changed

- Separated local hooks from SaaS-connected hooks in `gentrail hooks` and
  `gentrail setup`, made history import opt-in via `--import yes|no`, and
  unified live and historical tool call IDs for single-counting.
- Kept all TUI keybinding hints exclusively in the footer and formatted spend as
  `$12.34`.

### Fixed

- Opened streaming SQLite databases safely, guarded narrow-terminal TUI modal
  bounds, and unblocked release publishing from macOS arm64 runner queues.

## [0.8.7] - 2026-12-22

### Fixed

- Aligned the TUI Scan `Sources` checkbox column using monospaced ASCII `[x]` /
  `[ ]` and removed duplicate inline keybinding hints from the card title.
- Switched release arm64 verification to `macos-14` and `verify-installer` to
  `macos-15-intel` to avoid `macos-15` arm64 runner queue timeouts.

## [0.8.6] - 2026-12-22

### Added

- Live fire-and-forget OTLP tool-call span streaming from `gentrail hook` when
  connected to SaaS.
- Core fixed-footprint data structures (`RingBuffer`, `BitSet64`, `SlotMap`) in
  `src/structures.rs`, adopted in `doctor`, `HarnessRegistry`, and
  `sampled_evidence`.

### Changed

- Switched `sync_sessions` (`login`, `connect`, `sync`) to export individual
  per-session OTLP traces instead of 8 aggregate summary spans.
- Switched `replay`, `history-import`, and custom harness JSONL scanning to
  line-by-line `BufReader` streaming and added streaming read-only SQLite
  support (`agy_database::scan_path`).

### Fixed

- Scoped `gentrail history-import` strictly to the requested `--agent` and last
  30 days, and removed the artificial 500-session cap.
- Removed artificial 200-file directory traversal caps in `replay` and custom
  harness scanning.
- Parsed OTLP `partialSuccess.rejectedSpans` so `history-import` reports
  accepted vs submitted vs rejected spans accurately.

## [0.8.5] - 2026-12-22

### Added

- `gentrail doctor` (offline and read-only by default, with `--online` and
  `--json`) and TUI **Run doctor check** action in `3 Control` for checking
  binary `PATH` status, session readability, hook anomalies, instruction files,
  and SaaS connections.
- `gentrail history-import` (with `--dry-run` and `--json`) and TUI **Import
  session history to SaaS** action to export individual historical JSONL
  sessions as per-session OTLP traces with zero raw transcript text.
- OS keychain credential storage (`credstore`) using macOS Keychain (`security`)
  and Linux Secret Service (`secret-tool`), with automatic fallback to `0600`
  files in headless environments.
- Flushed-out `gentrail feedback` bundle (`--note`, `--stdout`/`--json`) and TUI
  **Export feedback bundle** action including offline `doctor` checks, scan
  summary, environment metadata, and zero raw transcripts.
- `gentrail replay --expression <CEL> --fault-suite` to test proposed CEL rules
  against a synthesized suite of risky and benign agent tool calls before
  installing them.
- Antithesis-style Deterministic Simulation Testing (`src/dst.rs`,
  `tests/dst_swarm.rs`) with structured JSONL pre-observability telemetry,
  binary size and wall-clock tracking, and a fault-injecting mock SaaS server.
- `ast-grep` `no-prod-panic` rule and structured 4-kind LLM fix routing
  (`cel_rule`, `tool_or_hook_fix`, `skill_md`, `agents_md_diff`).

### Changed

- Consolidated GitHub Actions from 6 workflows down to `ci`, `release`, and
  `nightly`.
- Kept all TUI keybinding hints exclusively in the footer and refreshed
  `docs/gentrail.gif` with multi-source sessions.

### Fixed

- Emitted backend-expected OTLP span attributes (`aigentrail.agent.id`,
  `gen_ai.agent.id`, `agent.name`, `gen_ai.agent.name`, `session.id`,
  `gen_ai.operation.name = "invoke_agent"`) so SaaS ingestion accepts traces
  from all harnesses including OMP.

## [0.8.4] - 2026-12-21

### Added

- Data-driven `HarnessRegistry` (`~/.config/gentrail/harnesses.json`) supporting
  custom harnesses alongside Claude Code, Codex, pi, OMP, and Antigravity.
- Extensible `ErrorClassifier` (`~/.config/gentrail/error_rules.json`) and
  read-only `ConfigDiagnostics` flagging stale `/tmp`, `/var/folders`, and
  debug-binary hooks.
- Stage 2 harness-powered LLM scan with impact-first **Safety -> Cost ->
  Efficiency** ordering, explicit security status line, token/cost totals, and
  `stderr` scan progress.
- `gentrail replay` and `gentrail mcp` (`run_scan`, `replay_rule`).

### Fixed

- Skipped unreadable or oversized Antigravity SQLite databases as partial
  coverage instead of aborting the scan.
- Fixed HTTP 400 desktop login fallback for non-Claude/Codex harnesses and
  singularized `1 source` / `1 log` labels.

[0.8.4]: https://github.com/aigentrail/gentrail-local/releases/tag/v0.8.4
[0.8.5]: https://github.com/aigentrail/gentrail-local/compare/v0.8.4...v0.8.5
[0.8.6]: https://github.com/aigentrail/gentrail-local/compare/v0.8.5...v0.8.6
[0.8.7]: https://github.com/aigentrail/gentrail-local/compare/v0.8.6...v0.8.7
[0.8.8]: https://github.com/aigentrail/gentrail-local/compare/v0.8.7...v0.8.8
[unreleased]: https://github.com/aigentrail/gentrail-local/compare/v0.8.8...HEAD
