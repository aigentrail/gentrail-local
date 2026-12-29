//! Whether the work of a session was tested after its last edit.
//!
//! A session is verified when a test passed after its last edit. A build, lint
//! or type check alone is not enough. When another command hides the result of a
//! test, its output is read for the summary of the runner. Whatever can't be
//! read is unknown. Only counts leave this module, and they stay on this
//! computer.

use crate::shell::{
    CheckKind, Unwrapped, basename, check_kind, is_edit_tool, segment_is_shipping, shell_command,
    shell_tokens, unwrap_wrappers,
};
use crate::source::{Source, format_count};
use crate::taxonomy::Log;
use crate::test_output::{
    Runner, runner, shows_failure, shows_failure_of, shows_pass, without_colors,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

const DEPTH_MAX: u8 = 4;
const SEGMENTS_MAX: usize = 64;

/// The time of a call, then its place in the file.
pub(crate) type At = (i64, u32);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Check {
    /// Another command sets the status of the call.
    hidden: bool,
    /// A failed call can only mean that this check failed.
    blamed: bool,
    runner: Runner,
    /// `head` drops the end of the output, where a later failure shows.
    cut: bool,
    /// Set when no test was read, but the text names runners: their bits in
    /// `NAMED`. Such a call counts only if their output says how it ended.
    named: u16,
}

/// What one tool call does that matters here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Act {
    #[default]
    Nothing,
    Edit {
        docs: bool,
    },
    Shell {
        test: Option<Check>,
        /// A build, lint or type check.
        weaker: Option<Check>,
        /// A commit, push or new pull request without a check before it.
        ships: bool,
        /// A command that rewrites files. We don't see which.
        rewrites: bool,
        /// It ends later, so the result of the call says nothing about it.
        background: bool,
        /// Git, a formatter or a generator changes the project without an edit.
        moves: Moves,
    },
    Subagent,
}

impl Act {
    pub(crate) fn of(
        source: Option<Source>,
        name: &str,
        input: Option<&Value>,
        project: Option<&Root>,
    ) -> Self {
        let decoded = input
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .filter(Value::is_object);
        let Some(input) = decoded.as_ref().or(input) else {
            return Self::Nothing;
        };
        let name = if name == "local_shell_call" {
            "shell"
        } else {
            name
        };
        if is_edit_tool(name, input) {
            return edit_of(edited_files(input), project);
        }
        // A cell of omp's `eval` can start a test from Python or JavaScript.
        if source == Some(Source::Omp) && name == "eval" {
            let code = input["code"].as_str().unwrap_or_default();
            return match named_test(code) {
                Some(test) => Self::Shell {
                    test: Some(test),
                    weaker: None,
                    ships: false,
                    rewrites: false,
                    background: false,
                    moves: Moves::Nothing,
                },
                None => Self::Nothing,
            };
        }
        // Claude Code and Codex keep a file for each subagent, so its edits are read.
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "task" | "invoke_subagent" | "subagent" | "agent" | "spawn_agent" | "swarm"
        ) && !matches!(source, Some(Source::Claude | Source::Codex))
        {
            return Self::Subagent;
        }
        // Codex gives some commands as a list of words.
        let words: Vec<&str> = ["command", "cmd"]
            .iter()
            .find_map(|key| input[*key].as_array())
            .map(|words| words.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let joined = match words.as_slice() {
            [] => None,
            ["apply_patch", patch, ..] => return edit_of(patched_files(patch), project),
            ["bash" | "sh" | "zsh", "-c" | "-lc", script] => Some(json!({"command": script})),
            words => Some(json!({"command": words.join(" ")})),
        };
        let Some(command) = shell_command(name, joined.as_ref().unwrap_or(input)) else {
            return Self::Nothing;
        };
        let mut act = shell_act(command, project);
        if let Self::Shell { background, .. } = &mut act {
            *background |= input["run_in_background"] == true || input["async"] == true;
        }
        act
    }
}

fn is_docs(path: &str) -> bool {
    let path = path.trim().to_ascii_lowercase();
    [".md", ".markdown", ".rst", ".adoc"]
        .iter()
        .any(|end| path.ends_with(end))
}

/// Not a file of the project's work: a file in a temporary folder or in omp's
/// `local://` space, or an omp address that sends a message (`agent://`),
/// controls a job (`proc://`) or changes a setting (`cfg://`). A relative path
/// never is one, and neither is a file of a project that itself is in a temporary
/// folder.
pub(crate) fn is_scratch(path: &str, project: Option<&Root>) -> bool {
    is_temporary(path) && !project.is_some_and(|project| project.holds(path))
}

/// A project in a temporary folder. Its path isn't kept, only a hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Root {
    folder: [u8; 16],
    length: usize,
}

impl Root {
    /// `None` for any other project, which needs no exception.
    pub(crate) fn of(project: &str) -> Option<Self> {
        let folder = Self::plain(project).trim_end_matches('/');
        // The temporary folder itself is one too.
        is_temporary(&format!("{folder}/")).then(|| Self {
            folder: id_key(folder),
            length: folder.len(),
        })
    }

    /// macOS has two names for the same folder.
    pub(crate) fn plain(path: &str) -> &str {
        path.strip_prefix("/private")
            .filter(|path| path.starts_with("/tmp") || path.starts_with("/var/"))
            .unwrap_or(path)
    }

    fn holds(&self, path: &str) -> bool {
        self.below(path).is_some()
    }

    /// The part of a path below the project, with the `/` before it.
    fn below<'a>(&self, path: &'a str) -> Option<&'a str> {
        let (folder, below) = Self::plain(path).split_at_checked(self.length)?;
        (below.starts_with('/') && id_key(folder) == self.folder).then_some(below)
    }
}

fn is_temporary(path: &str) -> bool {
    [
        "/tmp/",
        "/private/tmp/",
        "/var/folders/",
        "/private/var/folders/",
        "local://",
        "agent://",
        "proc://",
        "cfg://",
    ]
    .iter()
    .any(|start| path.starts_with(start))
        && !path.contains("/../")
}

/// The path in omp's header `[PATH]` or `[PATH#TAG]`. Other text stays as it is.
pub(crate) fn unwrap_header(path: &str) -> &str {
    let path = path.trim();
    let Some(inner) = path.strip_prefix('[').and_then(|it| it.strip_suffix(']')) else {
        return path;
    };
    match inner.rsplit_once('#') {
        Some((name, tag)) if tag.len() == 4 && tag.bytes().all(|b| b.is_ascii_hexdigit()) => name,
        Some(_) => path,
        None => inner,
    }
}

/// What a change of these files is. Without a name it counts as an edit of code.
pub(crate) fn edit_of<'a>(files: impl IntoIterator<Item = &'a str>, root: Option<&Root>) -> Act {
    let (mut named, mut project, mut docs) = (false, false, true);
    for file in files {
        named = true;
        let file = unwrap_header(file);
        if !is_scratch(file, root) {
            project = true;
            docs &= is_docs(file);
        }
    }
    if named && !project {
        Act::Nothing
    } else {
        Act::Edit {
            docs: project && docs,
        }
    }
}

/// The files that the input of an edit tool names.
pub(crate) fn edited_files(input: &Value) -> Vec<&str> {
    let path = [
        "file_path",
        "path",
        "TargetFile",
        "Path",
        "file",
        "filename",
        "notebook_path",
    ]
    .iter()
    .find_map(|key| input[*key].as_str());
    if let Some(path) = path {
        // omp's patch mode can give the file another name.
        let renames = input["edits"].as_array().into_iter().flatten();
        return std::iter::once(input)
            .chain(renames)
            .filter_map(|edit| edit["rename"].as_str())
            .chain([path])
            .collect();
    }
    let patch = input
        .as_str()
        .or_else(|| input["input"].as_str())
        .or_else(|| input["patch"].as_str())
        .unwrap_or_default();
    patched_files(patch)
}

/// The files that a patch names, in the format of its first line: omp's
/// `[PATH#TAG]` or `@@:open PATH`, or `apply_patch`.
fn patched_files(patch: &str) -> Vec<&str> {
    let first = patch
        .lines()
        .find(|line| !line.trim().is_empty() && !line.starts_with("*** Begin Patch"))
        .unwrap_or_default();
    let files = patch.lines().filter_map(|line| {
        if first.starts_with('[') {
            // A header that we can't read stays whole, so it counts as code.
            line.starts_with('[')
                .then_some(line)
                .or_else(|| line.trim().strip_prefix("MV ").map(unquote))
        } else if first.starts_with("@@:open ") {
            line.strip_prefix("@@:open ")
        } else {
            [
                "*** Update File: ",
                "*** Add File: ",
                "*** Delete File: ",
                "*** Move to: ",
            ]
            .iter()
            .find_map(|head| line.strip_prefix(head))
        }
    });
    files.collect()
}

fn unquote(path: &str) -> &str {
    path.trim().trim_matches(['"', '\''])
}

/// One command and the operator that follows it.
struct Segment {
    words: Vec<String>,
    /// The files that its output goes to.
    targets: Vec<String>,
    then: &'static str,
}

fn segments(command: &str, depth: u8, out: &mut Vec<Segment>) {
    if depth >= DEPTH_MAX {
        return;
    }
    let (mut words, mut targets) = (Vec::new(), Vec::new());
    let mut redirected = false;
    let mut tokens = shell_tokens(command, true).into_iter();
    loop {
        let token = tokens.next();
        let then = match &token {
            Some(token) if !token.operator => {
                if std::mem::take(&mut redirected) {
                    targets.push(token.text.clone());
                } else if let Some(start) = token.target {
                    let target = token.text[start..].trim_start_matches(['>', '|']);
                    let file = target.trim_start_matches('&');
                    redirected = file.is_empty();
                    // `2>&1` and `2>&-` write no file.
                    let stream = file
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'-');
                    if !redirected && !(stream && target.starts_with('&')) {
                        targets.push(file.to_owned());
                    }
                }
                words.push(token.text.clone());
                continue;
            }
            Some(token) => match token.text.as_str() {
                "&&" => "&&",
                "||" => "||",
                "|" => "|",
                "&" => "&",
                _ => ";",
            },
            None => "",
        };
        // Its file is missing, so it is unknown.
        if redirected {
            targets.push(String::new());
        }
        if out.len() >= SEGMENTS_MAX {
            return;
        }
        match unwrap_wrappers(&words) {
            Unwrapped::Script(script) => {
                segments(script, depth + 1, out);
                if let Some(last) = out.last_mut() {
                    last.targets.append(&mut targets);
                }
            }
            Unwrapped::Words([]) => {}
            Unwrapped::Words(words) => out.push(Segment {
                words: words.to_vec(),
                targets: std::mem::take(&mut targets),
                then: "",
            }),
        }
        // A line break or the end after an operator doesn't replace it.
        if let Some(last) = out.last_mut()
            && (last.then.is_empty() || (words.is_empty() && !matches!(then, ";" | "")))
        {
            last.then = then;
        }
        words.clear();
        targets.clear();
        redirected = false;
        if token.is_none() {
            return;
        }
    }
}

fn ships(words: &[String]) -> bool {
    let program = words.first().map(|word| basename(word));
    segment_is_shipping(words)
        && (program == Some("git")
            || (program == Some("gh") && words.iter().any(|word| word == "create")))
}

fn rewrites(words: &[String], project: Option<&Root>) -> bool {
    let code = |path: &str| {
        !is_scratch(path, project)
            && path.rsplit_once('.').is_some_and(|(_, end)| {
                matches!(
                    end,
                    "rs" | "go"
                        | "py"
                        | "js"
                        | "ts"
                        | "tsx"
                        | "jsx"
                        | "java"
                        | "kt"
                        | "c"
                        | "h"
                        | "cc"
                        | "cpp"
                        | "rb"
                        | "php"
                        | "swift"
                        | "sh"
                        | "nix"
                        | "toml"
                        | "sql"
                        | "html"
                        | "css"
                )
            })
    };
    let Some((first, rest)) = words.split_first() else {
        return false;
    };
    let in_place = |flag: &String| flag.starts_with("-i") || flag.starts_with("--in-place");
    match basename(first) {
        "sed" if rest.iter().any(in_place) => return true,
        "perl" if rest.iter().any(|flag| flag == "-i" || flag == "-pi") => return true,
        "apply_patch" | "patch" => return true,
        "git" if rest.first().is_some_and(|sub| sub == "apply") => return true,
        _ => {}
    }
    words.iter().enumerate().any(|(index, word)| {
        word.strip_prefix('>').is_some_and(|target| {
            let target = target.trim_start_matches(['>', '|']);
            if target.is_empty() {
                words.get(index + 1).is_some_and(|next| code(next))
            } else {
                code(target)
            }
        })
    })
}

/// What a command can change in the project without an edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum Moves {
    Nothing,
    /// Such as a new commit. The files stay as they are.
    Commits,
    Files,
}

fn moves(words: &[String]) -> Moves {
    let word = |at: usize| words.get(at).map_or("", String::as_str);
    match (basename(word(0)), word(1)) {
        (
            "git",
            "" | "status" | "log" | "diff" | "show" | "blame" | "grep" | "rev-parse" | "ls-files",
        ) => Moves::Nothing,
        ("git", "add" | "commit" | "push" | "fetch" | "tag" | "branch") => Moves::Commits,
        ("git" | "gofmt" | "rustfmt" | "prettier" | "nixfmt", _)
        | ("cargo" | "go" | "nix", "fmt" | "generate") => Moves::Files,
        _ => Moves::Nothing,
    }
}

/// What `xargs` starts, or the words themselves.
fn behind_xargs(words: &[String]) -> &[String] {
    let [first, rest @ ..] = words else {
        return words;
    };
    if basename(first) != "xargs" {
        return words;
    }
    let mut words = rest;
    while let [flag, rest @ ..] = words
        && flag.starts_with('-')
    {
        let has_value = matches!(
            flag.as_str(),
            "-I" | "-J" | "-L" | "-n" | "-P" | "-R" | "-S" | "-s" | "-d" | "-E" | "-a"
        ) || matches!(
            flag.as_str(),
            "--max-args" | "--max-procs" | "--max-lines" | "--delimiter" | "--arg-file"
        );
        words = rest.get(usize::from(has_value)..).unwrap_or_default();
    }
    match unwrap_wrappers(words) {
        Unwrapped::Words(program) => program,
        Unwrapped::Script(_) => words,
    }
}

/// A Git command or formatter that only shows something. [`moves`] knows few.
fn only_shows(words: &[String]) -> bool {
    let has = |starts: &[&str]| {
        let mut words = words.iter();
        words.any(|word| starts.iter().any(|start| word.starts_with(start)))
    };
    let short = |flag: char| {
        let mut words = words.iter();
        words.any(|word| word.starts_with('-') && !word.starts_with("--") && word.contains(flag))
    };
    match (
        basename(words.first().map_or("", String::as_str)),
        words.get(1).map_or("", String::as_str),
    ) {
        ("git", _) => git_shows(&words[1..]),
        ("gofmt", _) => !has(&["-w", "--w"]),
        ("prettier", _) => !short('w') && !has(&["--write"]),
        ("rustfmt" | "nixfmt", _) | ("cargo", "fmt") => has(&["--check"]),
        _ => false,
    }
}

/// The same for the words after `git`.
fn git_shows(mut words: &[String]) -> bool {
    // The flags before the command. A setting (`-c`) can start a program.
    while let [flag, rest @ ..] = words
        && flag.starts_with('-')
    {
        let known = |flags: &[&str]| flags.contains(&flag.split('=').next().unwrap_or_default());
        let skip = if known(&["-C", "--git-dir", "--work-tree", "--namespace"]) {
            usize::from(!flag.contains('='))
        } else if known(&["--no-pager", "-P", "--no-optional-locks", "--version"]) {
            0
        } else {
            return false;
        };
        words = rest.get(skip..).unwrap_or_default();
    }
    let Some((command, rest)) = words.split_first() else {
        return true;
    };
    let first = rest.first().map_or("", String::as_str);
    let only = |flags: &[&str]| rest.iter().all(|word| flags.contains(&word.as_str()));
    if rest.iter().any(|word| word.starts_with("--output")) {
        return false;
    }
    match command.as_str() {
        "status" | "log" | "diff" | "show" | "blame" | "grep" | "rev-parse" | "ls-files"
        | "rev-list" | "ls-tree" | "ls-remote" | "cat-file" | "show-ref" | "for-each-ref"
        | "merge-base" | "name-rev" | "describe" | "check-ignore" | "version" | "help" => true,
        "branch" => only(&[
            "--show-current",
            "--list",
            "--all",
            "--remotes",
            "-a",
            "-r",
            "-v",
            "-vv",
        ]),
        "tag" => matches!(first, "" | "-l" | "--list"),
        "remote" => only(&["-v", "--verbose"]) || matches!(first, "show" | "get-url"),
        "reflog" => matches!(first, "" | "show"),
        "stash" => matches!(first, "list" | "show"),
        "worktree" => first == "list",
        "config" => {
            let mut rest = rest.iter().map(String::as_str);
            let first = rest
                .find(|word| !matches!(*word, "--global" | "--local" | "--system" | "--worktree"));
            matches!(
                first,
                Some("get" | "list" | "--get" | "--get-all" | "--get-regexp" | "--list" | "-l")
            )
        }
        _ => false,
    }
}

/// Whether a program that mostly only reads was told to write a file.
fn has_writing_flag(program: &str, words: &[String]) -> bool {
    let args = words.get(1..).unwrap_or_default();
    let any = |starts: &[&str]| {
        let mut args = args.iter();
        args.any(|arg| starts.iter().any(|start| arg.starts_with(start)))
    };
    let word = |at: usize| words.get(at).map_or("", String::as_str);
    any(&["--fix"])
        || match program {
            "sort" => {
                any(&["--o"])
                    || args.iter().any(|arg| {
                        arg.starts_with('-') && !arg.starts_with("--") && arg.contains('o')
                    })
            }
            "find" => any(&["-exec", "-delete", "-ok", "-fprint", "-fls"]),
            // A program for it can print into a file or start a command.
            "awk" => {
                any(&["-f", "-i", "--file", "--include"])
                    || args.iter().any(|arg| {
                        arg.contains("system(")
                            || (arg.contains("print") && arg.contains(['>', '|']))
                    })
            }
            "gh" => !matches!(
                (word(1), word(2)),
                (
                    "pr" | "issue" | "run" | "release" | "repo" | "workflow",
                    "view" | "list" | "status" | "checks" | "diff" | "watch"
                ) | ("search" | "status" | "api", _)
            ),
            _ => false,
        }
}

/// Whether nothing in this segment can change a file, as far as its own words show.
/// Git and the formatters are judged on their own.
fn is_harmless(segment: &Segment, project: Option<&Root>) -> bool {
    let words = behind_xargs(&segment.words);
    let program = words.first().map_or("", |word| basename(word));
    let known = matches!(
        program,
        "" | "git"
            | "gofmt"
            | "prettier"
            | "rustfmt"
            | "nixfmt"
            | "true"
            | "set"
            | "export"
            | "sort"
            | "find"
            | "uniq"
            | "cut"
            | "tr"
            | "jq"
            | "test"
            | "["
    );
    // The output of another command can be part of a word.
    !words
        .iter()
        .any(|word| word.contains("$(") || word.contains('`'))
        && !has_writing_flag(program, words)
        && (known
            || moves(words) != Moves::Nothing
            || only_reads(words)
            || check_kind(words).is_some())
        && segment
            .targets
            .iter()
            .all(|file| file == "/dev/null" || is_scratch(file, project))
}

const NAMED: [(&str, Runner); 11] = [
    ("pytest", Runner::Pytest),
    ("unittest", Runner::Unittest),
    ("vitest", Runner::Js),
    ("vitest.mjs", Runner::Js),
    ("jest", Runner::Js),
    ("jest.js", Runner::Js),
    ("cargo test", Runner::Cargo),
    ("cargo nextest", Runner::Cargo),
    ("go test", Runner::Go),
    ("bun test", Runner::Bun),
    ("node --test", Runner::Node),
];

/// Whether `text` has `word`, not as a part of a longer name.
fn has_word(text: &str, word: &str) -> bool {
    let edge = |c: char| c.is_whitespace() || "\"'`()[]{};|&".contains(c);
    text.match_indices(word).any(|(at, _)| {
        // `!pytest` of a cell and `.venv/bin/pytest` start a word too.
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|c| edge(c) || "!/".contains(c))
            && text[at + word.len()..].chars().next().is_none_or(edge)
    })
}

/// The test that a text may run, such as a shell function, `ssh` or a cell.
fn named_test(text: &str) -> Option<Check> {
    let named = NAMED
        .iter()
        .enumerate()
        .filter(|(_, (word, _))| has_word(text, word))
        .fold(0, |bits, (at, _)| bits | 1 << at);
    (named != 0).then(|| Check {
        hidden: true,
        cut: has_word(text, "head"),
        named,
        ..Check::default()
    })
}

/// A command that only shows text, which can hold the summary of an old run.
fn only_reads(words: &[String]) -> bool {
    let word = |at: usize| words.get(at).map_or("", String::as_str);
    match basename(word(0)) {
        "cat" | "less" | "more" | "head" | "tail" | "grep" | "rg" | "awk" | "ls" | "wc" | "cd"
        | "pwd" | "sleep" => true,
        // `echo "$(pytest)"` runs the test.
        "echo" | "printf" => !words.iter().any(|word| word.contains("$(")),
        "sed" => word(1) == "-n",
        "git" => matches!(word(1), "log" | "show" | "diff" | "grep"),
        // It shows the logs of CI and runs nothing here.
        "gh" => true,
        "docker" | "kubectl" => word(1) == "logs",
        _ => false,
    }
}

fn shell_act(command: &str, project: Option<&Root>) -> Act {
    let mut all = Vec::new();
    segments(command, 0, &mut all);
    // A script in a temporary folder is no test, unless the project is there.
    if let Some(project) = project {
        for word in all.iter_mut().flat_map(|segment| &mut segment.words) {
            if let Some(below) = project.below(word) {
                *word = format!(".{below}");
            }
        }
    }
    // A line break or `;` at the end changes nothing.
    if let Some(last) = all.last_mut()
        && last.then == ";"
    {
        last.then = "";
    }
    let harmless = |words: &[String]| {
        check_kind(words).is_some()
            || words.first().is_some_and(|word| {
                matches!(
                    basename(word),
                    "cd" | "export" | "echo" | "printf" | "true" | "pwd" | "set" | "source" | "."
                )
            })
    };
    let (mut test, mut weaker, mut shipped, mut rewritten) = (None, None, false, false);
    let (mut checked, mut moved) = (false, Moves::Nothing);
    // Next to something that can change a file, a command that only shows something
    // can be what names the file.
    let shows = all.iter().all(|segment| is_harmless(segment, project));
    for (index, segment) in all.iter().enumerate() {
        let program = behind_xargs(&segment.words);
        rewritten |= rewrites(program, project);
        let behind = program.len() < segment.words.len();
        if !((shows || behind) && only_shows(program)) {
            moved = moved.max(moves(program));
        }
        if ships(&segment.words) && !checked {
            shipped = true;
        }
        let Some(kind) = check_kind(&segment.words) else {
            continue;
        };
        checked = true;
        // The commands joined to this one with `&&`.
        let start = all[..index]
            .iter()
            .rposition(|other| other.then != "&&")
            .map_or(0, |at| at + 1);
        let check = Check {
            hidden: all[index..]
                .iter()
                .any(|other| !matches!(other.then, "&&" | ""))
                || (start > 0 && all[start - 1].then == "||"),
            blamed: all[start..].iter().all(|other| harmless(&other.words)),
            runner: runner(&segment.words),
            cut: all[index + 1..]
                .iter()
                .any(|other| basename(&other.words[0]) == "head"),
            named: 0,
        };
        *(match kind {
            CheckKind::Test => &mut test,
            CheckKind::Weaker => &mut weaker,
        }) = Some(check);
    }
    if test.is_none() && !all.iter().all(|segment| only_reads(&segment.words)) {
        test = named_test(command);
    }
    if test.is_none() && weaker.is_none() && !shipped && !rewritten && moved == Moves::Nothing {
        return Act::Nothing;
    }
    Act::Shell {
        test,
        weaker,
        ships: shipped,
        rewrites: rewritten,
        // A commit or push in the same call still counts.
        background: !shipped && all.last().is_some_and(|last| last.then == "&"),
        moves: moved,
    }
}

const PASSED: usize = 0;
const FAILED: usize = 1;
const HIDDEN: usize = 2;
const NO_RESULT: usize = 3;

/// What the output shows about a test when the status of its call doesn't.
fn read_test(check: Check, call_failed: bool, output: &str) -> usize {
    // Older Codex records wrap the output in JSON.
    let wrapped = output
        .starts_with('{')
        .then(|| serde_json::from_str::<Value>(output).ok())
        .flatten();
    let output = wrapped
        .as_ref()
        .and_then(|value| value["output"].as_str())
        .unwrap_or(output);
    let text = without_colors(output);
    // Claude Code keeps only the start of a long output, as `head` does.
    let cut =
        check.cut || text.contains("<persisted-output>") || text.contains(" lines truncated] ...");
    let named = || {
        let bits = check.named;
        let all = NAMED.iter().enumerate();
        all.filter(move |(at, _)| bits & (1 << at) != 0)
            .map(|(_, (_, runner))| *runner)
    };
    let (failure, pass) = if check.named == 0 {
        (shows_failure(&text), shows_pass(check.runner, &text))
    } else {
        (
            named().any(|runner| shows_failure_of(runner, &text)),
            named().any(|runner| shows_pass(runner, &text)),
        )
    };
    if failure {
        FAILED
    } else if !call_failed && !cut && pass {
        PASSED
    } else {
        HIDDEN
    }
}

/// How a session file relates to its parent session, if any.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Identity {
    #[default]
    Unknown,
    /// A main session file (may also contain inline Claude sidechain entries).
    Main { id: Option<[u8; 16]> },
    /// Sidechain entries seen before any main entry in the same file.
    /// Promotes to `Main` if a main entry appears later in the file.
    Sidechain {
        id: Option<[u8; 16]>,
        parent: Option<[u8; 16]>,
    },
    /// Explicitly marked as a subagent file by the agent or directory layout.
    Subagent { parent: Option<[u8; 16]> },
}

#[derive(Serialize, Deserialize)]
struct TimelineWire {
    id: Option<[u8; 16]>,
    parent: Option<[u8; 16]>,
    main: bool,
    subagent: bool,
    edit: Option<At>,
    docs: bool,
    test: [Option<At>; 4],
    weaker: [Option<At>; 4],
    unchecked_ship: Option<At>,
    unseen: Option<At>,
    delegated: Option<At>,
    #[serde(default, skip_serializing_if = "Log::is_empty")]
    log: Log,
}

impl From<TimelineWire> for Timeline {
    fn from(wire: TimelineWire) -> Self {
        let empty = id_key("");
        let parent = wire.parent.filter(|key| *key != empty);
        let identity = if wire.subagent {
            Identity::Subagent { parent }
        } else if wire.main {
            Identity::Main { id: wire.id }
        } else if wire.parent.is_some() {
            Identity::Sidechain {
                id: wire.id,
                parent,
            }
        } else if wire.id.is_some() {
            Identity::Main { id: wire.id }
        } else {
            Identity::Unknown
        };
        Self {
            identity,
            edit: wire.edit,
            docs: wire.docs,
            test: wire.test,
            weaker: wire.weaker,
            unchecked_ship: wire.unchecked_ship,
            unseen: wire.unseen,
            delegated: wire.delegated,
            log: wire.log,
        }
    }
}

impl From<Timeline> for TimelineWire {
    fn from(timeline: Timeline) -> Self {
        let (id, parent, main, subagent) = match timeline.identity {
            Identity::Unknown => (None, None, false, false),
            Identity::Main { id } => (id, None, true, false),
            Identity::Sidechain { id, parent } => {
                (id, Some(parent.unwrap_or_else(|| id_key(""))), false, false)
            }
            Identity::Subagent { parent } => (None, parent, false, true),
        };
        Self {
            id,
            parent,
            main,
            subagent,
            edit: timeline.edit,
            docs: timeline.docs,
            test: timeline.test,
            weaker: timeline.weaker,
            unchecked_ship: timeline.unchecked_ship,
            unseen: timeline.unseen,
            delegated: timeline.delegated,
            log: timeline.log,
        }
    }
}

/// What one session file recorded, as the latest time of each kind of event.
/// The files of a session and of its subagents add up in any order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "TimelineWire", into = "TimelineWire")]
pub struct Timeline {
    identity: Identity,
    /// Latest edit of code. An edit of docs can't break what a test showed.
    edit: Option<At>,
    docs: bool,
    /// Latest passed, failed, hidden and unrecorded test.
    test: [Option<At>; 4],
    weaker: [Option<At>; 4],
    unchecked_ship: Option<At>,
    /// Something that can change files and that we can't read.
    unseen: Option<At>,
    /// Latest call of a subagent. Its edits are unseen without its file.
    delegated: Option<At>,
    /// What the file did again, and when it changed files.
    pub(crate) log: Log,
}

/// omp calls a session file `<time>_<id>.jsonl`. The files of its subagents are
/// in the folder beside it, `<time>_<id>/<name>.jsonl`.
fn is_omp_session(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.get(4) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && name.contains('_')
}

/// The session that a file of an omp subagent belongs to. A subagent can have
/// subagents, so the outermost folder counts.
pub(crate) fn omp_parent(path: &Path) -> Option<&str> {
    path.ancestors()
        .skip(1)
        .filter_map(|folder| folder.file_name()?.to_str())
        // Folders above the history can have any name.
        .take_while(|name| *name != "sessions")
        .filter(|name| is_omp_session(name))
        .last()
}

fn id_key(id: &str) -> [u8; 16] {
    let mut key = [0; 16];
    key.copy_from_slice(&Sha256::digest(id.as_bytes())[..16]);
    key
}

fn non_empty_key(id: Option<&str>) -> Option<[u8; 16]> {
    id.filter(|value| !value.is_empty()).map(id_key)
}

impl Timeline {
    /// Notes a main-session record for `id`.
    pub(crate) fn identify_main(&mut self, id: Option<&str>) {
        let new_id = id.map(id_key);
        self.identity = match self.identity {
            Identity::Subagent { parent } => Identity::Subagent { parent },
            Identity::Unknown => Identity::Main { id: new_id },
            Identity::Main { id: prev } | Identity::Sidechain { id: prev, .. } => Identity::Main {
                id: new_id.or(prev),
            },
        };
    }

    /// Notes a sidechain record for `id` with optional `parent` session id.
    pub(crate) fn identify_sidechain(&mut self, id: Option<&str>, parent: Option<&str>) {
        let new_id = id.map(id_key);
        let new_parent = non_empty_key(parent);
        self.identity = match self.identity {
            Identity::Unknown => Identity::Sidechain {
                id: new_id,
                parent: new_parent,
            },
            Identity::Sidechain {
                id: prev_id,
                parent: prev_parent,
            } => Identity::Sidechain {
                id: new_id.or(prev_id),
                parent: new_parent.or(prev_parent),
            },
            Identity::Main { id: prev_id } => Identity::Main {
                id: new_id.or(prev_id),
            },
            Identity::Subagent {
                parent: prev_parent,
            } => Identity::Subagent {
                parent: new_parent.or(prev_parent),
            },
        };
    }

    pub(crate) fn mark_subagent(&mut self, parent: Option<&str>) {
        self.identity = Identity::Subagent {
            parent: non_empty_key(parent),
        };
    }

    /// Finds the session of an omp file by its place, since omp doesn't name it in
    /// the file. A file that is already known keeps its session.
    pub(crate) fn place(&mut self, path: &Path) {
        let needs_place = matches!(
            self.identity,
            Identity::Unknown
                | Identity::Main { id: None }
                | Identity::Sidechain {
                    id: None,
                    parent: None,
                }
                | Identity::Subagent { parent: None }
        );
        if !needs_place {
            return;
        }
        if let Some(session) = omp_parent(path) {
            self.mark_subagent(Some(session));
        } else if !self.is_subagent()
            && let Some((session, _)) = path
                .file_name()
                .and_then(|name| name.to_str()?.split_once(".jsonl"))
        {
            self.identity = Identity::Main {
                id: Some(id_key(session)),
            };
        }
    }

    pub(crate) fn is_subagent(&self) -> bool {
        matches!(
            self.identity,
            Identity::Sidechain { .. } | Identity::Subagent { .. }
        )
    }

    /// The start of the next part of the same file. A subagent stays one, because
    /// only the first record or the place of the file says so.
    pub(crate) fn next_part(&self) -> Self {
        let identity = match self.identity {
            Identity::Subagent { .. } => self.identity,
            _ => Identity::Unknown,
        };
        Self {
            identity,
            ..Self::default()
        }
    }

    /// The file has records of its own, so a subagent in it has another context.
    pub(crate) fn has_main(&self) -> bool {
        matches!(self.identity, Identity::Main { .. })
    }

    fn main_id(&self) -> Option<[u8; 16]> {
        match self.identity {
            Identity::Main { id } => id,
            Identity::Unknown | Identity::Sidechain { .. } | Identity::Subagent { .. } => None,
        }
    }

    fn parent_id(&self) -> Option<[u8; 16]> {
        match self.identity {
            Identity::Sidechain { parent, .. } | Identity::Subagent { parent } => parent,
            Identity::Unknown | Identity::Main { .. } => None,
        }
    }

    pub(crate) fn unseen(&mut self, at: At) {
        self.unseen = self.unseen.max(Some(at));
        self.log.change(at.0);
    }

    /// Adds a call with its result. `failed` is `None` without a result.
    pub(crate) fn add(&mut self, act: &Act, at: At, failed: Option<bool>, output: &str) {
        // A command that was turned down or not found didn't run its check.
        let never_ran = failed == Some(true)
            && matches!(act, Act::Shell { .. })
            && (output.starts_with("The user doesn't want to proceed")
                || output.starts_with("[Request interrupted")
                || output.contains("command not found"));
        let failed = failed.filter(|_| !never_ran);
        if matches!(act, Act::Edit { .. }) && failed != Some(true)
            || matches!(act, Act::Shell { moves, .. } if *moves > Moves::Nothing)
        {
            self.log.change(at.0);
        }
        match *act {
            Act::Nothing => {}
            Act::Subagent => self.delegated = self.delegated.max(Some(at)),
            // A failed edit changed nothing.
            Act::Edit { docs: true } if failed != Some(true) => self.docs = true,
            Act::Edit { docs: false } if failed != Some(true) => {
                self.edit = self.edit.max(Some(at));
            }
            Act::Edit { .. } => {}
            Act::Shell {
                test,
                weaker,
                ships,
                rewrites,
                background,
                ..
            } => {
                if rewrites {
                    self.unseen(at);
                }
                let failed = failed.filter(|_| !background);
                let outcome = |check: Check| match failed {
                    None => NO_RESULT,
                    Some(_) if check.hidden => HIDDEN,
                    Some(false) => PASSED,
                    Some(true) if check.blamed => FAILED,
                    Some(true) => HIDDEN,
                };
                if let Some(check) = test {
                    let mut found = outcome(check);
                    if found == HIDDEN {
                        found = read_test(check, failed == Some(true), output);
                    }
                    // A runner that is only named counts with a clear result.
                    if check.named == 0 || matches!(found, PASSED | FAILED) {
                        let slot = &mut self.test[found];
                        *slot = (*slot).max(Some(at));
                    }
                }
                if let Some(check) = weaker {
                    let slot = &mut self.weaker[outcome(check)];
                    *slot = (*slot).max(Some(at));
                }
                let edit = self.edit;
                let checked_before = self
                    .test
                    .iter()
                    .chain(&self.weaker)
                    .any(|check| *check > edit && *check < Some(at));
                if ships && failed == Some(false) && !checked_before {
                    self.unchecked_ship = self.unchecked_ship.max(Some(at));
                }
            }
        }
    }

    fn merge(&mut self, other: &Self) {
        self.edit = self.edit.max(other.edit);
        self.docs |= other.docs;
        for (mine, theirs) in self.test.iter_mut().zip(other.test) {
            *mine = (*mine).max(theirs);
        }
        for (mine, theirs) in self.weaker.iter_mut().zip(other.weaker) {
            *mine = (*mine).max(theirs);
        }
        self.unchecked_ship = self.unchecked_ship.max(other.unchecked_ship);
        self.unseen = self.unseen.max(other.unseen);
        // The files of the subagents are here, so their edits are known.
        self.delegated = None;
    }

    /// `None` for a session without an edit.
    fn state(&self) -> Option<State> {
        let Some(edit) = self.edit else {
            return self.docs.then_some(State::Unknown(Reason::OnlyDocsEdited));
        };
        let after = |at: Option<At>| at.filter(|at| *at > edit);
        let test = self.test.map(after);
        let weaker = self.weaker.map(after);
        let last_test = test.into_iter().max().flatten();
        let last_weaker = weaker.into_iter().max().flatten();
        let shipped = after(self.unchecked_ship).is_some();
        // A failed build or lint counts until another check comes after it.
        let weaker_failed = weaker[FAILED].is_some()
            && [weaker[PASSED], weaker[HIDDEN], weaker[NO_RESULT], last_test]
                .into_iter()
                .all(|other| other < weaker[FAILED]);
        let failed = (test[FAILED].is_some() && test[FAILED] == last_test) || weaker_failed;
        let state = if failed || (shipped && last_test.is_none() && last_weaker.is_none()) {
            State::NotVerified
        } else if let Some(last) = last_test {
            if test[HIDDEN] == Some(last) {
                State::Unknown(Reason::ResultHidden)
            } else if test[NO_RESULT] == Some(last) {
                State::Unknown(Reason::NoResultRecorded)
            } else if shipped {
                // Committed before any check, tested afterwards: the two rules disagree.
                State::Unknown(Reason::NoCheckSeen)
            } else {
                State::Verified
            }
        } else {
            State::Unknown(match last_weaker {
                _ if weaker[PASSED].is_some() => Reason::WeakerCheckOnly,
                None => Reason::NoCheckSeen,
                last if weaker[HIDDEN] == last => Reason::ResultHidden,
                _ => Reason::NoResultRecorded,
            })
        };
        let judged = last_test.max(last_weaker).unwrap_or(edit);
        let unseen = self.unseen.max(self.delegated);
        Some(match state {
            State::Verified | State::NotVerified if unseen > Some(judged) => {
                State::Unknown(Reason::IncompleteData)
            }
            state => state,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum State {
    Verified,
    NotVerified,
    Unknown(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    NoCheckSeen,
    ResultHidden,
    WeakerCheckOnly,
    NoResultRecorded,
    OnlyDocsEdited,
    IncompleteData,
}

impl Reason {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::NoCheckSeen => "no check seen",
            Self::ResultHidden => "result hidden",
            Self::WeakerCheckOnly => "only a build or lint",
            Self::NoResultRecorded => "no result recorded",
            Self::OnlyDocsEdited => "only docs edited",
            Self::IncompleteData => "incomplete data",
        }
    }
}

/// The sessions with edits, by whether a test passed after the last one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub verified: u64,
    pub not_verified: u64,
    pub unknown: BTreeMap<Reason, u64>,
}

/// The place of the session that each file belongs to. The files of subagents
/// belong to the session above them. Without it, a file stands for itself.
pub(crate) fn sessions_of(timelines: &[(Source, Timeline)]) -> Vec<usize> {
    let ids: BTreeMap<_, _> = timelines
        .iter()
        .enumerate()
        .filter_map(|(index, (source, timeline))| Some(((*source, timeline.main_id()?), index)))
        .collect();
    let above = |(index, (source, timeline)): (usize, &(Source, Timeline))| {
        timeline
            .parent_id()
            .and_then(|id| ids.get(&(*source, id)).copied())
            .unwrap_or(index)
    };
    timelines.iter().enumerate().map(above).collect()
}

/// The state of each session with an edit, at the place of its own file in
/// `timelines`. The files of its subagents add to it. A subagent without a
/// session above it is at its own place.
pub(crate) fn states<'a>(
    timelines: impl Iterator<Item = (Source, &'a Timeline)> + Clone,
) -> BTreeMap<usize, State> {
    let mut sessions = BTreeMap::<usize, Timeline>::new();
    let mut ids = BTreeMap::new();
    for (index, (source, timeline)) in timelines.clone().enumerate() {
        if !timeline.is_subagent() {
            if let Some(id) = timeline.main_id() {
                ids.insert((source, id), index);
            }
            sessions.insert(index, timeline.clone());
        }
    }
    let mut states = BTreeMap::new();
    for (index, (source, timeline)) in timelines
        .enumerate()
        .filter(|(_, (_, timeline))| timeline.is_subagent())
    {
        let above = timeline.parent_id().and_then(|id| ids.get(&(source, id)));
        match above.and_then(|above| sessions.get_mut(above)) {
            Some(session) => session.merge(timeline),
            None if timeline.edit.is_some() || timeline.docs => {
                states.insert(index, State::Unknown(Reason::IncompleteData));
            }
            None => {}
        }
    }
    states.extend(
        sessions
            .iter()
            .filter_map(|(&index, session)| Some((index, session.state()?))),
    );
    states
}

pub(crate) fn summarize<'a>(
    timelines: impl Iterator<Item = (Source, &'a Timeline)> + Clone,
) -> Summary {
    let mut summary = Summary::default();
    for state in states(timelines).into_values() {
        match state {
            State::Verified => summary.verified += 1,
            State::NotVerified => summary.not_verified += 1,
            State::Unknown(reason) => *summary.unknown.entry(reason).or_default() += 1,
        }
    }
    summary
}

impl Summary {
    pub fn unknown_total(&self) -> u64 {
        self.unknown.values().sum()
    }

    pub fn sessions(&self) -> u64 {
        self.verified + self.not_verified + self.unknown_total()
    }

    /// The share of verified sessions among those with a known state. `None` when
    /// more than half are unknown.
    pub fn verified_percent(&self) -> Option<u64> {
        let known = self.verified + self.not_verified;
        (known > 0 && self.unknown_total() <= known)
            .then(|| (self.verified * 100 + known / 2) / known)
    }

    /// One line with the three counts, and one with the reasons for unknown.
    pub fn lines(&self) -> Vec<String> {
        if self.sessions() == 0 {
            return vec!["Tested after the last edit: no sessions with edits.".to_owned()];
        }
        let percent = self
            .verified_percent()
            .map_or_else(String::new, |percent| format!(" ({percent}% of known)"));
        let count = format_count;
        let mut lines = vec![format!(
            "Tested after the last edit: {} verified, {} not verified, {} unknown{percent}",
            count(self.verified),
            count(self.not_verified),
            count(self.unknown_total()),
        )];
        if !self.unknown.is_empty() {
            let reasons: Vec<_> = self
                .unknown
                .iter()
                .map(|(reason, sessions)| format!("{} {}", reason.text(), count(*sessions)))
                .collect();
            lines.push(format!("Unknown: {}", reasons.join(" · ")));
        }
        lines
    }

    pub(crate) fn json(&self) -> Value {
        if self.sessions() == 0 {
            return json!({ "sessions_with_edits": 0 });
        }
        json!({
            "sessions_with_edits": self.sessions(),
            "verified": self.verified,
            "not_verified": self.not_verified,
            "unknown": self.unknown_total(),
            "unknown_reasons": self.unknown,
            "verified_percent": self.verified_percent(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression: the tests of a project in a temporary folder didn't count as tests. A
    // script beside the project still must not.
    #[test]
    fn a_script_in_a_temporary_folder_is_a_test_only_if_the_project_is_there() {
        for (project, command, test) in [
            ("/tmp/shop", "/tmp/shop/run_tests.sh", true),
            ("/private/tmp/shop", "/tmp/shop/run_tests.sh", true),
            ("/private/tmp/shop", "bash /tmp/shop/run_tests.sh", true),
            ("/private/tmp/shop", "./run_tests.sh", true),
            ("/private/tmp/shop", "/tmp/other/run_tests.sh", false),
            ("/work/shop", "/tmp/shop/run_tests.sh", false),
        ] {
            let act = shell_act(command, Root::of(project).as_ref());
            let found = matches!(act, Act::Shell { test: Some(_), .. });
            assert_eq!(found, test, "{project} {command}");
        }
    }

    #[hegel::test]
    #[allow(clippy::unwrap_used)]
    fn timeline_wire_roundtrip_and_legacy_compat(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let kind = tc.draw(gs::integers::<u8>().max_value(3));
        let id = tc.draw(gs::booleans()).then(|| id_key("session-a"));
        let parent = tc.draw(gs::booleans()).then(|| id_key("parent-b"));
        let identity = match kind {
            0 => Identity::Unknown,
            1 => Identity::Main { id },
            2 => Identity::Sidechain { id, parent },
            _ => Identity::Subagent { parent },
        };
        let original = Timeline {
            identity,
            ..Timeline::default()
        };
        let encoded = serde_json::to_string(&original).unwrap();
        let decoded: Timeline = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, original);

        // Legacy wire payloads with the old empty-string hash sentinel decode cleanly.
        let legacy_sentinel = serde_json::json!({
            "id": null,
            "parent": id_key(""),
            "main": false,
            "subagent": true,
            "edit": null,
            "docs": false,
            "test": [null, null, null, null],
            "weaker": [null, null, null, null],
            "unchecked_ship": null,
            "unseen": null,
            "delegated": null,
        });
        let mut legacy: Timeline = serde_json::from_value(legacy_sentinel).unwrap();
        assert!(legacy.is_subagent());
        assert_eq!(legacy.parent_id(), None);
        legacy.place(Path::new("/tmp/2026-01-10T00-00-00_abc/child.jsonl"));
        assert!(legacy.is_subagent());
        assert_eq!(legacy.parent_id(), Some(id_key("2026-01-10T00-00-00_abc")));
    }
}
