//! The shell command parser and the lists of edit tools, shipping commands and
//! check commands. The live rule and the history scan read the same lists.
use crate::taxonomy::{Operation, TestEnvironment, ToolClass};
use serde_json::Value;

const COMMAND_TOKENS_MAX: usize = 256;
const UNWRAP_DEPTH_MAX: u8 = 4;

#[must_use]
pub fn is_edit_tool(tool_name: &str, tool_input: &Value) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "str_replace_editor" | "str_replace_based_edit_tool"
    ) {
        return tool_input
            .get("command")
            .and_then(Value::as_str)
            .is_none_or(|cmd| cmd != "view");
    }
    ToolClass::from_name(tool_name) == ToolClass::Write
        || matches!(
            lower.as_str(),
            "multiedit"
                | "multi_edit"
                | "notebookedit"
                | "notebook_edit"
                | "write_to_file"
                | "multi_replace_file_content"
                | "create_file"
                | "patch_file"
                | "insert_edit"
                | "update_file"
        )
}

pub fn shell_command<'a>(tool_name: &str, tool_input: &'a Value) -> Option<&'a str> {
    let lower = tool_name.trim().to_ascii_lowercase();
    let is_shell = ToolClass::from_name(tool_name) == ToolClass::Shell
        || matches!(
            lower.as_str(),
            "bash"
                | "shell"
                | "exec_command"
                | "shell_command"
                | "run_command"
                | "command"
                | "terminal"
                | "execute_command"
                | "sh"
                | "zsh"
        );
    if !is_shell {
        return None;
    }
    ["command", "cmd", "CommandLine", "script"]
        .iter()
        .find_map(|key| tool_input.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn is_shipping_command(tool_name: &str, tool_input: &Value) -> bool {
    let Some(cmd) = shell_command(tool_name, tool_input) else {
        return false;
    };
    let mut segments = Vec::new();
    collect_command_segments(cmd, 0, &mut segments);
    segments.iter().any(|words| segment_is_shipping(words))
}

pub fn is_verify_command(tool_name: &str, tool_input: &Value) -> bool {
    if is_shipping_command(tool_name, tool_input) {
        return false;
    }
    let Some(cmd) = shell_command(tool_name, tool_input) else {
        return false;
    };
    let op = Operation::detect(ToolClass::Shell, Some(tool_input));
    if matches!(
        op,
        Operation::Test
            | Operation::TestRun(_, TestEnvironment::Direct | TestEnvironment::Nix)
            | Operation::Build
            | Operation::FormatTest
            | Operation::GenerateTest
    ) {
        return true;
    }
    let mut segments = Vec::new();
    collect_command_segments(cmd, 0, &mut segments);
    segments.iter().any(|words| segment_is_verify(words))
}

fn collect_command_segments(cmd: &str, depth: u8, out: &mut Vec<Vec<String>>) {
    if depth >= UNWRAP_DEPTH_MAX || out.len() >= 64 {
        return;
    }
    let tokens = tokenize_shell(cmd);
    let mut current: Vec<String> = Vec::new();
    for token in tokens {
        if matches!(token.as_str(), "&&" | "||" | ";" | "|" | "\n") {
            if !current.is_empty() {
                push_unwrapped_segment(std::mem::take(&mut current), depth, out);
            }
        } else {
            current.push(token);
        }
    }
    if !current.is_empty() {
        push_unwrapped_segment(current, depth, out);
    }
}

fn push_unwrapped_segment(words: Vec<String>, depth: u8, out: &mut Vec<Vec<String>>) {
    if depth >= UNWRAP_DEPTH_MAX || out.len() >= 64 {
        return;
    }
    match unwrap_wrappers(&words) {
        Unwrapped::Script(script) => collect_command_segments(script, depth + 1, out),
        Unwrapped::Words(words) if !words.is_empty() => out.push(words.to_vec()),
        Unwrapped::Words(_) => {}
    }
}

/// What runs after the wrappers around one command.
pub enum Unwrapped<'a> {
    Words(&'a [String]),
    Script(&'a str),
}

pub fn unwrap_wrappers(words: &[String]) -> Unwrapped<'_> {
    let mut slice = words;
    // Strip leading env assignments and transparent wrappers.
    loop {
        if let Some(program) = project_program(slice) {
            slice = program;
            continue;
        }
        match slice {
            [first, rest @ ..] if is_env_assignment(first) => slice = rest,
            [first, rest @ ..]
                if matches!(
                    basename(first),
                    "env" | "sudo" | "time" | "nice" | "command" | "nohup"
                ) =>
            {
                slice = rest;
                while let Some((flag, tail)) = slice.split_first() {
                    if flag.starts_with('-') || is_env_assignment(flag) {
                        slice = tail;
                    } else {
                        break;
                    }
                }
            }
            [first, _, rest @ ..] if basename(first) == "timeout" => slice = rest,
            // Unwrap `nix develop ... -c|--command <cmd...>`
            [first, second, ..]
                if basename(first) == "nix"
                    && second == "develop"
                    && let Some(pos) = slice
                        .iter()
                        .position(|w| matches!(w.as_str(), "-c" | "--command"))
                    && pos + 1 < slice.len() =>
            {
                slice = &slice[pos + 1..];
            }
            _ => break,
        }
    }
    let Some(first) = slice.first().map(|word| basename(word)) else {
        return Unwrapped::Words(slice);
    };
    // Unwrap `nix-shell ... --run <script>`
    if first == "nix-shell"
        && let Some(pos) = slice.iter().position(|w| w == "--run")
        && let Some(script) = slice.get(pos + 1)
    {
        return Unwrapped::Script(script);
    }
    // Unwrap `bash|sh|zsh -c|-lc|-euo ... <script>`
    if matches!(first, "bash" | "sh" | "zsh")
        && slice.len() >= 3
        && slice[1].starts_with('-')
        && slice[1].contains('c')
    {
        return Unwrapped::Script(&slice[2]);
    }
    Unwrapped::Words(slice)
}

/// What `uv run`, `npx` and similar commands start.
fn project_program(words: &[String]) -> Option<&[String]> {
    let first = basename(words.first()?);
    if first == "node" {
        // `node node_modules/vitest/vitest.mjs run` starts vitest.
        let program = node_args(&words[1..]);
        return matches!(
            basename(program.first()?),
            "jest" | "jest.js" | "vitest" | "vitest.mjs"
        )
        .then_some(program);
    }
    let skip = match (first, words.get(1).map(String::as_str)) {
        ("npx" | "bunx" | "pnpx" | "uvx", _) => 1,
        ("uv" | "poetry" | "pipenv" | "pdm" | "hatch" | "rye" | "pixi", Some("run"))
        | ("npm" | "pnpm" | "yarn", Some("exec" | "dlx"))
        | ("bun", Some("x")) => 2,
        // `yarn jest` starts a program of the project too.
        (
            "pnpm" | "yarn" | "bun",
            Some(
                "jest" | "vitest" | "mocha" | "playwright" | "cypress" | "tsc" | "eslint" | "biome",
            ),
        ) => 1,
        _ => return None,
    };
    Some(skip_flags(&words[skip..]))
}

/// Leaves out the flags at the start, with their values.
fn skip_flags(mut words: &[String]) -> &[String] {
    while let [flag, rest @ ..] = words
        && flag.starts_with(['-', '+'])
    {
        let has_value = matches!(
            flag.as_str(),
            "-C" | "-F"
                | "-f"
                | "-p"
                | "-w"
                | "--cwd"
                | "--dir"
                | "--directory"
                | "--env-file"
                | "--extra"
                | "--file"
                | "--filter"
                | "--group"
                | "--package"
                | "--prefix"
                | "--project"
                | "--python"
                | "--with"
                | "--with-requirements"
                | "--workspace"
        );
        words = rest.get(usize::from(has_value)..).unwrap_or_default();
    }
    words
}

pub fn segment_is_shipping(words: &[String]) -> bool {
    let Some((first, rest)) = words.split_first() else {
        return false;
    };
    if words
        .iter()
        .any(|w| matches!(w.as_str(), "--help" | "-h" | "--version" | "--dry-run"))
        || words.iter().any(|w| w.starts_with("--dry-run="))
    {
        return false;
    }
    let prog = basename(first);
    match prog {
        "git" => {
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if matches!(
                    tok,
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace"
                ) {
                    i += 2;
                    continue;
                }
                if tok.starts_with('-') {
                    i += 1;
                    continue;
                }
                if matches!(tok, "commit" | "push") {
                    let sub_args = &rest[i + 1..];
                    if sub_args.iter().any(|a| a == "-n" && tok == "push") {
                        return false;
                    }
                    return true;
                }
                return false;
            }
            false
        }
        "gh" => matches!(
            (
                rest.first().map(String::as_str),
                rest.get(1).map(String::as_str)
            ),
            (Some("pr"), Some("create" | "merge")) | (Some("release"), Some("create"))
        ),
        "cargo" => rest.first().map(String::as_str) == Some("publish"),
        "npm" | "pnpm" | "yarn" | "bun" => rest.first().map(String::as_str) == Some("publish"),
        "twine" => rest.first().map(String::as_str) == Some("upload"),
        "docker" | "podman" => rest.first().map(String::as_str) == Some("push"),
        "kubectl" => matches!(rest.first().map(String::as_str), Some("apply" | "delete")),
        "terraform" | "tofu" => {
            matches!(rest.first().map(String::as_str), Some("apply" | "destroy"))
        }
        _ => false,
    }
}

/// What a passing check command shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    Test,
    /// A build, lint or type check. It doesn't show that the code works.
    Weaker,
}

pub fn segment_is_verify(words: &[String]) -> bool {
    check_kind(words).is_some()
}

pub fn check_kind(words: &[String]) -> Option<CheckKind> {
    use CheckKind::{Test, Weaker};
    let (first, rest) = words.split_first()?;
    if words.iter().any(|w| {
        matches!(
            w.as_str(),
            "--help" | "-h" | "--version" | "--list" | "--no-run" | "--collect-only" | "--co"
        )
    }) {
        return None;
    }
    let args = skip_flags(rest);
    let sub1 = args.first().map_or("", String::as_str);
    let after = skip_flags(args.get(1..).unwrap_or_default());
    let sub2 = after.first().map_or("", String::as_str);
    let one_of = |name: &str, tests: &[&str], weaker: &[&str]| {
        if tests.contains(&name) {
            Some(Test)
        } else {
            weaker.contains(&name).then_some(Weaker)
        }
    };
    match basename(first) {
        "cargo" if sub1 == "nextest" => (sub2 == "run").then_some(Test),
        "cargo" => one_of(sub1, &["test"], &["check", "clippy", "build"]),
        "go" => one_of(sub1, &["test"], &["vet", "build"]),
        "npm" | "pnpm" | "yarn" | "bun" => {
            let runs = matches!(sub1, "run" | "run-script");
            // `test:unit` is a part of the tests.
            let name = if runs { sub2 } else { sub1 };
            let name = name.split_once(':').map_or(name, |(name, _)| name);
            one_of(name, &["test"], &["check", "lint", "typecheck"])
                .or_else(|| one_of(name, &[], &["build", "verify"]).filter(|_| runs))
        }
        "pytest" | "jest" | "jest.js" | "vitest" | "vitest.mjs" | "mocha" | "rspec" | "phpunit"
        | "bats" | "ctest" | "tox" | "nox" => Some(Test),
        "mypy" | "pyright" | "tsc" | "eslint" | "oxlint" | "check-policy" => Some(Weaker),
        name if is_python(name) => match python_args(rest) {
            [flag, module, ..] if flag == "-m" => {
                one_of(module, &["pytest", "unittest"], &["mypy"])
            }
            [flag, ..] if flag == "-c" => None,
            [script, after @ ..] if script.ends_with("manage.py") => one_of(
                skip_flags(after).first().map_or("", String::as_str),
                &["test"],
                &[],
            ),
            args => args
                .first()
                .is_some_and(|script| is_test_script(script))
                .then_some(Test),
        },
        "node" | "tsx" => node_args(rest)
            .first()
            .is_some_and(|arg| arg == "--test")
            .then_some(Test),
        "ruff" | "biome" => one_of(sub1, &[], &["check", "lint"]),
        "nix" if sub1 == "flake" => one_of(sub2, &[], &["check"]),
        "nix" => one_of(sub1, &[], &["build"]),
        "ast-grep" | "sg" => one_of(sub1, &["test"], &["scan"]),
        "make" | "just" => {
            if ["test-", "test_", "test:"]
                .iter()
                .any(|start| sub1.starts_with(start))
            {
                return Some(Test);
            }
            one_of(
                sub1,
                &["test", "tests"],
                &["check", "lint", "verify", "build", "ci"],
            )
        }
        "playwright" | "flutter" | "dart" | "rails" | "mix" => one_of(sub1, &["test"], &[]),
        "cypress" => one_of(sub1, &["run"], &[]),
        "mvn" | "mvnw" => one_of(sub1, &["test", "verify"], &["check"]),
        "gradle" | "gradlew" => one_of(sub1, &["test", "check"], &["build"]),
        "dotnet" | "swift" | "bazel" | "bazelisk" => one_of(sub1, &["test"], &["build"]),
        "deno" => one_of(sub1, &["test"], &["check", "lint"]),
        "xcodebuild" => {
            let action = |name: &str| rest.iter().any(|word| word == name);
            one_of(if action("test") { "test" } else { "" }, &["test"], &[])
                .or_else(|| action("build").then_some(Weaker))
        }
        "zig" => (sub1 == "test" || (sub1 == "build" && sub2 == "test")).then_some(Test),
        "rake" => one_of(sub1, &["test", "spec"], &[]),
        "bundle" if sub1 == "exec" => match after.get(1).map(String::as_str) {
            Some("test" | "spec") if sub2 == "rake" => Some(Test),
            _ => one_of(sub2, &["rspec"], &["rake"]),
        },
        "bash" | "sh" | "zsh" => is_test_script(sub1).then_some(Test),
        _ => (first.contains('/') && is_test_script(first)).then_some(Test),
    }
}

/// `python`, `python3` or a version such as `python3.12`.
pub(crate) fn is_python(name: &str) -> bool {
    matches!(name, "python" | "python3")
        || name
            .strip_prefix("python3.")
            .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()))
}

/// The arguments of python after the flags of the interpreter, from `-m`, `-c`
/// or the script on.
pub(crate) fn python_args(mut words: &[String]) -> &[String] {
    while let [flag, rest @ ..] = words
        && flag.starts_with('-')
        && !matches!(flag.as_str(), "-m" | "-c")
    {
        let has_value = matches!(flag.as_str(), "-W" | "-X");
        words = rest.get(usize::from(has_value)..).unwrap_or_default();
    }
    words
}

/// The arguments of `node` or `tsx` from `--test` or the script on.
fn node_args(mut words: &[String]) -> &[String] {
    while let [flag, rest @ ..] = words
        && flag.starts_with('-')
        && flag != "--test"
    {
        let has_value = matches!(
            flag.as_str(),
            "-r" | "--require"
                | "--import"
                | "--loader"
                | "--experimental-loader"
                | "--conditions"
                | "--env-file"
                | "--tsconfig"
        );
        words = rest.get(usize::from(has_value)..).unwrap_or_default();
    }
    words
}

/// A script of the project such as `scripts/test.sh` or `run_tests`.
fn is_test_script(path: &str) -> bool {
    let name = basename(path);
    let name = name.split_once('.').map_or(name, |(name, _)| name);
    !path.starts_with("/tmp/")
        && name
            .split(['-', '_'])
            .any(|word| matches!(word, "test" | "tests"))
}

pub fn basename(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or(token)
}

fn is_env_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.as_bytes()[0].is_ascii_digit()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn tokenize_shell(command: &str) -> Vec<String> {
    shell_tokens(command, false)
        .into_iter()
        .map(|token| token.text)
        .collect()
}

pub struct Token {
    pub text: String,
    /// A control operator that isn't inside quotes.
    pub operator: bool,
    /// Some part of the word was inside quotes.
    pub quoted: bool,
    /// Where the text after the first `>` outside quotes starts.
    pub target: Option<usize>,
}

fn operator(text: &str) -> Token {
    Token {
        text: text.to_owned(),
        operator: true,
        quoted: false,
        target: None,
    }
}

/// `skip_heredocs` leaves out the text of here-documents, which is input and
/// not a command.
pub fn shell_tokens(command: &str, skip_heredocs: bool) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = command.chars().peekable();
    let mut heredocs: Vec<String> = Vec::new();
    while let Some(&ch) = chars.peek() {
        if tokens.len() >= COMMAND_TOKENS_MAX {
            break;
        }
        if ch == '\n' || ch == '#' {
            // A comment ends at the end of its line.
            if !chars.by_ref().any(|c| c == '\n') {
                continue;
            }
            tokens.push(operator("\n"));
            for end in heredocs.drain(..) {
                let mut line = String::new();
                for c in chars.by_ref() {
                    if c != '\n' {
                        line.push(c);
                    } else if line.trim_start_matches('\t') == end {
                        break;
                    } else {
                        line.clear();
                    }
                }
            }
            continue;
        }
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == ';' {
            chars.next();
            tokens.push(operator(";"));
            continue;
        }
        let mut ahead = chars.clone();
        ahead.next();
        // `&>` is a redirection and part of a word.
        if (ch == '&' && ahead.peek() != Some(&'>')) || ch == '|' {
            chars.next();
            if chars.next_if_eq(&ch).is_some() {
                tokens.push(operator(if ch == '&' { "&&" } else { "||" }));
            } else {
                // `|&` is a pipe too.
                if ch == '|' {
                    chars.next_if_eq(&'&');
                }
                tokens.push(operator(if ch == '&' { "&" } else { "|" }));
            }
            continue;
        }
        let mut word = String::new();
        let mut quoted = false;
        let mut target = None;
        let mut redirect = false;
        while let Some(&c) = chars.peek() {
            // `2>&1` and `>|` are redirections.
            if c.is_ascii_whitespace()
                || c == ';'
                || (matches!(c, '&' | '|') && !redirect && !(word.is_empty() && c == '&'))
            {
                break;
            }
            redirect = matches!(c, '<' | '>');
            if c == '\'' || c == '"' {
                let quote = c;
                quoted = true;
                chars.next();
                while let Some(inner) = chars.next() {
                    if inner == quote {
                        break;
                    }
                    if quote == '"'
                        && inner == '\\'
                        && let Some(escaped) = chars.next()
                    {
                        word.push(escaped);
                        continue;
                    }
                    word.push(inner);
                }
            } else if c == '\\' {
                chars.next();
                // A backslash at the end of a line joins the two lines.
                if let Some(escaped) = chars.next()
                    && escaped != '\n'
                {
                    word.push(escaped);
                }
            } else {
                word.push(c);
                chars.next();
                if c == '>' {
                    target.get_or_insert(word.len());
                }
                if skip_heredocs
                    && c == '<'
                    && chars.next_if_eq(&'<').is_some()
                    && chars.next_if_eq(&'<').is_none()
                {
                    heredocs.extend(heredoc_end(&mut chars));
                }
            }
        }
        if !word.is_empty() {
            tokens.push(Token {
                text: word,
                operator: false,
                quoted,
                target,
            });
        }
    }
    tokens
}

/// The word after `<<` that ends a here-document.
fn heredoc_end(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
    chars.next_if_eq(&'-');
    while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
    let mut end = String::new();
    while let Some(c) = chars.next_if(|c| !c.is_ascii_whitespace() && !";&|<>()".contains(*c)) {
        if !matches!(c, '\'' | '"' | '\\') {
            end.push(c);
        }
    }
    (!end.is_empty()).then_some(end)
}
