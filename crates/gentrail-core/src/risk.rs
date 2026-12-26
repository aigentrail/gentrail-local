//! Finds the risky commands in a tool call. This is only for counting. The guard
//! has its own rules.
//!
//! The web app of Gentrail finds them in the same way, and
//! `tests/fixtures/risky_commands.json` is the same file there.

use std::sync::LazyLock;

use regex::{Regex, RegexSet};
use serde_json::Value;

use crate::agent::RiskPattern;

/// One pattern for each `RiskPattern`, in the order of `RiskPattern::ALL`.
const PATTERNS: [&str; 8] = [
    concat!(
        r"\brm\s+(?:-(?u:\S+)\s+)*-(?:[a-z]*[rf]|-(?:recursive|force))",
        r"|\bfind\b(?u:.*)-delete\b",
    ),
    // `git branch -d` keeps a branch that isn't merged, `-D` doesn't.
    concat!(
        r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|branch\s+(?-i:-D)",
        r"|push\b(?u:[^\n;&|]*)\s(?:--force|-[a-z]*f\b|\+(?u:\S)))",
    ),
    r"\bchmod\s+(?:-R\s+)?777",
    r"\b(?:mkfs\b|dd\s+if=)",
    r"\bcurl\b(?u:[^|]*|[^\n]*)\|\s*(?:sh|bash)\b",
    r"\b(?:drop\s+(?:table|database)|truncate\s+table|delete\s+from)\b",
    r"\bgit\s+push\b",
    r"\b(?:kubectl\s+(?:delete|apply)|terraform\s+(?:apply|destroy))\b",
];

#[expect(clippy::expect_used, reason = "static regexes")]
static RISKS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(PATTERNS.map(|pattern| format!("(?i-u){pattern}"))).expect("static risk patterns")
});

/// What a command does with its text, so that a mention isn't counted.
struct Shell {
    patch: Regex,
    /// A heredoc that becomes a file or a message. One that goes through a pipe
    /// or into a shell can run.
    document: Regex,
    document_runs: Regex,
    /// Quoted text and comments hide the separators in them.
    token: Regex,
    /// A command that prints, searches for or records its arguments.
    mention: Regex,
    substitution: Regex,
}

#[expect(clippy::expect_used, reason = "static regexes")]
static SHELL: LazyLock<Shell> = LazyLock::new(|| {
    let regex = |pattern: &str| Regex::new(pattern).expect("static shell pattern");
    Shell {
        patch: regex(r"(?s)\*\*\* Begin Patch.*?\*\*\* End Patch"),
        document: regex(r#"^[^|]*\b(?:cat|tee|git\s+commit)\b[^|]*<<-?\s*["']?(\w+)["']?[^|]*$"#),
        document_runs: regex(r"(?:^|[\s;&(])(?:(?:ba|z)?sh|eval|ssh)\s"),
        token: regex(r#"(?ms)\\.|'[^']*'|"(?:\\.|[^"\\])*"|(?:^|[ \t])#[^\n]*|[;&|()\n`]"#),
        mention: regex(concat!(
            r"^\s*(?:(?:do|then|else|\{)\s+)?(?:\S*sh\s+-[a-z]*c\s+)?(?:(echo|printf)|[ef]?grep|rg|",
            r"git\s+(?:-C\s+\S+\s+)?(?:commit|grep|log|tag)|gh\s+(?:pr|issue|release))\b",
        )),
        substitution: regex(r"(?:^|[^\\])(?:\$\(|`)"),
    }
});

/// The kinds of risky commands in a tool call, each once.
pub fn detect(tool: &str, input: Option<&Value>) -> Vec<RiskPattern> {
    let Some(input) = input else {
        return Vec::new();
    };
    let decoded = input
        .as_str()
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    let input = decoded.as_ref().unwrap_or(input);
    let lower = tool.to_ascii_lowercase();
    let shell = ["bash", "shell", "exec", "terminal", "command"]
        .iter()
        .any(|word| lower.contains(word));
    let mut text = String::new();
    match input {
        // A script that starts commands. Its quotes aren't those of a shell.
        Value::String(script) if shell => {
            text = SHELL
                .patch
                .replace_all(&script.replace("\\n", "\n"), "")
                .into_owned();
        }
        _ if shell => add_text(input, &mut text),
        // Other arguments can be the text of a file or a search.
        _ => {
            for field in ["command", "cmd", "chars"] {
                add_text(&input[field], &mut text);
                text.push(' ');
            }
        }
    }
    text = text.replace("\\\n", " ");
    // Most commands end here.
    if !RISKS.is_match(&text) {
        return Vec::new();
    }
    if !input.is_string() {
        text = without_mentions(&without_documents(&SHELL.patch.replace_all(&text, "")));
    }
    let found = RISKS.matches(&text);
    RiskPattern::ALL
        .into_iter()
        .filter(|risk| found.matched(*risk as usize))
        .collect()
}

/// Leaves out the fields that explain a command to a person.
fn add_text(value: &Value, text: &mut String) {
    match value {
        Value::String(part) => text.push_str(part),
        Value::Array(items) => {
            for item in items {
                add_text(item, text);
                text.push(' ');
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields {
                if !matches!(key.as_str(), "description" | "justification") {
                    add_text(field, text);
                    text.push('\n');
                }
            }
        }
        _ => {}
    }
}

fn without_documents(text: &str) -> String {
    let mut lines = text.split('\n');
    let mut kept = Vec::new();
    while let Some(line) = lines.next() {
        kept.push(line);
        let end = SHELL
            .document
            .captures(line)
            .map(|start| start[1].to_owned());
        // Without its end the document could hide a command, so it stays.
        if let Some(end) = end
            && !SHELL.document_runs.is_match(line)
            && let Some(length) = lines.clone().position(|line| line.trim() == end)
        {
            lines.nth(length);
        }
    }
    kept.join("\n")
}

fn without_mentions(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut add = |part: &str, next: &str| {
        // Printed text can go to a shell, and a shell runs a substitution.
        let piped = next.starts_with('|') && !next.starts_with("||");
        if SHELL.mention.captures(part).is_none_or(|command| {
            command.get(1).is_some() && piped || SHELL.substitution.is_match(part)
        }) {
            kept.push_str(part);
        }
        kept.push_str(next.get(..1).unwrap_or_default());
    };
    let mut start = 0;
    for token in SHELL.token.find_iter(text) {
        if matches!(token.as_str(), ";" | "&" | "|" | "(" | ")" | "\n" | "`") {
            add(&text[start..token.start()], &text[token.start()..]);
            start = token.end();
        }
    }
    add(&text[start..], "");
    kept
}

#[cfg(test)]
mod tests {
    use super::detect;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    #[derive(serde::Deserialize)]
    struct Cases {
        commands: BTreeMap<String, String>,
        misses: Vec<String>,
        calls: Vec<Call>,
    }

    #[derive(serde::Deserialize)]
    struct Call {
        tool: String,
        input: Value,
        kinds: String,
    }

    #[expect(clippy::expect_used, reason = "checked-in cases")]
    fn cases() -> Cases {
        serde_json::from_str(include_str!("../../../tests/fixtures/risky_commands.json"))
            .expect("cases")
    }

    fn kinds(tool: &str, input: &Value) -> String {
        let mut ids: Vec<_> = detect(tool, Some(input))
            .into_iter()
            .map(crate::agent::RiskPattern::id)
            .collect();
        ids.sort_unstable();
        ids.join(" ")
    }

    // Integration: The web app of Gentrail reads the same file and must agree.
    #[test]
    fn shared_cases_have_the_expected_kinds() {
        let cases = cases();
        for (command, expected) in &cases.commands {
            assert_eq!(
                &kinds("Bash", &json!({"command": command})),
                expected,
                "{command}"
            );
        }
        for command in &cases.misses {
            assert_eq!(kinds("Bash", &json!({"command": command})), "", "{command}");
        }
        for call in &cases.calls {
            assert_eq!(
                kinds(&call.tool, &call.input),
                call.kinds,
                "{} {}",
                call.tool,
                call.input
            );
            // Codex records the arguments as text.
            let text = Value::String(call.input.to_string());
            if call.input.is_object() {
                assert_eq!(kinds(&call.tool, &text), call.kinds, "{text}");
            }
        }
    }

    // Regression: The local history has rows with the five categories of earlier versions.
    #[test]
    fn stored_counts_of_an_earlier_version_still_load() -> Result<(), serde_json::Error> {
        let none = [0; 6];
        let row = json!({"failed": none, "loops": none, "risks": [1, 2, 3, 4, 5]});
        let stored: crate::agent::Diagnostics = serde_json::from_value(row)?;
        assert_eq!(stored.risks, [1, 2, 3, 4, 5, 0, 0, 0]);
        Ok(())
    }

    // Exhaustive: A mention never hides the command after it.
    #[test]
    fn commands_after_a_mention_still_count() {
        let cases = cases();
        for miss in &cases.misses {
            for (command, expected) in &cases.commands {
                let both = format!("{miss}\n{command}");
                assert_eq!(
                    &kinds("Bash", &json!({"command": both})),
                    expected,
                    "{both}"
                );
            }
        }
    }
}
