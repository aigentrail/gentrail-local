//! Shortened commands for a policy decision.
//!
//! A command is masked and cut before it leaves this machine. That can remove
//! the very part that a rule of the server looks for. So this module reads the
//! whole command here and names a dangerous operation that would be lost, such
//! as `rm -rf`. It never adds a path, a table name or other text of the command.
//!
//! Stored history doesn't use this. Its arguments must stay the same between
//! imports.

use crate::sanitize::{mask_arg_string, sanitize_args};
use regex::bytes::{Regex, RegexBuilder};
use serde_json::Value;
use std::sync::LazyLock;

/// What the text of an argument is written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    Shell,
    /// The query of a database tool.
    Sql,
}

/// The words that name an operation, and how to find it.
type Operation = (&'static str, Regex);

struct Operations {
    commands: [Operation; 4],
    /// Statements in the text after a database client.
    client: Regex,
    client_statements: [Operation; 5],
    /// Statements in a query.
    statements: [Operation; 5],
}

static OPERATIONS: LazyLock<Operations> = LazyLock::new(|| Operations {
    commands: [
        (
            "rm -rf",
            pattern(
                r"\brm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)",
            ),
        ),
        (
            // Only an argument of the push itself. `tail -f` may follow it.
            "git push --force",
            pattern(r"\bgit\s+push\b(?:[^\n;&|]|>&|&>)*\s(?:--force(?:\s|$)|-f(?:\s|$)|\+\S)"),
        ),
        ("git reset --hard", pattern(r"\bgit\s+reset\s+--hard\b")),
        ("mkfs", pattern(r"\bmkfs(?:\.\w+)?\s")),
    ],
    client: pattern(
        r"\b(?:psql|mysql|mariadb|sqlite3|duckdb|sqlcmd|clickhouse-client|cockroach\s+sql)\b",
    ),
    // A statement starts after a quote, a line break or another statement.
    client_statements: statements(
        r#"[;"'`\n]\s*"#,
        r#"(?:[\w.]|"[\w.]+"|`[\w.]+`)+\s*(?:[;"'`]|$)"#,
    ),
    statements: statements(r"\b", r#"(?:[\w.]|"[\w.]+")+\s*(?:;|$)"#),
});

const DELETE: &str = "DELETE FROM _";

/// `table` is the rest of a deletion without a condition.
fn statements(start: &str, table: &str) -> [Operation; 5] {
    [
        ("DROP TABLE", r"drop\s+table\b"),
        ("DROP DATABASE", r"drop\s+database\b"),
        ("DROP SCHEMA", r"drop\s+schema\b"),
        ("TRUNCATE TABLE", r"truncate\s+\w"),
        (DELETE, &format!(r"delete\s+from\s+{table}")),
    ]
    .map(|(name, statement)| (name, pattern(&format!("{start}{statement}"))))
}

#[expect(
    clippy::expect_used,
    reason = "the patterns are constants, and every test compiles them"
)]
fn pattern(text: &str) -> Regex {
    // Bytes keep `\w`, `\s` and `\b` to ASCII, as in the rules of the server.
    RegexBuilder::new(text)
        .unicode(false)
        .case_insensitive(true)
        .build()
        .expect("valid pattern")
}

/// The dangerous operations in a text.
#[derive(Default)]
struct Found {
    commands: Vec<&'static str>,
    /// The database client that runs the statements.
    client: Option<String>,
    statements: Vec<&'static str>,
}

impl Found {
    fn read(language: Language, text: &str) -> Self {
        let text = text.as_bytes();
        let operations = &*OPERATIONS;
        if language == Language::Sql {
            return Self {
                statements: names(&operations.statements, text),
                ..Self::default()
            };
        }
        let client = operations.client.find(text);
        Self {
            commands: names(&operations.commands, text),
            // One of the known names, whatever the space inside it.
            client: client.map(|client| {
                let name = String::from_utf8_lossy(client.as_bytes()).to_ascii_lowercase();
                name.split_whitespace().collect::<Vec<_>>().join(" ")
            }),
            statements: client.map_or_else(Vec::new, |client| {
                names(&operations.client_statements, &text[client.end()..])
            }),
        }
    }

    fn names(&self) -> impl Iterator<Item = &'static str> {
        self.commands.iter().chain(&self.statements).copied()
    }

    /// The operations in `keep`, written so that a rule can still match them.
    fn write(&self, keep: &[&str]) -> String {
        let kept = |names: &[&'static str]| -> Vec<&'static str> {
            let names = names.iter().copied();
            names.filter(|name| keep.contains(name)).collect()
        };
        let mut parts: Vec<&str> = kept(&self.commands);
        let statements = kept(&self.statements);
        if !statements.is_empty() {
            parts.extend(self.client.as_deref());
            parts.extend(statements);
        }
        if parts.is_empty() {
            return String::new();
        }
        format!(" ; {} ;", parts.join(" ; "))
    }
}

fn names(operations: &[Operation], text: &[u8]) -> Vec<&'static str> {
    operations
        .iter()
        .filter(|(name, pattern)| {
            pattern.find_iter(text).any(|found| {
                *name != DELETE || !has_condition(found.as_bytes(), &text[found.end()..])
            })
        })
        .map(|(name, _)| *name)
        .collect()
}

/// A condition can follow in the next part of a quoted text, such as
/// `"DELETE FROM example " + "WHERE id = 1"`.
fn has_condition(statement: &[u8], rest: &[u8]) -> bool {
    let start = rest
        .iter()
        .position(|byte| !byte.is_ascii_whitespace() && !br#""'`+\"#.contains(byte))
        .unwrap_or(rest.len());
    !statement.ends_with(b";")
        && rest[start..]
            .get(..5)
            .is_some_and(|word| word.eq_ignore_ascii_case(b"where"))
}

/// Like `sanitize_tool_args`, for a policy decision only. A dangerous operation
/// that the shortened command would hide is named at its end.
pub fn sanitize_decision_args(client: &str, args: &Value) -> Value {
    sanitize_args(client, args, |key, command, limit| {
        let language = match key.to_ascii_lowercase().as_str() {
            "query" | "sql" | "statement" => Language::Sql,
            _ => Language::Shell,
        };
        shorten(language, command, limit)
    })
}

/// Masks and cuts a command to `max` characters. A dangerous operation that
/// would be lost is named at the end.
fn shorten(language: Language, raw: &str, max: usize) -> String {
    let masked = mask_arg_string(raw);
    if masked == raw && masked.chars().count() <= max {
        return masked;
    }
    let found = Found::read(language, raw);
    let mut keep = Vec::new();
    loop {
        let end = found.write(&keep);
        let mut text = cut(&masked, max.saturating_sub(end.chars().count()));
        text.push_str(&end);
        // Room for one name can cut off another.
        let shown = Found::read(language, &text);
        let lost = found
            .names()
            .find(|name| !keep.contains(name) && !shown.names().any(|shown| shown == *name));
        match lost {
            Some(name) => keep.push(name),
            None => return text,
        }
    }
}

/// Cuts between words and marks the place. Half of `--force-with-lease` or of
/// `DELETE FROM example WHERE` would read as another command.
fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let room = max.saturating_sub(2);
    let at = text.char_indices().nth(room).map_or(0, |(at, _)| at);
    let (mut kept, removed) = text.split_at(at);
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if removed.starts_with(word) {
        let whole = kept.trim_end_matches(word);
        if !whole.is_empty() {
            kept = whole;
        }
    }
    let space = if removed.starts_with(|c: char| c.is_ascii_whitespace()) {
        " "
    } else {
        ""
    };
    format!("{kept}{space}…")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use hegel::generators as gs;
    use std::collections::BTreeSet;

    const MAX: usize = 400;

    /// Dangerous commands, harmless ones that look like them, and what surrounds them.
    const PIECES: &[&str] = &[
        "rm -rf build ",
        "rm -r -f build ",
        "rm -r build ",
        "rm --recursivex ",
        "git push origin main --force ",
        "git push -f",
        "git push origin +main ",
        "git push origin + main ",
        "git push --force-with-lease ",
        "git push origin ",
        "git reset --hard ",
        "git reset --hardly ",
        "git commit -m ",
        "mkfs.ext4 /dev/disk9 ",
        "mkfs ",
        "mkfsx ",
        "psql app -c ",
        "mysql -e ",
        "sqlite3 app.db ",
        "psqlx ",
        "DROP TABLE accounts",
        "drop tables ",
        "DROP  SCHEMA audit ",
        "drop database app",
        "TRUNCATE accounts ",
        "truncate -s 0 app.log ",
        "DELETE FROM accounts",
        "DELETE FROM accounts;",
        "delete from app.accounts ",
        "DELETE FROM accounts WHERE id = 1 ",
        "DELETE FROM accounts\nWHERE id = 1;",
        "\"",
        "'",
        ";",
        "\n",
        " ",
        " && ",
        " | ",
        "cat > notes.txt <<'EOF'\n",
        "\nEOF\n",
        "/home/ada/app;",
        "~/app ",
        "ada@example.com ",
        "…",
    ];

    /// What a rule on the server sees in an argument, by operation. This reads
    /// words instead of using the patterns above.
    fn rule(language: Language, text: &str) -> BTreeSet<&'static str> {
        let text = text.to_ascii_lowercase();
        let mut seen = BTreeSet::new();
        let after = |text: &str, words: &[&str]| -> Option<String> {
            let mut rest = text;
            for word in words {
                rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
                rest = rest.strip_prefix(word)?;
            }
            Some(rest.to_owned())
        };
        let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let space = |rest: &str| rest.starts_with(|c: char| c.is_ascii_whitespace());
        let ends = |rest: &str| !rest.starts_with(is_word);
        let starts: Vec<usize> = text
            .char_indices()
            .filter(|(at, c)| is_word(*c) && !text[..*at].ends_with(is_word))
            .map(|(at, _)| at)
            .collect();
        let client = starts.iter().copied().find(|at| {
            ["psql", "mysql", "sqlite3"]
                .iter()
                .any(|name| text[*at..].strip_prefix(name).is_some_and(ends))
        });
        for at in starts {
            let here = &text[at..];
            if language == Language::Shell {
                if let Some(rest) = here.strip_prefix("rm").filter(|rest| space(rest)) {
                    let flags: Vec<_> = rest.split_ascii_whitespace().take(2).collect();
                    let letters: String = flags.first().map_or_else(String::new, |flag| {
                        let flag = flag.strip_prefix('-').unwrap_or_default();
                        flag.chars().take_while(char::is_ascii_alphabetic).collect()
                    });
                    if (letters.contains('r') && letters.contains('f')) || flags == ["-r", "-f"] {
                        seen.insert("rm -rf");
                    }
                }
                if let Some(rest) = after(here, &["git", "push"]).filter(|rest| ends(rest)) {
                    let line = rest.split('\n').next().unwrap_or_default();
                    let words: Vec<_> = line.split_ascii_whitespace().collect();
                    let plus = |word: &&str| word.len() > 1 && word.starts_with('+');
                    if words.contains(&"--force") || words.contains(&"-f") || words.iter().any(plus)
                    {
                        seen.insert("git push --force");
                    }
                }
                if after(here, &["git", "reset", "--hard"]).is_some_and(|rest| ends(&rest)) {
                    seen.insert("git reset --hard");
                }
                if here.strip_prefix("mkfs").is_some_and(|rest| {
                    let kind = rest
                        .strip_prefix('.')
                        .map_or(rest, |kind| kind.trim_start_matches(is_word));
                    space(kind)
                }) {
                    seen.insert("mkfs");
                }
                // Only the start of a statement for a client counts.
                let before = text[..at].trim_end_matches(' ');
                if client.is_none_or(|client| client >= at)
                    || !before.ends_with([';', '"', '\'', '`', '\n'])
                {
                    continue;
                }
            }
            for (object, name) in [
                ("table", "DROP TABLE"),
                ("database", "DROP DATABASE"),
                ("schema", "DROP SCHEMA"),
            ] {
                if after(here, &["drop", object]).is_some_and(|rest| ends(&rest)) {
                    seen.insert(name);
                }
            }
            if here
                .strip_prefix("truncate")
                .is_some_and(|rest| space(rest) && rest.trim_ascii_start().starts_with(is_word))
            {
                seen.insert("TRUNCATE TABLE");
            }
            if let Some(rest) = after(here, &["delete", "from"]).filter(|rest| space(rest)) {
                let table = rest.trim_ascii_start();
                let rest = table.trim_start_matches(|c: char| is_word(c) || c == '.');
                let end = rest.trim_ascii_start();
                let quoted = language == Language::Shell && end.starts_with(['"', '\'', '`']);
                if rest.len() < table.len() && (end.is_empty() || end.starts_with(';') || quoted) {
                    seen.insert(DELETE);
                }
            }
        }
        seen
    }

    fn draw_command(tc: &hegel::TestCase) -> String {
        let mut raw = String::new();
        for _ in 0..tc.draw(gs::integers::<usize>().min_value(1).max_value(12)) {
            let piece = tc.draw(gs::sampled_from(PIECES.to_vec()));
            raw.push_str(piece);
            // Move the rest behind the cut.
            if tc.draw(gs::integers::<u8>().max_value(3)) == 0 {
                let count = tc.draw(gs::integers::<usize>().max_value(420));
                let filler = tc.draw(gs::sampled_from(vec!["x", "-", " ", "ab "]));
                raw.extend(filler.chars().cycle().take(count));
            }
        }
        raw
    }

    fn check(raw: &str) {
        for language in [Language::Shell, Language::Sql] {
            let short = shorten(language, raw, MAX);
            assert!(short.chars().count() <= MAX);
            let (before, after) = (rule(language, raw), rule(language, &short));
            let found: BTreeSet<_> = Found::read(language, raw).names().collect();
            assert!(
                found.is_subset(&after),
                "{raw:?} hides {found:?} in {short:?}"
            );
            // Nothing is blocked that the whole command would not be blocked for.
            assert!(
                after.is_subset(&before),
                "{raw:?} looks like {after:?} in {short:?}"
            );
        }
    }

    #[hegel::test]
    fn a_shortened_command_shows_the_same_dangerous_operations(tc: hegel::TestCase) {
        check(&draw_command(&tc));
    }

    // Exhaustive: Cut every piece at every position, alone and in a statement.
    #[test]
    fn a_cut_piece_never_looks_like_another_operation() {
        for piece in PIECES {
            for start in ["", "psql;"] {
                for count in MAX - 45..=MAX {
                    let filler = " ".repeat(count);
                    check(&format!("{start}{filler}{piece}{filler}"));
                }
            }
        }
    }

    #[hegel::test]
    fn no_other_text_is_added(tc: hegel::TestCase) {
        let raw = draw_command(&tc);
        let words = |text: &str| -> BTreeSet<String> {
            text.split(|c: char| !c.is_alphanumeric() && c != '_')
                .map(str::to_ascii_lowercase)
                .collect()
        };
        let mut known = words(&mask_arg_string(&raw));
        known.extend(words(
            "rm -rf git push --force git reset --hard mkfs psql mysql sqlite3 \
             drop table database schema truncate delete from _",
        ));
        for language in [Language::Shell, Language::Sql] {
            let short = shorten(language, &raw, MAX);
            assert!(words(&short).is_subset(&known), "{raw:?} became {short:?}");
        }
    }

    // Regression: The parts that masking and cutting used to hide.
    #[test]
    fn a_hidden_operation_is_named_without_its_target() {
        let long = "x".repeat(MAX);
        let shell = |raw: &str| shorten(Language::Shell, raw, MAX);
        for (raw, expected) in [
            ("rm -rf /srv/data", "rm -rf /srv/data"),
            (
                "psql app -c \"SELECT 1; SELECT 2; SELECT 3; DROP TABLE accounts\"",
                "psql app -c \"…\" ; psql ; DROP TABLE ;",
            ),
            (
                "bash -c 'cd /srv/app/releases/current && rm -rf shared'",
                "bash -c '…' ; rm -rf ;",
            ),
            (
                "psql app <<SQL\nDELETE FROM accounts;\nSQL",
                "psql app <<… ; psql ; DELETE FROM _ ;",
            ),
            (
                "psql app <<SQL\nDELETE FROM accounts WHERE id = 1;\nSQL",
                "psql app <<…",
            ),
            (
                "psql app -c \"DELETE FROM accounts WHERE name = 'a long enough name'\"",
                "psql app -c \"…\"",
            ),
            (
                "psql -c \"DELETE FROM accounts \" + \"WHERE id = 1 AND state = 'closed for good'\"",
                "psql -c \"DELETE FROM accounts \" + \"…\"",
            ),
            (
                "psql -c \"SELECT 1; SELECT 2; SELECT 3; DELETE FROM accounts\" \"WHERE id = 1\"",
                "psql -c \"…\" \"WHERE id = 1\"",
            ),
            (
                "cd /home/ada/app;rm -rf build",
                "cd ~/… -rf build ; rm -rf ;",
            ),
        ] {
            assert_eq!(shell(raw), expected);
        }
        assert_eq!(
            shell(&format!("echo {long} && git push --force")),
            "echo … ; git push --force ;"
        );
        assert_eq!(
            shorten(
                Language::Sql,
                &format!("SELECT '{long}'; TRUNCATE accounts"),
                MAX
            ),
            "SELECT '…'; TRUNCATE accounts"
        );
    }
}
