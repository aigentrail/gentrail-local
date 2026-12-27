#![allow(clippy::unwrap_used)]

use super::*;
use crate::analysis::SharedKind;
use crate::report::Source;
use serde_json::json;

fn item(source: Source, count: u64) -> Recommendation {
    let mut item = Recommendation::for_kind(source, SharedKind::UnchangedRetries);
    item.count = count;
    item
}

fn counted(tools: &[&str], project: &str, matches: u64) -> About {
    let mut counter = Counter::default();
    for tool in tools {
        counter.add(&Subject {
            pattern: Some(Pattern::UnchangedRetries),
            tool: (*tool).into(),
            project: project.into(),
            ..Subject::default()
        });
    }
    counter.about(Pattern::UnchangedRetries, matches)
}

#[test]
fn the_parts_of_a_line_add_up_across_agents() {
    let omp = counted(&["a", "a", "b", "c", "d", "e", "f"], "billing", 9);
    let tools = omp.tools.as_ref().unwrap();
    assert_eq!((tools.names.len(), tools.other, tools.unknown), (5, 1, 2));
    assert_eq!(tools.total(), 9);
    let mut all = BTreeMap::new();
    let (first, second) = (item(Source::Omp, 9), item(Source::Pi, 3));
    all.insert(first.id.clone(), omp);
    all.insert(second.id.clone(), counted(&["a", "a", "a"], "web", 3));
    insta::assert_snapshot!(
        line(&all, &[&first, &second]).unwrap(),
        @"`a` 5 times, `b` 1 time, `c` 1 time, other tools 3 times, unknown tool 2 times. Mostly in `billing`. Step: read the first error and change one input before a retry."
    );
}

#[test]
fn an_item_without_names_counts_as_unknown() {
    let (first, second) = (item(Source::Omp, 4), item(Source::Pi, 2));
    let mut all = BTreeMap::new();
    assert_eq!(line(&all, &[&first]), None);
    all.insert(first.id.clone(), counted(&["bash"; 4], "", 4));
    // Names for another number of matches are from an older scan.
    all.insert(second.id.clone(), counted(&["read"], "web", 1));
    insta::assert_snapshot!(
        line(&all, &[&first, &second]).unwrap(),
        @"`bash` 4 times, unknown tool 2 times. Step: read the first error and change one input before a retry."
    );
}

// Exhaustive: each form of command that has a name, and ones that have none.
#[test]
fn a_command_name_never_holds_an_argument() {
    let named = |command: &str| command_name(command, 0);
    for (command, name) in [
        ("cargo test --lib secret_case", "cargo test"),
        ("cd /x && nix develop -c cargo nextest run", "cargo nextest"),
        ("bash -lc 'cargo build --release'", "cargo build"),
        ("TOKEN=abc npm run test -- --key=1", "npm test"),
        ("python3 -m pytest tests/a.py", "pytest"),
    ] {
        assert_eq!(named(command), Some(name), "{command}");
    }
    for command in ["make secret", "cargo run", "echo", "'"] {
        assert_eq!(named(command), None, "{command}");
    }
}

// Exhaustive: each way that a path or an output can name a file or a program.
#[test]
fn only_base_names_and_program_names_are_kept() {
    let file = |path: &str| {
        detail(
            ToolClass::Read,
            Operation::Read,
            Some(&json!({"path": path})),
        )
        .1
    };
    assert_eq!(file("/home/someone/shop/schema.sql"), "schema.sql");
    assert_eq!(file("C:\\work\\a.rs:10-20:raw"), "a.rs");
    assert_eq!(file("https://example.com/x?key=abc"), "");
    assert_eq!(file("/tmp/sk-4f9a8b7c6d5e4f3a2b1c"), "");
    let cat = json!({"command": "cat src/main.rs"});
    assert_eq!(
        detail(ToolClass::Shell, Operation::Read, Some(&cat)).1,
        "main.rs"
    );

    for (output, name) in [
        ("bash: protoc: command not found", "protoc"),
        ("zsh: command not found: protoc", "protoc"),
        (
            "/bin/bash: line 3: ./tools/gen.sh: command not found",
            "gen.sh",
        ),
    ] {
        assert_eq!(missing_program(output).as_deref(), Some(name), "{output}");
    }
    assert_eq!(missing_program("bash: a b: command not found"), None);
    assert_eq!(
        missing_program("bash: ghp_4f9a8b7c6d5e4f3a2b1c: command not found"),
        None
    );
}

// Exhaustive: the kinds of file names, of which a random one can be a secret.
#[test]
fn a_long_file_name_is_known_unless_it_looks_random() {
    for (path, name) in [
        ("/work/src/verification_tests.rs", "verification_tests.rs"),
        ("db/20260110_add_users.sql", "20260110_add_users.sql"),
        ("src/sha256sum-table.txt:10-20", "sha256sum-table.txt"),
    ] {
        assert_eq!(file_name(path).as_deref(), Some(name));
    }
    for path in [
        "/tmp/a1b2c3d4e5f6.json",
        "logs/550e8400-e29b-41d4-a716-446655440000.jsonl",
        "keys/MADEUPKEY0NOTREAL123",
        "https://example.test/file.rs",
        "src/file.rs?token=made-up",
        "/",
    ] {
        assert_eq!(file_name(path), None, "{path}");
    }
}
