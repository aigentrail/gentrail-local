#![allow(clippy::unwrap_used)]
mod support;

use gentrail_core::recommendation_state;
use gentrail_local::{analysis::State, scan, scope::Scope};
use hegel::{TestCase, generators as gs};
use serde_json::json;
use std::{collections::BTreeMap, fs, process::Command};

#[hegel::test]
fn only_recurring_patterns_survive_cache_and_selected_handoff(tc: TestCase) {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join(".claude/projects/private-project");
    fs::create_dir_all(&root).unwrap();
    let end = "2026-02-01T00:00:00Z";
    let mut expected = BTreeMap::new();
    let sessions = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(12));
    for (index, bits) in sessions.into_iter().enumerate() {
        let mut observe = |id| *expected.entry(id).or_insert(0u32) += 1;
        // A "correction" is any message after a failed call, so it is counted
        // but never suggested.
        let prompt = if bits & 1 == 0 {
            "No, skip tests"
        } else {
            "No, run the tests"
        };
        let first_failed = bits & 2 != 0;
        let last_failed = bits & 4 != 0;
        let format = bits & 8 != 0;
        let first = if format {
            "cargo fmt"
        } else {
            "cargo test --lib"
        };
        let last = if bits & 16 == 0 {
            "nix develop -c cargo test"
        } else {
            "cargo test --lib"
        };
        if format && !first_failed && !last_failed {
            observe("claude-workflow-format-test");
        }
        if !format && first_failed && !last_failed && first != last {
            observe("claude-recovery-tests");
        }
        let mut transcript = String::new();
        if bits & 1 != 0 {
            transcript.push_str(&json!({"timestamp":"2026-01-09T23:59:00Z","type":"user","message":{"content":"Start"}}).to_string());
            transcript.push('\n');
            transcript.push_str(&json!({"timestamp":"2026-01-09T23:59:10Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"pre","name":"Read","input":{"file_path":"x"}}]}}).to_string());
            transcript.push('\n');
            transcript.push_str(&json!({"timestamp":"2026-01-09T23:59:20Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"pre","is_error":true,"content":"failed"}]}}).to_string());
            transcript.push('\n');
        }
        transcript.push_str(&json!({"timestamp":"2026-01-10T00:00:00Z","type":"user","message":{"content":format!("{prompt}. private-{index}")}}).to_string());
        for (id, command, failed) in [("a", first, first_failed), ("b", last, last_failed)] {
            transcript.push('\n');
            transcript.push_str(&json!({"timestamp":"2026-01-10T00:01:00Z","type":"assistant","message":{"content":[{"type":"tool_use","id":id,"name":"Bash","input":{"command":command}}]}}).to_string());
            transcript.push('\n');
            transcript.push_str(&json!({"timestamp":"2026-01-10T00:02:00Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":id,"is_error":failed,"content":"private-result"}]}}).to_string());
        }
        fs::write(
            root.join(format!("private-{index}.jsonl")),
            transcript + "\n",
        )
        .unwrap();
    }
    expected.retain(|_, sessions| *sessions >= 2);
    let scan = || scan::analyze(home.path(), end.parse().unwrap(), &Scope::User).unwrap();
    let result = scan();
    assert_eq!(result, scan());
    assert_eq!(
        result
            .recommendations
            .iter()
            .map(|item| (item.id.as_str(), item.sessions))
            .collect::<BTreeMap<_, _>>(),
        expected
    );
    assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
    let db = fs::read(home.path().join(".gentrail/history.db")).unwrap();
    assert!(!db.windows(8).any(|window| window == b"private-"));
    if result.recommendations.is_empty() {
        return;
    }
    let item = &result.recommendations
        [tc.draw(gs::integers::<usize>().max_value(result.recommendations.len() - 1))];
    let preview = || {
        Command::new(support::gentrail_bin())
            .args([
                "fix",
                "--dry-run",
                "--recommendation",
                &item.id,
                "--as-of",
                end,
                "--home",
            ])
            .arg(home.path())
            .output()
            .unwrap()
    };
    let prompt = preview();
    assert!(prompt.status.success());
    let text = String::from_utf8(prompt.stdout).unwrap();
    assert!(text.contains(&item.action) && text.contains(item.reason()));
    assert!(
        !text.contains("private-") && !item.evidence.iter().any(|row| text.contains(&row.session))
    );
    assert!(
        result
            .recommendations
            .iter()
            .all(|other| other.id == item.id || !text.contains(&other.action))
    );
    recommendation_state::set_dismissed_at_home(home.path(), &Scope::User, item, true).unwrap();
    assert!(!preview().status.success());
    assert!(
        scan()
            .recommendations
            .iter()
            .any(|r| r.id == item.id && r.state == State::Dismissed)
    );
}
