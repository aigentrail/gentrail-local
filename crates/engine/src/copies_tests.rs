use super::*;
use serde_json::{Value, json};

#[hegel::test]
fn places_of_copies_match_the_records_they_were_made_from(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let mut copied = Copied::default();
    let mut starts = Vec::new();
    let mut place = 0;
    for _ in 0..tc.draw(gs::integers::<u8>().max_value(40)) {
        let end = place + 1 + u64::from(tc.draw(gs::integers::<u8>()));
        let copy = tc.draw(gs::booleans());
        if copy {
            copied.add(&(place..end));
        }
        starts.push((place, copy));
        place = end;
    }
    for (start, copy) in &starts {
        assert_eq!(copied.contains(*start), *copy);
    }
    assert!(!copied.contains(place));
    assert_eq!(copied.name(place).is_empty(), copied.0.is_empty());
    // What comes later doesn't change the name of the start of the file.
    let before = copied.name(place);
    copied.add(&(place..place + 1));
    assert_eq!(copied.name(place), before);
    assert_ne!(copied.name(place + 1), before);
}

fn codex_keys(records: &[Value]) -> Vec<Option<u64>> {
    let mut reader = Reader::default();
    records
        .iter()
        .map(|record| {
            let text = record.to_string();
            let line: Line = serde_json::from_str(&text).unwrap();
            reader.keys(&line, Source::Codex)[0]
        })
        .collect()
}

// Regression: A record between two turns has no ID, so the first one of a fork must
// not stand for the first one that the original wrote later.
#[test]
fn a_codex_record_without_an_open_turn_has_no_key() {
    let event = |kind: &str, more: Value| {
        let mut payload = json!({"type": kind});
        payload
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        json!({"type": "event_msg", "payload": payload})
    };
    let turn = json!({"turn_id": "019b0000-0000-7000-8000-000000000001"});
    let said = || event("user_message", json!({"message": "go"}));
    let keys = codex_keys(&[
        said(),
        event("task_started", turn.clone()),
        said(),
        said(),
        event("turn_aborted", turn.clone()),
        said(),
        // Codex reuses such IDs in every session.
        event("task_started", json!({"turn_id": "auto-compact-0"})),
        said(),
    ]);
    let known: Vec<_> = keys.iter().map(Option::is_some).collect();
    assert_eq!(known, [false, true, true, true, true, false, false, false]);
    assert_ne!(keys[2], keys[3]);
    // A copy has another time and the same keys.
    let mut copy = said();
    copy["timestamp"] = json!("2026-01-10T00:00:00Z");
    let copied = codex_keys(&[event("task_started", turn), copy]);
    assert_eq!(copied, keys[1..3]);
}
