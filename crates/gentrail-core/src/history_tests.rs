use super::*;

// Integration: A failed database transaction must not advance a cursor.
#[test]
fn cursor_batches_and_replacement_transactions_are_atomic() -> Result<(), Box<dyn std::error::Error>>
{
    let home = tempfile::tempdir()?;
    let mut history = History::open(home.path())?;
    let event = Event {
        diagnostics: Default::default(),
        patterns: Vec::new(),
        subjects: Vec::new(),
        timestamp: "2026-01-10T00:00:00Z".parse()?,
        counts: Counts {
            tasks: 1,
            ..Counts::default()
        },
    };
    history.begin_scan()?;
    for index in 0..101 {
        history.replace(
            &format!("{index:064x}"),
            "1:2:3",
            Source::Claude,
            &Coverage::default(),
            true,
            std::slice::from_ref(&event),
        )?;
    }
    history.commit_scan()?;
    drop(history);
    let mut history = History::open(home.path())?;
    let first = history.pending("cloud")?;
    assert_eq!(first.sessions.len(), 100);
    history.acknowledge("cloud", &first)?;
    let last = history.pending("cloud")?;
    assert_eq!(last.sessions.len(), 1);
    assert!(last.through_revision > first.through_revision);
    assert_eq!(history.pending("self-hosted")?.sessions.len(), 100);
    history.begin_scan()?;
    history.replace(
        &first.sessions[0].session_key,
        "new fingerprint",
        Source::Claude,
        &Coverage::default(),
        true,
        std::slice::from_ref(&event),
    )?;
    let before_failure = history.pending("cloud")?;
    let invalid = Event {
        counts: Counts {
            tasks: u64::MAX,
            ..Counts::default()
        },
        ..event
    };
    assert!(
        history
            .replace(
                &last.sessions[0].session_key,
                "changed",
                Source::Claude,
                &Coverage::default(),
                true,
                &[invalid]
            )
            .is_err()
    );
    assert!(history.pending("cloud")? == before_failure);
    // A later failure must not publish earlier replacements from the same scan.
    drop(history);
    let mut history = History::open(home.path())?;
    assert!(history.pending("cloud")? == last);
    history.acknowledge("cloud", &last)?;
    assert!(history.pending("cloud")?.sessions.is_empty());
    Ok(())
}

// Exhaustive: Cover every planned and executed risk combination.
#[test]
fn executed_arguments_correct_the_original_summary_without_negative_counters() -> Result<(), String>
{
    use crate::records::{CallPhase, RecordState};
    for planned_risky in [false, true] {
        for executed_risky in [false, true] {
            let mut state = RecordState::default();
            state.history = Some(Vec::new());
            state.set_timestamp("2026-01-10T00:00:00Z".parse().map_err(|_| "fixture date")?);
            let mut counts = Counts::default();
            for (phase, risky) in [
                (CallPhase::Requested, planned_risky),
                (CallPhase::Executed, executed_risky),
            ] {
                let before = counts.clone();
                let arguments = serde_json::json!({"command": if risky { "rm -rf /synthetic" } else { "echo safe" }});
                state.call("call", "bash", Some(&arguments), phase, &mut counts)?;
                state.capture(&before, &counts)?;
            }
            let events = state.history.ok_or("missing summary events")?;
            assert_eq!(events.iter().map(|e| e.counts.tool_calls).sum::<u64>(), 1);
            assert_eq!(
                events
                    .iter()
                    .map(|e| e.counts.potentially_risky_actions)
                    .sum::<u64>(),
                u64::from(executed_risky)
            );
        }
    }
    Ok(())
}
