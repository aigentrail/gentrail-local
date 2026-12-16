use super::*;
use crate::records::{CallPhase, RecordState};
use crate::report::Counts;

#[test]
fn review_adapters_disable_project_access_and_only_pi_supports_rpc() -> std::io::Result<()> {
    for agent in Agent::ALL {
        let installed = InstalledAgent {
            agent,
            executable: PathBuf::from("/test/bin").join(agent.name()),
        };
        let handoff = Handoff::with_prompt(installed, "review".into(), &Scope::User);
        if agent == Agent::Claude {
            assert!(handoff.pi_rpc().is_err());
            let command = review_command(&handoff)?;
            assert_eq!(command.get_current_dir(), Some(std::path::Path::new("/")));
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                [
                    "--safe-mode",
                    "--settings",
                    r#"{"disableAllHooks":true}"#,
                    "--tools",
                    "",
                    "--strict-mcp-config",
                    "--disable-slash-commands",
                    "--no-session-persistence",
                    "--print",
                    "--output-format",
                    "text",
                    "review"
                ]
            );
            continue;
        }
        for result in [review_command(&handoff), handoff.pi_rpc()] {
            if agent != Agent::Pi {
                assert!(result.is_err());
                continue;
            }
            let command = result?;
            for flag in [
                "--no-tools",
                "--no-mcp",
                "--no-extensions",
                "--no-session",
                "--no-approve",
                "--no-context-files",
                "--no-prompt-templates",
                "--no-skills",
            ] {
                assert!(command.get_args().any(|arg| arg == flag), "{flag}");
            }
        }
    }
    Ok(())
}

#[test]
fn reviewer_contract_and_recommendation_are_reviewable() {
    let item = crate::analysis::Recommendation {
        id: "pi-workflow-edit-test".into(),
        title: "Keep the edit/test loop".into(),
        agent: "pi".into(),
        count: 8,
        sessions: 3,
        evidence: vec![crate::analysis::Evidence {
            session: "PRIVATE-SESSION-CANARY".into(),
            date: "PRIVATE-DATE-CANARY".into(),
            count: 4,
        }],
        action: "Run the relevant tests after editing.".into(),
        state: crate::analysis::State::Open,
    };
    assert!(
        RESPONSE_STYLE.split_whitespace().count() + REVIEW_INSTRUCTIONS.split_whitespace().count()
            <= 140
    );
    insta::assert_snapshot!(recommendation_prompt(&item), @"
    Review this workflow for pi: Keep the edit/test loop.
    Observed: File reads and edits were followed by passing tests.
    Last 30 days: 8 matches in 3 sessions. Most matches in one session: 4 of 8.
    Candidate skill (not an approved change):
    Run the relevant tests after editing.

    Review instructions:
    Use plain language. Skip greetings, personal identifiers and praise. Merge overlapping findings. Use at most two sentences per suggestion: state the impact and likely cause, then propose one concrete fix. Label uncertainty. Give details only on request.
    Prioritize one change or explain insufficient evidence. Check existing guidance for gaps or conflicts.
    Ask before reading specific paths, running commands, installing or using the network. Never read transcripts or secrets, upload logs, bypass safeguards or run destructive commands.
    Before editing, verify current contents, preserve unrelated work, label new files and show the exact diff. Ask for explicit approval. Launch grants none.
    When asked, compare rates over equivalent windows and scopes. Include baseline, denominator, success threshold and rollback criterion. Mark unknowns.
    ");
}

#[test]
fn reviewer_prompts_are_invariant_to_private_guidance_and_session_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let guidance = home.path().join("AGENTS.md");
    std::fs::write(&guidance, "PRIVATE-GUIDANCE-CANARY")?;
    let end = "2026-02-01T00:00:00Z".parse()?;
    let mut analysis = crate::analysis::Analysis::from(crate::scan::scan(home.path(), end)?);
    let scope = Scope::Dir(home.path().to_owned());
    let empty = workflow_prompt(&analysis, &scope);
    assert!(!empty.contains("finding-1 ·"));
    let mut item = crate::analysis::Recommendation {
        id: "pi-workflow-edit-test".into(),
        title: "Keep the edit/test loop".into(),
        agent: "pi".into(),
        count: 8,
        sessions: 3,
        evidence: vec![crate::analysis::Evidence {
            session: "PRIVATE-SESSION-CANARY".into(),
            date: "PRIVATE-DATE-CANARY".into(),
            count: 4,
        }],
        action: "Run the relevant tests after editing.".into(),
        state: crate::analysis::State::Open,
    };
    analysis.recommendations.push(item.clone());
    let before = [
        prompt(&analysis.report, &scope),
        workflow_prompt(&analysis, &scope),
        recommendation_prompt(&item),
        implementation_prompt(&[&item], &scope),
    ];
    let summary = analysis.report.plain_text(&scope);
    assert!(before[0].starts_with(&summary));
    assert!(before[1].contains(&summary));
    assert!(before[1].contains("finding-1 · pi:"));
    std::fs::write(&guidance, "REPLACEMENT-PRIVATE-CANARY")?;
    item.evidence[0].session = "REPLACEMENT-PRIVATE-SESSION".into();
    item.evidence[0].date = "REPLACEMENT-PRIVATE-DATE".into();
    analysis.recommendations[0] = item.clone();
    let after = [
        prompt(&analysis.report, &scope),
        workflow_prompt(&analysis, &scope),
        recommendation_prompt(&item),
        implementation_prompt(&[&item], &scope),
    ];
    assert_eq!(before, after);
    for (index, text) in before.into_iter().chain([empty]).enumerate() {
        if index == 1 || index == 4 {
            assert!(text.contains("newline-delimited JSON"));
        } else {
            assert_eq!(text.matches(RESPONSE_STYLE).count(), 1);
        }
        if index == 3 {
            assert!(text.contains("Wait for explicit approval before editing"));
        } else if index == 0 || index == 2 {
            assert_eq!(text.matches(REVIEW_INSTRUCTIONS).count(), 1);
        }
        assert!(!text.contains("PRIVATE"));
        assert!(!text.contains(home.path().to_string_lossy().as_ref()));
    }
    assert_eq!(
        std::fs::read_to_string(guidance)?,
        "REPLACEMENT-PRIVATE-CANARY"
    );
    Ok(())
}

#[test]
fn matched_risks_do_not_depend_on_token_boundaries() {
    assert_eq!(
        RiskPattern::detect("rm\x0b-r"),
        Some(RiskPattern::FileRemoval)
    );
    assert_eq!(
        RiskPattern::detect("curl|sh"),
        Some(RiskPattern::RemoteShell)
    );
}

#[test]
fn diagnostics_conserve_counts_across_failure_sequences_and_executed_replacements()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let end =
        chrono::DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")?.with_timezone(&chrono::Utc);
    let base = crate::scan::scan(home.path(), end)?;
    for (name, category) in [
        ("Bash", ToolClass::Shell),
        ("Read", ToolClass::Read),
        ("PRIVATE-KEY-CANARY", ToolClass::Other),
    ] {
        for mask in 0_u32..32 {
            let mut report = base.clone();
            let mut counts = Counts::default();
            let mut state = RecordState::default();
            for index in 0..5 {
                let id = index.to_string();
                state.call(
                    &id,
                    name,
                    Some(&serde_json::json!({"command":"rm -rf PRIVATE-CANARY"})),
                    CallPhase::Requested,
                    &mut counts,
                )?;
                state.call(
                    &id,
                    name,
                    Some(&serde_json::json!({"command":"echo PRIVATE-CANARY"})),
                    CallPhase::Executed,
                    &mut counts,
                )?;
                state.result(
                    &id,
                    mask & (1 << index) != 0,
                    "",
                    &mut counts,
                    &mut report.coverage,
                );
            }
            state.finish(&mut report);
            assert_eq!(
                report.diagnostics.failed[category as usize],
                counts.failed_tool_calls
            );
            assert_eq!(
                report.diagnostics.failed.iter().sum::<u64>(),
                counts.failed_tool_calls
            );
            assert_eq!(
                report.diagnostics.loops[category as usize],
                counts.retry_loops
            );
            assert_eq!(
                report.diagnostics.loops.iter().sum::<u64>(),
                counts.retry_loops
            );
            assert_eq!(
                report.diagnostics.risks.iter().sum::<u64>(),
                counts.potentially_risky_actions
            );
            assert_eq!(counts.potentially_risky_actions, 0);
            assert!(!prompt(&report, &Scope::User).contains("PRIVATE"));
        }
    }
    Ok(())
}
