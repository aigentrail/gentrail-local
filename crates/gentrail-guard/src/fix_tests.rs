use super::*;
use gentrail_core::records::{CallPhase, RecordState};
use gentrail_core::report::Counts;

// Exhaustive: Check the read-only command contract for every agent.
#[test]
fn discussion_uses_native_project_context_without_granting_edits()
-> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from("/test/project");
    for agent in Agent::ALL {
        let executable = PathBuf::from("/test/bin").join(agent.name());
        let installed = InstalledAgent {
            agent,
            executable: executable.clone(),
        };
        let handoff = Handoff::with_prompt(installed, String::new(), &Scope::Dir(root.clone()));
        let command = handoff.discussion_command();
        assert_eq!(command.get_program(), executable);
        assert_eq!(command.get_current_dir(), Some(root.as_path()));
        assert!(
            command
                .get_envs()
                .all(|(key, _)| key != "HOME" && key != "CODEX_HOME")
        );
        let args: Vec<_> = command.get_args().collect();
        let required = match agent {
            Agent::Claude => "Read,Grep,Glob",
            Agent::Pi => "read,grep,find,ls",
            Agent::Omp => "read,grep,glob",
            Agent::Codex => "read-only",
            Agent::Agy => {
                let settings = args
                    .windows(2)
                    .find(|pair| pair[0] == "--settings")
                    .ok_or("missing agy settings")?[1];
                let settings: serde_json::Value =
                    serde_json::from_slice(settings.as_encoded_bytes())?;
                let denied = settings["permissions"]["deny"]
                    .as_array()
                    .ok_or("missing deny rules")?;
                for action in ["write_file(*)", "command(*)", "mcp(*)"] {
                    assert!(denied.iter().any(|rule| rule == action));
                }
                "plan"
            }
        };
        assert!(args.iter().any(|arg| *arg == required));
    }
    Ok(())
}

// Integration: Isolate each supported reviewer in a temporary workspace.
#[test]
fn background_review_requires_isolation() -> std::io::Result<()> {
    let workspace = tempfile::tempdir()?;
    for agent in Agent::ALL {
        let installed = InstalledAgent {
            agent,
            executable: PathBuf::from("/test/bin").join(agent.name()),
        };
        let handoff = Handoff::with_prompt(installed, "review".into(), &Scope::User);
        let command = review_command(&handoff, workspace.path())?;
        assert_eq!(command.get_current_dir(), Some(workspace.path()));
        let args: Vec<_> = command.get_args().collect();
        let required: &[&str] = match agent {
            Agent::Claude => &[
                "--safe-mode",
                "--settings",
                r#"{"disableAllHooks":true}"#,
                "--tools",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--no-session-persistence",
            ],
            Agent::Codex => {
                assert!(command.get_envs().any(|(key, value)| key == "CODEX_HOME"
                    && value == Some(workspace.path().as_os_str())));
                &[
                    "--ignore-user-config",
                    "--ignore-rules",
                    "--ephemeral",
                    "read-only",
                    "shell_tool",
                    "hooks",
                    "plugins",
                    "project_doc_max_bytes=0",
                    "skip_host_skill_discovery",
                ]
            }
            Agent::Omp => &[
                "--no-tools",
                "--no-extensions",
                "--no-rules",
                "--no-skills",
                "--no-context-files",
                "--no-session",
            ],
            Agent::Pi => &[
                "--no-tools",
                "--no-mcp",
                "--no-extensions",
                "--no-session",
                "--no-approve",
                "--no-context-files",
                "--no-prompt-templates",
                "--no-skills",
            ],
            Agent::Agy => &[
                "--disable-slash-commands",
                "--mode",
                "plan",
                "--print",
                "--output-format",
                "text",
            ],
        };
        for flag in required {
            assert!(args.iter().any(|arg| arg == flag), "{agent:?} {flag}");
        }
    }
    Ok(())
}

#[test]
fn reviewer_contract_and_recommendation_are_reviewable() {
    let item = gentrail_core::analysis::Recommendation {
        id: "pi-workflow-edit-test".into(),
        title: "Keep the edit/test loop".into(),
        agent: "pi".into(),
        count: 8,
        sessions: 3,
        evidence: vec![gentrail_core::analysis::Evidence {
            session: "PRIVATE-SESSION-CANARY".into(),
            date: "PRIVATE-DATE-CANARY".into(),
            count: 4,
        }],
        action: "Run the relevant tests after editing.".into(),
        state: gentrail_core::analysis::State::Open,
    };
    assert!(
        RESPONSE_STYLE.split_whitespace().count() + REVIEW_INSTRUCTIONS.split_whitespace().count()
            <= 140
    );
    insta::assert_snapshot!(recommendation_prompt(&item), @"
    Review this workflow for pi: Keep the edit/test loop.
    Observed: File reads and edits were followed by passing tests.
    Last 30 days: 8 matches in 3 sessions. Most matches in one session: 4 of 8.
    Candidate Gentrail rule (not yet approved, prefer it over prose when it catches the failure):
    WARN gentrail:fix-verify-before-ship: e.session.is_shipping_command == true && e.session.unverified_edits == true
    Candidate skill (not an approved change):
    Run the relevant tests after editing.

    Review instructions:
    Use plain language. Skip greetings, personal identifiers and praise. Merge overlapping findings. Cite exact counts and label uncertainty.
    Prioritize all distinct concrete issues backed by tool failures, error signatures, and recurring cross-session user prompts.
    Fix root causes in code, types, linters, tests, or deterministic hooks (such as gentrail rules) before adding AGENTS.md prose.
    Check existing guidance for gaps or conflicts without editing. Ask before reading paths, running commands, installing or using the network. Never read raw transcripts or secrets, upload logs, bypass safeguards or run destructive commands.
    Before editing, verify current contents, preserve unrelated work, label new files and show the exact diff. Ask for explicit approval. Launch grants none.
    When asked, compare rates over equivalent windows and scopes. Include baseline, denominator, success threshold and rollback criterion. Mark unknowns.
    ");
}

// Exhaustive: Every generated guardrail compiles, installs idempotently, and matches its target failure.
#[test]
fn every_guardrail_candidate_installs_and_matches_its_failure()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::session_guard::{RuleInstall, install_rule};
    let home = gentrail_core::test_home()?;
    let mut names = std::collections::BTreeSet::new();
    for (_, suffixes) in GuardrailKind::ALL {
        for suffix in suffixes {
            let item = gentrail_core::analysis::Recommendation {
                id: format!("claude-{suffix}"),
                title: String::new(),
                agent: "Claude Code".into(),
                count: 3,
                sessions: 2,
                evidence: Vec::new(),
                action: String::new(),
                state: gentrail_core::analysis::State::Open,
            };
            let rule = guardrail_candidate(&item).ok_or("missing candidate")?;
            gentrail_cel::Matcher::from_expression(&rule.expression)?;
            let fresh = names.insert(rule.name.clone());
            match install_rule(home.path(), &Scope::User, &rule)? {
                RuleInstall::Installed { total_rules, .. } => {
                    assert!(fresh);
                    assert_eq!(total_rules, names.len());
                }
                RuleInstall::Present { name, .. } => {
                    assert!(!fresh);
                    assert_eq!(name, rule.name);
                }
            }
        }
    }
    assert_eq!(names.len(), GuardrailKind::ALL.len());
    let item = gentrail_core::analysis::Recommendation {
        id: "claude-corrections-safety".into(),
        title: String::new(),
        agent: "Claude Code".into(),
        count: 3,
        sessions: 2,
        evidence: Vec::new(),
        action: String::new(),
        state: gentrail_core::analysis::State::Open,
    };
    let rule = guardrail_candidate(&item).ok_or("missing candidate")?;
    let matcher = gentrail_cel::Matcher::from_expression(&rule.expression)?;
    let matches = |key: &str, command: &str| {
        matcher.matches(&serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {key: command},
        }))
    };
    for command in [
        "rm -rf /tmp/data",
        "cd repo && git reset --hard HEAD~1",
        "git push --force origin main",
        "chmod -R 777 .",
        "sudo dd if=/dev/zero of=/dev/sda",
    ] {
        assert!(matches("command", command)?, "expected match: {command}");
        assert!(matches("cmd", command)?, "expected match: {command}");
    }
    for command in [
        "git status",
        "cargo test",
        "echo firm",
        "git push origin main",
    ] {
        assert!(!matches("command", command)?, "unexpected match: {command}");
    }

    // The installed rules act in a hook, not only in a preview.
    for (command, warns) in [
        ("rm -rf /tmp/data", true),
        ("cargo test", true),
        ("nix develop -c cargo test", false),
        ("git status", false),
    ] {
        let event = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "synthetic",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        })
        .to_string();
        let outcome = crate::hook::run(
            &Scope::User,
            Some(home.path()),
            gentrail_core::scope::Mode::Enforce,
            &mut event.as_bytes(),
        );
        let warned = matches!(outcome, crate::hook::Outcome::Warn(_));
        assert_eq!(warned, warns, "{command}");
    }
    Ok(())
}

// Integration: Keep private workspace data out of reviewer requests.
#[test]
fn reviewer_prompts_are_invariant_to_private_guidance_and_session_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let guidance = home.path().join("AGENTS.md");
    std::fs::write(&guidance, "PRIVATE-GUIDANCE-CANARY")?;
    let end = "2026-02-01T00:00:00Z".parse()?;
    let mut analysis =
        gentrail_core::analysis::Analysis::from(gentrail_core::scan::scan(home.path(), end)?);
    let scope = Scope::Dir(home.path().to_owned());
    let empty = workflow_prompt(&analysis, &scope);
    assert!(!empty.contains("finding-1 ·"));
    let mut item = gentrail_core::analysis::Recommendation {
        id: "pi-workflow-edit-test".into(),
        title: "Keep the edit/test loop".into(),
        agent: "pi".into(),
        count: 8,
        sessions: 3,
        evidence: vec![gentrail_core::analysis::Evidence {
            session: "PRIVATE-SESSION-CANARY".into(),
            date: "PRIVATE-DATE-CANARY".into(),
            count: 4,
        }],
        action: "Run the relevant tests after editing.".into(),
        state: gentrail_core::analysis::State::Open,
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

#[hegel::test]
fn risk_categories_survive_shell_whitespace(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let space: String = tc
        .draw(
            gs::vecs(gs::sampled_from(vec![
                ' ', '\t', '\x0b', '\r', '\n', '\x0c',
            ]))
            .min_size(1)
            .max_size(12),
        )
        .into_iter()
        .collect();
    let detect = |command: String| {
        gentrail_core::risk::detect("Bash", Some(&serde_json::json!({"command": command})))
    };
    assert_eq!(detect(format!("rm{space}-r")), [RiskPattern::FileRemoval]);
    assert_eq!(
        detect(format!("curl|{}sh", space.trim_start_matches(' '))),
        [RiskPattern::RemoteShell]
    );
}

// Exhaustive: Enumerate all five-call outcome sequences for each tool class.
#[test]
fn diagnostics_conserve_counts_across_failure_sequences_and_executed_replacements()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let end =
        chrono::DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")?.with_timezone(&chrono::Utc);
    let base = gentrail_core::scan::scan(home.path(), end)?;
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
                    Some(mask & (1 << index) != 0),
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

#[hegel::test]
fn workflow_prompt_synthesizes_from_scored_telemetry_without_hardcoded_patterns(
    tc: hegel::TestCase,
) {
    use hegel::generators as gs;
    let failures = tc.draw(gs::integers::<u64>().min_value(1).max_value(50));
    let leaks = tc.draw(gs::integers::<u64>().min_value(1).max_value(50));
    let mut claude = gentrail_core::report::Counts {
        tool_calls: failures + 10,
        failed_tool_calls: failures,
        potential_pii_outputs: leaks,
        ..gentrail_core::report::Counts::default()
    };
    claude.tool_stats.insert(
        "Bash".into(),
        gentrail_core::report::ToolStats {
            calls: failures + 10,
            failures,
        },
    );
    claude
        .error_signatures
        .insert(("Bash".into(), "No such file or directory".into()), 2);
    let analysis = gentrail_core::analysis::Analysis::from(gentrail_core::report::Report {
        schema_version: 1,
        window_start: chrono::DateTime::UNIX_EPOCH,
        window_end_exclusive: chrono::DateTime::UNIX_EPOCH,
        claude,
        codex: gentrail_core::report::Counts::default(),
        pi: gentrail_core::report::Counts::default(),
        omp: gentrail_core::report::Counts::default(),
        agy: gentrail_core::report::Counts::default(),
        coverage: gentrail_core::report::Coverage::default(),
        diagnostics: Default::default(),
        projects: Default::default(),
        by_agent: Default::default(),
        facts: Default::default(),
        problems: Vec::new(),
        verification: None,
    });
    assert!(analysis.recommendations.is_empty());
    let prompt = crate::fix::workflow_prompt(&analysis, &gentrail_core::scope::Scope::User);
    assert!(prompt.contains("Tool failure breakdown:"));
    assert!(prompt.contains("Scored factory findings"));
    assert!(prompt.contains("Top normalized error signatures (PII-redacted):"));
    assert!(prompt.contains("Personal data & credential exposure"));
}
