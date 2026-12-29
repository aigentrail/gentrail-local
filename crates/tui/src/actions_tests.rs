use super::*;
use engine::analysis;
use ratatui::{Terminal, backend::TestBackend};
use std::os::unix::fs::PermissionsExt;

fn press(app: &mut App, code: KeyCode) -> Action {
    app.event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

// Integration: Recheck consent before launching a reviewer process.
#[test]
fn changed_consent_never_launches_a_stale_reviewer() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    for agent in fix::Agent::ALL {
        let executable = home.path().join(agent.name());
        std::fs::write(&executable, "not executed by UI dispatch")?;
        std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o700))?;
    }
    let installed = fix::detect(Some(home.path().as_os_str()));
    for agent in fix::Agent::ALL {
        let mut app = App::new(Configuration {
            home: home.path().to_owned(),
            use_agent_dirs: false,
            scope: Scope::User,
            mode: Mode::Observe,
            theme: Theme::Dark,
            end: None,
        });
        app.preferred = None;
        app.view = View::Recommendations;
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut progress = ScanProgress::new(Instant::now()).1;
        progress.reviewer = Some(fix::select(&installed, Some(agent)));
        app.scan = ScanState::Loading(receiver, Scope::User, progress);
        let mut analysis = Analysis::from(crate::tests::report());
        analysis.recommendations.push(analysis::Recommendation {
            id: "fixture".into(),
            agent: "pi".into(),
            title: "Check environment".into(),
            count: 2,
            sessions: 2,
            evidence: Vec::new(),
            action: "Check paths".into(),
            state: analysis::State::Open,
        });
        sender.send(Ok(analysis))?;
        let action = app.poll()?;
        assert_eq!(action, Action::Continue);
    }
    Ok(())
}

// Regression: A failed review removed the local suggestions from the screen.
#[test]
fn failed_review_keeps_local_suggestions_and_starts_no_second_agent()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let executable = home.path().join("pi");
    std::fs::write(&executable, "#!/bin/sh\nexit 1\n")?;
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;
    let installed = fix::select(
        &fix::detect(Some(home.path().as_os_str())),
        Some(fix::Agent::Pi),
    )?;
    let mut analysis = Analysis::from(crate::tests::report());
    analysis
        .sessions_by_agent
        .insert(engine::report::Source::Pi, 2);
    analysis.recommendations.push(analysis::Recommendation {
        id: "fixture".into(),
        agent: "pi".into(),
        title: "Check environment".into(),
        count: 2,
        sessions: 2,
        evidence: Vec::new(),
        action: "Check paths".into(),
        state: analysis::State::Open,
    });
    let outcome = fix::enrich_analysis(&mut analysis, home.path(), &installed, &Default::default());
    assert!(matches!(outcome, fix::ReviewOutcome::Failed { .. }));
    assert_eq!(analysis.recommendations.len(), 1);

    for view in [View::Home, View::Recommendations] {
        let mut app = App::new(Configuration {
            home: home.path().to_owned(),
            use_agent_dirs: false,
            scope: Scope::User,
            mode: Mode::Observe,
            theme: Theme::Dark,
            end: None,
        });
        app.preferred = Some(fix::Agent::Pi);
        app.view = view;
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut progress = ScanProgress::new(Instant::now()).1;
        progress.reviewer = Some(Ok(installed.clone()));
        progress.review_failed = std::sync::Arc::new(true.into());
        app.scan = ScanState::Loading(receiver, Scope::User, progress);
        sender.send(Ok(analysis.clone()))?;
        assert_eq!(app.poll()?, Action::Continue);
        let mut terminal = Terminal::new(TestBackend::new(120, 40))?;
        terminal.draw(|frame| app.draw(frame))?;
        let screen = format!("{:?}", terminal.backend().buffer());
        assert!(screen.contains("The agent review failed"));
        let ScanState::Ready(shown) = &app.scan else {
            return Err("expected results".into());
        };
        assert_eq!(shown.recommendations.len(), 1);
    }
    Ok(())
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn review_uses_aggregates_and_only_launches_the_confirmed_prompt(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let home = tempfile::tempdir().unwrap();
    let reviewer =
        fix::Agent::ALL[tc.draw(gs::integers::<usize>().max_value(fix::Agent::ALL.len() - 1))];
    let executable = home.path().join(reviewer.name());
    std::fs::write(&executable, "not executed by UI dispatch").unwrap();
    std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    let configuration = Configuration {
        home: home.path().into(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme: Theme::Dark,
        end: None,
    };
    let mut analysis = Analysis::from(crate::tests::report());
    let mut hidden = Vec::new();
    let mut open = 0;
    for (index, dismissed) in tc
        .draw(gs::vecs(gs::booleans()).min_size(1).max_size(16))
        .into_iter()
        .enumerate()
    {
        let agent = format!("agent-{index}!");
        if dismissed {
            hidden.push(agent.clone());
        } else {
            open += 1;
        }
        let count = tc.draw(gs::integers::<u64>().min_value(2).max_value(10000));
        analysis.recommendations.push(analysis::Recommendation {
            id: format!("agent-{index}-missing-command"),
            agent,
            title: "Check environment".into(),
            count,
            sessions: 2,
            evidence: vec![analysis::Evidence {
                session: "private-id".into(),
                date: "2026-01-08".into(),
                count: count - 1,
            }],
            action: "Check paths".into(),
            state: if dismissed {
                analysis::State::Dismissed
            } else {
                analysis::State::Open
            },
        });
    }
    let expected = fix::workflow_prompt(&analysis, &Scope::User);
    assert_eq!(
        expected.matches("Most matches in one session").count(),
        open
    );
    assert!(
        !expected.contains("private-id") && hidden.iter().all(|agent| !expected.contains(agent))
    );
    let mut app = App::new(configuration.clone());
    app.view = View::Recommendations;
    let mut pending = Screen::new(Page::Agent, &configuration);
    pending.agents = fix::detect(Some(home.path().as_os_str()));
    pending.implementation = Some(Implementation::Single(0));
    pending.confirmation = Some(Confirmation::Send(fix::Handoff::with_prompt(
        pending.agents[0].clone(),
        expected.clone(),
        &Scope::User,
    )));
    // Polling the confirmation screen must not start an agent or consume the proposal.
    assert!(pending.take_local_implementation().is_none());
    assert!(pending.confirmation.is_some());
    assert!(pending.implementation.is_some());
    app.preferred = Some(reviewer);
    let (sender, receiver) = mpsc::sync_channel(1);
    let mut progress = ScanProgress::new(Instant::now()).1;
    let installed = fix::detect(Some(home.path().as_os_str()));
    progress.reviewer = Some(fix::select(&installed, app.preferred));
    app.scan = ScanState::Loading(receiver, Scope::User, progress);
    sender.send(Ok(analysis)).unwrap();
    let action = app.poll().unwrap();
    if open == 0 {
        assert_eq!(action, Action::Continue);
        return;
    }
    let Action::Review(handoff) = action else {
        panic!("missing direct scan handoff")
    };
    assert_eq!(handoff.agent(), reviewer);
    assert_eq!(handoff.prompt(), expected);
    assert_eq!(app.poll().unwrap(), Action::Continue);
    assert!(!app.overlay.is_screen());
    // A local scan has no default. Only confirmation should bind its agent.
    app.preferred = None;
    app.recommendations.reviewer = None;
    let cancellations = tc.draw(gs::integers::<u8>().max_value(5));
    for attempt in 0..=cancellations {
        app.review(expected.clone());
        app.overlay.screen_mut().unwrap().agents = installed.clone();
        assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
        assert_eq!(app.recommendations.reviewer, None);
        if attempt < cancellations {
            assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
            assert!(!app.overlay.is_screen());
            assert_eq!(app.recommendations.reviewer, None);
        }
    }
    // Changing the live prompt must not change the confirmed request.
    app.overlay.screen_mut().unwrap().review = None;
    let Action::Review(handoff) = press(&mut app, KeyCode::Enter) else {
        panic!("missing confirmed handoff")
    };
    assert_eq!(handoff.agent(), reviewer);
    assert_eq!(handoff.prompt(), expected);
    assert_eq!(app.recommendations.reviewer, Some(handoff.agent()));
    assert_eq!(app.preferred, None);
}

#[test]
fn agent_picker_requires_a_report_and_confirmation_and_freezes_the_request()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    for agent in fix::Agent::ALL {
        let file = home.path().join(agent.name());
        std::fs::write(&file, "not executed by UI dispatch")?;
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700))?;
    }
    let agents = fix::detect(Some(home.path().as_os_str()));
    let end = DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")?.with_timezone(&Utc);
    let report = scan::scan(home.path(), end)?;
    for (width, height) in [(100, 24), (70, 10)] {
        let mut app = App::new(Configuration {
            home: home.path().into(),
            use_agent_dirs: false,
            scope: Scope::User,
            mode: Mode::Observe,
            theme: Theme::Dark,
            end: Some(end),
        });
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        assert_eq!(press(&mut app, KeyCode::Char('4')), Action::Continue);
        terminal.draw(|frame| app.draw(frame))?;
        assert_eq!(press(&mut app, KeyCode::Char('3')), Action::Continue);
        app.overlay
            .screen_mut()
            .ok_or("agent picker missing")?
            .agents = agents.clone();
        assert_eq!(press(&mut app, KeyCode::Char('2')), Action::Continue);
        assert!(
            app.overlay
                .screen()
                .ok_or("agent picker missing")?
                .output
                .contains("Scan local sessions first")
        );
        assert!(
            app.overlay
                .screen()
                .ok_or("agent picker missing")?
                .confirmation
                .is_none()
        );
        app.scan = ScanState::Ready(Box::new(report.clone().into()));
        terminal.draw(|frame| app.draw(frame))?;
        if width == 100 {
            insta::assert_debug_snapshot!("agent_picker", terminal.backend().buffer());
        }
        // Keyboard selection reveals clipped agents and shares the mouse command dispatch.
        for _ in 0..4 {
            assert_eq!(press(&mut app, KeyCode::Down), Action::Continue);
        }
        terminal.draw(|frame| app.draw(frame))?;
        let screen = app.overlay.screen().ok_or("agent picker missing")?;
        let (area, _, _) = screen
            .targets
            .iter()
            .find(|(_, _, command)| matches!(command, Command::Send(fix::Agent::Agy)))
            .ok_or("agy target not revealed")?;
        assert_eq!(
            app.event(Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: area.x,
                row: area.y,
                modifiers: KeyModifiers::NONE
            })),
            Action::Continue
        );
        terminal.draw(|frame| app.draw(frame))?;
        if width == 100 {
            insta::assert_debug_snapshot!("agent_confirmation", terminal.backend().buffer());
        }
        let expected = fix::workflow_prompt(&report.clone().into(), &Scope::User);
        assert!(
            app.overlay
                .screen()
                .ok_or("agent picker missing")?
                .output
                .is_empty()
        );
        assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
        assert!(
            app.overlay
                .screen()
                .ok_or("agent picker missing")?
                .confirmation
                .is_none()
        );
        assert_eq!(press(&mut app, KeyCode::Char('5')), Action::Continue);
        let mut changed = report.clone();
        changed.claude.retry_loops = 99;
        app.scan = ScanState::Ready(Box::new(changed.into()));
        let Action::LaunchAgent(handoff) = press(&mut app, KeyCode::Enter) else {
            return Err("confirm did not request handoff".into());
        };
        assert_eq!(handoff.agent(), fix::Agent::Agy);
        assert_eq!(app.recommendations.reviewer, None);

        assert_eq!(handoff.prompt(), expected);
        app.overlay
            .screen_mut()
            .ok_or("agent picker missing")?
            .handoff_finished(Err("cannot start agy".into()));
        terminal.draw(|frame| app.draw(frame))?;
        assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
        assert!(!app.overlay.is_screen());
    }
    Ok(())
}

// Integration: Verify streaming TaskEvent progress draining, Connect SaaS parity controls, and Hooks async replay/doctor/custom CEL.
#[test]
fn connect_and_hooks_cli_parity_and_streaming_tasks() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let config = Configuration {
        home: home.path().to_owned(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme: Theme::Dark,
        end: None,
    };

    // 1. Streaming TaskEvent::Progress -> TaskEvent::Done drains cleanly in poll().
    let mut screen = Screen::new(Page::Connect, &config);
    let (tx, rx) = mpsc::sync_channel(8);
    screen.task = TaskState::Loading(rx);
    tx.send(TaskEvent::Progress(
        "Open https://app.gentrail.ai/approve/abc".into(),
    ))?;
    screen.poll();
    assert!(
        screen
            .output
            .contains("https://app.gentrail.ai/approve/abc")
    );
    assert!(matches!(screen.task, TaskState::Loading(_)));
    tx.send(TaskEvent::Progress("Waiting for approval…".into()))?;
    tx.send(TaskEvent::Done(Ok("Connected claude.".into())))?;
    screen.poll();
    assert_eq!(screen.output, "Connected claude.");
    assert!(matches!(screen.task, TaskState::Idle));

    // 2. Default SaaS agent precedence: connected -> installed -> Claude.
    assert_eq!(
        select_default_saas_agent(home.path(), &[], false),
        saas::saas::ImportAgent::One(fix::Agent::Claude)
    );
    let installed_omp = vec![fix::InstalledAgent {
        agent: fix::Agent::Omp,
        executable: home.path().join("omp"),
    }];
    assert_eq!(
        select_default_saas_agent(home.path(), &installed_omp, false),
        saas::saas::ImportAgent::One(fix::Agent::Omp)
    );
    let conn = saas::saas::Connection::new(
        fix::Agent::Pi,
        "https://app.gentrail.ai",
        "test-api-key-1234",
        None,
        saas::saas::WhenUnreachable::Allow,
    )?;
    conn.save(home.path())?;
    assert_eq!(
        select_default_saas_agent(home.path(), &installed_omp, false),
        saas::saas::ImportAgent::One(fix::Agent::Pi)
    );

    // 3. Page::Connect indices 0..=10, cyclers, Update 3-option confirmation, Disconnect, dry-run import, and feedback export.
    let mut connect = Screen::new(Page::Connect, &config);
    assert_eq!(
        connect.saas_agent,
        saas::saas::ImportAgent::One(fix::Agent::Pi)
    );
    let cmds = connect.commands();
    assert_eq!(cmds.len(), 11);
    assert!(matches!(cmds[0].1, Command::Preview));
    assert!(matches!(cmds[1].1, Command::Update));
    assert!(matches!(cmds[2].1, Command::ChooseAgent));
    assert!(matches!(cmds[3].1, Command::SaasAgent));
    assert!(matches!(cmds[4].1, Command::SaasLogin));
    assert!(matches!(cmds[5].1, Command::SaasDisconnect));
    assert!(matches!(cmds[6].1, Command::HistoryWindow));
    assert!(matches!(cmds[7].1, Command::ToolArgs));
    assert!(matches!(cmds[8].1, Command::HistoryImport));
    assert!(matches!(cmds[9].1, Command::Feedback));
    assert!(matches!(cmds[10].1, Command::Back));

    // Disconnect removes the saved Pi connection.
    connect.activate(Command::SaasDisconnect, &config, &ScanState::Idle);
    assert!(matches!(
        connect.confirmation,
        Some(Confirmation::SaasDisconnect)
    ));
    connect.activate(Command::Confirm, &config, &ScanState::Idle);
    assert!(connect.output.contains("Disconnected pi"));
    assert!(saas::saas::Connection::load(home.path(), fix::Agent::Pi)?.is_none());

    // Update confirmation offers Check, Install, and Cancel.
    connect.activate(Command::Update, &config, &ScanState::Idle);
    let update_cmds = connect.commands();
    assert_eq!(update_cmds.len(), 3);
    assert_eq!(update_cmds[0].0, "Check for updates");
    assert_eq!(update_cmds[1].0, "Install update");
    assert_eq!(update_cmds[2].0, "Cancel");
    connect.activate(Command::Cancel, &config, &ScanState::Idle);

    // Cycle SaaS agent, History window (to Dry run 30 days), and Tool arguments (to Metadata only), then run async import + feedback.
    connect.activate(Command::SaasAgent, &config, &ScanState::Idle);
    assert_eq!(
        connect.saas_agent,
        saas::saas::ImportAgent::One(fix::Agent::Omp)
    );
    connect.activate(Command::HistoryWindow, &config, &ScanState::Idle);
    assert_eq!(connect.history_window, HistoryWindow::AllHistory);
    connect.activate(Command::HistoryWindow, &config, &ScanState::Idle);
    assert_eq!(connect.history_window, HistoryWindow::DryRun30Days);
    connect.activate(Command::ToolArgs, &config, &ScanState::Idle);
    assert_eq!(connect.tool_args, ToolArgsMode::MetadataOnly);
    connect.activate(Command::HistoryImport, &config, &ScanState::Idle);
    connect.wait_idle();
    assert!(connect.output.contains("Dry run"));
    assert!(connect.output.contains("Metadata only"));

    connect.activate(Command::Feedback, &config, &ScanState::Idle);
    connect.wait_idle();
    assert!(connect.output.contains("Saved redacted feedback bundle"));
    assert!(home.path().join("gentrail-feedback.json").is_file());

    // 4. Page::Hooks: Doctor confirmation + offline async check, ReplayRules with fault suite, and CustomReplay edit/enter/esc.
    let rules_dir = home.path().join(".config/gentrail");
    std::fs::create_dir_all(&rules_dir)?;
    std::fs::write(
        rules_dir.join("rules.json"),
        r#"{"rules":[{"name":"block-rm","condition":{"cel":"e.tool_name == 'Bash' && e.tool_input.command.contains('rm -rf')"}}]}"#,
    )?;
    let mut hooks = Screen::new(Page::Hooks, &config);
    hooks.activate(Command::Doctor, &config, &ScanState::Idle);
    let doc_cmds = hooks.commands();
    assert_eq!(doc_cmds.len(), 3);
    assert_eq!(doc_cmds[0].0, "Run offline check");
    assert_eq!(doc_cmds[1].0, "Run online check (verify SaaS)");
    assert_eq!(doc_cmds[2].0, "Cancel");
    hooks.activate(Command::Confirm, &config, &ScanState::Idle);
    hooks.wait_idle();
    assert!(hooks.output.contains("Gentrail Doctor"));

    hooks.activate(Command::ReplayRules, &config, &ScanState::Idle);
    hooks.wait_idle();
    assert!(hooks.output.contains("block-rm"));
    assert!(hooks.output.contains("risky caught"));
    assert!(hooks.output.contains("benign false positives"));

    hooks.activate(Command::CustomReplay, &config, &ScanState::Idle);
    assert!(hooks.editing);
    assert!(hooks.navigation_control().is_none());
    assert!(hooks.footer_hint().contains("run replay"));
    hooks.event(
        Event::Paste("e.tool_name == 'Bash'".into()),
        &config,
        &ScanState::Idle,
    );
    hooks.event(
        Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        &config,
        &ScanState::Idle,
    );
    assert!(!hooks.editing);
    hooks.wait_idle();
    assert!(hooks.output.contains("Custom CEL replay"));
    assert!(hooks.output.contains("risky-rm-rf"));
    assert!(hooks.output.contains("benign-cargo-test"));

    // Esc cancels custom CEL editing without running replay.
    hooks.output.clear();
    hooks.activate(Command::CustomReplay, &config, &ScanState::Idle);
    hooks.event(
        Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        &config,
        &ScanState::Idle,
    );
    assert!(!hooks.editing);
    assert!(hooks.output.is_empty());

    // Footer hint for Confirmation::Modes carries keybinds so body text stays clean.
    hooks.confirmation = Some(Confirmation::Modes(vec![(
        hooks::Agent::Claude,
        ProtectionMode::Block,
    )]));
    assert!(hooks.footer_hint().contains("←→ mode"));
    Ok(())
}

// Regression: Applying hooks to every agent disconnected the connected ones.
#[test]
fn applying_hooks_to_every_agent_keeps_connected_ones() -> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    let config = Configuration {
        home: home.path().to_owned(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme: Theme::Dark,
        end: None,
    };
    let connected = [hooks::Agent::Codex, hooks::Agent::Omp];
    for agent in connected {
        hooks::install_saas(agent, &Scope::User, Mode::Enforce, config.hook_home())?;
    }
    let mut screen = Screen::new(Page::Hooks, &config);
    let mut terminal = Terminal::new(TestBackend::new(100, 30))?;
    let mut apply = |command, reports| -> Result<Vec<hooks::Status>, Box<dyn std::error::Error>> {
        screen.activate(command, &config, &ScanState::Idle);
        terminal.draw(|frame| screen.draw(&Palette::DARK, frame, frame.area(), &config))?;
        let dialog = terminal.backend().to_string();
        assert_eq!(
            dialog.contains("stay connected and keep reporting to Gentrail."),
            reports,
            "{dialog}"
        );
        screen.activate(Command::Confirm, &config, &ScanState::Idle);
        // The page shows what was written, not what was requested.
        let shown = screen.hook_status.as_ref().map_err(Clone::clone)?;
        let written = hooks::run(
            hooks::Action::Status,
            hooks::Selection::All,
            &Scope::User,
            Mode::Observe,
            config.hook_home(),
        )?;
        assert_eq!(serde_json::json!(shown), serde_json::json!(written));
        Ok(written)
    };
    for status in apply(Command::Install, true)? {
        assert!(status.mode == Some(Mode::Observe));
        assert_eq!(status.saas, connected.contains(&status.agent));
    }
    for status in apply(Command::Remove, false)? {
        assert!(status.state == hooks::State::Absent && !status.saas);
    }
    for status in apply(Command::Install, false)? {
        assert!(status.state == hooks::State::Configured && !status.saas);
    }
    Ok(())
}
