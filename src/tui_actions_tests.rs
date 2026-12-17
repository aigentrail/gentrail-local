use super::*;
use crate::analysis;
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
        let mut analysis = Analysis::from(crate::tui::tests::report());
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
    let mut analysis = Analysis::from(crate::tui::tests::report());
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
    assert!(app.screen.is_none());
    // A local scan has no default. Only confirmation should bind its agent.
    app.preferred = None;
    app.recommendations.reviewer = None;
    let cancellations = tc.draw(gs::integers::<u8>().max_value(5));
    for attempt in 0..=cancellations {
        app.review(expected.clone());
        app.screen.as_mut().unwrap().agents = installed.clone();
        assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
        assert_eq!(app.recommendations.reviewer, None);
        if attempt < cancellations {
            assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
            assert!(app.screen.is_none());
            assert_eq!(app.recommendations.reviewer, None);
        }
    }
    // Changing the live prompt must not change the confirmed request.
    app.screen.as_mut().unwrap().review = None;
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
        app.screen.as_mut().ok_or("agent picker missing")?.agents = agents.clone();
        assert_eq!(press(&mut app, KeyCode::Char('2')), Action::Continue);
        assert!(
            app.screen
                .as_ref()
                .ok_or("agent picker missing")?
                .output
                .contains("Scan local sessions first")
        );
        assert!(
            app.screen
                .as_ref()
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
        let screen = app.screen.as_ref().ok_or("agent picker missing")?;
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
            app.screen
                .as_ref()
                .ok_or("agent picker missing")?
                .output
                .is_empty()
        );
        assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
        assert!(
            app.screen
                .as_ref()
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
        app.screen
            .as_mut()
            .ok_or("agent picker missing")?
            .handoff_finished(Err("cannot start agy".into()));
        terminal.draw(|frame| app.draw(frame))?;
        assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
        assert!(app.screen.is_none());
    }
    Ok(())
}
