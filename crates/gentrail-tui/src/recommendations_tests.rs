use super::*;
use gentrail_core::analysis::Evidence;
use ratatui::{Terminal, backend::TestBackend};

fn fixture() -> Analysis {
    let mut analysis = Analysis::from(crate::tests::report());
    analysis
        .sessions_by_agent
        .insert(gentrail_core::report::Source::Pi, 10);
    analysis.recommendations = [
        (
            "claude-recovery-tests",
            "Check the test environment before retrying",
            "Claude Code",
            48,
            State::Open,
        ),
        (
            "pi-workflow-edit-test",
            "Save the read-edit-test workflow as a skill",
            "pi",
            7,
            State::Open,
        ),
        (
            "codex-corrections-safety",
            "Ask before sensitive operations",
            "Codex",
            7,
            State::Open,
        ),
        (
            "omp-corrections-scope",
            "Limit changes to the requested scope",
            "omp",
            2,
            State::Open,
        ),
        (
            "pi-corrections-context",
            "Limit tool output",
            "pi",
            3,
            State::Dismissed,
        ),
        (
            "codex-missing-command",
            "Load the project environment before running tools",
            "Codex",
            5,
            State::Resolved,
        ),
    ]
    .into_iter()
    .map(|(id, title, agent, count, state)| Recommendation {
        id: id.into(),
        title: title.into(),
        agent: agent.into(),
        count,
        sessions: 2,
        evidence: vec![
            Evidence {
                session: "session-a7c9".into(),
                date: "2026-01-08".into(),
                count: count - 1,
            },
            Evidence {
                session: "session-b4d8".into(),
                date: "2026-01-15".into(),
                count: 1,
            },
        ],
        action: "Inspect the first failure, correct the invocation, then retry once.".into(),
        state,
    })
    .collect();
    analysis
}

fn app(theme: Theme) -> App {
    let mut app = App::new(Configuration {
        home: "/synthetic/home".into(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme,
        end: Some(fixture().window_end_exclusive),
    });
    app.view = View::Recommendations;
    app.scan = ScanState::Ready(Box::new(fixture()));
    app
}

fn press(app: &mut App, code: KeyCode) -> Action {
    app.event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

fn screen(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    buffer
        .content()
        .chunks(usize::from(buffer.area.width))
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>() + "\n")
        .collect()
}

// Regression: The preview added up a shortened evidence list and showed its sum as the total.
#[test]
fn every_page_shows_the_same_finding_totals() -> Result<(), Box<dyn std::error::Error>> {
    let member = |id: &str, agent: &str, counts: &[u64], sessions: u32| Recommendation {
        id: id.into(),
        title: "Check the test environment before retrying".into(),
        agent: agent.into(),
        count: counts.iter().sum::<u64>() + u64::from(sessions) - counts.len() as u64,
        sessions,
        evidence: counts
            .iter()
            .enumerate()
            .map(|(index, &count)| Evidence {
                session: format!("session-{index}"),
                date: "2026-01-08".into(),
                count,
            })
            .collect(),
        action: "Inspect the first failure, then retry once.".into(),
        state: State::Open,
    };
    let mut app = app(Theme::Dark);
    let mut terminal = Terminal::new(TestBackend::new(150, 48))?;
    for (codex_sessions, sample) in [(2, false), (4, true)] {
        let mut analysis = fixture();
        analysis.recommendations = vec![
            member(
                "claude-recovery-tests",
                "Claude Code",
                &[2, 1, 1, 1, 1, 1, 1, 1],
                8,
            ),
            member("codex-recovery-tests", "Codex", &[2, 1], codex_sessions),
        ];
        let matches = format!("{} matches", 10 + codex_sessions);
        let sessions = format!("{} sessions", 8 + codex_sessions);
        app.scan = ScanState::Ready(Box::new(analysis));

        app.view = View::Home;
        terminal.draw(|frame| app.draw(frame))?;
        assert!(screen(&terminal).contains(&format!("{matches} · {sessions}")));

        app.view = View::Recommendations;
        terminal.draw(|frame| app.draw(frame))?;
        let preview = screen(&terminal);
        assert!(preview.contains(&format!("{matches} across {sessions}")));
        assert!(preview.contains(&format!("Codex  {matches}")));
        assert!(!preview.contains(" events"));
        assert!(preview.contains("+ 5 more sessions · press e to list all"));

        press(&mut app, KeyCode::Char('e'));
        terminal.draw(|frame| app.draw(frame))?;
        let evidence = screen(&terminal);
        assert!(evidence.contains(&format!("{matches} across {sessions}")));
        assert_eq!(evidence.matches("• 2026-01-08").count(), 10);
        assert!(evidence.contains("1 match "));
        assert_eq!(
            evidence.contains("Sample: 10 of 12 sessions, 12 of 14 matches."),
            sample
        );
        press(&mut app, KeyCode::Esc);
    }
    Ok(())
}

#[test]
fn scan_to_implementation_tracks_only_newly_verified_guidance()
-> Result<(), Box<dyn std::error::Error>> {
    let home = gentrail_core::test_home()?;
    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().into();
    app.preferred = Some(fix::Agent::Pi);
    let (sender, receiver) = mpsc::sync_channel(1);
    app.scan = ScanState::Loading(receiver, Scope::User, ScanProgress::new(Instant::now()).1);
    sender.send(Ok(fixture()))?;
    assert_eq!(app.poll()?, Action::Continue);
    let mut terminal = Terminal::new(TestBackend::new(70, 16))?;
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("scan_highlights", terminal.backend().buffer());
    assert!(!app.overlay.is_screen());
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('d'),
        KeyModifiers::CONTROL,
    )));
    assert!(app.recommendations.in_detail());
    let item = &fixture().recommendations[0];
    let target = home.path().join(".claude/CLAUDE.md");
    std::fs::create_dir_all(home.path().join(".claude"))?;
    for changed in [false, true] {
        assert_eq!(press(&mut app, KeyCode::Char('f')), Action::Continue);
        assert!(app.overlay.is_screen());
        if changed {
            std::fs::write(&target, &item.action)?;
        }
        app.handoff_finished(Ok(()));
        let ScanState::Ready(report) = &app.scan else {
            return Err("lost scan".into());
        };
        assert_eq!(report.ranking.applied.contains(&item.id), changed);
        assert_eq!(target.exists(), changed);
    }
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.recommendations.list.selected(), Some(1));
    press(&mut app, KeyCode::Left);
    let Presentation::Detail(review) = &app.recommendations.presentation else {
        return Err("lost detail".into());
    };
    assert_eq!(review.id, item.id);
    assert!(review.tracked);
    Ok(())
}

#[test]
fn batch_review_applies_only_explicitly_approved_checked_changes()
-> Result<(), Box<dyn std::error::Error>> {
    let home = gentrail_core::test_home()?;
    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().into();
    let mut terminal = Terminal::new(TestBackend::new(70, 26))?;
    press(&mut app, KeyCode::Char('i'));
    assert!(!app.overlay.is_screen());
    press(&mut app, KeyCode::Char('a'));
    assert_eq!(app.recommendations.checked.len(), 4);
    press(&mut app, KeyCode::Char('a'));
    assert!(app.recommendations.checked.is_empty());
    press(&mut app, KeyCode::Char(' '));
    terminal.draw(|frame| app.draw(frame))?;
    let (area, _) = app
        .recommendations
        .targets
        .iter()
        .find(|(_, cmd)| *cmd == Command::Toggle(1))
        .ok_or("missing checkbox")?;
    app.event(Event::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: area.x,
        row: area.y,
        modifiers: KeyModifiers::NONE,
    }));
    assert_eq!(app.recommendations.checked, BTreeSet::from([0, 1]));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("checked_suggestions", terminal.backend().buffer());
    press(&mut app, KeyCode::Char('i'));
    assert!(app.implementation.is_some());
    press(&mut app, KeyCode::Esc);
    assert!(app.implementation.is_none());
    let ScanState::Ready(report) = &app.scan else {
        return Err("missing scan".into());
    };
    assert!(report.ranking.applied.is_empty());
    let item = report.recommendations[0].clone();
    press(&mut app, KeyCode::Char('i'));
    terminal.draw(|frame| app.draw(frame))?;
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Enter);
    app.poll()?;
    assert_eq!(app.recommendations.checked, BTreeSet::from([1]));
    let ScanState::Ready(report) = &app.scan else {
        return Err("missing scan".into());
    };
    assert_eq!(report.ranking.applied, BTreeSet::from([item.id]));
    assert!(
        !home
            .path()
            .join(".pi/agent/skills/read-edit-test/SKILL.md")
            .exists()
    );
    Ok(())
}

// Integration: Route keyboard input through the rendered evidence view.
#[test]
fn suggestion_evidence_is_keyboard_accessible() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('d'),
        KeyModifiers::CONTROL,
    )));
    press(&mut app, KeyCode::Char('e'));
    terminal.draw(|frame| app.draw(frame))?;
    assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
    let Presentation::Detail(review) = &app.recommendations.presentation else {
        return Err("missing review".into());
    };
    assert_eq!(review.id, "claude-recovery-tests");
    press(&mut app, KeyCode::BackTab);
    press(&mut app, KeyCode::BackTab);
    press(&mut app, KeyCode::BackTab);
    assert_eq!(app.focus, Some(Focus::Recommendation(Command::Evidence)));
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(
        matches!(&app.recommendations.presentation, Presentation::Detail(review) if review.show_evidence)
    );
    press(&mut app, KeyCode::BackTab);
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.view, View::Recommendations);
    assert!(!app.recommendations.in_detail());
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view, View::Home);
    Ok(())
}

#[test]
fn recommendation_layout_snapshots() -> Result<(), Box<dyn std::error::Error>> {
    for (theme, name) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        for width in [70, 100] {
            let mut app = app(theme);
            let mut terminal = Terminal::new(TestBackend::new(width, 24))?;
            for (filter, label) in [
                (State::Open, "open"),
                (State::Dismissed, "dismissed"),
                (State::Resolved, "resolved"),
            ] {
                app.recommendations.filter = filter;
                terminal.draw(|frame| app.draw(frame))?;
                insta::assert_debug_snapshot!(
                    format!("recommendations_{label}_{name}_{width}"),
                    terminal.backend().buffer()
                );
            }
            app.recommendations.filter = State::Open;
            let ScanState::Ready(analysis) = &mut app.scan else {
                return Err("missing analysis".into());
            };
            analysis.recommendations[0].action = "Read the first failure and check the project environment before changing the command. Retry once after correcting the invocation.".into();
            terminal.draw(|frame| app.draw(frame))?;
            press(&mut app, KeyCode::BackTab);
            assert_eq!(app.focus, Some(Focus::Content));
            press(&mut app, KeyCode::Enter);
            assert!(app.implementation.is_some());
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("suggested_solution_{name}_{width}"),
                terminal.backend().buffer()
            );
            press(&mut app, KeyCode::Esc);
            app.event(Event::Key(KeyEvent::new(
                KeyCode::Char('d'),
                KeyModifiers::CONTROL,
            )));
            assert!(app.recommendations.in_detail());
            terminal.draw(|frame| app.draw(frame))?;
            if width == 70 && theme == Theme::Dark {
                insta::assert_debug_snapshot!(
                    "recommendation_evidence",
                    terminal.backend().buffer()
                );
            }
            press(&mut app, KeyCode::Char('e'));
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("recommendation_detail_{name}_{width}"),
                terminal.backend().buffer()
            );
            if theme == Theme::Dark && width == 100 {
                press(&mut app, KeyCode::Char('a'));
                terminal.draw(|frame| app.draw(frame))?;
                insta::assert_debug_snapshot!("instruction_change", terminal.backend().buffer());
                press(&mut app, KeyCode::Esc);
            }
            if width == 100 {
                let ScanState::Ready(analysis) = &mut app.scan else {
                    return Err("missing analysis".into());
                };
                analysis.recommendations.clear();
                app.recommendations = Panel::default();
                terminal.draw(|frame| app.draw(frame))?;
                insta::assert_debug_snapshot!(
                    format!("recommendations_empty_{name}"),
                    terminal.backend().buffer()
                );
            }
        }
    }
    let mut app = app(Theme::Dark);
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('d'),
        KeyModifiers::CONTROL,
    )));
    press(&mut app, KeyCode::Char('e'));
    let ScanState::Ready(analysis) = &app.scan else {
        return Err("missing analysis".into());
    };
    app.recommendations.error = Some("Could not save dismissal. Database is busy.".into());
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    terminal.draw(|frame| {
        app.recommendations.draw(
            &Palette::DARK,
            frame,
            Rect::default(),
            frame.area(),
            analysis,
        )
    })?;
    insta::assert_debug_snapshot!("recommendation_save_error", terminal.backend().buffer());
    app.recommendations.error = None;
    app.recommendations.scroll = u16::MAX;
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!(
        "recommendation_detail_compact_scrolled",
        terminal.backend().buffer()
    );
    Ok(())
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn clicks_open_the_visible_selection_only_after_redraw(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(70).max_value(160));
    let height = tc.draw(gs::integers::<u16>().min_value(10).max_value(42));
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    let mut app = app(Theme::Dark);
    let home = tempfile::tempdir().unwrap();
    app.configuration.home = home.path().into();
    for down in tc.draw(gs::vecs(gs::booleans()).max_size(16)) {
        terminal.draw(|frame| app.draw(frame)).unwrap();
        press(&mut app, if down { KeyCode::Down } else { KeyCode::Up });
    }
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let ScanState::Ready(result) = &app.scan else {
        panic!("missing analysis")
    };
    let command =
        app.recommendations.list_commands(result)[app.recommendations.list.selected().unwrap()];
    let area = app
        .recommendations
        .targets
        .iter()
        .find(|(_, target)| *target == command)
        .unwrap()
        .0;
    let click = Event::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: area.x,
        row: area.y,
        modifiers: KeyModifiers::NONE,
    });
    app.event(Event::Resize(width, height));
    app.event(click.clone());
    assert!(matches!(
        app.recommendations.presentation,
        Presentation::List
    ));
    terminal.draw(|frame| app.draw(frame)).unwrap();
    app.event(click);
    match command {
        Command::Open(index) => {
            assert!(
                app.implementation.is_some()
                    || matches!(&app.recommendations.presentation,Presentation::Detail(review) if review.id==fixture().recommendations[index].id)
            );
            let ScanState::Ready(analysis) = &app.scan else {
                unreachable!("ready fixture")
            };
            assert!(analysis.ranking.applied.is_empty());
            assert!(!home.path().join(".claude/CLAUDE.md").exists());
        }

        _ => panic!("unexpected result row"),
    }
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn priorities_reorder_without_hiding_and_only_confirmed_changes_are_tracked(tc: hegel::TestCase) {
    use gentrail_core::history::History;
    use hegel::generators as gs;
    let home = gentrail_core::test_home().unwrap();
    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().into();
    let mut report = fixture();
    report.recommendations.truncate(2);
    for item in &mut report.recommendations {
        item.sessions = tc.draw(gs::integers::<u32>().min_value(2).max_value(100));
        item.count = u64::from(item.sessions) + tc.draw(gs::integers::<u64>().max_value(1000));
    }
    let db = History::open(home.path()).unwrap();
    assert_eq!(gentrail_core::preferences::load(&db).unwrap(), None);
    drop(db);
    app.scan = ScanState::Idle;
    std::fs::create_dir_all(home.path().join(".pi/agent/sessions")).unwrap();
    app.onboarding();
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    let ScanState::Loading(receiver, _, _) = &app.scan else {
        panic!("first-run choices must start a scan")
    };
    let scanned = receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert!(scanned.ranking.work.is_empty());
    report.ranking.work = scanned.ranking.work;
    report.ranking.priorities = scanned.ranking.priorities;
    app.scan = ScanState::Ready(Box::new(report));
    assert_eq!(
        gentrail_core::preferences::load(&History::open(home.path()).unwrap()).unwrap(),
        Some(vec![gentrail_core::analysis::Goal::Reliability])
    );
    let mut returning = App::new(app.configuration.clone());
    returning.onboarding();
    assert!(!returning.overlay.is_setup());
    assert_eq!(press(&mut returning, KeyCode::Char('1')), Action::Continue);
    assert_eq!(returning.view, View::ScanDetails);
    assert!(matches!(returning.scan, ScanState::Ready(_)));
    press(&mut app, KeyCode::Char('p'));
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Esc);
    let ScanState::Ready(result) = &app.scan else {
        panic!("missing results")
    };
    let goals = result.ranking.priorities.clone().unwrap_or_default();
    let indices = app.recommendations.indices(result);
    let entries = &result.recommendations;
    let rank = |item: &Recommendation| (goals.contains(&item.goal()), item.sessions, item.count);
    assert_eq!(indices.len(), 2);
    assert_ne!(indices[0], indices[1]);
    assert!(rank(&entries[indices[0]]) >= rank(&entries[indices[1]]));
    let item = entries[indices[0]].clone();
    let path = if item.skill().is_some() {
        ".pi/agent/skills/read-edit-test/SKILL.md"
    } else {
        ".claude/CLAUDE.md"
    };
    let target = home.path().join(path);
    let item_index = indices[0];
    let mut terminal = Terminal::new(TestBackend::new(70, 10)).unwrap();
    let mut installed = false;
    for commit in tc.draw(gs::vecs(gs::booleans()).min_size(1).max_size(6)) {
        let ScanState::Ready(analysis) = &app.scan else {
            panic!("missing analysis")
        };
        app.recommendations
            .open(item_index, analysis, &app.configuration);
        press(&mut app, KeyCode::Char('a'));
        assert!(app.implementation.is_some());
        // No confirmation before a frame, or after resizing away the preview.
        press(&mut app, KeyCode::Enter);
        assert_eq!(target.exists(), installed);
        terminal.draw(|frame| app.draw(frame)).unwrap();
        app.event(Event::Resize(70, 10));
        press(&mut app, KeyCode::Enter);
        assert_eq!(target.exists(), installed);
        terminal.draw(|frame| app.draw(frame)).unwrap();
        if commit {
            press(&mut app, KeyCode::End);
            terminal.draw(|frame| app.draw(frame)).unwrap();
            press(&mut app, KeyCode::Enter);
        } else {
            press(&mut app, KeyCode::Esc);
        }
        app.poll().unwrap();
        assert!(app.implementation.is_none());
        installed ^= commit;
        assert_eq!(target.exists(), installed);
        let ScanState::Ready(analysis) = &app.scan else {
            panic!("missing analysis")
        };
        assert_eq!(analysis.ranking.applied.contains(&item.id), installed);
        assert_eq!(analysis.open_suggestions(), if installed { 1 } else { 2 });
        assert_eq!(
            app.recommendations.indices(analysis).contains(&item_index),
            !installed
        );
        assert_eq!(
            app.scan_tabs()
                .iter()
                .any(|(view, _)| *view == View::Progress),
            installed
        );
    }
    let ScanState::Ready(analysis) = &app.scan else {
        panic!("missing analysis")
    };
    app.recommendations
        .open(item_index, analysis, &app.configuration);
    let draft = gentrail_core::artifact::draft(home.path(), &item).unwrap();
    let edit = tc.draw(gs::text().max_size(100));
    std::fs::write(&draft, &edit).unwrap();
    press(&mut app, KeyCode::Char('s'));
    assert_eq!(std::fs::read_to_string(draft).unwrap(), edit);
}

#[test]
fn manual_tracking_is_discoverable_and_does_not_write_an_artifact()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().into();
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('d'),
        KeyModifiers::CONTROL,
    )));
    let mut terminal = Terminal::new(TestBackend::new(70, 24))?;
    terminal.draw(|frame| app.draw(frame))?;
    assert!(
        app.recommendations
            .targets
            .iter()
            .any(|(area, command)| *command == Command::Track && !area.is_empty())
    );
    press(&mut app, KeyCode::Char('t'));
    let Presentation::Detail(review) = &app.recommendations.presentation else {
        return Err("missing review".into());
    };
    assert!(review.tracked);
    let ScanState::Ready(analysis) = &app.scan else {
        return Err("missing analysis".into());
    };
    assert!(analysis.ranking.applied.contains(&review.id));
    assert!(!home.path().join(".claude/CLAUDE.md").exists());
    if let Presentation::Detail(review) = &mut app.recommendations.presentation {
        if let Ok(preview) = &mut review.preview {
            preview.target = "<home>/.claude/CLAUDE.md".into();
        }
        review.impact = Some("After the change: 75% → 20% of sessions\nBefore: 15 of 20 sessions had a match, 2026-01-02 to 2026-02-01\nAfter: 4 of 20 sessions had a match, 2026-02-01 to 2026-03-03\nOther things may have changed too.".into());
    }
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("tracking_rates_70", terminal.backend().buffer());
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.view, View::Progress);
    terminal.draw(|frame| app.draw(frame))?;
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('t'));
    let Presentation::Detail(review) = &app.recommendations.presentation else {
        return Err("missing review".into());
    };
    assert!(!review.tracked);
    let ScanState::Ready(analysis) = &app.scan else {
        return Err("missing analysis".into());
    };
    assert!(!analysis.ranking.applied.contains(&review.id));
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view, View::Recommendations);
    press(&mut app, KeyCode::Char('3'));
    assert_eq!(app.view, View::Recommendations);
    press(&mut app, KeyCode::Left);
    assert_eq!(app.view, View::ScanDetails);
    Ok(())
}
