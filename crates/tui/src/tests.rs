use super::*;
use engine::report::{Counts, Coverage, Report, Source};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

pub(super) fn report() -> Report {
    let end = DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
        .unwrap_or_else(|error| panic!("fixture date: {error}"))
        .with_timezone(&Utc);
    Report {
        schema_version: 1,
        diagnostics: guard::fix::Diagnostics::default(),
        projects: Default::default(),
        by_agent: Default::default(),
        facts: Default::default(),
        problems: Vec::new(),
        verification: None,
        window_start: end - chrono::Duration::days(30),
        window_end_exclusive: end,
        claude: Counts {
            frustration: engine::frustration::FrustrationSignals {
                correction_turns: 2,
                repeated_prompts: 3,
                rapid_aborts: 4,
                tool_failure_streaks: 5,
            },
            tasks: 11,
            tool_calls: 20,
            failed_tool_calls: 3,
            retry_loops: 1,
            potentially_risky_actions: 2,
            potential_pii_outputs: 4,
            ..Counts::default()
        },
        codex: Counts {
            frustration: engine::frustration::FrustrationSignals {
                correction_turns: 1,
                repeated_prompts: 2,
                rapid_aborts: 3,
                tool_failure_streaks: 4,
            },
            tasks: 7,
            tool_calls: 9,
            failed_tool_calls: 2,
            retry_loops: 2,
            potentially_risky_actions: 1,
            potential_pii_outputs: 1,
            ..Counts::default()
        },
        pi: Counts {
            tasks: 5,
            ..Counts::default()
        },
        omp: Counts {
            tasks: 3,
            ..Counts::default()
        },
        agy: Counts {
            tasks: 2,
            ..Counts::default()
        },
        coverage: Coverage {
            by_source: Default::default(),
            files: 8,
            missing_roots: 1,
            unreadable_entries: 2,
            unsupported_files: 3,
            outside_scope_files: 0,
            unattributed_records: 0,
            invalid_records: 4,
            undated_records: 5,
            unsupported_records: 6,
            unmatched_tool_results: 7,
            unknown_tool_outcomes: 8,
            unresolved_tool_calls: 9,
            left_out_calls: 10,
            bounded: None,
        },
    }
}

fn app(theme: Theme) -> App {
    let mut app = App::new(Configuration {
        home: "/synthetic/home".into(),
        use_agent_dirs: false,
        scope: Scope::User,
        mode: Mode::Observe,
        theme,
        end: Some(report().window_end_exclusive),
    });
    let mut analysis = Analysis::from(report());
    analysis.sessions_by_agent = [
        (Source::Claude, 3),
        (Source::Codex, 2),
        (Source::Pi, 1),
        (Source::Omp, 1),
        (Source::Agy, 1),
    ]
    .into();
    let config = engine::factory::FactoryConfig::load(None, app.configuration.hook_home());
    app.scored_findings = engine::factory::score_analysis(&analysis, &config);
    app.scan = ScanState::Ready(Box::new(analysis));
    app.view = View::ScanDetails;
    app
}

fn press(app: &mut App, code: KeyCode) -> Action {
    app.event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

fn mouse(app: &mut App, kind: MouseEventKind, column: u16, row: u16) -> Action {
    app.event(Event::Mouse(MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }))
}

fn text_position(terminal: &Terminal<TestBackend>, needle: &str) -> (u16, u16) {
    let buffer = terminal.backend().buffer();
    for (row, cells) in buffer
        .content
        .chunks(usize::from(buffer.area.width))
        .enumerate()
    {
        let text: String = cells.iter().map(|cell| cell.symbol()).collect();
        if let Some(offset) = text.find(needle) {
            return (text[..offset].chars().count() as u16, row as u16);
        }
    }
    panic!("missing visible control {needle}");
}

#[hegel::test]
fn explicit_themes_ignore_background_hints(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let hint = tc.draw(gs::text().max_size(128));
    assert_eq!(Theme::Light.resolve(Some(&hint)).text, Palette::LIGHT.text);
    assert_eq!(Theme::Dark.resolve(Some(&hint)).text, Palette::DARK.text);
    let index = tc.draw(gs::integers::<u16>().max_value(300));
    let value = format!("0;default;{index}");
    let parsed = terminal_background(&value);
    assert_eq!(parsed.is_some(), index <= 255);
    assert_eq!(terminal_background(&format!("{value}\x1b")), None);
    assert_eq!(
        terminal_background(&format!("{};{index}", "0".repeat(64))),
        None
    );
    if !(16..232).contains(&index) {
        let light = matches!(index, 7 | 15 | 244..=255);
        assert_eq!(
            Theme::Auto.resolve(Some(&value)).text,
            if light {
                Palette::LIGHT.text
            } else {
                Palette::DARK.text
            }
        );
    }
}

// Exhaustive: Check every text role on both supported palettes and backgrounds.
#[test]
fn palette_text_meets_wcag_contrast_on_terminal_and_panel_backgrounds() {
    fn luminance(color: Color) -> f64 {
        let Color::Rgb(red, green, blue) = color else {
            panic!("contrast requires explicit sRGB tokens")
        };
        let linear = [red, green, blue].map(|channel| {
            let srgb = f64::from(channel) / 255.0;
            if srgb <= 0.04045 {
                srgb / 12.92
            } else {
                ((srgb + 0.055) / 1.055).powf(2.4)
            }
        });
        0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
    }
    for (name, palette, terminal_background) in [
        ("dark", Palette::DARK, Color::Rgb(23, 23, 23)),
        ("light", Palette::LIGHT, Color::Rgb(255, 255, 255)),
    ] {
        for (role, foreground, minimum) in [
            ("primary", palette.text, 4.5),
            ("border", palette.border, 4.5),
            ("muted", palette.muted, 4.5),
            ("accent", palette.accent, 4.5),
            ("warning", palette.warning, 4.5),
            ("danger", palette.danger, 4.5),
            ("success", palette.success, 4.5),
        ] {
            let foreground_luminance = luminance(foreground);
            let background_luminance = luminance(terminal_background);
            let ratio = (foreground_luminance.max(background_luminance) + 0.05)
                / (foreground_luminance.min(background_luminance) + 0.05);
            assert!(
                ratio >= minimum,
                "{name} {role} on {terminal_background:?}: {ratio:.3}:1 < {minimum}:1"
            );
        }
    }
}

fn screen_text(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    buffer
        .content
        .chunks(usize::from(buffer.area.width))
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn source_diagnostics_survive_cache_and_window_changes() -> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    let sessions = home.path().join(".claude/projects");
    std::fs::create_dir_all(&sessions)?;
    let scope = Scope::Dir("/project".into());
    let end = report().window_end_exclusive;
    let task = |cwd, timestamp| {
        serde_json::json!({
            "type":"user", "timestamp":timestamp, "cwd":cwd, "message":{"content":"private-canary"}
        })
    };
    let inside = end - chrono::Duration::days(1);
    let unattributed = task(None, inside);
    let current = task(Some("/project"), inside);
    std::fs::write(
        sessions.join("current.jsonl"),
        format!("{unattributed}\n{current}\n{{}}"),
    )?;
    std::fs::write(sessions.join("unknown.jsonl"), unattributed.to_string())?;
    std::fs::write(
        sessions.join("outside.jsonl"),
        task(Some("/other"), inside).to_string(),
    )?;
    std::fs::write(
        sessions.join("later.jsonl"),
        task(Some("/project"), end).to_string(),
    )?;
    let run = |until| {
        scan::Selection::new(scope.clone(), until, vec![Source::Claude], None)?
            .analyze(home.path(), &|_| {})
    };
    let first = run(end)?;
    assert_eq!(first.claude.tasks, 1);
    let next = run(end + chrono::Duration::days(1))?;
    assert_eq!(next.coverage.by_source[&Source::Claude].outside_window, 0);
    assert_eq!(next.claude.tasks, 2);
    assert_eq!(run(end)?.coverage, first.coverage);
    let mut lines = Vec::new();
    source_details(&mut lines, &first, &Palette::DARK);
    insta::assert_snapshot!(
        lines
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

// Integration: Monitor the local listener and installed hooks during a rescan.
#[test]
fn local_rescan_keeps_saved_services_and_existing_hooks_untouched()
-> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    let mut config = app(Theme::Dark).configuration;
    config.home = home.path().to_owned();
    let sessions = home.path().join(".claude/projects");
    std::fs::create_dir_all(&sessions)?;
    std::fs::write(
        sessions.join("demo.jsonl"),
        include_bytes!("../../../tests/fixtures/claude.jsonl"),
    )?;
    let hook = home.path().join(".claude/settings.json");
    std::fs::write(&hook, b"untouched")?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let profile = onboarding::Profile {
        agent: Some(fix::Agent::Pi),
        presidio: engine::presidio::Settings {
            scans: true,
            origin: format!("http://{}", listener.local_addr()?),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(onboarding::Profile::load(&engine::history::History::open(home.path())?)?.is_none());
    profile.save(home.path())?;
    let mut app = App::new(config);
    app.onboarding();
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Char('l'));
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    terminal.draw(|frame| app.draw(frame))?;
    let (x, y) = text_position(&terminal, "Scan locally");
    app.event(Event::Resize(70, 10));
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    assert!(app.overlay.is_setup() && matches!(app.scan, ScanState::Idle));
    terminal.draw(|frame| app.draw(frame))?;
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    let ScanState::Loading(receiver, _, progress) = &app.scan else {
        return Err("expected scan".into());
    };
    assert!(progress.reviewer.is_none());
    let report = receiver.recv_timeout(Duration::from_secs(60))??;
    assert_eq!(report.claude.tool_calls, 4);
    assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert_eq!(std::fs::read(hook)?, b"untouched");
    assert_eq!(
        onboarding::Profile::load(&engine::history::History::open(home.path())?)?,
        Some(profile)
    );
    Ok(())
}

#[test]
fn launcher_stays_idle_until_an_explicit_scan() -> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    let mut app = App::new(app(Theme::Dark).configuration);
    app.configuration.home = home.path().into();
    app.onboarding();
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("first_run_access", terminal.backend().buffer());
    press(&mut app, KeyCode::Char('t'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("first_run_sample", terminal.backend().buffer());
    press(&mut app, KeyCode::Esc);
    assert_eq!(press(&mut app, KeyCode::Esc), Action::Quit);
    assert!(matches!(app.scan, ScanState::Idle));
    assert!(onboarding::Profile::load(&engine::history::History::open(home.path())?)?.is_none());
    onboarding::Profile::default().save(home.path())?;
    let mut app = App::new(app.configuration);
    app.onboarding();
    assert!(app.overlay.is_setup() && matches!(app.scan, ScanState::Idle));
    press(&mut app, KeyCode::Esc);
    assert!(!app.overlay.is_setup() && matches!(app.scan, ScanState::Idle));
    assert_eq!(press(&mut app, KeyCode::Char('s')), Action::Continue);
    assert!(app.overlay.is_settings());
    assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
    for key in [KeyCode::Char('m'), KeyCode::Char('d'), KeyCode::Char('u')] {
        assert_eq!(press(&mut app, key), Action::Continue);
        terminal.draw(|frame| app.draw(frame))?;
        app.poll()?;
        assert!(matches!(app.scan, ScanState::Idle));
        assert_eq!(app.view, View::Home);
    }
    insta::assert_debug_snapshot!("startup", terminal.backend().buffer());
    let text = screen_text(&terminal);
    assert!(text.contains("Optimize"));
    assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
    assert_eq!(press(&mut app, KeyCode::BackTab), Action::Continue);
    press(&mut app, KeyCode::Enter);
    assert!(app.overlay.is_settings());
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.home_selected, 0);
    assert_eq!(app.view, View::Home);
    assert!(text.contains("←→ pages"));
    assert!(!text.contains('╭'), "startup must not render empty panels");
    assert!(!text.contains("PII"));
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('k'),
        KeyModifiers::CONTROL,
    )));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("home_commands", terminal.backend().buffer());
    text_position(&terminal, "Check / redact PII");
    press(&mut app, KeyCode::Esc);
    assert!(app.overlay.is_none());
    assert!(!text.contains("Scope:"));
    assert!(!text.contains("Mode:"));
    // Settings follows the other launcher actions.
    for _ in 0..20 {
        press(&mut app, KeyCode::Down);
    }
    assert_eq!(app.home_selected, HOME_CONTROLS.len() - 1);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
    assert!(app.overlay.is_settings());
    press(&mut app, KeyCode::Esc);
    for _ in 0..20 {
        press(&mut app, KeyCode::Up);
    }
    assert_eq!(app.home_selected, 0);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
    assert!(matches!(app.scan, ScanState::Idle));
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
    assert!(app.overlay.is_setup() && matches!(app.scan, ScanState::Idle));
    Ok(())
}

#[test]
fn settings_is_last_in_home_and_scan_shortcut_keeps_reviewer_context()
-> Result<(), Box<dyn std::error::Error>> {
    for height in [10, 24] {
        let home = tempfile::tempdir()?;
        let mut app = app(Theme::Dark);
        app.configuration.home = home.path().to_owned();
        {
            let history = engine::history::History::open(home.path())?;
            let _ = onboarding::Profile::load(&history)?;
        }
        let profile = onboarding::Profile {
            agent: Some(fix::Agent::Pi),
            ..Default::default()
        };
        profile.save(home.path())?;
        app.preferred = Some(fix::Agent::Pi);
        app.view = View::Home;
        let mut terminal = Terminal::new(TestBackend::new(70, height))?;
        terminal.draw(|frame| app.draw(frame))?;
        for _ in 0..4 {
            press(&mut app, KeyCode::Down);
        }
        terminal.draw(|frame| app.draw(frame))?;
        text_position(&terminal, "Settings");
        let (_, reviewer_row) = text_position(&terminal, "pi");
        assert!(reviewer_row >= app.targets.body.y);
        insta::assert_debug_snapshot!(
            format!("home_settings_70_{height}"),
            terminal.backend().buffer()
        );
        press(&mut app, KeyCode::Enter);
        assert!(app.overlay.is_settings());
        press(&mut app, KeyCode::Esc);
        terminal.draw(|frame| app.draw(frame))?;
        let (column, row) = text_position(&terminal, "▌ Settings");
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            column,
            row,
        );
        assert!(app.overlay.is_settings());
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.home_selected, 0);
        for (view, _) in app.scan_tabs() {
            app.view = view;
            terminal.draw(|frame| app.draw(frame))?;
            assert!(!screen_text(&terminal).contains("Reviewer:"));
            press(&mut app, KeyCode::Char('s'));
            assert!(app.overlay.is_settings());
            press(&mut app, KeyCode::Esc);
        }
    }
    Ok(())
}

#[test]
fn settings_persistence_and_feedback() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let load = || -> Result<Option<onboarding::Profile>, String> {
        let history = engine::history::History::open(home.path())?;
        onboarding::Profile::load(&history)
    };
    let mut profile = load()?.unwrap_or_default();
    profile.agent = Some(fix::Agent::Pi);
    profile.goals = vec![engine::analysis::Goal::Safety];
    profile.save(home.path())?;
    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().to_owned();
    app.preferred = profile.agent;
    app.view = View::Home;
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    press(&mut app, KeyCode::Char('5'));
    assert!(app.overlay.is_settings());
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Esc);
    assert!(!app.overlay.is_settings());
    assert_eq!(load()?, Some(profile.clone()));
    assert_eq!(app.preferred, profile.agent);
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("settings_cancelled", terminal.backend().buffer());
    app.view = View::ScanDetails;
    press(&mut app, KeyCode::Char('s'));
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    assert!(!app.overlay.is_settings());
    let saved = load()?.ok_or("settings not saved")?;
    assert!(saved.goals.contains(&engine::analysis::Goal::Corrections));
    assert!(saved.goals.contains(&engine::analysis::Goal::Safety));
    assert_eq!(saved.agent, app.preferred);
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("settings_saved", terminal.backend().buffer());
    press(&mut app, KeyCode::Char('s'));
    let blocked = home.path().join("blocked");
    std::fs::write(&blocked, "not a directory")?;
    app.configuration.home = blocked;
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    assert!(app.overlay.is_settings());
    assert_eq!(load()?, Some(saved));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("settings_save_failed", terminal.backend().buffer());
    Ok(())
}

#[test]
fn views_and_states_render_with_semantic_color_and_default_backgrounds()
-> Result<(), Box<dyn std::error::Error>> {
    for (theme, suffix) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        let mut app = app(theme);
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        for (view, label) in [(View::Home, "home"), (View::ScanDetails, "details")] {
            app.view = view;
            terminal.draw(|frame| app.draw(frame))?;
            let buffer = terminal.backend().buffer();
            assert!(buffer.content.iter().all(|cell| cell.bg == Color::Reset));
            let text = screen_text(&terminal);
            for forbidden in [
                "HOME",
                "SCAN COVERAGE",
                "LOCAL AGENTS",
                "gentrail scan",
                "scan --json",
                "gentrail hook",
            ] {
                assert!(!text.contains(forbidden));
            }
            insta::assert_debug_snapshot!(format!("{label}_{suffix}"), buffer);
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        app.view = View::Recommendations;
        let start = Instant::now();
        let (reading, progress) = ScanProgress::new(start);
        app.scan = ScanState::Loading(receiver, app.configuration.scope.clone(), progress);
        terminal.draw(|frame| app.draw_at(frame, start))?;
        assert!(screen_text(&terminal).contains("⠋ Scanning local sessions  0s"));
        reading.send(engine::report::Source::Pi)?;
        app.poll()?;
        terminal.draw(|frame| app.draw_at(frame, start + Duration::from_millis(2100)))?;
        insta::assert_debug_snapshot!(format!("loading_{suffix}"), terminal.backend().buffer());
        press(&mut app, KeyCode::Esc);
        terminal.draw(|frame| app.draw_at(frame, start + Duration::from_millis(2200)))?;
        let home = screen_text(&terminal);
        assert!(home.contains("Running scan") && home.contains("⠹ Scanning pi  2s"));
        press(&mut app, KeyCode::Char('1'));
        sender.send(Err("local scan transcript read failed".into()))?;
        app.poll()?;
        terminal.draw(|frame| app.draw(frame))?;
        assert!(!screen_text(&terminal).contains("Antigravity"));
        insta::assert_debug_snapshot!(format!("failed_{suffix}"), terminal.backend().buffer());
        for (width, height) in [(0, 0), (1, 1), (20, 4), (69, 9), (70, 10)] {
            Terminal::new(TestBackend::new(width, height))?.draw(|frame| app.draw(frame))?;
        }
    }
    Ok(())
}

// Regression: The overview showed the runs of one tool with different input as retry loops, so it
// could show more of them than the table and the suggestion.
#[test]
fn overview_retry_loops_leave_out_other_repeated_approaches()
-> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    let ScanState::Ready(analysis) = &mut app.scan else {
        return Err("expected a ready scan".into());
    };
    analysis.report.claude.repeated_tool_approaches = 4;
    // Narrower screens show the table of the agents instead.
    for width in [120, 150] {
        let mut terminal = Terminal::new(TestBackend::new(width, 46))?;
        terminal.draw(|frame| app.draw(frame))?;
        let text = screen_text(&terminal);
        assert!(text.contains("  3 retry loops  "), "{width}: {text}");
    }
    Ok(())
}

#[test]
fn frustration_observations_are_visible_in_both_themes_and_sizes()
-> Result<(), Box<dyn std::error::Error>> {
    for (theme, suffix) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        for width in [70, 80, 250] {
            let mut app = app(theme);
            let mut terminal = Terminal::new(TestBackend::new(width, 46))?;
            terminal.draw(|frame| app.draw(frame))?;
            let text = screen_text(&terminal);
            let labels: &[&str] = if width >= 115 {
                &["SEE", "failure streaks", "CONTROL"]
            } else {
                &[
                    "Session friction",
                    "After failures",
                    "Repeats",
                    "Aborts",
                    "Fail streaks",
                ]
            };
            for label in labels {
                assert!(text.contains(label), "{width} {suffix}: {label}");
            }
            insta::assert_debug_snapshot!(
                format!("struggle_details_{width}_{suffix}"),
                terminal.backend().buffer()
            );
        }
    }
    let totals = report().totals().frustration;
    assert_eq!(
        (
            totals.correction_turns,
            totals.repeated_prompts,
            totals.rapid_aborts,
            totals.tool_failure_streaks
        ),
        (3, 5, 7, 9)
    );
    Ok(())
}

#[test]
fn bounded_reports_keep_limits_in_scan_details() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    let ScanState::Ready(report) = &mut app.scan else {
        panic!("ready fixture")
    };
    report.report.coverage.bounded = Some(engine::report::ScanBounds {
        oversized_records: 2,
        skipped_files: 1,
        traversal_limited: true,
    });
    insta::assert_snapshot!(
        "bounded_scan_text",
        report.plain_text(&Scope::Repo("/synthetic/repo".into()))
    );
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("Partial scan"));
    insta::assert_debug_snapshot!("bounded_details", terminal.backend().buffer());
    press(&mut app, KeyCode::End);
    terminal.draw(|frame| app.draw(frame))?;
    let text = screen_text(&terminal);
    assert!(text.contains("Oversized records: 2"));
    assert!(text.contains("Excluded files: 1"));
    assert!(text.contains("Directory traversal limit reached"));
    insta::assert_debug_snapshot!("bounded_coverage", terminal.backend().buffer());
    Ok(())
}

#[test]
fn compact_and_wide_layouts_keep_actions_and_exact_counts_reachable()
-> Result<(), Box<dyn std::error::Error>> {
    for (width, height) in [(70, 10), (80, 24), (250, 24)] {
        let mut app = app(Theme::Dark);
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        for (view, name) in [(View::Home, "home"), (View::ScanDetails, "details")] {
            app.view = view;
            terminal.draw(|frame| app.draw(frame))?;
            assert!(
                terminal
                    .backend()
                    .buffer()
                    .content
                    .iter()
                    .all(|cell| cell.bg == Color::Reset || cell.bg == app.palette.surface_bg())
            );
            insta::assert_debug_snapshot!(format!("{name}_{width}"), terminal.backend().buffer());
        }
    }
    let mut app = app(Theme::Dark);
    if let ScanState::Ready(report) = &mut app.scan {
        report.report.claude.tasks = u64::MAX - 17;
    }
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    let mut seen = false;
    for _ in 0..200 {
        terminal.draw(|frame| app.draw(frame))?;
        seen |= screen_text(&terminal).contains(&format_count(u64::MAX));
        press(&mut app, KeyCode::Down);
    }
    assert!(
        seen,
        "maximum total must be exact and reachable, never truncated"
    );
    Ok(())
}

// Integration: Hit-test the rendered list after scrolling and switching tabs.
#[test]
fn mouse_targets_follow_tabs_list_offsets_and_home_selection()
-> Result<(), Box<dyn std::error::Error>> {
    for (width, height) in [(70, 10), (80, 24), (250, 60)] {
        let mut app = app(Theme::Dark);
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|frame| app.draw(frame))?;
        let body = app.targets.body;
        mouse(&mut app, MouseEventKind::ScrollDown, body.x, body.y);
        assert_eq!(app.details.offset, app.details.max_offset.min(1));
        mouse(&mut app, MouseEventKind::ScrollUp, body.x, body.y);
        assert_eq!(app.details.offset, 0);
        let (x, y) = if app.targets.rail.is_empty() {
            text_position(&terminal, "gentrail")
        } else {
            (app.targets.home.x, app.targets.home.y)
        };
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        terminal.draw(|frame| app.draw(frame))?;
        let nav_label = if app.targets.rail.is_empty() {
            "Review coverage"
        } else {
            "See"
        };
        let (x, y) = text_position(&terminal, nav_label);
        if app.targets.rail.is_empty() {
            for _ in 0..20 {
                mouse(&mut app, MouseEventKind::ScrollDown, x, y);
                terminal.draw(|frame| app.draw(frame))?;
            }
            assert_eq!(app.home_selected, HOME_CONTROLS.len() - 1);
            assert!(app.targets.controls.iter().all(Option::is_some));
            for _ in 0..20 {
                mouse(&mut app, MouseEventKind::ScrollUp, x, y);
                terminal.draw(|frame| app.draw(frame))?;
            }
        }
        let (x, y) = text_position(&terminal, nav_label);
        assert_eq!(
            mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y),
            Action::Continue
        );
        app.event(Event::Resize(20, 4));
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        assert_eq!(app.view, View::ScanDetails);
        let mut small = Terminal::new(TestBackend::new(20, 4))?;
        small.draw(|frame| app.draw(frame))?;
        assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
    }
    Ok(())
}

#[test]
fn hook_controls_stay_local_and_do_not_scan() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let mut app = App::new(Configuration {
        home: home.path().to_owned(),
        ..app(Theme::Light).configuration
    });
    let scope = app.configuration.scope.clone();
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    press(&mut app, KeyCode::Char('2'));
    terminal.draw(|frame| app.draw(frame))?;
    let text = screen_text(&terminal);
    for label in [
        "Scope: All projects",
        "Mode: Record only",
        "Claude Code",
        "Codex",
        "pi",
        "Not installed",
        "Enable runtime guards…",
        "Remove runtime guards…",
        "Mask personal information…",
    ] {
        assert!(text.contains(label), "{label}");
    }
    insta::assert_debug_snapshot!("hooks_compact", terminal.backend().buffer());
    let (x, y) = text_position(&terminal, "Mode:");
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("Mode: Enforce"));
    let (x, y) = text_position(&terminal, "Scope:");
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    assert!(matches!(app.scan, ScanState::Idle));
    assert_eq!(app.configuration.scope, scope);
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);
    press(&mut app, KeyCode::Esc);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(!screen_text(&terminal).contains("Scope:"));
    // Confirmed writes only touch the disposable user root. The table reflects installed mode.
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    let text = screen_text(&terminal);
    assert!(text.contains("Installed"));
    assert!(text.contains("Enforce"));
    insta::assert_debug_snapshot!("hooks_installed", terminal.backend().buffer());
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(!screen_text(&terminal).contains("Installed"));
    assert!(screen_text(&terminal).contains("Not installed"));

    Ok(())
}

// Integration: Check worker lifetimes across navigation and cancellation.
#[test]
fn navigation_and_scan_workers_remain_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
    app.view = View::ScanDetails;
    terminal.draw(|frame| app.draw(frame))?;
    press(&mut app, KeyCode::Right);
    assert_eq!(app.view, View::Recommendations);
    terminal.draw(|frame| app.draw(frame))?;
    press(&mut app, KeyCode::Left);
    assert_eq!(app.view, View::ScanDetails);
    terminal.draw(|frame| app.draw(frame))?;
    press(&mut app, KeyCode::Right);
    assert_eq!(app.view, View::Recommendations);
    assert_eq!(press(&mut app, KeyCode::Char('q')), Action::Quit);
    assert_eq!(
        app.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        Action::Quit
    );
    let mut release = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE);
    release.kind = KeyEventKind::Release;
    assert_eq!(app.key(release), Action::Continue);
    let (sender, receiver) = mpsc::sync_channel(1);
    app.scan = ScanState::Loading(receiver, Scope::User, ScanProgress::new(Instant::now()).1);
    app.configuration.scope = Scope::Dir("/synthetic/changed".into());
    assert_eq!(press(&mut app, KeyCode::Char('r')), Action::Continue);
    sender.send(Ok(report().into()))?;
    app.poll()?;
    assert!(matches!(app.scan, ScanState::Idle));
    let (sender, receiver) = mpsc::sync_channel(1);
    app.scan = ScanState::Loading(
        receiver,
        app.configuration.scope.clone(),
        ScanProgress::new(Instant::now()).1,
    );
    sender.send(Ok(report().into()))?;
    app.poll()?;
    assert!(matches!(app.scan, ScanState::Ready(_)));
    let (sender, receiver) = mpsc::sync_channel(1);
    app.scan = ScanState::Loading(
        receiver,
        app.configuration.scope.clone(),
        ScanProgress::new(Instant::now()).1,
    );
    drop(sender);
    assert!(app.poll().is_err());
    Ok(())
}

#[test]
fn home_actions_confirm_mutations_and_keep_previews_local() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let mut app = App::new(Configuration {
        home: directory.path().to_owned(),
        ..app(Theme::Dark).configuration
    });
    let mut terminal = Terminal::new(TestBackend::new(100, 30))?;
    press(&mut app, KeyCode::Char('2'));
    assert!(matches!(app.scan, ScanState::Idle));
    // Selecting an action and cancelling must not create any agent files.
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    let home = std::mem::replace(&mut app.configuration.home, "/synthetic/home".into());
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("hooks_confirmation", terminal.backend().buffer());
    app.configuration.home = home;
    press(&mut app, KeyCode::Esc);
    assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    let statuses = guard::hooks::run(
        guard::hooks::Action::Status,
        guard::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.state == guard::hooks::State::Configured
                && status.mode == Some(Mode::Observe))
    );
    // Toggle alone does not modify installed settings.
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    let statuses = guard::hooks::run(
        guard::hooks::Action::Status,
        guard::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.mode == Some(Mode::Observe))
    );
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    let statuses = guard::hooks::run(
        guard::hooks::Action::Status,
        guard::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.mode == Some(Mode::Enforce))
    );
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Enter);
    let statuses = guard::hooks::run(
        guard::hooks::Action::Status,
        guard::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.state == guard::hooks::State::Absent)
    );
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Char('1'));
    app.event(Event::Paste("Contact a@example.com or 123-45-6789".into()));
    terminal.draw(|frame| app.draw(frame))?;
    assert!(!screen_text(&terminal).contains("a@example.com"));
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("pii_checked", terminal.backend().buffer());
    assert!(!screen_text(&terminal).contains("a@example.com"));
    press(&mut app, KeyCode::Char('3'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("pii_masked", terminal.backend().buffer());
    assert!(screen_text(&terminal).contains("Contact [EMAIL] or [SSN]"));
    press(&mut app, KeyCode::Esc);
    app.scan = ScanState::Ready(Box::new(report().into()));
    press(&mut app, KeyCode::Char('4'));
    press(&mut app, KeyCode::Char('1'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("connect_preview", terminal.backend().buffer());
    press(&mut app, KeyCode::Char('2'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("update_confirmation", terminal.backend().buffer());
    press(&mut app, KeyCode::Esc);
    assert!(app.overlay.is_screen());
    press(&mut app, KeyCode::Esc);
    assert!(!app.overlay.is_screen());
    Ok(())
}

// Integration: Compare rendered action targets with keyboard and scroll behavior.
#[test]
fn action_screens_keep_mouse_keyboard_and_compact_scroll_in_agreement()
-> Result<(), Box<dyn std::error::Error>> {
    for theme in [Theme::Dark, Theme::Light] {
        for (width, height) in [(70, 10), (100, 24)] {
            for (number, title) in [
                ('2', "Control"),
                ('3', "Check or redact PII"),
                ('4', "Connect and update"),
            ] {
                let mut app = App::new(app(theme).configuration);
                let mut terminal = Terminal::new(TestBackend::new(width, height))?;
                press(&mut app, KeyCode::Char('?'));
                terminal.draw(|frame| app.draw(frame))?;
                press(&mut app, KeyCode::Char(number));
                terminal.draw(|frame| app.draw(frame))?;
                if app.targets.rail.is_empty() {
                    assert_eq!(screen_text(&terminal).matches(title).count(), 1);
                }
                assert!(
                    terminal
                        .backend()
                        .buffer()
                        .content
                        .iter()
                        .all(|cell| cell.bg == Color::Reset || cell.bg == app.palette.surface_bg())
                );
                press(&mut app, KeyCode::BackTab);
                terminal.draw(|frame| app.draw(frame))?;
                let back = text_position(&terminal, "Back to Home");
                assert_eq!(
                    back.1 + 1 + u16::from(!app.targets.rail.is_empty()),
                    text_position(&terminal, "↑↓ move").1
                );
                press(&mut app, KeyCode::Tab);
                terminal.draw(|frame| app.draw(frame))?;
                let (x, y) =
                    text_position(&terminal, if number == '2' { "Scope: " } else { "1. " });
                // Resize invalidates action targets before the next render.
                app.event(Event::Resize(width, height));
                mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
                terminal.draw(|frame| app.draw(frame))?;
                for _ in 0..20 {
                    mouse(&mut app, MouseEventKind::ScrollDown, x, y);
                    terminal.draw(|frame| app.draw(frame))?;
                }
                for _ in 0..20 {
                    press(&mut app, KeyCode::Down);
                }
                terminal.draw(|frame| app.draw(frame))?;
                let (x, y) = text_position(&terminal, "Back to Home");
                assert_eq!((x, y), back);
                mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
                assert!(!app.overlay.is_screen());
                assert!(matches!(app.scan, ScanState::Idle));
            }
        }
    }
    Ok(())
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn navigation_stays_aligned_across_fullscreen_layouts(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(70).max_value(250));
    let height = tc.draw(gs::integers::<u16>().min_value(10).max_value(70));
    let mut app = app(Theme::Dark);
    app.view = View::Home;
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let rail = app.targets.rail;
    assert_eq!(!rail.is_empty(), width >= 80 && height >= 16);
    let nav_label = if rail.is_empty() {
        "Review coverage"
    } else {
        "See"
    };
    let (x, y) = text_position(&terminal, nav_label);
    if rail.is_empty() {
        assert_eq!(x, 3);
        assert!(app.targets.body.contains(Position::new(x, y)));
    } else {
        assert!(rail.contains(Position::new(x, y)));
    }
    assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
    assert!(!screen_text(&terminal).contains("Suggestions   Scan details"));
    assert!(!screen_text(&terminal).contains("Find or mask"));
    if rail.is_empty() {
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.view, View::ScanDetails);
    } else {
        press(&mut app, KeyCode::Char('1'));
        assert_eq!(app.view, View::ScanDetails);
    }
    press(&mut app, KeyCode::Char('1'));
    terminal.draw(|frame| app.draw(frame)).unwrap();
    assert_eq!(app.targets.rail, rail);
    if !rail.is_empty() {
        assert!(app.targets.body.y >= rail.bottom());
    }
    assert!(app.targets.body.right() < width);
    if rail.is_empty() {
        assert_eq!(text_position(&terminal, "gentrail").0, 1);
    } else {
        assert_eq!(app.targets.home.x, GUTTER_X);
    }
    assert_eq!(app.scan_tabs().len(), 2);
    assert!(app.targets.tabs[2].is_empty());
    if rail.is_empty() {
        let overview = app.targets.tabs[0];
        assert_eq!(app.targets.body.x, overview.x);
        for tab in &app.targets.tabs[..app.scan_tabs().len()] {
            assert!(
                terminal.backend().buffer()[(tab.x, tab.y)]
                    .modifier
                    .contains(Modifier::BOLD)
            );
        }
        assert!(
            terminal.backend().buffer()[(overview.x, overview.y)]
                .modifier
                .contains(Modifier::UNDERLINED)
        );
        let details = app.targets.tabs[1];
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            details.x,
            details.y,
        );
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert_eq!(app.view, View::ScanDetails);
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert_eq!(app.targets.body.x, overview.x);
    } else {
        let optimise = app.targets.nav_pages[1];
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            optimise.x,
            optimise.y,
        );
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert_eq!(app.view, View::Recommendations);
    }
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn details_paging_covers_the_report_without_moving_tabs(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(70).max_value(140));
    let height = tc.draw(gs::integers::<u16>().min_value(10).max_value(60));
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    let mut app = app(Theme::Dark);
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let tabs = app.targets.tabs;
    let footer = |terminal: &Terminal<TestBackend>| {
        let buffer = terminal.backend().buffer();
        let y = text_position(terminal, "? Help").1;
        (
            y,
            buffer
                .content
                .chunks(usize::from(width))
                .nth(usize::from(y))
                .unwrap()
                .to_vec(),
        )
    };
    let shared = footer(&terminal);
    press(&mut app, KeyCode::Enter);
    assert!(!app.overlay.is_screen());
    press(&mut app, KeyCode::Char('g'));
    assert!(app.overlay.is_screen());
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view, View::ScanDetails);
    assert!(!app.overlay.is_screen());
    terminal.draw(|frame| app.draw(frame)).unwrap();
    assert_eq!(footer(&terminal), shared);
    let last = app.details.max_offset;
    if app.targets.body.width >= 115 && app.targets.body.height >= 20 {
        let text = screen_text(&terminal);
        assert!(text.contains("SEE"));
        assert!(text.contains("CONTROL"));
    } else {
        let page = app.details.height;
        assert!(page > 0);
        // The bordered report must not wrap at any supported width.
        let ScanState::Ready(report) = &app.scan else {
            unreachable!()
        };
        let lines = scan_details(
            &app.palette,
            report,
            &app.configuration.scope,
            app.targets.body.width,
        );
        assert_eq!(
            last,
            u16::try_from(lines.len()).unwrap().saturating_sub(page)
        );
        press(&mut app, KeyCode::PageDown);
        assert_eq!(app.details.offset, page.min(last));
        press(&mut app, KeyCode::PageUp);
        assert_eq!(app.details.offset, 0);
        press(&mut app, KeyCode::End);
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert_eq!(app.details.offset, last);
        assert!(screen_text(&terminal).contains("end exclusive"));
    }
    let keys: &[char] = if app.targets.rail.is_empty() {
        &['1', '2', '3']
    } else {
        &['2', '1']
    };
    for &key in keys {
        press(&mut app, KeyCode::Char(key));
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert_eq!(app.targets.tabs, tabs);
        assert_eq!(footer(&terminal), shared);
    }
    assert_eq!(app.details.offset, last);
    press(&mut app, KeyCode::Home);
    assert_eq!(app.details.offset, 0);
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn scan_navigation_uses_only_visible_tabs(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(70).max_value(250));
    let height = tc.draw(gs::integers::<u16>().min_value(10).max_value(70));
    let mut app = app(Theme::Dark);
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let has_rail = !app.targets.rail.is_empty();
    let views: &[View] = if has_rail {
        &[View::ScanDetails, View::Recommendations]
    } else {
        &[View::Recommendations, View::ScanDetails]
    };
    for (index, &view) in views.iter().enumerate() {
        press(&mut app, KeyCode::Char(char::from(b'1' + index as u8)));
        assert_eq!(app.view, view);
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let next_index = (index + 1) % views.len();
        let target = if has_rail {
            app.targets.nav_pages[next_index]
        } else {
            app.targets.tabs[next_index]
        };
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            target.x,
            target.y,
        );
        assert_eq!(app.view, views[next_index]);
        terminal.draw(|frame| app.draw(frame)).unwrap();
        if !has_rail {
            press(&mut app, KeyCode::Left);
            assert_eq!(app.view, view);
            press(&mut app, KeyCode::Right);
            assert_eq!(app.view, views[next_index]);
        }
    }
    press(&mut app, KeyCode::Char('2'));
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let target = if app.targets.rail.is_empty() {
        app.targets.tabs[0]
    } else {
        app.targets.nav_pages[0]
    };
    app.event(Event::Resize(width, height));
    mouse(
        &mut app,
        MouseEventKind::Down(MouseButton::Left),
        target.x,
        target.y,
    );
    assert_eq!(
        app.view,
        if has_rail {
            View::Recommendations
        } else {
            View::ScanDetails
        },
        "resize must discard stale tab targets"
    );
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view, View::Home);
}

fn progress_app(home: &std::path::Path, theme: Theme) -> Result<App, String> {
    use engine::analysis::{Recommendation, State};
    let mut app = app(theme);
    app.configuration.home = home.to_owned();
    app.view = View::Progress;
    // Two complete windows for measured rows, plus a newly tracked change.
    let mut window = report();
    window.coverage = Coverage::default();
    let duration = chrono::Duration::days(30);
    window.window_end_exclusive -= duration;
    window.window_start -= duration;
    let samples = |codex, pi| {
        [
            engine::impact::Sample {
                source: Source::Codex,
                matched_sessions: Some(std::collections::BTreeMap::from([(
                    "codex-missing-command".into(),
                    codex as u32,
                )])),
                sessions: 10,
                complete: true,
                matches: std::collections::BTreeMap::from([(
                    "codex-missing-command".into(),
                    codex,
                )]),
            },
            engine::impact::Sample {
                source: Source::Pi,
                matched_sessions: Some(std::collections::BTreeMap::from([(
                    "pi-corrections-context".into(),
                    pi as u32,
                )])),
                sessions: 10,
                complete: true,
                matches: std::collections::BTreeMap::from([("pi-corrections-context".into(), pi)]),
            },
        ]
    };
    engine::impact::record(
        &mut engine::history::History::open(home)?,
        &app.configuration.scope,
        &window,
        &samples(5, 1),
        Default::default(),
        true,
    )?;
    let ScanState::Ready(analysis) = &mut app.scan else {
        unreachable!("ready fixture")
    };
    for (id, title, agent, state, count) in [
        (
            "claude-recovery-tests",
            "Check the test environment before retrying",
            "Claude Code",
            State::Open,
            3,
        ),
        (
            "codex-missing-command",
            "Load the project environment before running tools",
            "Codex",
            State::Resolved,
            0,
        ),
        (
            "pi-corrections-context",
            "Limit tool output",
            "pi",
            State::Dismissed,
            2,
        ),
    ] {
        let item = Recommendation {
            id: id.into(),
            title: title.into(),
            agent: agent.into(),
            state,
            count,
            sessions: 2,
            evidence: Vec::new(),
            action: "Review the observed pattern before making a change.".into(),
        };
        engine::impact::track_at(
            home,
            &app.configuration.scope,
            &Recommendation {
                state: State::Open,
                count: 5,
                ..item.clone()
            },
            window.window_end_exclusive,
            if agent == "Claude Code" {
                analysis.window_end_exclusive + chrono::Duration::days(1)
            } else {
                window.window_end_exclusive
            },
        )?;
        analysis.recommendations.push(item);
    }
    let mut history = engine::history::History::open(home)?;
    window.window_start += duration;
    window.window_end_exclusive += duration;
    engine::impact::record(
        &mut history,
        &app.configuration.scope,
        &window,
        &samples(0, 2),
        Default::default(),
        true,
    )?;
    analysis.ranking.applied = engine::impact::applied(&history, &app.configuration.scope)?;
    analysis.recommendations.push(Recommendation {
        id: "omp-corrections-scope".into(),
        title: "Untracked recommendation".into(),
        agent: "omp".into(),
        state: State::Open,
        count: 2,
        sessions: 2,
        evidence: Vec::new(),
        action: "Review scope.".into(),
    });
    Ok(app)
}

#[test]
fn progress_shows_tracked_ids_across_states_and_opens_the_existing_actions()
-> Result<(), Box<dyn std::error::Error>> {
    for (theme, suffix) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        for (width, height) in [(70, 10), (100, 24)] {
            let home = tempfile::tempdir()?;
            let mut app = progress_app(home.path(), theme)?;
            let mut terminal = Terminal::new(TestBackend::new(width, height))?;
            for name in ["open", "resolved", "dismissed"] {
                terminal.draw(|frame| app.draw(frame))?;
                let ScanState::Ready(analysis) = &app.scan else {
                    unreachable!("ready fixture")
                };
                let index = app
                    .progress
                    .selected(analysis)
                    .ok_or("tracked recommendation missing")?;
                assert!(
                    analysis
                        .ranking
                        .applied
                        .contains(&analysis.recommendations[index].id)
                );
                insta::assert_debug_snapshot!(
                    format!("progress_{name}_{width}_{height}_{suffix}"),
                    terminal.backend().buffer()
                );
                press(&mut app, KeyCode::Enter);
                assert!(app.recommendations.in_detail());
                terminal.draw(|frame| app.draw(frame))?;
                assert_eq!(app.view, View::Progress);
                if name == "resolved" && width == 100 && suffix == "dark" {
                    insta::assert_debug_snapshot!(
                        "tracked_change_results",
                        terminal.backend().buffer()
                    );
                }
                press(&mut app, KeyCode::Esc);
                assert!(!app.recommendations.in_detail());
                assert_eq!(app.view, View::Progress);
                press(&mut app, KeyCode::Down);
            }
            // The visible table offset, not the absolute row number, determines a clicked ID.
            terminal.draw(|frame| app.draw(frame))?;
            let (x, y) = text_position(&terminal, "Limit tool output");
            app.event(Event::Resize(width, height));
            mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
            assert!(!app.recommendations.in_detail());
            terminal.draw(|frame| app.draw(frame))?;
            mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
            assert!(app.recommendations.in_detail());
        }
    }
    Ok(())
}

#[test]
fn progress_keeps_tracked_changes_visible_without_comparisons()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let mut app = progress_app(home.path(), Theme::Dark)?;
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    terminal.draw(|frame| app.draw(frame))?;
    let cached = screen_text(&terminal);
    if let ScanState::Ready(analysis) = &app.scan {
        engine::impact::untrack(
            home.path(),
            &app.configuration.scope,
            &analysis.recommendations[0],
        )?;
    }
    terminal.draw(|frame| app.draw(frame))?;
    assert_eq!(
        screen_text(&terminal),
        cached,
        "redraw must reuse the cached comparison"
    );
    press(&mut app, KeyCode::Char('1'));
    press(&mut app, KeyCode::Char('3'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("progress_no_comparison", terminal.backend().buffer());
    if let ScanState::Ready(analysis) = &mut app.scan {
        analysis.recommendations.remove(0);
    }
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!(
        "progress_missing_recommendation",
        terminal.backend().buffer()
    );
    press(&mut app, KeyCode::Enter);
    assert!(!app.recommendations.in_detail());
    press(&mut app, KeyCode::Down);
    let blocked = home.path().join("not-a-directory");
    std::fs::write(&blocked, "fixture")?;
    app.configuration.home = blocked;

    app.progress.invalidate_status();
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("progress_tracking_unavailable", terminal.backend().buffer());
    Ok(())
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn deterministic_tui_event_simulation_preserves_invariants(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(80).max_value(160));
    let height = tc.draw(gs::integers::<u16>().min_value(20).max_value(50));
    let keys = tc.draw(gs::vecs(gs::integers::<u8>().max_value(11)).max_size(32));
    let mut app = app(Theme::Dark);
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| app.draw(frame)).unwrap();

    for key_id in keys {
        let code = match key_id {
            0 => KeyCode::Char('p'),
            1 => KeyCode::Char('1'),
            2 => KeyCode::Char('2'),
            3 => KeyCode::Char('3'),
            4 => KeyCode::Char('4'),
            5 => KeyCode::Up,
            6 => KeyCode::Down,
            7 => KeyCode::Left,
            8 => KeyCode::Right,
            9 => KeyCode::Backspace,
            10 => KeyCode::Char('a'),
            _ => KeyCode::Esc,
        };
        let _ = app.event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
        // Mutual exclusion between Commands and ScopePicker is enforced by `enum Modal`.
        // Invariant: drawing never panics for any reachable UI state.
        terminal.draw(|frame| app.draw(frame)).unwrap();
    }
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn chrome_stability_and_see_tab_focus_invariants(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(80).max_value(250));
    let height = tc.draw(gs::integers::<u16>().min_value(24).max_value(65));
    let dark = tc.draw(gs::booleans());
    let mut app = app(if dark { Theme::Dark } else { Theme::Light });
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();

    let divider_rows = |term: &Terminal<TestBackend>| -> Vec<u16> {
        let buf = term.backend().buffer();
        let area = buf.area;
        (0..area.height)
            .filter(|&y| {
                (0..area.width)
                    .filter(|&x| buf[(x, y)].symbol() == "─")
                    .count()
                    >= 40
            })
            .collect()
    };

    app.view = View::ScanDetails;
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let see_dividers = divider_rows(&terminal);
    assert!(
        !see_dividers.is_empty(),
        "expected chrome dividers on 1 See at {width}x{height}"
    );
    let top_divider = see_dividers[0];
    let bottom_divider = *see_dividers.last().unwrap();

    // Tab toggles focus between TopFindings and Control without shifting chrome.
    let _ = app.event(Event::Key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)));
    let _ = app.event(Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)));
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let after_tab = divider_rows(&terminal);
    assert_eq!(after_tab[0], top_divider);
    assert_eq!(*after_tab.last().unwrap(), bottom_divider);

    // Switching to 2 Optimize keeps identical top and bottom chrome divider rows.
    app.view = View::Recommendations;
    terminal.draw(|frame| app.draw(frame)).unwrap();
    let opt_dividers = divider_rows(&terminal);
    assert_eq!(opt_dividers[0], top_divider);
    assert_eq!(*opt_dividers.last().unwrap(), bottom_divider);
}

// Integration: Antithesis-style stateful TUI frontier explorer over random keystrokes, text input, paste, mouse clicks, resizes, and frame invariants.
#[test]
fn dst_tui_frontier_explorer_and_frame_invariants() -> Result<(), Box<dyn std::error::Error>> {
    use engine::dst::{Frontier, Rng, SimTracker, swarm_config};
    use engine::structures::BitSet64;

    #[derive(Clone, Copy, Debug)]
    enum TuiAction {
        Key(KeyCode),
        OpenHooks,
        OpenConnect,
        OpenPii,
        OpenCommandPalette,
        OpenScopePicker,
        OpenCustomCel,
        ReturnRoot,
        TypeChar(char),
        Paste(u8),
        ClickHitTarget(u8),
        Resize(u16, u16),
    }

    impl TuiAction {
        fn name(self) -> &'static str {
            match self {
                Self::Key(KeyCode::Char('1')) => "key_1_see",
                Self::Key(KeyCode::Char('2')) => "key_2_optimize",
                Self::Key(KeyCode::Char('3')) => "key_3_control",
                Self::Key(KeyCode::Char('4')) => "key_4_settings",
                Self::Key(KeyCode::Char('?')) => "key_command_palette",
                Self::Key(KeyCode::Char('p')) => "key_scope_picker",
                Self::Key(KeyCode::Char('r')) => "key_rescan",
                Self::Key(KeyCode::Char('e')) => "key_evidence",
                Self::Key(KeyCode::Char(' ')) => "key_space",
                Self::Key(KeyCode::Tab) => "key_tab",
                Self::Key(KeyCode::BackTab) => "key_backtab",
                Self::Key(KeyCode::Up) => "key_up",
                Self::Key(KeyCode::Down) => "key_down",
                Self::Key(KeyCode::Left) => "key_left",
                Self::Key(KeyCode::Right) => "key_right",
                Self::Key(KeyCode::Enter) => "key_enter",
                Self::Key(KeyCode::Esc) => "key_esc",
                Self::Key(KeyCode::Backspace) => "key_backspace",
                Self::Key(KeyCode::PageDown) => "key_pagedown",
                Self::Key(KeyCode::PageUp) => "key_pageup",
                Self::Key(_) => "key_other",
                Self::OpenHooks => "open_hooks",
                Self::OpenConnect => "open_connect",
                Self::OpenPii => "open_pii",
                Self::OpenCommandPalette => "open_command_palette",
                Self::OpenScopePicker => "open_scope_picker",
                Self::OpenCustomCel => "open_custom_cel",
                Self::ReturnRoot => "return_root",
                Self::TypeChar(_) => "type_char",
                Self::Paste(_) => "paste",
                Self::ClickHitTarget(_) => "click_hit_target",
                Self::Resize(_, _) => "resize",
            }
        }

        fn random(rng: &mut Rng) -> Self {
            const KEYS: [KeyCode; 20] = [
                KeyCode::Char('1'),
                KeyCode::Char('2'),
                KeyCode::Char('3'),
                KeyCode::Char('4'),
                KeyCode::Char('?'),
                KeyCode::Char('p'),
                KeyCode::Char('r'),
                KeyCode::Char('e'),
                KeyCode::Char(' '),
                KeyCode::Tab,
                KeyCode::BackTab,
                KeyCode::Up,
                KeyCode::Down,
                KeyCode::Left,
                KeyCode::Right,
                KeyCode::Enter,
                KeyCode::Esc,
                KeyCode::Backspace,
                KeyCode::PageDown,
                KeyCode::PageUp,
            ];
            const SIZES: [(u16, u16); 8] = [
                (32, 10),
                (50, 14),
                (70, 10),
                (72, 18),
                (80, 24),
                (100, 30),
                (140, 40),
                (200, 50),
            ];
            const TYPE_CHARS: [char; 8] = ['e', '.', 't', 'a', 'b', 's', '/', '_'];
            let nav_targets = [
                Self::OpenHooks,
                Self::OpenConnect,
                Self::OpenPii,
                Self::OpenCommandPalette,
                Self::OpenScopePicker,
                Self::OpenCustomCel,
                Self::ReturnRoot,
            ];
            match rng.gen_usize(16) {
                0 | 1 => {
                    let (w, h) = *rng.choose(&SIZES);
                    Self::Resize(w, h)
                }
                2 | 3 => *rng.choose(&nav_targets),
                4 | 5 => Self::TypeChar(*rng.choose(&TYPE_CHARS)),
                6 => Self::Paste(rng.gen_usize(3) as u8),
                7..=9 => Self::ClickHitTarget(rng.gen_usize(32) as u8),
                _ => Self::Key(*rng.choose(&KEYS)),
            }
        }
    }

    let tui_features = |app: &App, width: u16| -> BitSet64 {
        let mut bits = BitSet64::EMPTY;
        match &app.overlay {
            Overlay::Settings(_) => {
                bits.set(3); // Settings
                bits.set(8);
            }
            Overlay::Screen(screen) => {
                match screen.page() {
                    actions::Page::Hooks => bits.set(2),
                    actions::Page::Activity => bits.set(0),
                    actions::Page::Connect => bits.set(12),
                    actions::Page::Pii => bits.set(13),
                    actions::Page::Agent => bits.set(1),
                }
                if screen.is_editing() {
                    bits.set(14);
                    if screen.page() == actions::Page::Hooks {
                        bits.set(15);
                    }
                }
                bits.set(7);
            }
            Overlay::Commands(_) => {
                bits.set(4);
                if matches!(app.view, View::Home | View::ScanDetails) {
                    bits.set(0);
                } else {
                    bits.set(1);
                }
            }
            Overlay::ScopePicker(_) => {
                bits.set(5);
                if matches!(app.view, View::Home | View::ScanDetails) {
                    bits.set(0);
                } else {
                    bits.set(1);
                }
            }
            Overlay::Setup(_) => {
                bits.set(6);
                if matches!(app.view, View::Home | View::ScanDetails) {
                    bits.set(0);
                } else {
                    bits.set(1);
                }
            }
            Overlay::None | Overlay::Guardrails(_) => {
                if matches!(app.view, View::Home | View::ScanDetails) {
                    bits.set(0); // See
                } else {
                    bits.set(1); // Optimize
                }
            }
        }
        if app.recommendations.in_detail() {
            bits.set(9);
        }
        if width <= 50 {
            bits.set(10);
        }
        if width >= 140 {
            bits.set(11);
        }
        if app.recommendations.showing_preview_evidence() {
            bits.set(16);
        }
        bits
    };

    let (base_seed, raw_seeds) = swarm_config(48);
    let branch_count = raw_seeds.clamp(48, 200);
    let mut tracker = SimTracker::from_env();
    let mut frontier: Frontier<TuiAction> = Frontier::with_capacity(32);
    let temp = tempfile::TempDir::new()?;
    let rules_dir = temp.path().join(".config/gentrail");
    std::fs::create_dir_all(&rules_dir)?;
    std::fs::write(
        rules_dir.join("rules.json"),
        r#"{"rules":[{"name":"block-rm","condition":{"cel":"e.tool_name == 'Bash' && e.tool_input.command.contains('rm -rf')"}}]}"#,
    )?;
    let canary = "TUI_SECRET_CANARY_NEVER_RENDER";
    const FORBIDDEN_ABOVE_FOOTER: [&str; 6] = [
        "Press Enter",
        "Press esc",
        "↑↓ move",
        "↑↓ Agent",
        "esc back",
        "e evidence",
    ];
    const PASTE_SAMPLES: [&str; 3] = ["e.tool_name == 'Bash'", "user@example.com", "demo-project"];

    for offset in 0..branch_count {
        let seed = base_seed.wrapping_add(offset);
        let mut rng = Rng::new(seed);
        let theme = if rng.gen_bool(1, 2) {
            Theme::Dark
        } else {
            Theme::Light
        };

        let mut app = app(theme);
        app.configuration.home = temp.path().to_path_buf();
        app.configuration.use_agent_dirs = false;
        if let ScanState::Ready(analysis) = &mut app.scan {
            analysis.report.projects.insert(
                "demo-project".into(),
                engine::report::ProjectMetrics {
                    sessions: 3,
                    tool_calls: 24,
                    input_tokens: 12_000,
                    output_tokens: 4_000,
                    estimated_cost_micros: 12_000_000,
                    duration_ms: 180_000,
                    ..engine::report::ProjectMetrics::default()
                },
            );
        }

        let mut width: u16 = 120;
        let mut height: u16 = 32;
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|frame| app.draw(frame))?;

        let plan: Vec<TuiAction> = if offset > 0 && rng.gen_bool(1, 2) {
            if let Some(parent) = frontier.pick_branch(&mut rng) {
                let mut actions = parent.actions;
                if actions.len() > 16 {
                    actions.truncate(16);
                }
                let extra = 8 + rng.gen_usize(10);
                for _ in 0..extra {
                    actions.push(TuiAction::random(&mut rng));
                }
                actions
            } else {
                (0..24).map(|_| TuiAction::random(&mut rng)).collect()
            }
        } else {
            (0..24).map(|_| TuiAction::random(&mut rng)).collect()
        };

        let mut executed = Vec::with_capacity(plan.len());
        for (step, action) in plan.iter().copied().enumerate() {
            let mut did_mouse_click = false;
            let mut did_paste = false;
            let block_network_confirm = app
                .overlay
                .screen()
                .is_some_and(actions::Screen::would_hit_network_on_confirm);
            match action {
                TuiAction::Resize(w, h) => {
                    width = w;
                    height = h;
                    terminal = Terminal::new(TestBackend::new(width, height))?;
                }
                TuiAction::OpenHooks => {
                    let _ = app.control(Control::Hooks);
                }
                TuiAction::OpenConnect => {
                    let _ = app.control(Control::Connect);
                }
                TuiAction::OpenPii => {
                    let _ = app.control(Control::Pii);
                }
                TuiAction::OpenCommandPalette => {
                    app.overlay = Overlay::None;
                    let _ = app.event(Event::Key(KeyEvent::new(
                        KeyCode::Char('?'),
                        KeyModifiers::NONE,
                    )));
                    let _ = app.poll();
                }
                TuiAction::OpenScopePicker => {
                    app.overlay = Overlay::None;
                    let _ = app.event(Event::Key(KeyEvent::new(
                        KeyCode::Char('p'),
                        KeyModifiers::NONE,
                    )));
                    let _ = app.poll();
                }
                TuiAction::OpenCustomCel => {
                    let _ = app.control(Control::Hooks);
                    for _ in 0..6 {
                        let _ =
                            app.event(Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)));
                    }
                    let _ = app.event(Event::Key(KeyEvent::new(
                        KeyCode::Enter,
                        KeyModifiers::NONE,
                    )));
                    let _ = app.poll();
                }
                TuiAction::ReturnRoot => {
                    app.overlay = Overlay::None;
                }
                TuiAction::TypeChar(ch) => {
                    let code = if block_network_confirm {
                        KeyCode::Esc
                    } else {
                        KeyCode::Char(ch)
                    };
                    let _ = app.event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
                    let _ = app.poll();
                }
                TuiAction::Paste(idx) => {
                    let sample = PASTE_SAMPLES[usize::from(idx) % PASTE_SAMPLES.len()];
                    let _ = app.event(Event::Paste(sample.to_owned()));
                    let _ = app.poll();
                    did_paste = true;
                }
                TuiAction::ClickHitTarget(idx) => {
                    if block_network_confirm {
                        let _ =
                            app.event(Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)));
                    } else {
                        let screen_rects: Vec<Rect> = app
                            .overlay
                            .screen()
                            .map(|screen| {
                                screen
                                    .target_rects()
                                    .into_iter()
                                    .filter(|rect| !rect.is_empty())
                                    .collect()
                            })
                            .unwrap_or_default();
                        let target = if !screen_rects.is_empty() && idx % 4 != 3 {
                            Some(screen_rects[usize::from(idx) % screen_rects.len()])
                        } else {
                            let mut rects = screen_rects;
                            rects.extend(app.targets.nav_pages);
                            rects.push(app.targets.rescan);
                            rects.push(app.targets.home);
                            rects.push(app.targets.help);
                            rects.extend(app.targets.tabs);
                            rects.extend(
                                app.targets.controls.iter().flatten().map(|&(rect, _)| rect),
                            );
                            rects.extend(app.targets.highlights.iter().map(|&(rect, _)| rect));
                            rects.retain(|rect| !rect.is_empty());
                            (!rects.is_empty()).then(|| rects[usize::from(idx) % rects.len()])
                        };
                        if let Some(target) = target {
                            let _ = mouse(
                                &mut app,
                                MouseEventKind::Down(MouseButton::Left),
                                target.x,
                                target.y,
                            );
                            let _ = app.poll();
                            did_mouse_click = true;
                        }
                    }
                }
                TuiAction::Key(code) => {
                    let effective = if block_network_confirm
                        && matches!(code, KeyCode::Enter | KeyCode::Char(' ' | '1' | '2'))
                    {
                        KeyCode::Esc
                    } else {
                        code
                    };
                    let _ = app.event(Event::Key(KeyEvent::new(effective, KeyModifiers::NONE)));
                    // Drain any non-blocking scan or screen task updates without stalling.
                    let _ = app.poll();
                }
            }
            executed.push(action);

            // Invariant 1: drawing must never panic at ANY reachable state or terminal size.
            let draw_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                terminal.draw(|frame| app.draw(frame)).map(|_| ())
            }));
            let drew_ok = matches!(draw_res, Ok(Ok(_)));
            tracker.always(
                seed,
                "tui_draw_never_panics_at_any_size",
                drew_ok,
                &format!(
                    "step={step} size={width}x{height} actions={:?}",
                    executed.iter().map(|a| a.name()).collect::<Vec<_>>()
                ),
            );

            let rendered = screen_text(&terminal);
            // Invariant 2: non-empty frame on standard viewports & no canary leakage.
            tracker.always(
                seed,
                "tui_frame_never_leaks_canary_and_renders_content",
                !rendered.contains(canary)
                    && (width < 60 || height < 18 || !rendered.trim().is_empty()),
                &format!("step={step} size={width}x{height} empty_or_leaked"),
            );

            // Invariant 3: no inline keybind prompts above the bottom footer row and no malformed ".00$" suffix.
            let buf = terminal.backend().buffer();
            let row_str =
                |y: u16| -> String { (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>() };
            let footer_row = if height >= 2 && row_str(height - 1).trim().is_empty() {
                height - 2
            } else {
                height.saturating_sub(1)
            };
            let mut violation: Option<String> = None;
            for y in 0..height {
                let line = row_str(y);
                if line.contains(".00$") {
                    violation = Some(format!("malformed currency on row {y}: {}", line.trim()));
                    break;
                }
                if !app.overlay.is_commands() && y < footer_row {
                    for forbidden in FORBIDDEN_ABOVE_FOOTER {
                        if line.contains(forbidden) {
                            violation = Some(format!(
                                "inline keybind {forbidden:?} above footer (row {y}/{footer_row}): {}",
                                line.trim()
                            ));
                            break;
                        }
                    }
                    if violation.is_some() {
                        break;
                    }
                }
            }
            tracker.always(
                seed,
                "tui_no_inline_keybinds_above_footer",
                violation.is_none(),
                &format!(
                    "step={step} size={width}x{height} {} actions={:?}",
                    violation.unwrap_or_default(),
                    executed.iter().map(|a| a.name()).collect::<Vec<_>>()
                ),
            );

            let feats = tui_features(&app, width);
            let (kept, _score, novel) = frontier.consider(seed, &executed, feats, step as u64);
            tracker.sometimes("tui_frontier_saved_nugget", kept && novel > 0);
            tracker.sometimes("tui_reached_see", feats.contains(0));
            tracker.sometimes("tui_reached_optimize", feats.contains(1));
            tracker.sometimes("tui_reached_control", feats.contains(2));
            tracker.sometimes("tui_reached_settings", feats.contains(3));
            tracker.sometimes("tui_reached_command_palette", feats.contains(4));
            tracker.sometimes("tui_reached_scope_picker", feats.contains(5));
            tracker.sometimes("tui_reached_rescan_setup", feats.contains(6));
            tracker.sometimes("tui_reached_narrow_viewport", feats.contains(10));
            tracker.sometimes("tui_reached_wide_viewport", feats.contains(11));
            tracker.sometimes("tui_reached_connect", feats.contains(12));
            tracker.sometimes("tui_reached_pii", feats.contains(13));
            tracker.sometimes("tui_reached_editing", feats.contains(14));
            tracker.sometimes("tui_reached_custom_cel_edit", feats.contains(15));
            tracker.sometimes("tui_reached_mouse_click", did_mouse_click);
            tracker.sometimes("tui_reached_paste", did_paste);
        }
        if let Some(screen) = app.overlay.screen_mut() {
            screen.wait_idle();
        }
    }

    tracker.sometimes("tui_frontier_branched", frontier.branches_forked() > 0);
    tracker.record_event(
        0,
        "tui_frontier_metrics",
        serde_json::json!({
            "branches": branch_count,
            "branches_forked": frontier.branches_forked(),
            "frontier_size": frontier.len(),
            "distinct_features": frontier.seen_features().count(),
        }),
    );
    tracker.finish();
    Ok(())
}

// Regression: A scan dropped its project totals, so the page left out projects, spend and savings.
#[test]
fn see_page_always_explains_projects_spend_and_savings() -> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    let session = home.path().join(".claude/projects/shop/session.jsonl");
    std::fs::create_dir_all(session.parent().ok_or("no parent")?)?;
    let scan = |usage: &str| -> Result<Analysis, Box<dyn std::error::Error>> {
        std::fs::write(
            &session,
            format!(
                r#"{{"type":"assistant","cwd":"/work/shop","timestamp":"2026-01-10T10:00:00Z","message":{{"id":"m1","role":"assistant","model":"claude-sonnet-4-6","content":[{{"type":"tool_use","id":"1","name":"Read","input":{{}}}}]{usage}}}}}
"#
            ),
        )?;
        let end = "2026-02-01T00:00:00Z".parse()?;
        Ok(engine::scan::analyze(home.path(), end, &Scope::User)?)
    };
    let mut app = app(Theme::Dark);
    let mut page = |analysis, height| -> Result<String, Box<dyn std::error::Error>> {
        app.scan = ScanState::Ready(Box::new(analysis));
        app.view = View::Home;
        let mut terminal = Terminal::new(TestBackend::new(120, height))?;
        terminal.draw(|frame| app.draw(frame))?;
        Ok(screen_text(&terminal))
    };

    let known = r#","usage":{"input_tokens":100000,"output_tokens":10000}"#;
    let text = page(scan(known)?, 48)?;
    assert!(text.contains("PROJECTS · Est. spend $0.45 · Potential savings $0.00"));
    assert!(text.contains("shop                          1    110,000     $0.45"));
    // A small terminal keeps the totals.
    for text in [text, page(scan(known)?, 24)?] {
        assert!(text.contains("1 project  ·  tokens 110,000"));
        assert!(text.contains("est. spend $0.45  ·  savings $0.00"));
    }

    // Reads on an expensive model: the parts are on every page and add up to the total.
    let session_text = std::fs::read_to_string(&session)?;
    std::fs::write(
        &session,
        session_text
            .replace("claude-sonnet-4-6", "claude-opus-5-6")
            .replace(
                r#""output_tokens":10000"#,
                r#""output_tokens":10000,"cache_creation_input_tokens":100000"#,
            ),
    )?;
    let end = "2026-02-01T00:00:00Z".parse()?;
    let expensive = || engine::scan::analyze(home.path(), end, &Scope::User);
    let parts = [
        "$0.48  Unused cache writes  100.0% of $0.48 · low confidence",
        "$0.31  Simple reads         50.0% of $1.10, minus $0.24 counted above",
        "$0.00  Failed tool calls    0.0% of $1.10",
    ];
    let text = page(expensive()?, 48)?;
    assert!(text.contains("Potential savings $0.79 (71% recoverable)"));
    for text in [text, page(expensive()?, 24)?] {
        assert!(text.contains("est. spend $1.10  ·  savings $0.79"));
        assert!(parts.iter().all(|part| text.contains(part)), "{text}");
    }

    let text = page(scan("")?, 48)?;
    assert!(text.contains("PROJECTS · Est. spend unknown · Potential savings unknown"));
    assert!(text.contains("shop                          1    unknown   unknown"));
    assert!(text.contains("These logs have no token counts that Gentrail can read"));
    assert!(!text.contains("$0.00"));
    Ok(())
}

// Integration: Verify currency prefix formatting, ScopePicker footer/paste, and Recommendations Evidence card/footer hints.
#[test]
fn visual_currency_and_footer_only_keybinds_hold() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    if let ScanState::Ready(analysis) = &mut app.scan {
        analysis.report.projects.insert(
            "billing-demo".into(),
            engine::report::ProjectMetrics {
                sessions: 2,
                tool_calls: 10,
                input_tokens: 5_000,
                output_tokens: 1_500,
                estimated_cost_micros: 12_340_000,
                duration_ms: 60_000,
                ..engine::report::ProjectMetrics::default()
            },
        );
    }
    let mut wide = Terminal::new(TestBackend::new(140, 40))?;
    app.view = View::ScanDetails;
    wide.draw(|frame| app.draw(frame))?;
    let wide_text = screen_text(&wide);
    assert!(wide_text.contains("$12.34"));
    assert!(!wide_text.contains("12.34$"));

    // ScopePicker keeps title clean, accepts paste, and renders keybinds in bottom footer.
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    press(&mut app, KeyCode::Char('p'));
    app.event(Event::Paste("billing".into()));
    terminal.draw(|frame| app.draw(frame))?;
    let scope_text = screen_text(&terminal);
    assert!(scope_text.contains(" Scope "));
    assert!(scope_text.contains("billing"));
    assert!(!scope_text.contains(" Scope   ↑↓ move"));
    let buf = terminal.backend().buffer();
    let footer_line: String = (0..100).map(|x| buf[(x, 22)].symbol()).collect();
    assert!(footer_line.contains("↑↓ move  ⏎ select  esc close"));
    press(&mut app, KeyCode::Esc);

    // Recommendations Evidence toggle uses clean title, removes inline keybind text, and exposes preview hint in footer.
    if let ScanState::Ready(analysis) = &mut app.scan {
        analysis
            .recommendations
            .push(engine::analysis::Recommendation {
                id: "evidence-demo".into(),
                agent: "claude".into(),
                title: "Verify test command".into(),
                count: 5,
                sessions: 2,
                evidence: vec![engine::analysis::Evidence {
                    session: "s1".into(),
                    date: "2026-01-10".into(),
                    count: 5,
                }],
                action: "Run targeted test command".into(),
                state: engine::analysis::State::Open,
            });
    }
    app.view = View::Recommendations;
    terminal.draw(|frame| app.draw(frame))?;
    let preview_text = screen_text(&terminal);
    assert!(preview_text.contains(" Preview "));
    assert!(!preview_text.contains(" Preview   e evidence "));

    press(&mut app, KeyCode::Char('e'));
    terminal.draw(|frame| app.draw(frame))?;
    let ev_text = screen_text(&terminal);
    assert!(ev_text.contains(" Evidence "));
    assert!(!ev_text.contains(" Evidence   esc back "));
    assert!(!ev_text.contains("Press esc or e to return to Preview"));
    let buf = terminal.backend().buffer();
    let ev_footer: String = (0..100).map(|x| buf[(x, 22)].symbol()).collect();
    assert!(ev_footer.contains("e preview"));
    Ok(())
}

// Integration: Verify Home displays live local guardrail pack status and toggles packs into rules.json without clobbering custom rules.
#[test]
fn home_guardrails_status_and_pack_toggle() -> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    let custom_rule = guard::session_guard::LocalRule {
        name: "custom:keep-me".into(),
        action: guard::session_guard::PackAction::Warn,
        message: "Keep custom rule".into(),
        expression: "e.tool_name == 'CustomTool'".into(),
    };
    guard::session_guard::install_rule(home.path(), &Scope::User, &custom_rule)?;

    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().to_owned();
    app.guardrails = guardrails::Status::load(&app.configuration);
    app.view = View::Home;

    let mut compact = Terminal::new(TestBackend::new(70, 24))?;
    compact.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&compact).contains("Guardrails off"));

    // Open Local Guardrails picker from Home via 'g' and toggle Trust on.
    press(&mut app, KeyCode::Char('g'));
    compact.draw(|frame| app.draw(frame))?;
    let modal_text = screen_text(&compact);
    assert!(modal_text.contains("Local guardrails"));
    assert!(modal_text.contains("Trust"));
    assert!(modal_text.contains("Verification"));
    assert!(modal_text.contains("Thrash"));

    press(&mut app, KeyCode::Enter);
    let (_, rules) = guard::session_guard::list_rules(home.path(), &Scope::User)?;
    assert_eq!(rules.len(), 4);
    assert!(rules.iter().any(|rule| rule.name == "custom:keep-me"));
    press(&mut app, KeyCode::Esc);

    compact.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&compact).contains("Guardrails  3/3 packs · hooks off"));

    // Installing an enforcing hook updates the enforcement indicator.
    guard::hooks::run(
        guard::hooks::Action::Install,
        guard::hooks::Selection::One(guard::hooks::Agent::Claude),
        &Scope::User,
        Mode::Enforce,
        Some(home.path()),
    )?;
    app.guardrails = guardrails::Status::load(&app.configuration);
    compact.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&compact).contains("Guardrails  3/3 packs · enforcing"));

    // On wide ScanDetails dashboard, 'G' opens the picker and toggling Verification off preserves Thrash and custom rules.
    app.view = View::ScanDetails;
    let mut wide = Terminal::new(TestBackend::new(140, 40))?;
    wide.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&wide).contains("Guardrails  3/3 packs · enforcing (G)"));

    press(&mut app, KeyCode::Char('G'));
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Esc);

    let (_, rules) = guard::session_guard::list_rules(home.path(), &Scope::User)?;
    assert_eq!(rules.len(), 3);
    assert!(rules.iter().any(|rule| rule.name == "custom:keep-me"));
    assert!(guard::session_guard::RulePack::Thrash.installed(&rules));
    assert!(!guard::session_guard::RulePack::Verification.installed(&rules));

    wide.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&wide).contains("Guardrails  1/3 packs · enforcing (G)"));
    Ok(())
}

// Integration: Verify implementation review replays a generated CEL guardrail against local history and applies it safely via Ctrl+L.
#[test]
fn implementation_review_replays_and_applies_guardrail_rule()
-> Result<(), Box<dyn std::error::Error>> {
    let home = engine::test_home()?;
    std::fs::create_dir_all(home.path().join(".claude/projects/demo"))?;
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/claude.jsonl"
        ),
        home.path().join(".claude/projects/demo/session.jsonl"),
    )?;
    let existing = guard::session_guard::LocalRule {
        name: "custom:preserve-me".into(),
        action: guard::session_guard::PackAction::Block,
        message: "Do not clobber".into(),
        expression: "e.tool_name == 'Forbidden'".into(),
    };
    guard::session_guard::install_rule(home.path(), &Scope::User, &existing)?;

    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().to_owned();
    if let ScanState::Ready(analysis) = &mut app.scan {
        analysis
            .recommendations
            .push(engine::analysis::Recommendation {
                id: "claude-unchanged-retries".into(),
                title: "Inspect the failure before repeating unchanged inputs".into(),
                agent: "Claude Code".into(),
                count: 3,
                sessions: 1,
                evidence: vec![engine::analysis::Evidence {
                    session: "s1".into(),
                    date: "2026-01-03".into(),
                    count: 3,
                }],
                action: "After two identical failures, inspect the first error before retrying."
                    .into(),
                state: engine::analysis::State::Open,
            });
    }
    let ScanState::Ready(analysis) = &app.scan else {
        return Err("missing scan".into());
    };
    app.implementation = Some(implementation::Session::direct(
        vec![0],
        implementation::Operation::Recommended,
        analysis,
        &app.configuration,
    ));

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        app.poll()?;
        if app
            .implementation
            .as_ref()
            .is_some_and(implementation::Session::guardrail_ready)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        app.implementation
            .as_ref()
            .is_some_and(implementation::Session::guardrail_ready),
        "replay should finish within timeout"
    );

    let mut terminal = Terminal::new(TestBackend::new(100, 26))?;
    terminal.draw(|frame| app.draw(frame))?;
    let before = screen_text(&terminal);
    assert!(before.contains("Guardrail rule (replay-verified)"));
    assert!(before.contains("gentrail:fix-break-identical-retries"));
    assert!(before.contains("This rule would have caught 1/"));
    assert!(before.contains("across 1 session."));
    assert!(before.contains("^L Add rule"));

    // One-step apply writes the rule atomically without clobbering existing rules.
    app.event(Event::Key(KeyEvent::new(
        KeyCode::Char('l'),
        KeyModifiers::CONTROL,
    )));
    terminal.draw(|frame| app.draw(frame))?;
    let after = screen_text(&terminal);
    assert!(after.contains("Added gentrail:fix-break-identical-retries"));

    let (_, rules) = guard::session_guard::list_rules(home.path(), &Scope::User)?;
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().any(|rule| rule.name == "custom:preserve-me"));
    assert!(
        rules
            .iter()
            .any(|rule| rule.name == "gentrail:fix-break-identical-retries")
    );
    Ok(())
}

fn named_problems() -> Vec<engine::findings::Problem> {
    use engine::findings::{ModelCalls, Problem, PurposeSpend, SessionRow, ToolDenials};
    use engine::report::{CallOutcomes, SupportingUsage};
    vec![
        Problem::FailingModel {
            model: "made-up-large".into(),
            agents: vec![ModelCalls {
                agent: Source::Omp,
                calls: 120,
                failed: 36,
            }],
            others: Some(CallOutcomes {
                calls: 480,
                failed: 12,
            }),
        },
        Problem::BackgroundSpend {
            purpose: "composer-prediction".into(),
            agents: vec![PurposeSpend {
                agent: Source::Omp,
                usage: SupportingUsage {
                    requests: 640,
                    tokens: 2_000_000,
                    cost_micros: 6_250_000,
                    unpriced_tokens: 0,
                },
            }],
        },
        Problem::ApprovalDeadEnd {
            tool: "made_up_eval".into(),
            agents: vec![ToolDenials {
                agent: Source::Omp,
                requests: 14,
                denied: 14,
            }],
        },
        Problem::SessionCosts {
            priced: 20,
            unknown: 1,
            total_micros: 52_000_000,
            top_sessions: 2,
            top_micros: 40_000_000,
            sessions: [(25_000_000, "made-up-shop"), (15_000_000, "made-up-api")]
                .map(|(cost_micros, project)| SessionRow {
                    agent: Source::Pi,
                    project: project.into(),
                    date: chrono::NaiveDate::from_ymd_opt(2026, 1, 20),
                    cost_micros,
                })
                .into(),
        },
    ]
}

fn app_with_problems() -> App {
    let mut app = app(Theme::Dark);
    if let ScanState::Ready(analysis) = &mut app.scan {
        analysis.report.problems = named_problems();
    }
    app
}

#[test]
fn named_problems_have_their_own_page() -> Result<(), Box<dyn std::error::Error>> {
    for (name, width, height) in [("narrow", 90, 40), ("wide", 150, 40)] {
        let mut app = app_with_problems();
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|frame| app.draw(frame))?;
        assert!(screen_text(&terminal).contains("5 Problems (4)"));
        press(&mut app, KeyCode::Char('5'));
        terminal.draw(|frame| app.draw(frame))?;
        insta::assert_snapshot!(format!("problems_{name}"), screen_text(&terminal));
    }
    Ok(())
}

#[test]
fn work_that_was_done_again_is_on_the_problems_page() -> Result<(), Box<dyn std::error::Error>> {
    use engine::findings::Problem;
    use engine::repeats::{AgentRepeats, What};
    let row = |agent, characters, cost_micros| AgentRepeats {
        agent,
        times: 4,
        sessions: 3,
        characters,
        cost_micros,
    };
    let repeated = |what, name: &str, project: &str, agents| Problem::Repeated {
        what,
        name: name.into(),
        project: project.into(),
        agents,
    };
    let mut app = app(Theme::Dark);
    if let ScanState::Ready(analysis) = &mut app.scan {
        analysis.report.problems = vec![
            repeated(
                What::Delegation,
                "made-up-reviewer",
                "",
                vec![
                    row(Source::Claude, 0, None),
                    row(Source::Omp, 0, Some(480_000)),
                ],
            ),
            repeated(
                What::Read,
                "schema.sql",
                "made-up-shop",
                vec![row(Source::Codex, 210_000, None)],
            ),
            repeated(
                What::Search,
                "",
                "made-up-shop",
                vec![row(Source::Pi, 96_000, None)],
            ),
            repeated(
                What::TakenBack,
                "billing.rs",
                "made-up-shop",
                vec![row(Source::Agy, 0, None)],
            ),
        ];
    }
    app.view = View::Problems;
    for (name, width) in [("narrow", 90), ("wide", 150)] {
        let mut terminal = Terminal::new(TestBackend::new(width, 48))?;
        terminal.draw(|frame| app.draw(frame))?;
        insta::assert_snapshot!(format!("problems_repeated_{name}"), screen_text(&terminal));
    }
    Ok(())
}

// Integration: Render a problem-free scan and verify the Problems tab stays hidden and unreachable.
#[test]
fn a_scan_without_problems_has_no_problems_page() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    let mut terminal = Terminal::new(TestBackend::new(150, 40))?;
    terminal.draw(|frame| app.draw(frame))?;
    assert!(!screen_text(&terminal).contains("Problems"));
    press(&mut app, KeyCode::Char('5'));
    assert!(app.view == View::ScanDetails);
    Ok(())
}

// Integration: Navigate to the Problems view on a 90x13 terminal and scroll to the footer step.
#[test]
fn a_short_screen_reaches_the_problems_by_tabs() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app_with_problems();
    let mut terminal = Terminal::new(TestBackend::new(90, 13))?;
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("Scan details   Problems"));
    press(&mut app, KeyCode::Right);
    assert!(app.view == View::Problems);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("A model fails often: made-up-large"));
    // The page scrolls to its end.
    press(&mut app, KeyCode::End);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("Step: Open these sessions"));
    Ok(())
}

/// Made-up omp history with one failing model, `failed` of 10 calls on each day.
fn failing_days(
    home: &std::path::Path,
    days: std::ops::Range<i64>,
    failed: usize,
) -> std::io::Result<()> {
    let folder = home.join(".omp/agent/sessions/work");
    std::fs::create_dir_all(&folder)?;
    for day in days {
        let time = change_day() + chrono::Duration::days(day) + chrono::Duration::hours(12);
        let mut text = serde_json::json!({"type":"session","id":format!("day{day}"),
            "cwd":"/work/api","timestamp":time})
        .to_string();
        for call in 0..10 {
            let (usage, stop) = if call < failed {
                (serde_json::json!({}), "error")
            } else {
                (
                    serde_json::json!({"input":100,"output":10,"cost":{"total":0.01}}),
                    "stop",
                )
            };
            let record = serde_json::json!({"type":"message","id":format!("day{day}-{call}"),
                "timestamp":time,"message":{"role":"assistant","model":"made-up-large",
                "content":[],"usage":usage,"stopReason":stop}});
            text.push_str(&format!("\n{record}"));
        }
        std::fs::write(folder.join(format!("day{day}.jsonl")), text + "\n")?;
    }
    Ok(())
}

fn change_day() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::UNIX_EPOCH + chrono::Duration::days(20_485)
}

fn problems_page(home: &std::path::Path, day: i64) -> Result<App, String> {
    let mut app = app(Theme::Dark);
    app.configuration.home = home.to_owned();
    let end = change_day() + chrono::Duration::days(day);
    let analysis = engine::scan::analyze(home, end, &app.configuration.scope)?;
    app.scan = ScanState::Ready(Box::new(analysis));
    app.view = View::Problems;
    Ok(app)
}

// Integration: The keys on the page change what later scans compare.
#[test]
fn a_person_says_what_they_did_about_a_problem() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let home = home.path();
    failing_days(home, -20..0, 4)?;
    let mut app = problems_page(home, 0)?;
    let mut terminal = Terminal::new(TestBackend::new(90, 24))?;
    let mut show = |app: &mut App| -> Result<String, std::io::Error> {
        terminal.draw(|frame| app.draw(frame))?;
        Ok(screen_text(&terminal))
    };
    assert!(show(&mut app)?.contains("i I did this"));
    press(&mut app, KeyCode::Char('u'));
    assert!(show(&mut app)?.contains("i I did this"));
    press(&mut app, KeyCode::Char('i'));
    let screen = show(&mut app)?;
    assert!(
        screen.contains("Collecting: no scan since the change"),
        "{screen}"
    );
    assert!(screen.contains("u I changed it back"));
    // One press asks, and another key keeps the change.
    press(&mut app, KeyCode::Char('u'));
    assert!(show(&mut app)?.contains("u Press again if you changed it back."));
    press(&mut app, KeyCode::Char('k'));
    assert!(show(&mut app)?.contains("u I changed it back"));
    press(&mut app, KeyCode::Char('u'));
    press(&mut app, KeyCode::Char('u'));
    assert!(!show(&mut app)?.contains("You did this"));

    let (user, start) = (app.configuration.scope.clone(), change_day());
    let ScanState::Ready(analysis) = &app.scan else {
        unreachable!("ready fixture")
    };
    let problem = analysis.report.problems[0].clone();
    engine::problem_changes::mark(home, &user, &problem, start, start)?;
    failing_days(home, 0..30, 0)?;
    for (name, day) in [("collecting", 3), ("early", 12), ("ready", 30)] {
        let mut app = problems_page(home, day)?;
        insta::assert_snapshot!(format!("problems_{name}"), show(&mut app)?);
        if name == "ready" {
            // Nothing else is on the page once it is changed back.
            press(&mut app, KeyCode::Char('u'));
            press(&mut app, KeyCode::Char('u'));
            assert!(app.view == View::ScanDetails);
        }
    }
    Ok(())
}

/// Adds an edit and a passing test to each session of [`failing_days`], with
/// this many minutes between them. `retries` adds one call that fails three times.
fn tested_days(
    home: &std::path::Path,
    days: std::ops::Range<i64>,
    failed: usize,
    minutes: i64,
    retries: bool,
) -> std::io::Result<()> {
    failing_days(home, days.clone(), failed)?;
    for day in days {
        let start = change_day() + chrono::Duration::days(day) + chrono::Duration::hours(12);
        let commands = if retries { 3 } else { 0 };
        let calls = std::iter::once(("edit", serde_json::json!({"path":"src/a.rs"}), false))
            .chain((0..commands).map(|_| ("bash", serde_json::json!({"command":"make it"}), true)))
            .chain([("bash", serde_json::json!({"command":"cargo test"}), false)]);
        let mut text = String::new();
        for (index, (tool, arguments, error)) in calls.enumerate() {
            let id = format!("day{day}-tool{index}");
            let time = start + chrono::Duration::minutes(minutes);
            let call = serde_json::json!({"type":"message","id":format!("{id}-call"),
                "timestamp":time,"message":{"role":"assistant","model":"made-up-large",
                "stopReason":"toolUse","usage":{"input":1,"output":1,"cost":{"total":0.2}},
                "content":[{"type":"toolCall","id":id,"name":tool,"arguments":arguments}]}});
            let result = serde_json::json!({"type":"message","id":format!("{id}-result"),
                "timestamp":time,"message":{"role":"toolResult","toolCallId":id,
                "isError":error,"content":[{"type":"text","text":"done"}]}});
            text.push_str(&format!("{call}\n{result}\n"));
        }
        let path = home.join(format!(".omp/agent/sessions/work/day{day}.jsonl"));
        let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
        std::io::Write::write_all(&mut file, text.as_bytes())?;
    }
    Ok(())
}

// Integration: The side check below a named problem and a tracked suggestion.
#[test]
fn the_side_check_shows_below_a_result() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let home = home.path();
    tested_days(home, -24..0, 4, 12, true)?;
    let app = problems_page(home, 0)?;
    let ScanState::Ready(analysis) = &app.scan else {
        unreachable!("ready fixture")
    };
    let (scope, start) = (&app.configuration.scope, change_day());
    engine::problem_changes::mark(home, scope, &analysis.report.problems[0], start, start)?;
    let retries = analysis
        .recommendations
        .iter()
        .find(|item| item.id == "omp-unchanged-retries")
        .ok_or("no suggestion for the repeated call")?;
    engine::impact::track_at(home, scope, retries, start, start)?;
    tested_days(home, 0..30, 1, 7, false)?;
    for (state, day) in [("early", 22), ("ready", 30)] {
        for width in [90, 150] {
            let mut app = problems_page(home, day)?;
            let mut terminal = Terminal::new(TestBackend::new(width, 40))?;
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_snapshot!(
                format!("side_problem_{state}_{width}"),
                screen_text(&terminal)
            );
            app.view = View::Progress;
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_snapshot!(
                format!("side_progress_{state}_{width}"),
                screen_text(&terminal)
            );
            press(&mut app, KeyCode::Enter);
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_snapshot!(
                format!("side_suggestion_{state}_{width}"),
                screen_text(&terminal)
            );
        }
    }
    Ok(())
}

#[test]
fn the_selection_moves_to_the_next_problem() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app_with_problems();
    app.view = View::Problems;
    let mut terminal = Terminal::new(TestBackend::new(90, 14))?;
    for _ in 0..3 {
        press(&mut app, KeyCode::Down);
        terminal.draw(|frame| app.draw(frame))?;
    }
    insta::assert_snapshot!("problems_last_selected", screen_text(&terminal));
    Ok(())
}
