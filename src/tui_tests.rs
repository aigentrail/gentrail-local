use super::*;
use crate::report::{Counts, Coverage, Report, Source};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

pub(super) fn report() -> Report {
    let end = DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
        .unwrap_or_else(|error| panic!("fixture date: {error}"))
        .with_timezone(&Utc);
    Report {
        schema_version: 1,
        diagnostics: crate::fix::Diagnostics::default(),
        window_start: end - chrono::Duration::days(30),
        window_end_exclusive: end,
        claude: Counts {
            frustration: crate::frustration::FrustrationSignals {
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
        },
        codex: Counts {
            frustration: crate::frustration::FrustrationSignals {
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
            files: 8,
            missing_roots: 1,
            unreadable_entries: 2,
            unsupported_files: 3,
            invalid_records: 4,
            undated_records: 5,
            unsupported_records: 6,
            unmatched_tool_results: 7,
            unknown_tool_outcomes: 8,
            unresolved_tool_calls: 9,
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

#[test]
fn themes_detect_background_hints_and_explicit_overrides_win() {
    for hint in [
        None,
        Some(""),
        Some("garbage"),
        Some("15;0"),
        Some("0;8"),
        Some("15;232"),
        Some("15;256"),
        Some("0;15\u{1b}"),
    ] {
        assert_eq!(Theme::Auto.resolve(hint).text, Palette::DARK.text);
        assert_eq!(Theme::Light.resolve(hint).text, Palette::LIGHT.text);
    }
    for hint in ["0;7", "0;15", "0;default;15", "0;231", "0;255"] {
        assert_eq!(Theme::Auto.resolve(Some(hint)).text, Palette::LIGHT.text);
        assert_eq!(Theme::Dark.resolve(Some(hint)).text, Palette::DARK.text);
    }
    assert!(terminal_background(&"0;".repeat(40)).is_none());
}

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
fn scan_later_remembers_choices_without_starting_a_scan() -> Result<(), Box<dyn std::error::Error>>
{
    let home = tempfile::tempdir()?;
    let mut app = App::new(Configuration {
        home: home.path().into(),
        ..app(Theme::Dark).configuration
    });
    app.onboarding();
    let sessions = home.path().join(".config/pi/sessions/project");
    std::fs::create_dir_all(&sessions)?;
    std::fs::write(sessions.join("current.jsonl"), b"{}")?;
    let older = home.path().join(".claude/projects");
    std::fs::create_dir_all(&older)?;
    std::fs::File::create(older.join("old.jsonl"))?
        .set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(10))?;
    std::fs::write(older.join("auth.jsonl"), b"{}")?;
    app.setup = Some(onboarding::Setup::new(
        vec![fix::Agent::Claude, fix::Agent::Pi],
        Vec::new(),
    ));
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    for code in [
        KeyCode::Enter,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Esc,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Enter,
        KeyCode::End,
        KeyCode::Enter,
    ] {
        terminal.draw(|frame| app.draw(frame))?;
        assert_eq!(press(&mut app, code), Action::Continue);
    }
    assert!(app.setup.is_none() && matches!(app.scan, ScanState::Idle));
    let history = crate::history::History::open(home.path())?;
    let profile = onboarding::Profile::load(&history)?.ok_or("missing setup")?;
    drop(history);
    assert_eq!(profile.agent, None);
    assert_eq!(profile.goals, &crate::preferences::GOALS[..3]);
    assert_eq!(profile.work, [crate::preferences::Work::Development]);
    let mut returning = App::new(app.configuration);
    returning.onboarding();
    assert!(returning.setup.is_none() && matches!(returning.scan, ScanState::Idle));
    assert_eq!(returning.preferred, profile.agent);
    Ok(())
}

#[test]
fn launcher_stays_idle_until_an_explicit_scan() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let mut app = App::new(app(Theme::Dark).configuration);
    app.configuration.home = home.path().to_owned();
    app.onboarding();
    assert!(app.setup.is_some());
    app.setup = Some(onboarding::Setup::new(
        vec![
            fix::Agent::Claude,
            fix::Agent::Pi,
            fix::Agent::Codex,
            fix::Agent::Omp,
        ],
        Vec::new(),
    ));
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("first_run_work", terminal.backend().buffer());
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("first_run_priorities", terminal.backend().buffer());
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("first_run_reviewer", terminal.backend().buffer());
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Esc);
    assert_eq!(press(&mut app, KeyCode::Esc), Action::Continue);
    assert!(matches!(app.scan, ScanState::Idle));
    let mut app = App::new(app.configuration);
    app.onboarding();
    assert!(app.setup.is_none() && matches!(app.scan, ScanState::Idle));
    assert_eq!(press(&mut app, KeyCode::Char('s')), Action::Continue);
    assert!(app.settings.is_some());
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
    assert!(text.contains("Open scan"));
    assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
    assert_eq!(press(&mut app, KeyCode::BackTab), Action::Continue);
    press(&mut app, KeyCode::Enter);
    assert!(app.settings.is_some());
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.home_selected, 0);
    assert_eq!(app.view, View::Home);
    assert!(text.contains("Enter Select"));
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
    assert!(app.commands.is_none());
    assert!(!text.contains("Scope:"));
    assert!(!text.contains("Mode:"));
    // Settings follows the other launcher actions.
    for _ in 0..20 {
        press(&mut app, KeyCode::Down);
    }
    assert_eq!(app.home_selected, HOME_CONTROLS.len() - 1);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
    assert!(app.settings.is_some());
    press(&mut app, KeyCode::Esc);
    for _ in 0..20 {
        press(&mut app, KeyCode::Up);
    }
    assert_eq!(app.home_selected, 0);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
    assert!(matches!(app.scan, ScanState::Idle));
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Rescan);
    assert_eq!(app.view, View::Recommendations);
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
            let history = crate::history::History::open(home.path())?;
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
        let (_, reviewer_row) = text_position(&terminal, "Local analysis + pi");
        assert!(reviewer_row >= app.targets.body.y);
        insta::assert_debug_snapshot!(
            format!("home_settings_70_{height}"),
            terminal.backend().buffer()
        );
        press(&mut app, KeyCode::Enter);
        assert!(app.settings.is_some());
        press(&mut app, KeyCode::Esc);
        terminal.draw(|frame| app.draw(frame))?;
        let (column, row) = text_position(&terminal, "› Settings");
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            column,
            row,
        );
        assert!(app.settings.is_some());
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.home_selected, 0);
        for &(view, _) in app.scan_tabs() {
            app.view = view;
            terminal.draw(|frame| app.draw(frame))?;
            assert!(!screen_text(&terminal).contains("Reviewer:"));
            press(&mut app, KeyCode::Char('s'));
            assert!(app.settings.is_some());
            press(&mut app, KeyCode::Esc);
        }
    }
    Ok(())
}

#[test]
fn settings_persistence_and_feedback() -> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let load = || -> Result<Option<onboarding::Profile>, String> {
        let history = crate::history::History::open(home.path())?;
        onboarding::Profile::load(&history)
    };
    let mut profile = load()?.unwrap_or_default();
    profile.agent = Some(fix::Agent::Pi);
    profile.goals = vec![crate::analysis::Goal::Safety];
    profile.save(home.path())?;
    let mut app = app(Theme::Dark);
    app.configuration.home = home.path().to_owned();
    app.preferred = profile.agent;
    app.view = View::Home;
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    press(&mut app, KeyCode::Char('5'));
    assert!(app.setup.is_none() && app.settings.is_some());
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Down);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Home);
    press(&mut app, KeyCode::Char(' '));
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Esc);
    assert!(app.settings.is_none());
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
    assert!(app.settings.is_none());
    let saved = load()?.ok_or("settings not saved")?;
    assert!(saved.goals.contains(&crate::analysis::Goal::Corrections));
    assert!(saved.goals.contains(&crate::analysis::Goal::Safety));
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
    assert!(app.settings.is_some());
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
        reading.send(crate::report::Source::Pi)?;
        app.poll()?;
        terminal.draw(|frame| app.draw_at(frame, start + Duration::from_millis(2100)))?;
        insta::assert_debug_snapshot!(format!("loading_{suffix}"), terminal.backend().buffer());
        press(&mut app, KeyCode::Esc);
        terminal.draw(|frame| app.draw_at(frame, start + Duration::from_millis(2200)))?;
        let home = screen_text(&terminal);
        assert!(home.contains("gentrail") && home.contains("⠹ Scanning pi  2s"));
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

#[test]
fn frustration_observations_are_visible_in_both_themes_and_sizes()
-> Result<(), Box<dyn std::error::Error>> {
    for (theme, suffix) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        for width in [70, 80, 250] {
            let mut app = app(theme);
            let mut terminal = Terminal::new(TestBackend::new(width, 46))?;
            terminal.draw(|frame| app.draw(frame))?;
            let text = screen_text(&terminal);
            for label in [
                "Session friction",
                "Corrections",
                "Repeats",
                "Aborts",
                "Fail streaks",
            ] {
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
    report.report.coverage.bounded = Some(crate::report::ScanBounds {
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
                    .all(|cell| cell.bg == Color::Reset)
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
        let (x, y) = text_position(&terminal, "gentrail");
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        terminal.draw(|frame| app.draw(frame))?;
        let (x, y) = text_position(&terminal, "View suggestions");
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
        let (x, y) = text_position(&terminal, "View suggestions");
        assert_eq!(
            mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y),
            Action::Continue
        );
        app.event(Event::Resize(20, 4));
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        assert_eq!(app.view, View::Recommendations);
        let mut small = Terminal::new(TestBackend::new(20, 4))?;
        small.draw(|frame| app.draw(frame))?;
        assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
    }
    Ok(())
}

#[test]
fn setup_blocks_all_listed_agents_without_review_and_rolls_back_failed_saves()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::hooks::{Action as HookAction, Agent, State};
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let home = temp.path();
    let mut app = App::new(Configuration {
        home: home.to_owned(),
        ..app(Theme::Dark).configuration
    });
    app.onboarding();
    app.setup = Some(onboarding::Setup::new(Vec::new(), Agent::ALL.to_vec()));
    for key in [
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Enter,
        KeyCode::Down,
    ] {
        assert_eq!(press(&mut app, key), Action::Continue);
    }
    let status = |agent| crate::guard::configure(agent, HookAction::Status, Some(home));
    assert!(
        crate::guard::enable_missing(
            &Agent::ALL.map(|a| (a, crate::protection::Mode::Block)),
            Some(home),
            || Err("settings failed".into())
        )
        .is_err()
    );
    for agent in Agent::ALL {
        assert!(status(agent)? == State::Absent);
    }
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Rescan);
    for agent in Agent::ALL {
        assert!(status(agent)? == State::Configured);
    }
    assert!(app.preferred.is_none());
    let history = crate::history::History::open(home)?;
    assert!(
        onboarding::Profile::load(&history)?
            .ok_or("missing setup")?
            .agent
            .is_none()
    );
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
        "1. Scope: user",
        "2. Mode: Record only",
        "Claude Code",
        "Codex",
        "pi",
        "Not installed",
        "3. Apply rule hooks…",
        "4. Remove rule hooks…",
        "5. Claude Code protection (user): Off…",
        "6. Codex protection (user): Off…",
    ] {
        assert!(text.contains(label), "{label}");
    }
    insta::assert_debug_snapshot!("hooks_compact", terminal.backend().buffer());
    let (x, y) = text_position(&terminal, "2. Mode:");
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("2. Mode: Enforce"));
    let (x, y) = text_position(&terminal, "1. Scope:");
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    assert!(matches!(app.scan, ScanState::Idle));
    assert_eq!(app.configuration.scope, scope);
    assert_eq!(std::fs::read_dir(home.path())?.count(), 0);
    press(&mut app, KeyCode::Esc);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(!screen_text(&terminal).contains("Scope:"));
    // Confirmed writes only touch the disposable user root. The table reflects installed mode.
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Char('2'));
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    let text = screen_text(&terminal);
    assert!(text.contains("Installed"));
    assert!(text.contains("Enforce"));
    insta::assert_debug_snapshot!("hooks_installed", terminal.backend().buffer());
    press(&mut app, KeyCode::Char('4'));
    press(&mut app, KeyCode::Enter);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(!screen_text(&terminal).contains("Installed"));
    assert!(screen_text(&terminal).contains("Not installed"));

    Ok(())
}

#[test]
fn navigation_and_scan_workers_remain_bounded() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    for expected in [
        View::Recommendations,
        View::ScanDetails,
        View::Recommendations,
    ] {
        let before = app.view;
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| app.draw(frame))?;
        let stops = app.targets.focus.clone();
        assert!(!stops.is_empty());
        for &(focus, area) in &stops {
            press(&mut app, KeyCode::Tab);
            terminal.draw(|frame| app.draw(frame))?;
            assert_eq!(app.focus, Some(focus));
            assert!(
                terminal.backend().buffer()[(area.x, area.y)]
                    .modifier
                    .contains(Modifier::REVERSED)
            );
            assert_eq!(app.view, before);
        }
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.focus, Some(stops[0].0));
        for &(focus, _) in stops.iter().rev() {
            app.event(Event::Key(KeyEvent::new(KeyCode::Tab, KeyModifiers::SHIFT)));
            assert_eq!(app.focus, Some(focus));
            assert_eq!(app.view, before);
        }
        press(&mut app, KeyCode::Right);
        assert_eq!(app.view, expected);
        press(&mut app, KeyCode::Left);
        assert_eq!(app.view, before);
        press(&mut app, KeyCode::Right);
        assert_eq!(app.view, expected);
    }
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
    app.refresh();
    app.configuration.scope = Scope::Dir("/synthetic/changed".into());
    assert_eq!(press(&mut app, KeyCode::Char('r')), Action::Rescan);
    app.refresh();
    sender.send(Ok(report().into()))?;
    app.poll()?;
    assert!(
        matches!(&app.scan, ScanState::Loading(_, scope, _) if scope == &app.configuration.scope)
    );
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
    press(&mut app, KeyCode::Char('3'));
    let home = std::mem::replace(&mut app.configuration.home, "/synthetic/home".into());
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("hooks_confirmation", terminal.backend().buffer());
    app.configuration.home = home;
    press(&mut app, KeyCode::Esc);
    assert_eq!(std::fs::read_dir(directory.path())?.count(), 0);
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Char('1'));
    let statuses = crate::hooks::run(
        crate::hooks::Action::Status,
        crate::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.state == crate::hooks::State::Configured
                && status.mode == Some(Mode::Observe))
    );
    // Toggle alone does not modify installed settings.
    press(&mut app, KeyCode::Char('2'));
    let statuses = crate::hooks::run(
        crate::hooks::Action::Status,
        crate::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.mode == Some(Mode::Observe))
    );
    press(&mut app, KeyCode::Char('3'));
    press(&mut app, KeyCode::Char('1'));
    let statuses = crate::hooks::run(
        crate::hooks::Action::Status,
        crate::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.mode == Some(Mode::Enforce))
    );
    press(&mut app, KeyCode::Char('4'));
    press(&mut app, KeyCode::Char('1'));
    let statuses = crate::hooks::run(
        crate::hooks::Action::Status,
        crate::hooks::Selection::All,
        &Scope::User,
        Mode::Observe,
        Some(directory.path()),
    )?;
    assert!(
        statuses
            .iter()
            .all(|status| status.state == crate::hooks::State::Absent)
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
    assert!(app.screen.is_some());
    press(&mut app, KeyCode::Esc);
    assert!(app.screen.is_none());
    Ok(())
}

#[test]
fn action_screens_keep_mouse_keyboard_and_compact_scroll_in_agreement()
-> Result<(), Box<dyn std::error::Error>> {
    for theme in [Theme::Dark, Theme::Light] {
        for (width, height) in [(70, 10), (100, 24)] {
            for (number, title) in [
                ('2', "Agent hooks"),
                ('3', "Check or redact PII"),
                ('4', "Connect and update"),
            ] {
                let mut app = App::new(app(theme).configuration);
                let mut terminal = Terminal::new(TestBackend::new(width, height))?;
                press(&mut app, KeyCode::Char('?'));
                terminal.draw(|frame| app.draw(frame))?;
                press(&mut app, KeyCode::Char(number));
                terminal.draw(|frame| app.draw(frame))?;
                assert_eq!(screen_text(&terminal).matches(title).count(), 1);
                assert!(
                    terminal
                        .backend()
                        .buffer()
                        .content
                        .iter()
                        .all(|cell| cell.bg == Color::Reset)
                );
                press(&mut app, KeyCode::BackTab);
                terminal.draw(|frame| app.draw(frame))?;
                let back = text_position(&terminal, "Back to Home");
                assert_eq!(back.1 + 1, text_position(&terminal, "↑↓ Move").1);
                press(&mut app, KeyCode::Tab);
                terminal.draw(|frame| app.draw(frame))?;
                let (x, y) = text_position(&terminal, "1. ");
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
                assert!(app.screen.is_none());
                assert!(matches!(app.scan, ScanState::Idle));
            }
        }
    }
    Ok(())
}

#[test]
fn scan_details_review_shortcut_returns_to_the_report() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    press(&mut app, KeyCode::Enter);
    assert!(app.screen.is_none());
    press(&mut app, KeyCode::Char('g'));
    assert!(app.screen.is_some());
    press(&mut app, KeyCode::Esc);
    assert_eq!(app.view, View::ScanDetails);
    assert!(app.screen.is_none());
    Ok(())
}

#[test]
fn home_and_scan_align_with_the_prompt() -> Result<(), Box<dyn std::error::Error>> {
    for (width, height) in [(70, 10), (100, 24), (250, 70)] {
        let mut app = app(Theme::Dark);
        app.view = View::Home;
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|frame| app.draw(frame))?;
        let (x, y) = text_position(&terminal, "View suggestions");
        assert_eq!(x, app.targets.body.x + 2);
        assert_eq!(app.targets.body.x, 1);
        assert!(app.targets.tabs.iter().all(|area| area.is_empty()));
        let cell = &terminal.backend().buffer()[(x + 4, y)];
        assert!(cell.modifier.contains(Modifier::BOLD));
        assert!(!screen_text(&terminal).contains("Suggestions   Scan details"));
        assert!(!screen_text(&terminal).contains("Find or mask"));
        press(&mut app, KeyCode::Char('1'));
        terminal.draw(|frame| app.draw(frame))?;
        let x = app.targets.body.x;
        assert_eq!(x, 1);
        assert_eq!(app.targets.body.width, (width - 2).min(82));
        assert_eq!(text_position(&terminal, "gentrail").0, x);
        assert_eq!(app.scan_tabs().len(), 2);
        assert!(app.targets.tabs[2].is_empty());
        let overview = app.targets.tabs[0];
        assert_eq!(x, overview.x);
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
        terminal.draw(|frame| app.draw(frame))?;
        assert_eq!(app.view, View::ScanDetails);
        terminal.draw(|frame| app.draw(frame))?;
        assert_eq!(app.targets.body.x, x);
    }
    Ok(())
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
    let page = app.details.height;
    let last = app.details.max_offset;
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
    for key in ['1', '2', '3'] {
        press(&mut app, KeyCode::Char(key));
        terminal.draw(|frame| app.draw(frame)).unwrap();
        assert_eq!(app.targets.tabs, tabs);
        assert_eq!(footer(&terminal), shared);
    }
    assert_eq!(app.details.offset, last);
    press(&mut app, KeyCode::Home);
    assert_eq!(app.details.offset, 0);
}

#[test]
fn scan_navigation_uses_only_visible_tabs() -> Result<(), Box<dyn std::error::Error>> {
    for (width, height) in [(70, 10), (100, 24)] {
        let mut app = app(Theme::Dark);
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        let views = [View::Recommendations, View::ScanDetails];
        for (index, view) in views.into_iter().enumerate() {
            press(&mut app, KeyCode::Char(char::from(b'1' + index as u8)));
            assert_eq!(app.view, view);
            terminal.draw(|frame| app.draw(frame))?;
            let target = app.targets.tabs[(index + 1) % views.len()];
            mouse(
                &mut app,
                MouseEventKind::Down(MouseButton::Left),
                target.x,
                target.y,
            );
            assert_eq!(app.view, views[(index + 1) % views.len()]);
            press(&mut app, KeyCode::Left);
            assert_eq!(app.view, view);
            press(&mut app, KeyCode::Right);
            assert_eq!(app.view, views[(index + 1) % views.len()]);
        }
        press(&mut app, KeyCode::Char('2'));
        terminal.draw(|frame| app.draw(frame))?;
        let target = app.targets.tabs[0];
        app.event(Event::Resize(width, height));
        mouse(
            &mut app,
            MouseEventKind::Down(MouseButton::Left),
            target.x,
            target.y,
        );
        assert_eq!(
            app.view,
            View::ScanDetails,
            "resize must discard stale tab targets"
        );
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.view, View::Home);
    }
    Ok(())
}

fn progress_app(home: &std::path::Path, theme: Theme) -> Result<App, String> {
    use crate::analysis::{Recommendation, State};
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
            crate::impact::Sample {
                source: Source::Codex,
                matched_sessions: Some(std::collections::BTreeMap::from([(
                    "codex-missing-command".into(),
                    codex as u32,
                )])),
                sessions: 10,
                matches: std::collections::BTreeMap::from([(
                    "codex-missing-command".into(),
                    codex,
                )]),
            },
            crate::impact::Sample {
                source: Source::Pi,
                matched_sessions: Some(std::collections::BTreeMap::from([(
                    "pi-corrections-context".into(),
                    pi as u32,
                )])),
                sessions: 10,
                matches: std::collections::BTreeMap::from([("pi-corrections-context".into(), pi)]),
            },
        ]
    };
    crate::impact::record(
        &mut crate::history::History::open(home)?,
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
        crate::impact::track_at(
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
    let mut history = crate::history::History::open(home)?;
    window.window_start += duration;
    window.window_end_exclusive += duration;
    crate::impact::record(
        &mut history,
        &app.configuration.scope,
        &window,
        &samples(0, 2),
        Default::default(),
        true,
    )?;
    analysis.ranking.applied = crate::impact::applied(&history, &app.configuration.scope)?;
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
        crate::impact::untrack(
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
