use super::*;
use crate::report::{Counts, Coverage};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn report() -> Report {
    let end = DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
        .unwrap_or_else(|error| panic!("fixture date: {error}"))
        .with_timezone(&Utc);
    Report {
        schema_version: 1,
        window_start: end - chrono::Duration::days(30),
        window_end_exclusive: end,
        claude: Counts {
            tasks: 11,
            tool_calls: 20,
            failed_tool_calls: 3,
            retry_loops: 1,
            potentially_risky_actions: 2,
            potential_pii_outputs: 4,
        },
        codex: Counts {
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
        scope: Scope::User,
        mode: Mode::Observe,
        theme,
        end: Some(report().window_end_exclusive),
    });
    app.scan = ScanState::Ready(Box::new(report()));
    app.view = View::Overview;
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
fn launcher_stays_idle_until_an_explicit_scan() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = App::new(app(Theme::Dark).configuration);
    let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
    for key in [KeyCode::Char('m'), KeyCode::Char('d'), KeyCode::Char('u')] {
        assert_eq!(press(&mut app, key), Action::Continue);
        terminal.draw(|frame| app.draw(frame))?;
        app.poll()?;
        assert!(matches!(app.scan, ScanState::Idle));
        assert_eq!(app.view, View::Home);
    }
    let text = screen_text(&terminal);
    assert!(text.contains("[1 Scan local sessions]"));
    assert!(!text.contains('╭'), "startup must not render empty panels");
    for name in ["Agent hooks", "PII", "Connect", "Update"] {
        assert!(text.contains(name));
    }
    assert!(!text.contains("Scope:"));
    assert!(!text.contains("Mode:"));
    // Home contains only the four launcher actions.
    for _ in 0..20 {
        press(&mut app, KeyCode::Down);
    }
    assert_eq!(app.home_selected, HOME_CONTROLS.len() - 1);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Continue);
    assert!(app.screen.is_some());
    press(&mut app, KeyCode::Esc);
    for _ in 0..20 {
        press(&mut app, KeyCode::Up);
    }
    assert_eq!(app.home_selected, 0);
    assert_eq!(press(&mut app, KeyCode::Enter), Action::Rescan);
    assert_eq!(app.view, View::Overview);
    Ok(())
}

#[test]
fn views_and_states_render_with_semantic_color_and_default_backgrounds()
-> Result<(), Box<dyn std::error::Error>> {
    for (theme, suffix) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        let mut app = app(theme);
        let mut terminal = Terminal::new(TestBackend::new(100, 24))?;
        for (view, label) in [
            (View::Home, "home"),
            (View::Overview, "overview"),
            (View::Findings, "findings"),
            (View::Coverage, "coverage"),
        ] {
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
        app.view = View::Findings;
        app.findings.select(Some(AGENT_COUNT - 1));
        terminal.draw(|frame| app.draw(frame))?;
        insta::assert_debug_snapshot!(
            format!("findings_selected_{suffix}"),
            terminal.backend().buffer()
        );
        let (sender, receiver) = mpsc::sync_channel(1);
        app.scan = ScanState::Loading(receiver, app.configuration.scope.clone());
        terminal.draw(|frame| app.draw(frame))?;
        insta::assert_debug_snapshot!(format!("loading_{suffix}"), terminal.backend().buffer());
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
fn bounded_reports_keep_limits_in_the_interactive_coverage_view()
-> Result<(), Box<dyn std::error::Error>> {
    let mut app = app(Theme::Dark);
    let ScanState::Ready(report) = &mut app.scan else {
        panic!("ready fixture")
    };
    report.coverage.bounded = Some(crate::report::ScanBounds {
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
    insta::assert_debug_snapshot!("bounded_overview", terminal.backend().buffer());
    press(&mut app, KeyCode::Char('4'));
    terminal.draw(|frame| app.draw(frame))?;
    let text = screen_text(&terminal);
    assert!(text.contains("│ Oversized records"));
    assert!(text.contains("│ Excluded files"));
    assert!(text.contains("│ Traversal capped"));
    insta::assert_debug_snapshot!("bounded_coverage", terminal.backend().buffer());
    Ok(())
}

#[test]
fn compact_and_wide_layouts_keep_actions_and_exact_counts_reachable()
-> Result<(), Box<dyn std::error::Error>> {
    for (width, height) in [(70, 10), (80, 24), (250, 24)] {
        let mut app = app(Theme::Dark);
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        for (view, name) in [
            (View::Home, "home"),
            (View::Overview, "overview"),
            (View::Findings, "findings"),
            (View::Coverage, "coverage"),
        ] {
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
        report.claude.tasks = u64::MAX - 17;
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
fn mouse_targets_follow_tabs_list_offsets_and_launcher_scroll()
-> Result<(), Box<dyn std::error::Error>> {
    for (width, height) in [(70, 10), (80, 24), (250, 60)] {
        let mut app = app(Theme::Dark);
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|frame| app.draw(frame))?;
        let (x, y) = text_position(&terminal, "Findings");
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        assert_eq!(app.view, View::Findings);
        terminal.draw(|frame| app.draw(frame))?;
        let (x, y) = text_position(&terminal, "Claude Code");
        for _ in 0..20 {
            mouse(&mut app, MouseEventKind::ScrollDown, x, y);
            terminal.draw(|frame| app.draw(frame))?;
        }
        assert_eq!(app.findings.selected(), Some(AGENT_COUNT - 1));
        for _ in 0..20 {
            mouse(&mut app, MouseEventKind::ScrollUp, x, y);
            terminal.draw(|frame| app.draw(frame))?;
        }
        assert_eq!(app.findings.selected(), Some(0));
        if height == 10 {
            mouse(&mut app, MouseEventKind::ScrollDown, x, y);
            terminal.draw(|frame| app.draw(frame))?;
            assert!(app.findings.offset() > 0);
        }
        let (x, y) = text_position(&terminal, "Codex");
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        assert_eq!(app.findings.selected(), Some(1));
        mouse(&mut app, MouseEventKind::Down(MouseButton::Right), x, y);
        mouse(&mut app, MouseEventKind::ScrollDown, 0, 0);
        assert_eq!(app.findings.selected(), Some(1));
        let (x, y) = text_position(&terminal, "Home");
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        terminal.draw(|frame| app.draw(frame))?;
        let (x, y) = text_position(&terminal, "[1 Scan local sessions]");
        for _ in 0..20 {
            mouse(&mut app, MouseEventKind::ScrollDown, x, y);
            terminal.draw(|frame| app.draw(frame))?;
        }
        if height == 10 {
            assert!(app.scroll[0] > 0);
            assert!(app.targets.controls[0].is_none());
            assert!(screen_text(&terminal).contains("Connect / Update"));
        }
        for _ in 0..20 {
            mouse(&mut app, MouseEventKind::ScrollUp, x, y);
            terminal.draw(|frame| app.draw(frame))?;
        }
        let (x, y) = text_position(&terminal, "[1 Scan local sessions]");
        assert_eq!(
            mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y),
            Action::Rescan
        );
        app.event(Event::Resize(20, 4));
        mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
        assert_eq!(app.view, View::Overview);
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
        "[1 Scope: user]",
        "[2 Mode: Record only]",
        "Claude Code",
        "Codex",
        "pi",
        "Not installed",
        "[3 Install / Apply]",
        "[4 Remove]",
    ] {
        assert!(text.contains(label), "{label}");
    }
    insta::assert_debug_snapshot!("hooks_compact", terminal.backend().buffer());
    let (x, y) = text_position(&terminal, "[2 Mode:");
    mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
    terminal.draw(|frame| app.draw(frame))?;
    assert!(screen_text(&terminal).contains("[2 Mode: Enforce]"));
    let (x, y) = text_position(&terminal, "[1 Scope:");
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
    for expected in [View::Findings, View::Coverage, View::Home, View::Overview] {
        press(&mut app, KeyCode::Tab);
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
    app.scan = ScanState::Loading(receiver, Scope::User);
    app.refresh();
    app.configuration.scope = Scope::Dir("/synthetic/changed".into());
    assert_eq!(press(&mut app, KeyCode::Char('r')), Action::Rescan);
    app.refresh();
    sender.send(Ok(report()))?;
    app.poll()?;
    assert!(matches!(&app.scan, ScanState::Loading(_, scope) if scope == &app.configuration.scope));
    let (sender, receiver) = mpsc::sync_channel(1);
    app.scan = ScanState::Loading(receiver, app.configuration.scope.clone());
    sender.send(Ok(report()))?;
    app.poll()?;
    assert!(matches!(app.scan, ScanState::Ready(_)));
    let (sender, receiver) = mpsc::sync_channel(1);
    app.scan = ScanState::Loading(receiver, app.configuration.scope.clone());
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
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('2'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("pii_checked", terminal.backend().buffer());
    assert!(!screen_text(&terminal).contains("a@example.com"));
    press(&mut app, KeyCode::Char('3'));
    terminal.draw(|frame| app.draw(frame))?;
    insta::assert_debug_snapshot!("pii_masked", terminal.backend().buffer());
    assert!(screen_text(&terminal).contains("Contact [EMAIL] or [SSN]"));
    press(&mut app, KeyCode::Esc);
    app.scan = ScanState::Ready(Box::new(report()));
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
                ('2', "AGENT HOOKS"),
                ('3', "CHECK / REDACT PII"),
                ('4', "CONNECT / UPDATE"),
            ] {
                let mut app = App::new(app(theme).configuration);
                let mut terminal = Terminal::new(TestBackend::new(width, height))?;
                // Reach all Home controls by keyboard, even below a short viewport.
                for _ in 0..(number as usize - '1' as usize) {
                    press(&mut app, KeyCode::Down);
                }
                press(&mut app, KeyCode::Enter);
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
                let (x, y) = text_position(&terminal, "[1 ");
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
                mouse(&mut app, MouseEventKind::Down(MouseButton::Left), x, y);
                assert!(app.screen.is_none());
                assert!(matches!(app.scan, ScanState::Idle));
            }
        }
    }
    Ok(())
}
