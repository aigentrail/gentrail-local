use super::*;
use gentrail_core::analysis::Goal;
use gentrail_core::preferences::{GOALS, Work};
use ratatui::{Terminal, backend::TestBackend};

fn key(settings: &mut Settings, code: KeyCode) -> Outcome {
    settings.event(&Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

fn fixture() -> Settings {
    let profile = onboarding::Profile {
        work: vec![Work::Development],
        agent: Some(fix::Agent::Pi),
        goals: GOALS.to_vec(),
        presidio: Default::default(),
        protection: gentrail_guard::protection::Mode::Off,
    };
    let mut settings = Settings::new(profile);
    settings.reviewers = vec![fix::Agent::Pi];
    settings
}

// Integration: Migrate stored reviewer choices without granting new consent.
#[test]
fn old_saved_reviewers_load_as_local() -> Result<(), String> {
    let home = tempfile::tempdir().map_err(|error| error.to_string())?;
    let history = gentrail_core::history::History::open(home.path())?;
    let _ = onboarding::Profile::load(&history)?;
    for name in ["claude", "codex", "omp", "agy", "unknown", "pi"] {
        history.connection.execute(
            "INSERT INTO local_setup(id,agent) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET agent=excluded.agent",
            [name],
        ).map_err(|error| error.to_string())?;
        let profile = onboarding::Profile::load(&history)?.ok_or("missing profile")?;
        assert_eq!(profile.agent, None);
    }
    drop(history);
    for agent in fix::Agent::ALL {
        let profile = onboarding::Profile {
            agent: Some(agent),
            ..Default::default()
        };
        profile.save(home.path())?;
        let history = gentrail_core::history::History::open(home.path())?;
        assert_eq!(onboarding::Profile::load(&history)?, Some(profile));
        drop(history);
    }
    onboarding::Profile::default().save(home.path())?;
    let history = gentrail_core::history::History::open(home.path())?;
    assert_eq!(
        onboarding::Profile::load(&history)?.and_then(|profile| profile.agent),
        None
    );
    Ok(())
}

#[test]
fn detection_is_opt_in_and_scan_changes_invalidate_saved_results()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    {
        let history = gentrail_core::history::History::open(home.path())?;
        let _ = onboarding::Profile::load(&history)?;
    }
    let mut settings = fixture();
    let root = home.path();
    let _ = onboarding::Profile::load(&gentrail_core::history::History::open(root)?)?;
    let end = "2026-02-01T00:00:00Z".parse()?;
    let transcript = root.join(".claude/projects/p/session.jsonl");
    std::fs::create_dir_all(transcript.parent().ok_or("missing parent")?)?;
    std::fs::write(
        &transcript,
        br#"{"timestamp":"2026-01-12T00:00:00Z","type":"assistant","message":{"content":"Alice"}}"#,
    )?;
    gentrail_core::scan::analyze(root, end, &Scope::User)?;
    let previous = || -> Result<bool, String> {
        let history = gentrail_core::history::History::open(root)?;
        Ok(
            gentrail_core::recommendation_state::previous_scan(&history, &Scope::User, None)?
                .is_some(),
        )
    };
    assert!(previous()?);
    for code in [
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Enter,
    ] {
        key(&mut settings, code);
    }
    let mut terminal = Terminal::new(TestBackend::new(70, 10))?;
    terminal.draw(|frame| {
        settings.draw(
            &Palette::DARK,
            frame,
            Rect::new(0, 1, 70, 8),
            Rect::new(0, 9, 70, 1),
        )
    })?;
    insta::assert_debug_snapshot!("presidio_defaults", terminal.backend().buffer());
    for code in [KeyCode::Down, KeyCode::Enter, KeyCode::Esc] {
        key(&mut settings, code);
    }
    assert!(!settings.scan_changed());
    for code in [KeyCode::Enter, KeyCode::Enter] {
        key(&mut settings, code);
    }
    settings.event(&Event::Key(KeyEvent::new(
        KeyCode::Char('u'),
        KeyModifiers::CONTROL,
    )));
    settings.event(&Event::Paste("https://example.org".into()));
    for code in [KeyCode::Enter, KeyCode::End, KeyCode::Enter] {
        key(&mut settings, code);
    }
    assert!(matches!(settings.page, Page::Detection { .. }));
    for code in [
        KeyCode::Esc,
        KeyCode::Enter,
        KeyCode::Down,
        KeyCode::Enter,
        KeyCode::End,
        KeyCode::Enter,
    ] {
        key(&mut settings, code);
    }
    assert!(settings.scan_changed() && previous()?);
    let Outcome::Save(profile, write_protection) = key(&mut settings, KeyCode::Enter) else {
        return Err("expected save".into());
    };
    assert!(!write_protection);
    profile.save_with_protection(root, write_protection)?;
    assert!(!previous()?);
    let saved = Detection::read(root)?;
    assert!(saved.scans && !saved.hooks && !saved.text_checks);
    let history = gentrail_core::history::History::open(root)?;
    let invalid: i64 = history.connection.query_row(
        "SELECT count(*) FROM sessions WHERE fingerprint=''",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(invalid, 1);
    Ok(())
}

#[test]
fn settings_snapshots_and_input_agreement() -> Result<(), Box<dyn std::error::Error>> {
    for (theme, name) in [(Theme::Dark, "dark"), (Theme::Light, "light")] {
        for (width, height) in [(70, 10), (100, 24)] {
            let mut app = App::new(Configuration {
                home: "/synthetic/home".into(),
                use_agent_dirs: false,
                scope: Scope::User,
                mode: Mode::Observe,
                theme,
                end: None,
            });
            app.overlay = Overlay::Settings(Box::new(fixture()));
            let mut terminal = Terminal::new(TestBackend::new(width, height))?;
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("settings_{name}_{width}_{height}"),
                terminal.backend().buffer()
            );
            let settings = app.overlay.settings_mut().ok_or("missing settings")?;
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Enter);
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("reviewer_{name}_{width}_{height}"),
                terminal.backend().buffer()
            );
            let settings = app.overlay.settings_mut().ok_or("missing settings")?;
            key(settings, KeyCode::Home);
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Char(' '));
            key(settings, KeyCode::Enter);
            assert_eq!(settings.profile.agent, Some(fix::Agent::Pi));
            assert_eq!(settings.original.agent, Some(fix::Agent::Pi));
            key(settings, KeyCode::Up);
            key(settings, KeyCode::Enter);
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("priorities_{name}_{width}_{height}"),
                terminal.backend().buffer()
            );
            let settings = app.overlay.settings_mut().ok_or("missing settings")?;
            key(settings, KeyCode::Char(' '));
            key(settings, KeyCode::Esc);
            assert_eq!(settings.profile.goals, GOALS);
            key(settings, KeyCode::Enter);
            key(settings, KeyCode::Enter);
            key(settings, KeyCode::Tab);
            key(settings, KeyCode::Enter);
            assert!(!settings.profile.goals.contains(&Goal::Corrections));
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("unsaved_{name}_{width}_{height}"),
                terminal.backend().buffer()
            );
            let settings = app.overlay.settings_mut().ok_or("missing settings")?;
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Down);
            let Outcome::Save(profile, _) = key(settings, KeyCode::Enter) else {
                return Err("save missing".into());
            };
            assert_eq!(profile.agent, Some(fix::Agent::Pi));
            assert!(!profile.goals.contains(&Goal::Corrections));
            terminal.draw(|frame| app.draw(frame))?;
            let settings = app.overlay.settings_mut().ok_or("missing settings")?;
            let area = settings
                .targets
                .iter()
                .find(|(_, index)| *index == 6)
                .ok_or("cancel invisible")?
                .0;
            assert!(matches!(
                settings.event(&Event::Mouse(MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: area.x,
                    row: area.y,
                    modifiers: KeyModifiers::NONE,
                })),
                Outcome::Cancel
            ));
        }
    }
    Ok(())
}

// Integration: Discard stale pointer targets when the terminal resizes.
#[test]
fn reviewer_focus_does_not_change_selection_and_resize_invalidates_clicks()
-> Result<(), Box<dyn std::error::Error>> {
    let mut settings = fixture();
    key(&mut settings, KeyCode::Down);
    key(&mut settings, KeyCode::Down);
    key(&mut settings, KeyCode::Enter);
    key(&mut settings, KeyCode::Down);
    assert_eq!(settings.profile.agent, Some(fix::Agent::Pi));
    let mut terminal = Terminal::new(TestBackend::new(68, 6))?;
    terminal.draw(|frame| settings.draw(&Palette::DARK, frame, frame.area(), Rect::default()))?;
    let Page::Edit(_, picker) = &settings.page else {
        return Err("missing editor".into());
    };
    let area = picker
        .targets
        .iter()
        .find(|(_, index)| *index == 1)
        .ok_or("reviewer invisible")?
        .0;
    let click = Event::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: area.x,
        row: area.y,
        modifiers: KeyModifiers::NONE,
    });
    settings.event(&Event::Resize(70, 10));
    settings.event(&click);
    assert_eq!(settings.profile.agent, Some(fix::Agent::Pi));
    terminal.draw(|frame| settings.draw(&Palette::DARK, frame, frame.area(), Rect::default()))?;
    settings.event(&click);
    key(&mut settings, KeyCode::Enter);
    assert_eq!(settings.profile.agent, Some(fix::Agent::Pi));
    assert!(matches!(key(&mut settings, KeyCode::Esc), Outcome::Cancel));
    Ok(())
}

// Integration: Apply only explicit mode changes to installed protection.
#[test]
fn protection_settings_preserves_unchanged_and_saves_explicit_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    {
        let history = gentrail_core::history::History::open(home.path())?;
        let _ = onboarding::Profile::load(&history)?;
    }
    let mut settings = fixture();
    // Navigate to Pi protection (index 3), select Redact (index 3), press Enter to Done, then Save changes (index 5).
    for code in [
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Enter,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Enter,
        KeyCode::Down,
        KeyCode::Down,
    ] {
        assert!(matches!(key(&mut settings, code), Outcome::Stay));
    }
    let Outcome::Save(profile, write_protection) = key(&mut settings, KeyCode::Enter) else {
        return Err("expected settings save".into());
    };
    assert!(write_protection);
    assert_eq!(profile.protection, gentrail_guard::protection::Mode::Redact);
    profile.save_with_protection(home.path(), write_protection)?;
    assert_eq!(
        gentrail_guard::protection::load(home.path())?,
        gentrail_guard::protection::Mode::Redact
    );
    Ok(())
}
