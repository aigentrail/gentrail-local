use super::*;
use crate::analysis::Goal;
use crate::preferences::{GOALS, Work};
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
        protection: crate::protection::Mode::Off,
    };
    let mut settings = Settings::new(profile);
    settings.reviewers = vec![fix::Agent::Pi];
    settings
}

#[test]
fn old_saved_reviewers_load_as_local() -> Result<(), String> {
    let home = tempfile::tempdir().map_err(|error| error.to_string())?;
    let history = crate::history::History::open(home.path())?;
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
        let history = crate::history::History::open(home.path())?;
        assert_eq!(onboarding::Profile::load(&history)?, Some(profile));
        drop(history);
    }
    onboarding::Profile::default().save(home.path())?;
    let history = crate::history::History::open(home.path())?;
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
        let history = crate::history::History::open(home.path())?;
        let _ = onboarding::Profile::load(&history)?;
    }
    let mut settings = fixture();
    let root = home.path();
    let _ = onboarding::Profile::load(&crate::history::History::open(root)?)?;
    let end = "2026-02-01T00:00:00Z".parse()?;
    let transcript = root.join(".claude/projects/p/session.jsonl");
    std::fs::create_dir_all(transcript.parent().ok_or("missing parent")?)?;
    std::fs::write(
        &transcript,
        br#"{"timestamp":"2026-01-12T00:00:00Z","type":"assistant","message":{"content":"Alice"}}"#,
    )?;
    crate::scan::analyze(root, end, &Scope::User)?;
    let previous = || -> Result<bool, String> {
        let history = crate::history::History::open(root)?;
        Ok(crate::recommendation_state::previous_scan(&history, &Scope::User, None)?.is_some())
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
    let history = crate::history::History::open(root)?;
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
            app.settings = Some(fixture());
            let mut terminal = Terminal::new(TestBackend::new(width, height))?;
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("settings_{name}_{width}_{height}"),
                terminal.backend().buffer()
            );
            let settings = app.settings.as_mut().ok_or("missing settings")?;
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Down);
            key(settings, KeyCode::Enter);
            terminal.draw(|frame| app.draw(frame))?;
            insta::assert_debug_snapshot!(
                format!("reviewer_{name}_{width}_{height}"),
                terminal.backend().buffer()
            );
            let settings = app.settings.as_mut().ok_or("missing settings")?;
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
            let settings = app.settings.as_mut().ok_or("missing settings")?;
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
            let settings = app.settings.as_mut().ok_or("missing settings")?;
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
            let settings = app.settings.as_mut().ok_or("missing settings")?;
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

#[test]
fn protection_setup_discloses_scope_preserves_existing_on_skip_and_saves_only_on_explicit_change()
-> Result<(), Box<dyn std::error::Error>> {
    // Skip setup must not overwrite or remove a preexisting pi extension.
    let mut skip_setup = onboarding::Setup::new(Vec::new(), vec![crate::hooks::Agent::Pi]);
    let outcome = skip_setup.event(&Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)));
    let onboarding::Outcome::Finish(skipped_profile, Action::Continue, write_protection) = outcome
    else {
        return Err("expected skip setup finish".into());
    };
    assert!(matches!(write_protection, onboarding::Protection::Keep));
    assert_eq!(skipped_profile.agent, None);

    // The default keeps all hook files unchanged.
    let mut default_setup = onboarding::Setup::new(Vec::new(), vec![crate::hooks::Agent::Pi]);
    for code in [
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Enter,
    ] {
        assert!(matches!(
            default_setup.event(&Event::Key(KeyEvent::new(code, KeyModifiers::NONE))),
            onboarding::Outcome::Stay
        ));
    }
    let mut terminal = Terminal::new(TestBackend::new(44, 16))?;
    terminal.draw(|frame| {
        default_setup.draw(
            &Palette::DARK,
            frame,
            Rect::new(0, 0, 44, 15),
            Rect::new(0, 15, 44, 1),
        )
    })?;
    let rendered: String = terminal
        .backend()
        .buffer()
        .content
        .iter()
        .map(ratatui::buffer::Cell::symbol)
        .collect();
    assert!(rendered.contains("Protect sensitive data?"));
    assert!(rendered.contains("4 of 4"));
    assert!(rendered.contains("No changes"));
    assert!(rendered.contains("Block in pi"));
    assert!(rendered.contains("Customize by agent"));
    assert!(!rendered.contains("Tokenize"));
    let outcome = default_setup.event(&Event::Key(KeyEvent::new(
        KeyCode::Enter,
        KeyModifiers::NONE,
    )));
    let onboarding::Outcome::Finish(default_profile, Action::Rescan, write_default) = outcome
    else {
        return Err("expected default setup finish".into());
    };
    assert!(matches!(write_default, onboarding::Protection::Keep));
    assert_eq!(default_profile.protection, crate::protection::Mode::Off);
    assert_eq!(default_profile.agent, None);

    // Selecting Tokenize leaves AI review off.
    use crate::{hooks::Agent, protection::Mode};
    let mut opt_in_setup = onboarding::Setup::new(Vec::new(), vec![Agent::Pi, Agent::Codex]);
    for code in [
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Enter,
        KeyCode::Down,
        KeyCode::Down,
        KeyCode::Enter,
        KeyCode::Right,
        KeyCode::Right,
        KeyCode::Right,
        KeyCode::Down,
        KeyCode::Left,
        KeyCode::Tab,
    ] {
        assert!(matches!(
            opt_in_setup.event(&Event::Key(KeyEvent::new(code, KeyModifiers::NONE))),
            onboarding::Outcome::Stay
        ));
    }
    let outcome = opt_in_setup.event(&Event::Key(KeyEvent::new(
        KeyCode::Enter,
        KeyModifiers::NONE,
    )));
    let onboarding::Outcome::Finish(opt_in_profile, Action::Rescan, write_opt_in) = outcome else {
        return Err("expected opt-in setup finish".into());
    };
    assert!(matches!(
        write_opt_in,
        onboarding::Protection::Configure(ref modes) if modes == &[(Agent::Pi,Mode::Tokenize),(Agent::Codex,Mode::Block)]
    ));
    assert_eq!(opt_in_profile.agent, None);
    Ok(())
}

#[test]
fn protection_settings_preserves_unchanged_and_saves_explicit_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    {
        let history = crate::history::History::open(home.path())?;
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
    assert_eq!(profile.protection, crate::protection::Mode::Redact);
    profile.save_with_protection(home.path(), write_protection)?;
    assert_eq!(
        crate::protection::load(home.path())?,
        crate::protection::Mode::Redact
    );
    Ok(())
}
