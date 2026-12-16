use super::*;
use crate::analysis::Goal;
use ratatui::{Terminal, backend::TestBackend};

fn key(picker: &mut Picker, code: KeyCode) -> Option<Choice> {
    picker.event(&Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
}

#[test]
fn analysis_defaults_local_and_settings_preserve_supported_reviewers() {
    for agent in std::iter::once(None).chain(fix::Agent::ALL.into_iter().map(Some)) {
        for purpose in [Purpose::Setup, Purpose::Settings] {
            let mut profile = Profile {
                agent,
                ..Profile::default()
            };
            let mut picker = Picker::new(Field::Analysis, &profile, purpose, &fix::Agent::ALL);
            assert_eq!(picker.agents, [fix::Agent::Claude, fix::Agent::Pi]);
            picker.apply(&mut profile);
            assert_eq!(
                profile.agent,
                if purpose == Purpose::Settings {
                    agent.filter(fix::Agent::supports_review)
                } else {
                    None
                }
            );
            key(&mut picker, KeyCode::Home);
            key(&mut picker, KeyCode::Down);
            key(&mut picker, KeyCode::Char(' '));
            picker.apply(&mut profile);
            assert_eq!(profile.agent, Some(fix::Agent::Claude));
        }
    }
}

#[hegel::test]
#[allow(clippy::unwrap_used)]
fn toggles_match_selection_across_input_methods(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let mut picker = Picker::new(Field::Priorities, &Profile::default(), Purpose::Setup, &[]);
    let mut expected = [false; 6];
    let mut terminal = Terminal::new(TestBackend::new(
        tc.draw(gs::integers::<u16>().min_value(68).max_value(125)),
        6,
    ))
    .unwrap();
    for index in tc.draw(gs::vecs(gs::integers::<usize>().max_value(5)).max_size(22)) {
        if tc.draw(gs::booleans()) {
            key(&mut picker, KeyCode::Char('a'));
            let all = expected.iter().all(|&on| on);
            expected.fill(!all);
        }
        if tc.draw(gs::booleans()) {
            key(&mut picker, KeyCode::Home);
            for _ in 0..index {
                key(&mut picker, KeyCode::Right);
            }
            assert!(
                key(
                    &mut picker,
                    if tc.draw(gs::booleans()) {
                        KeyCode::Enter
                    } else {
                        KeyCode::Char(' ')
                    }
                )
                .is_none()
            );
        } else {
            terminal
                .draw(|frame| {
                    picker.draw(&Palette::DARK, frame, frame.area());
                })
                .unwrap();
            let (area, _) = picker.targets[index];
            let event = Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: area.x,
                row: area.y,
                modifiers: KeyModifiers::NONE,
            });
            picker.event(&event);
            picker.event(&Event::Resize(68, 6));
            picker.event(&event);
        }
        expected[index] = !expected[index];
        assert_eq!(picker.selected, expected);
    }
    key(&mut picker, KeyCode::Tab);
    let Some(Choice::Save) = key(&mut picker, KeyCode::Enter) else {
        panic!("missing selection")
    };
    let mut profile = Profile::default();
    picker.apply(&mut profile);
    assert_eq!(
        Picker::new(Field::Priorities, &profile, Purpose::Scan, &[]).selected,
        expected
    );
}

#[test]
fn compact_picker_uses_terminal_background_and_keeps_actions_visible()
-> Result<(), Box<dyn std::error::Error>> {
    for (palette, theme) in [(Palette::DARK, "dark"), (Palette::LIGHT, "light")] {
        for (width, height, purpose) in [
            (68, 6, Purpose::Setup),
            (98, 10, Purpose::Scan),
            (32, 6, Purpose::Setup),
        ] {
            let mut picker = Picker::new(
                Field::Priorities,
                &Profile {
                    goals: vec![Goal::Corrections, Goal::Reliability],
                    ..Default::default()
                },
                purpose,
                &[],
            );
            let mut terminal = Terminal::new(TestBackend::new(width, height))?;
            terminal.draw(|frame| {
                picker.draw(&palette, frame, frame.area());
            })?;
            insta::assert_debug_snapshot!(
                format!("picker_{theme}_{width}_{height}"),
                terminal.backend().buffer()
            );
        }
    }
    Ok(())
}
