//! Local guardrail packs on Home. Reads rules.json and hook modes once per
//! change, never per frame.
use super::*;
use gentrail_guard::hooks;
use gentrail_guard::session_guard::{self, RulePack};
use ratatui::widgets::Clear;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Enforcement {
    Enforcing,
    RecordOnly,
    HooksOff,
}

impl Enforcement {
    fn label(self) -> &'static str {
        match self {
            Self::Enforcing => "enforcing",
            Self::RecordOnly => "record only",
            Self::HooksOff => "hooks off",
        }
    }

    fn load(configuration: &Configuration) -> Self {
        let statuses = hooks::run(
            hooks::Action::Status,
            hooks::Selection::All,
            &configuration.scope,
            configuration.mode,
            configuration.hook_home(),
        )
        .unwrap_or_default();
        let mut configured = statuses
            .iter()
            .filter(|status| status.state != hooks::State::Absent)
            .peekable();
        if configured.peek().is_none() {
            Self::HooksOff
        } else if configured.any(|status| status.mode == Some(Mode::Enforce)) {
            Self::Enforcing
        } else {
            Self::RecordOnly
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Ready {
        installed: [bool; RulePack::ALL.len()],
        enforcement: Enforcement,
    },
    Unavailable(String),
}

impl Status {
    pub(super) fn load(configuration: &Configuration) -> Self {
        let home = &configuration.home;
        let scope = &configuration.scope;
        // A missing rules file means no rules. Anything present goes through the
        // same validated reader as the hook, so a malformed file is reported.
        let rules = if std::fs::symlink_metadata(session_guard::rules_path(home, scope)).is_ok() {
            match session_guard::list_rules(home, scope) {
                Ok((_, rules)) => rules,
                Err(error) => return Self::Unavailable(error),
            }
        } else {
            Vec::new()
        };
        Self::Ready {
            installed: RulePack::ALL.map(|pack| pack.installed(&rules)),
            enforcement: Enforcement::load(configuration),
        }
    }

    fn installed(&self, pack: RulePack) -> bool {
        match self {
            Self::Ready { installed, .. } => RulePack::ALL
                .iter()
                .zip(installed)
                .any(|(candidate, installed)| *candidate == pack && *installed),
            Self::Unavailable(_) => false,
        }
    }

    pub(super) fn label(&self) -> String {
        match self {
            Self::Ready {
                installed,
                enforcement,
            } => match installed.iter().filter(|installed| **installed).count() {
                0 => "Guardrails off".into(),
                count => format!(
                    "Guardrails  {count}/{} packs · {}",
                    RulePack::ALL.len(),
                    enforcement.label()
                ),
            },
            Self::Unavailable(_) => "Guardrails unavailable".into(),
        }
    }

    pub(super) fn active(&self) -> bool {
        matches!(self, Self::Ready { installed, .. } if installed.contains(&true))
    }
}

fn description(pack: RulePack) -> &'static str {
    match pack {
        RulePack::Trust => "Both packs below",
        RulePack::Verification => "Blocks unverified commits and pushes",
        RulePack::Thrash => "Warns on identical retries and edit churn",
    }
}

fn title(pack: RulePack) -> &'static str {
    match pack {
        RulePack::Trust => "Trust",
        RulePack::Verification => "Verification",
        RulePack::Thrash => "Thrash",
    }
}

/// Installs a missing pack or removes an installed one through the atomic rules writer.
pub(super) fn toggle(
    configuration: &Configuration,
    status: &Status,
    pack: RulePack,
) -> Result<String, String> {
    let home = &configuration.home;
    let scope = &configuration.scope;
    if status.installed(pack) {
        let report = session_guard::remove_pack(home, scope, pack)?;
        Ok(format!(
            "Removed {}. {} rules remain.",
            title(pack),
            report.total_rules
        ))
    } else {
        let report = session_guard::install_pack(home, scope, pack, None)?;
        Ok(format!(
            "Added {}. {} rules in rules.json.",
            title(pack),
            report.total_rules
        ))
    }
}

pub(super) enum PickerAction {
    Continue,
    Close,
    Toggle(RulePack),
}

#[derive(Default)]
pub(super) struct Picker {
    selected: usize,
    rows: [Rect; RulePack::ALL.len()],
    pub(super) message: Option<Result<String, String>>,
}

impl Picker {
    pub(super) fn key(&mut self, code: KeyCode) -> PickerAction {
        let count = RulePack::ALL.len();
        match code {
            KeyCode::Esc | KeyCode::Char('g') => return PickerAction::Close,
            KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k') => {
                self.selected = next_focus(self.selected, count, KeyCode::BackTab);
            }
            KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                self.selected = next_focus(self.selected, count, KeyCode::Tab);
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                return PickerAction::Toggle(RulePack::ALL[self.selected]);
            }
            KeyCode::Char(number @ '1'..='3') => {
                self.selected = number as usize - '1' as usize;
                return PickerAction::Toggle(RulePack::ALL[self.selected]);
            }
            _ => {}
        }
        PickerAction::Continue
    }

    pub(super) fn click(&mut self, position: Position) -> PickerAction {
        match self.rows.iter().position(|row| row.contains(position)) {
            Some(index) => {
                self.selected = index;
                PickerAction::Toggle(RulePack::ALL[index])
            }
            None => PickerAction::Continue,
        }
    }

    pub(super) fn draw(&mut self, frame: &mut Frame, palette: &Palette, status: &Status) {
        let area = frame.area();
        let width = area.width.min(64);
        let height = area.height.min(12);
        let modal = Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        );
        frame.render_widget(Clear, modal);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(palette.accent))
            .title(Line::styled(
                " Local guardrails ",
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ))
            .padding(COMPACT_PADDING);
        let inner = block.inner(modal);
        frame.render_widget(block, modal);
        let muted = Style::default().fg(palette.muted);
        let row = |y: u16| Rect::new(inner.x, inner.y + y, inner.width, 1).intersection(inner);

        frame.render_widget(
            Paragraph::new("Rules run in agent hooks before each tool call.").style(muted),
            row(0),
        );
        for (index, pack) in RulePack::ALL.into_iter().enumerate() {
            let target = row(2 + index as u16);
            let line = palette.list_line(
                index == self.selected,
                Some(ListMark::Checkbox(status.installed(pack))),
                format!("{:<14}{}", title(pack), description(pack)),
            );
            frame.render_widget(Paragraph::new(line), target);
            self.rows[index] = target;
        }
        let (note, style) = match (&self.message, status) {
            (Some(Err(error)), _) | (None, Status::Unavailable(error)) => {
                (error.clone(), muted.fg(palette.warning))
            }
            (Some(Ok(message)), _) => (message.clone(), muted.fg(palette.success)),
            (None, Status::Ready { enforcement, .. }) => (
                match enforcement {
                    Enforcement::Enforcing => "Agent hooks enforce these rules.",
                    Enforcement::RecordOnly => "Agent hooks record only. Rules do not block yet.",
                    Enforcement::HooksOff => "Install agent hooks with h to apply these rules.",
                }
                .into(),
                muted,
            ),
        };
        frame.render_widget(
            Paragraph::new(note).style(style).wrap(Wrap { trim: true }),
            Rect::new(inner.x, inner.y + 6, inner.width, 2).intersection(inner),
        );
        frame.render_widget(
            Paragraph::new("↑↓ Move    Space Toggle    Esc Back").style(muted),
            row(inner.height.saturating_sub(1)),
        );
    }
}
