use super::priorities::{Choice, Field, Picker, Purpose};
use super::*;

// Returning users edit a draft. Only the overview's Save changes writes it.
enum Page {
    Overview,
    Edit(Field, Picker),
}

pub(super) enum Outcome {
    Stay,
    Cancel,
    Save(onboarding::Profile),
}

pub(super) struct Settings {
    profile: onboarding::Profile,
    original: onboarding::Profile,
    page: Page,
    focus: usize,
    reviewers: Vec<fix::Agent>,
    targets: Vec<(Rect, usize)>,
    pub(super) error: Option<String>,
}

impl Settings {
    pub(super) fn new(mut profile: onboarding::Profile) -> Self {
        profile.agent = profile.agent.filter(|agent| *agent == fix::Agent::Pi);
        let reviewers: Vec<_> = fix::detect(std::env::var_os("PATH").as_deref())
            .into_iter()
            .map(|installed| installed.agent)
            .filter(|agent| *agent == fix::Agent::Pi)
            .collect();
        Self {
            original: profile.clone(),
            profile,
            page: Page::Overview,
            focus: 0,
            reviewers,
            targets: Vec::new(),
            error: None,
        }
    }

    pub(super) fn heading(&self) -> &'static str {
        match self.page {
            Page::Overview => "gentrail / Settings",
            Page::Edit(Field::Work, _) => "gentrail / Settings / Work",
            Page::Edit(Field::Analysis, _) => "gentrail / Settings / Analysis",
            Page::Edit(Field::Priorities, _) => "gentrail / Settings / Priorities",
        }
    }

    pub(super) fn event(&mut self, event: &Event) -> Outcome {
        if matches!(event, Event::Resize(..)) {
            self.targets.clear();
        }
        if let Page::Edit(_, picker) = &mut self.page {
            if let Some(choice) = picker.event(event) {
                if matches!(choice, Choice::Save) {
                    picker.apply(&mut self.profile);
                }
                self.page = Page::Overview;
                self.targets.clear();
            }
            return Outcome::Stay;
        }
        let count = 5;
        let focus = &mut self.focus;
        let activate = match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Esc => return Outcome::Cancel,
                KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k') => {
                    *focus = (*focus + count - 1) % count;
                    false
                }
                KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                    *focus = (*focus + 1) % count;
                    false
                }
                KeyCode::Enter | KeyCode::Char(' ') => true,
                KeyCode::Home => {
                    *focus = 0;
                    false
                }
                KeyCode::End => {
                    *focus = count - 1;
                    false
                }
                _ => false,
            },
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                let Some((_, index)) = self
                    .targets
                    .iter()
                    .find(|(area, _)| area.contains(Position::new(mouse.column, mouse.row)))
                else {
                    return Outcome::Stay;
                };
                *focus = *index;
                true
            }
            _ => false,
        };
        self.targets.clear();
        if !activate {
            return Outcome::Stay;
        }
        self.error = None;
        let field = match self.focus {
            0 => Field::Work,
            1 => Field::Priorities,
            2 => Field::Analysis,
            3 => return Outcome::Save(self.profile.clone()),
            4 => return Outcome::Cancel,
            _ => unreachable!("settings control"),
        };
        self.page = Page::Edit(
            field,
            Picker::new(field, &self.profile, Purpose::Settings, &self.reviewers),
        );
        Outcome::Stay
    }

    pub(super) fn draw(&mut self, palette: &Palette, frame: &mut Frame, body: Rect, footer: Rect) {
        self.targets.clear();
        let muted = Style::default().fg(palette.muted);
        if let Page::Edit(_, picker) = &mut self.page {
            picker.draw_page(palette, frame, body, footer);
            return;
        }

        let work = self
            .profile
            .work
            .iter()
            .map(|w| w.label())
            .collect::<Vec<_>>()
            .join(", ");
        let goals = self
            .profile
            .goals
            .iter()
            .map(|g| g.label())
            .collect::<Vec<_>>()
            .join(", ");
        let analysis = match self.profile.agent {
            Some(a) if !self.reviewers.contains(&a) => format!("{} unavailable", a.label()),
            agent => analysis_label(agent),
        };
        let (body, buttons) = action_layout(body, 2);
        let gap = u16::from(body.height >= 10);
        let height = (body.height.saturating_sub(1 + 3 * gap) / 3).clamp(1, 4);
        let mut y = body.y;
        for (index, (label, value)) in [
            (
                "Work",
                if work.is_empty() {
                    "Not specified"
                } else {
                    &work
                },
            ),
            (
                "Priorities",
                if goals.is_empty() {
                    "Default ranking"
                } else {
                    &goals
                },
            ),
            ("Analysis", analysis.as_str()),
        ]
        .into_iter()
        .enumerate()
        {
            let lines = Paragraph::new(value)
                .wrap(Wrap { trim: true })
                .line_count(body.width.saturating_sub(14));
            let summary;
            let (value, lines) = if lines > usize::from(height) {
                summary = format!(
                    "{} selected",
                    if index == 0 {
                        self.profile.work.len()
                    } else {
                        self.profile.goals.len()
                    }
                );
                (summary.as_str(), 1)
            } else {
                (value, lines as u16)
            };
            let area = Rect::new(body.x, y, body.width, lines);
            self.field(palette, frame, area, index, label, value);
            y = area.bottom() + gap;
        }
        let status = Rect::new(body.x, body.bottom() - 1, body.width, 1);
        frame.render_widget(
            Span::styled("↑↓ Move  Enter Edit or select  Esc Cancel", muted),
            footer,
        );
        let message = self
            .error
            .as_deref()
            .unwrap_or(if self.profile == self.original {
                if self.profile.agent == Some(fix::Agent::Pi) {
                    "Saved pi sends summaries to its provider on subsequent scans."
                } else {
                    "Saved values"
                }
            } else {
                "Unsaved changes"
            });
        frame.render_widget(
            Paragraph::new(message).style(Style::default().fg(if self.error.is_some() {
                palette.danger
            } else {
                palette.muted
            })),
            status,
        );
        for (row, label) in ["Save changes", "Cancel"].into_iter().enumerate() {
            let index = 3 + row;
            let line = palette.action_line(self.focus == index, label);
            let target = Rect::new(buttons.x, buttons.y + row as u16, line.width() as u16, 1);
            frame.render_widget(line, target);
            self.targets.push((target, index));
        }
    }

    fn field(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        area: Rect,
        index: usize,
        label: &str,
        value: &str,
    ) {
        let selected = self.focus == index;
        let style = Style::default()
            .fg(if selected {
                palette.accent
            } else {
                palette.text
            })
            .add_modifier(if selected {
                Modifier::BOLD
            } else {
                Modifier::empty()
            });
        let [label_area, value_area] =
            Layout::horizontal([Constraint::Length(14), Constraint::Min(0)]).areas(area);
        frame.render_widget(
            Paragraph::new(format!("{} {label}", if selected { "›" } else { " " })).style(style),
            label_area,
        );
        frame.render_widget(
            Paragraph::new(value).wrap(Wrap { trim: true }).style(style),
            value_area,
        );
        if !area.is_empty() {
            self.targets.push((area, index));
        }
    }
}

#[cfg(test)]
#[path = "tui_settings_tests.rs"]
mod tests;
