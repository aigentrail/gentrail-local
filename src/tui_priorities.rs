use super::onboarding::Profile;
use super::*;
use crate::preferences::{GOALS, WORK};

pub(super) enum Choice {
    Save,
    Later,
    Cancel,
}
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Purpose {
    Setup,
    Scan,
    Settings,
}
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Field {
    Work,
    Priorities,
    Analysis,
}

pub(super) struct Picker {
    field: Field,
    purpose: Purpose,
    labels: Vec<String>,
    selected: Vec<bool>,
    agents: Vec<fix::Agent>,
    focus: usize,
    columns: usize,
    pub(super) targets: Vec<(Rect, usize)>,
}

impl Picker {
    pub(super) fn new(
        field: Field,
        profile: &Profile,
        purpose: Purpose,
        agents: &[fix::Agent],
    ) -> Self {
        let agents: Vec<_> = agents
            .iter()
            .copied()
            .filter(|agent| *agent == fix::Agent::Pi)
            .collect();
        let (labels, selected): (Vec<_>, Vec<_>) = match field {
            Field::Work => WORK
                .iter()
                .map(|w| (w.label().to_owned(), profile.work.contains(w)))
                .unzip(),
            Field::Priorities => GOALS
                .iter()
                .map(|g| (g.label().to_owned(), profile.goals.contains(g)))
                .unzip(),
            Field::Analysis => std::iter::once(None)
                .chain(agents.iter().copied().map(Some))
                .map(|agent| {
                    (
                        analysis_label(agent),
                        agent
                            == if purpose == Purpose::Settings {
                                profile.agent.filter(|agent| {
                                    *agent == fix::Agent::Pi && agents.contains(agent)
                                })
                            } else {
                                None
                            },
                    )
                })
                .unzip(),
        };
        let focus = if field == Field::Analysis {
            debug_assert_eq!(selected.iter().filter(|&&v| v).count(), 1);
            selected.iter().position(|&v| v).unwrap_or_default()
        } else {
            0
        };
        Self {
            field,
            purpose,
            labels,
            selected,
            agents: if field == Field::Analysis {
                agents.to_vec()
            } else {
                Vec::new()
            },
            focus,
            columns: 1,
            targets: Vec::new(),
        }
    }
    pub(super) fn apply(&self, profile: &mut Profile) {
        match self.field {
            Field::Work => {
                profile.work = WORK
                    .into_iter()
                    .zip(&self.selected)
                    .filter_map(|(v, &on)| on.then_some(v))
                    .collect()
            }
            Field::Priorities => {
                profile.goals = GOALS
                    .into_iter()
                    .zip(&self.selected)
                    .filter_map(|(v, &on)| on.then_some(v))
                    .collect()
            }
            Field::Analysis => profile.agent = self.agent(),
        }
    }
    fn agent(&self) -> Option<fix::Agent> {
        self.agents
            .iter()
            .zip(self.selected.iter().skip(1))
            .find_map(|(agent, &on)| on.then_some(*agent))
    }
    fn buttons(&self) -> (&'static str, &'static str) {
        match (self.purpose, self.field) {
            (Purpose::Setup, Field::Analysis) => ("Start scan", "Scan later"),
            (Purpose::Setup, Field::Work) => ("Continue", "Skip setup"),
            (Purpose::Setup, _) => ("Continue", "Back"),
            (Purpose::Settings, _) => ("Done", "Cancel"),
            (Purpose::Scan, _) => ("Save", "Cancel"),
        }
    }
    fn help(&self) -> String {
        let (primary, secondary) = self.buttons();
        let esc = if self.purpose == Purpose::Setup && self.field == Field::Work {
            "Skip"
        } else {
            "Back"
        };
        let arrows = if self.columns == 2 {
            "↑↓←→"
        } else {
            "↑↓"
        };
        if self.focus >= self.labels.len() {
            let action = if self.focus == self.labels.len() {
                primary
            } else {
                secondary
            };
            return format!("{arrows} Move  Enter {action}  Esc {esc}");
        }
        if self.field == Field::Analysis {
            return format!("↑↓ Move  Space Select  Enter {primary}  Esc {esc}");
        }
        format!("{arrows} Move  Enter/Space Toggle  a All/none  Tab {primary}  Esc {esc}")
    }
    pub(super) fn draw_page(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        area: Rect,
        footer: Rect,
    ) {
        self.draw(palette, frame, area);
        frame.render_widget(
            Span::styled(self.help(), Style::default().fg(palette.muted)),
            footer,
        );
    }
    fn draw(&mut self, palette: &Palette, frame: &mut Frame, mut area: Rect) {
        self.targets.clear();
        area.width = area.width.min(68);
        let count = self.labels.len();
        let setup = self.purpose == Purpose::Setup;
        let radio = self.field == Field::Analysis;
        let (step, title, hint) = match self.field {
            Field::Work => (
                1,
                "What do you do?",
                "Choose all that apply. We’ll suggest priorities for your work.",
            ),
            Field::Priorities => (
                2,
                "What would you like to improve?",
                "Choose all that apply. These suggestions appear first.",
            ),
            Field::Analysis => (
                3,
                "How should Gentrail analyze your sessions?",
                if self.agents.is_empty() {
                    "pi not found. Local checks need no AI."
                } else {
                    "Saving pi sends summaries to its provider on subsequent scans."
                },
            ),
        };
        let muted = Style::default().fg(palette.muted);
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let row = |y| Rect::new(area.x, area.y + y, area.width, 1).intersection(area);
        if setup && usize::from(area.width) >= title.len() + 8 {
            frame.render_widget(
                Paragraph::new(format!("{step} of 3"))
                    .alignment(Alignment::Right)
                    .style(muted),
                row(0),
            );
        }
        frame.render_widget(Span::styled(title, bold), row(0));
        let roomy = area.height >= 16 && usize::from(area.height) >= 5 + count * 2;
        let gap = u16::from(area.height >= 10);
        let hint_y = 1 + u16::from(roomy);
        let hint = if area.width < 60 && self.field == Field::Priorities {
            "Show these suggestions first."
        } else {
            hint
        };
        frame.render_widget(Span::styled(hint, muted), row(hint_y));
        let start = hint_y + 1 + gap;
        let available = usize::from(area.height.saturating_sub(start + gap + 1));
        self.columns = if available < count && area.width >= 66 && self.field == Field::Priorities {
            2
        } else {
            1
        };
        let rows = count.div_ceil(self.columns);
        let stride = if available >= 2 * rows - 1 { 2 } else { 1 };
        let visible = available.div_ceil(stride).min(rows);
        let offset = (self.focus.min(count - 1) / self.columns + 1).saturating_sub(visible);
        let width = area.width / self.columns as u16;
        for (i, label) in self.labels.iter().enumerate() {
            let r = i / self.columns;
            if !(offset..offset + visible).contains(&r) {
                continue;
            }
            let x = area.x + (i % self.columns) as u16 * width;
            let y = area.y + start + ((r - offset) * stride) as u16;
            let target = Rect::new(x, y, width, 1);
            let marker = if radio {
                ListMark::Radio(self.selected[i])
            } else {
                ListMark::Checkbox(self.selected[i])
            };
            frame.render_widget(
                palette.list_line(self.focus == i, Some(marker), label.as_str()),
                target,
            );
            self.targets.push((target, i));
        }
        let buttons = row(area.height.saturating_sub(1));
        if visible < rows {
            frame.render_widget(
                Paragraph::new(format!("{}–{} of {count}", offset + 1, offset + visible))
                    .alignment(Alignment::Right)
                    .style(muted),
                buttons,
            );
        }
        let (primary, secondary) = self.buttons();
        let scan_label;
        let primary = if setup
            && radio
            && let Some(agent) = self.agent()
        {
            scan_label = format!("Scan with {}", agent.label());
            scan_label.as_str()
        } else {
            primary
        };
        let mut column = buttons.x;
        for (i, label) in [(count, primary), (count + 1, secondary)] {
            let rect =
                Rect::new(column, buttons.y, label.len() as u16 + 2, 1).intersection(buttons);
            frame.render_widget(palette.action_line(self.focus == i, label), rect);
            self.targets.push((rect, i));
            column += rect.width + 3;
        }
    }
    pub(super) fn event(&mut self, event: &Event) -> Option<Choice> {
        let count = self.labels.len();
        let last = count + 1;
        let mut accept = false;
        match event {
            Event::Resize(..) => {
                self.targets.clear();
                return None;
            }
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Esc => return Some(Choice::Cancel),
                KeyCode::Enter => accept = true,
                KeyCode::Char(' ') => {}
                KeyCode::Char('a') if self.field != Field::Analysis => {
                    let all = self.selected.iter().all(|&on| on);
                    self.selected.fill(!all);
                    return None;
                }
                code => {
                    self.focus = match code {
                        KeyCode::Tab if self.focus < count => count,
                        KeyCode::Tab => (self.focus + 1) % (last + 1),
                        KeyCode::BackTab if self.focus < count => last,
                        KeyCode::BackTab => self.focus - 1,
                        KeyCode::Down | KeyCode::Char('j') => (self.focus + self.columns).min(last),
                        KeyCode::Up | KeyCode::Char('k') => self.focus.saturating_sub(self.columns),
                        KeyCode::Left => self.focus.saturating_sub(1),
                        KeyCode::Right => (self.focus + 1).min(last),
                        KeyCode::Home => 0,
                        KeyCode::End => last,
                        _ => return None,
                    };
                    self.targets.clear();
                    return None;
                }
            },
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                self.focus = self
                    .targets
                    .iter()
                    .find(|(rect, _)| rect.contains(Position::new(mouse.column, mouse.row)))?
                    .1;
            }
            _ => return None,
        }
        self.targets.clear();

        if self.focus == last {
            return Some(
                if self.purpose == Purpose::Setup && self.field == Field::Analysis {
                    Choice::Later
                } else {
                    Choice::Cancel
                },
            );
        }
        if self.focus == count {
            return Some(Choice::Save);
        }
        if self.field == Field::Analysis {
            self.selected.fill(false);
            self.selected[self.focus] = true;
            if accept {
                return Some(Choice::Save);
            }
        } else {
            self.selected[self.focus] = !self.selected[self.focus];
        }
        None
    }
}
#[cfg(test)]
#[path = "tui_priorities_tests.rs"]
mod tests;
