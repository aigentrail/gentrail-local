use super::onboarding::Profile;
use super::*;
use gentrail_core::preferences::{GOALS, WORK};

pub(super) enum Choice {
    Save,
    Cancel,
}
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Purpose {
    Scan,
    Settings,
}
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Field {
    Work,
    Priorities,
    Analysis,
    Protection,
}

enum Selection {
    Work([bool; WORK.len()]),
    Priorities([bool; GOALS.len()]),
    Analysis {
        choices: Vec<Option<fix::Agent>>,
        selected: Option<fix::Agent>,
    },
    Protection(gentrail_guard::protection::Mode),
}

impl Selection {
    fn checkboxes(&mut self) -> Option<&mut [bool]> {
        match self {
            Self::Work(values) => Some(values),
            Self::Priorities(values) => Some(values),
            Self::Analysis { .. } | Self::Protection(_) => None,
        }
    }
    fn checked(&self, index: usize) -> bool {
        match self {
            Self::Work(values) => values[index],
            Self::Priorities(values) => values[index],
            Self::Analysis { choices, selected } => choices[index] == *selected,
            Self::Protection(mode) => gentrail_guard::protection::Mode::ALL[index] == *mode,
        }
    }
    fn is_radio(&self) -> bool {
        matches!(self, Self::Analysis { .. } | Self::Protection(_))
    }
}

pub(super) struct Picker {
    purpose: Purpose,
    labels: Vec<String>,
    selection: Selection,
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
        let selection = match field {
            Field::Work => Selection::Work(WORK.map(|w| profile.work.contains(&w))),
            Field::Priorities => Selection::Priorities(GOALS.map(|g| profile.goals.contains(&g))),
            Field::Analysis => Selection::Analysis {
                choices: std::iter::once(None)
                    .chain(agents.iter().copied().map(Some))
                    .collect(),
                selected: profile
                    .agent
                    .filter(|a| purpose == Purpose::Settings && agents.contains(a)),
            },
            Field::Protection => Selection::Protection(profile.protection),
        };
        let labels: Vec<_> = match &selection {
            Selection::Work(_) => WORK.iter().map(|w| w.label().to_owned()).collect(),
            Selection::Priorities(_) => GOALS.iter().map(|g| g.label().to_owned()).collect(),
            Selection::Analysis { choices, .. } => {
                choices.iter().copied().map(analysis_label).collect()
            }
            Selection::Protection(_) => gentrail_guard::protection::Mode::ALL
                .iter()
                .map(|mode| mode.label().to_owned())
                .collect(),
        };
        let focus = if selection.is_radio() {
            (0..labels.len())
                .find(|&i| selection.checked(i))
                .unwrap_or_default()
        } else {
            0
        };
        Self {
            purpose,
            labels,
            selection,
            focus,
            columns: 1,
            targets: Vec::new(),
        }
    }
    pub(super) fn apply(&self, profile: &mut Profile) {
        match &self.selection {
            Selection::Work(values) => {
                profile.work = WORK
                    .into_iter()
                    .zip(values)
                    .filter_map(|(w, &on)| on.then_some(w))
                    .collect()
            }
            Selection::Priorities(values) => {
                profile.goals = GOALS
                    .into_iter()
                    .zip(values)
                    .filter_map(|(g, &on)| on.then_some(g))
                    .collect()
            }
            Selection::Analysis { selected, .. } => profile.agent = *selected,
            Selection::Protection(mode) => profile.protection = *mode,
        }
    }
    fn buttons(&self) -> (&'static str, &'static str) {
        match self.purpose {
            Purpose::Settings => ("Done", "Cancel"),
            Purpose::Scan => ("Save", "Cancel"),
        }
    }
    fn help(&self) -> String {
        let (primary, secondary) = self.buttons();
        let esc = "Back";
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
        if self.selection.is_radio() {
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
        let radio = self.selection.is_radio();
        let (title, hint) = match &self.selection {
            Selection::Work(_) => (
                "What do you do?",
                "Choose all that apply. This helps rank suggestions.",
            ),
            Selection::Priorities(_) => (
                "What would you like to improve?",
                "Choose all that apply. These suggestions appear first.",
            ),
            Selection::Analysis { choices, .. } => (
                "Choose a model harness",
                if choices.len() == 1 {
                    "No eligible CLI found on PATH. Install Claude Code, Codex, pi, omp, or agy."
                } else {
                    "Select which installed agent reviews scan evidence."
                },
            ),
            Selection::Protection(_) => (
                "Pi data protection?",
                "Applies across projects. Block and Ask also check tool arguments. Ask lets you allow the original value once. Restart pi after saving.",
            ),
        };
        let muted = Style::default().fg(palette.muted);
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let row = |y| Rect::new(area.x, area.y + y, area.width, 1).intersection(area);
        frame.render_widget(Span::styled(title, bold), row(0));
        let roomy = area.height >= 16 && usize::from(area.height) >= 5 + count * 2;
        let gap = u16::from(
            area.height >= 10
                && (!matches!(self.selection, Selection::Protection(_)) || area.height >= 15),
        );
        let hint_y = 1 + u16::from(roomy);
        let hint = if matches!(self.selection, Selection::Protection(_)) && area.height < 10 {
            "All pi projects. Restart pi."
        } else if area.width < 60 && matches!(self.selection, Selection::Priorities(_)) {
            "Show these suggestions first."
        } else {
            hint
        };
        let hint_lines = Paragraph::new(hint)
            .wrap(Wrap { trim: true })
            .line_count(area.width)
            .max(1) as u16;
        let hint_area =
            Rect::new(area.x, area.y + hint_y, area.width, hint_lines).intersection(area);
        frame.render_widget(
            Paragraph::new(hint).wrap(Wrap { trim: true }).style(muted),
            hint_area,
        );
        let start = hint_y + hint_lines + gap;
        let available = usize::from(area.height.saturating_sub(start + gap + 1));
        self.columns = if available < count
            && area.width >= 66
            && matches!(self.selection, Selection::Priorities(_))
        {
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
                Some(ListMark::Radio(self.selection.checked(i)))
            } else {
                Some(ListMark::Checkbox(self.selection.checked(i)))
            };
            frame.render_widget(
                palette.list_line(self.focus == i, marker, label.as_str()),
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
                KeyCode::Char('a') => {
                    let values = self.selection.checkboxes()?;
                    let all = values.iter().all(|&on| on);
                    values.fill(!all);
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
            return Some(Choice::Cancel);
        }
        if self.focus == count {
            return Some(Choice::Save);
        }
        match &mut self.selection {
            Selection::Analysis { choices, selected } => *selected = choices[self.focus],
            Selection::Protection(mode) => {
                *mode = gentrail_guard::protection::Mode::ALL[self.focus]
            }
            other => {
                let values = other.checkboxes()?;
                values[self.focus] = !values[self.focus];
                return None;
            }
        }
        accept.then_some(Choice::Save)
    }
}
#[cfg(test)]
#[path = "tui_priorities_tests.rs"]
mod tests;
