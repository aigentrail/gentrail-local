use super::onboarding::{Profile, Protection};
use super::*;
use crate::preferences::{GOALS, WORK};
use crate::{hooks::Agent as HookAgent, protection::Mode as ProtectionMode};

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
    Protection,
}

impl Field {
    fn is_radio(self) -> bool {
        matches!(self, Self::Analysis | Self::Protection)
    }
}

pub(super) struct Picker {
    field: Field,
    purpose: Purpose,
    labels: Vec<String>,
    selected: Vec<bool>,
    agents: Vec<fix::Agent>,
    custom: Vec<(HookAgent, ProtectionMode)>,
    scan_agent: Option<fix::Agent>,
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
                            == profile.agent.filter(|agent| {
                                purpose == Purpose::Settings && agents.contains(agent)
                            }),
                    )
                })
                .unzip(),
            Field::Protection => crate::protection::Mode::ALL
                .into_iter()
                .map(|mode| (mode.label().to_owned(), mode == profile.protection))
                .unzip(),
        };
        let focus = if field.is_radio() {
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
            custom: Vec::new(),
            scan_agent: profile.agent,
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
    pub(super) fn protection_choices(&mut self, agents: &[HookAgent]) {
        let mut labels = vec!["No changes".into()];
        if !agents.is_empty() {
            labels.push(match agents {
                [agent] => format!("Block in {}", agent.label()),
                [_, _] => "Block in both agents".into(),
                _ => format!("Block in all {} agents", agents.len()),
            });
            if agents != [HookAgent::Codex] {
                labels.push("Customize by agent…".into());
            }
        }
        self.labels = labels;
        self.selected = vec![false; self.labels.len()];
        self.selected[0] = true;
        self.focus = 0;
    }
    pub(super) fn customizing(&self) -> bool {
        !self.custom.is_empty()
    }
    pub(super) fn finish_protection(&mut self, agents: &[HookAgent]) -> Option<Protection> {
        if self.customizing() {
            return Some(
                if self
                    .custom
                    .iter()
                    .all(|(_, mode)| *mode == ProtectionMode::Off)
                {
                    Protection::Keep
                } else {
                    Protection::Configure(self.custom.clone())
                },
            );
        }
        match self.selected_index() {
            0 => Some(Protection::Keep),
            1 => Some(Protection::Configure(
                agents.iter().map(|&a| (a, ProtectionMode::Block)).collect(),
            )),
            _ => {
                self.custom = agents.iter().map(|&a| (a, ProtectionMode::Off)).collect();
                self.labels = agents
                    .iter()
                    .map(|a| format!("{}: Off", a.label()))
                    .collect();
                self.focus = 0;
                self.targets.clear();
                None
            }
        }
    }
    fn cycle_mode(&mut self, backwards: bool) {
        use ProtectionMode::*;
        let (agent, mode) = &mut self.custom[self.focus];
        let mut modes = [Off, Block, Ask, Tokenize, Redact, Warn];
        if backwards {
            modes.reverse();
        }
        *mode = modes
            .into_iter()
            .cycle()
            .take(modes.len() * 2)
            .skip_while(|m| m != mode)
            .skip(1)
            .find(|m| m.supported_by(*agent))
            .unwrap_or(Off);
        let label = match mode {
            Ask if matches!(agent, HookAgent::Claude | HookAgent::Agy) => "Ask on tool calls",
            Ask => "Ask before sharing",
            _ => mode.label(),
        };
        self.labels[self.focus] = format!("{}: {label}", agent.label());
    }
    pub(super) fn selected_index(&self) -> usize {
        self.selected.iter().position(|&on| on).unwrap_or_default()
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
            Field::Protection if self.purpose == Purpose::Setup => {}
            Field::Protection => profile.protection = self.protection_mode(),
        }
    }
    fn agent(&self) -> Option<fix::Agent> {
        self.agents
            .iter()
            .zip(self.selected.iter().skip(1))
            .find_map(|(agent, &on)| on.then_some(*agent))
    }
    fn protection_mode(&self) -> crate::protection::Mode {
        crate::protection::Mode::ALL
            .into_iter()
            .zip(&self.selected)
            .find_map(|(mode, &on)| on.then_some(mode))
            .unwrap_or(crate::protection::Mode::Off)
    }
    fn focus_on_customize(&self) -> bool {
        self.purpose == Purpose::Setup
            && self.field == Field::Protection
            && !self.customizing()
            && self.labels.len() == 3
            && self.focus == 2
    }
    fn buttons(&self) -> (&'static str, &'static str) {
        match (self.purpose, self.field) {
            (Purpose::Setup, Field::Protection) => ("Start scan", "Scan later"),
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
        if self.customizing() {
            return "↑↓ Agent  ←→ Mode  Tab Actions  Esc Back".into();
        }
        if self.focus_on_customize() {
            return "↑↓ Move  Enter Customize  Esc Back".into();
        }
        if self.field.is_radio() {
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
        let radio = self.field.is_radio();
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
                    "No supported reviewer found. Local checks need no AI."
                } else {
                    "AI review sends summaries to its provider on subsequent scans."
                },
            ),
            Field::Protection if self.customizing() => (
                4,
                "Customize protection",
                "Ask lets you send a match unchanged. Applies across projects. Restart agents after saving.",
            ),
            Field::Protection if setup => (
                4,
                "Protect sensitive data?",
                if count == 1 {
                    "No new agents found on PATH. Manage protection later in Agent hooks."
                } else {
                    "Applies across projects. Restart agents and review hook trust after saving."
                },
            ),
            Field::Protection => (
                4,
                "Pi data protection?",
                "Applies across projects. Block and Ask also check tool arguments. Ask lets you share a match unchanged. Restart pi after saving.",
            ),
        };
        let muted = Style::default().fg(palette.muted);
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let row = |y| Rect::new(area.x, area.y + y, area.width, 1).intersection(area);
        if setup && usize::from(area.width) >= title.len() + 8 {
            frame.render_widget(
                Paragraph::new(format!("{step} of 4"))
                    .alignment(Alignment::Right)
                    .style(muted),
                row(0),
            );
        }
        frame.render_widget(Span::styled(title, bold), row(0));
        let roomy = area.height >= 16 && usize::from(area.height) >= 5 + count * 2;
        let gap =
            u16::from(area.height >= 10 && (self.field != Field::Protection || area.height >= 15));
        let hint_y = 1 + u16::from(roomy);
        let hint = if self.field == Field::Protection && area.height < 10 {
            if setup {
                "All projects. Restart agents and review hook trust."
            } else {
                "All pi projects. Restart pi."
            }
        } else if area.width < 60 && self.field == Field::Priorities {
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
            let marker = if self.customizing() {
                None
            } else if radio {
                Some(ListMark::Radio(self.selected[i]))
            } else {
                Some(ListMark::Checkbox(self.selected[i]))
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
        let scan_label;
        let primary = if setup
            && self.field == Field::Protection
            && let Some(agent) = self.scan_agent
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
                KeyCode::Left | KeyCode::Right if self.customizing() && self.focus < count => {
                    self.cycle_mode(key.code == KeyCode::Left);
                    return None;
                }
                KeyCode::Enter => accept = true,
                KeyCode::Char(' ') => {}
                KeyCode::Char('a') if !self.field.is_radio() => {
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
                if self.purpose == Purpose::Setup && self.field == Field::Protection {
                    Choice::Later
                } else {
                    Choice::Cancel
                },
            );
        }
        if self.focus == count {
            return Some(Choice::Save);
        }
        if self.customizing() {
            self.cycle_mode(false);
            return None;
        }
        if self.field.is_radio() {
            self.selected.fill(false);
            self.selected[self.focus] = true;
            if accept || self.focus_on_customize() {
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
