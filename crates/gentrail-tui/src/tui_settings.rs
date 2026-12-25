use super::navigation::widgets::{
    draw_menu_rows, draw_menu_split, hit_test, list_window, render_block, wrap_step,
};
use super::priorities::{Choice, Field, Picker, Purpose};
use super::*;
use gentrail_core::presidio::{Client, Settings as Detection};

const LOOPBACK_HINT: &str = "Enter a loopback URL, for example http://127.0.0.1:5002";

fn join_labels<T>(items: &[T], label: impl Fn(&T) -> &'static str, empty: &str) -> String {
    if items.is_empty() {
        empty.to_owned()
    } else {
        items.iter().map(label).collect::<Vec<_>>().join(", ")
    }
}

// Returning users edit a draft. Only the overview's Save changes writes it.
enum Page {
    Overview,
    Detection {
        draft: Detection,
        editing: bool,
        probe: Option<Receiver<Result<(), String>>>,
        status: &'static str,
    },
    Edit(Field, Picker),
}

pub(super) enum Outcome {
    Stay,
    Cancel,
    Save(onboarding::Profile, bool),
}

pub(super) struct Settings {
    profile: onboarding::Profile,
    original: onboarding::Profile,
    page: Page,
    focus: usize,
    reviewers: Vec<fix::Agent>,
    targets: Vec<(Rect, usize)>,
    wide: bool,
    pub(super) error: Option<String>,
}

impl Settings {
    pub(super) fn new(profile: onboarding::Profile) -> Self {
        let reviewers: Vec<_> = fix::reviewers()
            .into_iter()
            .map(|installed| installed.agent)
            .collect();
        Self {
            original: profile.clone(),
            profile,
            page: Page::Overview,
            focus: 0,
            reviewers,
            targets: Vec::new(),
            wide: false,
            error: None,
        }
    }

    pub(super) fn can_navigate(&self) -> bool {
        matches!(self.page, Page::Overview) && self.profile == self.original
    }

    pub(super) fn heading(&self) -> &'static str {
        match self.page {
            Page::Overview => "gentrail / Settings",
            Page::Detection { .. } => "gentrail / Settings / PII detection",
            Page::Edit(Field::Work, _) => "gentrail / Settings / Work",
            Page::Edit(Field::Analysis, _) => "gentrail / Settings / Analysis",
            Page::Edit(Field::Priorities, _) => "gentrail / Settings / Priorities",
            Page::Edit(Field::Protection, _) => "gentrail / Settings / Data protection",
        }
    }

    pub(super) fn scan_changed(&self) -> bool {
        self.profile.presidio.scan_origin() != self.original.presidio.scan_origin()
    }

    pub(super) fn editing_endpoint(&self) -> bool {
        matches!(self.page, Page::Detection { editing: true, .. })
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
        if let Page::Detection { draft, editing, .. } = &mut self.page
            && *editing
        {
            if let Event::Key(key) = event
                && key.kind == KeyEventKind::Press
            {
                match key.code {
                    KeyCode::Enter | KeyCode::Esc => *editing = false,
                    KeyCode::Backspace => {
                        draft.origin.pop();
                    }
                    KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        draft.origin.clear()
                    }
                    KeyCode::Char(c) if c.is_ascii_graphic() && draft.origin.len() < 4096 => {
                        draft.origin.push(c)
                    }
                    _ => {}
                }
            } else if let Event::Paste(text) = event
                && text.bytes().all(|b| b.is_ascii_graphic())
                && draft.origin.len().saturating_add(text.len()) <= 4096
            {
                draft.origin.push_str(text);
            }
            return Outcome::Stay;
        }
        let count = if matches!(self.page, Page::Detection { .. }) {
            6
        } else {
            7
        };
        let focus = &mut self.focus;
        let activate = match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Esc if matches!(self.page, Page::Detection { .. }) => {
                    self.page = Page::Overview;
                    self.targets.clear();
                    self.focus = 4;
                    return Outcome::Stay;
                }
                KeyCode::Esc => return Outcome::Cancel,
                KeyCode::Up
                | KeyCode::BackTab
                | KeyCode::Char('k')
                | KeyCode::Down
                | KeyCode::Tab
                | KeyCode::Char('j') => {
                    let delta = if matches!(
                        key.code,
                        KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k')
                    ) {
                        -1
                    } else {
                        1
                    };
                    *focus = wrap_step(*focus, count, delta);
                    if self.wide && matches!(self.page, Page::Overview) && *focus == 3 {
                        *focus = if delta < 0 { 2 } else { 4 };
                    }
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
                let Some(index) = hit_test(&self.targets, *mouse) else {
                    return Outcome::Stay;
                };
                *focus = index;
                true
            }
            _ => false,
        };
        self.targets.clear();
        if !activate {
            return Outcome::Stay;
        }
        self.error = None;
        if let Page::Detection {
            draft,
            editing,
            probe,
            status,
        } = &mut self.page
        {
            match self.focus {
                0 => {
                    *editing = true;
                    *status = "";
                    *probe = None;
                }
                1 => draft.scans = !draft.scans,
                2 => draft.text_checks = !draft.text_checks,
                3 => draft.hooks = !draft.hooks,
                4 if probe.is_none() => {
                    let Ok(client) = Client::with_timeout(&draft.origin, Duration::from_secs(3))
                    else {
                        *status = LOOPBACK_HINT;
                        return Outcome::Stay;
                    };
                    let (sender, receiver) = mpsc::sync_channel(1);
                    if std::thread::Builder::new()
                        .name("presidio-test".into())
                        .spawn(move || {
                            let _ =
                                sender.send(client.detect("Gentrail connection test").map(|_| ()));
                        })
                        .is_ok()
                    {
                        *status = "Testing with sample text…";
                        *probe = Some(receiver);
                    } else {
                        *status = "Cannot start connection test.";
                    }
                }
                5 => {
                    if Client::new(&draft.origin).is_err() {
                        *status = LOOPBACK_HINT;
                        return Outcome::Stay;
                    }
                    self.profile.presidio = draft.clone();
                    self.page = Page::Overview;
                    self.focus = 5;
                }
                _ => {}
            }
            return Outcome::Stay;
        }
        let field = match self.focus {
            0 => Field::Work,
            1 => Field::Priorities,
            2 => Field::Analysis,
            3 => Field::Protection,
            4 => {
                self.page = Page::Detection {
                    draft: self.profile.presidio.clone(),
                    editing: false,
                    probe: None,
                    status: "",
                };
                self.focus = 0;
                return Outcome::Stay;
            }
            5 => {
                let changed = self.profile.protection != self.original.protection;
                return Outcome::Save(self.profile.clone(), changed);
            }
            6 => return Outcome::Cancel,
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
        let muted = palette.muted();
        if let Page::Edit(_, picker) = &mut self.page {
            picker.draw_page(palette, frame, body, footer);
            return;
        }

        if let Page::Detection {
            draft,
            editing,
            probe,
            status,
        } = &mut self.page
        {
            if let Some(receiver) = probe {
                match receiver.try_recv() {
                    Err(TryRecvError::Empty) => {}
                    result => {
                        *status = if matches!(result, Ok(Ok(()))) {
                            "Connected to Presidio."
                        } else {
                            "Connection failed. Check the URL and analyzer."
                        };
                        *probe = None;
                    }
                }
            }
            let mark = |enabled| if enabled { "[x]" } else { "[ ]" };
            let controls = [
                format!(
                    "Endpoint: {}{}",
                    draft.origin,
                    if *editing { "_" } else { "" }
                ),
                format!(
                    "{} Session scans (assistant and tool outputs)",
                    mark(draft.scans)
                ),
                format!(
                    "{} Text checks and redaction (CLI and TUI)",
                    mark(draft.text_checks)
                ),
                format!(
                    "{} Hooks (prompts, tool inputs and results)",
                    mark(draft.hooks)
                ),
                "Test connection".into(),
                "Done".into(),
            ];
            let row = |offset| Rect::new(body.x, body.y + offset, body.width, 1).intersection(body);
            frame.render_widget(
                Span::styled(
                    "Checked items send full text to Presidio. Built-in checks stay on.",
                    muted,
                ),
                row(0),
            );
            let visible = usize::from(body.height.saturating_sub(2));
            let first = list_window(self.focus, visible);
            for (i, label) in controls.iter().enumerate().skip(first).take(visible) {
                let area = row((i - first + 1) as u16);
                let line = palette.action_line(self.focus == i, label);
                let scroll = if i == 0 {
                    line.width().saturating_sub(area.width as usize) as u16
                } else {
                    0
                };
                frame.render_widget(Paragraph::new(line).scroll((0, scroll)), area);
                self.targets.push((area, i));
            }
            frame.render_widget(
                Span::styled(*status, muted),
                row(body.height.saturating_sub(1)),
            );
            let hint = if *editing {
                "Ctrl+U Clear  Enter Finish editing"
            } else {
                "↑↓ Move  Enter Select  Esc Discard  Done returns to Settings"
            };
            frame.render_widget(Span::styled(hint, muted), footer);
            return;
        }
        let work = join_labels(&self.profile.work, |w| w.label(), "Not specified");
        let goals = join_labels(&self.profile.goals, |g| g.label(), "Default ranking");
        let analysis = match self.profile.agent {
            Some(a) if !self.reviewers.contains(&a) => format!("{} unavailable", a.label()),
            agent => analysis_label(agent),
        };
        let detection = &self.profile.presidio;
        let label = if detection.scans || detection.text_checks || detection.hooks {
            "Built-in + Presidio"
        } else {
            "Built-in"
        };
        let split = body.width >= 104 && body.height >= 12;
        self.wide = split;
        if split {
            let (detail_area, controls) = draw_menu_split(frame, palette, body, "Settings");
            let fields = [
                (
                    0,
                    "Work",
                    work.as_str(),
                    "Describe your stack or workflow so suggestions match your project.",
                ),
                (
                    1,
                    "Priorities",
                    goals.as_str(),
                    "Order suggestions by the outcomes you care about most.",
                ),
                (
                    2,
                    "Analysis",
                    analysis.as_str(),
                    "Choose which local agent harness reviews scan evidence.",
                ),
                (
                    4,
                    "PII detection",
                    label,
                    "Use built-in detectors or connect a local Presidio endpoint.",
                ),
            ];
            let stride: u16 = if controls.height >= 16 { 2 } else { 1 };
            draw_menu_rows(
                frame,
                palette,
                controls,
                stride,
                self.focus,
                fields.iter().map(|&(idx, name, _, _)| (idx, name)),
                &mut self.targets,
            );
            let actions_y = controls.y + fields.len() as u16 * stride + 1;
            let actions_bounds = Rect::new(
                controls.x,
                actions_y,
                controls.width,
                controls.bottom().saturating_sub(actions_y),
            );
            draw_menu_rows(
                frame,
                palette,
                actions_bounds,
                stride,
                self.focus,
                [(5, "Save"), (6, "Cancel")],
                &mut self.targets,
            );
            let selected_field = fields
                .iter()
                .find(|(idx, _, _, _)| *idx == self.focus)
                .copied()
                .unwrap_or(fields[0]);
            let card_rect = Rect {
                width: detail_area.width.min(84),
                height: 9_u16.min(detail_area.height),
                ..detail_area
            };
            let inner = render_block(frame, panel(palette, selected_field.1), card_rect);
            frame.render_widget(
                Paragraph::new(vec![
                    Line::styled(selected_field.2, palette.bold()),
                    Line::raw(""),
                    Line::styled(selected_field.3, muted),
                ])
                .wrap(Wrap { trim: true }),
                inner,
            );
            draw_key_footer(frame, footer, palette, NAV_FOOTER_ITEMS);
            return;
        }
        let (title, help) = match self.focus {
            0 => (
                "Your work",
                "Select the kinds of work you do. Gentrail uses them to rank suggestions, not to filter session history.",
            ),
            1 => (
                "What comes first",
                "Choose which kinds of suggestions appear first. Other findings stay available.",
            ),
            2 => (
                "Who reviews a scan?",
                "Local analysis runs on this computer. An AI reviewer sends scan summaries to its provider on subsequent scans.",
            ),
            3 => (
                "Sensitive data in pi",
                "This setting applies across projects. Restart pi after saving. Manage other agents under Agent hooks.",
            ),
            4 => (
                "Personal data checks",
                "Built-in checks run locally. Enabling Presidio sends the full text of the selected checks to its endpoint.",
            ),
            5 => (
                "Save this draft",
                "Save the choices shown here. Changing scan detection requires a new scan.",
            ),
            6 => (
                "Discard this draft",
                "Leave Settings without changing your saved preferences.",
            ),
            _ => unreachable!("settings focus"),
        };
        let body = contextual_panel(
            frame,
            body,
            palette,
            vec![
                Line::styled(title, section_style(palette)),
                Line::raw(""),
                Line::raw(help),
            ],
        );
        let (body, buttons) = action_layout(body, 2);
        let fields_height = body.height.saturating_sub(1);
        let gap = u16::from(fields_height >= 10);
        let fields = [
            ("Work", work.as_str()),
            ("Priorities", goals.as_str()),
            ("Analysis", analysis.as_str()),
            ("Pi protection", self.profile.protection.label()),
            ("PII detection", label),
        ];
        let visible = usize::from(fields_height).min(fields.len()).max(1);
        let first = list_window(self.focus.min(fields.len() - 1), visible);
        let height =
            (fields_height.saturating_sub(visible as u16 * gap) / visible as u16).clamp(1, 4);
        let mut y = body.y;
        let field_limit = body.bottom().saturating_sub(1);
        for (index, (label, value)) in fields.into_iter().enumerate().skip(first).take(visible) {
            if y >= field_limit {
                break;
            }
            let lines = Paragraph::new(value)
                .wrap(Wrap { trim: true })
                .line_count(body.width.saturating_sub(17));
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
            let lines = lines.min(field_limit - y);
            let area = Rect::new(body.x, y, body.width, lines);
            self.field(palette, frame, area, index, label, value);
            y = area.bottom() + gap;
        }
        let status = Rect::new(body.x, body.bottom() - 1, body.width, 1);
        draw_key_footer(
            frame,
            footer,
            palette,
            &[("↑↓", "move"), ("⏎", "edit or select"), ("esc", "cancel")],
        );
        let message = self
            .error
            .as_deref()
            .unwrap_or(if self.profile == self.original {
                if self.profile.agent.is_some() {
                    "AI review sends summaries to its provider on subsequent scans."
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
            let index = 5 + row;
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
        let style = if selected {
            palette.accent_bold()
        } else {
            palette.text()
        };
        let [label_area, value_area] =
            Layout::horizontal([Constraint::Length(17), Constraint::Min(0)]).areas(area);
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
