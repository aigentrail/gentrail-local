use super::*;

impl App {
    pub(super) fn draw_home(&mut self, frame: &mut Frame, area: Rect) {
        let palette = &self.palette;
        let muted = Style::default().fg(palette.muted);
        let (summary, date) = match &self.scan {
            ScanState::Ready(report) => {
                let count = report.open_suggestions();
                let partial = report.coverage.uncertain();
                (
                    if count == 0 {
                        result_title(report).into()
                    } else {
                        format!(
                            "{count} open suggestion{}",
                            if count == 1 { "" } else { "s" }
                        )
                    },
                    Some((
                        format!(
                            "{}  {} UTC",
                            if partial { "Partial scan" } else { "Last scan" },
                            report.window_end_exclusive.format("%d %b %Y")
                        ),
                        partial,
                    )),
                )
            }
            ScanState::Idle => ("Review your last 30 days of local sessions".into(), None),
            ScanState::Loading(..) => ("Scanning local sessions…".into(), None),
            ScanState::Failed(_) => ("Scan unavailable".into(), None),
        };
        let mut area = area;
        if let ScanState::Ready(report) = &self.scan
            && area.width >= 96
            && area.height >= 8
        {
            let [menu, overview] =
                Layout::horizontal([Constraint::Length(43), Constraint::Min(0)]).areas(area);
            if self.draw_activity(frame, overview, report) {
                area = menu;
            }
        }
        let gap = u16::from(area.height >= 10);
        let row = |y| Rect::new(area.x, area.y + y, area.width, 1).intersection(area);
        frame.render_widget(Paragraph::new(summary), row(0));
        for (i, (control, key)) in HOME_CONTROLS.into_iter().enumerate() {
            let label = self.home_label(control);
            let selected = i == self.home_selected;
            let target = row(1 + gap + i as u16);
            frame.render_widget(palette.list_line(selected, None, label.as_str()), target);
            if label.chars().count() + 6 <= usize::from(target.width) {
                frame.render_widget(
                    Paragraph::new(key.to_string()).style(if selected {
                        section_style(palette)
                    } else {
                        muted
                    }),
                    Rect {
                        x: target.right() - 4,
                        width: 1,
                        ..target
                    },
                );
            }
            self.targets.controls[i] = Some((target, control));
        }
        let y = HOME_CONTROLS.len() as u16 + 1 + 2 * gap;
        if let Some((date, partial)) = date
            && y + 1 < area.height
        {
            frame.render_widget(
                Paragraph::new(date).style(if partial {
                    muted.fg(palette.warning)
                } else {
                    muted
                }),
                row(y),
            );
        }
        frame.render_widget(
            Paragraph::new(analysis_label(self.preferred)).style(muted),
            row(if y + 1 < area.height { y + 1 } else { y }),
        );
        self.targets.guardrails = Rect::default();
        if y + 2 < area.height {
            let target = row(y + 2);
            let label = self.guardrails.label();
            let style = match &self.guardrails {
                guardrails::Status::Unavailable(_) => muted.fg(palette.warning),
                status if status.active() => muted.fg(palette.success),
                _ => muted,
            };
            if label.chars().count() + 6 <= usize::from(target.width) {
                frame.render_widget(
                    Paragraph::new("g").style(muted),
                    Rect {
                        x: target.right() - 4,
                        width: 1,
                        ..target
                    },
                );
            }
            frame.render_widget(Paragraph::new(label).style(style), target);
            self.targets.guardrails = target;
        }
        if area.height >= y + 10 {
            self.draw_highlights(
                frame,
                Rect::new(area.x, area.y + y + 4, area.width, area.height - y - 4),
            );
        }
    }
}
#[derive(Default)]
pub(super) struct Commands {
    pub(super) choices: Vec<(&'static str, KeyCode)>,
    pub(super) selected: usize,
    pub(super) rows: Vec<(Rect, KeyCode)>,
}

impl App {
    pub(super) fn command_rows(&self) -> Vec<(&'static str, KeyCode)> {
        use KeyCode::{Char, Esc};
        if self.recommendations.in_detail() {
            return self.recommendations.commands();
        }
        let mut rows = Vec::new();
        if self.view == View::Home {
            rows.push((
                if matches!(&self.scan,ScanState::Ready(a) if a.open_suggestions()==0) {
                    "Review coverage"
                } else if matches!(self.scan, ScanState::Ready(_)) {
                    "View suggestions"
                } else {
                    "Open scan"
                },
                Char('1'),
            ));
        } else {
            if self.scan_tabs_visible() {
                if self.view == View::Recommendations {
                    rows.extend(self.recommendations.commands());
                } else {
                    rows.push(("Review scan with agent", Char('g')));
                    rows.push(("Local guardrails", Char('G')));
                }
            }
            if workspace::available(&self.configuration.home) {
                rows.push(("From your workspace", Char('w')));
            }
            rows.push(("Home", Esc));
        }
        rows.extend([
            (
                if matches!(self.scan, ScanState::Ready(_)) {
                    "Scan again"
                } else {
                    "Run scan"
                },
                Char('r'),
            ),
            ("Settings", Char('s')),
        ]);
        if self.view == View::Home {
            rows.extend([
                ("Agent hooks", Char('h')),
                ("Local guardrails", Char('g')),
                ("Protection activity", Char('a')),
                ("Check / redact PII", Char('3')),
                ("Connect / Update", Char('4')),
            ]);
        }
        rows.push(("Quit", Char('q')));
        rows
    }
}
impl Commands {
    pub(super) fn draw(&mut self, frame: &mut Frame, palette: &Palette) {
        let choices = &self.choices;
        self.rows.clear();
        let mut area = frame.area();
        let width = area.width.min(42);
        let height = area.height.min(choices.len() as u16 + 5);
        area.x += area.width.saturating_sub(width) / 2;
        area.y += area.height.saturating_sub(height) / 2;
        area.width = width;
        area.height = height;
        let visible = usize::from(height.saturating_sub(5));
        self.selected = self.selected.min(choices.len().saturating_sub(1));
        let first = (self.selected + 1).saturating_sub(visible);

        draw_header(
            palette,
            frame,
            area,
            &format!("Commands    {} of {}", self.selected + 1, choices.len()),
        );
        for (i, (label, code)) in choices
            .iter()
            .copied()
            .enumerate()
            .skip(first)
            .take(visible)
        {
            let row = Rect::new(area.x, area.y + 2 + (i - first) as u16, width, 1);
            let selected = i == self.selected;
            frame.render_widget(
                Paragraph::new(format!(
                    "{} {label:<33}{code:>4}",
                    if selected { "›" } else { " " }
                ))
                .style(Style::default().fg(if selected {
                    palette.accent
                } else {
                    palette.text
                })),
                row,
            );
            self.rows.push((row, code));
        }
        frame.render_widget(
            Paragraph::new("↑↓ Move    Enter Select    Esc Back")
                .style(Style::default().fg(palette.muted)),
            Rect::new(area.x, area.bottom() - 1, width, 1),
        );
    }
}
