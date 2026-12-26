pub(super) mod widgets;

use super::*;
use ratatui::widgets::{BorderType, Borders};
use widgets::{plural, render_block, wrap_step};

const NAV_BAR_HEIGHT: u16 = 2;
const NAV_LOGO_BAR_HEIGHT: u16 = 9;
const GENTRAIL_LOGO: [&str; 5] = [
    " ══════  ███████ ███    ██ ████████ ██████   █████  ██ ██      ",
    "══       ██      ████   ██    ██    ██   ██ ██   ██ ██ ██      ",
    "══   ═══ █████   ██ ██  ██    ██    ██████  ███████ ██ ██      ",
    "══    ══ ██      ██  ██ ██    ██    ██   ██ ██   ██ ██ ██      ",
    " ══════  ███████ ██   ████    ██    ██   ██ ██   ██ ██ ███████ ",
];

pub(super) fn gentrail_logo_lines(palette: &Palette) -> Vec<Line<'static>> {
    let block_style = palette.accent_bold();
    let bar_style = block_style.add_modifier(Modifier::REVERSED);
    GENTRAIL_LOGO
        .iter()
        .map(|row| {
            let mut spans = Vec::new();
            let mut start = 0;
            let mut in_bar = false;
            for (idx, ch) in row.char_indices() {
                let is_bar = ch == '═';
                if idx > start && is_bar != in_bar {
                    let style = if in_bar { bar_style } else { block_style };
                    spans.push(Span::styled(&row[start..idx], style));
                    start = idx;
                }
                in_bar = is_bar;
            }
            if start < row.len() {
                let style = if in_bar { bar_style } else { block_style };
                spans.push(Span::styled(&row[start..], style));
            }
            Line::from(spans)
        })
        .collect()
}

fn draw_logo_bar(frame: &mut Frame, palette: &Palette, area: Rect) -> (Rect, Rect, Rect) {
    let [bar, page] =
        Layout::vertical([Constraint::Length(NAV_LOGO_BAR_HEIGHT), Constraint::Min(0)]).areas(area);
    frame.render_widget(widgets::rule(palette, Borders::BOTTOM), bar);
    let logo_rect = Rect::new(bar.x + GUTTER_X, bar.y + GUTTER_Y, 64, 5).intersection(bar);
    frame.render_widget(Paragraph::new(gentrail_logo_lines(palette)), logo_rect);
    (bar, page, logo_rect)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NavPage {
    Problems,
    See,
    Optimize,
    Control,
    Settings,
}

/// The last one shows only when the scan has a named problem.
const NAV_PAGES: [(NavPage, char, &str); 5] = [
    (NavPage::See, '1', "See"),
    (NavPage::Optimize, '2', "Optimize"),
    (NavPage::Control, '3', "Control"),
    (NavPage::Settings, '4', "Settings"),
    (NavPage::Problems, '5', "Problems"),
];

impl App {
    // Do not offer a route around confirmation, editing or scan cancellation.
    fn can_navigate(&self) -> bool {
        self.setup.is_none()
            && self.modal.is_none()
            && self.implementation.is_none()
            && !matches!(self.scan, ScanState::Loading(..))
            && !self.recommendations.in_detail()
            && !self.recommendations.picking()
            && self
                .settings
                .as_ref()
                .is_none_or(settings::Settings::can_navigate)
            && self
                .screen
                .as_ref()
                .is_none_or(|screen| screen.navigation_control().is_some())
    }

    fn active_nav_page(&self) -> NavPage {
        if self.settings.is_some() {
            NavPage::Settings
        } else if let Some(screen) = &self.screen {
            match screen.navigation_control() {
                Some(Control::Hooks) => NavPage::Control,
                Some(Control::Activity) => NavPage::See,
                _ => NavPage::Optimize,
            }
        } else if self.view == View::Problems {
            NavPage::Problems
        } else if matches!(self.view, View::Home | View::ScanDetails) {
            NavPage::See
        } else {
            NavPage::Optimize
        }
    }

    fn open_nav_page(&mut self, page: NavPage) -> Action {
        self.leave_page();
        match page {
            NavPage::Problems => {
                self.view = View::Problems;
                Action::Continue
            }
            NavPage::See => {
                self.view = View::ScanDetails;
                Action::Continue
            }
            NavPage::Optimize => {
                self.view = View::Recommendations;
                Action::Continue
            }
            NavPage::Control => self.control(Control::Hooks),
            NavPage::Settings => self.control(Control::Settings),
        }
    }

    fn leave_page(&mut self) {
        self.rail_focus = None;
        self.focus = None;
        self.targets = HitTargets::default();
        self.settings = None;
        self.screen = None;
        self.notice = None;
    }

    fn nav_pages(&self) -> &'static [(NavPage, char, &'static str)] {
        if self.has_problems() {
            &NAV_PAGES
        } else {
            &NAV_PAGES[..NAV_PAGES.len() - 1]
        }
    }

    pub(super) fn home_label(&self, control: Control) -> String {
        if control == Control::Rescan
            && let Some(agent) = self.preferred
        {
            return format!("Scan with {}", agent.label());
        }
        match control {
            Control::OpenScan if matches!(&self.scan,ScanState::Ready(a) if a.open_suggestions()==0) => "Review coverage",
            Control::OpenScan if matches!(self.scan, ScanState::Ready(_)) => "View suggestions",
            Control::OpenScan => "Open scan",
            Control::Rescan if matches!(self.scan, ScanState::Ready(_)) => "Scan again",
            Control::Rescan => "Run scan",
            Control::Activity => "Protection activity",
            Control::Hooks => "Agent hooks",
            Control::Settings => "Settings",
            _ => unreachable!("utility in Home list"),
        }.into()
    }

    pub(super) fn navigation_event(&mut self, event: &Event) -> Option<Action> {
        if self.targets.rail.is_empty()
            || !self.can_navigate()
            || matches!(event, Event::Resize(..))
        {
            self.rail_focus = None;
            self.targets.rail = Rect::default();
            return None;
        }
        match event {
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                let point = Position::new(mouse.column, mouse.row);
                if !self.targets.rail.contains(point) {
                    return None;
                }
                if self.targets.rescan.contains(point) {
                    self.leave_page();
                    return Some(self.control(Control::Rescan));
                }
                if self.targets.home.contains(point) {
                    return Some(self.open_nav_page(NavPage::Optimize));
                }
                let Some(index) = self
                    .targets
                    .nav_pages
                    .iter()
                    .take(self.nav_pages().len())
                    .position(|rect| rect.contains(point))
                else {
                    return Some(Action::Continue);
                };
                Some(self.open_nav_page(self.nav_pages()[index].0))
            }
            Event::Key(key)
                if key.kind == KeyEventKind::Press
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let active = self.active_nav_page();
                match key.code {
                    KeyCode::Char(ch @ '1'..='5') => self
                        .nav_pages()
                        .iter()
                        .find(|&&(_, key_ch, _)| key_ch == ch)
                        .map(|&(page, _, _)| self.open_nav_page(page)),
                    KeyCode::Char('r') => {
                        self.leave_page();
                        Some(self.control(Control::Rescan))
                    }
                    KeyCode::Left | KeyCode::Char('h') | KeyCode::Right | KeyCode::Char('l') => {
                        let pages = self.nav_pages();
                        let current = pages
                            .iter()
                            .position(|&(page, _, _)| page == active)
                            .unwrap_or(0);
                        let delta = if matches!(key.code, KeyCode::Left | KeyCode::Char('h')) {
                            -1
                        } else {
                            1
                        };
                        Some(self.open_nav_page(pages[wrap_step(current, pages.len(), delta)].0))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn draw_navigation(&mut self, frame: &mut Frame, area: Rect) -> Rect {
        if area.width < 80 || area.height < 16 || self.setup.is_some() {
            self.rail_focus = None;
            return area;
        }
        if !self.can_navigate() {
            self.rail_focus = None;
            if area.height < 26 || area.width < 115 {
                return area;
            }
            let palette = &self.palette;
            let (bar, page, _) = draw_logo_bar(frame, palette, area);
            let label = if self.implementation.is_some() {
                "Suggestions › Implement"
            } else if self.recommendations.in_detail() {
                "Suggestions › Review"
            } else if self.settings.is_some() {
                "Settings › Edit"
            } else if matches!(self.scan, ScanState::Loading(..)) {
                "Scanning"
            } else {
                ""
            };
            if !label.is_empty() {
                let x = bar.x + GUTTER_X;
                let rect =
                    Rect::new(x, bar.y + 7, bar.right().saturating_sub(x), 1).intersection(bar);
                frame.render_widget(Span::styled(label, palette.muted()), rect);
            }
            return page;
        }
        if self.view == View::Home
            && self.screen.is_none()
            && self.settings.is_none()
            && matches!(self.scan, ScanState::Ready(_))
        {
            self.view = View::ScanDetails;
        }
        let tall = area.height >= 26 && area.width >= 115;
        let palette = &self.palette;
        let active = self.active_nav_page();
        let (bar, page, y, mut x) = if tall {
            let (bar, page, logo_rect) = draw_logo_bar(frame, palette, area);
            self.targets.home = logo_rect;
            (bar, page, bar.y + 7, bar.x + GUTTER_X)
        } else {
            let [bar, page] =
                Layout::vertical([Constraint::Length(NAV_BAR_HEIGHT), Constraint::Min(0)])
                    .areas(area);
            frame.render_widget(widgets::rule(palette, Borders::BOTTOM), bar);
            let gap: u16 = if bar.width >= 100 { 3 } else { 2 };
            let brand_rect = Rect::new(bar.x + GUTTER_X, bar.y, 1, 1).intersection(bar);
            frame.render_widget(Span::styled("◆", palette.accent_bold()), brand_rect);
            self.targets.home = brand_rect;
            (bar, page, bar.y, brand_rect.right().saturating_add(gap))
        };
        self.targets.rail = bar;
        let gap: u16 = if bar.width >= 100 { 3 } else { 2 };

        let right_text = match &self.scan {
            ScanState::Ready(analysis) if bar.width >= 108 => format!(
                "✓ {} · {}",
                plural(u64::from(analysis.coverage.files), "log"),
                plural(analysis.coverage.by_source.len() as u64, "source")
            ),
            _ => "r Rescan".into(),
        };
        let right_len = right_text.chars().count() as u16;
        let max_nav_x = bar.right().saturating_sub(right_len + 1);

        let open_count = match &self.scan {
            ScanState::Ready(analysis) => analysis.open_suggestions(),
            _ => 0,
        };

        let problem_count = match &self.scan {
            ScanState::Ready(analysis) => problems::entries(analysis).len(),
            _ => 0,
        };

        for (i, &(nav_page, key, label)) in self.nav_pages().iter().enumerate() {
            let current = active == nav_page;
            let style = if current {
                palette.bold().add_modifier(Modifier::UNDERLINED)
            } else {
                palette.muted()
            };
            let key_prefix = format!("{key} ");
            let badge = match nav_page {
                NavPage::Optimize if open_count > 0 => format!(" ({open_count})"),
                NavPage::Problems => format!(" ({problem_count})"),
                _ => String::new(),
            };
            let width =
                (key_prefix.chars().count() + label.chars().count() + badge.chars().count()) as u16;
            if x.saturating_add(width) > max_nav_x {
                break;
            }
            let target = Rect::new(x, y, width, 1).intersection(bar);
            let mut spans = vec![
                Span::styled(
                    key_prefix,
                    if current {
                        palette.accent()
                    } else {
                        palette.muted()
                    },
                ),
                Span::styled(label, style),
            ];
            if !badge.is_empty() {
                spans.push(Span::styled(badge, palette.muted()));
            }
            frame.render_widget(Line::from(spans), target);
            self.targets.nav_pages[i] = target;
            x = target.right().saturating_add(gap);
        }

        if bar.right() > x + right_len {
            let rescan_rect = Rect::new(bar.right().saturating_sub(right_len + 1), y, right_len, 1)
                .intersection(bar);
            let line = if right_text.starts_with('✓') {
                Line::styled(right_text, Style::default().fg(palette.success))
            } else {
                Line::from(vec![
                    Span::styled("r ", palette.accent()),
                    Span::styled("Rescan", palette.muted()),
                ])
            };
            frame.render_widget(line, rescan_rect);
            self.targets.rescan = rescan_rect;
        }
        page
    }

    pub(super) fn draw_overview(&mut self, frame: &mut Frame, area: Rect) {
        let palette = &self.palette;
        let muted = palette.muted();
        let ScanState::Ready(report) = &self.scan else {
            let message = if matches!(self.scan, ScanState::Failed(_)) {
                "Scan unavailable. Press r to review access and try again."
            } else {
                "Press r to choose session folders and preview a local scan."
            };
            frame.render_widget(Paragraph::new(message).style(muted), area);
            return;
        };
        let [top, _, body] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(0),
        ])
        .areas(area);
        let partial = report.coverage.uncertain();
        let totals = report.totals();
        let count = report.open_suggestions();
        let summary = format!(
            "{}  ·  {}  ·  {}  ·  {}",
            plural(count as u64, "open suggestion"),
            plural(totals.tasks, "task"),
            plural(totals.tool_calls, "call"),
            plural(totals.retry_loops, "retry loop"),
        );
        let stamp = format!(
            "{} · {} UTC · {}",
            if partial { "Partial scan" } else { "Last scan" },
            report.window_end_exclusive.format("%d %b %Y"),
            analysis_label(self.preferred),
        );
        frame.render_widget(
            Line::from(vec![
                Span::styled(summary, palette.text()),
                Span::styled(
                    format!("   {stamp}"),
                    if partial { palette.accent() } else { muted },
                ),
            ]),
            top,
        );

        if body.width >= 76 && body.height >= 8 {
            let [left, gap, right] = Layout::horizontal([
                Constraint::Percentage(62),
                Constraint::Length(2),
                Constraint::Fill(1),
            ])
            .areas(body);
            let _ = gap;
            let card = |title: &str| {
                Block::new()
                    .title(Line::styled(format!(" {title} "), section_style(palette)))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(palette.border))
                    .padding(PANEL_PADDING)
            };
            let right_inner = render_block(frame, card("Coverage & activity"), right);
            self.draw_activity_inner(frame, right_inner, report);
            let left_inner = render_block(frame, card("Top suggestions"), left);
            self.draw_highlights(frame, left_inner);
        } else {
            self.draw_highlights(frame, body);
        }
    }

    fn draw_activity_inner(&self, frame: &mut Frame, area: Rect, report: &Analysis) {
        let lines = self.session_lines(report, self.palette.muted(), self.palette.text());
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
    }

    pub(super) fn draw_activity(&self, frame: &mut Frame, area: Rect, report: &Analysis) -> bool {
        let lines = self.session_lines(report, section_style(&self.palette), Style::default());
        let panel = side_panel(&self.palette);
        let inner = panel.inner(area);
        let text = Paragraph::new(lines).wrap(Wrap { trim: true });
        if text.line_count(inner.width) > usize::from(inner.height) {
            return false;
        }
        frame.render_widget(text.block(panel), area);
        true
    }

    fn session_lines(
        &self,
        report: &Analysis,
        heading_style: Style,
        agent_style: Style,
    ) -> Vec<Line<'static>> {
        let muted = self.palette.muted();
        let mut lines = vec![Line::styled("Last 30 days", heading_style), Line::raw("")];
        for (source, counts) in report.sources() {
            if let Some(&sessions) = report.sessions_by_agent.get(&source) {
                lines.push(Line::from(vec![
                    Span::styled(format!("{:<15}", source.identity().1), agent_style),
                    Span::styled(
                        format!(
                            "{} · {}",
                            plural(sessions.into(), "session"),
                            plural(counts.tool_calls, "call")
                        ),
                        muted,
                    ),
                ]));
            }
        }
        if report.sessions_by_agent.is_empty() {
            lines.push(Line::styled(
                "No sessions counted. Review the scope and dates.",
                muted,
            ));
        }
        lines
    }

    pub(super) fn draw_highlights(&mut self, frame: &mut Frame, area: Rect) {
        let ScanState::Ready(report) = &self.scan else {
            return;
        };
        let count = report.open_suggestions();
        if count == 0 {
            if !self.targets.rail.is_empty() {
                let mut lines = vec![
                    Line::styled(result_title(report), section_style(&self.palette)),
                    Line::raw(""),
                ];
                lines.push(Line::raw(if report.coverage.uncertain() {
                    "Open Review coverage to see which sessions or results were missing."
                } else {
                    "Suggestions need a recurring pattern in at least two sessions."
                }));
                frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
            }
            return;
        }
        let title = if self.targets.rail.is_empty() {
            "Worth reviewing".to_owned()
        } else {
            plural(count as u64, "open suggestion")
        };
        frame.render_widget(
            Span::styled(title, section_style(&self.palette)),
            Rect { height: 1, ..area },
        );
        let mut y = area.y + 2;
        for index in recommendations::Panel::highlights(report) {
            let item = &report.recommendations[index];
            let text = Paragraph::new(vec![
                Line::styled(
                    recommendations::display_text(item.suggestion()),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Line::styled(item.reason(), self.palette.muted()),
            ])
            .wrap(Wrap { trim: true });
            let width = area.width - 2;
            let height = u16::try_from(text.line_count(width)).unwrap_or(u16::MAX);
            if height > area.bottom().saturating_sub(y) {
                break;
            }
            let target = Rect::new(area.x, y, width, height);
            frame.render_widget(text, target);
            self.targets.highlights.push((target, index));
            y = target.bottom().saturating_add(1);
        }
    }
}
