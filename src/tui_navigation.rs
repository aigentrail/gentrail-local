use super::*;
use ratatui::widgets::{BorderType, Borders};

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
    let block_style = Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NavPage {
    See,
    Optimise,
    Control,
    Settings,
}

const NAV_PAGES: [(NavPage, char, &str); 4] = [
    (NavPage::See, '1', "See"),
    (NavPage::Optimise, '2', "Optimise"),
    (NavPage::Control, '3', "Control"),
    (NavPage::Settings, '4', "Settings"),
];

impl App {
    fn visible_nav_pages(&self) -> Vec<(NavPage, char, &'static str)> {
        if matches!(self.scan, ScanState::Ready(_)) {
            NAV_PAGES.to_vec()
        } else {
            vec![
                (NavPage::Optimise, '1', "Optimise"),
                (NavPage::Control, '2', "Control"),
                (NavPage::Settings, '3', "Settings"),
            ]
        }
    }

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
                _ => NavPage::Optimise,
            }
        } else if self.view == View::ScanDetails {
            NavPage::See
        } else {
            NavPage::Optimise
        }
    }

    fn open_nav_page(&mut self, page: NavPage) -> Action {
        self.rail_focus = None;
        self.focus = None;
        self.targets = HitTargets::default();
        self.settings = None;
        self.screen = None;
        self.notice = None;
        match page {
            NavPage::See => {
                self.view = View::ScanDetails;
                Action::Continue
            }
            NavPage::Optimise => {
                self.view = View::Recommendations;
                Action::Continue
            }
            NavPage::Control => self.control(Control::Hooks),
            NavPage::Settings => self.control(Control::Settings),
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
                    self.rail_focus = None;
                    self.focus = None;
                    self.targets = HitTargets::default();
                    self.settings = None;
                    self.screen = None;
                    self.notice = None;
                    return Some(self.control(Control::Rescan));
                }
                if self.targets.home.contains(point) {
                    return Some(self.open_nav_page(NavPage::Optimise));
                }
                let pages = self.visible_nav_pages();
                let Some(index) = self
                    .targets
                    .nav_pages
                    .iter()
                    .take(pages.len())
                    .position(|rect| rect.contains(point))
                else {
                    return Some(Action::Continue);
                };
                Some(self.open_nav_page(pages[index].0))
            }
            Event::Key(key)
                if key.kind == KeyEventKind::Press
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let active = self.active_nav_page();
                let pages = self.visible_nav_pages();
                match key.code {
                    KeyCode::Char(ch @ '1'..='4') => pages
                        .iter()
                        .find(|&&(_, key_ch, _)| key_ch == ch)
                        .map(|&(page, _, _)| self.open_nav_page(page)),
                    KeyCode::Char('r') => {
                        self.rail_focus = None;
                        self.focus = None;
                        self.targets = HitTargets::default();
                        self.settings = None;
                        self.screen = None;
                        self.notice = None;
                        Some(self.control(Control::Rescan))
                    }
                    KeyCode::Left | KeyCode::Char('h') => {
                        let current = pages
                            .iter()
                            .position(|&(page, _, _)| page == active)
                            .unwrap_or(0);
                        let next = (current + pages.len() - 1) % pages.len();
                        Some(self.open_nav_page(pages[next].0))
                    }
                    KeyCode::Right | KeyCode::Char('l') => {
                        let current = pages
                            .iter()
                            .position(|&(page, _, _)| page == active)
                            .unwrap_or(0);
                        let next = (current + 1) % pages.len();
                        Some(self.open_nav_page(pages[next].0))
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
            let [bar, page] =
                Layout::vertical([Constraint::Length(NAV_LOGO_BAR_HEIGHT), Constraint::Min(0)])
                    .areas(area);
            let palette = &self.palette;
            let divider = Block::new()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(palette.border));
            frame.render_widget(divider, bar);
            let logo_rect = Rect::new(bar.x + GUTTER_X, bar.y + GUTTER_Y, 64, 5).intersection(bar);
            frame.render_widget(Paragraph::new(gentrail_logo_lines(palette)), logo_rect);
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
                frame.render_widget(
                    Span::styled(label, Style::default().fg(palette.muted)),
                    rect,
                );
            }
            return page;
        }
        if self.view == View::Home
            && self.screen.is_none()
            && self.settings.is_none()
            && matches!(self.scan, ScanState::Ready(_))
        {
            self.view = View::Recommendations;
        }
        let tall = area.height >= 26 && area.width >= 115;
        let bar_height = if tall {
            NAV_LOGO_BAR_HEIGHT
        } else {
            NAV_BAR_HEIGHT
        };
        let [bar, page] =
            Layout::vertical([Constraint::Length(bar_height), Constraint::Min(0)]).areas(area);
        self.targets.rail = bar;
        let palette = &self.palette;
        let divider = Block::new()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(palette.border));
        frame.render_widget(divider, bar);

        let active = self.active_nav_page();
        let gap: u16 = if bar.width >= 100 { 3 } else { 2 };
        let y = if tall { bar.y + 7 } else { bar.y };
        let mut x = if tall {
            let logo_rect = Rect::new(bar.x + GUTTER_X, bar.y + GUTTER_Y, 64, 5).intersection(bar);
            frame.render_widget(Paragraph::new(gentrail_logo_lines(palette)), logo_rect);
            self.targets.home = logo_rect;
            bar.x + GUTTER_X
        } else {
            let brand = "◆";
            let brand_rect = Rect::new(bar.x + GUTTER_X, y, 1, 1).intersection(bar);
            frame.render_widget(
                Span::styled(
                    brand,
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                brand_rect,
            );
            self.targets.home = brand_rect;
            brand_rect.right().saturating_add(gap)
        };

        let right_text = match &self.scan {
            ScanState::Ready(analysis) if bar.width >= 108 => format!(
                "✓ {} logs · {} sources",
                format_count(u64::from(analysis.coverage.files)),
                analysis.coverage.by_source.len()
            ),
            _ => "r Rescan".into(),
        };
        let right_len = right_text.chars().count() as u16;
        let max_nav_x = bar.right().saturating_sub(right_len + 1);

        let open_count = match &self.scan {
            ScanState::Ready(analysis) => analysis.open_suggestions(),
            _ => 0,
        };

        let pages = self.visible_nav_pages();
        for (i, (nav_page, key, label)) in pages.into_iter().enumerate() {
            let current = active == nav_page;
            let style = if current {
                Style::default()
                    .fg(palette.text)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::default().fg(palette.muted)
            };
            let key_prefix = format!("{key} ");
            let badge = if nav_page == NavPage::Optimise && open_count > 0 {
                format!(" ({open_count})")
            } else {
                String::new()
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
                    Style::default().fg(if current {
                        palette.accent
                    } else {
                        palette.muted
                    }),
                ),
                Span::styled(label, style),
            ];
            if !badge.is_empty() {
                spans.push(Span::styled(badge, Style::default().fg(palette.muted)));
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
                    Span::styled("r ", Style::default().fg(palette.accent)),
                    Span::styled("Rescan", Style::default().fg(palette.muted)),
                ])
            };
            frame.render_widget(line, rescan_rect);
            self.targets.rescan = rescan_rect;
        }
        page
    }

    pub(super) fn draw_overview(&mut self, frame: &mut Frame, area: Rect) {
        let palette = &self.palette;
        let muted = Style::default().fg(palette.muted);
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
            "{} open suggestion{}  ·  {} task{}  ·  {} call{}  ·  {} retry loop{}",
            count,
            if count == 1 { "" } else { "s" },
            format_count(totals.tasks),
            if totals.tasks == 1 { "" } else { "s" },
            format_count(totals.tool_calls),
            if totals.tool_calls == 1 { "" } else { "s" },
            format_count(totals.retry_loops),
            if totals.retry_loops == 1 { "" } else { "s" },
        );
        let stamp = format!(
            "{} · {} UTC · {}",
            if partial { "Partial scan" } else { "Last scan" },
            report.window_end_exclusive.format("%d %b %Y"),
            analysis_label(self.preferred),
        );
        frame.render_widget(
            Line::from(vec![
                Span::styled(summary, Style::default().fg(palette.text)),
                Span::styled(
                    format!("   {stamp}"),
                    if partial {
                        muted.fg(palette.accent)
                    } else {
                        muted
                    },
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
            let right_block = Block::new()
                .title(Line::styled(
                    " Coverage & activity ",
                    section_style(palette),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(palette.border))
                .padding(PANEL_PADDING);
            let right_inner = right_block.inner(right);
            frame.render_widget(right_block, right);
            self.draw_activity_inner(frame, right_inner, report);

            let left_block = Block::new()
                .title(Line::styled(" Top suggestions ", section_style(palette)))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(palette.border))
                .padding(PANEL_PADDING);
            let left_inner = left_block.inner(left);
            frame.render_widget(left_block, left);
            self.draw_highlights(frame, left_inner);
        } else {
            self.draw_highlights(frame, body);
        }
    }

    fn draw_activity_inner(&self, frame: &mut Frame, area: Rect, report: &Analysis) {
        let muted = Style::default().fg(self.palette.muted);
        let mut lines = vec![Line::styled("Last 30 days", muted), Line::raw("")];
        for (source, counts) in report.sources() {
            if let Some(&sessions) = report.sessions_by_agent.get(&source) {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{:<15}", source.identity().1),
                        Style::default().fg(self.palette.text),
                    ),
                    Span::styled(
                        format!(
                            "{} session{} · {} call{}",
                            format_count(sessions.into()),
                            if sessions == 1 { "" } else { "s" },
                            format_count(counts.tool_calls),
                            if counts.tool_calls == 1 { "" } else { "s" }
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
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
    }

    pub(super) fn draw_activity(&self, frame: &mut Frame, area: Rect, report: &Analysis) -> bool {
        let muted = Style::default().fg(self.palette.muted);
        let mut lines = vec![
            Line::styled("Last 30 days", section_style(&self.palette)),
            Line::raw(""),
        ];
        for (source, counts) in report.sources() {
            if let Some(&sessions) = report.sessions_by_agent.get(&source) {
                lines.push(Line::from(vec![
                    Span::raw(format!("{:<15}", source.identity().1)),
                    Span::styled(
                        format!(
                            "{} session{} · {} call{}",
                            format_count(sessions.into()),
                            if sessions == 1 { "" } else { "s" },
                            format_count(counts.tool_calls),
                            if counts.tool_calls == 1 { "" } else { "s" }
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
        let panel = side_panel(&self.palette);
        let inner = panel.inner(area);
        let text = Paragraph::new(lines).wrap(Wrap { trim: true });
        if text.line_count(inner.width) > usize::from(inner.height) {
            return false;
        }
        frame.render_widget(text.block(panel), area);
        true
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
            format!(
                "{count} open suggestion{}",
                if count == 1 { "" } else { "s" }
            )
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
                Line::styled(item.reason(), Style::default().fg(self.palette.muted)),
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
