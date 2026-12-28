use super::*;

pub(super) const NAV_FOOTER_ITEMS: &[(&str, &str)] = &[
    ("↑↓", "move"),
    ("←→", "pages"),
    ("⏎", "open"),
    ("p", "scope"),
    ("r", "rescan"),
    ("^K", "commands"),
    ("q", "quit"),
];

/// Sealed content region produced only by [`draw_shell_chrome`].
/// Screens taking `ShellBody` cannot bypass the shared header, divider, outer inset, or footer.
#[derive(Clone, Copy, Debug)]
pub(super) struct ShellBody(pub(super) Rect);

impl ShellBody {
    pub(super) fn rect(self) -> Rect {
        self.0
    }
}

pub(super) fn draw_shell_chrome(
    frame: &mut Frame,
    palette: &Palette,
    subheader_left: &str,
    subheader_right: &str,
    footer_items: &[(&str, &str)],
) -> ShellBody {
    let full = frame.area();
    let tall = full.height >= 26 && full.width >= 115;
    let bar_height = if tall { 9 } else { 2 };
    let [bar, rest, footer_area] = Layout::vertical([
        Constraint::Length(bar_height),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(full);

    let divider = Block::new()
        .borders(ratatui::widgets::Borders::BOTTOM)
        .border_style(Style::default().fg(palette.border));
    frame.render_widget(divider, bar);

    let y = if tall { bar.y + 7 } else { bar.y };
    if tall {
        let logo_rect = Rect::new(bar.x + GUTTER_X, bar.y + GUTTER_Y, 64, 5).intersection(bar);
        frame.render_widget(
            Paragraph::new(crate::navigation::gentrail_logo_lines(palette)),
            logo_rect,
        );
    }
    let left_rect = Rect::new(
        bar.x + GUTTER_X,
        y,
        bar.width.saturating_sub(GUTTER_X * 2),
        1,
    )
    .intersection(bar);
    frame.render_widget(
        Line::styled(
            subheader_left.to_owned(),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        left_rect,
    );
    if !subheader_right.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::styled(
                subheader_right.to_owned(),
                Style::default().fg(palette.muted),
            ))
            .alignment(Alignment::Right),
            left_rect,
        );
    }

    let footer_row = Rect::new(
        footer_area.x + GUTTER_X,
        footer_area.y + 1,
        footer_area.width.saturating_sub(GUTTER_X * 2),
        1,
    );
    draw_key_footer(frame, footer_row, palette, footer_items);

    let content = Rect::new(
        rest.x + GUTTER_X,
        rest.y + 1,
        rest.width.saturating_sub(GUTTER_X * 2),
        rest.height.saturating_sub(1),
    );
    ShellBody(content)
}

pub(super) fn draw_footer_divider(frame: &mut Frame, footer_y: u16, palette: &Palette) {
    let divider_y = footer_y.saturating_sub(1);
    let full = frame.area();
    if divider_y > full.y {
        frame.render_widget(
            Block::new()
                .borders(ratatui::widgets::Borders::TOP)
                .border_style(Style::default().fg(palette.border)),
            Rect::new(full.x, divider_y, full.width, 1),
        );
    }
}

pub(super) fn draw_key_footer(
    frame: &mut Frame,
    area: Rect,
    palette: &Palette,
    items: &[(&str, &str)],
) {
    draw_footer_divider(frame, area.y, palette);
    let key_style = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let desc_style = Style::default().fg(palette.muted);
    let mut spans = Vec::with_capacity(items.len() * 2);
    for (idx, (key, desc)) in items.iter().enumerate() {
        spans.push(Span::styled(*key, key_style));
        let suffix = if idx + 1 < items.len() {
            format!(" {desc}  ")
        } else {
            format!(" {desc}")
        };
        spans.push(Span::styled(suffix, desc_style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

pub(super) fn focus_card(
    palette: &Palette,
    title: &str,
    focused: bool,
    padding: Padding,
) -> Block<'static> {
    if focused {
        Block::bordered()
            .title(Line::styled(
                format!(" {title} "),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ))
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(palette.accent))
            .style(Style::default().bg(palette.surface_bg()))
            .padding(padding)
    } else {
        Block::bordered()
            .title(Line::styled(
                format!(" {title} "),
                Style::default().fg(palette.muted),
            ))
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(palette.border))
            .padding(padding)
    }
}

pub(super) fn draw_action_button(
    frame: &mut Frame,
    area: Rect,
    palette: &Palette,
    label: &str,
    focused: bool,
) -> Rect {
    let width = (label.chars().count() as u16 + 10).min(area.width);
    let rect = Rect::new(area.x, area.y, width, area.height.min(3));
    let box_widget = if focused {
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(palette.accent))
            .style(Style::default().bg(palette.surface_bg()))
            .padding(COMPACT_PADDING)
    } else {
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(palette.border))
            .padding(COMPACT_PADDING)
    };
    let inner = box_widget.inner(rect);
    frame.render_widget(box_widget, rect);
    let text_style = if focused {
        Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(palette.muted)
    };
    let enter_style = if focused {
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(palette.muted)
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(label.to_owned(), text_style),
            Span::styled("  ⏎", enter_style),
        ])),
        inner,
    );
    rect
}

pub(super) const TABLE_COL_GAP: usize = 4;

pub(super) fn panel(palette: &Palette, title: &str) -> Block<'static> {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.border))
        .style(Style::default().bg(Color::Reset).fg(palette.text))
        .padding(PANEL_PADDING);
    if title.is_empty() {
        block
    } else {
        block.title(Line::styled(
            format!(" {title} "),
            Style::default().fg(palette.muted),
        ))
    }
}

pub(super) fn section_panel(palette: &Palette, title: &str) -> Block<'static> {
    Block::new()
        .borders(ratatui::widgets::Borders::TOP)
        .border_style(Style::default().fg(palette.border))
        .style(Style::default().bg(Color::Reset).fg(palette.text))
        .padding(Padding::new(GUTTER_X, GUTTER_X, 1, 0))
        .title(Line::styled(
            format!(" {title} "),
            Style::default()
                .fg(palette.muted)
                .add_modifier(Modifier::BOLD),
        ))
}

pub(super) fn focused_panel(palette: &Palette, title: &str) -> Block<'static> {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.accent))
        .style(Style::default().bg(Color::Reset).fg(palette.text))
        .padding(PANEL_PADDING);
    if title.is_empty() {
        block
    } else {
        block.title(Line::styled(
            format!(" {title} "),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ))
    }
}

pub(super) fn spinner(elapsed: Duration) -> char {
    const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    FRAMES[(elapsed.as_millis() / 100 % FRAMES.len() as u128) as usize]
}
pub(super) fn scan_indicator(progress: &ScanProgress, now: Instant) -> String {
    let elapsed = now.duration_since(progress.started);
    let frame = spinner(elapsed);
    format!(
        "{frame} Scanning {}  {}s",
        progress.agent,
        elapsed.as_secs()
    )
}

pub(super) struct PageLayout {
    pub(super) header: Rect,
    pub(super) main: Rect,
    pub(super) footer: Rect,
}

impl PageLayout {
    pub(super) fn new(area: Rect, width: u16) -> Self {
        let mut content = area.inner(Margin {
            horizontal: 1,
            vertical: u16::from(area.height >= 22),
        });
        content.width = content.width.min(width);
        let [header, _, main, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(u16::from(area.height >= 14)),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(content);
        Self {
            header,
            main,
            footer,
        }
    }
}

/// Says how to open the suggestions from the workspace, under the content.
pub(super) fn workspace_hint(
    palette: &Palette,
    frame: &mut Frame,
    body: Rect,
    detail: bool,
    configuration: &Configuration,
) -> Rect {
    if detail || body.height < 8 || !workspace::available(&configuration.home) {
        return body;
    }
    let [rest, hint] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(body);
    frame.render_widget(
        Line::styled(workspace::HINT, Style::default().fg(palette.accent)),
        hint,
    );
    rest
}

pub(super) fn draw_header(palette: &Palette, frame: &mut Frame, area: Rect, heading: &str) {
    frame.render_widget(
        Paragraph::new(heading).style(
            Style::default()
                .fg(palette.text)
                .add_modifier(Modifier::BOLD),
        ),
        area,
    );
}

pub(super) fn draw_notice(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    title: &str,
    message: &str,
    color: Color,
) {
    let mut lines = vec![
        Line::styled(
            title,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Line::raw(""),
    ];
    lines.extend(message.lines().map(Line::raw));
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(Style::default().fg(palette.text)),
        area,
    );
}

pub(super) fn result_title(a: &Analysis) -> &'static str {
    if a.sessions_by_agent.values().all(|n| *n == 0) && a.totals().tool_calls == 0 {
        "No usable history · Review sources"
    } else if a.coverage.uncertain() {
        "Partial coverage · Review gaps"
    } else if a.open_suggestions() == 0 {
        "No open fixes · Review activity"
    } else {
        "Review a finding"
    }
}

pub(super) fn coverage_group(
    lines: &mut Vec<Line<'static>>,
    title: &'static str,
    style: Style,
    rows: &[(u64, &str, &str)],
) {
    let mut visible = rows.iter().filter(|(count, _, _)| *count > 0).peekable();
    if visible.peek().is_none() {
        return;
    }
    lines.push(Line::styled(title, style));
    for &(count, unit, reason) in visible {
        let plural = if count == 1 { "" } else { "s" };
        lines.push(Line::raw(format!(
            "    {} {unit}{plural} {reason}",
            format_count(count)
        )));
    }
}

pub(super) fn wrapped_height(lines: &[Line<'_>], width: u16) -> u16 {
    u16::try_from(
        Paragraph::new(lines.to_vec())
            .wrap(Wrap { trim: false })
            .line_count(width),
    )
    .unwrap_or(u16::MAX)
}

pub(super) fn action_layout(area: Rect, count: u16) -> (Rect, Rect) {
    let [content, _, controls] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(u16::from(area.height >= count + 5)),
        Constraint::Length(count),
    ])
    .areas(area);
    (content, controls)
}

pub(super) fn draw_scrolled(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    lines: Vec<Line<'static>>,
    scroll: &mut u16,
) {
    use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
    let mut inner = area;
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let mut line_count = paragraph.line_count(inner.width);
    if line_count > usize::from(inner.height) {
        // Reserve the scrollbar column before wrapping, so it never covers text.
        inner.width = inner.width.saturating_sub(1);
        line_count = paragraph.line_count(inner.width);
    }
    let scroll_max = u16::try_from(line_count)
        .unwrap_or(u16::MAX)
        .saturating_sub(inner.height);
    *scroll = (*scroll).min(scroll_max);
    frame.render_widget(paragraph.scroll((*scroll, 0)), inner);
    if line_count > usize::from(inner.height) {
        // Ratatui 0.29 places its last content position at the viewport's top.
        // Count valid top-row positions so our clamped end reaches the track end.
        let mut state = ScrollbarState::new(usize::from(scroll_max) + 1)
            .position(usize::from(*scroll))
            .viewport_content_length(usize::from(inner.height));
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("┃")
                .track_style(Style::default().fg(palette.border))
                .thumb_style(Style::default().fg(palette.muted)),
            area.inner(Margin {
                horizontal: 0,
                vertical: 1,
            }),
            &mut state,
        );
    }
}

#[derive(Default)]
pub(super) struct Pager {
    pub(super) offset: u16,
    pub(super) height: u16,
    pub(super) max_offset: u16,
}

impl Pager {
    pub(super) fn draw(&mut self, frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>) {
        let text = Paragraph::new(lines).wrap(Wrap { trim: false });
        self.height = area.height;
        self.max_offset = u16::try_from(text.line_count(area.width))
            .unwrap_or(u16::MAX)
            .saturating_sub(self.height);
        self.offset = self.offset.min(self.max_offset);
        frame.render_widget(text.scroll((self.offset, 0)), area);
    }

    pub(super) fn key(&mut self, code: KeyCode) {
        self.offset = match code {
            KeyCode::Down | KeyCode::Char('j') => self.offset.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => self.offset.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => self.offset.saturating_add(self.height),
            KeyCode::PageUp | KeyCode::Char('b') => self.offset.saturating_sub(self.height),
            KeyCode::Home => 0,
            KeyCode::End | KeyCode::Char('G') => self.max_offset,
            _ => return,
        }
        .min(self.max_offset);
    }

    pub(super) fn draw_hint(
        &self,
        frame: &mut Frame,
        keys: Rect,
        palette: &Palette,
        focus: &mut Vec<(Focus, Rect)>,
    ) {
        if self.max_offset == 0 {
            return;
        }
        let hint = if self.offset == self.max_offset {
            "↑↓ Scroll  PgUp/PgDn Page  (END)"
        } else {
            "↑↓ Scroll  PgUp/PgDn Page"
        };
        let width = (hint.chars().count() as u16).min(keys.width);
        let target = Rect::new(keys.x, keys.y, width, keys.height);
        frame.render_widget(
            Span::styled(hint, Style::default().fg(palette.muted)),
            target,
        );
        focus.push((Focus::Content, target));
    }
}

pub(super) fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "Record only",
        Mode::Enforce => "Enforce",
    }
}

pub(super) fn section_style(palette: &Palette) -> Style {
    Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD)
}

// Keep full-width controls on short terminals. Never clip consent or help text.
pub(super) fn contextual_panel(
    frame: &mut Frame,
    area: Rect,
    palette: &Palette,
    lines: Vec<Line<'static>>,
) -> Rect {
    if area.width < 108 || area.height < 10 {
        return area;
    }
    let [choices, panel] =
        Layout::horizontal([Constraint::Length(68), Constraint::Min(0)]).areas(area);
    let block = side_panel(palette);
    let inner = block.inner(panel);
    let text = Paragraph::new(lines).wrap(Wrap { trim: true });
    if text.line_count(inner.width) > usize::from(inner.height) {
        return area;
    }
    frame.render_widget(text.block(block), panel);
    choices
}

pub(super) fn side_panel(palette: &Palette) -> Block<'static> {
    Block::new()
        .borders(ratatui::widgets::Borders::LEFT)
        .border_style(Style::default().fg(palette.muted))
        .padding(Padding::left(GUTTER_X))
}
