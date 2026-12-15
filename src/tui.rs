#[path = "tui_actions.rs"]
mod actions;

#[cfg(test)]
#[path = "tui_tests.rs"]
mod tests;

use crate::report::{AGENT_COUNT, Report, format_count};
use crate::scan;
use crate::scope::{Mode, Scope};
use chrono::{DateTime, Utc};
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Clear, List, ListItem, ListState, Padding, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Tabs, Wrap,
};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Auto,
    Dark,
    Light,
}

impl Theme {
    fn resolve(self, colorfgbg: Option<&str>) -> Palette {
        match self {
            Self::Dark => Palette::DARK,
            Self::Light => Palette::LIGHT,
            Self::Auto => match colorfgbg.and_then(terminal_background) {
                Some(Self::Light) => Palette::LIGHT,
                _ => Palette::DARK,
            },
        }
    }
}

// COLORFGBG is a hint, not a guarantee for customized ANSI palettes.
// Do not query OSC 11: startup must not wait for or consume terminal input.
fn terminal_background(value: &str) -> Option<Theme> {
    if value.len() > 64 {
        return None;
    }
    let (_, background) = value.rsplit_once(';')?;
    let index: u8 = background.parse().ok()?;
    let brightness = match index {
        7 | 15 => 255,
        0..=15 => 0,
        16..=231 => {
            let index = index - 16;
            let levels = [0_u32, 95, 135, 175, 215, 255];
            (299 * levels[usize::from(index / 36)]
                + 587 * levels[usize::from(index / 6 % 6)]
                + 114 * levels[usize::from(index % 6)])
                / 1000
        }
        232..=255 => 8 + 10 * u32::from(index - 232),
    };
    Some(if brightness >= 128 {
        Theme::Light
    } else {
        Theme::Dark
    })
}

#[derive(Clone, Copy)]
struct Palette {
    border: Color,
    text: Color,
    muted: Color,
    accent: Color,
    warning: Color,
    danger: Color,
    success: Color,
}

impl Palette {
    // Wattkit's green / teal / amber roles, darkened for AA on light terminals.
    // Neutral text and the AA-adjusted red retain the existing theme roles.
    const LIGHT: Self = Self {
        border: Color::Rgb(104, 107, 118),
        text: Color::Rgb(25, 26, 32),
        muted: Color::Rgb(104, 107, 118),
        accent: Color::Rgb(0, 110, 125),
        warning: Color::Rgb(143, 98, 0),
        danger: Color::Rgb(196, 42, 47),
        success: Color::Rgb(30, 122, 75),
    };

    // Wattkit's exact dark green, teal, and amber. Red is lightened for AA text.
    const DARK: Self = Self {
        border: Color::Rgb(132, 136, 145),
        text: Color::Rgb(242, 243, 246),
        muted: Color::Rgb(200, 202, 210),
        accent: Color::Rgb(0, 161, 180),
        warning: Color::Rgb(255, 194, 0),
        danger: Color::Rgb(244, 110, 115),
        success: Color::Rgb(0, 174, 107),
    };
}

#[derive(Clone)]
pub struct Configuration {
    pub home: PathBuf,
    pub scope: Scope,
    pub mode: Mode,
    pub theme: Theme,
    pub end: Option<DateTime<Utc>>,
}

pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

pub fn run(configuration: Configuration) -> Result<(), String> {
    if !interactive() {
        return Err(
            "tui requires interactive stdin and stdout. Use scan --json or status for JSON".into(),
        );
    }
    // Install cleanup before initialization so partial terminal setup is covered.
    let _restore = RestoreTerminal;
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous_hook(info);
    }));
    let mut terminal = ratatui::try_init().map_err(|_| "cannot initialize terminal")?;
    crossterm::execute!(std::io::stdout(), EnableMouseCapture, EnableBracketedPaste)
        .map_err(|_| "cannot enable terminal mouse input")?;
    let mut app = App::new(configuration);
    loop {
        app.poll()?;
        terminal
            .draw(|frame| app.draw(frame))
            .map_err(|_| "cannot draw terminal")?;
        if event::poll(Duration::from_millis(100)).map_err(|_| "cannot poll terminal")? {
            match app.event(event::read().map_err(|_| "cannot read terminal event")?) {
                Action::Quit => return Ok(()),
                Action::Rescan => app.refresh(),
                Action::Continue => {}
            }
        }
    }
}

struct RestoreTerminal;

impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        restore_terminal();
    }
}

fn restore_terminal() {
    // Best-effort cleanup must also run from the panic hook (release builds abort).
    let _ = crossterm::execute!(
        std::io::stdout(),
        DisableMouseCapture,
        DisableBracketedPaste
    );
    ratatui::restore();
}

const TAB_LABELS: [&str; 4] = ["Home", "Overview", "Findings", "Coverage"];
const HOME_CONTROLS: [Control; 4] = [
    Control::Rescan,
    Control::Hooks,
    Control::Pii,
    Control::Connect,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Control {
    Hooks,
    Pii,
    Connect,
    Rescan,
}

#[derive(Default)]
struct HitTargets {
    tabs: [Rect; 4],
    findings: [Rect; AGENT_COUNT],
    controls: [Option<(Rect, Control)>; 4],
    body: Rect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    Home,
    Overview,
    Findings,
    Coverage,
}
impl View {
    fn index(self) -> usize {
        match self {
            Self::Home => 0,
            Self::Overview => 1,
            Self::Findings => 2,
            Self::Coverage => 3,
        }
    }
    fn next(self) -> Self {
        match self {
            Self::Home => Self::Overview,
            Self::Overview => Self::Findings,
            Self::Findings => Self::Coverage,
            Self::Coverage => Self::Home,
        }
    }
}

enum ScanState {
    Idle,
    Loading(Receiver<Result<Report, String>>, Scope),
    Ready(Box<Report>),
    Failed(String),
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Continue,
    Rescan,
    Quit,
}

struct App {
    configuration: Configuration,
    palette: Palette,
    view: View,
    scroll: [u16; 4],
    home_selected: usize,
    findings: ListState,
    scan: ScanState,
    targets: HitTargets,
    screen: Option<actions::Screen>,
}

impl App {
    fn new(configuration: Configuration) -> Self {
        let palette = configuration
            .theme
            .resolve(std::env::var("COLORFGBG").ok().as_deref());
        Self {
            configuration,
            palette,
            view: View::Home,
            scroll: [0; 4],
            home_selected: 0,
            findings: ListState::default().with_selected(Some(0)),
            scan: ScanState::Idle,
            targets: HitTargets::default(),
            screen: None,
        }
    }

    fn refresh(&mut self) {
        if matches!(self.scan, ScanState::Loading(..)) {
            return;
        }
        let configuration = self.configuration.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("gentrail-scan".into())
            .spawn(move || {
                let result = scan::window_end(configuration.end).and_then(|end| {
                    scan::scan_scoped(&configuration.home, end, &configuration.scope)
                });
                // Quitting may discard this read-only result. No output is persisted.
                let _ = sender.send(result);
            });
        self.scan = match worker {
            Ok(_) => ScanState::Loading(receiver, self.configuration.scope.clone()),
            Err(_) => ScanState::Failed("cannot start local scan worker".into()),
        };
        self.scroll = [0; 4];
        self.findings = ListState::default().with_selected(Some(0));
    }

    fn poll(&mut self) -> Result<(), String> {
        if let Some(screen) = &mut self.screen {
            screen.poll();
        }
        let ScanState::Loading(receiver, scope) = &self.scan else {
            return Ok(());
        };
        let result = receiver.try_recv();
        if matches!(result, Err(TryRecvError::Empty)) {
            return Ok(());
        }
        if scope != &self.configuration.scope {
            self.scan = ScanState::Idle;
            self.refresh();
            return Ok(());
        }
        match result {
            Ok(Ok(report)) => self.scan = ScanState::Ready(Box::new(report)),
            Ok(Err(error)) => self.scan = ScanState::Failed(error),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                return Err("local scan worker stopped unexpectedly".into());
            }
        }
        Ok(())
    }

    fn event(&mut self, event: Event) -> Action {
        if let Event::Key(key) = &event
            && key.code == KeyCode::Char('c')
            && key.modifiers.contains(KeyModifiers::CONTROL)
            && key.kind != KeyEventKind::Release
        {
            return Action::Quit;
        }
        if let Some(screen) = &mut self.screen {
            if matches!(event, Event::Resize(..)) {
                screen.invalidate();
            }
            if screen.event(event, &self.configuration, &self.scan) {
                self.screen = None;
            }
            return Action::Continue;
        }
        match event {
            Event::Key(key) => self.key(key),
            Event::Mouse(mouse) => self.mouse(mouse),
            // Hit targets are rebuilt only after the resized screen is drawn.
            Event::Resize(_, _) => {
                self.targets = HitTargets::default();
                Action::Continue
            }
            _ => Action::Continue,
        }
    }

    fn control(&mut self, control: Control) -> Action {
        match control {
            Control::Hooks | Control::Pii | Control::Connect => {
                let page = match control {
                    Control::Hooks => actions::Page::Hooks,
                    Control::Pii => actions::Page::Pii,
                    Control::Connect => actions::Page::Connect,
                    _ => unreachable!("action page"),
                };
                self.screen = Some(actions::Screen::new(page, &self.configuration));
                Action::Continue
            }
            Control::Rescan => {
                self.view = View::Overview;
                Action::Rescan
            }
        }
    }

    fn mouse(&mut self, mouse: MouseEvent) -> Action {
        let position = Position::new(mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                for (index, area) in self.targets.tabs.iter().enumerate() {
                    if area.contains(position) {
                        self.view =
                            [View::Home, View::Overview, View::Findings, View::Coverage][index];
                        return Action::Continue;
                    }
                }
                if self.view == View::Home {
                    for (index, target) in self.targets.controls.into_iter().enumerate() {
                        if let Some((area, control)) = target
                            && area.contains(position)
                        {
                            self.home_selected = index;
                            return self.control(control);
                        }
                    }
                }
                if self.view == View::Findings {
                    for (index, area) in self.targets.findings.iter().enumerate() {
                        if area.contains(position) {
                            self.findings.select(Some(index));
                            break;
                        }
                    }
                }
            }
            MouseEventKind::ScrollDown | MouseEventKind::ScrollUp
                if self.targets.body.contains(position) =>
            {
                if self.view == View::Home {
                    let scroll = &mut self.scroll[0];
                    *scroll = if mouse.kind == MouseEventKind::ScrollDown {
                        scroll.saturating_add(1)
                    } else {
                        scroll.saturating_sub(1)
                    };
                    return Action::Continue;
                }
                return self.key(KeyEvent::new(
                    if mouse.kind == MouseEventKind::ScrollDown {
                        KeyCode::Down
                    } else {
                        KeyCode::Up
                    },
                    KeyModifiers::NONE,
                ));
            }
            _ => {}
        }
        Action::Continue
    }

    fn key(&mut self, key: KeyEvent) -> Action {
        if key.kind == KeyEventKind::Release {
            return Action::Continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Quit;
        }
        if self.view == View::Home
            && let KeyCode::Char(number @ '1'..='4') = key.code
        {
            self.home_selected = number as usize - '1' as usize;
            return self.control(HOME_CONTROLS[self.home_selected]);
        }
        match key.code {
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('r') => return self.control(Control::Rescan),
            KeyCode::Tab => self.view = self.view.next(),
            KeyCode::Char('1') => self.view = View::Home,
            KeyCode::Char('2') => self.view = View::Overview,
            KeyCode::Char('3') => self.view = View::Findings,
            KeyCode::Char('4') => self.view = View::Coverage,
            KeyCode::Enter if self.view == View::Home => {
                return self.control(HOME_CONTROLS[self.home_selected]);
            }
            KeyCode::Down | KeyCode::Char('j') if self.view == View::Home => {
                self.home_selected = (self.home_selected + 1).min(HOME_CONTROLS.len() - 1);
            }
            KeyCode::Up | KeyCode::Char('k') if self.view == View::Home => {
                self.home_selected = self.home_selected.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') if self.view == View::Findings => {
                self.findings.select(Some(
                    self.findings
                        .selected()
                        .unwrap_or(0)
                        .saturating_add(1)
                        .min(AGENT_COUNT - 1),
                ));
            }
            KeyCode::Up | KeyCode::Char('k') if self.view == View::Findings => {
                self.findings.select(Some(
                    self.findings.selected().unwrap_or(0).saturating_sub(1),
                ));
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let scroll = &mut self.scroll[self.view.index()];
                *scroll = scroll.saturating_add(1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                let scroll = &mut self.scroll[self.view.index()];
                *scroll = scroll.saturating_sub(1);
            }
            _ => {}
        }
        if self.view == View::Home
            && matches!(
                key.code,
                KeyCode::Up | KeyCode::Down | KeyCode::Char('j' | 'k')
            )
        {
            let row = [0_u16, 3, 6, 9][self.home_selected];
            let height = self.targets.body.height.max(1);
            self.scroll[0] = self.scroll[0].min(row);
            if row >= self.scroll[0].saturating_add(height) {
                self.scroll[0] = row + 1 - height;
            }
        }
        Action::Continue
    }

    fn draw(&mut self, frame: &mut Frame) {
        self.targets = HitTargets::default();
        let palette = &self.palette;
        let area = frame.area();
        frame.render_widget(
            Block::new().style(Style::default().bg(Color::Reset).fg(palette.text)),
            area,
        );
        if area.width < 70 || area.height < 10 {
            frame.render_widget(
                Paragraph::new("gentrail\n\nResize to 70 × 10 or larger.\nq quits.")
                    .style(Style::default().fg(palette.muted)),
                area,
            );
            return;
        }
        let compact = area.height < 20;
        let content = area.inner(Margin {
            horizontal: 1,
            vertical: u16::from(!compact),
        });
        let [header, _, tabs, _, body, _, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(u16::from(!compact)),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(u16::from(!compact)),
            Constraint::Length(1),
        ])
        .areas(content);
        draw_header(palette, frame, header);
        if let Some(screen) = &self.screen {
            frame.render_widget(
                Paragraph::new(screen.title()).style(
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                tabs,
            );
        } else {
            frame.render_widget(
                Tabs::new(TAB_LABELS)
                    .select(self.view.index())
                    .padding(" ", " ")
                    .divider("   ")
                    .style(Style::default().fg(palette.muted))
                    .highlight_style(
                        Style::default()
                            .fg(palette.accent)
                            .bg(Color::Reset)
                            .add_modifier(Modifier::BOLD),
                    ),
                tabs,
            );
            let mut column = tabs.x;
            for (index, label) in TAB_LABELS.iter().enumerate() {
                let width = label.len() as u16 + 2;
                self.targets.tabs[index] = Rect::new(column, tabs.y, width, 1).intersection(tabs);
                column = column.saturating_add(width + 3);
            }
        }
        let body = if matches!(&self.scan, ScanState::Ready(report) if report.coverage.bounded.is_some())
        {
            let [note, remaining] =
                Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(body);
            frame.render_widget(
                Paragraph::new("Partial scan · some history was not read · see Coverage")
                    .style(Style::default().fg(palette.warning)),
                note,
            );
            remaining
        } else {
            body
        };
        self.targets.body = body;
        let navigation = if matches!(self.view, View::Home | View::Findings) {
            "select"
        } else {
            "scroll"
        };
        let [keys, quiet] =
            Layout::horizontal([Constraint::Min(0), Constraint::Length(10)]).areas(footer);
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("q", Style::default().fg(palette.text)),
                Span::raw(" quit   "),
                Span::styled("Tab", Style::default().fg(palette.text)),
                Span::raw(" views   "),
                Span::styled("j/k ↑↓", Style::default().fg(palette.text)),
                Span::raw(format!(" {navigation}   ")),
                Span::styled("r", Style::default().fg(palette.text)),
                Span::raw(" scan · Enter activate"),
            ]))
            .style(Style::default().fg(palette.muted)),
            keys,
        );
        frame.render_widget(
            Paragraph::new("local")
                .alignment(Alignment::Right)
                .style(Style::default().fg(palette.muted)),
            quiet,
        );
        if self.screen.is_some() {
            frame.render_widget(Clear, keys);
            frame.render_widget(
                Paragraph::new(
                    "Esc back · Ctrl-C quit · ↑↓ select · Enter activate · Wheel scroll",
                )
                .style(Style::default().fg(palette.muted)),
                keys,
            );
        }
        if let Some(screen) = &mut self.screen {
            screen.draw(palette, frame, body, &self.configuration);
            return;
        }
        if self.view == View::Home {
            draw_home(
                palette,
                frame,
                body,
                self.home_selected,
                &mut self.scroll[0],
                &mut self.targets.controls,
            );
            return;
        }
        if self.view == View::Coverage {
            let lines = coverage_lines(palette, &self.scan, &self.configuration.scope);
            draw_scrolled(palette, frame, body, lines, &mut self.scroll[3]);
            return;
        }
        match &self.scan {
            ScanState::Ready(report) => match self.view {
                View::Overview => draw_overview(palette, frame, body, report, &mut self.scroll[1]),
                View::Findings => draw_findings(
                    palette,
                    frame,
                    body,
                    report,
                    &mut self.findings,
                    &mut self.targets.findings,
                ),
                View::Home | View::Coverage => unreachable!("launcher and coverage drawn above"),
            },
            ScanState::Idle => draw_notice(
                palette,
                frame,
                body,
                "Ready when you are",
                "Choose Scan local sessions on Home, or press r.",
                palette.muted,
            ),
            ScanState::Loading(..) => draw_notice(
                palette,
                frame,
                body,
                "Reading local sessions",
                "Your data stays here. You can switch views or quit.",
                palette.muted,
            ),
            ScanState::Failed(error) => draw_notice(
                palette,
                frame,
                body,
                "Scan unavailable",
                &format!("{error}\n\nNo partial or stale counts are shown. Press r to retry."),
                palette.danger,
            ),
        }
    }
}

fn panel(palette: &Palette, title: &str) -> Block<'static> {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.border))
        .style(Style::default().bg(Color::Reset).fg(palette.text))
        .padding(Padding::new(2, 2, 1, 1));
    if title.is_empty() {
        block
    } else {
        block.title(Line::styled(
            format!(" {title} "),
            Style::default().fg(palette.muted),
        ))
    }
}

fn draw_header(palette: &Palette, frame: &mut Frame, area: Rect) {
    frame.render_widget(
        Paragraph::new("gentrail").style(
            Style::default()
                .fg(palette.text)
                .add_modifier(Modifier::BOLD),
        ),
        area,
    );
}

fn draw_notice(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    title: &str,
    message: &str,
    color: Color,
) {
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(
                title.to_owned(),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Line::raw(""),
            Line::raw(message.to_owned()),
        ])
        .wrap(Wrap { trim: false })
        .style(Style::default().fg(palette.text)),
        area,
    );
}

fn signal_color(palette: &Palette, value: u64, color: Color) -> Color {
    if value == 0 { palette.muted } else { color }
}

fn overview_lines(palette: &Palette, report: &Report, width: u16) -> Vec<Line<'static>> {
    let total = report.totals();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{} tasks", format_count(total.tasks)),
                Style::default().fg(palette.success),
            ),
            Span::raw(" · "),
            Span::styled(
                format!(
                    "{} tool calls · Last 30 days",
                    format_count(total.tool_calls)
                ),
                Style::default().fg(palette.accent),
            ),
        ]),
        Line::raw(""),
    ];
    let headings = ["AGENT", "TASKS", "CALLS", "FAILED", "LOOPS", "RISK", "PII"];
    let colors = [
        palette.text,
        palette.success,
        palette.accent,
        palette.danger,
        palette.warning,
        palette.warning,
        palette.danger,
    ];
    let mut rows: Vec<Vec<String>> = report
        .agents()
        .into_iter()
        .map(|(name, counts)| {
            vec![
                name.to_owned(),
                format_count(counts.tasks),
                format_count(counts.tool_calls),
                format_count(counts.failed_tool_calls),
                format_count(counts.retry_loops),
                format_count(counts.potentially_risky_actions),
                format_count(counts.potential_pii_outputs),
            ]
        })
        .collect();
    rows.push(vec![
        "TOTAL".into(),
        format_count(total.tasks),
        format_count(total.tool_calls),
        format_count(total.failed_tool_calls),
        format_count(total.retry_loops),
        format_count(total.potentially_risky_actions),
        format_count(total.potential_pii_outputs),
    ]);
    let widths: Vec<usize> = headings
        .iter()
        .enumerate()
        .map(|(index, heading)| {
            rows.iter()
                .map(|row| row[index].len())
                .max()
                .unwrap_or(0)
                .max(heading.len())
        })
        .collect();
    if widths.iter().sum::<usize>() + 3 * headings.len() + 1 > usize::from(width) {
        // Wide counters remain exact and reachable rather than clipped in a grid.
        for row in &rows {
            lines.push(Line::styled(
                row[0].clone(),
                Style::default().fg(palette.accent),
            ));
            for index in 1..headings.len() {
                lines.push(Line::styled(
                    format!("{}  {}", headings[index], row[index]),
                    Style::default().fg(if row[index] == "0" {
                        palette.muted
                    } else {
                        colors[index]
                    }),
                ));
            }
            lines.push(Line::raw(""));
        }
    } else {
        let border = |left: &str, middle: &str, right: &str| {
            Line::styled(
                format!(
                    "{left}{}{right}",
                    widths
                        .iter()
                        .map(|width| "─".repeat(width + 2))
                        .collect::<Vec<_>>()
                        .join(middle)
                ),
                Style::default().fg(palette.border),
            )
        };
        let row_line = |cells: &[String], header: bool| {
            let mut spans = vec![Span::styled("│", Style::default().fg(palette.border))];
            for (index, cell) in cells.iter().enumerate() {
                let value = if index == 0 {
                    format!(" {cell:<width$} ", width = widths[index])
                } else {
                    format!(" {cell:>width$} ", width = widths[index])
                };
                let color = if header {
                    palette.text
                } else if cell == "0" {
                    palette.muted
                } else {
                    colors[index]
                };
                spans.push(Span::styled(
                    value,
                    Style::default().fg(color).add_modifier(if header {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
                ));
                spans.push(Span::styled("│", Style::default().fg(palette.border)));
            }
            Line::from(spans)
        };
        lines.push(border("╭", "┬", "╮"));
        lines.push(row_line(&headings.map(str::to_owned), true));
        lines.push(border("├", "┼", "┤"));
        for (index, row) in rows.iter().enumerate() {
            if index == AGENT_COUNT {
                lines.push(border("├", "┼", "┤"));
            }
            lines.push(row_line(row, false));
            if index + 1 < AGENT_COUNT {
                lines.push(row_line(&vec![String::new(); headings.len()], false));
            }
        }
        lines.push(border("╰", "┴", "╯"));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "Risk / PII are potential matches, not verdicts.",
        Style::default().fg(palette.muted),
    ));
    lines
}

fn draw_overview(
    palette: &Palette,
    frame: &mut Frame,
    mut area: Rect,
    report: &Report,
    scroll: &mut u16,
) {
    area.width = area.width.min(100);
    let lines = overview_lines(palette, report, area.width);
    draw_scrolled(palette, frame, area, lines, scroll);
}

fn table_lines(
    palette: &Palette,
    headings: &[&str],
    rows: &[Vec<(String, Color)>],
    alignment: Alignment,
) -> Vec<Line<'static>> {
    debug_assert!(rows.iter().all(|row| row.len() == headings.len()));
    let widths: Vec<usize> = headings
        .iter()
        .enumerate()
        .map(|(index, heading)| {
            rows.iter()
                .map(|row| row[index].0.chars().count())
                .max()
                .unwrap_or(0)
                .max(heading.len())
        })
        .collect();
    let border = |left: &str, middle: &str, right: &str| {
        Line::styled(
            format!(
                "{left}{}{right}",
                widths
                    .iter()
                    .map(|width| "─".repeat(width + 2))
                    .collect::<Vec<_>>()
                    .join(middle)
            ),
            Style::default().fg(palette.border),
        )
    };
    let row_line = |cells: &[(String, Color)], header: bool| {
        let mut spans = vec![Span::styled("│", Style::default().fg(palette.border))];
        for (index, (text, color)) in cells.iter().enumerate() {
            let value = if index > 0 && alignment == Alignment::Right {
                format!(" {text:>width$} ", width = widths[index])
            } else {
                format!(" {text:<width$} ", width = widths[index])
            };
            spans.push(Span::styled(
                value,
                Style::default().fg(*color).add_modifier(if header {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
            ));
            spans.push(Span::styled("│", Style::default().fg(palette.border)));
        }
        Line::from(spans)
    };
    let mut lines = vec![
        border("╭", "┬", "╮"),
        row_line(
            &headings
                .iter()
                .map(|text| (text.to_string(), palette.text))
                .collect::<Vec<_>>(),
            true,
        ),
        border("├", "┼", "┤"),
    ];
    lines.extend(rows.iter().map(|row| row_line(row, false)));
    lines.push(border("╰", "┴", "╯"));
    lines
}

fn coverage_lines(palette: &Palette, scan: &ScanState, scope: &Scope) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let ScanState::Ready(report) = scan else {
        lines.push(Line::raw(
            "No completed report. Choose Scan local agents on Home.",
        ));
        return lines;
    };
    let coverage = &report.coverage;
    lines.push(Line::raw(format!(
        "{} → {} (end exclusive)",
        report.window_start.format("%d %b %Y"),
        report.window_end_exclusive.format("%d %b %Y")
    )));
    lines.push(Line::raw(""));
    let mut rows = Vec::new();
    if let Some(bounds) = &coverage.bounded {
        lines.push(Line::styled(
            "PARTIAL TOTALS · unread history was not evaluated",
            Style::default().fg(palette.warning),
        ));
        rows.extend([
            vec![
                ("Oversized records".into(), palette.text),
                (format_count(bounds.oversized_records), palette.warning),
            ],
            vec![
                ("Excluded files".into(), palette.text),
                (
                    format_count(u64::from(bounds.skipped_files)),
                    palette.warning,
                ),
            ],
            vec![
                ("Traversal capped".into(), palette.text),
                (bounds.traversal_limited.to_string(), palette.warning),
            ],
        ]);
    }
    for (label, value) in [
        ("Files", coverage.files as u64),
        ("Missing roots", coverage.missing_roots as u64),
        ("Unreadable", u64::from(coverage.unreadable_entries)),
        ("Unsupported files", u64::from(coverage.unsupported_files)),
        ("Unsupported records", coverage.unsupported_records),
        ("Invalid records", coverage.invalid_records),
        ("Undated", coverage.undated_records),
        ("Unmatched results", coverage.unmatched_tool_results),
        ("Unknown outcomes", coverage.unknown_tool_outcomes),
        ("Unresolved calls", coverage.unresolved_tool_calls),
    ] {
        rows.push(vec![
            (label.into(), palette.text),
            (
                format_count(value),
                if value == 0 {
                    palette.muted
                } else {
                    palette.accent
                },
            ),
        ]);
    }
    lines.extend(table_lines(
        palette,
        &["COVERAGE", "COUNT"],
        &rows,
        Alignment::Right,
    ));
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "PII: limited detection · zero matches ≠ safe",
        Style::default().fg(palette.muted),
    ));
    if !matches!(scope, Scope::User) {
        lines.push(Line::styled(
            "Antigravity cannot be attributed to repo / dir scope.",
            Style::default().fg(palette.warning),
        ));
    }
    lines
}

fn draw_findings(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    report: &Report,
    state: &mut ListState,
    targets: &mut [Rect; AGENT_COUNT],
) {
    let mut area = area;
    area.width = area.width.min(88);
    let compact = area.height < 12;
    let (list_area, inspector) = if compact {
        (area, None)
    } else {
        let [list, _, detail] = Layout::horizontal([
            Constraint::Length(29),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
        .areas(area);
        (list, Some(detail))
    };
    let rows: Vec<ListItem> = report
        .agents()
        .into_iter()
        .enumerate()
        .map(|(index, (name, counts))| {
            let mut lines = vec![
                Line::styled(
                    name,
                    Style::default()
                        .fg(palette.text)
                        .add_modifier(Modifier::BOLD),
                ),
                Line::from(vec![
                    Span::styled(
                        format!("Failed {}", counts.failed_tool_calls),
                        Style::default().fg(signal_color(
                            palette,
                            counts.failed_tool_calls,
                            palette.danger,
                        )),
                    ),
                    Span::styled(" · ", Style::default().fg(palette.muted)),
                    Span::styled(
                        format!("Loops {}", counts.retry_loops),
                        Style::default().fg(signal_color(
                            palette,
                            counts.retry_loops,
                            palette.warning,
                        )),
                    ),
                ]),
            ];
            if compact {
                lines.push(Line::from(vec![
                    Span::raw(format!(
                        "Tasks {} · Calls {} · ",
                        counts.tasks, counts.tool_calls
                    )),
                    Span::styled(
                        format!(
                            "{} risky · {} PII",
                            counts.potentially_risky_actions, counts.potential_pii_outputs
                        ),
                        Style::default().fg(signal_color(
                            palette,
                            counts.potentially_risky_actions + counts.potential_pii_outputs,
                            palette.danger,
                        )),
                    ),
                ]));
            } else {
                lines.insert(1, Line::raw(""));
                if index + 1 < AGENT_COUNT {
                    lines.push(Line::raw(""));
                }
            }
            ListItem::new(lines)
        })
        .collect();
    let block =
        panel(palette, "Signals by agent").border_style(Style::default().fg(palette.accent));
    let block = if compact {
        block.padding(Padding::horizontal(2))
    } else {
        block
    };
    let inner = block.inner(list_area);
    frame.render_stateful_widget(
        List::new(rows)
            .block(block)
            .highlight_style(Style::default().bg(Color::Reset))
            .highlight_symbol("› ")
            .repeat_highlight_symbol(false),
        list_area,
        state,
    );
    let mut row = inner.y;
    for (index, target) in targets.iter_mut().enumerate().skip(state.offset()) {
        let height = if compact {
            3
        } else if index + 1 < AGENT_COUNT {
            4
        } else {
            3
        };
        *target = Rect::new(inner.x, row, inner.width, height).intersection(inner);
        row = row.saturating_add(height);
    }
    if let Some(area) = inspector {
        let (name, counts) = report.agents()[state.selected().unwrap_or(0).min(AGENT_COUNT - 1)];
        let block = panel(palette, "Inspector");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let mut lines = vec![
            Line::styled(
                name,
                Style::default()
                    .fg(palette.text)
                    .add_modifier(Modifier::BOLD),
            ),
            Line::raw(""),
        ];
        let metrics = [
            ("Tasks", counts.tasks, palette.text),
            ("Tool calls", counts.tool_calls, palette.text),
            ("Failed calls", counts.failed_tool_calls, palette.danger),
            ("Retry loops", counts.retry_loops, palette.warning),
            (
                "Risky actions",
                counts.potentially_risky_actions,
                palette.danger,
            ),
            ("PII outputs", counts.potential_pii_outputs, palette.danger),
        ];
        let rows: Vec<_> = metrics
            .iter()
            .map(|(label, value, color)| {
                vec![
                    (label.to_string(), palette.text),
                    (format_count(*value), signal_color(palette, *value, *color)),
                ]
            })
            .collect();
        let table = table_lines(palette, &["SIGNAL", "COUNT"], &rows, Alignment::Right);
        if table[0].width() <= usize::from(inner.width) {
            lines.extend(table);
        } else {
            for (label, value, color) in metrics {
                lines.push(metric_line(palette, label, value, color, inner.width));
            }
        }
        lines.extend([
            Line::raw(""),
            Line::styled(
                "Loops: third identical failure.",
                Style::default().fg(palette.muted),
            ),
            Line::styled(
                "Counted once per failure streak.",
                Style::default().fg(palette.muted),
            ),
            Line::styled(
                "PII counts outputs, not values.",
                Style::default().fg(palette.muted),
            ),
            Line::styled(
                "Coverage and limits: Coverage tab.",
                Style::default().fg(palette.muted),
            ),
        ]);
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }
}

fn metric_line(
    palette: &Palette,
    label: &str,
    value: u64,
    color: Color,
    width: u16,
) -> Line<'static> {
    let color = signal_color(palette, value, color);
    let value = format_count(value);
    let label_width = usize::from(width).saturating_sub(value.len()).min(18);
    Line::from(vec![
        Span::styled(
            format!("{label:<label_width$}"),
            Style::default().fg(palette.muted),
        ),
        Span::styled(
            value,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
    ])
}

fn draw_scrolled(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    lines: Vec<Line<'static>>,
    scroll: &mut u16,
) {
    let inner = area;
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let line_count = paragraph.line_count(inner.width);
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

fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "Record only",
        Mode::Enforce => "Enforce",
    }
}

fn home_lines(palette: &Palette, selected: usize) -> Vec<Line<'static>> {
    let button = |index: usize, label: &str| {
        Span::styled(
            format!("[{label}]"),
            Style::default()
                .fg(if index == selected {
                    palette.success
                } else {
                    palette.accent
                })
                .add_modifier(if index == selected {
                    Modifier::BOLD | Modifier::UNDERLINED
                } else {
                    Modifier::empty()
                }),
        )
    };
    vec![
        Line::from(button(0, "1 Scan local sessions")),
        Line::raw("Claude, Codex, pi, omp, Antigravity · Last 30 days"),
        Line::raw(""),
        Line::from(button(1, "2 Agent hooks")),
        Line::raw("Install, remove, or select record-only / enforce."),
        Line::raw(""),
        Line::from(button(2, "3 Check / redact PII")),
        Line::raw("Check text or preview masking locally. Limited detection."),
        Line::raw(""),
        Line::from(button(3, "4 Connect / Update")),
        Line::raw("Local sync preview or opt-in update check."),
        Line::raw(""),
    ]
}

fn draw_home(
    palette: &Palette,
    frame: &mut Frame,
    mut area: Rect,
    selected: usize,
    scroll: &mut u16,
    targets: &mut [Option<(Rect, Control)>; 4],
) {
    area.width = area.width.min(80);
    let lines = home_lines(palette, selected);
    draw_scrolled(palette, frame, area, lines.clone(), scroll);
    for (index, (row, label)) in [
        (0, "[1 Scan local sessions]"),
        (3, "[2 Agent hooks]"),
        (6, "[3 Check / redact PII]"),
        (9, "[4 Connect / Update]"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = i32::from(area.y) + row - i32::from(*scroll);
        if y >= i32::from(area.y) && y < i32::from(area.bottom()) {
            let text = lines[row as usize].to_string();
            if let Some(column) = text.find(label) {
                targets[index] = Some((
                    Rect::new(
                        area.x + text[..column].chars().count() as u16,
                        y as u16,
                        label.len() as u16,
                        1,
                    )
                    .intersection(area),
                    HOME_CONTROLS[index],
                ));
            }
        }
    }
}
