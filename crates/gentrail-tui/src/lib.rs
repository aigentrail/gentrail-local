mod actions;
mod guardrails;
mod implementation;
mod markdown;
mod navigation;
mod onboarding;
mod priorities;
mod problems;
mod progress;
mod recommendations;
mod review;
mod scope_picker;
mod settings;
mod workspace;

#[cfg(test)]
mod tests;

use chrono::{DateTime, Utc};
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use gentrail_core::analysis::Analysis;
use gentrail_core::report::{Counts, Report, Source, format_count};
use gentrail_core::scan;
use gentrail_core::scope::{Mode, Scope};
use gentrail_guard::fix;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, ListState, Padding, Paragraph, Tabs, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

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

const GUTTER_X: u16 = 2;
const GUTTER_Y: u16 = 1;
const PANEL_PADDING: Padding = Padding::new(GUTTER_X, GUTTER_X, GUTTER_Y, GUTTER_Y);
const COMPACT_PADDING: Padding = Padding::new(GUTTER_X, GUTTER_X, 0, 0);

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

enum ListMark {
    Checkbox(bool),
    Partial,
    Radio(bool),
}

impl Palette {
    pub(crate) fn surface_bg(&self) -> Color {
        if self.text == Self::DARK.text {
            Color::Rgb(31, 38, 51)
        } else {
            Color::Rgb(232, 236, 242)
        }
    }

    fn list_line<'a>(
        &self,
        focused: bool,
        mark: Option<ListMark>,
        title: impl Into<std::borrow::Cow<'a, str>>,
    ) -> Line<'a> {
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let bg = if focused {
            Style::default().bg(self.surface_bg())
        } else {
            Style::default()
        };
        let mut spans = vec![if focused {
            Span::styled("▌ ", bold.fg(self.accent).patch(bg))
        } else {
            Span::raw("  ")
        }];
        if let Some(mark) = mark {
            let (symbol, color) = match mark {
                ListMark::Checkbox(true) => ("[✓] ", self.success),
                ListMark::Checkbox(false) => ("[ ] ", self.muted),
                ListMark::Partial => ("[−] ", self.success),
                ListMark::Radio(true) => ("(●) ", self.success),
                ListMark::Radio(false) => ("( ) ", self.muted),
            };
            spans.push(Span::styled(symbol, Style::default().fg(color).patch(bg)));
        }
        let style = if focused { bold } else { Style::default() };
        spans.push(Span::styled(title, style.fg(self.text).patch(bg)));
        Line::from(spans)
    }

    fn action_line(&self, selected: bool, label: &str) -> Line<'static> {
        if selected {
            Line::styled(
                format!("› {label}"),
                Style::default()
                    .fg(self.accent)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Line::styled(format!("  {label}"), Style::default().fg(self.text))
        }
    }

    fn primary_action(&self, focused: bool) -> Style {
        let style = Style::default()
            .fg(self.warning)
            .add_modifier(Modifier::BOLD);
        if focused {
            style.add_modifier(Modifier::UNDERLINED)
        } else {
            style
        }
    }

    // Wattkit's green / teal / amber roles, darkened for AA on light terminals.
    // Neutral text and the AA-adjusted red retain the existing theme roles.
    const LIGHT: Self = Self {
        border: Color::Rgb(104, 107, 118),
        text: Color::Rgb(25, 26, 32),
        muted: Color::Rgb(104, 107, 118),
        accent: Color::Rgb(28, 42, 252),
        warning: Color::Rgb(143, 98, 0),
        danger: Color::Rgb(196, 42, 47),
        success: Color::Rgb(30, 122, 75),
    };

    // Wattkit's exact dark green, teal, and amber. Red is lightened for AA text.
    const DARK: Self = Self {
        border: Color::Rgb(132, 136, 145),
        text: Color::Rgb(242, 243, 246),
        muted: Color::Rgb(200, 202, 210),
        accent: Color::Rgb(96, 118, 255),
        warning: Color::Rgb(255, 194, 0),
        danger: Color::Rgb(244, 110, 115),
        success: Color::Rgb(0, 174, 107),
    };
}

#[derive(Clone)]
pub struct Configuration {
    pub home: PathBuf,
    pub use_agent_dirs: bool,
    pub scope: Scope,
    pub mode: Mode,
    pub theme: Theme,
    pub end: Option<DateTime<Utc>>,
}

impl Configuration {
    fn hook_home(&self) -> Option<&std::path::Path> {
        (!self.use_agent_dirs).then_some(self.home.as_path())
    }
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
    let mut app = App::new(configuration);
    app.onboarding();
    let mut terminal = start_terminal()?;
    loop {
        let mut action = app.poll()?;
        if let Action::Review(handoff) = action {
            app.start_review(&handoff);
            action = Action::Continue;
        }
        terminal
            .draw(|frame| app.draw(frame))
            .map_err(|_| "cannot draw terminal")?;
        if matches!(action, Action::Continue)
            && event::poll(Duration::from_millis(100)).map_err(|_| "cannot poll terminal")?
        {
            action = app.event(event::read().map_err(|_| "cannot read terminal event")?);
        }
        match action {
            Action::Quit => return Ok(()),
            Action::Continue => {}
            Action::Review(handoff) => app.start_review(&handoff),
            Action::LaunchAgent(handoff) => {
                drop(terminal);
                restore_terminal();
                let result = fix::launch(&handoff);
                terminal = start_terminal()?;
                app.handoff_finished(result);
            }
        }
    }
}

fn start_terminal() -> Result<DefaultTerminal, String> {
    crossterm::terminal::enable_raw_mode().map_err(|_| "cannot enable terminal input")?;
    crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::EnterAlternateScreen,
        EnableMouseCapture,
        EnableBracketedPaste,
    )
    .map_err(|_| "cannot enter fullscreen mode")?;
    let mut terminal = DefaultTerminal::new(CrosstermBackend::new(std::io::stdout()))
        .map_err(|_| "cannot initialize terminal")?;
    terminal
        .clear()
        .map_err(|_| "cannot clear application screen")?;
    Ok(terminal)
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
        DisableBracketedPaste,
        crossterm::terminal::LeaveAlternateScreen,
        crossterm::cursor::Show
    );
    let _ = crossterm::terminal::disable_raw_mode();
}

const SCAN_TABS: [(View, &str); 4] = [
    (View::Recommendations, "Suggestions"),
    (View::ScanDetails, "Scan details"),
    (View::Problems, "Problems"),
    (View::Progress, "Tracked changes"),
];
const HOME_CONTROLS: [(Control, char); 5] = [
    (Control::OpenScan, '1'),
    (Control::Rescan, 'r'),
    (Control::Hooks, 'h'),
    (Control::Activity, 'a'),
    (Control::Settings, 's'),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Control {
    Activity,
    OpenScan,
    Hooks,
    Pii,
    Connect,
    Settings,
    Rescan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Focus {
    Home,
    Tabs,
    Content,
    Ask,
    Recommendation(recommendations::Command),
}

fn next_focus(index: usize, count: usize, key: KeyCode) -> usize {
    debug_assert!(count > 0);
    let step = if key == KeyCode::BackTab {
        count - 1
    } else {
        1
    };
    (index + step) % count
}

#[derive(Default)]
struct HitTargets {
    rail: Rect,
    nav_pages: [Rect; 5],
    rescan: Rect,
    highlights: Vec<(Rect, usize)>,
    home: Rect,
    guardrails: Rect,
    help: Rect,
    tabs: [Rect; SCAN_TABS.len()],
    controls: [Option<(Rect, Control)>; HOME_CONTROLS.len()],
    body: Rect,
    focus: Vec<(Focus, Rect)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    Home,
    Recommendations,
    ScanDetails,
    Problems,
    Progress,
}

struct ScanProgress {
    started: Instant,
    updates: Receiver<gentrail_core::report::Source>,
    agent: &'static str,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    reviewer: Option<Result<fix::InstalledAgent, String>>,
}

impl ScanProgress {
    fn new(started: Instant) -> (mpsc::Sender<gentrail_core::report::Source>, Self) {
        // The scanner emits at most one update per configured history root.
        let (sender, updates) = mpsc::channel();
        (
            sender,
            Self {
                started,
                updates,
                cancelled: Default::default(),
                agent: "local sessions",
                reviewer: None,
            },
        )
    }
}

enum ScanState {
    Idle,
    Loading(Receiver<Result<Analysis, String>>, Scope, ScanProgress),
    Ready(Box<Analysis>),
    Failed(String),
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Continue,
    Quit,
    Review(fix::Handoff),
    LaunchAgent(fix::Handoff),
}

enum Notice {
    Implementation(String),
    Error(String),
    Info(&'static str),
}

enum Overlay {
    None,
    Setup(Box<onboarding::Setup>),
    Settings(Box<settings::Settings>),
    Screen(Box<actions::Screen>),
    Commands(Commands),
    ScopePicker(Box<scope_picker::ScopePicker>),
    Guardrails(guardrails::Picker),
}

impl Overlay {
    fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    fn is_commands(&self) -> bool {
        matches!(self, Self::Commands(_))
    }

    fn is_setup(&self) -> bool {
        matches!(self, Self::Setup(_))
    }

    fn is_settings(&self) -> bool {
        matches!(self, Self::Settings(_))
    }

    fn is_screen(&self) -> bool {
        matches!(self, Self::Screen(_))
    }

    /// Full-page overlays that replace the underlying page rather than floating over it.
    fn is_page(&self) -> bool {
        matches!(self, Self::Setup(_) | Self::Settings(_) | Self::Screen(_))
    }

    #[cfg(test)]
    fn screen(&self) -> Option<&actions::Screen> {
        match self {
            Self::Screen(screen) => Some(screen),
            _ => None,
        }
    }

    fn screen_mut(&mut self) -> Option<&mut actions::Screen> {
        match self {
            Self::Screen(screen) => Some(screen),
            _ => None,
        }
    }

    #[cfg(test)]
    fn settings_mut(&mut self) -> Option<&mut settings::Settings> {
        match self {
            Self::Settings(settings) => Some(settings),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SeeFocus {
    #[default]
    TopFindings,
    Control,
}

struct App {
    configuration: Configuration,
    palette: Palette,
    view: View,
    details: Pager,
    problems: problems::Panel,
    recommendations: recommendations::Panel,
    workspace: workspace::Panel,
    progress: progress::Panel,
    overlay: Overlay,
    scored_findings: Vec<gentrail_core::factory::ScoredFinding>,
    home_selected: usize,
    see_focus: SeeFocus,
    see_selected: usize,
    see_control_selected: usize,
    background_refresh: Option<(mpsc::Receiver<Result<Analysis, String>>, Scope)>,
    rail_focus: Option<usize>,
    scan: ScanState,
    targets: HitTargets,
    focus: Option<Focus>,
    implementation: Option<implementation::Session>,
    preferred: Option<fix::Agent>,
    notice: Option<Notice>,
    guardrails: guardrails::Status,
}

fn analysis_label(agent: Option<fix::Agent>) -> String {
    agent.map_or_else(
        || "No harness selected".to_owned(),
        |a| a.reviewer_label().to_owned(),
    )
}

impl App {
    fn new(configuration: Configuration) -> Self {
        let palette = configuration
            .theme
            .resolve(std::env::var("COLORFGBG").ok().as_deref());
        let guardrails = guardrails::Status::load(&configuration);
        Self {
            configuration,
            palette,
            view: View::Home,
            details: Pager::default(),
            problems: Default::default(),
            recommendations: recommendations::Panel::default(),
            workspace: workspace::Panel::default(),
            progress: progress::Panel::default(),
            overlay: Overlay::None,
            scored_findings: Vec::new(),
            home_selected: 0,
            see_focus: SeeFocus::TopFindings,
            see_selected: 0,
            see_control_selected: 0,
            background_refresh: None,
            rail_focus: None,
            scan: ScanState::Idle,
            targets: HitTargets::default(),
            focus: None,
            implementation: None,
            preferred: None,
            notice: None,
            guardrails,
        }
    }

    fn onboarding(&mut self) {
        let profile =
            gentrail_core::history::History::open(&self.configuration.home).and_then(|history| {
                let profile = onboarding::Profile::load(&history)?;
                match gentrail_core::recommendation_state::previous_scan(
                    &history,
                    &self.configuration.scope,
                    self.configuration.end,
                ) {
                    Ok(Some(saved)) => {
                        let config = gentrail_core::factory::FactoryConfig::load(
                            None,
                            self.configuration.hook_home(),
                        );
                        self.scored_findings =
                            gentrail_core::factory::score_analysis(&saved, &config);
                        self.scan = ScanState::Ready(Box::new(saved));
                        if self.configuration.end.is_none()
                            && let Ok(selection) = scan::Selection::new(
                                self.configuration.scope.clone(),
                                std::time::SystemTime::now().into(),
                                gentrail_core::report::Source::ALL.to_vec(),
                                None,
                            )
                        {
                            let home = self.configuration.home.clone();
                            let scope = self.configuration.scope.clone();
                            let (tx, rx) = mpsc::sync_channel(1);
                            if std::thread::Builder::new()
                                .name("gentrail-bg-refresh".into())
                                .spawn(move || {
                                    let _ = tx.send(selection.analyze(&home, &|_| {}));
                                })
                                .is_ok()
                            {
                                self.background_refresh = Some((rx, scope));
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => self.notice = Some(Notice::Error(error)),
                }
                Ok::<_, String>(profile)
            });
        match profile {
            Ok(profile) => {
                self.preferred = profile.as_ref().and_then(|p| p.agent);
                self.recommendations.reviewer = self.preferred;
                let empty_scan = match &self.scan {
                    ScanState::Idle => true,
                    ScanState::Ready(a) => {
                        a.sessions_by_agent.values().copied().sum::<u32>() == 0
                            && a.report.coverage.files > 0
                    }
                    _ => false,
                };
                if profile.is_none() || empty_scan {
                    self.preview(profile);
                }
            }
            Err(error) => self.notice = Some(Notice::Error(error)),
        }
    }

    fn preview(&mut self, profile: Option<onboarding::Profile>) {
        let previous = match &self.scan {
            ScanState::Ready(a) => Some(a.as_ref()),
            _ => None,
        };
        match onboarding::Setup::new(&self.configuration, profile, previous) {
            Ok(setup) => {
                self.overlay = Overlay::Setup(Box::new(setup));
                self.notice = None;
                self.focus = None;
            }
            Err(e) => self.notice = Some(Notice::Error(e)),
        }
    }

    fn apply_profile(&mut self, profile: onboarding::Profile) {
        self.preferred = profile.agent;
        if let ScanState::Ready(analysis) = &mut self.scan {
            analysis.ranking.work = profile.work;
            analysis.ranking.priorities = Some(profile.goals);
            self.recommendations = recommendations::Panel::default();
            self.recommendations.reviewer = self.preferred;
        }
    }

    fn open_settings(&mut self) {
        match gentrail_core::history::History::open(&self.configuration.home).and_then(|history| {
            let mut profile = onboarding::Profile::load(&history)?.unwrap_or_default();
            profile.protection = gentrail_guard::protection::load(&self.configuration.home)?;
            Ok(profile)
        }) {
            Ok(profile) => {
                self.notice = None;
                self.overlay = Overlay::Settings(Box::new(settings::Settings::new(profile)));
            }
            Err(error) => self.notice = Some(Notice::Error(error)),
        }
    }

    fn review(&mut self, prompt: String) {
        self.overlay = Overlay::Screen(Box::new(actions::Screen::for_review(
            prompt,
            &self.configuration,
            self.recommendations.reviewer,
            None,
        )));
    }

    fn handoff_finished(&mut self, result: Result<(), String>) {
        if result.is_ok()
            && let ScanState::Ready(analysis) = &mut self.scan
            && let Some(task) = self
                .overlay
                .screen_mut()
                .and_then(|screen| screen.implementation.take())
        {
            self.overlay = Overlay::None;
            match task {
                actions::Implementation::Single(_) => {
                    self.recommendations.verify(analysis, &self.configuration)
                }
                actions::Implementation::Batch { missing, .. } => self
                    .recommendations
                    .verify_batch(missing, analysis, &self.configuration),
            }
            self.progress.invalidate_status();
        } else if let Some(screen) = self.overlay.screen_mut() {
            screen.handoff_finished(result);
        } else if let Err(error) = result {
            self.notice = Some(Notice::Error(error));
        }
    }

    fn start_review(&mut self, handoff: &fix::Handoff) {
        let in_place = self.overlay.is_screen();
        self.overlay = Overlay::None;
        self.view = View::Recommendations;
        self.focus = None;
        self.recommendations.agent_review = Some(review::Review::start(handoff, in_place));
    }
    fn review_scan(&mut self) {
        if self
            .recommendations
            .agent_review
            .as_ref()
            .is_some_and(review::Review::running)
        {
            return;
        }
        if let ScanState::Ready(analysis) = &mut self.scan {
            let totals = analysis.totals();
            if totals.failed_tool_calls > 0
                && totals.error_signatures.is_empty()
                && let Ok(fresh) = scan::scan_scoped(
                    &self.configuration.home,
                    analysis.report.window_end_exclusive,
                    &self.configuration.scope,
                )
            {
                analysis.report.hydrate_evidence(&fresh);
            }
            let prompt = fix::workflow_prompt(analysis, &self.configuration.scope);
            self.review(prompt);
        }
    }

    fn start_scan(&mut self, selection: scan::Selection, reviewer: Option<fix::Agent>) {
        debug_assert!(!matches!(self.scan, ScanState::Loading(..)));
        self.configuration.scope = selection.scope().clone();
        let home = self.configuration.home.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        let (reading, mut progress) = ScanProgress::new(Instant::now());
        // Bind the executable to this scan, not a later settings change.
        progress.cancelled = selection.cancelled.clone();
        progress.reviewer = reviewer.map(|agent| fix::select(&fix::reviewers(), Some(agent)));
        let harness = progress
            .reviewer
            .as_ref()
            .and_then(|res| res.as_ref().ok().cloned());
        let cancel_flag = selection.cancelled.clone();
        let worker = std::thread::Builder::new()
            .name("gentrail-scan".into())
            .spawn(move || {
                let mut result = selection.analyze(&home, &|source| {
                    let _ = reading.send(source);
                });
                if let Ok(analysis) = &mut result
                    && let Some(installed) = &harness
                    && analysis.sessions_by_agent.values().copied().sum::<u32>() > 0
                    && gentrail_core::llm_scan::enrich_with_harness(
                        analysis,
                        installed,
                        &home,
                        &cancel_flag,
                    )
                    .is_err()
                {
                    analysis.recommendations.clear();
                }
                // Quitting may discard the UI result. Redacted history remains local.
                let _ = sender.send(result);
            });
        self.scan = match worker {
            Ok(_) => ScanState::Loading(receiver, self.configuration.scope.clone(), progress),
            Err(_) => ScanState::Failed("cannot start local scan worker".into()),
        };
        self.details = Pager::default();
        self.problems = Default::default();
        self.recommendations = recommendations::Panel::default();
        self.progress = progress::Panel::default();
    }

    fn poll(&mut self) -> Result<Action, String> {
        self.workspace.poll(&self.configuration);
        if let ScanState::Ready(analysis) = &self.scan {
            if let Some(indices) = self
                .overlay
                .screen_mut()
                .and_then(actions::Screen::take_local_implementation)
            {
                self.overlay = Overlay::None;
                self.implementation = Some(implementation::Session::direct(
                    indices,
                    implementation::Operation::Apply,
                    analysis,
                    &self.configuration,
                ));
                self.focus = None;
            }
            if let Some(session) = &mut self.implementation {
                session.poll(analysis, &self.configuration);
                if let Some((tracked, notice)) = session.completion() {
                    self.implementation = None;
                    self.workspace.refresh(&self.configuration.home);
                    self.notice = notice;
                    self.focus = None;
                    if self.recommendations.in_detail() {
                        self.recommendations.close_detail(analysis);
                    }
                    self.view = if let Some(index) = tracked {
                        self.progress.select_tracked(analysis, index);
                        View::Progress
                    } else {
                        View::Recommendations
                    };
                }
            }
            self.recommendations.poll_review(analysis);
        }
        if let Some(screen) = self.overlay.screen_mut() {
            screen.poll();
        }
        if let Some((rx, scope)) = &self.background_refresh {
            match rx.try_recv() {
                Ok(Ok(fresh)) => {
                    if *scope == self.configuration.scope
                        && matches!(self.scan, ScanState::Ready(_))
                    {
                        let config = gentrail_core::factory::FactoryConfig::load(
                            None,
                            self.configuration.hook_home(),
                        );
                        self.scored_findings =
                            gentrail_core::factory::score_analysis(&fresh, &config);
                        if self.view == View::Problems && problems::entries(&fresh).is_empty() {
                            self.view = View::ScanDetails;
                        }
                        self.scan = ScanState::Ready(Box::new(fresh));
                    }
                    self.background_refresh = None;
                }
                Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.background_refresh = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let ScanState::Loading(receiver, scope, progress) = &mut self.scan else {
            return Ok(Action::Continue);
        };
        if let Some(source) = progress.updates.try_iter().last() {
            progress.agent = source.identity().1;
        }
        // Fast scans can finish within one input tick. Don't paint a spinner
        // for a single frame or delay results that are already available.
        let grace = Duration::from_millis(100).saturating_sub(progress.started.elapsed());
        let result = match receiver.recv_timeout(grace) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => return Ok(Action::Continue),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("local scan worker stopped unexpectedly".into());
            }
        };
        if *scope != self.configuration.scope {
            self.scan = ScanState::Idle;
            self.notice = Some(Notice::Info("Scope changed. Press r to review access."));
            return Ok(Action::Continue);
        }
        match result {
            Ok(report) => {
                self.notice = None;
                if report.open_suggestions() == 0 && self.view == View::Recommendations {
                    self.view = Self::without_suggestions(&report);
                } else if self.view == View::Problems && problems::entries(&report).is_empty() {
                    self.view = View::ScanDetails;
                }
                let mut action = Action::Continue;
                if self.view == View::Recommendations && self.overlay.is_none() {
                    match progress.reviewer.take() {
                        Some(Ok(installed))
                            if Some(installed.agent) == self.preferred
                                && report
                                    .recommendations
                                    .iter()
                                    .any(|item| report.actionable(item)) =>
                        {
                            let scope = &self.configuration.scope;
                            action = Action::Review(fix::Handoff::with_prompt(
                                installed,
                                fix::workflow_prompt(&report, scope),
                                scope,
                            ));
                        }
                        Some(Err(_)) => self.notice = Some(Notice::Error(
                            "Agent unavailable. Showing local results. Choose another in Settings."
                                .into(),
                        )),
                        _ => {}
                    }
                }
                let config = gentrail_core::factory::FactoryConfig::load(
                    None,
                    self.configuration.hook_home(),
                );
                self.scored_findings = gentrail_core::factory::score_analysis(&report, &config);
                self.scan = ScanState::Ready(Box::new(report));
                self.recommendations.reviewer = self.preferred;
                self.workspace.refresh(&self.configuration.home);
                self.focus = None;
                return Ok(action);
            }
            Err(error) => self.scan = ScanState::Failed(error),
        }
        Ok(Action::Continue)
    }

    fn event(&mut self, mut event: Event) -> Action {
        if matches!(self.notice, Some(Notice::Implementation(_)))
            && matches!(&event,Event::Key(key) if key.kind==KeyEventKind::Press)
        {
            self.notice = None;
        }
        if self.workspace.open && self.overlay.is_none() {
            let analysis = match &self.scan {
                ScanState::Ready(analysis) => Some(analysis.as_ref()),
                _ => None,
            };
            if self.workspace.event(
                &event,
                analysis,
                self.recommendations.reviewer,
                &self.configuration,
            ) {
                // A change or an undo moves what the other views count.
                if let ScanState::Ready(analysis) = &mut self.scan
                    && let Ok(history) =
                        gentrail_core::history::History::open(&self.configuration.home)
                    && let Ok(applied) =
                        gentrail_core::impact::applied(&history, &self.configuration.scope)
                {
                    analysis.ranking.applied = applied;
                    self.progress.invalidate();
                }
                return Action::Continue;
            }
        }
        if let Some(session) = &mut self.implementation
            && let ScanState::Ready(analysis) = &mut self.scan
        {
            if !session.minimized {
                if session.event(
                    &event,
                    analysis,
                    &mut self.recommendations,
                    &self.configuration,
                ) {
                    self.implementation = None;
                    self.workspace.refresh(&self.configuration.home);
                    self.guardrails = guardrails::Status::load(&self.configuration);
                }
                self.progress.invalidate_status();
                return Action::Continue;
            }
            if matches!(&event,Event::Key(k) if k.code==KeyCode::Char('g') && k.modifiers.contains(KeyModifiers::CONTROL))
            {
                session.minimized = false;
                return Action::Continue;
            }
        }
        // Terminals encode Shift+Tab as either CSI Z or a modified Tab.
        if let Event::Key(key) = &mut event
            && key.code == KeyCode::Tab
            && key.modifiers.contains(KeyModifiers::SHIFT)
        {
            key.code = KeyCode::BackTab;
        }
        if let Event::Key(key) = &event
            && key.code == KeyCode::Char('c')
            && key.modifiers.contains(KeyModifiers::CONTROL)
            && key.kind != KeyEventKind::Release
        {
            return Action::Quit;
        }
        if let Some(action) = self.navigation_event(&event) {
            return action;
        }
        if let Overlay::Settings(settings) = &mut self.overlay {
            if !settings.editing_endpoint()
                && matches!(&event, Event::Key(key) if key.kind == KeyEventKind::Press && key.code == KeyCode::Char('q'))
            {
                return Action::Quit;
            }
            match settings.event(&event) {
                settings::Outcome::Stay => {}
                settings::Outcome::Cancel => {
                    self.overlay = Overlay::None;
                    self.notice = Some(Notice::Info("Settings unchanged. Changes cancelled."));
                }
                settings::Outcome::Save(profile, write_protection) => {
                    if let Err(error) =
                        profile.save_with_protection(&self.configuration.home, write_protection)
                    {
                        settings.error = Some(error);
                        return Action::Continue;
                    }
                    let refresh = settings.scan_changed();
                    if refresh {
                        self.scan = ScanState::Idle;
                        self.view = View::Home;
                        self.recommendations = recommendations::Panel::default();
                    }
                    self.apply_profile(profile);
                    self.overlay = Overlay::None;
                    self.notice = Some(Notice::Info(if refresh {
                        "PII detection changed. Press r to rescan."
                    } else {
                        "Settings saved."
                    }));
                }
            }
            return Action::Continue;
        }
        if let Overlay::Setup(setup) = &mut self.overlay {
            self.notice = None;
            match setup.event(&event, &self.configuration.home) {
                Err(e) => self.notice = Some(Notice::Error(e)),
                Ok(onboarding::Outcome::Stay) => {}
                Ok(onboarding::Outcome::Back) => self.overlay = Overlay::None,
                Ok(onboarding::Outcome::Exit) => return Action::Quit,
                Ok(onboarding::Outcome::Scan(selection, reviewer)) => {
                    self.overlay = Overlay::None;
                    self.home_selected = 0;
                    self.view = View::Home;
                    self.start_scan(selection, reviewer);
                }
            }
            return Action::Continue;
        }
        if let ScanState::Loading(_, _, progress) = &self.scan
            && self.overlay.is_none()
            && matches!(&event,Event::Key(k) if k.kind==KeyEventKind::Press && k.code==KeyCode::Esc)
        {
            progress
                .cancelled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            self.notice = Some(Notice::Info(
                "Stopping after the current file. Completed saves stay local.",
            ));
            return Action::Continue;
        }
        if let Overlay::Screen(screen) = &mut self.overlay {
            if matches!(event, Event::Resize(..)) {
                screen.invalidate();
            }
            return match screen.event(event, &self.configuration, &self.scan) {
                actions::ScreenAction::Quit => Action::Quit,
                actions::ScreenAction::Continue => Action::Continue,
                actions::ScreenAction::ChooseAgent => {
                    if self.recommendations.reviewer.is_some()
                        && matches!(self.scan, ScanState::Ready(_))
                    {
                        self.review_scan();
                    } else {
                        self.overlay = Overlay::Screen(Box::new(actions::Screen::new(
                            actions::Page::Agent,
                            &self.configuration,
                        )));
                    }
                    Action::Continue
                }
                actions::ScreenAction::Back => {
                    self.overlay = Overlay::None;
                    self.guardrails = guardrails::Status::load(&self.configuration);
                    Action::Continue
                }
                actions::ScreenAction::Review(handoff) => {
                    self.recommendations.reviewer = Some(handoff.agent());
                    Action::Review(handoff)
                }
                actions::ScreenAction::Launch(handoff) => {
                    if let ScanState::Ready(analysis) = &self.scan
                        && let Some(indices) = screen.take_indices()
                    {
                        self.recommendations.reviewer = Some(handoff.agent());
                        self.overlay = Overlay::None;
                        self.focus = None;
                        self.implementation = Some(implementation::Session::start(
                            &handoff,
                            indices,
                            analysis,
                            &self.configuration,
                        ));
                        Action::Continue
                    } else {
                        Action::LaunchAgent(handoff)
                    }
                }
            };
        }
        // Pack rows own the digit keys, so this runs before the Home shortcut remap.
        if let Overlay::Guardrails(picker) = &mut self.overlay {
            let action = match event {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if key.code == KeyCode::Char('q') {
                        return Action::Quit;
                    }
                    picker.key(key.code)
                }
                Event::Mouse(m) if m.kind == MouseEventKind::Down(MouseButton::Left) => {
                    picker.click(Position::new(m.column, m.row))
                }
                _ => guardrails::PickerAction::Continue,
            };
            match action {
                guardrails::PickerAction::Continue => {}
                guardrails::PickerAction::Close => self.overlay = Overlay::None,
                guardrails::PickerAction::Toggle(pack) => {
                    let result = guardrails::toggle(&self.configuration, &self.guardrails, pack);
                    self.guardrails = guardrails::Status::load(&self.configuration);
                    if let Overlay::Guardrails(picker) = &mut self.overlay {
                        picker.message = Some(result);
                    }
                }
            }
            return Action::Continue;
        }
        // The command menu accepts the same legacy shortcuts as Home.
        if self.view == View::Home
            && let Event::Key(key) = &mut event
        {
            key.code = match key.code {
                KeyCode::Char('2') => KeyCode::Char('h'),
                KeyCode::Char('5') => KeyCode::Char('s'),
                KeyCode::Char('6') => KeyCode::Char('a'),
                code => code,
            };
        }
        let toggle = match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                key.code == KeyCode::Char('?')
                    || (key.code == KeyCode::Char('k')
                        && key.modifiers.contains(KeyModifiers::CONTROL))
            }
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => self
                .targets
                .help
                .contains(Position::new(mouse.column, mouse.row)),
            _ => false,
        };
        if toggle && !self.recommendations.picking() {
            self.overlay = if self.overlay.is_commands() {
                Overlay::None
            } else {
                Overlay::Commands(Commands {
                    choices: self.command_rows(),
                    ..Commands::default()
                })
            };
            self.focus = None;
            self.targets = HitTargets::default();
            self.recommendations.invalidate();
            self.progress.invalidate();
            return Action::Continue;
        }
        if let Overlay::ScopePicker(picker) = &mut self.overlay {
            match event {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    match picker.key(&self.configuration.home, key.code, key.modifiers) {
                        scope_picker::ScopeAction::Continue => {}
                        scope_picker::ScopeAction::Cancel => {
                            self.overlay = Overlay::None;
                        }
                        scope_picker::ScopeAction::Select(scope) => {
                            self.overlay = Overlay::None;
                            self.configuration.scope = scope;
                            self.guardrails = guardrails::Status::load(&self.configuration);
                            return self.control(Control::Rescan);
                        }
                    }
                }
                Event::Paste(text) => picker.paste(&text),
                _ => {}
            }
            return Action::Continue;
        }
        if let Overlay::Commands(menu) = &mut self.overlay {
            let choices = &menu.choices;
            let choice = match event {
                Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                    KeyCode::Esc => {
                        self.overlay = Overlay::None;
                        return Action::Continue;
                    }
                    KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k') => {
                        menu.selected = next_focus(menu.selected, choices.len(), KeyCode::BackTab);
                        None
                    }
                    KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                        menu.selected = next_focus(menu.selected, choices.len(), KeyCode::Tab);
                        None
                    }
                    KeyCode::Enter if key.kind == KeyEventKind::Press => {
                        choices.get(menu.selected).map(|row| row.1)
                    }
                    code if key.kind == KeyEventKind::Press => {
                        choices.iter().find(|row| row.1 == code).map(|row| row.1)
                    }
                    _ => None,
                },
                Event::Mouse(m) if m.kind == MouseEventKind::Down(MouseButton::Left) => menu
                    .rows
                    .iter()
                    .find(|(area, _)| area.contains(Position::new(m.column, m.row)))
                    .map(|row| row.1),
                Event::Resize(..) => {
                    menu.rows.clear();
                    None
                }
                _ => None,
            };
            let Some(code) = choice else {
                return Action::Continue;
            };
            self.overlay = Overlay::None;
            event = Event::Key(KeyEvent::new(code, KeyModifiers::NONE));
        }
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if let Some(action) = self.focus_key(key.code) {
                    return action;
                }
            }
            Event::Mouse(mouse)
                if matches!(
                    mouse.kind,
                    MouseEventKind::Down(_) | MouseEventKind::ScrollUp | MouseEventKind::ScrollDown
                ) =>
            {
                self.focus = None;
                self.targets.focus.clear();
            }
            _ => {}
        }
        if matches!(event, Event::Resize(..)) {
            self.focus = None;
            self.recommendations.invalidate();
            self.progress.invalidate();
        }
        if self.active_view() == View::Recommendations
            && let ScanState::Ready(analysis) = &mut self.scan
            && let Some(outcome) = self
                .recommendations
                .event(&event, analysis, &self.configuration)
        {
            self.suggestion_outcome(outcome);
            self.progress.invalidate_status();
            return Action::Continue;
        }
        let before = self.view;
        let action = match event {
            Event::Key(key) => self.key(key),
            Event::Mouse(mouse) => self.mouse(mouse),
            // Hit targets are rebuilt only after the resized screen is drawn.
            Event::Resize(_, _) => {
                self.targets = HitTargets::default();
                Action::Continue
            }
            _ => Action::Continue,
        };
        if self.view != before {
            self.progress.invalidate_status();
        }
        action
    }

    fn focus_key(&mut self, code: KeyCode) -> Option<Action> {
        let stops = &mut self.targets.focus;
        if matches!(code, KeyCode::Tab | KeyCode::BackTab) && !stops.is_empty() {
            let index = stops
                .iter()
                .position(|(target, _)| Some(*target) == self.focus);
            let next = match index {
                Some(index) => next_focus(index, stops.len(), code),
                None if code == KeyCode::BackTab => stops.len() - 1,
                None => 0,
            };
            self.focus = Some(stops[next].0);
            return Some(Action::Continue);
        }
        // Only controls from the current render may be activated.
        stops.clear();
        let target = self.focus?;
        if matches!(
            (target, code),
            (Focus::Tabs, KeyCode::Left | KeyCode::Right)
                | (
                    Focus::Content,
                    KeyCode::Up | KeyCode::Down | KeyCode::Char('j' | 'k')
                )
        ) {
            return None;
        }
        self.focus = None;
        if code != KeyCode::Enter {
            return None;
        }
        match target {
            Focus::Home => self.view = View::Home,
            Focus::Tabs => {}
            Focus::Content => return None,
            Focus::Ask => {
                return Some(self.key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE)));
            }
            Focus::Recommendation(command) => {
                if let ScanState::Ready(analysis) = &mut self.scan {
                    let outcome =
                        self.recommendations
                            .activate(command, analysis, &self.configuration);
                    self.suggestion_outcome(outcome);
                }
            }
        }
        Some(Action::Continue)
    }

    fn suggestion_outcome(&mut self, outcome: recommendations::Outcome) {
        if self.view == View::Progress
            && !self.recommendations.in_detail()
            && !self.has_tracked_changes()
        {
            self.view = View::Recommendations;
            self.focus = None;
        }
        match outcome {
            recommendations::Outcome::Continue => {}
            recommendations::Outcome::Analyze => self.review_scan(),
            recommendations::Outcome::Direct(indices, operation) => {
                if let Some(session) = &mut self.implementation {
                    session.minimized = false;
                } else if let ScanState::Ready(analysis) = &self.scan {
                    self.focus = None;
                    let mut session = implementation::Session::direct(
                        indices,
                        operation,
                        analysis,
                        &self.configuration,
                    );
                    session.reviewer = self.recommendations.reviewer;
                    self.implementation = Some(session);
                }
            }
            recommendations::Outcome::Implement { prompt, task } => {
                if let Some(session) = &mut self.implementation {
                    session.minimized = false;
                    return;
                }
                let screen = actions::Screen::for_review(
                    prompt,
                    &self.configuration,
                    self.recommendations.reviewer,
                    Some(task),
                );
                self.overlay = Overlay::Screen(Box::new(screen));
            }
            recommendations::Outcome::View(view) => {
                self.view = view;
                self.focus = None;
            }
        }
    }

    fn control(&mut self, control: Control) -> Action {
        match control {
            Control::Settings => {
                self.open_settings();
                Action::Continue
            }
            Control::Activity | Control::Hooks | Control::Pii | Control::Connect => {
                let page = match control {
                    Control::Activity => actions::Page::Activity,
                    Control::Hooks => actions::Page::Hooks,
                    Control::Pii => actions::Page::Pii,
                    Control::Connect => actions::Page::Connect,
                    _ => unreachable!("action page"),
                };
                self.overlay =
                    Overlay::Screen(Box::new(actions::Screen::new(page, &self.configuration)));
                Action::Continue
            }
            Control::OpenScan => {
                self.view = match &self.scan {
                    ScanState::Ready(report) if report.open_suggestions() == 0 => {
                        Self::without_suggestions(report)
                    }
                    _ => View::Recommendations,
                };
                Action::Continue
            }
            Control::Rescan => {
                if let Some(session) = &mut self.implementation {
                    session.minimized = false;
                    return Action::Continue;
                }
                if !matches!(self.scan, ScanState::Loading(..)) {
                    match gentrail_core::history::History::open(&self.configuration.home)
                        .and_then(|h| onboarding::Profile::load(&h))
                    {
                        Ok(profile) => self.preview(profile),
                        Err(e) => self.notice = Some(Notice::Error(e)),
                    }
                }
                Action::Continue
            }
        }
    }

    fn mouse(&mut self, mouse: MouseEvent) -> Action {
        let position = Position::new(mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if self.targets.home.contains(position) {
                    self.view = View::Home;
                    return Action::Continue;
                }
                for (&(view, _), area) in self.scan_tabs().iter().zip(&self.targets.tabs) {
                    if area.contains(position) {
                        self.view = view;
                        return Action::Continue;
                    }
                }
                if self.view == View::Progress
                    && !self.recommendations.in_detail()
                    && let ScanState::Ready(analysis) = &self.scan
                    && let Some(index) = self.progress.click(position, analysis)
                {
                    self.recommendations
                        .open_tracked(index, analysis, &self.configuration);
                    return Action::Continue;
                }
                if self.home_visible() {
                    if let Some(&(_, index)) = self
                        .targets
                        .highlights
                        .iter()
                        .find(|(area, _)| area.contains(position))
                        && let ScanState::Ready(report) = &self.scan
                    {
                        self.view = View::Recommendations;
                        self.recommendations
                            .open(index, report, &self.configuration);
                        return Action::Continue;
                    }
                    for (index, target) in self.targets.controls.into_iter().enumerate() {
                        if let Some((area, control)) = target
                            && area.contains(position)
                        {
                            self.home_selected = index;
                            return self.control(control);
                        }
                    }
                    if self.targets.guardrails.contains(position) {
                        self.open_guardrails();
                        return Action::Continue;
                    }
                }
            }
            MouseEventKind::ScrollDown | MouseEventKind::ScrollUp
                if self.targets.body.contains(position) =>
            {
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

    // Keep the parent tab selected while a recommendation is open from Progress.
    fn active_view(&self) -> View {
        if self.recommendations.in_detail() {
            View::Recommendations
        } else {
            self.view
        }
    }

    fn has_tracked_changes(&self) -> bool {
        matches!(&self.scan,ScanState::Ready(report) if !report.ranking.applied.is_empty())
    }

    fn has_problems(&self) -> bool {
        matches!(&self.scan,ScanState::Ready(report) if !problems::entries(report).is_empty())
    }

    fn scan_tabs(&self) -> Vec<(View, &'static str)> {
        let (problems, tracked) = (self.has_problems(), self.has_tracked_changes());
        SCAN_TABS
            .into_iter()
            .filter(|&(view, _)| match view {
                View::Problems => problems,
                View::Progress => tracked,
                _ => true,
            })
            .collect()
    }

    fn tab_index(&self) -> usize {
        self.scan_tabs()
            .iter()
            .position(|&(view, _)| view == self.view)
            .unwrap_or(0)
    }

    /// Where to go when a scan has no open suggestion.
    fn without_suggestions(report: &Analysis) -> View {
        if problems::entries(report).is_empty() {
            View::ScanDetails
        } else {
            View::Problems
        }
    }

    fn scan_tabs_visible(&self) -> bool {
        self.view != View::Home
            && matches!(self.scan, ScanState::Ready(_))
            && !self.recommendations.in_detail()
            && !self.overlay.is_screen()
    }

    fn key(&mut self, key: KeyEvent) -> Action {
        if key.kind == KeyEventKind::Release
            || (self.recommendations.in_detail() && key.kind == KeyEventKind::Repeat)
        {
            return Action::Continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Quit;
        }
        if self.view == View::Home
            && let KeyCode::Char(shortcut) = key.code
        {
            match shortcut {
                '3' => return self.control(Control::Pii),
                '4' => return self.control(Control::Connect),
                _ => {}
            }
            if let Some(index) = HOME_CONTROLS.iter().position(|&(_, code)| code == shortcut) {
                let control = HOME_CONTROLS[index].0;
                // Settings and scan previews are overlays. Esc restores the original row.
                if !matches!(control, Control::Settings | Control::Rescan) {
                    self.home_selected = index;
                }
                return self.control(control);
            }
        }
        match key.code {
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('g') if self.view == View::Home => self.open_guardrails(),
            KeyCode::Char('G') if matches!(self.view, View::Home | View::ScanDetails) => {
                self.open_guardrails()
            }
            KeyCode::Char('h' | 'c') if self.view == View::ScanDetails => {
                return self.control(Control::Hooks);
            }
            KeyCode::Enter | KeyCode::Char('a')
                if self.view == View::ScanDetails
                    && matches!(&self.scan, ScanState::Ready(analysis) if analysis.sessions_by_agent.is_empty()) =>
            {
                self.configuration.scope = Scope::User;
                return self.control(Control::Rescan);
            }
            KeyCode::Char('s') if !self.recommendations.in_detail() => self.open_settings(),
            KeyCode::Char('p') if !self.recommendations.in_detail() => {
                self.overlay = Overlay::ScopePicker(Box::new(scope_picker::ScopePicker::open(
                    &self.configuration.home,
                    &self.configuration.scope,
                )));
            }
            KeyCode::Char('r') => return self.control(Control::Rescan),
            KeyCode::Char('w')
                if self.view != View::Home && workspace::available(&self.configuration.home) =>
            {
                self.workspace.show(&self.configuration);
            }
            KeyCode::Tab | KeyCode::BackTab if self.view == View::Home => {
                self.home_selected = next_focus(self.home_selected, HOME_CONTROLS.len(), key.code);
            }
            KeyCode::Left | KeyCode::Right if self.scan_tabs_visible() => {
                let tabs = self.scan_tabs();
                let count = tabs.len();
                let step = if key.code == KeyCode::Left {
                    count - 1
                } else {
                    1
                };
                self.view = tabs[(self.tab_index() + step) % count].0;
            }
            KeyCode::Enter
                if self.view == View::Recommendations && matches!(self.scan, ScanState::Idle) =>
            {
                return self.control(Control::Rescan);
            }
            KeyCode::Esc if self.view == View::Home => return Action::Quit,
            KeyCode::Esc => self.view = View::Home,
            KeyCode::Char(number @ '1'..='4') if self.scan_tabs_visible() => {
                if let Some(&(view, _)) = self.scan_tabs().get(number as usize - '1' as usize) {
                    self.view = view;
                }
            }
            KeyCode::Enter if self.view == View::Progress => {
                if let ScanState::Ready(analysis) = &self.scan
                    && let Some(index) = self.progress.selected(analysis)
                {
                    self.recommendations
                        .open_tracked(index, analysis, &self.configuration);
                }
            }
            KeyCode::Up | KeyCode::Down | KeyCode::Char('j' | 'k')
                if self.view == View::Progress =>
            {
                if let ScanState::Ready(analysis) = &self.scan {
                    self.progress.move_selection(
                        analysis,
                        matches!(key.code, KeyCode::Down | KeyCode::Char('j')),
                    );
                }
            }
            KeyCode::Char('g') if self.scan_tabs_visible() => self.review_scan(),
            KeyCode::Enter if self.view == View::Home => {
                if let Some(&(control, _)) = HOME_CONTROLS.get(self.home_selected) {
                    return self.control(control);
                }
            }
            KeyCode::Down | KeyCode::Char('j') if self.view == View::Home => {
                self.home_selected = (self.home_selected + 1).min(HOME_CONTROLS.len() - 1);
            }
            KeyCode::Up | KeyCode::Char('k') if self.view == View::Home => {
                self.home_selected = self.home_selected.saturating_sub(1);
            }
            KeyCode::Tab | KeyCode::BackTab if self.view == View::ScanDetails => {
                if !self.scored_findings.is_empty() {
                    self.see_focus = match self.see_focus {
                        SeeFocus::TopFindings => SeeFocus::Control,
                        SeeFocus::Control => SeeFocus::TopFindings,
                    };
                }
            }
            KeyCode::Down | KeyCode::Char('j')
                if self.view == View::ScanDetails
                    && self.see_focus == SeeFocus::Control
                    && !self.scored_findings.is_empty() =>
            {
                let count = self.scored_findings.len().min(4);
                self.see_control_selected = (self.see_control_selected + 1) % count;
            }
            KeyCode::Up | KeyCode::Char('k')
                if self.view == View::ScanDetails
                    && self.see_focus == SeeFocus::Control
                    && !self.scored_findings.is_empty() =>
            {
                let count = self.scored_findings.len().min(4);
                self.see_control_selected = (self.see_control_selected + count - 1) % count;
            }
            KeyCode::Down | KeyCode::Char('j')
                if self.view == View::ScanDetails
                    && self.see_focus == SeeFocus::TopFindings
                    && matches!(&self.scan, ScanState::Ready(report) if !recommendations::Panel::highlights(report).is_empty()) =>
            {
                if let ScanState::Ready(report) = &self.scan {
                    let count = recommendations::Panel::highlights(report).len();
                    if count > 0 {
                        self.see_selected = (self.see_selected + 1) % count;
                    }
                }
            }
            KeyCode::Up | KeyCode::Char('k')
                if self.view == View::ScanDetails
                    && self.see_focus == SeeFocus::TopFindings
                    && matches!(&self.scan, ScanState::Ready(report) if !recommendations::Panel::highlights(report).is_empty()) =>
            {
                if let ScanState::Ready(report) = &self.scan {
                    let count = recommendations::Panel::highlights(report).len();
                    if count > 0 {
                        self.see_selected = (self.see_selected + count - 1) % count;
                    }
                }
            }
            KeyCode::Enter if self.view == View::ScanDetails => {
                if self.see_focus == SeeFocus::Control && !self.scored_findings.is_empty() {
                    return self.control(Control::Hooks);
                }
                if let ScanState::Ready(report) = &self.scan {
                    let highlights = recommendations::Panel::highlights(report);
                    if !highlights.is_empty() {
                        let chosen = highlights[self.see_selected.min(highlights.len() - 1)];
                        self.recommendations.focus(chosen, report);
                        self.view = View::Recommendations;
                    }
                }
            }
            code if self.view == View::ScanDetails => self.details.key(code),
            code if self.view == View::Problems => {
                if let ScanState::Ready(report) = &mut self.scan
                    && let Err(error) = self.problems.key(code, report, &self.configuration)
                {
                    self.notice = Some(Notice::Error(error));
                }
                if !self.has_problems() {
                    self.view = View::ScanDetails;
                }
            }
            _ => {}
        }
        Action::Continue
    }

    fn home_visible(&self) -> bool {
        self.view == View::Home && !self.overlay.is_page()
    }

    fn open_guardrails(&mut self) {
        self.guardrails = guardrails::Status::load(&self.configuration);
        self.overlay = Overlay::Guardrails(guardrails::Picker::default());
        self.focus = None;
    }

    fn draw(&mut self, frame: &mut Frame) {
        self.draw_at(frame, Instant::now());
    }

    fn draw_at(&mut self, frame: &mut Frame, now: Instant) {
        if let Some(session) = &self.implementation
            && !session.minimized
            && matches!(self.scan, ScanState::Ready(_))
            && frame.area().width >= 70
            && frame.area().height >= 10
        {
            let area = self.draw_navigation(frame, frame.area());
            if let Some(session) = &mut self.implementation
                && let ScanState::Ready(analysis) = &self.scan
            {
                session.draw(frame, area, &self.palette, analysis, &self.configuration);
            }
            return;
        }
        if self.workspace.open
            && self.overlay.is_none()
            && frame.area().width >= 70
            && frame.area().height >= 10
        {
            let area = self.draw_navigation(frame, frame.area());
            self.workspace
                .draw(frame, area, &self.palette, &self.configuration);
            return;
        }
        if let Overlay::Commands(menu) = &mut self.overlay
            && frame.area().width >= 70
            && frame.area().height >= 10
        {
            menu.draw(frame, &self.palette);
            return;
        }
        self.draw_page(frame, now);
        if let Overlay::ScopePicker(picker) = &self.overlay
            && frame.area().width >= 70
            && frame.area().height >= 10
        {
            picker.draw(frame, frame.area(), &self.palette, &self.configuration.home);
            return;
        }
        if let Overlay::Guardrails(picker) = &mut self.overlay {
            picker.draw(frame, &self.palette, &self.guardrails);
            return;
        }
        let stops = &self.targets.focus;
        if let Some((_, area)) = stops.iter().find(|(target, _)| Some(*target) == self.focus) {
            frame
                .buffer_mut()
                .set_style(*area, Style::default().add_modifier(Modifier::REVERSED));
        } else {
            self.focus = None;
        }
    }

    fn draw_page(&mut self, frame: &mut Frame, now: Instant) {
        self.targets = HitTargets::default();
        let area = frame.area();
        frame.render_widget(
            Block::new().style(Style::default().bg(Color::Reset).fg(self.palette.text)),
            area,
        );
        if area.width < 70 || area.height < 10 {
            frame.render_widget(
                Paragraph::new("gentrail\n\nResize to 70 × 10 or larger.\nq quits.")
                    .style(Style::default().fg(self.palette.muted)),
                area,
            );
            return;
        }
        let area = self.draw_navigation(frame, area);
        let palette = &self.palette;
        let PageLayout {
            header,
            main,
            footer,
        } = PageLayout::new(
            area,
            if !self.targets.rail.is_empty() || self.overlay.is_setup() {
                area.width
            } else if self.home_visible() {
                50
            } else {
                82
            },
        );
        let detail = self.recommendations.in_detail();
        let main = if !self.targets.rail.is_empty() && !detail {
            let top = area.y.saturating_add(1);
            let divider_y = footer.y.saturating_sub(1);
            if divider_y > top {
                frame.render_widget(
                    Block::new()
                        .borders(ratatui::widgets::Borders::TOP)
                        .border_style(Style::default().fg(palette.border)),
                    Rect::new(area.x, divider_y, area.width, 1),
                );
            }
            Rect {
                y: top,
                height: divider_y.saturating_sub(top),
                ..main
            }
        } else {
            main
        };
        let scan_tabs = self.scan_tabs_visible();
        let [tabs, status, body, actions] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(u16::from(area.height >= 14 || scan_tabs)),
        ])
        .areas(main);
        let scanning = match &self.scan {
            ScanState::Loading(_, _, progress)
                if matches!(self.view, View::Home | View::Recommendations)
                    && !self.overlay.is_screen() =>
            {
                Some(progress)
            }
            _ => None,
        };
        let show_tabs = scanning.is_some() || scan_tabs;
        let show_inner_tabs = self.targets.rail.is_empty() && show_tabs;
        let detail_heading;
        let heading = match &self.overlay {
            Overlay::Screen(screen) => screen.title(),
            Overlay::Settings(settings) => settings.heading(),
            _ if show_tabs => "gentrail / Scan results",
            _ if detail => {
                detail_heading = self.recommendations.heading();
                &detail_heading
            }
            _ => "gentrail",
        };
        let heading = if self.overlay.is_setup() || scanning.is_some() {
            ""
        } else if self.targets.rail.is_empty() {
            heading
        } else if detail {
            heading.strip_prefix("gentrail / ").unwrap_or(heading)
        } else {
            ""
        };
        if !heading.is_empty() {
            draw_header(palette, frame, header, heading);
        }
        if let Some(session) = &self.implementation {
            frame.render_widget(
                Paragraph::new(format!(
                    "^G {} · {}",
                    session.agent_label(),
                    session.status()
                ))
                .style(palette.primary_action(false))
                .alignment(Alignment::Right),
                header,
            );
        }
        if self.targets.rail.is_empty()
            && self.view != View::Home
            && !detail
            && !self.overlay.is_screen()
        {
            self.targets.home = Rect::new(header.x, header.y, 8, 1);
        }
        if let Overlay::Settings(settings) = &mut self.overlay {
            let settings_area = if !self.targets.rail.is_empty() && main.width >= 104 {
                Rect {
                    y: area.y,
                    height: main.bottom().saturating_sub(area.y),
                    ..main
                }
            } else {
                main
            };
            settings.draw(palette, frame, settings_area, footer);
            return;
        }
        if let Overlay::Setup(setup) = &mut self.overlay {
            let subheader_right = setup.project_label();
            let footer_items = setup.footer_items();
            let shell_body =
                draw_shell_chrome(frame, palette, "Scan setup", &subheader_right, footer_items);
            let mut body_rect = shell_body.rect();
            if let Some(Notice::Error(error)) = &self.notice {
                let [message, rest] =
                    Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(body_rect);
                frame.render_widget(
                    Paragraph::new(error.as_str())
                        .wrap(Wrap { trim: true })
                        .style(Style::default().fg(palette.danger)),
                    message,
                );
                body_rect = rest;
            }
            setup.draw(palette, frame, ShellBody(body_rect));
            return;
        }
        if let ScanState::Loading(_, _, progress) = &self.scan
            && (!matches!(self.view, View::Home | View::Recommendations)
                || self.overlay.is_screen())
        {
            frame.render_widget(
                Paragraph::new(scan_indicator(progress, now))
                    .alignment(Alignment::Right)
                    .style(Style::default().fg(palette.accent)),
                header,
            );
        }
        if !self.overlay.is_screen()
            && self.active_view() == View::Recommendations
            && self
                .recommendations
                .draw_setup(palette, frame, tabs, body.union(actions), footer)
        {
            return;
        }
        if let Some(progress) = scanning {
            let card_w = area.width.min(56);
            let card_h = 7_u16.min(main.height);
            let card_rect = Rect::new(
                area.x + area.width.saturating_sub(card_w) / 2,
                main.y + main.height.saturating_sub(card_h) / 2,
                card_w,
                card_h,
            );
            let card = Block::new()
                .title(Line::styled(
                    " Running scan ",
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(ratatui::widgets::Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(palette.accent))
                .padding(PANEL_PADDING);
            frame.render_widget(
                Paragraph::new(vec![
                    Line::styled(
                        scan_indicator(progress, now),
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(""),
                    Line::styled(
                        "Analyzing local session logs…",
                        Style::default().fg(palette.muted),
                    ),
                ])
                .block(card),
                card_rect,
            );
            draw_key_footer(frame, footer, palette, &[("esc", "cancel"), ("q", "quit")]);
            return;
        }
        if !self.overlay.is_screen() && show_inner_tabs {
            frame.render_widget(
                Tabs::new(self.scan_tabs().iter().map(|&(_, label)| label))
                    .select(self.tab_index())
                    .padding("", "")
                    .divider("   ")
                    .style(
                        Style::default()
                            .fg(palette.muted)
                            .add_modifier(Modifier::BOLD),
                    )
                    .highlight_style(
                        Style::default()
                            .fg(palette.accent)
                            .bg(Color::Reset)
                            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
                    ),
                tabs,
            );
            let mut column = tabs.x;
            for (index, (_, label)) in self.scan_tabs().iter().enumerate() {
                let width = label.len() as u16;
                self.targets.tabs[index] = Rect::new(column, tabs.y, width, 1).intersection(tabs);
                column = column.saturating_add(width + 3);
            }
        }
        let body = if !self.overlay.is_screen() && !show_inner_tabs {
            tabs.union(body)
        } else {
            body
        };
        let body = if !self.overlay.is_screen() {
            if let Some(notice) = &self.notice {
                let [note, remaining] =
                    Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(body);
                let (text, color) = match notice {
                    Notice::Error(error) => (error.as_str(), palette.danger),
                    Notice::Implementation(message) => (message.as_str(), palette.text),
                    Notice::Info(message) => (*message, palette.muted),
                };
                frame.render_widget(Paragraph::new(text).style(Style::default().fg(color)), note);
                remaining
            } else {
                body
            }
        } else {
            body
        };
        // Only expand the content. The navigation and keyboard hints stay put.
        let body = match (&self.scan, self.view) {
            (ScanState::Ready(report), View::Home)
                if self.home_visible()
                    && !report.sessions_by_agent.is_empty()
                    && area.width >= 98 =>
            {
                Rect {
                    width: (area.width - 2).min(104),
                    ..body
                }
            }
            (ScanState::Ready(report), View::Recommendations)
                if scan_tabs && area.width >= 114 && report.open_suggestions() > 0 =>
            {
                Rect {
                    width: area.width.saturating_sub(2),
                    ..body
                }
            }
            _ => body,
        };
        self.targets.body = body;
        if show_inner_tabs {
            self.targets.focus.push((Focus::Home, self.targets.home));
            self.targets
                .focus
                .push((Focus::Tabs, self.targets.tabs[self.tab_index()]));
        }
        let preview_evidence = !self.overlay.is_screen()
            && self.view == View::Recommendations
            && self.recommendations.showing_preview_evidence();
        let help = if matches!(self.overlay, Overlay::ScopePicker(_)) {
            "↑↓ move  ⏎ select  esc close"
        } else if preview_evidence {
            "↑↓ move  e preview  esc back  q quit"
        } else if !self.targets.rail.is_empty() && !self.overlay.is_screen() && !detail {
            "↑↓ Move  ←→ Pages  Enter Open  r Rescan  q Quit"
        } else if scan_tabs && self.view == View::Progress {
            if matches!(&self.scan,ScanState::Ready(report) if self.progress.selected(report).is_some())
            {
                "↑↓ Move  Enter Results  ←→ Tabs  r Rescan  ^K Commands"
            } else {
                "↑↓ Move  ←→ Tabs  r Rescan  ^K Commands"
            }
        } else if scan_tabs {
            "←→ Tabs  g Review scan  r Rescan  s Settings  Esc Home"
        } else if let Overlay::Screen(screen) = &self.overlay {
            screen.footer_hint()
        } else if self.view == View::Home {
            "Enter Select  Esc Exit  q Quit  ^K Menu"
        } else if detail {
            ""
        } else {
            "Esc Home   r Scan   q Quit"
        };
        let [keys, quiet] =
            Layout::horizontal([Constraint::Min(0), Constraint::Length(10)]).areas(footer);
        self.targets.help = quiet;
        if scan_tabs {
            let review = "g Review scan";
            if let Some((prefix, _)) = help.split_once(review) {
                let target = Rect::new(
                    keys.x + prefix.chars().count() as u16,
                    keys.y,
                    review.len() as u16,
                    1,
                );
                self.targets.focus.push((Focus::Ask, target));
            }
        }
        if !self.targets.rail.is_empty() && !detail {
            if preview_evidence {
                draw_key_footer(
                    frame,
                    keys,
                    palette,
                    &[
                        ("↑↓", "move"),
                        ("e", "preview"),
                        ("esc", "back"),
                        ("^K", "commands"),
                        ("q", "quit"),
                    ],
                );
            } else {
                draw_key_footer(frame, keys, palette, NAV_FOOTER_ITEMS);
            }
        } else {
            frame.render_widget(
                Paragraph::new(help).style(Style::default().fg(palette.muted)),
                keys,
            );
        }
        frame.render_widget(
            Paragraph::new("? Help")
                .alignment(Alignment::Right)
                .style(Style::default().fg(palette.muted)),
            quiet,
        );
        if let Overlay::Screen(screen) = &mut self.overlay {
            let screen_area = if !self.targets.rail.is_empty() && screen.has_overview() {
                Rect {
                    y: area.y,
                    height: main.bottom().saturating_sub(area.y),
                    ..main
                }
            } else {
                main
            };
            screen.draw(palette, frame, screen_area, &self.configuration);
            return;
        }
        if self.view == View::Home {
            if !self.targets.rail.is_empty() {
                self.targets.body = self.targets.rail;
                self.draw_overview(frame, body);
                return;
            }
            self.draw_home(frame, body);
            return;
        }
        match &self.scan {
            ScanState::Ready(report) => match self.active_view() {
                View::Progress => {
                    let (status, body) = if body.height >= 12 {
                        let [_, status, _, body] = Layout::vertical([
                            Constraint::Length(1),
                            Constraint::Length(1),
                            Constraint::Length(1),
                            Constraint::Min(0),
                        ])
                        .areas(status.union(body));
                        (status, body)
                    } else {
                        (status, body)
                    };
                    let has_results =
                        self.progress
                            .draw(palette, frame, body, report, &self.configuration);
                    if !has_results {
                        frame.render_widget(
                            Span::styled(
                                "Results appear after new sessions and a rescan.",
                                Style::default().fg(palette.muted),
                            ),
                            status,
                        );
                    }
                    if !body.is_empty() {
                        self.targets.focus.push((Focus::Content, body));
                    }
                }
                View::Recommendations => {
                    let body = workspace_hint(palette, frame, body, detail, &self.configuration);
                    self.recommendations.draw(
                        palette,
                        frame,
                        status,
                        if detail { body.union(actions) } else { body },
                        report,
                    );
                    self.recommendations.draw_help(
                        palette,
                        frame,
                        if detail { keys } else { actions },
                    );
                    self.recommendations
                        .focus_targets(&mut self.targets.focus, report);
                }
                View::ScanDetails => {
                    let body = workspace_hint(palette, frame, body, detail, &self.configuration);
                    if body.width >= 115 && body.height >= 20 {
                        draw_overview_dashboard(
                            palette,
                            frame,
                            body,
                            report,
                            OverviewView {
                                scored: &self.scored_findings,
                                see_focus: self.see_focus,
                                see_selected: self.see_selected,
                                guardrails: &self.guardrails,
                            },
                        );
                    } else {
                        let lines =
                            scan_details(palette, report, &self.configuration.scope, body.width);
                        self.details.draw(frame, body, lines);
                        self.details
                            .draw_hint(frame, actions, palette, &mut self.targets.focus);
                    }
                }
                View::Problems => {
                    let focus = &mut self.targets.focus;
                    self.problems
                        .draw(palette, frame, body, actions, report, focus);
                }
                View::Home => unreachable!("launcher drawn above"),
            },
            ScanState::Idle => draw_notice(
                palette,
                frame,
                body,
                "Scan your sessions from the last 30 days",
                "Start a local scan to inspect your recent sessions.",
                palette.muted,
            ),
            ScanState::Loading(_, _, progress) => draw_notice(
                palette,
                frame,
                body,
                &scan_indicator(progress, now),
                "Esc cancels after the current file.",
                palette.accent,
            ),
            ScanState::Failed(error) => draw_notice(
                palette,
                frame,
                body,
                "Scan unavailable",
                &format!("{error}\n\nPress r to retry or Esc to return Home."),
                palette.danger,
            ),
        }
    }
}

const NAV_FOOTER_ITEMS: &[(&str, &str)] = &[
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
struct ShellBody(Rect);

impl ShellBody {
    fn rect(self) -> Rect {
        self.0
    }
}

fn draw_shell_chrome(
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

fn draw_footer_divider(frame: &mut Frame, footer_y: u16, palette: &Palette) {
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

fn draw_key_footer(frame: &mut Frame, area: Rect, palette: &Palette, items: &[(&str, &str)]) {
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

fn focus_card(palette: &Palette, title: &str, focused: bool, padding: Padding) -> Block<'static> {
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

fn draw_action_button(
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

const TABLE_COL_GAP: usize = 4;

fn panel(palette: &Palette, title: &str) -> Block<'static> {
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

fn section_panel(palette: &Palette, title: &str) -> Block<'static> {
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

fn focused_panel(palette: &Palette, title: &str) -> Block<'static> {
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

fn spinner(elapsed: Duration) -> char {
    const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    FRAMES[(elapsed.as_millis() / 100 % FRAMES.len() as u128) as usize]
}
fn scan_indicator(progress: &ScanProgress, now: Instant) -> String {
    let elapsed = now.duration_since(progress.started);
    let frame = spinner(elapsed);
    format!(
        "{frame} Scanning {}  {}s",
        progress.agent,
        elapsed.as_secs()
    )
}

struct PageLayout {
    header: Rect,
    main: Rect,
    footer: Rect,
}

impl PageLayout {
    fn new(area: Rect, width: u16) -> Self {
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
fn workspace_hint(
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

fn draw_header(palette: &Palette, frame: &mut Frame, area: Rect, heading: &str) {
    frame.render_widget(
        Paragraph::new(heading).style(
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

fn result_title(a: &Analysis) -> &'static str {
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

fn coverage_group(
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

fn source_details(lines: &mut Vec<Line<'static>>, analysis: &Analysis, palette: &Palette) {
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let warning = Style::default().fg(palette.warning);
    let muted = Style::default().fg(palette.muted);
    for (source, c) in &analysis.coverage.by_source {
        let sessions = analysis
            .sessions_by_agent
            .get(source)
            .copied()
            .unwrap_or_default();
        lines.push(Line::styled(
            format!(
                "{} · {} session{} counted · {} file{} checked",
                source.identity().1,
                format_count(sessions.into()),
                if sessions == 1 { "" } else { "s" },
                format_count(c.files.into()),
                if c.files == 1 { "" } else { "s" }
            ),
            bold,
        ));
        if c.roots == 0 && c.unreadable == 0 {
            lines.push(Line::styled(
                "  No history folder. Check the agent's storage location.",
                warning,
            ));
        }
        if c.limited {
            lines.push(Line::styled(
                "  Scan limit reached. Some history was skipped.",
                warning,
            ));
        }
        coverage_group(
            lines,
            "  Outside your selection",
            muted,
            &[
                (c.outside_scope.into(), "file", "from another project"),
                (c.outside_window.into(), "session", "outside the date range"),
            ],
        );
        let file_reason = if *source == Source::Agy {
            "with an unsupported database or journal"
        } else {
            "with no project path"
        };
        coverage_group(
            lines,
            "  Skipped",
            warning,
            &[
                (c.unsupported.into(), "file", file_reason),
                (c.invalid_records, "record", "with invalid data"),
                (c.unsupported_records, "record", "in an unsupported format"),
                (c.undated_records, "record", "without a date"),
                (
                    c.unattributed_records,
                    "record",
                    "before the first project path",
                ),
            ],
        );
        if c.unreadable > 0 {
            lines.push(Line::styled(
                format!(
                    "  Unreadable entries: {}. Check folder permissions.",
                    format_count(c.unreadable.into())
                ),
                warning,
            ));
        }
        // Earlier saved reports only recorded the total.
        if c.skipped_records > 0
            && [
                c.invalid_records,
                c.unsupported_records,
                c.undated_records,
                c.unattributed_records,
            ] == [0; 4]
        {
            lines.push(Line::styled(
                format!(
                    "  Skipped records: {}. Rescan for details.",
                    format_count(c.skipped_records)
                ),
                warning,
            ));
        }
        coverage_group(
            lines,
            "  Tool calls and results",
            warning,
            &[
                (c.unknown, "result", "with unknown status"),
                (c.unmatched, "result", "without a matching call"),
                (c.unresolved, "call", "without a result"),
            ],
        );
        if sessions == 0 && c.roots > 0 {
            lines.push(Line::raw(
                "  No activity counted. Press r to review scope and dates.",
            ));
        }
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        text.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
    }
}

/// The totals of the projects section: projects and tokens, then spend and savings.
fn usage_totals(
    palette: &Palette,
    analysis: &Analysis,
    usage: &gentrail_core::usage::Usage,
) -> [Vec<Span<'static>>; 2] {
    let muted = Style::default().fg(palette.muted);
    let bold = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    let projects = analysis.report.projects.len() as u64;
    let label = if projects == 1 {
        " project  ·  tokens "
    } else {
        " projects  ·  tokens "
    };
    [
        vec![
            Span::styled(format_count(projects), bold(palette.text)),
            Span::styled(label, muted),
            Span::styled(usage.tokens_text(), bold(palette.accent)),
        ],
        vec![
            Span::styled("est. spend ", muted),
            Span::styled(usage.cost_text(), bold(palette.warning)),
            Span::styled("  ·  savings ", muted),
            Span::styled(usage.savings_text(), bold(palette.success)),
        ],
    ]
}

/// How the savings add up to the total above them. Empty without savings.
fn savings_lines(
    palette: &Palette,
    report: &Report,
    usage: &gentrail_core::usage::Usage,
) -> Vec<Line<'static>> {
    let muted = Style::default().fg(palette.muted);
    let line = |row: gentrail_core::savings::SavingsRow| {
        Line::from(vec![
            Span::styled(
                format!("{:>8}  ", row.net),
                Style::default().fg(palette.success),
            ),
            Span::styled(
                format!("{:<19}  ", row.label),
                Style::default().fg(palette.text),
            ),
            Span::styled(row.how, muted),
        ])
    };
    let mut lines: Vec<_> = usage.savings_rows().into_iter().map(line).collect();
    if let Some(most) = report.most_failed_tool().filter(|_| !lines.is_empty()) {
        lines.push(Line::styled(most, muted));
    }
    lines
}

/// At most `limit` rows, by spend, but never none for a report with projects. The
/// last row adds up the projects left out, so the rows always match the total.
fn project_rows(
    report: &gentrail_core::report::Report,
    limit: usize,
) -> Vec<(String, gentrail_core::report::ProjectMetrics)> {
    let mut rows: Vec<_> = report
        .projects
        .iter()
        .map(|(name, metrics)| (name.clone(), metrics.clone()))
        .collect();
    rows.sort_by(|(_, a), (_, b)| {
        b.estimated_cost_micros
            .cmp(&a.estimated_cost_micros)
            .then_with(|| b.tool_calls.cmp(&a.tool_calls))
    });
    if rows.len() > limit {
        let rest = rows.split_off(limit.saturating_sub(1));
        let mut sum = gentrail_core::report::ProjectMetrics::default();
        for (_, metrics) in &rest {
            sum.merge(metrics);
        }
        let label = if rows.is_empty() {
            "project"
        } else {
            "more project"
        };
        rows.push((navigation::widgets::plural(rest.len() as u64, label), sum));
    }
    rows
}

struct OverviewView<'a> {
    scored: &'a [gentrail_core::factory::ScoredFinding],
    see_focus: SeeFocus,
    see_selected: usize,
    guardrails: &'a guardrails::Status,
}

fn draw_overview_dashboard(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    analysis: &Analysis,
    view: OverviewView<'_>,
) {
    let OverviewView {
        scored,
        see_focus,
        see_selected,
        guardrails,
    } = view;
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(palette.muted);
    let accent = Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD);
    let total = analysis.totals();
    let sessions: u64 = analysis
        .sessions_by_agent
        .values()
        .copied()
        .map(u64::from)
        .sum();
    let fail_pct = if total.tool_calls > 0 {
        (total.failed_tool_calls as f64 / total.tool_calls as f64) * 100.0
    } else {
        0.0
    };

    if sessions == 0 {
        let has_other_logs = analysis.report.coverage.files > 0;
        let cta_style = Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let card = panel(palette, "No sessions in this project");
        let card_rect = Rect {
            width: area.width.min(64),
            height: area.height.min(7),
            ..area
        };
        let inner = card.inner(card_rect);
        frame.render_widget(card, card_rect);
        let body = if has_other_logs {
            vec![
                Line::styled(
                    format!(
                        "{} logs found in other projects.",
                        format_count(u64::from(analysis.report.coverage.files))
                    ),
                    muted,
                ),
                Line::raw(""),
                Line::from(vec![
                    Span::styled(" ↵ Scan all projects ", cta_style),
                    Span::styled("   p Pick folder   r Rescan", muted),
                ]),
            ]
        } else {
            vec![
                Line::styled("No local agent logs found.", muted),
                Line::raw(""),
                Line::from(vec![Span::styled(" r Scan now ", cta_style)]),
            ]
        };
        frame.render_widget(Paragraph::new(body), inner);
        return;
    }
    let mut by_tool: Vec<_> = total
        .tool_stats
        .iter()
        .filter(|(_, s)| s.failures > 0)
        .collect();
    by_tool.sort_by(|a, b| {
        b.1.failures
            .cmp(&a.1.failures)
            .then_with(|| b.1.calls.cmp(&a.1.calls))
    });
    let mut cats: Vec<_> = total.failure_categories.iter().collect();
    cats.sort_by(|a, b| b.1.cmp(a.1));

    let top_findings: Vec<_> = recommendations::Panel::highlights(analysis)
        .into_iter()
        .map(|i| (&analysis.recommendations[i], analysis.finding(i)))
        .collect();
    let usage = analysis.report.usage();
    let list_rows = by_tool.len().max(cats.len()).clamp(1, 6) as u16;
    let see_height = 11 + list_rows;
    let findings_height = if top_findings.is_empty() {
        0
    } else {
        4 + top_findings.len() as u16
    };
    let ctrl_height = if scored.is_empty() {
        7
    } else {
        7 + scored.len().min(4) as u16
    };
    let single_stats_row = area.width >= 150;
    let note_height = usage.notes.len() as u16;
    let tested = analysis
        .report
        .verification
        .as_ref()
        .map(|summary| summary.lines().swap_remove(0));
    let stats_height = if single_stats_row { 2 } else { 3 } + u16::from(tested.is_some());
    // List as many projects as fit beside the other sections. When none fit, SEE
    // gives up its spare tool rows.
    let used = stats_height
        + see_height
        + findings_height
        + u16::from(findings_height > 0)
        + ctrl_height
        + 3;
    let fitting = |spare: u16, text_height: u16| {
        (1..=6)
            .rev()
            .map(|rows| project_rows(&analysis.report, rows))
            .find(|rows| used + 3 + rows.len() as u16 + text_height <= area.height + spare)
            .map(|rows| (rows, spare, text_height))
    };
    let mut savings = savings_lines(palette, &analysis.report, &usage);
    let full_height = savings.len() as u16 + note_height;
    // Scan details always has the parts of the savings, so here they are the first to go.
    let projects = [full_height, note_height]
        .into_iter()
        .find_map(|text_height| fitting(0, text_height).or_else(|| fitting(3, text_height)));
    let (projects, spare, text_height) = match projects {
        Some((rows, spare, text_height)) => (Some(rows), spare, text_height),
        None => (None, 0, 0),
    };
    if text_height < full_height {
        savings.clear();
    }
    let see_height = see_height - spare;
    let projects_height = projects
        .as_ref()
        .map_or(0, |rows| 3 + rows.len() as u16 + text_height);
    // The totals and the reason move up when the projects have no room.
    let stats_height = stats_height + if projects.is_none() { note_height } else { 0 };
    let hidden = projects.is_none();
    let projects = projects.unwrap_or_default();
    let [
        stats_row,
        _,
        see_row,
        _,
        findings_row,
        _,
        projects_row,
        _,
        ctrl_row,
        _,
    ] = Layout::vertical([
        Constraint::Length(stats_height),
        Constraint::Length(1),
        Constraint::Length(see_height),
        Constraint::Length(1),
        Constraint::Length(findings_height),
        Constraint::Length(u16::from(findings_height > 0)),
        Constraint::Length(projects_height),
        Constraint::Length(u16::from(projects_height > 0)),
        Constraint::Length(ctrl_height),
        Constraint::Min(0),
    ])
    .areas(area);

    let danger = Style::default()
        .fg(palette.danger)
        .add_modifier(Modifier::BOLD);
    let warning = Style::default()
        .fg(palette.warning)
        .add_modifier(Modifier::BOLD);
    let success = Style::default()
        .fg(palette.success)
        .add_modifier(Modifier::BOLD);
    let fail_style = if fail_pct >= 5.0 {
        danger
    } else if total.failed_tool_calls > 0 {
        warning
    } else {
        success
    };
    let core_spans = vec![
        Span::styled(format_count(total.tool_calls), accent),
        Span::styled(" calls  ·  ", muted),
        Span::styled(format_count(sessions), bold),
        Span::styled(" sessions  ·  ", muted),
        Span::styled(format_count(total.failed_tool_calls), fail_style),
        Span::styled(" failures  ·  ", muted),
        Span::styled(format!("{fail_pct:.2}%"), fail_style),
        Span::styled(" failure rate  ·  ", muted),
        Span::styled("30 days", muted),
    ];
    let count_style = |n: u64, hot: Style| if n > 0 { hot } else { muted };
    let friction_spans = vec![
        Span::styled(
            format_count(total.frustration.tool_failure_streaks),
            count_style(total.frustration.tool_failure_streaks, danger),
        ),
        Span::styled(" failure streaks  ·  ", muted),
        Span::styled(
            format_count(total.repeated_tool_approaches.max(total.retry_loops)),
            count_style(
                total.repeated_tool_approaches.max(total.retry_loops),
                warning,
            ),
        ),
        Span::styled(" retry loops  ·  ", muted),
        Span::styled(
            format_count(total.frustration.rapid_aborts),
            count_style(total.frustration.rapid_aborts, warning),
        ),
        Span::styled(" rapid aborts  ·  ", muted),
        Span::styled(
            format_count(total.frustration.repeated_prompts),
            count_style(total.frustration.repeated_prompts, warning),
        ),
        Span::styled(" repeated prompts  ·  ", muted),
        Span::styled(
            format_count(total.frustration.correction_turns),
            count_style(total.frustration.correction_turns, warning),
        ),
        Span::styled(" messages after a failed call", muted),
    ];
    let mut stats_lines = if single_stats_row {
        let mut combined = core_spans;
        combined.push(Span::styled("  ·  ", muted));
        combined.extend(friction_spans);
        vec![Line::from(combined)]
    } else {
        vec![Line::from(core_spans), Line::from(friction_spans)]
    };
    let [tokens, spend] = usage_totals(palette, analysis, &usage);
    stats_lines.push(Line::from(
        [tokens, vec![Span::styled("  ·  ", muted)], spend].concat(),
    ));
    stats_lines.extend(tested.map(Line::raw));
    if hidden {
        stats_lines.extend(
            usage
                .notes
                .iter()
                .map(|note| Line::styled(note.clone(), muted)),
        );
    }
    frame.render_widget(Paragraph::new(stats_lines), stats_row);

    // TOP FINDINGS card (top 3 actionable recommendations with interactive selector)
    if !top_findings.is_empty() && findings_row.height >= 4 {
        let f_focused = see_focus == SeeFocus::TopFindings;
        let f_title = "TOP FINDINGS";
        let f_card = if f_focused {
            focused_panel(palette, f_title)
        } else {
            panel(palette, f_title)
        };
        let f_inner = f_card.inner(findings_row);
        frame.render_widget(f_card, findings_row);
        let selected_idx = see_selected.min(top_findings.len().saturating_sub(1));
        let max_title_w = usize::from(f_inner.width)
            .saturating_sub(56 + TABLE_COL_GAP)
            .max(24);
        let natural_title_w = top_findings
            .iter()
            .map(|(item, _)| {
                format!("{} — {}", item.suggestion(), item.reason())
                    .chars()
                    .count()
            })
            .max()
            .unwrap_or(24);
        let title_w = natural_title_w.min(max_title_w);
        let gap = " ".repeat(TABLE_COL_GAP);
        let bg = palette.surface_bg();
        let mut f_lines = Vec::new();
        for (idx, (item, finding)) in top_findings.iter().enumerate() {
            let focused = idx == selected_idx;
            let (label, color) =
                recommendations::priority_badge(finding.matches, finding.sessions, palette);
            let prio = format!("{label:<6}");
            let prio_style = if color == palette.muted {
                muted
            } else {
                Style::default().fg(color).add_modifier(Modifier::BOLD)
            };
            let dest = if item.skill().is_some() {
                "Skill        "
            } else if item.id.contains("nix-recovery")
                || item.id.contains("missing-command")
                || item.id.contains("rule")
                || item.id.contains("guard")
            {
                "Gentrail rule"
            } else {
                "AGENTS.md    "
            };
            let full_title = format!("{} — {}", item.suggestion(), item.reason());
            let title_text = format!("{:<title_w$}{gap}", truncate_chars(&full_title, title_w));
            let stats_text = format!(
                "{} matches · {} sessions",
                format_count(finding.matches),
                format_count(finding.sessions)
            );
            if focused {
                f_lines.push(Line::from(vec![
                    Span::styled("▌ › ", accent.bg(bg)),
                    Span::styled(prio, prio_style.bg(bg)),
                    Span::styled(format!("  {dest}  "), accent.bg(bg)),
                    Span::styled(title_text, bold.bg(bg)),
                    Span::styled(stats_text, muted.bg(bg)),
                ]));
            } else {
                f_lines.push(Line::from(vec![
                    Span::styled("    ", muted),
                    Span::styled(prio, prio_style),
                    Span::styled(format!("  {dest}  "), accent),
                    Span::styled(title_text, bold),
                    Span::styled(stats_text, muted),
                ]));
            }
        }
        frame.render_widget(Paragraph::new(f_lines), f_inner);
    }

    // SEE card: top 4 turn metrics + bottom 2-col (TOOL FAILURES bar chart | WHERE YOUR AGENTS STRUGGLE)
    let see_card = section_panel(palette, "SEE");
    let see_inner = see_card.inner(see_row);
    frame.render_widget(see_card, see_row);
    let [see_metrics, _, see_lists] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .areas(see_inner);

    let [m1, m2, m3, m4] = Layout::horizontal([
        Constraint::Ratio(1, 4),
        Constraint::Ratio(1, 4),
        Constraint::Ratio(1, 4),
        Constraint::Ratio(1, 4),
    ])
    .areas(see_metrics);
    let metric = |value: String, label: &str, style: Style| {
        vec![
            Line::styled(value, style),
            Line::styled(label.to_owned(), muted),
        ]
    };
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.tasks),
            "Main user messages",
            accent,
        )),
        m1,
    );
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.turns_with_errors),
            "Turns with errors",
            count_style(total.turns_with_errors, warning),
        )),
        m2,
    );
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.turns_with_three_plus_errors),
            "Turns with 3+ errors",
            count_style(total.turns_with_three_plus_errors, danger),
        )),
        m3,
    );
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.turns_with_fifty_plus_calls),
            "Turns with 50+ calls",
            count_style(total.turns_with_fifty_plus_calls, warning),
        )),
        m4,
    );

    let [work_col, struggle_col] =
        Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)]).areas(see_lists);
    let work_col = Rect {
        width: work_col.width.saturating_sub(4),
        ..work_col
    };

    // Left: WHERE YOUR AGENTS WORK (top tools by total calls)
    let mut by_calls: Vec<_> = total
        .tool_stats
        .iter()
        .filter(|(_, s)| s.calls > 0)
        .collect();
    by_calls.sort_by(|a, b| b.1.calls.cmp(&a.1.calls).then_with(|| a.0.cmp(b.0)));
    let max_calls = by_calls.first().map(|(_, s)| s.calls).unwrap_or(1).max(1);
    let max_rows = work_col.height.saturating_sub(3) as usize;
    let name_w = (usize::from(work_col.width) / 4).clamp(12, 20);
    let bar_w = usize::from(work_col.width)
        .saturating_sub(name_w + 10)
        .clamp(10, 40);
    let mut work_lines = vec![
        Line::styled("WHERE YOUR AGENTS WORK", bold),
        Line::styled(
            format!("{:<name_w$} {:<bar_w$} {:>7}", "TOOL", "VOLUME", "CALLS"),
            muted,
        ),
        Line::raw(""),
    ];
    if by_calls.is_empty() {
        work_lines.push(Line::styled("No tool calls recorded.", muted));
    } else {
        for (tool, stats) in by_calls.into_iter().take(max_rows) {
            let bar_len = ((stats.calls * bar_w as u64) / max_calls).max(1) as usize;
            let bar = "█".repeat(bar_len);
            let pad = " ".repeat(bar_w.saturating_sub(bar_len));
            work_lines.push(Line::from(vec![
                Span::styled(format!("{:<name_w$} ", truncate_chars(tool, name_w)), bold),
                Span::styled(bar, Style::default().fg(palette.accent)),
                Span::raw(pad),
                Span::styled(format!(" {:>7}", format_count(stats.calls)), muted),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(work_lines), work_col);

    // Right: WHERE THEY STRUGGLE (top tools by failures with semantic heat colors)
    let s_name_w = (usize::from(struggle_col.width) / 4).clamp(12, 20);
    let s_bar_w = usize::from(struggle_col.width)
        .saturating_sub(s_name_w + 16)
        .clamp(10, 40);
    let mut struggle_lines = vec![
        Line::styled("WHERE THEY STRUGGLE", bold),
        Line::styled(
            format!(
                "{:<s_name_w$} {:<s_bar_w$} {:>5}  {:>5}",
                "TOOL", "FAILURES", "COUNT", "RATE"
            ),
            muted,
        ),
        Line::raw(""),
    ];
    let max_fail = by_tool.first().map(|(_, s)| s.failures).unwrap_or(1).max(1);
    if by_tool.is_empty() {
        struggle_lines.push(Line::styled("No tool failures recorded.", muted));
    } else {
        for (tool, stats) in by_tool.into_iter().take(max_rows) {
            let pct = if stats.calls > 0 {
                (stats.failures as f64 / stats.calls as f64) * 100.0
            } else {
                0.0
            };
            let bar_color = if pct >= 15.0 {
                palette.danger
            } else if pct >= 5.0 {
                palette.warning
            } else {
                palette.accent
            };
            let bar_len = ((stats.failures * s_bar_w as u64) / max_fail).max(1) as usize;
            let bar = "█".repeat(bar_len);
            let pad = " ".repeat(s_bar_w.saturating_sub(bar_len));
            struggle_lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<s_name_w$} ", truncate_chars(tool, s_name_w)),
                    bold,
                ),
                Span::styled(bar, Style::default().fg(bar_color)),
                Span::raw(pad),
                Span::styled(
                    format!(" {:>5}  {:>5.1}%", stats.failures, pct),
                    Style::default().fg(bar_color),
                ),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(struggle_lines), struggle_col);

    // PROJECTS card (per-project tokens, estimated cost, duration, sub-agents, models)
    if projects_row.height > 0 {
        let mut p_title = format!(
            "PROJECTS · Est. spend {} · Potential savings {}",
            usage.cost_text(),
            usage.savings_text(),
        );
        if let Some(savings) = &usage.savings {
            p_title.push_str(&format!(" ({}% recoverable)", savings.recoverable_pct));
        }
        let p_card = section_panel(palette, &p_title);
        let p_inner = p_card.inner(projects_row);
        frame.render_widget(p_card, projects_row);
        let mut p_lines = Vec::new();
        if !projects.is_empty() {
            p_lines.push(Line::from(vec![
                Span::styled(format!("{:<22} ", "PROJECT"), muted),
                Span::styled(format!("{:>8} ", "SESSIONS"), muted),
                Span::styled(format!("{:>10} ", "TOKENS"), muted),
                Span::styled(format!("{:>9} ", "EST COST"), muted),
                Span::styled(format!("{:>8} ", "DURATION"), muted),
                Span::styled(format!("{:>10} ", "SUB-AGENTS"), muted),
                Span::styled("MODELS", muted),
            ]));
        }
        for (name, m) in &projects {
            let usage = m.usage();
            let mins = m.duration_ms as f64 / 60_000.0;
            let models = if m.models.is_empty() {
                "—".to_owned()
            } else {
                m.models
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            p_lines.push(Line::from(vec![
                Span::styled(format!("{:<22} ", truncate_chars(name, 22)), bold),
                Span::styled(
                    format!("{:>8} ", format_count(u64::from(m.sessions))),
                    muted,
                ),
                Span::styled(format!("{:>10} ", usage.tokens_text()), accent),
                Span::styled(format!("{:>9} ", usage.cost_text()), warning),
                Span::styled(format!("{:>7.1}m ", mins), muted),
                Span::styled(
                    format!("{:>10} ", format_count(u64::from(m.sub_agents))),
                    muted,
                ),
                Span::styled(models, muted),
            ]));
        }
        p_lines.extend(savings);
        p_lines.extend(
            usage
                .notes
                .iter()
                .map(|note| Line::styled(note.clone(), muted)),
        );
        frame.render_widget(Paragraph::new(p_lines), p_inner);
    }

    // CONTROL · Suggested rules based on your activity (factory scorer simulation)
    let ctrl_focused = see_focus == SeeFocus::Control && !scored.is_empty();
    let ctrl_title = "CONTROL";
    let ctrl_card = if ctrl_focused {
        focused_panel(palette, ctrl_title)
    } else {
        panel(palette, ctrl_title)
    };
    let ctrl_inner = ctrl_card.inner(ctrl_row);
    frame.render_widget(ctrl_card, ctrl_row);
    let mut ctrl_lines = vec![
        Line::from(vec![
            Span::styled(
                format_count(total.tool_call_pii_inputs),
                count_style(total.tool_call_pii_inputs, danger),
            ),
            Span::styled(" tool-call PII inputs  ·  ", muted),
            Span::styled(
                format_count(total.potential_pii_outputs),
                count_style(total.potential_pii_outputs, warning),
            ),
            Span::styled(" provider PII outputs  ·  ", muted),
            Span::styled(
                format_count(total.potentially_risky_actions),
                count_style(total.potentially_risky_actions, warning),
            ),
            Span::styled(" risky command matches", muted),
            Span::styled("  ·  ", muted),
            Span::styled(
                format!("{} (G)", guardrails.label()),
                match guardrails {
                    guardrails::Status::Unavailable(_) => warning,
                    status if status.active() => success,
                    _ => muted,
                },
            ),
        ]),
        Line::raw(""),
    ];
    if scored.is_empty() {
        ctrl_lines.push(Line::styled(
            "No historical rule triggers detected. Press 3 Control to configure hooks.",
            muted,
        ));
    } else {
        let max_rule_w = (usize::from(ctrl_inner.width) * 45 / 100).max(28);
        let natural_rule_w = scored
            .iter()
            .take(4)
            .map(|r| r.rule_name.chars().count())
            .max()
            .unwrap_or(12)
            .max(12);
        let rule_w = natural_rule_w.min(max_rule_w) + TABLE_COL_GAP;
        let max_sig_w = usize::from(ctrl_inner.width)
            .saturating_sub(rule_w + 18)
            .max(20);
        let natural_sig_w = scored
            .iter()
            .take(4)
            .map(|r| r.signal_summary.chars().count())
            .max()
            .unwrap_or(17)
            .max(17);
        let sig_w = natural_sig_w.min(max_sig_w) + TABLE_COL_GAP;
        ctrl_lines.push(Line::from(vec![
            Span::styled(format!("{:<rule_w$} ", "RULE"), muted),
            Span::styled(format!("{:<sig_w$} ", "HISTORICAL SIGNAL"), muted),
            Span::styled("PROPOSED ACTION", muted),
        ]));
        for finding in scored.iter().take(4) {
            let gate_label = finding.proposed_gate.label();
            let gate_style = match gate_label {
                "BLOCK" => danger,
                "ASK FIRST" | "NOTIFY" => warning,
                _ => success,
            };
            ctrl_lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<rule_w$} ", truncate_chars(&finding.rule_name, rule_w)),
                    bold,
                ),
                Span::styled(
                    format!(
                        "{:<sig_w$} ",
                        truncate_chars(&finding.signal_summary, sig_w)
                    ),
                    muted,
                ),
                Span::styled(gate_label, gate_style),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(ctrl_lines), ctrl_inner);
}

fn scan_details(
    palette: &Palette,
    analysis: &Analysis,
    scope: &Scope,
    width: u16,
) -> Vec<Line<'static>> {
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(palette.muted);
    let warning = Style::default().fg(palette.warning);
    let coverage = &analysis.coverage;
    let sessions: u64 = analysis
        .sessions_by_agent
        .values()
        .copied()
        .map(u64::from)
        .sum();
    let mut lines = vec![Line::styled(
        format!(
            "Last 30 days · {} session{}",
            format_count(sessions),
            if sessions == 1 { "" } else { "s" }
        ),
        bold,
    )];
    let usage = analysis.report.usage();
    if sessions > 0 {
        lines.extend(usage_totals(palette, analysis, &usage).map(Line::from));
        lines.extend(savings_lines(palette, &analysis.report, &usage));
        if let Some(tested) = &analysis.report.verification {
            lines.extend(tested.lines().into_iter().map(Line::raw));
        }
        lines.extend(
            usage
                .notes
                .iter()
                .map(|note| Line::styled(note.clone(), muted)),
        );
    }
    if !coverage.by_source.is_empty() {
        lines.push(Line::styled(result_title(analysis), bold));
        if analysis.open_suggestions() == 0 && !coverage.uncertain() && sessions > 0 {
            lines.push(Line::raw(
                "Suggestions need a pattern in at least two sessions.",
            ));
            lines.push(Line::raw("Check tracked or dismissed suggestions too."));
        }
        lines.push(Line::raw(
            "r Review sources and dates · 1 Suggestions · h Agent hooks",
        ));
        lines.push(Line::raw(""));
        source_details(&mut lines, analysis, palette);
        lines.push(Line::raw(""));
        lines.push(Line::raw(
            "We check whole files but count activity only within your dates.",
        ));
        if coverage.unknown_tool_outcomes > 0 || coverage.unmatched_tool_results > 0 {
            lines.push(Line::raw(
                "One result can lack both a status and a matching call.",
            ));
            lines.push(Line::raw(
                "Don’t add those counts. Unknown doesn’t mean success.",
            ));
        }
    }
    if coverage.bounded.is_some() {
        lines.push(Line::styled(
            "Partial scan: some history exceeded scan limits.",
            warning,
        ));
    } else if coverage.has_read_gaps() {
        lines.push(Line::styled(
            "Some history could not be read. See Scan coverage below.",
            warning,
        ));
    }
    lines.push(Line::raw(""));
    let total = analysis.totals();
    let agents: Vec<_> = analysis
        .sources()
        .into_iter()
        .filter_map(|(source, counts)| {
            let n = u64::from(
                analysis
                    .sessions_by_agent
                    .get(&source)
                    .copied()
                    .unwrap_or_default(),
            );
            (n > 0 || counts != &Counts::default()).then_some((source.identity().1, counts, n))
        })
        .collect();
    if agents.is_empty() {
        lines.push(Line::styled("No session activity found.", muted));
    } else {
        let rows = agents.iter().copied().chain([("Total", &total, sessions)]);
        lines.extend(detail_table(
            palette,
            width,
            [
                "Sessions", "Tasks", "Calls", "Failed", "Retries", "Risk", "PII",
            ],
            [
                palette.text,
                palette.text,
                palette.text,
                palette.danger,
                palette.warning,
                palette.warning,
                palette.danger,
            ],
            rows.clone().map(|(name, c, n)| {
                (
                    name,
                    [
                        n,
                        c.tasks,
                        c.tool_calls,
                        c.failed_tool_calls,
                        c.retry_loops,
                        c.potentially_risky_actions,
                        c.potential_pii_outputs,
                    ],
                )
            }),
        ));
        if total.frustration.total() > 0 {
            lines.push(Line::raw(""));
            lines.push(Line::styled("Session friction", bold));
            lines.push(Line::raw(""));
            lines.extend(detail_table(
                palette,
                width,
                ["After failures", "Repeats", "Aborts", "Fail streaks"],
                [
                    palette.warning,
                    palette.warning,
                    palette.warning,
                    palette.danger,
                ],
                rows.filter(|(_, c, _)| c.frustration.total() > 0)
                    .map(|(name, c, _)| {
                        let f = c.frustration;
                        (
                            name,
                            [
                                f.correction_turns,
                                f.repeated_prompts,
                                f.rapid_aborts,
                                f.tool_failure_streaks,
                            ],
                        )
                    }),
            ));
        }
    }
    if !analysis.report.projects.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled("Projects", bold));
        lines.push(Line::raw(""));
        let rows: Vec<_> = project_rows(&analysis.report, usize::MAX)
            .into_iter()
            .map(|(name, metrics)| {
                let usage = metrics.usage();
                vec![
                    (recommendations::display_text(&name), palette.text),
                    (format_count(metrics.sessions.into()), palette.text),
                    (usage.tokens_text(), palette.accent),
                    (usage.cost_text(), palette.warning),
                ]
            })
            .collect();
        lines.extend(table_lines(
            palette,
            &["Project", "Sessions", "Tokens", "Est. cost"],
            &rows,
            TableLayout::Details { width },
        ));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("Scan coverage", bold));
    lines.extend(scan_coverage(palette, analysis, scope));
    lines
}

fn scan_coverage(palette: &Palette, analysis: &Analysis, scope: &Scope) -> Vec<Line<'static>> {
    let coverage = &analysis.coverage;
    let muted = Style::default().fg(palette.muted);
    let warning = Style::default().fg(palette.warning);
    let mut lines = Vec::new();
    lines.push(Line::raw(""));
    let mut files = format!(
        "{} file{} read",
        format_count(u64::from(coverage.files)),
        if coverage.files == 1 { "" } else { "s" }
    );
    if coverage.files > 0 && !coverage.has_read_gaps() {
        files.push_str(" · No unreadable files");
    }
    lines.push(Line::raw(files));
    let bounds = coverage.bounded.as_ref();
    if bounds.is_some_and(|b| b.traversal_limited) {
        lines.push(Line::styled("Directory traversal limit reached", warning));
    }
    for (label, value) in [
        (
            "Oversized records",
            bounds.map_or(0, |b| b.oversized_records),
        ),
        (
            "Excluded files",
            bounds.map_or(0, |b| u64::from(b.skipped_files)),
        ),
        ("Unreadable entries", u64::from(coverage.unreadable_entries)),
        ("Unsupported files", u64::from(coverage.unsupported_files)),
        ("Unsupported records", coverage.unsupported_records),
        ("Invalid records", coverage.invalid_records),
        ("Undated records", coverage.undated_records),
        ("Unmatched results", coverage.unmatched_tool_results),
        ("Unknown outcomes", coverage.unknown_tool_outcomes),
        ("Unresolved calls", coverage.unresolved_tool_calls),
    ] {
        if value > 0 {
            lines.push(Line::styled(
                format!("{label}: {}", format_count(value)),
                warning,
            ));
        }
    }
    if coverage.missing_roots > 0 && coverage.by_source.is_empty() {
        lines.push(Line::styled(
            format!("Session folders not found: {}", coverage.missing_roots),
            muted,
        ));
    }
    if !matches!(scope, Scope::User) {
        lines.push(Line::styled(
            "Antigravity cannot be attributed to this scope.",
            warning,
        ));
    }
    lines.push(Line::styled(
        format!(
            "{} → {} UTC (end exclusive)",
            analysis.window_start.format("%d %b %Y %T"),
            analysis.window_end_exclusive.format("%d %b %Y %T")
        ),
        muted,
    ));
    lines
}

fn detail_table<const N: usize>(
    palette: &Palette,
    width: u16,
    labels: [&str; N],
    colors: [Color; N],
    rows: impl Iterator<Item = (&'static str, [u64; N])>,
) -> Vec<Line<'static>> {
    let mut rows: Vec<_> = rows.collect();
    // Use the total to hide metrics with no observations.
    let Some((_, totals)) = rows.last() else {
        return Vec::new();
    };
    let columns: Vec<_> = (0..N).filter(|&i| totals[i] > 0).collect();
    if rows.len() == 2 {
        rows.pop();
    }
    let mut headings = vec!["Agent"];
    headings.extend(columns.iter().map(|&i| labels[i]));
    let cells: Vec<Vec<_>> = rows
        .iter()
        .map(|(name, values)| {
            let mut row = vec![(name.to_string(), palette.text)];
            row.extend(columns.iter().map(|&i| {
                (
                    format_count(values[i]),
                    if values[i] == 0 {
                        palette.muted
                    } else {
                        colors[i]
                    },
                )
            }));
            row
        })
        .collect();
    table_lines(palette, &headings, &cells, TableLayout::Details { width })
}

enum TableLayout {
    Labels,
    Counts,
    Details { width: u16 },
}

fn table_lines(
    palette: &Palette,
    headings: &[&str],
    rows: &[Vec<(String, Color)>],
    layout: TableLayout,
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
    let mut padding = " ";
    if let TableLayout::Details { width } = layout {
        let compact_width = widths.iter().sum::<usize>() + widths.len() + 1;
        if compact_width > usize::from(width) {
            // Stack large counters rather than truncating them.
            let mut lines = Vec::new();
            for row in rows {
                lines.push(Line::styled(
                    row[0].0.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ));
                for (label, (value, _)) in headings.iter().zip(row).skip(1) {
                    lines.push(Line::raw(format!("  {label}  {value}")));
                }
            }
            return lines;
        }
        if compact_width + 2 * widths.len() > usize::from(width) {
            padding = "";
        }
    }
    let border = |left: &str, middle: &str, right: &str| {
        Line::styled(
            format!(
                "{left}{}{right}",
                widths
                    .iter()
                    .map(|width| "─".repeat(width + 2 * padding.len()))
                    .collect::<Vec<_>>()
                    .join(middle)
            ),
            Style::default().fg(palette.border),
        )
    };
    let row_line = |cells: &[(String, Color)], bold: bool| {
        let mut spans = vec![Span::styled("│", Style::default().fg(palette.border))];
        for (index, (text, color)) in cells.iter().enumerate() {
            let value = if index > 0 && !matches!(layout, TableLayout::Labels) {
                format!("{padding}{text:>width$}{padding}", width = widths[index])
            } else {
                format!("{padding}{text:<width$}{padding}", width = widths[index])
            };
            spans.push(Span::styled(
                value,
                Style::default().fg(*color).add_modifier(if bold {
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
    for (index, row) in rows.iter().enumerate() {
        let total =
            matches!(layout, TableLayout::Details { .. }) && index > 0 && index + 1 == rows.len();
        if total {
            lines.push(border("├", "┼", "┤"));
        }
        lines.push(row_line(row, total));
    }
    lines.push(border("╰", "┴", "╯"));
    lines
}

fn wrapped_height(lines: &[Line<'_>], width: u16) -> u16 {
    u16::try_from(
        Paragraph::new(lines.to_vec())
            .wrap(Wrap { trim: false })
            .line_count(width),
    )
    .unwrap_or(u16::MAX)
}

fn action_layout(area: Rect, count: u16) -> (Rect, Rect) {
    let [content, _, controls] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(u16::from(area.height >= count + 5)),
        Constraint::Length(count),
    ])
    .areas(area);
    (content, controls)
}

fn draw_scrolled(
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
struct Pager {
    offset: u16,
    height: u16,
    max_offset: u16,
}

impl Pager {
    fn draw(&mut self, frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>) {
        let text = Paragraph::new(lines).wrap(Wrap { trim: false });
        self.height = area.height;
        self.max_offset = u16::try_from(text.line_count(area.width))
            .unwrap_or(u16::MAX)
            .saturating_sub(self.height);
        self.offset = self.offset.min(self.max_offset);
        frame.render_widget(text.scroll((self.offset, 0)), area);
    }

    fn key(&mut self, code: KeyCode) {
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

    fn draw_hint(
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

fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "Record only",
        Mode::Enforce => "Enforce",
    }
}

fn section_style(palette: &Palette) -> Style {
    Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD)
}

// Keep full-width controls on short terminals. Never clip consent or help text.
fn contextual_panel(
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

fn side_panel(palette: &Palette) -> Block<'static> {
    Block::new()
        .borders(ratatui::widgets::Borders::LEFT)
        .border_style(Style::default().fg(palette.muted))
        .padding(Padding::left(GUTTER_X))
}

impl App {
    fn draw_home(&mut self, frame: &mut Frame, area: Rect) {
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
struct Commands {
    choices: Vec<(&'static str, KeyCode)>,
    selected: usize,
    rows: Vec<(Rect, KeyCode)>,
}

impl App {
    fn command_rows(&self) -> Vec<(&'static str, KeyCode)> {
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
    fn draw(&mut self, frame: &mut Frame, palette: &Palette) {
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
