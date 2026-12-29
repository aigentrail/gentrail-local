mod actions;
mod chrome;
mod guardrails;
mod home;
mod implementation;
mod markdown;
mod navigation;
mod onboarding;
mod overview;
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

use chrome::*;
use home::*;
use overview::*;

use chrono::{DateTime, Utc};
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use engine::analysis::Analysis;
use engine::report::{Counts, Report, Source, format_count};
use engine::scan;
use engine::scope::{Mode, Scope};
use guard::fix;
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
    updates: Receiver<engine::report::Source>,
    agent: &'static str,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    reviewer: Option<Result<fix::InstalledAgent, String>>,
    review_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ScanProgress {
    fn new(started: Instant) -> (mpsc::Sender<engine::report::Source>, Self) {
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
                review_failed: Default::default(),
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
    scored_findings: Vec<engine::factory::ScoredFinding>,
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
            engine::history::History::open(&self.configuration.home).and_then(|history| {
                let profile = onboarding::Profile::load(&history)?;
                match engine::recommendation_state::previous_scan(
                    &history,
                    &self.configuration.scope,
                    self.configuration.end,
                ) {
                    Ok(Some(saved)) => {
                        let config = engine::factory::FactoryConfig::load(
                            None,
                            self.configuration.hook_home(),
                        );
                        self.scored_findings = engine::factory::score_analysis(&saved, &config);
                        self.scan = ScanState::Ready(Box::new(saved));
                        if self.configuration.end.is_none()
                            && let Ok(selection) = scan::Selection::new(
                                self.configuration.scope.clone(),
                                std::time::SystemTime::now().into(),
                                engine::report::Source::ALL.to_vec(),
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
        match engine::history::History::open(&self.configuration.home).and_then(|history| {
            let mut profile = onboarding::Profile::load(&history)?.unwrap_or_default();
            profile.protection = guard::protection::load(&self.configuration.home)?;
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
        let review_failed = progress.review_failed.clone();
        let reading = std::sync::Mutex::new(reading);
        let worker = std::thread::Builder::new()
            .name("gentrail-scan".into())
            .spawn(move || {
                let mut result = selection.analyze(&home, &|source| {
                    if let Ok(sender) = reading.lock() {
                        let _ = sender.send(source);
                    }
                });
                if let Ok(analysis) = &mut result
                    && let Some(installed) = &harness
                {
                    let outcome = fix::enrich_analysis(analysis, &home, installed, &cancel_flag);
                    review_failed.store(
                        matches!(outcome, fix::ReviewOutcome::Failed { .. }),
                        std::sync::atomic::Ordering::Relaxed,
                    );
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
                        let config = engine::factory::FactoryConfig::load(
                            None,
                            self.configuration.hook_home(),
                        );
                        self.scored_findings = engine::factory::score_analysis(&fresh, &config);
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
                if progress
                    .review_failed
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    // Don't start the agent a second time.
                    self.notice = Some(Notice::Error(
                        "The agent review failed. Showing local results.".into(),
                    ));
                } else if self.view == View::Recommendations && self.overlay.is_none() {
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
                let config =
                    engine::factory::FactoryConfig::load(None, self.configuration.hook_home());
                self.scored_findings = engine::factory::score_analysis(&report, &config);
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
                    && let Ok(history) = engine::history::History::open(&self.configuration.home)
                    && let Ok(applied) =
                        engine::impact::applied(&history, &self.configuration.scope)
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
                    match engine::history::History::open(&self.configuration.home)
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
