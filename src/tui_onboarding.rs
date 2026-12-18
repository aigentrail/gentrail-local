use super::*;
use crate::report::Source;
use crate::{analysis::Goal, history::History, preferences};
use rusqlite::OptionalExtension;

const ERROR: &str = "Could not load or save local settings.";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Profile {
    pub work: Vec<preferences::Work>,
    pub goals: Vec<Goal>,
    pub agent: Option<fix::Agent>,
    pub presidio: crate::presidio::Settings,
    pub protection: crate::protection::Mode,
}

impl Profile {
    pub fn load(history: &History) -> Result<Option<Self>, String> {
        let work = preferences::load_work(history)?;
        let goals = preferences::load(history)?;
        let db = &history.connection;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_setup (
                id INTEGER PRIMARY KEY CHECK(id=1), context INTEGER, agent TEXT
            );
            CREATE TABLE IF NOT EXISTS local_review_consent (
                id INTEGER PRIMARY KEY CHECK(id=1)
            )",
        )
        .map_err(|_| ERROR)?;
        // Older setup choices could be auto-selected from recent sessions.
        // Only choices saved after the provider disclosure authorize review.
        let row: Option<Option<String>> = db
            .query_row("SELECT CASE WHEN EXISTS(SELECT 1 FROM local_review_consent WHERE id=1) THEN agent END FROM local_setup WHERE id=1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|_| ERROR)?;
        let Some(agent) = row else {
            return Ok(goals.map(|goals| Self {
                goals,
                work,
                ..Self::default()
            }));
        };
        Ok(Some(Self {
            work,
            goals: goals.unwrap_or_default(),
            presidio: crate::presidio::Settings::load(db)?,
            protection: crate::protection::Mode::Off,
            agent: agent
                .as_deref()
                .and_then(|name| fix::Agent::parse(name).ok()),
        }))
    }

    pub fn save(&self, home: &std::path::Path) -> Result<(), String> {
        self.save_with_protection(home, false)
    }

    pub fn save_with_protection(
        &self,
        home: &std::path::Path,
        write_protection: bool,
    ) -> Result<(), String> {
        let save_db = || {
            let mut history = History::open(home)?;
            let tx = history.connection.transaction().map_err(|_| ERROR)?;
            self.presidio.save(&tx)?;
            preferences::save_work(&tx, &self.work)?;
            preferences::save_goals(&tx, &self.goals)?;
            tx.execute(
                "INSERT INTO local_setup(id,agent) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET agent=excluded.agent",
                [self.agent.map(fix::Agent::name)],
            )
            .map_err(|_| ERROR)?;
            if self.agent.is_some() {
                tx.execute(
                    "INSERT OR IGNORE INTO local_review_consent(id) VALUES(1)",
                    [],
                )
                .map_err(|_| ERROR)?;
            } else {
                tx.execute("DELETE FROM local_review_consent", [])
                    .map_err(|_| ERROR)?;
            }
            tx.commit().map_err(|_| ERROR.into())
        };
        if write_protection {
            crate::protection::save(home, self.protection, save_db)
        } else {
            save_db()
        }
    }
}

const QUESTIONS: [(Goal, &str, &str); 4] = [
    (
        Goal::Reliability,
        "Where are my agents wasting time?",
        "An agent repeats the same failing command instead of checking the first error.",
    ),
    (
        Goal::Corrections,
        "Why do I keep correcting my agents?",
        "You often have to ask an agent to run tests before it says the work is done.",
    ),
    (
        Goal::Automation,
        "What could I automate?",
        "The same edit and test sequence keeps appearing. It may be worth turning it into a skill.",
    ),
    (
        Goal::Safety,
        "Are my agents handling sensitive data?",
        "A tool returns an email address or another piece of personal data in its output.",
    ),
];

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Goal,
    Access,
    Sample,
    Details,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    Sources,
    Scope,
    Window,
    Harness,
    Scan,
}

impl Section {
    const ALL: [Self; 5] = [
        Self::Scope,
        Self::Sources,
        Self::Window,
        Self::Harness,
        Self::Scan,
    ];
    fn step(self, delta: isize) -> Self {
        let i = Self::ALL.iter().position(|&s| s == self).unwrap_or(0) as isize;
        let len = Self::ALL.len() as isize;
        Self::ALL[((i + delta).rem_euclid(len)) as usize]
    }
}

#[derive(Clone, Copy)]
enum Target {
    Goal(usize),
    Source(usize),
    Activate,
    ToggleServices,
}

pub(super) struct Setup {
    targets: Vec<(Rect, Target)>,
    page: Page,
    first: bool,
    profile: Profile,
    goal: usize,
    goals: Vec<usize>,
    project: Scope,
    scope: Scope,
    end: DateTime<Utc>,
    latest: DateTime<Utc>,
    available: Vec<Source>,
    sources: Vec<Source>,
    focus: usize,
    section: Section,
    scope_choice: usize,
    scope_picker: Option<super::scope_picker::ScopePicker>,
    home: std::path::PathBuf,
    local_only: bool,
    scroll: u16,
}

pub(super) enum Outcome {
    Stay,
    Exit,
    Back,
    Scan(scan::Selection, Option<fix::Agent>),
}

impl Setup {
    pub fn new(
        config: &Configuration,
        saved: Option<Profile>,
        previous: Option<&Analysis>,
    ) -> Result<Self, String> {
        let first = saved.is_none();
        let profile = saved.unwrap_or_default();
        let end = scan::window_end(config.end)?;
        let project = if config.scope == Scope::User {
            Scope::tui_default()?
        } else {
            config.scope.clone()
        };
        let available = scan::discover(&config.home);
        let sources = available
            .iter()
            .copied()
            .filter(|s| {
                (*s != Source::Agy || config.scope == Scope::User)
                    && previous.is_none_or(|a| {
                        a.coverage.by_source.is_empty() || a.coverage.by_source.contains_key(s)
                    })
            })
            .collect();
        let goal = QUESTIONS
            .iter()
            .position(|(g, ..)| profile.goals.contains(g))
            .unwrap_or_default();
        Ok(Self {
            targets: Vec::new(),
            page: Page::Access,
            first,
            profile,
            goal,
            goals: Vec::new(),
            project,
            scope: config.scope.clone(),
            end,
            latest: end,
            available,
            sources,
            focus: 0,
            section: Section::Scope,
            scope_choice: usize::from(config.scope != Scope::User),
            scope_picker: None,
            home: config.home.clone(),
            local_only: first,
            scroll: 0,
        })
    }
    fn selectable(&self) -> impl Iterator<Item = Source> + '_ {
        self.available
            .iter()
            .copied()
            .filter(|&source| source != Source::Agy || self.scope == Scope::User)
    }

    fn services(&self) -> bool {
        self.profile.agent.is_some() || self.profile.presidio.scans
    }
    fn local(&self) -> bool {
        self.local_only || !self.services()
    }
    pub fn event(&mut self, event: &Event, home: &std::path::Path) -> Result<Outcome, String> {
        use KeyCode::*;
        let code = match event {
            Event::Resize(..) => {
                self.targets.clear();
                return Ok(Outcome::Stay);
            }
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                let position = Position::new(mouse.column, mouse.row);
                match self
                    .targets
                    .iter()
                    .find(|(area, _)| area.contains(position))
                    .map(|(_, target)| *target)
                {
                    Some(Target::Goal(index)) => {
                        self.goal = index;
                        return Ok(Outcome::Stay);
                    }
                    Some(Target::Source(index)) => {
                        self.focus = index;
                        Char(' ')
                    }
                    Some(Target::Activate) => {
                        if self.page == Page::Goal {
                            self.goal = QUESTIONS.len();
                        } else {
                            self.section = Section::Scan;
                        }
                        Enter
                    }
                    Some(Target::ToggleServices) => Char('l'),
                    None => return Ok(Outcome::Stay),
                }
            }
            Event::Key(key) if key.kind == KeyEventKind::Press => key.code,
            _ => return Ok(Outcome::Stay),
        };
        self.targets.clear();
        if let Some(picker) = &mut self.scope_picker {
            match picker.key(home, code) {
                super::scope_picker::ScopeAction::Continue => {}
                super::scope_picker::ScopeAction::Cancel => self.scope_picker = None,
                super::scope_picker::ScopeAction::Select(scope) => {
                    self.scope_choice = if scope == Scope::User {
                        0
                    } else if scope == self.project {
                        1
                    } else {
                        2
                    };
                    self.scope = scope;
                    self.sources
                        .retain(|s| *s != Source::Agy || self.scope == Scope::User);
                    self.focus = 0;
                    self.scope_picker = None;
                }
            }
            return Ok(Outcome::Stay);
        }
        match (self.page, code) {
            (_, Char('q')) | (Page::Goal, Esc) => return Ok(Outcome::Exit),
            (Page::Sample | Page::Details, Esc | Enter) => self.page = Page::Access,
            (Page::Details, Down | PageDown) => self.scroll = self.scroll.saturating_add(1),
            (Page::Details, Up | PageUp) => self.scroll = self.scroll.saturating_sub(1),
            (Page::Goal, Down | Tab | Char('j')) => {
                self.goal = (self.goal + 1) % (QUESTIONS.len() + 1);
            }
            (Page::Goal, Up | BackTab | Char('k')) => {
                self.goal = (self.goal + QUESTIONS.len()) % (QUESTIONS.len() + 1);
            }
            (Page::Goal, Char(' ') | Enter) if self.goal < QUESTIONS.len() => {
                if let Some(pos) = self.goals.iter().position(|&g| g == self.goal) {
                    self.goals.remove(pos);
                } else {
                    self.goals.push(self.goal);
                }
            }
            (Page::Goal, Enter) => self.page = Page::Access,
            (Page::Access, Esc) if self.first => return Ok(Outcome::Exit),
            (Page::Access, Esc) => return Ok(Outcome::Back),
            (Page::Access, Down | Tab | Char('j')) => {
                self.section = self.section.step(1);
            }
            (Page::Access, Up | BackTab | Char('k')) => {
                self.section = self.section.step(-1);
            }
            (Page::Access, Char('?')) => {
                self.scroll = 0;
                self.page = Page::Details;
            }
            (Page::Goal | Page::Access, Char('t')) => self.page = Page::Sample,
            (Page::Access, Char('l')) if !self.first => self.local_only = !self.local_only,
            (Page::Access, Char('a')) => {
                let choices = [
                    fix::Agent::Claude,
                    fix::Agent::Codex,
                    fix::Agent::Omp,
                    fix::Agent::Pi,
                ];
                let current = self.profile.agent.unwrap_or(fix::Agent::Claude);
                let index = choices.iter().position(|&c| c == current).unwrap_or(0);
                self.profile.agent = Some(choices[(index + 1) % choices.len()]);
                self.local_only = false;
            }
            (Page::Access, Char('s')) => {
                self.scope = if self.scope == Scope::User {
                    self.project.clone()
                } else {
                    Scope::User
                };
                self.sources.retain(|s| *s != Source::Agy);
                self.focus = 0;
            }
            (Page::Access, Left | Right) => {
                let delta: isize = if code == Left { -1 } else { 1 };
                let count = self.selectable().count();
                match self.section {
                    Section::Sources if count > 0 => {
                        let i = self.focus as isize;
                        self.focus = ((i + delta).rem_euclid(count as isize)) as usize;
                    }
                    Section::Scope => {
                        let i = self.scope_choice as isize;
                        self.scope_choice = ((i + delta).rem_euclid(3)) as usize;
                        match self.scope_choice {
                            0 => self.scope = Scope::User,
                            1 => self.scope = self.project.clone(),
                            _ => {}
                        }
                        self.sources
                            .retain(|s| *s != Source::Agy || self.scope == Scope::User);
                        self.focus = 0;
                    }
                    Section::Window => {
                        if let Some(end) = self
                            .end
                            .checked_add_signed(chrono::Duration::days(delta as i64))
                            && scan::window_end(Some(end)).is_ok()
                        {
                            self.end = end.min(self.latest);
                        }
                    }
                    Section::Harness => {
                        let choices = [
                            fix::Agent::Claude,
                            fix::Agent::Codex,
                            fix::Agent::Omp,
                            fix::Agent::Pi,
                        ];
                        let current = self.profile.agent.unwrap_or(fix::Agent::Claude);
                        let i = choices.iter().position(|&c| c == current).unwrap_or(0) as isize;
                        self.profile.agent = Some(
                            choices[((i + delta).rem_euclid(choices.len() as isize)) as usize],
                        );
                        self.local_only = false;
                    }
                    _ => {}
                }
            }
            (Page::Access, Char(' ') | Enter) if self.section != Section::Scan => {
                match self.section {
                    Section::Sources => {
                        let Some(source) = self.selectable().nth(self.focus) else {
                            return Ok(Outcome::Stay);
                        };
                        if self.sources.contains(&source) {
                            self.sources.retain(|&s| s != source);
                        } else {
                            self.sources.push(source);
                        }
                    }
                    Section::Scope => {
                        if self.scope_choice == 2 {
                            self.scope_picker =
                                Some(super::scope_picker::ScopePicker::open(home, &self.scope));
                        } else {
                            self.scope_choice = (self.scope_choice + 1) % 3;
                            match self.scope_choice {
                                0 => self.scope = Scope::User,
                                1 => self.scope = self.project.clone(),
                                _ => {
                                    self.scope_picker = Some(
                                        super::scope_picker::ScopePicker::open(home, &self.scope),
                                    );
                                }
                            }
                            self.sources
                                .retain(|s| *s != Source::Agy || self.scope == Scope::User);
                            self.focus = 0;
                        }
                    }
                    Section::Harness => {
                        let choices = [
                            fix::Agent::Claude,
                            fix::Agent::Codex,
                            fix::Agent::Omp,
                            fix::Agent::Pi,
                            fix::Agent::Agy,
                        ];
                        let current = self.profile.agent.unwrap_or(fix::Agent::Claude);
                        let index = choices.iter().position(|&c| c == current).unwrap_or(0);
                        self.profile.agent = Some(choices[(index + 1) % choices.len()]);
                        self.local_only = false;
                    }
                    Section::Window | Section::Scan => {}
                }
            }
            (Page::Access, Enter) if self.sources.is_empty() => self.page = Page::Sample,
            (Page::Access, Enter) => {
                if self.first {
                    self.profile.goals = if self.goals.is_empty() {
                        vec![QUESTIONS[self.goal.min(QUESTIONS.len() - 1)].0]
                    } else {
                        self.goals.iter().map(|&i| QUESTIONS[i].0).collect()
                    };
                    self.profile.presidio = crate::presidio::Settings::read(home)?;
                    self.profile.save(home)?;
                }
                let services = (!self.local()).then_some(&self.profile);
                let selection = scan::Selection::new(
                    self.scope.clone(),
                    self.end,
                    self.sources.clone(),
                    services.and_then(|p| p.presidio.scan_origin()),
                )?;
                return Ok(Outcome::Scan(selection, services.and_then(|p| p.agent)));
            }
            _ => {}
        }
        Ok(Outcome::Stay)
    }
    fn scope_label(&self) -> String {
        match &self.scope {
            Scope::User => "All projects".into(),
            Scope::Repo(p) | Scope::Dir(p) => p
                .display()
                .to_string()
                .chars()
                .filter(|c| !c.is_control())
                .collect(),
        }
    }
    pub fn draw(&mut self, palette: &Palette, frame: &mut Frame, body: Rect, footer: Rect) {
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let dim = Style::default().fg(palette.muted);
        let accent = Style::default().fg(palette.accent);
        let mut lines = Vec::new();
        let mut focus = 0usize;
        self.targets.clear();
        let mut targets = Vec::new();
        let mut body = body;
        let keys = match self.page {
            Page::Goal => {
                if body.width >= 90 && body.height >= 20 {
                    let row_bg = if palette.text == Palette::DARK.text {
                        Color::Rgb(31, 38, 51)
                    } else {
                        Color::Rgb(232, 236, 242)
                    };
                    let [top_bar, main_area, status_bar] = Layout::vertical([
                        Constraint::Length(7),
                        Constraint::Min(12),
                        Constraint::Length(2),
                    ])
                    .areas(body);

                    let top_block = Block::new()
                        .borders(ratatui::widgets::Borders::BOTTOM)
                        .border_style(Style::default().fg(palette.border));
                    let top_inner = top_block.inner(top_bar);
                    frame.render_widget(top_block, top_bar);

                    // Top bar: slant logo left, project/scope metadata right
                    let [logo_area, meta_area] =
                        Layout::horizontal([Constraint::Length(64), Constraint::Min(0)])
                            .areas(top_inner);
                    frame.render_widget(
                        Paragraph::new(navigation::gentrail_logo_lines(palette)),
                        logo_area,
                    );
                    let scope_raw = self.scope_label();
                    let project_name = std::path::Path::new(&scope_raw)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&scope_raw);
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::raw(""),
                            Line::raw(""),
                            Line::raw(""),
                            Line::raw(""),
                            Line::from(vec![
                                Span::styled("project ", dim),
                                Span::styled(project_name.to_owned(), bold),
                                Span::styled("   step ", dim),
                                Span::styled("1 of 2", bold),
                            ]),
                        ])
                        .alignment(Alignment::Right),
                        meta_area,
                    );

                    // Detected sessions strip above goals + compact Continue button below
                    let [detected_strip, _, goals_area, _, cta_row, _] = Layout::vertical([
                        Constraint::Length(2),
                        Constraint::Length(1),
                        Constraint::Length(15),
                        Constraint::Length(1),
                        Constraint::Length(3),
                        Constraint::Min(0),
                    ])
                    .areas(main_area.inner(Margin::new(GUTTER_X, GUTTER_Y)));

                    let found: Vec<&str> = Source::ALL
                        .into_iter()
                        .filter(|s| self.sources.contains(s))
                        .map(|s| s.identity().1)
                        .collect();
                    let missing: Vec<&str> = Source::ALL
                        .into_iter()
                        .filter(|s| !self.sources.contains(s))
                        .map(|s| s.identity().1)
                        .collect();
                    let detected_lines = vec![
                        Line::from(vec![
                            Span::styled("Detected    ", dim),
                            if found.is_empty() {
                                Span::styled("None yet", dim)
                            } else {
                                Span::styled("✓ ", Style::default().fg(palette.success))
                            },
                            Span::styled(found.join(" · "), bold),
                        ]),
                        Line::from(vec![
                            Span::styled("Supported   ", dim),
                            Span::styled(
                                if missing.is_empty() {
                                    "All detected".to_owned()
                                } else {
                                    missing.join(" · ")
                                },
                                dim,
                            ),
                        ]),
                    ];
                    frame.render_widget(Paragraph::new(detected_lines), detected_strip);

                    // Goals multi-select list below detected strip
                    let mut left_lines = vec![
                        Line::raw(""),
                        Line::from(vec![
                            Span::styled("What would you like to improve?", bold),
                            Span::styled("   Space to toggle multiple", dim),
                        ]),
                        Line::raw(""),
                    ];
                    let full_pad = " ".repeat(usize::from(goals_area.width).saturating_sub(1));
                    let bar_style = Style::default()
                        .fg(palette.accent)
                        .bg(row_bg)
                        .add_modifier(Modifier::BOLD);
                    let bg_style = Style::default().bg(row_bg);
                    for (i, (_, question, _)) in QUESTIONS.iter().enumerate() {
                        let focused = i == self.goal;
                        let checked = self.goals.contains(&i);
                        let mark = if checked { "[✓] " } else { "[ ] " };
                        let row_y = goals_area.y + left_lines.len() as u16;
                        if row_y + 2 < goals_area.bottom() {
                            self.targets.push((
                                Rect::new(goals_area.x, row_y, goals_area.width, 3),
                                Target::Goal(i),
                            ));
                        }
                        if focused {
                            let pad = usize::from(goals_area.width)
                                .saturating_sub(7 + question.chars().count());
                            left_lines.push(Line::from(vec![
                                Span::styled("▌", bar_style),
                                Span::styled(full_pad.clone(), bg_style),
                            ]));
                            left_lines.push(Line::from(vec![
                                Span::styled("▌  ", bar_style),
                                Span::styled(
                                    mark,
                                    Style::default()
                                        .fg(if checked {
                                            palette.success
                                        } else {
                                            palette.muted
                                        })
                                        .bg(row_bg),
                                ),
                                Span::styled(*question, bold.bg(row_bg)),
                                Span::styled(" ".repeat(pad), bg_style),
                            ]));
                            left_lines.push(Line::from(vec![
                                Span::styled("▌", bar_style),
                                Span::styled(full_pad.clone(), bg_style),
                            ]));
                        } else {
                            left_lines.push(Line::raw(""));
                            left_lines.push(Line::from(vec![
                                Span::raw("   "),
                                Span::styled(
                                    mark,
                                    Style::default().fg(if checked {
                                        palette.success
                                    } else {
                                        palette.muted
                                    }),
                                ),
                                Span::styled(*question, Style::default().fg(palette.text)),
                            ]));
                            left_lines.push(Line::raw(""));
                        }
                    }
                    frame.render_widget(
                        Paragraph::new(left_lines).wrap(Wrap { trim: false }),
                        goals_area,
                    );

                    // Compact primary Continue button (rounded border, cobalt accent + surface_bg when focused)
                    let continue_focused = self.goal == QUESTIONS.len();
                    let cta_text = "Continue";
                    let cta_w = (cta_text.chars().count() as u16 + 10).min(cta_row.width);
                    let cta_area = Rect::new(cta_row.x, cta_row.y, cta_w, cta_row.height);
                    let cta_box = if continue_focused {
                        Block::new()
                            .borders(ratatui::widgets::Borders::ALL)
                            .border_type(BorderType::Rounded)
                            .border_style(Style::default().fg(palette.accent))
                            .style(Style::default().bg(palette.surface_bg()))
                            .padding(COMPACT_PADDING)
                    } else {
                        Block::new()
                            .borders(ratatui::widgets::Borders::ALL)
                            .border_type(BorderType::Rounded)
                            .border_style(Style::default().fg(palette.border))
                            .padding(COMPACT_PADDING)
                    };
                    let inner = cta_box.inner(cta_area);
                    frame.render_widget(cta_box, cta_area);
                    let cta_line = if continue_focused {
                        Line::from(vec![
                            Span::styled(cta_text, bold),
                            Span::styled("  ⏎", accent),
                        ])
                    } else {
                        Line::styled(cta_text, dim)
                    };
                    frame.render_widget(Paragraph::new(cta_line), inner);
                    self.targets.push((cta_area, Target::Activate));

                    // Bottom status strip with top border
                    let status_block = Block::new()
                        .borders(ratatui::widgets::Borders::TOP)
                        .border_style(Style::default().fg(palette.border));
                    let status_inner = status_block.inner(status_bar);
                    frame.render_widget(status_block, status_bar);
                    frame.render_widget(
                        Line::from(vec![
                            Span::styled("● local", Style::default().fg(palette.success)),
                            Span::styled("   no hooks installed", dim),
                        ]),
                        status_inner,
                    );

                    frame.render_widget(
                        Paragraph::new("↑↓ choose   ⏎ continue   t sample   esc exit").style(dim),
                        footer,
                    );
                    return;
                }
                body = contextual_panel(
                    frame,
                    body,
                    palette,
                    vec![
                        Line::styled("Example finding", section_style(palette)),
                        Line::raw(""),
                        Line::raw(QUESTIONS[self.goal.min(QUESTIONS.len() - 1)].2),
                        Line::raw(""),
                        Line::styled(
                            "Next, choose agents and dates. No session history has been read.",
                            dim,
                        ),
                    ],
                );
                lines.push(Line::styled(
                    "1 of 2   What would you like to find out first?",
                    bold,
                ));
                if body.height >= 10 {
                    lines.push(Line::raw(
                        "See what your AI agents are doing. No account or telemetry.",
                    ));
                    lines.push(Line::raw(""));
                }
                for (i, (_, question, _)) in QUESTIONS.iter().enumerate() {
                    targets.push((lines.len(), Target::Goal(i)));
                    if i == self.goal {
                        focus = lines.len();
                    }
                    lines.push(palette.list_line(
                        i == self.goal,
                        Some(ListMark::Radio(i == self.goal)),
                        *question,
                    ));
                }
                if body.height >= 12 {
                    lines.push(Line::raw(""));
                }
                lines.push(Line::styled(
                    "We check all four. Your choice sets the order.",
                    dim,
                ));
                targets.push((lines.len(), Target::Activate));
                lines.push(palette.action_line(true, "Enter  Continue"));
                "↑↓ Choose    Enter Continue    Esc Exit"
            }
            Page::Sample => {
                lines.extend([
                    Line::styled("Sample only · No personal history read", bold),
                    Line::raw("3 identical requests failed in a row: 1 retry loop."),
                    Line::raw(""),
                    Line::styled("What to try", accent),
                    Line::raw("After three identical failures, stop and inspect the error."),
                    Line::raw("A repeated failure alone doesn’t tell us the cause."),
                ]);
                "Enter or Esc  Back to scan preview"
            }
            Page::Details => {
                lines.push(Line::styled("What Gentrail reads and saves", bold));
                lines.push(Line::raw(self.scope_label()));
                for note in [
                    "Only folder availability was checked. An accessible folder may have no usable sessions.",
                    "We open selected logs to check project and dates. They can include conversations and tool activity from other projects. Antigravity lacks reliable project attribution.",
                    "Summaries and settings stay in .gentrail/history.db under your selected home. No transcript text is stored there. See the guide for backups and removal.",
                    "Local only skips AI review, Presidio and uploads. Scanning never edits your agents or project files.",
                    "The UTC start is included and the end is excluded. ←/→ moves the 30-day window by one day.",
                ] {
                    lines.push(Line::raw(note));
                }
                "↑↓ Scroll    Esc Back"
            }
            Page::Access => {
                if body.width >= 80 && body.height >= 20 {
                    let [top_bar, center_area, _] = Layout::vertical([
                        Constraint::Length(7),
                        Constraint::Min(14),
                        Constraint::Length(1),
                    ])
                    .areas(body);

                    let top_block = Block::new()
                        .borders(ratatui::widgets::Borders::BOTTOM)
                        .border_style(Style::default().fg(palette.border));
                    let top_inner = top_block.inner(top_bar);
                    frame.render_widget(top_block, top_bar);
                    let [logo_area, meta_area] =
                        Layout::horizontal([Constraint::Length(64), Constraint::Min(0)])
                            .areas(top_inner);
                    frame.render_widget(
                        Paragraph::new(navigation::gentrail_logo_lines(palette)),
                        logo_area,
                    );
                    let scope_raw = self.scope_label();
                    let project_name = std::path::Path::new(&scope_raw)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&scope_raw);
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::raw(""),
                            Line::raw(""),
                            Line::raw(""),
                            Line::raw(""),
                            Line::from(vec![
                                Span::styled("project ", dim),
                                Span::styled(project_name.to_owned(), bold),
                            ]),
                        ])
                        .alignment(Alignment::Right),
                        meta_area,
                    );

                    let col = center_area.inner(Margin::new(GUTTER_X, GUTTER_Y));
                    let [heading_area, columns_area] =
                        Layout::vertical([Constraint::Length(2), Constraint::Min(14)]).areas(col);
                    let [left_col, _, right_col] = Layout::horizontal([
                        Constraint::Percentage(56),
                        Constraint::Length(4),
                        Constraint::Fill(1),
                    ])
                    .areas(columns_area);

                    let [
                        card_scope,
                        _,
                        card_sources,
                        _,
                        card_window,
                        _,
                        card_harness,
                        _,
                        cta_area,
                        _,
                    ] = Layout::vertical([
                        Constraint::Length(5),
                        Constraint::Length(1),
                        Constraint::Length(5),
                        Constraint::Length(1),
                        Constraint::Length(3),
                        Constraint::Length(1),
                        Constraint::Length(7),
                        Constraint::Length(1),
                        Constraint::Length(3),
                        Constraint::Min(0),
                    ])
                    .areas(left_col);

                    let card = |title: &str, focused: bool| {
                        if focused {
                            Block::new()
                                .title(Line::styled(
                                    format!(" {title} "),
                                    Style::default()
                                        .fg(palette.accent)
                                        .add_modifier(Modifier::BOLD),
                                ))
                                .borders(ratatui::widgets::Borders::ALL)
                                .border_type(BorderType::Rounded)
                                .border_style(Style::default().fg(palette.accent))
                                .style(Style::default().bg(palette.surface_bg()))
                                .padding(COMPACT_PADDING)
                        } else {
                            Block::new()
                                .title(Line::styled(format!(" {title} "), dim))
                                .borders(ratatui::widgets::Borders::ALL)
                                .border_type(BorderType::Rounded)
                                .border_style(Style::default().fg(palette.border))
                                .padding(COMPACT_PADDING)
                        }
                    };

                    let draw_gutter = |frame: &mut Frame, rect: Rect, focused: bool| -> Rect {
                        let [gutter, inner] =
                            Layout::horizontal([Constraint::Length(2), Constraint::Min(0)])
                                .areas(rect);
                        if focused {
                            let bar_style = Style::default()
                                .fg(palette.accent)
                                .add_modifier(Modifier::BOLD);
                            let bar_lines: Vec<Line<'static>> = (0..gutter.height)
                                .map(|_| Line::styled("▌ ", bar_style))
                                .collect();
                            frame.render_widget(Paragraph::new(bar_lines), gutter);
                        }
                        inner
                    };

                    let card_sources =
                        draw_gutter(frame, card_sources, self.section == Section::Sources);
                    let card_scope = draw_gutter(frame, card_scope, self.section == Section::Scope);
                    let card_window =
                        draw_gutter(frame, card_window, self.section == Section::Window);
                    let card_harness =
                        draw_gutter(frame, card_harness, self.section == Section::Harness);
                    let cta_area = draw_gutter(frame, cta_area, false);

                    let active_style = Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD);

                    frame.render_widget(
                        Line::styled(
                            if self.sources.is_empty() {
                                "Ready to explore."
                            } else {
                                "Ready to scan."
                            },
                            bold,
                        ),
                        heading_area,
                    );

                    // 1. Sources card
                    let sources_focused = self.section == Section::Sources;
                    let selectable: Vec<Source> = self.selectable().collect();
                    let mut src_lines = Vec::new();
                    for (idx, source) in selectable.iter().enumerate() {
                        let checked = self.sources.contains(source);
                        let focused = sources_focused && idx == self.focus;
                        let cursor = if focused {
                            Span::styled("› ", active_style)
                        } else {
                            Span::raw("  ")
                        };
                        let mark = if checked { "[✓] " } else { "[ ] " };
                        src_lines.push(Line::from(vec![
                            cursor,
                            Span::styled(
                                mark,
                                Style::default().fg(if checked {
                                    palette.success
                                } else {
                                    palette.muted
                                }),
                            ),
                            Span::styled(
                                source.identity().1,
                                if focused { active_style } else { bold },
                            ),
                        ]));
                    }
                    let missing: Vec<&str> = Source::ALL
                        .into_iter()
                        .filter(|s| !selectable.contains(s))
                        .map(|s| s.identity().1)
                        .collect();
                    if !missing.is_empty() {
                        src_lines.push(Line::styled(format!("  [–] {}", missing.join(" · ")), dim));
                    }
                    let src_title = if sources_focused {
                        "Sources · ←→ pick · Space toggle"
                    } else {
                        "Sources"
                    };
                    frame.render_widget(
                        Paragraph::new(src_lines).wrap(Wrap { trim: true }).block(
                            card(src_title, sources_focused)
                                .padding(Padding::new(0, GUTTER_X, 0, 0)),
                        ),
                        card_sources,
                    );

                    // 1. Scope card (first: All projects | This directory | Select directory...)
                    let scope_focused = self.section == Section::Scope;
                    let radio_line = |active: bool, label: String| {
                        Line::from(vec![
                            Span::styled(
                                if active { "(●) " } else { "( ) " },
                                Style::default().fg(if active {
                                    palette.success
                                } else {
                                    palette.muted
                                }),
                            ),
                            Span::styled(label, if active { bold } else { Style::default() }),
                        ])
                    };
                    let custom_label = if self.scope_choice == 2
                        && self.scope != Scope::User
                        && self.scope != self.project
                    {
                        format!("Select directory ({project_name})")
                    } else {
                        "Select directory…".to_owned()
                    };
                    let scope_title = if scope_focused {
                        "Scope · ←→ pick · Enter browse"
                    } else {
                        "Scope"
                    };
                    frame.render_widget(
                        Paragraph::new(vec![
                            radio_line(self.scope_choice == 0, "All projects".to_owned()),
                            radio_line(
                                self.scope_choice == 1,
                                format!("This directory ({project_name})"),
                            ),
                            radio_line(self.scope_choice == 2, custom_label),
                        ])
                        .block(card(scope_title, scope_focused)),
                        card_scope,
                    );

                    // 3. Window card
                    let win_focused = self.section == Section::Window;
                    frame.render_widget(
                        Paragraph::new(Line::from(vec![
                            Span::styled("[←]  ", active_style),
                            Span::styled(
                                (self.end - chrono::Duration::days(30))
                                    .format("%d %b")
                                    .to_string(),
                                bold,
                            ),
                            Span::styled(" ───▶ ", accent),
                            Span::styled(self.end.format("%d %b").to_string(), bold),
                            Span::styled("  [→]", active_style),
                            Span::styled("   30 days · UTC", dim),
                        ]))
                        .block(card("Window", win_focused)),
                        card_window,
                    );

                    // 4. Harness card (vertical list including omp and agy)
                    let harnesses = [
                        fix::Agent::Claude,
                        fix::Agent::Codex,
                        fix::Agent::Omp,
                        fix::Agent::Pi,
                        fix::Agent::Agy,
                    ];
                    let active_agent = self.profile.agent.unwrap_or(fix::Agent::Claude);
                    let harness_focused = self.section == Section::Harness;
                    let harness_lines: Vec<Line<'static>> = harnesses
                        .into_iter()
                        .map(|agent| radio_line(agent == active_agent, agent.label().to_owned()))
                        .collect();
                    frame.render_widget(
                        Paragraph::new(harness_lines).block(card("Harness", harness_focused)),
                        card_harness,
                    );

                    // 5. Compact primary CTA button (Column 1, sized to content)
                    let cta_text = if self.sources.is_empty() {
                        "Preview sample scan".to_owned()
                    } else {
                        format!("Scan with {}", active_agent.label())
                    };
                    let cta_w = (cta_text.chars().count() as u16 + 10).min(cta_area.width);
                    let cta_area = Rect::new(cta_area.x, cta_area.y, cta_w, cta_area.height);
                    let scan_focused = self.section == Section::Scan;
                    let cta_box = if scan_focused {
                        Block::new()
                            .borders(ratatui::widgets::Borders::ALL)
                            .border_type(BorderType::Rounded)
                            .border_style(Style::default().fg(palette.accent))
                            .style(Style::default().bg(palette.surface_bg()))
                            .padding(COMPACT_PADDING)
                    } else {
                        Block::new()
                            .borders(ratatui::widgets::Borders::ALL)
                            .border_type(BorderType::Rounded)
                            .border_style(Style::default().fg(palette.border))
                            .padding(COMPACT_PADDING)
                    };
                    let inner = cta_box.inner(cta_area);
                    frame.render_widget(cta_box, cta_area);
                    let cta_line = Line::from(vec![
                        Span::styled(cta_text, if scan_focused { bold } else { dim }),
                        Span::styled("  ⏎", if scan_focused { accent } else { dim }),
                    ]);
                    frame.render_widget(Paragraph::new(cta_line), inner);
                    self.targets.push((cta_area, Target::Activate));
                    if let Some(picker) = &self.scope_picker {
                        picker.draw(frame, frame.area(), palette, &self.home);
                    }

                    // Column 2: quiet secondary context
                    let [info_card, _] =
                        Layout::vertical([Constraint::Length(13), Constraint::Min(0)])
                            .areas(right_col);
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::raw(""),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("Finds retry loops, tool failures, and friction"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("Drafts targeted rules, instructions, and skills"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("Lets you review and apply diffs in your repo"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("Optional session protection and hook guardrails"),
                            ]),
                            Line::raw(""),
                            Line::styled("Log folders checked:", dim),
                            Line::styled("  ~/.claude/projects", dim),
                            Line::styled("  ~/.codex/sessions", dim),
                            Line::styled("  ~/.omp/sessions", dim),
                            Line::styled("  ~/.pi/sessions", dim),
                        ])
                        .block(card("What Gentrail does", false)),
                        info_card,
                    );

                    // Universal 4-key footer
                    let [foot_left, foot_right] =
                        Layout::horizontal([Constraint::Min(0), Constraint::Length(22)])
                            .areas(footer);
                    frame.render_widget(
                        Line::from(vec![
                            Span::styled("↑↓", bold),
                            Span::styled(" section   ", dim),
                            Span::styled("←→ / space", bold),
                            Span::styled(" change   ", dim),
                            Span::styled("⏎", bold),
                            Span::styled(" scan   ", dim),
                            Span::styled("esc", bold),
                            Span::styled(" back", dim),
                        ]),
                        foot_left,
                    );
                    frame.render_widget(
                        Paragraph::new(Line::from(vec![
                            Span::styled("● ", Style::default().fg(palette.success)),
                            Span::styled("local", dim),
                        ]))
                        .alignment(Alignment::Right),
                        foot_right,
                    );
                    return;
                }
                let (title, message) = if self.sources.is_empty() {
                    (
                        "SAMPLE ONLY",
                        "The sample doesn’t read or save session history. If an agent is missing, check where it stores sessions.",
                    )
                } else if self.local() {
                    (
                        "WHAT GETS READ",
                        "Logs in the selected folders, to check dates and project. Those logs can hold other projects too.",
                    )
                } else {
                    (
                        "SAVED SERVICES",
                        "Review the destinations below the source list. Press l to skip them for this scan without changing Settings.",
                    )
                };
                let analysis_label = match (self.local_only, self.profile.agent) {
                    (false, Some(agent)) => format!("● {}", agent.label()),
                    _ => "● Local only (default)".into(),
                };
                let analysis_note = match (self.local_only, self.profile.agent) {
                    (false, Some(agent)) => format!(
                        "Sends aggregates to {} provider. Press a to change.",
                        agent.label()
                    ),
                    _ => "No AI provider involved. Press a to pick an agent harness.".into(),
                };
                if body.width >= 96 && body.height >= 14 {
                    let [left, _, right] = Layout::horizontal([
                        Constraint::Min(54),
                        Constraint::Length(3),
                        Constraint::Length(42),
                    ])
                    .areas(body);
                    let [_, top_card, _, bottom_card, _] = Layout::vertical([
                        Constraint::Length(1),
                        Constraint::Length(6),
                        Constraint::Length(1),
                        Constraint::Length(10),
                        Constraint::Min(0),
                    ])
                    .areas(right);
                    let card_block = |heading: &str| {
                        Block::new()
                            .title(Line::styled(format!(" {heading} "), dim))
                            .borders(ratatui::widgets::Borders::ALL)
                            .border_type(BorderType::Rounded)
                            .border_style(Style::default().fg(palette.border))
                            .padding(COMPACT_PADDING)
                    };
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::styled(
                                analysis_label,
                                Style::default()
                                    .fg(palette.accent)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Line::styled(analysis_note, dim),
                        ])
                        .wrap(Wrap { trim: true })
                        .block(card_block("ANALYSIS")),
                        top_card,
                    );
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::styled(message, dim),
                            Line::raw(""),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("saves summaries only"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("no hooks installed"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("esc cancels between files"),
                            ]),
                        ])
                        .wrap(Wrap { trim: true })
                        .block(card_block(title)),
                        bottom_card,
                    );
                    body = left;
                } else {
                    body = contextual_panel(
                        frame,
                        body,
                        palette,
                        vec![
                            Line::styled(title, dim),
                            Line::raw(""),
                            Line::raw(message),
                            Line::raw(""),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("saves summaries only"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("no hooks installed"),
                            ]),
                            Line::from(vec![
                                Span::styled("✓ ", Style::default().fg(palette.success)),
                                Span::raw("esc cancels between files"),
                            ]),
                        ],
                    );
                }
                if self.first {
                    lines.push(Line::raw(""));
                    lines.push(Line::styled(QUESTIONS[self.goal].1, bold));
                    lines.push(Line::raw(""));
                }
                let scope_raw = self.scope_label();
                let scope_short = std::path::Path::new(&scope_raw)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| format!("This project · {name}"))
                    .unwrap_or(scope_raw);
                lines.push(Line::from(vec![
                    Span::styled("SCOPE   ", dim),
                    Span::styled(
                        format!("● {scope_short}"),
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("   s switch", dim),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("WINDOW  ", dim),
                    Span::raw(format!(
                        "{} → {} UTC",
                        (self.end - chrono::Duration::days(30)).format("%F"),
                        self.end.format("%F")
                    )),
                    Span::styled("   ←→ shift 1 day", dim),
                ]));
                lines.push(Line::raw(""));
                lines.push(Line::styled("SOURCES", dim));
                for (i, source) in self.selectable().enumerate() {
                    targets.push((lines.len(), Target::Source(i)));
                    if self.focus == i {
                        focus = lines.len();
                    }
                    lines.push(palette.list_line(
                        i == self.focus,
                        Some(ListMark::Checkbox(self.sources.contains(&source))),
                        source.identity().1,
                    ));
                }
                if self.available.contains(&Source::Agy) && self.scope != Scope::User {
                    lines.push(Line::styled(
                        "Antigravity needs All projects. Press s to switch scope.",
                        dim,
                    ));
                }
                let missing = Source::ALL
                    .into_iter()
                    .filter(|source| !self.available.contains(source))
                    .map(|s| s.identity().1)
                    .collect::<Vec<_>>();
                if !missing.is_empty() {
                    lines.push(Line::styled(
                        format!("No accessible history: {}", missing.join(", ")),
                        dim,
                    ));
                }
                if body.height >= 13 {
                    lines.push(Line::raw(""));
                }
                let mut consent = Vec::new();
                if self.sources.is_empty() {
                    consent.push(Line::styled(
                        if self.selectable().next().is_some() {
                            "No sources selected. Press Space to include a folder."
                        } else {
                            "No session folders in this scope. Try the sample instead."
                        },
                        dim,
                    ));
                    consent.push(palette.action_line(true, "Enter  View sample only"));
                } else {
                    let harness_label = match (self.local_only, self.profile.agent) {
                        (false, Some(agent)) => {
                            format!(
                                "{} (sends aggregates to {} provider)",
                                agent.label(),
                                agent.label()
                            )
                        }
                        _ => "Local only (press a to pick an agent harness or custom setup)".into(),
                    };
                    consent.push(Line::from(vec![
                        Span::styled("a ", accent),
                        Span::styled("Harness: ", bold),
                        Span::styled(harness_label, if self.local() { dim } else { accent }),
                    ]));
                    if !self.local()
                        && let Some(origin) = self.profile.presidio.scan_origin()
                    {
                        consent.push(Line::styled(
                            format!("Full checked outputs → {origin}"),
                            accent,
                        ));
                    }
                    if self.services() && !self.first {
                        consent.push(Line::raw("l  Toggle local only / saved services"));
                    }
                    consent.push(palette.action_line(
                        true,
                        if self.local() {
                            "Enter  Scan locally"
                        } else if let Some(agent) = self.profile.agent {
                            match agent {
                                fix::Agent::Claude => "Enter  Scan with Claude Code",
                                fix::Agent::Codex => "Enter  Scan with Codex",
                                fix::Agent::Omp => "Enter  Scan with omp",
                                fix::Agent::Pi => "Enter  Scan with pi",
                                fix::Agent::Agy => "Enter  Scan with Antigravity",
                            }
                        } else {
                            "Enter  Scan with saved services"
                        },
                    ));
                }
                let height = wrapped_height(&consent, body.width);
                let used = wrapped_height(&lines, body.width);
                let toggle = self.services() && !self.first && !self.sources.is_empty();
                if used + height <= body.height {
                    lines.extend(consent);
                    targets.push((lines.len() - 1, Target::Activate));
                    if toggle {
                        targets.push((lines.len() - 2, Target::ToggleServices));
                    }
                } else {
                    let [choices, actions] =
                        Layout::vertical([Constraint::Min(1), Constraint::Length(height)])
                            .areas(body);
                    let mut y = actions.bottom();
                    for (line, target) in consent
                        .iter()
                        .rev()
                        .zip([Target::Activate, Target::ToggleServices])
                        .take(1 + usize::from(toggle))
                    {
                        if y <= actions.y {
                            break;
                        }
                        y -= 1;
                        let width = line.width().min(actions.width as usize) as u16;
                        self.targets
                            .push((Rect::new(actions.x, y, width, 1), target));
                    }
                    frame.render_widget(
                        Paragraph::new(consent)
                            .wrap(Wrap { trim: false })
                            .scroll((height.saturating_sub(actions.height), 0)),
                        actions,
                    );
                    body = choices;
                }
                if self.selectable().next().is_some() {
                    "↑↓ Move  Space Toggle  s Scope  ←→ Dates  t Sample  ? Info  Esc Back"
                } else {
                    "Enter Sample  s Scope  ? Info  Esc Back"
                }
            }
        };
        let focus_height = wrapped_height(&lines[..=focus], body.width);
        let paragraph = Paragraph::new(lines.clone()).wrap(Wrap { trim: false });
        let max = paragraph
            .line_count(body.width)
            .saturating_sub(body.height as usize) as u16;
        self.scroll = if self.page == Page::Details {
            self.scroll.min(max)
        } else {
            focus_height.saturating_sub(body.height).min(max)
        };
        for (index, target) in targets {
            let offset = wrapped_height(&lines[..index], body.width);
            if let Some(y) = offset.checked_sub(self.scroll)
                && y < body.height
            {
                let width = lines[index].width().min(body.width as usize) as u16;
                self.targets
                    .push((Rect::new(body.x, body.y + y, width, 1), target));
            }
        }
        frame.render_widget(paragraph.scroll((self.scroll, 0)), body);
        frame.render_widget(Paragraph::new(keys).style(dim), footer);
    }
}
