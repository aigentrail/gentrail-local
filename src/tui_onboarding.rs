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

const QUESTIONS: [(Goal, &str); 4] = [
    (Goal::Reliability, "Where are my agents wasting time?"),
    (Goal::Corrections, "Why do I keep correcting my agents?"),
    (Goal::Automation, "What could I automate?"),
    (Goal::Safety, "Are my agents handling sensitive data?"),
];

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Goal,
    Access,
    Sample,
    Details,
}

pub(super) struct Setup {
    page: Page,
    first: bool,
    profile: Profile,
    goal: usize,
    project: Scope,
    scope: Scope,
    end: DateTime<Utc>,
    latest: DateTime<Utc>,
    available: Vec<Source>,
    sources: Vec<Source>,
    focus: usize,
    local_only: bool,
    scroll: u16,
}

pub(super) enum Outcome {
    Stay,
    Exit,
    Back,
    Scan(Scope, DateTime<Utc>, scan::Selection),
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
            .position(|(g, _)| profile.goals.contains(g))
            .unwrap_or_default();
        Ok(Self {
            page: if first { Page::Goal } else { Page::Access },
            first,
            profile,
            goal,
            project,
            scope: config.scope.clone(),
            end,
            latest: end,
            available,
            sources,
            focus: 0,
            local_only: first,
            scroll: 0,
        })
    }
    fn services(&self) -> bool {
        self.profile.agent.is_some() || self.profile.presidio.scans
    }
    fn local(&self) -> bool {
        self.local_only || !self.services()
    }
    pub fn event(&mut self, event: &Event, home: &std::path::Path) -> Result<Outcome, String> {
        let Event::Key(key) = event else {
            return Ok(Outcome::Stay);
        };
        if key.kind != KeyEventKind::Press {
            return Ok(Outcome::Stay);
        }
        use KeyCode::*;
        match (self.page, key.code) {
            (_, Char('q')) | (Page::Goal, Esc) => return Ok(Outcome::Exit),
            (Page::Sample | Page::Details, Esc | Enter) => self.page = Page::Access,
            (Page::Details, Down | PageDown) => self.scroll = self.scroll.saturating_add(1),
            (Page::Details, Up | PageUp) => self.scroll = self.scroll.saturating_sub(1),
            (Page::Goal, Down | Tab) => self.goal = (self.goal + 1) % QUESTIONS.len(),
            (Page::Goal, Up | BackTab) => {
                self.goal = (self.goal + QUESTIONS.len() - 1) % QUESTIONS.len()
            }
            (Page::Goal, Enter) => self.page = Page::Access,
            (Page::Access, Esc) if self.first => self.page = Page::Goal,
            (Page::Access, Esc) => return Ok(Outcome::Back),
            (Page::Access, Up | BackTab) => {
                self.focus = (self.focus + Source::ALL.len() - 1) % Source::ALL.len()
            }
            (Page::Access, Down | Tab) => self.focus = (self.focus + 1) % Source::ALL.len(),
            (Page::Access, Char('?')) => {
                self.scroll = 0;
                self.page = Page::Details;
            }
            (Page::Access, Char('t')) => self.page = Page::Sample,
            (Page::Access, Char('l')) if !self.first => self.local_only = !self.local_only,
            (Page::Access, Char('s')) => {
                self.scope = if self.scope == Scope::User {
                    self.project.clone()
                } else {
                    Scope::User
                };
                self.sources.retain(|s| *s != Source::Agy);
            }
            (Page::Access, Left | Right) => {
                let days = if key.code == Left { -1 } else { 1 };
                if let Some(end) = self.end.checked_add_signed(chrono::Duration::days(days))
                    && scan::window_end(Some(end)).is_ok()
                {
                    self.end = end.min(self.latest);
                }
            }
            (Page::Access, Char(' ')) => {
                let source = Source::ALL[self.focus];
                if self.sources.contains(&source) {
                    self.sources.retain(|&s| s != source);
                } else if self.available.contains(&source)
                    && (source != Source::Agy || self.scope == Scope::User)
                {
                    self.sources.push(source);
                }
            }
            (Page::Access, Enter) if self.sources.is_empty() => self.page = Page::Sample,
            (Page::Access, Enter) => {
                if self.first {
                    self.profile.goals = vec![QUESTIONS[self.goal].0];
                    self.profile.presidio = crate::presidio::Settings::read(home)?;
                    self.profile.save(home)?;
                }
                return Ok(Outcome::Scan(
                    self.scope.clone(),
                    self.end,
                    scan::Selection {
                        sources: self.sources.clone(),
                        reviewer: self.profile.agent.filter(|_| !self.local()),
                        presidio_origin: self
                            .profile
                            .presidio
                            .scan_origin()
                            .filter(|_| !self.local())
                            .map(str::to_owned),
                        cancelled: Default::default(),
                    },
                ));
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
        let mut body = body;
        let keys = match self.page {
            Page::Goal => {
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
                for (i, (_, question)) in QUESTIONS.iter().enumerate() {
                    if i == self.goal {
                        focus = lines.len();
                    }
                    lines.push(palette.list_line(
                        i == self.goal,
                        Some(ListMark::Radio(i == self.goal)),
                        *question,
                    ));
                }
                lines.push(Line::styled(
                    "We check all four. Your choice sets the order.",
                    dim,
                ));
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
                if self.first {
                    lines.push(Line::styled(
                        format!("2 of 2   {}", QUESTIONS[self.goal].1),
                        bold,
                    ));
                }
                lines.push(Line::styled(format!("Scope: {}", self.scope_label()), bold));
                lines.push(Line::raw(format!(
                    "{} → {} UTC (end exclusive)",
                    (self.end - chrono::Duration::days(30)).format("%F %R:%S"),
                    self.end.format("%F %R:%S")
                )));
                lines.push(Line::raw(
                    "Read conversations and tool activity to filter by scope and date.",
                ));
                for (i, s) in Source::ALL.into_iter().enumerate() {
                    let note = if s == Source::Agy && self.scope != Scope::User {
                        " · All projects only (no project attribution)"
                    } else if !self.available.contains(&s) {
                        " · No accessible history folder"
                    } else {
                        ""
                    };
                    if self.focus == i {
                        focus = lines.len();
                    }
                    lines.push(palette.list_line(
                        i == self.focus,
                        Some(ListMark::Checkbox(self.sources.contains(&s))),
                        format!("{}{note}", s.identity().1),
                    ));
                }
                let mut consent = Vec::new();
                if self.sources.is_empty() {
                    consent.push(Line::styled(
                        "No sources selected. Space selects an accessible folder.",
                        dim,
                    ));
                    consent.push(palette.action_line(true, "Enter  View sample only"));
                } else {
                    if self.local() {
                        consent.push(Line::styled(
                            "Local only · Saves summaries. No uploads or agent changes.",
                            dim,
                        ));
                    } else {
                        if let Some(agent) = self.profile.agent {
                            consent.push(Line::styled(
                                format!("Aggregates → {} provider", agent.label()),
                                accent,
                            ));
                        }
                        if let Some(origin) = self.profile.presidio.scan_origin() {
                            consent.push(Line::styled(
                                format!("Full checked outputs → {origin}"),
                                accent,
                            ));
                        }
                    }
                    if self.services() && !self.first {
                        consent.push(Line::raw("l  Toggle local only / saved services"));
                    }
                    consent.push(palette.action_line(
                        true,
                        if self.local() {
                            "Enter  Scan locally"
                        } else {
                            "Enter  Scan with saved services"
                        },
                    ));
                }
                let height = consent.len() as u16;
                let used = Paragraph::new(lines.clone())
                    .wrap(Wrap { trim: false })
                    .line_count(body.width);
                if used + consent.len() <= body.height as usize {
                    lines.extend(consent);
                } else {
                    let [choices, actions] =
                        Layout::vertical([Constraint::Min(1), Constraint::Length(height)])
                            .areas(body);
                    frame.render_widget(Paragraph::new(consent), actions);
                    body = choices;
                }
                "↑↓ Move  Space Toggle  s Scope  ←→ Dates  t Sample  ? Info  Esc Back"
            }
        };
        let focus_height = Paragraph::new(lines[..=focus].to_vec())
            .wrap(Wrap { trim: false })
            .line_count(body.width);
        let lines = Paragraph::new(lines).wrap(Wrap { trim: false });
        let max = lines
            .line_count(body.width)
            .saturating_sub(body.height as usize) as u16;
        self.scroll = if self.page == Page::Details {
            self.scroll.min(max)
        } else {
            (focus_height as u16).saturating_sub(body.height).min(max)
        };
        frame.render_widget(lines.scroll((self.scroll, 0)), body);
        frame.render_widget(Paragraph::new(keys).style(dim), footer);
    }
}
