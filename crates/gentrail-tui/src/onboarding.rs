use super::navigation::widgets::{hit_test, printable, render_block, wrap_step};
use super::*;
use gentrail_core::report::Source;
use gentrail_core::{analysis::Goal, history::History, preferences};
use rusqlite::OptionalExtension;

const ERROR: &str = "Could not load or save local settings.";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Profile {
    pub work: Vec<preferences::Work>,
    pub goals: Vec<Goal>,
    pub agent: Option<fix::Agent>,
    pub presidio: gentrail_core::presidio::Settings,
    pub protection: gentrail_guard::protection::Mode,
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
            presidio: gentrail_core::presidio::Settings::load(db)?,
            protection: gentrail_guard::protection::Mode::Off,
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
            gentrail_guard::protection::save(home, self.protection, save_db)
        } else {
            save_db()
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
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
        let i = Self::ALL.iter().position(|&s| s == self).unwrap_or(0);
        Self::ALL[wrap_step(i, Self::ALL.len(), delta)]
    }
}

#[derive(Clone, Copy)]
enum Target {
    Scope,
    ScopeRow(usize),
    Source(usize),
    Harness(fix::Agent),
    Activate,
    ToggleServices,
}

pub(super) struct Setup {
    targets: Vec<(Rect, Target)>,
    page: Page,
    first: bool,
    profile: Profile,
    project: Scope,
    scope: Scope,
    end: DateTime<Utc>,
    latest: DateTime<Utc>,
    available: Vec<Source>,
    sources: Vec<Source>,
    focus: usize,
    section: Section,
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

fn default_harness(home: &std::path::Path) -> fix::Agent {
    let candidates = [
        (fix::Agent::Agy, Source::Agy),
        (fix::Agent::Claude, Source::Claude),
        (fix::Agent::Codex, Source::Codex),
        (fix::Agent::Omp, Source::Omp),
        (fix::Agent::Pi, Source::Pi),
    ];
    candidates
        .into_iter()
        .filter_map(|(agent, source)| latest_source_mtime(home, source).map(|t| (t, agent)))
        .reduce(|best, next| if next.0 > best.0 { next } else { best })
        .map_or(fix::Agent::Agy, |(_, agent)| agent)
}

fn latest_source_mtime(home: &std::path::Path, source: Source) -> Option<std::time::SystemTime> {
    let roots: &[&str] = match source {
        Source::Claude => &[".claude/projects"],
        Source::Codex => &[".codex/sessions"],
        Source::Pi => &[".pi/agent/sessions", ".config/pi/sessions"],
        Source::Omp => &[".omp/agent/sessions"],
        Source::Agy => &[
            ".gemini/antigravity-cli/brain",
            ".gemini/antigravity/conversations",
        ],
    };
    roots
        .iter()
        .filter_map(|rel| std::fs::read_dir(home.join(rel)).ok())
        .flat_map(|entries| entries.flatten().take(64))
        .filter_map(|entry| entry.metadata().ok()?.modified().ok())
        .max()
}

fn check_line(palette: &Palette, text: &'static str) -> Line<'static> {
    Line::from(vec![
        Span::styled("✓ ", Style::default().fg(palette.success)),
        Span::raw(text),
    ])
}

// One-line rows inside a bordered card, stopping at its bottom border.
fn card_rows(card: Rect, count: usize) -> impl Iterator<Item = (usize, Rect)> {
    (0..count)
        .map(move |index| {
            (
                index,
                Rect::new(card.x, card.y + 1 + index as u16, card.width, 1),
            )
        })
        .take_while(move |(_, row)| row.y < card.y + card.height.saturating_sub(1))
}

impl Setup {
    pub fn new(
        config: &Configuration,
        saved: Option<Profile>,
        previous: Option<&Analysis>,
    ) -> Result<Self, String> {
        let first = saved.is_none();
        let mut profile = saved.unwrap_or_default();
        if profile.agent.is_none() {
            profile.agent = Some(default_harness(&config.home));
        }
        let end = scan::window_end(config.end)?;
        let project = if config.scope == Scope::User {
            Scope::tui_default()?
        } else {
            config.scope.clone()
        };
        let available = scan::discover(&config.home);
        let sources: Vec<Source> = available
            .iter()
            .copied()
            .filter(|s| {
                (*s != Source::Agy || config.scope == Scope::User)
                    && previous.is_none_or(|a| {
                        a.coverage.by_source.is_empty() || a.coverage.by_source.contains_key(s)
                    })
            })
            .collect();
        let has_sources = !sources.is_empty();
        Ok(Self {
            targets: Vec::new(),
            page: Page::Access,
            first,
            profile,
            project,
            scope: config.scope.clone(),
            end,
            latest: end,
            available,
            sources,
            focus: 0,
            section: Section::Scope,
            scope_picker: has_sources
                .then(|| super::scope_picker::ScopePicker::open(&config.home, &config.scope)),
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
        let (code, modifiers) = match event {
            Event::Resize(..) => {
                self.targets.clear();
                return Ok(Outcome::Stay);
            }
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                match hit_test(&self.targets, *mouse) {
                    Some(Target::Scope) => {
                        self.section = Section::Scope;
                        (Enter, KeyModifiers::NONE)
                    }
                    Some(Target::ScopeRow(index)) => {
                        if let Some(scope) = self
                            .scope_picker
                            .as_ref()
                            .and_then(|p| p.select_index(home, index))
                        {
                            self.select_scope(scope);
                        }
                        self.targets.clear();
                        return Ok(Outcome::Stay);
                    }
                    Some(Target::Source(index)) => {
                        self.section = Section::Sources;
                        self.focus = index;
                        self.scope_picker = None;
                        (Char(' '), KeyModifiers::NONE)
                    }
                    Some(Target::Harness(agent)) => {
                        self.section = Section::Harness;
                        self.choose_agent(agent);
                        self.scope_picker = None;
                        self.targets.clear();
                        return Ok(Outcome::Stay);
                    }
                    Some(Target::Activate) => {
                        self.section = Section::Scan;
                        self.scope_picker = None;
                        (Enter, KeyModifiers::NONE)
                    }
                    Some(Target::ToggleServices) => (Char('l'), KeyModifiers::NONE),
                    None => return Ok(Outcome::Stay),
                }
            }
            Event::Key(key) if key.kind == KeyEventKind::Press => (key.code, key.modifiers),
            _ => return Ok(Outcome::Stay),
        };
        self.targets.clear();
        if let Some(picker) = &mut self.scope_picker {
            match code {
                Tab | BackTab => {
                    self.scope_picker = None;
                    self.section = self.section.step(if code == Tab { 1 } else { -1 });
                    return Ok(Outcome::Stay);
                }
                Esc if !picker.query_is_empty() => {
                    picker.clear_query();
                    return Ok(Outcome::Stay);
                }
                Esc => {
                    self.scope_picker = None;
                    return Ok(Outcome::Stay);
                }
                _ => {}
            }
            match picker.key(home, code, modifiers) {
                super::scope_picker::ScopeAction::Continue => {}
                super::scope_picker::ScopeAction::Cancel => self.scope_picker = None,
                super::scope_picker::ScopeAction::Select(scope) => {
                    self.select_scope(scope);
                    self.section = Section::Scan;
                }
            }
            return Ok(Outcome::Stay);
        }
        match (self.page, code) {
            (_, Char('q')) => return Ok(Outcome::Exit),
            (Page::Sample | Page::Details, Esc | Enter) => self.page = Page::Access,
            (Page::Details, Down | PageDown) => self.scroll = self.scroll.saturating_add(1),
            (Page::Details, Up | PageUp) => self.scroll = self.scroll.saturating_sub(1),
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
            (Page::Access, Char('t')) => self.page = Page::Sample,
            (Page::Access, Char('l')) if !self.first => self.local_only = !self.local_only,
            (Page::Access, Char('a')) => self.step_agent(1),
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
                        self.focus = wrap_step(self.focus, count, delta);
                    }
                    Section::Scope => {}
                    Section::Window => {
                        if let Some(end) = self
                            .end
                            .checked_add_signed(chrono::Duration::days(delta as i64))
                            && scan::window_end(Some(end)).is_ok()
                        {
                            self.end = end.min(self.latest);
                        }
                    }
                    Section::Harness => self.step_agent(delta),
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
                        self.scope_picker =
                            Some(super::scope_picker::ScopePicker::open(home, &self.scope));
                    }
                    Section::Harness => self.step_agent(1),
                    Section::Window | Section::Scan => {}
                }
            }
            (Page::Access, Enter) if self.sources.is_empty() => self.page = Page::Sample,
            (Page::Access, Enter) => {
                if self.first {
                    self.profile.goals = vec![Goal::Reliability];
                    self.profile.presidio = gentrail_core::presidio::Settings::read(home)?;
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

    fn select_scope(&mut self, scope: Scope) {
        self.scope = scope;
        self.sources
            .retain(|s| *s != Source::Agy || self.scope == Scope::User);
        self.focus = 0;
        self.scope_picker = None;
    }

    fn choose_agent(&mut self, agent: fix::Agent) {
        self.profile.agent = Some(agent);
        self.local_only = false;
    }

    fn step_agent(&mut self, delta: isize) {
        let current = self.profile.agent.unwrap_or(fix::Agent::Claude);
        self.choose_agent(current.step(delta));
    }

    fn scope_label(&self) -> String {
        match &self.scope {
            Scope::User => "All projects".into(),
            Scope::Repo(p) | Scope::Dir(p) => printable(&p.display().to_string()),
        }
    }

    // The folder name of the scope, or the whole label when it has none.
    fn scope_name(&self) -> String {
        let label = self.scope_label();
        std::path::Path::new(&label)
            .file_name()
            .and_then(|n| n.to_str())
            .map_or_else(|| label.clone(), str::to_owned)
    }

    pub(super) fn project_label(&self) -> String {
        format!("project {}", self.scope_name())
    }

    pub(super) fn footer_items(&self) -> &'static [(&'static str, &'static str)] {
        match self.page {
            Page::Access => &[
                ("↑↓", "section"),
                ("←→ / space", "change"),
                ("⏎", "scan"),
                ("esc", "exit"),
            ],
            Page::Sample => &[("⏎ / esc", "back")],
            Page::Details => &[("↑↓", "scroll"), ("esc", "back")],
        }
    }

    pub(super) fn draw(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        shell_body: super::ShellBody,
    ) {
        let body = shell_body.rect();
        let bold = palette.bold();
        let dim = palette.muted();
        let accent = palette.accent();
        let mut lines = Vec::new();
        let mut focus = 0usize;
        self.targets.clear();
        let mut targets = Vec::new();
        let mut body = body;
        match self.page {
            Page::Sample => {
                lines.extend([
                    Line::styled("Sample only · No personal history read", bold),
                    Line::raw("3 identical requests failed in a row: 1 retry loop."),
                    Line::raw(""),
                    Line::styled("What to try", accent),
                    Line::raw("After three identical failures, stop and inspect the error."),
                    Line::raw("A repeated failure alone doesn’t tell us the cause."),
                ]);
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
            }
            Page::Access => {
                if body.width >= 80 && body.height >= 16 {
                    let [heading_area, columns_area] =
                        Layout::vertical([Constraint::Length(2), Constraint::Min(14)]).areas(body);
                    let [left_col, _, right_col] = Layout::horizontal([
                        Constraint::Percentage(56),
                        Constraint::Length(4),
                        Constraint::Fill(1),
                    ])
                    .areas(columns_area);

                    let selectable: Vec<Source> = self.selectable().collect();
                    let sources_h = (selectable.len().max(1) as u16) + 2;
                    let max_scope_h = left_col
                        .height
                        .saturating_sub(sources_h + 3 + 7 + 3 + 4)
                        .clamp(3, 10);
                    let scope_h = if self.scope_picker.is_some() {
                        max_scope_h
                    } else {
                        3
                    };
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
                        Constraint::Length(scope_h),
                        Constraint::Length(1),
                        Constraint::Length(sources_h),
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
                        super::focus_card(palette, title, focused, COMPACT_PADDING)
                    };

                    let active_style = palette.accent_bold();

                    frame.render_widget(
                        Line::styled(
                            if self.sources.is_empty() {
                                "Welcome to Gentrail. No local logs detected yet — preview a sample scan."
                            } else {
                                "Welcome to Gentrail. Pick your scope and detected logs to run a local, read-only scan."
                            },
                            bold,
                        ),
                        heading_area,
                    );

                    // 1. Sources card
                    let sources_focused = self.section == Section::Sources;
                    let mut src_lines = Vec::new();
                    for (idx, source) in selectable.iter().enumerate() {
                        let checked = self.sources.contains(source);
                        let focused = sources_focused && idx == self.focus;
                        let cursor = if focused {
                            Span::styled("› ", active_style)
                        } else {
                            Span::raw("  ")
                        };
                        let mark = if checked { "[x] " } else { "[ ] " };
                        src_lines.push(Line::from(vec![
                            cursor,
                            Span::styled(mark, palette.toggle_style(checked)),
                            Span::styled(
                                source.identity().1,
                                if focused { active_style } else { bold },
                            ),
                        ]));
                    }
                    if selectable.is_empty() {
                        src_lines.push(Line::styled("  No local agent logs detected.", dim));
                    }
                    frame.render_widget(
                        Paragraph::new(src_lines).block(card("Sources", sources_focused)),
                        card_sources,
                    );
                    for (idx, row) in card_rows(card_sources, selectable.len()) {
                        self.targets.push((row, Target::Source(idx)));
                    }

                    // 1. Scope card (inline frecency/fuzzy search when active)
                    let scope_focused = self.section == Section::Scope;
                    let radio_line = |active: bool, label: String| {
                        Line::from(vec![
                            Span::styled(
                                if active { "(●) " } else { "( ) " },
                                palette.toggle_style(active),
                            ),
                            Span::styled(label, if active { bold } else { Style::default() }),
                        ])
                    };
                    if let Some(picker) = &self.scope_picker
                        && card_scope.height >= 5
                    {
                        let inner = render_block(frame, card("Scope", true), card_scope);
                        for (rect, idx) in picker.draw_inline(frame, inner, palette, &self.home) {
                            self.targets.push((rect, Target::ScopeRow(idx)));
                        }
                    } else {
                        frame.render_widget(
                            Paragraph::new(Line::from(vec![
                                Span::styled("● ", Style::default().fg(palette.success)),
                                Span::styled(self.scope_name(), bold),
                            ]))
                            .block(card("Scope", scope_focused)),
                            card_scope,
                        );
                        self.targets.push((card_scope, Target::Scope));
                    }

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

                    // 4. Harness card (uses canonical fix::Agent::ALL)
                    let harnesses = fix::Agent::ALL;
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
                    for (agent, (_, row)) in harnesses
                        .into_iter()
                        .zip(card_rows(card_harness, harnesses.len()))
                    {
                        self.targets.push((row, Target::Harness(agent)));
                    }

                    // 5. Compact primary CTA button (shared ActionButton)
                    let cta_text = if self.sources.is_empty() {
                        "Preview sample scan".to_owned()
                    } else {
                        format!("Scan with {}", active_agent.label())
                    };
                    let scan_focused = self.section == Section::Scan;
                    let cta_rect = super::draw_action_button(
                        frame,
                        cta_area,
                        palette,
                        &cta_text,
                        scan_focused,
                    );
                    self.targets.push((cta_rect, Target::Activate));

                    // Column 2: quiet secondary context
                    let [info_card, _] =
                        Layout::vertical([Constraint::Length(13), Constraint::Min(0)])
                            .areas(right_col);
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::raw(""),
                            check_line(palette, "Finds retry loops, tool failures, and friction"),
                            check_line(palette, "Drafts targeted rules, instructions, and skills"),
                            check_line(palette, "Lets you review and apply diffs in your repo"),
                            check_line(palette, "Optional session protection and hook guardrails"),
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
                let safeguards = [
                    check_line(palette, "saves summaries only"),
                    check_line(palette, "no hooks installed"),
                    check_line(palette, "cancellable between files"),
                ];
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
                    let card_block =
                        |heading: &str| super::focus_card(palette, heading, false, COMPACT_PADDING);
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::styled(analysis_label, palette.accent_bold()),
                            Line::styled(analysis_note, dim),
                        ])
                        .wrap(Wrap { trim: true })
                        .block(card_block("ANALYSIS")),
                        top_card,
                    );
                    frame.render_widget(
                        Paragraph::new(
                            [Line::styled(message, dim), Line::raw("")]
                                .into_iter()
                                .chain(safeguards)
                                .collect::<Vec<_>>(),
                        )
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
                        [
                            Line::styled(title, dim),
                            Line::raw(""),
                            Line::raw(message),
                            Line::raw(""),
                        ]
                        .into_iter()
                        .chain(safeguards)
                        .collect(),
                    );
                }
                if self.first {
                    lines.push(Line::raw(""));
                    lines.push(Line::styled("Where are my agents wasting time?", bold));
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
                    Span::styled(format!("● {scope_short}"), palette.accent_bold()),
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
                    let action_label = if self.local() {
                        "Enter  Scan locally".to_owned()
                    } else if let Some(agent) = self.profile.agent {
                        format!("Enter  Scan with {}", agent.label())
                    } else {
                        "Enter  Scan with saved services".to_owned()
                    };
                    consent.push(palette.action_line(true, &action_label));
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
            }
        }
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
    }
}
