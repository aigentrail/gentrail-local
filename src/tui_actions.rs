#[cfg(all(test, unix))]
#[path = "tui_actions_tests.rs"]
mod tests;

use super::*;
use crate::{hooks, pii, protection::Mode as ProtectionMode, update};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Page {
    Activity,
    Hooks,
    Pii,
    Connect,
    Agent,
}

#[derive(Clone, Copy)]
enum Command {
    Refresh,
    Verify,
    Manage,
    Modes,
    ReplayRules,
    CustomReplay,
    Doctor,
    DoctorOnline,
    SaasAgent,
    SaasLogin,
    SaasDisconnect,
    HistoryWindow,
    ToolArgs,
    HistoryImport,
    Feedback,
    ChooseRepairAgent,
    Repair(hooks::Agent),
    ChangeMode(hooks::Agent, ProtectionMode),
    Scope,
    ChooseAgent,
    Send(fix::Agent),
    Mode,
    Install,
    Remove,
    Edit,
    Detect,
    Redact,
    Preview,
    Update,
    InstallUpdate,
    Confirm,
    Cancel,
    Back,
}

enum Confirmation {
    Modes(Vec<(hooks::Agent, ProtectionMode)>),
    ChooseRepairAgent,
    Repair(hooks::Agent),
    ChangeMode(hooks::Agent, ProtectionMode),
    Install(Mode),
    Send(fix::Handoff),
    Review(fix::Handoff),
    Remove,
    Update,
    Doctor,
    SaasLogin,
    SaasDisconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HistoryWindow {
    Last30Days,
    AllHistory,
    DryRun30Days,
    DryRunAll,
}

impl HistoryWindow {
    fn next(self) -> Self {
        match self {
            Self::Last30Days => Self::AllHistory,
            Self::AllHistory => Self::DryRun30Days,
            Self::DryRun30Days => Self::DryRunAll,
            Self::DryRunAll => Self::Last30Days,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::Last30Days => Self::DryRunAll,
            Self::AllHistory => Self::Last30Days,
            Self::DryRun30Days => Self::AllHistory,
            Self::DryRunAll => Self::DryRun30Days,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Last30Days => "Last 30 days",
            Self::AllHistory => "All history",
            Self::DryRun30Days => "Dry run (30 days)",
            Self::DryRunAll => "Dry run (all)",
        }
    }

    fn dry_run(self) -> bool {
        matches!(self, Self::DryRun30Days | Self::DryRunAll)
    }

    fn window_days(self) -> Option<u32> {
        match self {
            Self::Last30Days | Self::DryRun30Days => Some(30),
            Self::AllHistory | Self::DryRunAll => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolArgsMode {
    FilteredAndRedacted,
    MetadataOnly,
}

impl ToolArgsMode {
    fn toggle(self) -> Self {
        match self {
            Self::FilteredAndRedacted => Self::MetadataOnly,
            Self::MetadataOnly => Self::FilteredAndRedacted,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::FilteredAndRedacted => "Filtered & redacted",
            Self::MetadataOnly => "Metadata only",
        }
    }
}

const CEL_INPUT_BYTES_MAX: usize = 4096;
const SAAS_DEFAULT_ORIGIN: &str = "https://app.gentrail.ai";

fn saas_login_origin() -> String {
    std::env::var("GENTRAIL_SAAS_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| SAAS_DEFAULT_ORIGIN.to_owned())
}

pub(super) enum ScreenAction {
    Quit,
    Continue,
    ChooseAgent,
    Back,
    Launch(fix::Handoff),
    Review(fix::Handoff),
}

pub(super) enum Implementation {
    Single(usize),
    Batch {
        indices: Vec<usize>,
        missing: Vec<usize>,
    },
}

enum TaskEvent {
    Progress(String),
    Done(Result<String, String>),
}

enum TaskState {
    Idle,
    Loading(Receiver<TaskEvent>),
}

pub(super) struct Screen {
    page: Page,
    activity: Option<Result<crate::guard::WeeklyActivity, String>>,
    selected: usize,
    height: u16,
    scroll: u16,
    mode: Mode,
    scope: Scope,
    hook_status: Result<Vec<hooks::Status>, String>,
    input: String,
    cel_input: String,
    editing: bool,
    confirmation: Option<Confirmation>,
    task: TaskState,
    presidio: Result<Option<crate::presidio::Client>, String>,
    output: String,
    targets: Vec<(Rect, usize, Command)>,
    agents: Vec<fix::InstalledAgent>,
    saas_agent: crate::saas::ImportAgent,
    history_window: HistoryWindow,
    tool_args: ToolArgsMode,
    review: Option<String>,
    pub(super) implementation: Option<Implementation>,
}

fn select_default_saas_agent(
    home: &std::path::Path,
    installed: &[fix::InstalledAgent],
    use_agent_dirs: bool,
) -> crate::saas::ImportAgent {
    let local_counts = if use_agent_dirs {
        crate::saas::discover_local_session_counts(home, None)
    } else {
        Vec::new()
    };
    for agent in fix::Agent::ALL {
        if let Ok(Some(_)) = crate::saas::Connection::load(home, agent)
            && local_counts.iter().any(|(a, _)| *a == agent)
        {
            return crate::saas::ImportAgent::One(agent);
        }
    }
    for agent in fix::Agent::ALL {
        if let Ok(Some(_)) = crate::saas::Connection::load(home, agent) {
            return crate::saas::ImportAgent::One(agent);
        }
    }
    if let Some((agent, _)) = local_counts.first() {
        return crate::saas::ImportAgent::One(*agent);
    }
    crate::saas::ImportAgent::One(
        installed
            .first()
            .map(|entry| entry.agent)
            .unwrap_or(fix::Agent::Claude),
    )
}

fn sanitize_tui_error(message: &str) -> String {
    message.replace("; ", ". ").replace(';', ",")
}

fn saas_status_lines(palette: &Palette, home: &std::path::Path) -> Vec<Line<'static>> {
    let muted = Style::default().fg(palette.muted);
    let mut connected = Vec::new();
    let mut org_rules = Vec::new();
    for agent in fix::Agent::ALL {
        if let Ok(Some(_)) = crate::saas::Connection::load(home, agent) {
            connected.push(agent.name());
        }
        if let Ok(Some(bundle)) = crate::saas::PolicyBundle::load(home, agent) {
            for rule in bundle.rules.into_iter().filter(|r| r.enabled) {
                if !org_rules.iter().any(|(id, _, _, _)| id == &rule.id) {
                    org_rules.push((rule.id, rule.tier, rule.action, rule.name));
                }
            }
        }
    }
    let mut out = vec![Line::default()];
    if connected.is_empty() {
        out.push(Line::from(vec![
            Span::styled("SaaS: ", muted),
            Span::styled("Local only (offline)", muted),
        ]));
    } else {
        out.push(Line::from(vec![
            Span::styled("SaaS: ", muted),
            Span::styled(
                format!("Connected ({})", connected.join(", ")),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · enable runtime guards below to enforce org rules", muted),
        ]));
    }
    if !org_rules.is_empty() {
        out.push(Line::default());
        out.push(Line::styled(
            "Org policy bundle (read-only)",
            section_style(palette),
        ));
        for (_, tier, action, name) in org_rules.into_iter().take(4) {
            let tier_label = match tier {
                crate::saas::PolicyTier::OrgMandatory => "ORG ",
                crate::saas::PolicyTier::TeamDefault => "TEAM",
            };
            let action_label = match action {
                crate::saas::PolicyAction::Block => ("BLOCK", palette.danger),
                crate::saas::PolicyAction::Ask => ("ASK  ", palette.warning),
                crate::saas::PolicyAction::Warn => ("WARN ", palette.warning),
                crate::saas::PolicyAction::Log => ("LOG  ", palette.muted),
                crate::saas::PolicyAction::Allow => ("ALLOW", palette.success),
            };
            out.push(Line::from(vec![
                Span::styled(
                    format!("{tier_label}  "),
                    Style::default().fg(palette.accent),
                ),
                Span::styled(
                    format!("{}  ", action_label.0),
                    Style::default()
                        .fg(action_label.1)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(name, Style::default().fg(palette.text)),
            ]));
        }
    }
    out
}

fn draw_activity_dashboard(
    week: &crate::guard::WeeklyActivity,
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    output: &str,
) {
    use crate::guard::Health;
    let data = &week.dashboard;
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(palette.muted);
    let accent = Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD);

    let mut totals = crate::activity::Counts::default();
    for row in &data.agents {
        totals.add(&row.counts);
    }
    let peak = week.checks.iter().copied().max().unwrap_or_default();

    let area = Rect {
        width: area.width.min(128),
        ..area
    };
    let [cards_row, _, agents_row, _, breakdown_row] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(1),
        Constraint::Percentage(45),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(area);

    let [c1_area, _, c2_area, _, c3_area] = Layout::horizontal([
        Constraint::Ratio(1, 3),
        Constraint::Length(2),
        Constraint::Ratio(1, 3),
        Constraint::Length(2),
        Constraint::Ratio(1, 3),
    ])
    .areas(cards_row);

    // Card 1: Checks
    let c1 = panel(palette, "Checks (7 days)");
    let c1_inner = c1.inner(c1_area);
    frame.render_widget(c1, c1_area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(format_count(totals.checks()), accent),
                Span::styled(" total checks", bold),
            ]),
            Line::styled(
                format!(
                    "Today {} · Peak {}",
                    format_count(week.checks[6]),
                    format_count(peak)
                ),
                muted,
            ),
        ]),
        c1_inner,
    );

    // Card 2: Blocked & Errors
    let c2 = panel(palette, "Blocked");
    let c2_inner = c2.inner(c2_area);
    frame.render_widget(c2, c2_area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(
                    format_count(totals.blocked),
                    Style::default()
                        .fg(if totals.blocked > 0 {
                            palette.warning
                        } else {
                            palette.text
                        })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" blocked", muted),
            ]),
            Line::styled(
                format!(
                    "{} errors · {} rule blocks",
                    format_count(totals.errors),
                    format_count(data.rule_blocks)
                ),
                Style::default().fg(if totals.errors > 0 {
                    palette.warning
                } else {
                    palette.muted
                }),
            ),
        ]),
        c2_inner,
    );

    // Card 3: Daily trend sparkline
    let c3 = panel(palette, "Daily checks");
    let c3_inner = c3.inner(c3_area);
    frame.render_widget(c3, c3_area);
    let bars = if peak > 0 {
        week.checks
            .map(|checks| {
                let level = (u128::from(checks) * 8).div_ceil(u128::from(peak)) as usize;
                ['·', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][level]
            })
            .iter()
            .collect::<String>()
    } else {
        "·······".into()
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(bars, Style::default().fg(palette.accent)),
            Line::styled("Last 7 UTC days · All projects", muted),
        ]),
        c3_inner,
    );

    // Middle card: Agents
    let agents_card = panel(palette, "Agents");
    let agents_inner = agents_card.inner(agents_row);
    frame.render_widget(agents_card, agents_row);
    let mut agent_lines = Vec::new();
    let visible: Vec<_> = data
        .agents
        .iter()
        .filter(|row| {
            !matches!(row.health, Health::Off)
                || row.counts.checks() > 0
                || row.counts.last_seen.is_some()
        })
        .collect();
    if visible.is_empty() {
        agent_lines.push(Line::styled(
            "No agent protection activity recorded yet.",
            muted,
        ));
    } else {
        agent_lines.push(Line::styled(
            format!(
                "{:<16}{:<12}{:>10}{:>10}   {}",
                "Agent", "Mode", "Checks", "Blocked", "Last check UTC"
            ),
            muted,
        ));
        agent_lines.push(Line::styled(
            "─".repeat(agents_inner.width.min(68) as usize),
            Style::default().fg(palette.border),
        ));
        for row in visible {
            let mode = match row.health {
                Health::Off => "Off",
                Health::Review => "Review",
                Health::Stale => "Repair",
                Health::Legacy => "Reinstall",
                Health::Ask => "Ask",
                Health::Block => "Block",
                Health::Warn => "Warn",
                Health::Tokenize => "Tokenize",
                Health::Redact => "Redact",
            };
            let time = row
                .counts
                .last_seen
                .map(|now| now.format("%b %d %H:%M").to_string())
                .unwrap_or_else(|| "—".into());
            let name = if row.agent == hooks::Agent::Agy {
                "agy"
            } else {
                row.agent.label()
            };
            let color = match row.health {
                Health::Review | Health::Stale | Health::Legacy => palette.warning,
                Health::Off => palette.muted,
                _ => palette.text,
            };
            agent_lines.push(Line::styled(
                format!(
                    "{name:<16}{mode:<12}{:>10}{:>10}   {time}",
                    row.counts.checks(),
                    row.counts.blocked
                ),
                Style::default().fg(color),
            ));
        }
    }
    frame.render_widget(Paragraph::new(agent_lines), agents_inner);

    // Bottom card: Breakdown
    let breakdown_card = panel(palette, "Breakdown");
    let breakdown_inner = breakdown_card.inner(breakdown_row);
    frame.render_widget(breakdown_card, breakdown_row);
    let mut b_lines = Vec::new();
    if !output.is_empty() {
        b_lines.push(Line::styled(output.to_owned(), bold));
        b_lines.push(Line::raw(""));
    }
    b_lines.push(Line::from(vec![
        Span::styled(format!("{:<16}", "Prompts"), muted),
        Span::styled(format!("{:<10}", format_count(totals.prompts)), bold),
        Span::styled(format!("{:<16}", "Tool inputs"), muted),
        Span::styled(format!("{:<10}", format_count(totals.inputs)), bold),
        Span::styled(format!("{:<16}", "Results"), muted),
        Span::styled(format_count(totals.outputs), bold),
    ]));
    b_lines.push(Line::from(vec![
        Span::styled(format!("{:<16}", "Rule blocks"), muted),
        Span::styled(format!("{:<10}", data.rule_blocks), bold),
        Span::styled(format!("{:<16}", "Warnings"), muted),
        Span::styled(format!("{:<10}", totals.warned), bold),
        Span::styled(format!("{:<16}", "Redactions"), muted),
        Span::styled(format!("{:<10}", totals.redacted), bold),
        Span::styled(format!("{:<16}", "Token matches"), muted),
        Span::styled(format!("{}", totals.tokenization_matches), bold),
    ]));
    if !totals.findings.is_empty() {
        b_lines.push(Line::raw(""));
        b_lines.push(Line::from(vec![
            Span::styled("Findings: ", muted),
            Span::styled(
                totals
                    .findings
                    .iter()
                    .map(|(kind, n)| format!("{kind:?} {n}"))
                    .collect::<Vec<_>>()
                    .join(" · "),
                bold,
            ),
        ]));
    }
    frame.render_widget(
        Paragraph::new(b_lines).wrap(Wrap { trim: false }),
        breakdown_inner,
    );
}

fn activity_lines(
    week: &crate::guard::WeeklyActivity,
    palette: &Palette,
    width: u16,
) -> Vec<Line<'static>> {
    use crate::guard::Health;
    let data = &week.dashboard;
    let mut lines = vec![Line::styled(
        "Last 7 UTC days · All projects",
        Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD),
    )];
    let mut totals = crate::activity::Counts::default();
    let mut legacy = false;
    let peak = week.checks.iter().copied().max().unwrap_or_default();
    if peak > 0 {
        let bars = week.checks.map(|checks| {
            let level = (u128::from(checks) * 8).div_ceil(u128::from(peak)) as usize;
            ['·', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][level]
        });
        lines.push(Line::from(vec![
            Span::raw("Daily checks   "),
            Span::styled(
                bars.iter().collect::<String>(),
                Style::default().fg(palette.accent),
            ),
            Span::raw(format!(
                "   Today {} · Peak {}",
                format_count(week.checks[6]),
                format_count(peak)
            )),
        ]));
    }
    lines.push(Line::raw(""));
    let visible = data.agents.iter().filter(|row| {
        !matches!(row.health, Health::Off)
            || row.counts.checks() > 0
            || row.counts.last_seen.is_some()
    });
    if width >= 60 && visible.clone().next().is_some() {
        lines.push(Line::styled(
            format!(
                "{:<14}{:<12}{:>8}{:>9}   {}",
                "Agent", "Mode", "Checks", "Blocked", "Last check UTC"
            ),
            Style::default().fg(palette.muted),
        ));
    }
    for row in &data.agents {
        totals.add(&row.counts);
    }
    for row in visible {
        let counts = &row.counts;
        let mode = match row.health {
            Health::Off => "Off",
            Health::Review => "Review",
            Health::Stale => "Repair",
            Health::Legacy => {
                legacy = true;
                "Reinstall"
            }
            Health::Ask => "Ask",
            Health::Block => "Block",
            Health::Warn => "Warn",
            Health::Tokenize => "Tokenize",
            Health::Redact => "Redact",
        };
        let time = counts
            .last_seen
            .map(|now| now.format("%b %d %H:%M").to_string())
            .unwrap_or_else(|| "—".into());
        let name = if row.agent == hooks::Agent::Agy {
            "agy"
        } else {
            row.agent.label()
        };
        let line = if width >= 60 {
            format!(
                "{name:<14}{mode:<12}{:>8}{:>9}   {time}",
                counts.checks(),
                counts.blocked
            )
        } else {
            format!(
                "{name} · {mode} · {} checks · {} blocked · {time}",
                counts.checks(),
                counts.blocked
            )
        };
        let color = match row.health {
            Health::Review | Health::Stale | Health::Legacy => palette.warning,
            Health::Off => palette.muted,
            _ => palette.text,
        };
        lines.push(Line::styled(line, Style::default().fg(color)));
    }
    if totals.checks() == 0 && totals.errors == 0 && data.rule_blocks == 0 && !legacy {
        if data
            .agents
            .iter()
            .all(|row| matches!(row.health, Health::Off))
        {
            lines.push(Line::styled(
                "Sensitive data protection is off",
                section_style(palette),
            ));
            lines.push(Line::raw(
                "Choose Change protection modes to set up an agent.",
            ));
        } else {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "No checks recorded. Restart agents and review hook trust.",
                Style::default().fg(palette.muted),
            ));
        }
        return lines;
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        format!(
            "{} checks · {} blocked · {} errors",
            format_count(totals.checks()),
            format_count(totals.blocked),
            format_count(totals.errors)
        ),
        Style::default()
            .fg(if totals.errors > 0 {
                palette.warning
            } else {
                palette.text
            })
            .add_modifier(Modifier::BOLD),
    ));
    lines.push(Line::raw(format!(
        "Prompts {} · Tool inputs {} · Results {}",
        format_count(totals.prompts),
        format_count(totals.inputs),
        format_count(totals.outputs)
    )));
    lines.push(Line::raw(format!(
        "Rule blocks {} · Warnings {} · Redactions {} · Token matches {}",
        data.rule_blocks, totals.warned, totals.redacted, totals.tokenization_matches
    )));
    if totals.approval_requests > 0 {
        lines.push(Line::raw(format!(
            "Approval requests {}",
            totals.approval_requests
        )));
    }
    if !totals.findings.is_empty() {
        lines.push(Line::raw(
            totals
                .findings
                .iter()
                .map(|(kind, n)| format!("{kind:?} {n}"))
                .collect::<Vec<_>>()
                .join(" · "),
        ));
    }
    if legacy {
        lines.push(Line::raw(
            "Reinstall older hooks to record activity. Check shared pi/omp profiles.",
        ));
    }
    lines
}
impl Screen {
    pub(super) fn new(page: Page, configuration: &Configuration) -> Self {
        let saas_agent = if page == Page::Connect {
            let installed = if configuration.use_agent_dirs {
                fix::native_agents()
            } else {
                Vec::new()
            };
            select_default_saas_agent(
                &configuration.home,
                &installed,
                configuration.use_agent_dirs,
            )
        } else {
            crate::saas::ImportAgent::One(fix::Agent::Claude)
        };
        Self {
            page,
            activity: matches!(page, Page::Activity | Page::Hooks)
                .then(|| crate::guard::weekly_activity(configuration.hook_home())),
            selected: 0,
            height: 1,
            scroll: 0,
            mode: configuration.mode,
            scope: configuration.scope.clone(),
            hook_status: if page == Page::Hooks {
                hooks::run(
                    hooks::Action::Status,
                    hooks::Selection::All,
                    &configuration.scope,
                    configuration.mode,
                    configuration.hook_home(),
                )
            } else {
                Ok(Vec::new())
            },
            input: String::new(),
            cel_input: String::new(),
            editing: false,
            confirmation: None,
            task: TaskState::Idle,
            presidio: if page == Page::Pii {
                crate::presidio::Client::for_text(&configuration.home)
            } else {
                Ok(None)
            },
            output: String::new(),
            targets: Vec::new(),
            review: None,
            implementation: None,
            agents: if page == Page::Agent {
                fix::native_agents()
            } else {
                Vec::new()
            },
            saas_agent,
            history_window: HistoryWindow::Last30Days,
            tool_args: ToolArgsMode::FilteredAndRedacted,
        }
    }

    pub(super) fn for_review(
        prompt: String,
        configuration: &Configuration,
        preferred: Option<fix::Agent>,
        implementation: Option<Implementation>,
    ) -> Self {
        let mut screen = Self::new(Page::Agent, configuration);
        if implementation.is_none() {
            screen.agents = fix::reviewers();
        }
        screen.implementation = implementation;
        screen.review = Some(prompt);
        if let Some(agent) = preferred {
            screen.agents.retain(|installed| installed.agent == agent);
            screen.activate(Command::Send(agent), configuration, &ScanState::Idle);
            if screen.confirmation.is_some() {
                screen.selected = 1;
            } else {
                screen
                    .output
                    .push_str(". Change the scan agent in Settings.");
            }
        }
        screen
    }

    fn stale_agents(&self) -> impl Iterator<Item = hooks::Agent> + '_ {
        self.activity
            .iter()
            .flatten()
            .flat_map(|data| &data.dashboard.agents)
            .filter(|row| matches!(row.health, crate::guard::Health::Stale))
            .map(|row| row.agent)
    }

    fn commands(&self) -> Vec<(&'static str, Command)> {
        if let Some(confirmation) = &self.confirmation {
            let label = match confirmation {
                Confirmation::Modes(rows) => {
                    return rows
                        .iter()
                        .map(|&(agent, mode)| (agent.label(), Command::ChangeMode(agent, mode)))
                        .chain([("Cancel", Command::Cancel)])
                        .collect();
                }
                Confirmation::ChooseRepairAgent => {
                    return self
                        .stale_agents()
                        .map(|agent| (agent.label(), Command::Repair(agent)))
                        .chain([("Cancel", Command::Cancel)])
                        .collect();
                }
                Confirmation::Repair(_) => "Repair protection",
                Confirmation::ChangeMode(..) => "Apply mode",
                Confirmation::Install(_) => "Apply hooks",
                Confirmation::Remove => "Confirm removal",
                Confirmation::Send(_) | Confirmation::Review(_) => "Start agent",
                Confirmation::Update => {
                    return vec![
                        ("Check for updates", Command::Confirm),
                        ("Install update", Command::InstallUpdate),
                        ("Cancel", Command::Cancel),
                    ];
                }
                Confirmation::Doctor => {
                    return vec![
                        ("Run offline check", Command::Confirm),
                        ("Run online check (verify SaaS)", Command::DoctorOnline),
                        ("Cancel", Command::Cancel),
                    ];
                }
                Confirmation::SaasLogin => "Start browser login",
                Confirmation::SaasDisconnect => "Disconnect",
            };
            return vec![(label, Command::Confirm), ("Cancel", Command::Cancel)];
        }
        let mut commands = match self.page {
            Page::Activity => vec![
                ("Refresh activity", Command::Refresh),
                ("Verify protection", Command::Verify),
                ("Change protection modes…", Command::Modes),
                ("Manage agent hooks", Command::Manage),
            ],
            Page::Hooks => vec![
                ("Scope", Command::Scope),
                ("Mode", Command::Mode),
                ("Enable runtime guards…", Command::Install),
                ("Remove runtime guards…", Command::Remove),
                ("Mask personal information…", Command::Modes),
                ("Replay rules against history", Command::ReplayRules),
                ("Test custom CEL expression", Command::CustomReplay),
                ("Run doctor check", Command::Doctor),
            ],
            Page::Pii => vec![
                ("Enter or paste text", Command::Edit),
                ("Check PII", Command::Detect),
                ("Preview masked text", Command::Redact),
            ],
            Page::Connect => vec![
                ("Preview sync summary locally", Command::Preview),
                ("Check for updates…", Command::Update),
                ("Choose an agent…", Command::ChooseAgent),
                ("SaaS agent", Command::SaasAgent),
                ("Connect SaaS (browser login)…", Command::SaasLogin),
                ("Disconnect SaaS…", Command::SaasDisconnect),
                ("History window", Command::HistoryWindow),
                ("Tool arguments", Command::ToolArgs),
                ("Import session history to SaaS", Command::HistoryImport),
                ("Export feedback bundle", Command::Feedback),
            ],
            Page::Agent => self
                .agents
                .iter()
                .map(|installed| {
                    (
                        if self.review.is_some() && self.implementation.is_none() {
                            installed.agent.reviewer_label()
                        } else {
                            installed.agent.label()
                        },
                        Command::Send(installed.agent),
                    )
                })
                .collect(),
        };
        let mut stale = self.stale_agents();
        if self.page == Page::Activity
            && let Some(agent) = stale.next()
        {
            let command = if stale.next().is_some() {
                Command::ChooseRepairAgent
            } else {
                Command::Repair(agent)
            };
            commands.insert(2, ("Repair protection…", command));
        }
        commands.push((
            if self.page == Page::Agent {
                "Back"
            } else {
                "Back to Home"
            },
            Command::Back,
        ));
        commands
    }

    pub(super) fn take_local_implementation(&mut self) -> Option<Vec<usize>> {
        if !self.agents.is_empty() {
            return None;
        }
        self.take_indices()
    }

    pub(super) fn take_indices(&mut self) -> Option<Vec<usize>> {
        Some(match self.implementation.take()? {
            Implementation::Single(index) => vec![index],
            Implementation::Batch { indices, .. } => indices,
        })
    }

    pub(super) fn poll(&mut self) {
        let mut finished = false;
        let TaskState::Loading(receiver) = &self.task else {
            return;
        };
        loop {
            match receiver.try_recv() {
                Ok(TaskEvent::Progress(message)) => {
                    self.output = message;
                    self.scroll = 0;
                }
                Ok(TaskEvent::Done(result)) => {
                    self.output = result.unwrap_or_else(|error| error);
                    self.scroll = 0;
                    finished = true;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.output = "Background check stopped unexpectedly.".into();
                    self.scroll = 0;
                    finished = true;
                    break;
                }
            }
        }
        if finished {
            self.task = TaskState::Idle;
        }
    }

    fn spawn_task(
        &mut self,
        name: &str,
        initial: impl Into<String>,
        error_message: &str,
        work: impl FnOnce(mpsc::SyncSender<TaskEvent>) + Send + 'static,
    ) -> Result<String, String> {
        let (sender, receiver) = mpsc::sync_channel(32);
        match std::thread::Builder::new()
            .name(name.into())
            .spawn(move || work(sender))
        {
            Ok(_) => {
                self.task = TaskState::Loading(receiver);
                Ok(initial.into())
            }
            Err(_) => Err(error_message.into()),
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.targets.clear();
    }

    pub(super) fn event(
        &mut self,
        event: Event,
        configuration: &Configuration,
        scan: &ScanState,
    ) -> ScreenAction {
        let command = match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
                    self.editing = false;
                    self.selected = next_focus(self.selected, self.commands().len(), key.code);
                    return ScreenAction::Continue;
                }
                if self.editing {
                    if self.page == Page::Hooks {
                        match key.code {
                            KeyCode::Esc => {
                                self.editing = false;
                            }
                            KeyCode::Enter => {
                                self.editing = false;
                                let expr = self.cel_input.trim().to_owned();
                                if expr.is_empty() {
                                    self.output =
                                        "Enter a CEL expression before running replay.".into();
                                    self.scroll = 0;
                                } else {
                                    let result = self.run_custom_replay(expr, configuration);
                                    self.output = result.unwrap_or_else(|error| error);
                                    self.scroll = 0;
                                }
                            }
                            KeyCode::Backspace => {
                                self.cel_input.pop();
                            }
                            KeyCode::Char(character)
                                if !key.modifiers.contains(KeyModifiers::CONTROL) =>
                            {
                                self.append_cel(&character.to_string());
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            KeyCode::Esc | KeyCode::Enter => self.editing = false,
                            KeyCode::Backspace => {
                                self.input.pop();
                            }
                            KeyCode::Char(character)
                                if !key.modifiers.contains(KeyModifiers::CONTROL) =>
                            {
                                self.append(&character.to_string());
                            }
                            _ => {}
                        }
                    }
                    return ScreenAction::Continue;
                }
                if let Some(Confirmation::Modes(rows)) = &mut self.confirmation
                    && let Some((agent, mode)) = rows.get_mut(self.selected)
                    && matches!(
                        key.code,
                        KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                    )
                {
                    *mode = mode.cycle(*agent, key.code == KeyCode::Left);
                    self.targets.clear();
                    return ScreenAction::Continue;
                }
                if self.confirmation.is_none()
                    && self.page == Page::Connect
                    && matches!(key.code, KeyCode::Left | KeyCode::Right)
                    && let Some(&(_, selected_command)) = self.commands().get(self.selected)
                {
                    let backwards = key.code == KeyCode::Left;
                    match selected_command {
                        Command::SaasAgent => {
                            self.saas_agent = self.saas_agent.step(if backwards { -1 } else { 1 });
                            self.targets.clear();
                            return ScreenAction::Continue;
                        }
                        Command::HistoryWindow => {
                            self.history_window = if backwards {
                                self.history_window.prev()
                            } else {
                                self.history_window.next()
                            };
                            self.targets.clear();
                            return ScreenAction::Continue;
                        }
                        Command::ToolArgs => {
                            self.tool_args = self.tool_args.toggle();
                            self.targets.clear();
                            return ScreenAction::Continue;
                        }
                        _ => {}
                    }
                }
                match key.code {
                    KeyCode::Char('q') => return ScreenAction::Quit,
                    KeyCode::Esc => {
                        if self.confirmation.take().is_none() || self.review.is_some() {
                            return ScreenAction::Back;
                        }
                        self.selected = 0;
                        return ScreenAction::Continue;
                    }
                    KeyCode::PageUp | KeyCode::PageDown => {
                        let page = self.height.saturating_sub(1).max(1);
                        self.scroll = if key.code == KeyCode::PageUp {
                            self.scroll.saturating_sub(page)
                        } else {
                            self.scroll.saturating_add(page)
                        };
                        return ScreenAction::Continue;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.selected = (self.selected + 1).min(self.commands().len() - 1);
                        return ScreenAction::Continue;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.selected = self.selected.saturating_sub(1);
                        return ScreenAction::Continue;
                    }
                    KeyCode::Enter | KeyCode::Char(' ') => self.commands()[self.selected].1,
                    KeyCode::Char(number @ '1'..='9') if !self.has_overview() => {
                        let index = number as usize - '1' as usize;
                        let Some(&(_, command)) = self.commands().get(index) else {
                            return ScreenAction::Continue;
                        };
                        self.selected = index;
                        command
                    }
                    _ => return ScreenAction::Continue,
                }
            }
            Event::Paste(text) if self.editing => {
                if self.page == Page::Hooks {
                    self.append_cel(&text);
                } else {
                    self.append(&text);
                }
                return ScreenAction::Continue;
            }
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    let position = Position::new(mouse.column, mouse.row);
                    let Some(&(_, index, command)) = self
                        .targets
                        .iter()
                        .find(|(area, _, _)| area.contains(position))
                    else {
                        return ScreenAction::Continue;
                    };
                    self.selected = index;
                    command
                }
                MouseEventKind::ScrollDown => {
                    self.scroll = self.scroll.saturating_add(1);
                    return ScreenAction::Continue;
                }
                MouseEventKind::ScrollUp => {
                    self.scroll = self.scroll.saturating_sub(1);
                    return ScreenAction::Continue;
                }
                _ => return ScreenAction::Continue,
            },
            _ => return ScreenAction::Continue,
        };
        self.targets.clear();
        self.scroll = 0;
        self.activate(command, configuration, scan)
    }

    fn append(&mut self, text: &str) {
        if self.input.len().saturating_add(text.len()) > pii::TEXT_BYTES_MAX {
            self.output = "Text exceeds the one MiB local analysis limit. Nothing added.".into();
        } else {
            self.input.extend(
                text.chars().filter(|character| {
                    !character.is_control() || matches!(character, '\n' | '\t')
                }),
            );
            self.output.clear();
        }
    }

    fn append_cel(&mut self, text: &str) {
        if self.cel_input.len().saturating_add(text.len()) > CEL_INPUT_BYTES_MAX {
            self.output = "CEL expression exceeds the 4 KiB limit. Nothing added.".into();
        } else {
            self.cel_input
                .extend(text.chars().filter(|character| !character.is_control()));
            self.output.clear();
        }
    }

    fn run_custom_replay(
        &mut self,
        expr: String,
        configuration: &Configuration,
    ) -> Result<String, String> {
        let home = configuration.home.clone();
        let initial = format!("Replaying custom CEL expression ({expr})…");
        self.spawn_task(
            "gentrail-custom-replay",
            initial,
            "Cannot start custom CEL replay.",
            move |sender| {
                let result = match crate::replay::replay_cel_with_options(&home, &expr, true) {
                    Ok(res) => {
                        let mut lines = vec![
                            format!("Custom CEL replay: {expr}"),
                            format!(
                                "History: matched {} / {} calls across {} sessions ({} files scanned)",
                                res.matched_calls,
                                res.total_calls,
                                res.matched_sessions,
                                res.files_scanned
                            ),
                        ];
                        if !res.by_tool.is_empty() {
                            let by_tool = res
                                .by_tool
                                .iter()
                                .map(|(tool, count)| format!("{tool}: {count}"))
                                .collect::<Vec<_>>()
                                .join(", ");
                            lines.push(format!("By tool: {by_tool}"));
                        }
                        if let Some(fs) = &res.fault_suite {
                            lines.push(format!(
                                "Fault suite: {}/{} risky caught, {}/{} benign false positives ({} cases)",
                                fs.risky_caught,
                                fs.risky_total,
                                fs.benign_false_positives,
                                fs.benign_total,
                                fs.total_cases
                            ));
                            for case in &fs.cases {
                                let outcome = if case.matched { "MATCH" } else { "PASS " };
                                lines.push(format!(
                                    "  [{outcome}] {} ({}, {})",
                                    case.id, case.category, case.tool_name
                                ));
                            }
                        }
                        Ok(lines.join("\n"))
                    }
                    Err(e) => Err(format!("Custom CEL replay failed: {}", sanitize_tui_error(&e))),
                };
                let _ = sender.send(TaskEvent::Done(result));
            },
        )
    }

    fn run_doctor(
        &mut self,
        online: bool,
        configuration: &Configuration,
    ) -> Result<String, String> {
        let home = configuration.home.clone();
        let scope = self.scope.clone();
        let initial = if online {
            "Running online doctor checks (verifying SaaS credentials)…"
        } else {
            "Running offline doctor checks…"
        };
        self.spawn_task(
            "gentrail-doctor",
            initial,
            "Cannot start doctor check.",
            move |sender| {
                let report = crate::doctor::run(&home, &scope, online);
                let _ = sender.send(TaskEvent::Done(Ok(sanitize_tui_error(
                    &report.render_text(),
                ))));
            },
        )
    }

    fn activate(
        &mut self,
        command: Command,
        configuration: &Configuration,
        scan: &ScanState,
    ) -> ScreenAction {
        if matches!(self.task, TaskState::Loading(_)) && !matches!(command, Command::Back) {
            return ScreenAction::Continue;
        }
        let result = match command {
            Command::Refresh | Command::Manage => {
                *self = Self::new(
                    if matches!(command, Command::Refresh) {
                        Page::Activity
                    } else {
                        Page::Hooks
                    },
                    configuration,
                );
                return ScreenAction::Continue;
            }
            Command::Doctor => {
                self.confirmation = Some(Confirmation::Doctor);
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::DoctorOnline => {
                self.confirmation = None;
                self.selected = 0;
                self.run_doctor(true, configuration)
            }
            Command::SaasAgent => {
                self.saas_agent = self.saas_agent.step(1);
                return ScreenAction::Continue;
            }
            Command::SaasLogin => {
                if matches!(self.saas_agent, crate::saas::ImportAgent::All) {
                    self.output =
                        "Select a single SaaS agent above (claude, codex, pi, omp, or agy) to connect."
                            .into();
                    return ScreenAction::Continue;
                }
                self.confirmation = Some(Confirmation::SaasLogin);
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::SaasDisconnect => {
                if matches!(self.saas_agent, crate::saas::ImportAgent::All) {
                    self.output =
                        "Select a single SaaS agent above (claude, codex, pi, omp, or agy) to disconnect."
                            .into();
                    return ScreenAction::Continue;
                }
                self.confirmation = Some(Confirmation::SaasDisconnect);
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::HistoryWindow => {
                self.history_window = self.history_window.next();
                return ScreenAction::Continue;
            }
            Command::ToolArgs => {
                self.tool_args = self.tool_args.toggle();
                return ScreenAction::Continue;
            }
            Command::HistoryImport => {
                let home = configuration.home.clone();
                let target = self.saas_agent;
                let window = self.history_window;
                let tool_args = self.tool_args;
                let initial = format!(
                    "{} session history for {} ({}, {})…",
                    if window.dry_run() {
                        "Scanning"
                    } else {
                        "Importing"
                    },
                    target.label(),
                    window.label(),
                    tool_args.label(),
                );
                self.spawn_task(
                    "gentrail-history-import",
                    initial,
                    "Cannot start history import.",
                    move |sender| {
                        let options = crate::saas::ImportOptions {
                            dry_run: window.dry_run(),
                            window_days: window.window_days(),
                            strip_args: matches!(tool_args, ToolArgsMode::MetadataOnly),
                            ..crate::saas::ImportOptions::default()
                        };
                        let result = match target {
                            crate::saas::ImportAgent::One(agent) => {
                                let progress_sender = sender.clone();
                                let on_progress = |p: crate::saas::ImportProgress| {
                                    let throttle = if p.throttled {
                                        " · throttled, backing off"
                                    } else {
                                        ""
                                    };
                                    let rate = if p.elapsed_ms > 0 {
                                        (p.spans_submitted as u128 * 1000) / u128::from(p.elapsed_ms)
                                    } else {
                                        0
                                    };
                                    let _ = progress_sender.try_send(TaskEvent::Progress(format!(
                                        "Importing {} ({}, {}): {}/{} batches · {}/{} spans ({} spans/s) · {} sessions done, {} resumed{}",
                                        agent.name(),
                                        window.label(),
                                        tool_args.label(),
                                        p.batches_completed,
                                        p.batches_total,
                                        p.spans_submitted,
                                        p.spans_total,
                                        rate,
                                        p.sessions_completed,
                                        p.sessions_resumed,
                                        throttle,
                                    )));
                                };
                                match crate::saas::import_history_with_options(
                                    &home,
                                    agent,
                                    &options,
                                    Some(&on_progress),
                                ) {
                                    Ok(res) if res.dry_run => {
                                        let mut msg = format!(
                                            "Dry run ({}, {}, {}): {} session(s) ({} already synced), {} tool call(s), {} model usage record(s) ready to import.",
                                            res.agent,
                                            window.label(),
                                            tool_args.label(),
                                            res.sessions_found,
                                            res.sessions_skipped_resumed,
                                            res.tool_calls_found,
                                            res.usage_records_found,
                                        );
                                        if res.sessions_found == 0
                                            && res.sessions_skipped_resumed == 0
                                            && let Some(hint) = crate::saas::zero_session_hint(
                                                &home,
                                                agent,
                                                options.window_days,
                                            )
                                        {
                                            msg.push('\n');
                                            msg.push_str(&hint);
                                        }
                                        Ok(msg)
                                    }
                                    Ok(res) => {
                                        let mut msg = format!(
                                            "Imported {} accepted / {} submitted ({} rejected) spans across {} sessions ({} resumed, {} tool calls, {} usage records, {}, {}) for {} in {} batch(es) ({} KiB gzip, {} retries, {:.1}s).",
                                            res.spans_accepted,
                                            res.spans_submitted,
                                            res.spans_rejected,
                                            res.sessions_found,
                                            res.sessions_skipped_resumed,
                                            res.tool_calls_found,
                                            res.usage_records_found,
                                            window.label(),
                                            tool_args.label(),
                                            res.agent,
                                            res.batches_sent,
                                            res.compressed_bytes_sent.div_ceil(1024),
                                            res.retries,
                                            res.elapsed_ms as f64 / 1000.0,
                                        );
                                        if res.sessions_found == 0
                                            && res.sessions_skipped_resumed == 0
                                            && let Some(hint) = crate::saas::zero_session_hint(
                                                &home,
                                                agent,
                                                options.window_days,
                                            )
                                        {
                                            msg.push('\n');
                                            msg.push_str(&hint);
                                        }
                                        Ok(msg)
                                    }
                                    Err(e) => Err(format!(
                                        "History import failed ({}): {}",
                                        tool_args.label(),
                                        sanitize_tui_error(&e)
                                    )),
                                }
                            }
                            crate::saas::ImportAgent::All => {
                                let progress_sender = sender.clone();
                                let on_progress =
                                    |agent: fix::Agent, p: crate::saas::ImportProgress| {
                                        let throttle = if p.throttled {
                                            " · throttled, backing off"
                                        } else {
                                            ""
                                        };
                                        let _ = progress_sender.try_send(TaskEvent::Progress(
                                            format!(
                                                "Importing {} ({}, {}): {}/{} batches · {}/{} spans{}",
                                                agent.name(),
                                                window.label(),
                                                tool_args.label(),
                                                p.batches_completed,
                                                p.batches_total,
                                                p.spans_submitted,
                                                p.spans_total,
                                                throttle,
                                            ),
                                        ));
                                    };
                                match crate::saas::import_all_history_with_options(
                                    &home,
                                    &options,
                                    Some(&on_progress),
                                ) {
                                    Ok(multi) if multi.dry_run => {
                                        let mut lines: Vec<String> = multi
                                            .reports
                                            .iter()
                                            .map(|r| {
                                                format!(
                                                    "• {}: {} session(s), {} tool call(s), {} usage record(s)",
                                                    r.agent,
                                                    r.sessions_found,
                                                    r.tool_calls_found,
                                                    r.usage_records_found,
                                                )
                                            })
                                            .collect();
                                        lines.push(format!(
                                            "Dry run (all, {}, {}): {} session(s), {} tool call(s), {} model usage record(s) ready to import.",
                                            window.label(),
                                            tool_args.label(),
                                            multi.sessions_found(),
                                            multi.tool_calls_found(),
                                            multi.usage_records_found(),
                                        ));
                                        Ok(lines.join("\n"))
                                    }
                                    Ok(multi) => {
                                        let mut msg = format!(
                                            "Imported {} accepted / {} submitted spans across {} sessions ({} resumed) for {} harness(es) in {} batch(es) ({} KiB gzip, {:.1}s).",
                                            multi.spans_accepted(),
                                            multi.spans_submitted(),
                                            multi.sessions_found(),
                                            multi.sessions_skipped_resumed(),
                                            multi.reports.len(),
                                            multi.batches_sent(),
                                            multi.compressed_bytes_sent().div_ceil(1024),
                                            multi.elapsed_ms as f64 / 1000.0,
                                        );
                                        if !multi.skipped_unconnected.is_empty() {
                                            let list = multi
                                                .skipped_unconnected
                                                .iter()
                                                .map(|(n, c)| format!("{n} ({c})"))
                                                .collect::<Vec<_>>()
                                                .join(", ");
                                            msg.push_str(&format!(
                                                "\nSkipped unconnected agents with local sessions: {list}."
                                            ));
                                        }
                                        Ok(msg)
                                    }
                                    Err(e) => Err(format!(
                                        "History import failed ({}): {}",
                                        tool_args.label(),
                                        sanitize_tui_error(&e)
                                    )),
                                }
                            }
                        };
                        let _ = sender.send(TaskEvent::Done(result));
                    },
                )
            }
            Command::Feedback => {
                let home = configuration.home.clone();
                let scope = self.scope.clone();
                let use_agent_dirs = configuration.use_agent_dirs;
                self.spawn_task(
                    "gentrail-feedback",
                    "Building redacted feedback bundle…",
                    "Cannot start feedback export.",
                    move |sender| {
                        let out_dir = if use_agent_dirs {
                            std::env::current_dir().unwrap_or_else(|_| home.clone())
                        } else {
                            home.clone()
                        };
                        let out_path = out_dir.join("gentrail-feedback.json");
                        let result = crate::feedback::build_bundle(&home, &scope, None)
                            .and_then(|b| {
                                let encoded = serde_json::to_vec_pretty(&b)
                                    .map_err(|e| format!("encode feedback: {e}"))?;
                                std::fs::write(&out_path, encoded)
                                    .map_err(|e| format!("write {}: {e}", out_path.display()))
                            })
                            .map(|()| {
                                format!(
                                    "Saved redacted feedback bundle to {} (no raw transcripts, nothing uploaded).",
                                    out_path.display()
                                )
                            })
                            .map_err(|e| format!("Feedback export failed: {}", sanitize_tui_error(&e)));
                        let _ = sender.send(TaskEvent::Done(result));
                    },
                )
            }
            Command::ReplayRules => {
                let home = configuration.home.clone();
                self.spawn_task(
                    "gentrail-replay-rules",
                    "Replaying local CEL rules against history and fault suite…",
                    "Cannot start rule replay.",
                    move |sender| {
                        let rules_path = home.join(".config/gentrail/rules.json");
                        let mut report_lines = Vec::new();
                        if let Ok(raw) = std::fs::read_to_string(&rules_path)
                            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                            && let Some(rules) =
                                val.get("rules").and_then(serde_json::Value::as_array)
                        {
                            for rule in rules {
                                let name = rule
                                    .get("name")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("unnamed rule");
                                let expr = rule
                                    .get("condition")
                                    .and_then(|c| c.get("cel"))
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("");
                                if expr.is_empty() {
                                    continue;
                                }
                                match crate::replay::replay_cel_with_options(&home, expr, true) {
                                    Ok(res) => {
                                        let fault_summary = res
                                            .fault_suite
                                            .as_ref()
                                            .map(|fs| {
                                                format!(
                                                    " · fault suite: {}/{} risky caught, {}/{} benign false positives",
                                                    fs.risky_caught,
                                                    fs.risky_total,
                                                    fs.benign_false_positives,
                                                    fs.benign_total
                                                )
                                            })
                                            .unwrap_or_default();
                                        report_lines.push(format!(
                                            "• {name}: matched {} / {} calls across {} sessions{fault_summary}",
                                            res.matched_calls, res.total_calls, res.matched_sessions
                                        ));
                                    }
                                    Err(e) => report_lines.push(format!(
                                        "• {name}: replay error ({})",
                                        sanitize_tui_error(&e)
                                    )),
                                }
                            }
                        }
                        let output = if report_lines.is_empty() {
                            "No local CEL rules found in ~/.config/gentrail/rules.json to replay."
                                .into()
                        } else {
                            format!(
                                "Rule replay results (read-only):\n{}",
                                report_lines.join("\n")
                            )
                        };
                        let _ = sender.send(TaskEvent::Done(Ok(output)));
                    },
                )
            }
            Command::CustomReplay => {
                self.editing = true;
                return ScreenAction::Continue;
            }
            Command::ChooseRepairAgent => {
                self.confirmation = Some(Confirmation::ChooseRepairAgent);
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::Repair(agent) => {
                self.confirmation = Some(Confirmation::Repair(agent));
                self.selected = 1;
                return ScreenAction::Continue;
            }
            Command::Modes => {
                let installed = fix::native_agents();
                self.activity = Some(crate::guard::weekly_activity(configuration.hook_home()));
                let rows: Vec<_> = self
                    .activity
                    .iter()
                    .flatten()
                    .flat_map(|data| &data.dashboard.agents)
                    .filter_map(|row| {
                        let mode = row.health.mode()?;
                        (mode != ProtectionMode::Off
                            || installed.iter().any(|a| a.agent.name() == row.agent.name()))
                        .then_some((row.agent, mode))
                    })
                    .collect();
                if rows.is_empty() {
                    self.output =
                        "No editable agents. Check your PATH or repair protection in Protection activity.".into();
                } else {
                    self.confirmation = Some(Confirmation::Modes(rows));
                }
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::ChangeMode(agent, mode) => {
                self.confirmation = Some(Confirmation::ChangeMode(agent, mode));
                self.selected = 1;
                return ScreenAction::Continue;
            }
            Command::Verify => {
                *self = Self::new(Page::Activity, configuration);
                let home = configuration.hook_home().map(std::path::Path::to_owned);
                self.spawn_task(
                    "gentrail-verify",
                    "Checking installed protection with synthetic text…",
                    "Cannot start verification.",
                    move |sender| {
                        let message = crate::guard::verification_summary(home.as_deref());
                        let _ = sender.send(TaskEvent::Done(Ok(message)));
                    },
                )
            }
            Command::Back => return ScreenAction::Back,
            Command::ChooseAgent => {
                return ScreenAction::ChooseAgent;
            }
            Command::Send(agent) => {
                let handoff = fix::select(&self.agents, Some(agent)).and_then(|installed| {
                    match (&self.review, scan) {
                        (Some(prompt), _) => Ok(fix::Handoff::with_prompt(
                            installed,
                            prompt.clone(),
                            &configuration.scope,
                        )),
                        (None, ScanState::Ready(report)) => Ok(fix::Handoff::with_prompt(
                            installed,
                            fix::workflow_prompt(report, &configuration.scope),
                            &configuration.scope,
                        )),
                        _ => Err("Scan local sessions first. No agent was started.".into()),
                    }
                });
                match handoff {
                    Ok(handoff) => {
                        self.output.clear();
                        self.confirmation =
                            Some(if self.implementation.is_none() && self.review.is_some() {
                                Confirmation::Review(handoff)
                            } else {
                                Confirmation::Send(handoff)
                            });
                        self.selected = 0;
                        self.scroll = 0;
                    }
                    Err(error) => self.output = error,
                }
                return ScreenAction::Continue;
            }
            Command::Cancel => {
                self.confirmation = None;
                self.selected = 0;
                if self.review.is_some() {
                    return ScreenAction::Back;
                }
                return ScreenAction::Continue;
            }
            Command::Scope => {
                let name = match &self.scope {
                    Scope::User => "dir",
                    Scope::Dir(_) => "repo",
                    Scope::Repo(_) => "user",
                };
                match Scope::resolve(name) {
                    Ok(scope) => {
                        self.scope = scope;
                        self.hook_status = hooks::run(
                            hooks::Action::Status,
                            hooks::Selection::All,
                            &self.scope,
                            self.mode,
                            configuration.hook_home(),
                        );
                        self.output.clear();
                    }
                    Err(error) => {
                        self.scope = Scope::User;
                        self.hook_status = hooks::run(
                            hooks::Action::Status,
                            hooks::Selection::All,
                            &self.scope,
                            self.mode,
                            configuration.hook_home(),
                        );
                        self.output = format!("{error}. User scope selected.");
                    }
                }
                return ScreenAction::Continue;
            }
            Command::Mode => {
                self.mode = match self.mode {
                    Mode::Observe => Mode::Enforce,
                    Mode::Enforce => Mode::Observe,
                };
                return ScreenAction::Continue;
            }
            Command::Install => {
                self.confirmation = Some(Confirmation::Install(self.mode));
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::Remove => {
                self.confirmation = Some(Confirmation::Remove);
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::Update => {
                self.confirmation = Some(Confirmation::Update);
                self.selected = 0;
                return ScreenAction::Continue;
            }
            Command::InstallUpdate => {
                self.confirmation = None;
                self.selected = 0;
                self.spawn_task(
                    "gentrail-update-install",
                    "Downloading and verifying release update…",
                    "Cannot start update install.",
                    move |sender| {
                        let result = update::run(false).map_err(|e| sanitize_tui_error(&e));
                        let _ = sender.send(TaskEvent::Done(result));
                    },
                )
            }
            Command::Edit => {
                self.editing = true;
                return ScreenAction::Continue;
            }
            Command::Confirm => {
                let confirmation = self.confirmation.take();
                self.selected = 0;
                match confirmation {
                    Some(Confirmation::Review(handoff)) => return ScreenAction::Review(handoff),
                    Some(Confirmation::Send(handoff)) => return ScreenAction::Launch(handoff),
                    Some(Confirmation::Repair(agent)) => {
                        let result = crate::guard::repair(agent, configuration.hook_home());
                        self.activity =
                            Some(crate::guard::weekly_activity(configuration.hook_home()));
                        result.map(|()| {
                            format!(
                                "Repaired {}. Restart it, review trust and verify protection.",
                                agent.label()
                            )
                        })
                    }
                    Some(Confirmation::ChangeMode(agent, mode)) => {
                        let result =
                            crate::guard::change_mode(agent, configuration.hook_home(), mode);
                        self.activity =
                            Some(crate::guard::weekly_activity(configuration.hook_home()));
                        result.map(|()| {
                            format!(
                                "{}. Restart the agent and review hook trust.",
                                mode.agent_label(agent)
                            )
                        })
                    }
                    Some(Confirmation::Install(mode)) => {
                        self.hooks(hooks::Action::Install, mode, configuration)
                    }
                    Some(Confirmation::Remove) => {
                        self.hooks(hooks::Action::Remove, self.mode, configuration)
                    }
                    Some(Confirmation::Update) => self.spawn_task(
                        "gentrail-update-check",
                        "Checking release metadata…",
                        "Cannot start update check.",
                        move |sender| {
                            let result = update::run(true)
                                .map(|message| {
                                    message.replace(
                                        " Run gentrail update to install.",
                                        " No update was installed.",
                                    )
                                })
                                .map_err(|e| sanitize_tui_error(&e));
                            let _ = sender.send(TaskEvent::Done(result));
                        },
                    ),
                    Some(Confirmation::Doctor) => self.run_doctor(false, configuration),
                    Some(Confirmation::SaasLogin) => {
                        let crate::saas::ImportAgent::One(agent) = self.saas_agent else {
                            return ScreenAction::Continue;
                        };
                        let home = configuration.home.clone();
                        let initial = format!("Starting browser login for {}…", agent.name());
                        self.spawn_task(
                            "gentrail-saas-login",
                            initial,
                            "Cannot start browser login.",
                            move |sender| {
                                let url_sender = sender.clone();
                                let origin = saas_login_origin();
                                let result = crate::saas::desktop_login(
                                    &home,
                                    agent,
                                    &origin,
                                    |url| {
                                        let _ = url_sender.try_send(TaskEvent::Progress(format!(
                                            "Open this link in your browser to approve {}:\n  {url}\nWaiting for approval…",
                                            agent.name()
                                        )));
                                    },
                                )
                                .map(|conn| {
                                    format!("Connected {} to {}.", agent.name(), conn.endpoint)
                                })
                                .map_err(|e| {
                                    format!("SaaS login failed: {}", sanitize_tui_error(&e))
                                });
                                let _ = sender.send(TaskEvent::Done(result));
                            },
                        )
                    }
                    Some(Confirmation::SaasDisconnect) => {
                        let crate::saas::ImportAgent::One(agent) = self.saas_agent else {
                            return ScreenAction::Continue;
                        };
                        match crate::saas::Connection::remove(&configuration.home, agent) {
                            Ok(true) => {
                                Ok(format!("Disconnected {} from Gentrail SaaS.", agent.name()))
                            }
                            Ok(false) => Ok(format!(
                                "No SaaS connection was configured for {}.",
                                agent.name()
                            )),
                            Err(e) => Err(format!(
                                "Failed to disconnect {}: {}",
                                agent.name(),
                                sanitize_tui_error(&e)
                            )),
                        }
                    }
                    None | Some(Confirmation::Modes(_) | Confirmation::ChooseRepairAgent) => {
                        return ScreenAction::Continue;
                    }
                }
            }
            Command::Detect | Command::Redact => {
                let detect = matches!(command, Command::Detect);
                let format = |findings: Vec<pii::Finding>| {
                    serde_json::to_string_pretty(&findings)
                        .map_err(|_| "Cannot format findings.".to_string())
                };
                match self.presidio.clone() {
                    Err(error) => Err(error),
                    Ok(None) if detect => pii::detect(&self.input).and_then(format),
                    Ok(None) => pii::redact(&self.input),
                    Ok(Some(client)) => {
                        let input = self.input.clone();
                        self.spawn_task(
                            "gentrail-presidio",
                            "Checking with Presidio…",
                            "Cannot start Presidio check.",
                            move |sender| {
                                let result = if detect {
                                    client.detect(&input).and_then(format)
                                } else {
                                    client.redact(&input)
                                };
                                let _ = sender.send(TaskEvent::Done(result));
                            },
                        )
                    }
                }
            }
            Command::Preview => match scan {
                ScanState::Ready(report) => serde_json::to_string_pretty(&report.report)
                    .map_err(|_| "Cannot format summary.".into()),
                _ => Err("Scan local sessions on Home first. No summary was sent or saved.".into()),
            },
        };
        self.output = result.unwrap_or_else(|error| error);
        self.scroll = 0;
        ScreenAction::Continue
    }

    pub(super) fn handoff_finished(&mut self, result: Result<(), String>) {
        self.output = result
            .map(|()| "Agent session finished.".to_owned())
            .unwrap_or_else(|error| error);
        self.selected = 0;
        self.scroll = 0;
    }

    fn hooks(
        &mut self,
        action: hooks::Action,
        mode: Mode,
        configuration: &Configuration,
    ) -> Result<String, String> {
        let statuses = hooks::run(
            action,
            hooks::Selection::All,
            &self.scope,
            mode,
            configuration.hook_home(),
        )?;
        self.hook_status = Ok(statuses);
        Ok(if action == hooks::Action::Remove {
            "Hooks removed."
        } else {
            "Hooks applied. Restart agents."
        }
        .into())
    }

    pub(super) fn navigation_control(&self) -> Option<Control> {
        if self.confirmation.is_some() || self.editing || !matches!(self.task, TaskState::Idle) {
            return None;
        }
        match self.page {
            Page::Activity => Some(Control::Activity),
            Page::Hooks => Some(Control::Hooks),
            _ => None,
        }
    }

    pub(super) fn footer_hint(&self) -> &'static str {
        if self.editing {
            return match self.page {
                Page::Hooks => "Type or paste CEL  ⏎ run replay  esc cancel",
                Page::Pii => "Type or paste text  ⏎ done  esc done",
                _ => "Type or paste  ⏎ done  esc cancel",
            };
        }
        match self.confirmation {
            Some(Confirmation::Modes(_)) => "↑↓ agent  ←→ mode  ⏎ review  esc cancel",
            Some(_) => "↑↓ move  ⏎ confirm  esc cancel",
            None => "↑↓ move  ⏎ select  esc back  ^C quit",
        }
    }

    #[cfg(test)]
    pub(super) fn page(&self) -> Page {
        self.page
    }

    #[cfg(test)]
    pub(super) fn is_editing(&self) -> bool {
        self.editing
    }

    #[cfg(test)]
    pub(super) fn would_hit_network_on_confirm(&self) -> bool {
        matches!(
            self.confirmation,
            Some(Confirmation::Update | Confirmation::SaasLogin)
        )
    }

    #[cfg(test)]
    pub(super) fn target_rects(&self) -> Vec<Rect> {
        self.targets.iter().map(|&(rect, _, _)| rect).collect()
    }

    #[cfg(test)]
    pub(super) fn wait_idle(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !matches!(self.task, TaskState::Idle) && Instant::now() < deadline {
            self.poll();
            if !matches!(self.task, TaskState::Idle) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    pub(super) fn has_overview(&self) -> bool {
        self.confirmation.is_none() && matches!(self.page, Page::Hooks | Page::Activity)
    }

    pub(super) fn title(&self) -> &'static str {
        match self.page {
            Page::Activity => "gentrail / Protection activity",
            Page::Hooks => "gentrail / Control",
            Page::Pii => "gentrail / Check or redact PII",
            Page::Connect => "gentrail / Connect and update",
            Page::Agent if self.implementation.is_some() => "gentrail / Implement suggestions",
            Page::Agent if self.confirmation.is_some() => "gentrail / Agent review",
            Page::Agent if self.agents.is_empty() => "gentrail / Agent unavailable",
            Page::Agent => "gentrail / Choose an agent",
        }
    }

    pub(super) fn draw(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        area: Rect,
        configuration: &Configuration,
    ) {
        self.targets.clear();
        let commands = self.commands();
        let split = self.has_overview() && area.width >= 104 && area.height >= 12;
        let (content, controls) = if split {
            let [menu, details] =
                Layout::horizontal([Constraint::Length(36), Constraint::Min(0)]).areas(area);
            let panel = side_panel(palette);
            let raw_content = panel.inner(details);
            let content = Rect {
                y: raw_content.y.saturating_add(1),
                height: raw_content.height.saturating_sub(1),
                ..raw_content
            };
            frame.render_widget(panel, details);
            let [_, heading, _, controls] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(0),
            ])
            .areas(menu);
            frame.render_widget(
                Span::styled(
                    if self.page == Page::Hooks {
                        "Control · Runtime guards"
                    } else {
                        "Protection controls"
                    },
                    section_style(palette),
                ),
                heading,
            );
            (content, controls)
        } else {
            action_layout(area, commands.len() as u16)
        };
        let mut lines = Vec::new();
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let muted = Style::default().fg(palette.muted);
        if self.confirmation.is_some() {
            let question = match &self.confirmation {
                Some(Confirmation::Send(handoff) | Confirmation::Review(handoff)) => {
                    format!(
                        "Start {}?",
                        if self.review.is_some() && self.implementation.is_none() {
                            handoff.agent().reviewer_label()
                        } else {
                            handoff.agent().label()
                        }
                    )
                }
                Some(Confirmation::Modes(_)) => "Choose an agent and protection mode".into(),
                Some(Confirmation::ChooseRepairAgent) => {
                    "Which agent needs the new Gentrail path?".into()
                }
                Some(Confirmation::Repair(agent)) => {
                    format!("Repair protection in {}?", agent.label())
                }
                Some(Confirmation::ChangeMode(agent, mode)) => {
                    format!("{} for all projects?", mode.agent_label(*agent))
                }
                Some(Confirmation::Install(mode)) => format!("Apply {} hooks?", mode_label(*mode)),
                Some(Confirmation::Remove) => "Remove Gentrail rule hooks?".into(),
                Some(Confirmation::Update) => "Check or install updates from github.com?".into(),
                Some(Confirmation::Doctor) => "Run Gentrail doctor health checks?".into(),
                Some(Confirmation::SaasLogin) => {
                    format!("Connect {} to Gentrail SaaS?", self.saas_agent.label())
                }
                Some(Confirmation::SaasDisconnect) => {
                    format!("Disconnect {} from Gentrail SaaS?", self.saas_agent.label())
                }
                None => unreachable!("pending confirmation"),
            };
            lines.push(Line::styled(question, bold));
            if content.height >= 5 {
                lines.push(Line::default());
            }
        }
        if self.page == Page::Hooks && self.confirmation.is_none() {
            if split {
                lines.push(Line::styled(
                    "Active guards & 7-day activity",
                    section_style(palette),
                ));
            }
            let mut rows: Vec<Vec<(String, Color)>> = Vec::new();
            for agent in hooks::Agent::ALL {
                let name = agent.label();
                let status = self
                    .hook_status
                    .as_ref()
                    .ok()
                    .and_then(|statuses| statuses.iter().find(|status| status.agent == agent));
                let (state, mode, color) = match status {
                    Some(status) => (
                        match status.state {
                            hooks::State::Absent => "Not installed",
                            hooks::State::Configured => "Installed",
                            hooks::State::Modified => "Modified",
                        },
                        status.mode.map(mode_label).unwrap_or("—"),
                        match status.state {
                            hooks::State::Absent => palette.muted,
                            hooks::State::Configured => palette.success,
                            hooks::State::Modified => palette.warning,
                        },
                    ),
                    None => ("Unavailable", "—", palette.warning),
                };
                rows.push(vec![
                    (name.into(), palette.text),
                    (state.into(), color),
                    (mode.into(), color),
                ]);
            }
            if content.height < 9 || !self.output.is_empty() && content.height < 11 {
                for row in rows {
                    lines.push(Line::from(vec![
                        Span::styled(format!("{:<19}", row[0].0), bold),
                        Span::styled(format!("{:<16}", row[1].0), Style::default().fg(row[1].1)),
                        Span::styled(row[2].0.clone(), muted),
                    ]));
                }
            } else {
                lines.extend(table_lines(
                    palette,
                    &["AGENT", "GUARDS", "MODE"],
                    &rows,
                    TableLayout::Labels,
                ));
            }
            if content.height >= 12
                && let Some(Ok(week)) = &self.activity
            {
                let mut totals = crate::activity::Counts::default();
                for row in &week.dashboard.agents {
                    totals.add(&row.counts);
                }
                lines.push(Line::default());
                if totals.checks() == 0 {
                    lines.push(Line::styled(
                        "Last 7 days: no guard triggers recorded yet.",
                        muted,
                    ));
                } else {
                    lines.push(Line::from(vec![
                        Span::styled("Last 7 days: ", muted),
                        Span::styled(format_count(totals.checks()), bold),
                        Span::styled(" checks · ", muted),
                        Span::styled(format_count(totals.blocked), bold),
                        Span::styled(" blocked · ", muted),
                        Span::styled(format_count(week.dashboard.rule_blocks), bold),
                        Span::styled(" rule triggers", muted),
                    ]));
                }
                lines.extend(saas_status_lines(palette, &configuration.home));
            }
        }
        if self.page == Page::Activity
            && self.confirmation.is_none()
            && split
            && content.width >= 60
            && content.height >= 16
            && let Some(Ok(data)) = &self.activity
        {
            draw_activity_dashboard(data, palette, frame, content, &self.output);
            self.height = content.height;
            let stride = if usize::from(controls.height) >= commands.len() * 2 {
                2
            } else {
                1
            };
            for (index, (label, command)) in commands.into_iter().enumerate() {
                if matches!(command, Command::Back) {
                    continue;
                }
                let line = palette.list_line(index == self.selected, None, label);
                let target = Rect::new(
                    controls.x,
                    controls.y + index as u16 * stride,
                    controls.width,
                    1,
                )
                .intersection(controls);
                frame.render_widget(line, target);
                self.targets.push((target, index, command));
            }
            return;
        }
        if self.page == Page::Activity && self.confirmation.is_none() {
            if !self.output.is_empty() {
                lines.push(Line::styled(self.output.clone(), bold));
            }
            match &self.activity {
                Some(Ok(data)) => lines.extend(activity_lines(data, palette, content.width)),
                _ => lines.push(Line::styled(
                    "Cannot read local counters. Check permissions.",
                    muted,
                )),
            }
        }
        let details = match self.page {
            Page::Activity
                if matches!(
                    self.confirmation,
                    Some(Confirmation::Repair(_) | Confirmation::ChooseRepairAgent)
                ) =>
            {
                vec![
                    Line::raw("Point protection at this Gentrail executable for all projects."),
                    Line::raw("Keep the current mode. Restart the agent and review hook trust."),
                ]
            }
            Page::Activity | Page::Hooks
                if matches!(self.confirmation, Some(Confirmation::Modes(_))) =>
            {
                vec![Line::raw(
                    "Review and save one agent at a time. Changes apply across projects.",
                )]
            }
            Page::Activity | Page::Hooks if self.confirmation.is_some() => {
                let mut details = Vec::new();
                if let Some(Confirmation::ChangeMode(agent, mode)) = self.confirmation {
                    if let Ok((_, path)) = crate::guard::paths(agent, configuration.hook_home()) {
                        details.push(Line::raw(format!(
                            "Configuration: {}",
                            path.to_string_lossy()
                                .chars()
                                .filter(|ch| !ch.is_control())
                                .collect::<String>()
                        )));
                    }
                    details.push(Line::raw(match mode {
                        ProtectionMode::Off => "Remove sensitive data protection. Rule hooks stay unchanged.",
                        ProtectionMode::Ask if matches!(agent, hooks::Agent::Pi | hooks::Agent::Omp) => "Ask about prompts, tool calls and results. Approved text can stay in history. Without an interactive UI, matches are withheld.",
                        ProtectionMode::Ask => "Ask about tool calls only. Approved text can stay in history. Matching prompts and supported results stay blocked.",
                        ProtectionMode::Tokenize => "Mask prompt and result text, not tool arguments. No Presidio. The token map disappears at session end.",
                        ProtectionMode::Warn => "Warn about matches but send the original text unchanged.",
                        ProtectionMode::Redact => "Replace matches in prompts and results. Original text cannot be restored.",
                        ProtectionMode::Block => "Withhold sensitive prompts and supported tool inputs and results.",
                    }));
                    if !matches!(mode, ProtectionMode::Off | ProtectionMode::Tokenize) {
                        details.push(Line::raw(
                            "If enabled for hooks, Presidio receives text for checking.",
                        ));
                    }
                    if agent == hooks::Agent::Claude && mode != ProtectionMode::Off {
                        details.push(Line::raw("Only Bash and Read results are covered. Tool inputs may already be in model history."));
                    }
                    if matches!(agent, hooks::Agent::Pi | hooks::Agent::Omp) {
                        details.push(Line::raw(
                            "If pi and omp share a profile, this affects both.",
                        ));
                    }
                }
                details
            }
            Page::Activity => Vec::new(),
            Page::Hooks if split => vec![
                Line::raw(""),
                Line::styled("Before you apply", section_style(palette)),
                Line::raw(match commands[self.selected].1 {
                    Command::Scope => {
                        "Switch between this directory, this repository, and all projects. No hooks change until you apply them."
                    }
                    Command::Mode | Command::Install => match self.mode {
                        Mode::Observe => {
                            "Record only logs rule matches without blocking the agent."
                        }
                        Mode::Enforce => {
                            "Enforce can block actions that violate a rule. Review the scope before applying."
                        }
                    },
                    Command::Remove => {
                        "Removing rule hooks leaves sensitive data protection unchanged."
                    }
                    Command::Modes => {
                        "Sensitive data protection is separate from rule hooks. Its settings apply across projects."
                    }
                    Command::ReplayRules => {
                        "Replays saved local CEL rules against session history and the 8-case fault suite."
                    }
                    Command::CustomReplay => {
                        "Test a custom CEL expression against local session history and the 8-case fault suite."
                    }
                    Command::Doctor => {
                        "Inspect local binaries, sessions, hooks, instruction files, and optional SaaS access."
                    }
                    _ => {
                        "Installed means configured. Restart the agent and check that it trusts the hook."
                    }
                }),
            ],
            Page::Hooks => Vec::new(),
            Page::Agent if self.agents.is_empty() => vec![Line::raw(
                "No agent available. You can still review changes locally.",
            )],
            Page::Agent => vec![
                Line::raw(
                    if self.implementation.is_some() && self.confirmation.is_some() {
                        "The agent can read project files. Approve edits separately."
                    } else if self.review.is_some() && self.confirmation.is_some() {
                        "Review the scan summary here, without opening another terminal."
                    } else if self.implementation.is_some() {
                        "Choose a reviewer to discuss your selection before approval."
                    } else {
                        "Choose an agent to review your scan."
                    },
                ),
                Line::raw(if self.implementation.is_some() {
                    "Your provider may receive project context and the proposal."
                } else if self.review.is_some() {
                    "The agent sends the review to its provider. Tools are disabled."
                } else {
                    "The agent can use its own permissions, tools and provider."
                }),
            ],
            Page::Pii => vec![
                Line::raw(match self.presidio {
                    Ok(Some(_)) => "Check and redact send the full input to local Presidio.",
                    Ok(None) => "Enter text locally. Input is hidden.",
                    Err(_) => "Cannot read PII settings. Checks unavailable.",
                }),
                Line::raw(format!(
                    "Input: {} bytes{}",
                    self.input.len(),
                    if self.editing { "    Editing" } else { "" }
                )),
                Line::raw("Checks email, SSNs, cards, phones, IBANs and placeholders."),
            ],
            Page::Connect if self.confirmation.is_some() => Vec::new(),
            Page::Connect => vec![
                Line::raw("Preview your last scan, connect SaaS, or check for updates."),
                Line::raw("  The preview stays local. It contains only counts and dates."),
                Line::raw(
                    "  Update checks and SaaS login contact the network only after confirmation.",
                ),
            ],
        };
        for (index, line) in details.into_iter().enumerate() {
            let style = if index == 0 && self.confirmation.is_none() {
                bold
            } else {
                muted
            };
            lines.push(line.style(style));
        }
        if self.page == Page::Connect && self.confirmation.is_none() {
            lines.extend(saas_status_lines(palette, &configuration.home));
        }
        if self.page == Page::Hooks && self.confirmation.is_none() && self.editing {
            lines.push(Line::default());
            lines.push(Line::styled(
                "Custom CEL expression",
                section_style(palette),
            ));
            let prompt = if self.cel_input.is_empty() {
                Line::from(vec![
                    Span::styled(
                        "> ",
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled("e.tool_name == 'Bash'", muted),
                ])
            } else {
                Line::from(vec![
                    Span::styled(
                        "> ",
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(self.cel_input.clone(), bold),
                    Span::styled("▏", Style::default().fg(palette.accent)),
                ])
            };
            lines.push(prompt);
        }
        if self.page == Page::Hooks {
            if let Err(error) = &self.hook_status {
                lines.push(Line::styled(
                    error.clone(),
                    Style::default().fg(palette.warning),
                ));
            }
            if matches!(
                self.confirmation,
                Some(Confirmation::Install(_) | Confirmation::Remove)
            ) {
                let root = match &self.scope {
                    Scope::User => &configuration.home,
                    Scope::Repo(root) | Scope::Dir(root) => root,
                };
                lines.push(Line::raw(format!(
                    "Scope: {} · {}",
                    self.scope.name(),
                    root.to_string_lossy()
                        .chars()
                        .filter(|character| !character.is_control())
                        .collect::<String>()
                )));
            }
        }
        if let Some(Confirmation::Install(mode)) = &self.confirmation {
            lines.push(Line::raw(match mode {
                Mode::Observe => "Record only logs locally. Restart agents after applying.",
                Mode::Enforce => {
                    "Enforce can block tool calls. Restart agents and review trust prompts."
                }
            }));
        }
        if let Some(Confirmation::Update) = &self.confirmation {
            lines.push(Line::styled(
                "No session data is sent. Check only reads release metadata.",
                Style::default().fg(palette.warning),
            ));
            lines.push(Line::raw(
                "Install downloads the latest release and verifies its SHA-256 checksum before replacing this binary.",
            ));
        }
        if let Some(Confirmation::Doctor) = &self.confirmation {
            lines.push(Line::raw(
                "Offline check stays local and inspects binaries, sessions, hooks, and instruction files.",
            ));
            lines.push(Line::raw(
                "Online check also contacts your configured SaaS endpoint to verify credentials.",
            ));
        }
        if let Some(Confirmation::SaasLogin) = &self.confirmation {
            lines.push(Line::raw(format!(
                "Opens browser approval on {SAAS_DEFAULT_ORIGIN}."
            )));
            lines.push(Line::raw(
                "Credentials are saved locally. No session transcripts are uploaded during login.",
            ));
        }
        if let Some(Confirmation::SaasDisconnect) = &self.confirmation {
            lines.push(Line::raw(
                "Removes the saved local SaaS connection and API key for this agent.",
            ));
            lines.push(Line::raw("Local history and rule hooks stay unchanged."));
        }
        if self.page != Page::Activity && self.confirmation.is_none() && !self.output.is_empty() {
            lines.push(Line::raw(""));
            lines.extend(self.output.lines().map(|line| {
                Line::raw(
                    line.chars()
                        .filter(|character| !character.is_control())
                        .collect::<String>(),
                )
            }));
        }
        let content = if self.confirmation.is_some() && content.height >= 9 {
            let border = panel(palette, "Confirmation");
            let inner = border.inner(content);
            let height = wrapped_height(&lines, inner.width).min(inner.height);
            let content = Rect {
                height: height + (content.height - inner.height),
                ..content
            };
            frame.render_widget(border, content);
            Rect { height, ..inner }
        } else {
            content
        };
        self.height = content.height;
        draw_scrolled(palette, frame, content, lines, &mut self.scroll);
        let stride = if split && usize::from(controls.height) >= commands.len() * 2 {
            2
        } else {
            1
        };
        let first = (self.selected + 1).saturating_sub(usize::from(controls.height));
        for (index, (label, command)) in commands
            .into_iter()
            .enumerate()
            .skip(first)
            .take(usize::from(controls.height))
        {
            if split && matches!(command, Command::Back) {
                continue;
            }
            let label = match command {
                Command::ChangeMode(agent, mode) => mode.agent_label(agent),
                Command::Scope => format!(
                    "Scope: {}",
                    match self.scope {
                        Scope::User => "All projects",
                        Scope::Dir(_) => "This directory",
                        Scope::Repo(_) => "This repository",
                    }
                ),
                Command::Mode => format!("Mode: {}", mode_label(self.mode)),
                Command::SaasAgent => format!("SaaS agent: {}", self.saas_agent.label()),
                Command::HistoryWindow => {
                    format!("History window: {}", self.history_window.label())
                }
                Command::ToolArgs => format!("Tool arguments: {}", self.tool_args.label()),
                _ => label.into(),
            };
            let (line, target_width) = if self.has_overview() {
                (
                    palette.list_line(index == self.selected, None, label),
                    controls.width,
                )
            } else {
                let line = palette.action_line(
                    index == self.selected,
                    &if index < 9 {
                        format!("{}. {label}", index + 1)
                    } else {
                        format!("   {label}")
                    },
                );
                let width = line.width() as u16;
                (line, width)
            };
            let target = Rect::new(
                controls.x,
                controls.y + (index - first) as u16 * stride,
                target_width,
                1,
            )
            .intersection(controls);
            frame.render_widget(line, target);
            self.targets.push((target, index, command));
        }
    }
}
