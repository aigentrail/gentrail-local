use super::*;
use gentrail_core::analysis::{Analysis, Finding, Recommendation, State};
use gentrail_guard::test_rule::{Policy, Stage, Tool};
use std::collections::BTreeSet;
use std::path::Path;

#[cfg(test)]
#[path = "recommendations_tests.rs"]
mod tests;

#[derive(Default)]
enum Presentation {
    #[default]
    List,
    Detail(Box<Review>),
}

#[derive(Clone, Copy, PartialEq)]
enum Origin {
    Suggestions,
    Tracked,
}

struct Review {
    removal_label: &'static str,
    origin: Origin,
    rule: Option<Result<Policy, String>>,
    hook_status: Option<String>,
    id: String,
    preview: Result<gentrail_core::artifact::Preview, String>,
    impact: Option<String>,
    tracked: bool,
    draft: Option<String>,
    verification: Option<&'static str>,
    show_evidence: bool,
    guardrail: Option<Guardrail>,
}

/// A generated CEL rule. Replay runs only on request, and the rule is written
/// only after the preview has been shown.
enum Guardrail {
    Candidate,
    Preview(fix::GuardrailPreview),
    Done(Result<String, String>),
}

// On short terminals keep the entire document in one scrollable viewport.
fn draw_section(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    lines: &[Line<'static>],
    section: std::ops::Range<usize>,
) -> bool {
    let text = |rows: &[Line<'static>]| Paragraph::new(rows.to_vec()).wrap(Wrap { trim: false });
    let above = text(&lines[..section.start]);
    let content = text(&lines[section.start + 1..section.end]);
    let below = text(&lines[section.end..]);
    let border = panel(palette, &lines[section.start].to_string()).padding(COMPACT_PADDING);
    let inner = border.inner(area);
    let top = above.line_count(area.width);
    let height = content.line_count(inner.width) + usize::from(area.height - inner.height);
    if top + height + below.line_count(area.width) > usize::from(area.height) {
        return false;
    }
    let [context, panel, notes] = Layout::vertical([
        Constraint::Length(top as u16),
        Constraint::Length(height as u16),
        Constraint::Min(0),
    ])
    .areas(area);
    frame.render_widget(above, context);
    frame.render_widget(content.block(border), panel);
    frame.render_widget(below, notes);
    true
}

impl Review {
    fn has_rule(&self) -> bool {
        matches!(&self.rule, Some(Ok(rule)) if rule.current.is_some())
    }

    fn guardrail_lines(&self, palette: &Palette) -> Vec<Line<'static>> {
        let muted = Style::default().fg(palette.muted);
        match &self.guardrail {
            None | Some(Guardrail::Candidate) => Vec::new(),
            Some(Guardrail::Preview(preview)) => vec![
                Line::raw(""),
                Line::styled(
                    format!(
                        "Guardrail rule · {} {}",
                        preview.rule.action.as_str(),
                        preview.rule.name
                    ),
                    Style::default()
                        .fg(palette.text)
                        .add_modifier(Modifier::BOLD),
                ),
                Line::styled(preview.rule.expression.clone(), muted),
                Line::raw(preview.summary()),
            ],
            Some(Guardrail::Done(Ok(message))) => vec![
                Line::raw(""),
                Line::styled(message.clone(), Style::default().fg(palette.success)),
            ],
            Some(Guardrail::Done(Err(error))) => vec![
                Line::raw(""),
                Line::styled(
                    format!("Rule not added: {error}"),
                    Style::default().fg(palette.warning),
                ),
            ],
        }
    }

    fn guardrail_step(&mut self, configuration: &Configuration, item: &Recommendation) {
        self.guardrail = match self.guardrail.take() {
            Some(Guardrail::Candidate) => match fix::guardrail_preview(&configuration.home, item) {
                Ok(preview) => preview.map(Guardrail::Preview),
                Err(error) => Some(Guardrail::Done(Err(error))),
            },
            Some(Guardrail::Preview(preview)) => Some(Guardrail::Done(
                gentrail_guard::session_guard::install_rule(
                    &configuration.home,
                    &configuration.scope,
                    &preview.rule,
                )
                .map(|installed| match installed {
                    gentrail_guard::session_guard::RuleInstall::Installed { path, total_rules } => {
                        format!(
                            "Added {} to {} as a reminder. {total_rules} rules in total.",
                            preview.rule.name,
                            path.display()
                        )
                    }
                    gentrail_guard::session_guard::RuleInstall::Present { name, .. } => {
                        format!("Already covered by {name}. rules.json is unchanged.")
                    }
                }),
            )),
            other => other,
        };
    }
    fn results(
        &self,
        item: &Recommendation,
        palette: &Palette,
    ) -> (Vec<Line<'static>>, std::ops::Range<usize>) {
        let heading = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let muted = Style::default().fg(palette.muted);
        let result = self
            .impact
            .as_deref()
            .unwrap_or("Tracking stopped. Your files are unchanged.");
        if let Some(Ok(rule)) = &self.rule
            && let Some(stage) = rule.current
        {
            let mut lines = vec![
                Line::styled(format!("{} · {}", item.agent, rule.description()), heading),
                Line::styled(format!("Gentrail rule · {}", stage.label()), muted),
                Line::default(),
            ];
            if let Some(status) = &self.hook_status {
                lines.extend(status.lines().map(|line| Line::raw(line.to_owned())));
            }
            if stage == Stage::Warn {
                lines.push(Line::styled(
                    "Retries compare the next shell call, not whether it passed.",
                    muted,
                ));
            }
            lines.push(Line::default());
            return Self::result_section(lines, result, item, heading, muted);
        }
        let mut lines = vec![
            Line::styled(display_text(item.suggestion()), heading),
            Line::styled(display_text(&item.agent), muted),
            Line::default(),
        ];
        if let Some(Err(error)) = &self.rule {
            lines.push(Line::styled(
                error.clone(),
                Style::default().fg(palette.warning),
            ));
        }
        if let Ok(preview) = &self.preview
            && preview.installed
        {
            let change = if let Some(skill) = item.skill() {
                format!("Installed skill: {skill}")
            } else if item.agent == "Claude Code" {
                "Added to CLAUDE.md".into()
            } else {
                "Added to AGENTS.md".into()
            };
            lines.push(Line::styled(change, heading));
            let body = preview.revision.as_deref().unwrap_or(&item.action);
            lines.extend(body.lines().map(|line| Line::raw(display_text(line))));
        } else {
            lines.push(Line::styled(
                "No verified file change. Gentrail only tracks session activity.",
                muted,
            ));
        }
        lines.push(Line::default());
        let (mut lines, section) = Self::result_section(lines, result, item, heading, muted);
        if self.tracked {
            lines.extend([
                Line::default(),
                Line::styled(
                    "Stop tracking to end measurement without removing the change.",
                    muted,
                ),
            ]);
        }
        (lines, section)
    }

    fn result_section(
        mut lines: Vec<Line<'static>>,
        result: &str,
        item: &Recommendation,
        heading: Style,
        muted: Style,
    ) -> (Vec<Line<'static>>, std::ops::Range<usize>) {
        let start = lines.len();
        lines.push(Line::styled("Results since the change", heading));
        lines.extend(result.lines().map(|line| Line::raw(line.to_owned())));
        let range = start..lines.len();
        lines.extend([
            Line::default(),
            Line::styled("What counts as a match", heading),
            Line::styled(format!("  {}", item.tracked_pattern()), muted),
        ]);
        (lines, range)
    }

    fn load(
        configuration: &Configuration,
        item: &Recommendation,
        analysis: &Analysis,
        origin: Origin,
    ) -> Self {
        let home = &configuration.home;
        let scope = &configuration.scope;
        let (impact, tracked) = gentrail_core::history::History::open(home)
            .and_then(|history| {
                let impact = gentrail_core::impact::comparison(
                    &history,
                    scope,
                    &item.id,
                    analysis.window_end_exclusive,
                )?;
                let tracked = impact.is_some();
                Ok((impact.map(|impact| impact.text()), tracked))
            })
            .unwrap_or_else(|_| (Some("Tracking unavailable.".into()), false));
        let rule = Tool::for_item(item)
            .map(|tool| Policy::load(home, scope, tool))
            .filter(|result| {
                result.as_ref().ok().is_none_or(|p| {
                    p.current.is_some()
                        || p.tool
                            .eligible(analysis.diagnostics.replay[p.tool as usize])
                })
            });
        let hook_status = rule
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .filter(|p| p.current.is_some())
            .map(|p| {
                format!(
                    "{}\n{}",
                    p.audit().unwrap_or_else(|e| e),
                    p.hook_status(configuration.hook_home(), scope)
                )
            });
        Self {
            removal_label: if item.skill().is_some() {
                "Remove skill…"
            } else {
                "Remove instructions…"
            },
            rule,
            hook_status,
            origin,
            id: item.id.clone(),
            preview: gentrail_core::artifact::preview(home, scope, item),
            impact,
            tracked,
            draft: None,
            verification: None,
            show_evidence: false,
            guardrail: fix::guardrail_candidate(item)
                .filter(|_| Tool::for_item(item).is_none())
                .map(|_| Guardrail::Candidate),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Command {
    Filter(State),
    Open(usize),
    Toggle(usize),
    ToggleAll,
    Implement,
    Back,
    Previous,
    Next,
    Fix,
    Analyze,
    ScanDetails,
    Dismiss,
    Priorities,
    Change,
    Rule(Stage),
    Draft,
    Evidence,
    Track,
    Guardrail,
}

pub(super) enum Outcome {
    Direct(Vec<usize>, implementation::Operation),
    Analyze,
    Continue,
    Implement {
        prompt: String,
        task: actions::Implementation,
    },
    View(View),
}

pub(super) struct Panel {
    pub(super) reviewer: Option<fix::Agent>,
    pub(super) agent_review: Option<review::Review>,
    // Indices refer to the scan, not the sorted or filtered list. A rescan replaces the panel.
    checked: BTreeSet<usize>,
    batch_note: Option<String>,
    order: Vec<usize>,
    grouped: bool,
    action: usize,
    preview_evidence: bool,
    preview_visible: bool,
    picker: Option<priorities::Picker>,
    filter: State,
    list: ListState,
    presentation: Presentation,
    scroll: u16,
    error: Option<String>,
    targets: Vec<(Rect, Command)>,
    viewport: Rect,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            reviewer: None,
            agent_review: None,
            checked: BTreeSet::new(),
            batch_note: None,
            order: Vec::new(),
            grouped: false,
            action: 0,
            preview_evidence: false,
            preview_visible: false,
            picker: None,
            filter: State::Open,
            list: ListState::default().with_selected(Some(0)),
            presentation: Presentation::List,
            scroll: 0,
            error: None,
            targets: Vec::new(),
            viewport: Rect::default(),
        }
    }
}

impl Panel {
    pub(super) fn verify(&mut self, analysis: &mut Analysis, configuration: &Configuration) {
        let Some(index) = self.selected_index(analysis) else {
            return;
        };
        let Presentation::Detail(review) = &mut self.presentation else {
            return;
        };
        let was_missing = review.preview.as_ref().is_ok_and(|p| !p.installed);
        let item = &analysis.recommendations[index];
        review.preview =
            gentrail_core::artifact::preview(&configuration.home, &configuration.scope, item);
        self.error = None;
        review.verification = Some(match &review.preview {
            Ok(p) if p.installed && was_missing => {
                if let Err(error) = gentrail_core::impact::track(
                    &configuration.home,
                    &configuration.scope,
                    item,
                    analysis.window_end_exclusive,
                ) {
                    self.error = Some(error);
                    "Matching guidance found. Tracking unavailable."
                } else {
                    **review = Review::load(configuration, item, analysis, review.origin);
                    self.checked.remove(&index);
                    analysis.ranking.applied.insert(item.id.clone());
                    "New guidance verified. Tracking future scans."
                }
            }
            Ok(p) if p.installed => "Matching guidance already present. No new change verified.",
            _ => "Change not verified. Check the agent’s diff before tracking.",
        });
        review.show_evidence = false;
        self.action = 0;
        self.scroll = 0;
        self.invalidate();
    }

    pub(super) fn verify_batch(
        &mut self,
        missing: Vec<usize>,
        analysis: &mut Analysis,
        configuration: &Configuration,
    ) {
        let total = self.checked.len();
        let mut tracking_failed = false;
        for index in missing {
            let item = &analysis.recommendations[index];
            if gentrail_core::artifact::preview(&configuration.home, &configuration.scope, item)
                .is_ok_and(|preview| preview.installed)
            {
                if gentrail_core::impact::track(
                    &configuration.home,
                    &configuration.scope,
                    item,
                    analysis.window_end_exclusive,
                )
                .is_ok()
                {
                    self.checked.remove(&index);
                    analysis.ranking.applied.insert(item.id.clone());
                } else {
                    tracking_failed = true;
                }
            }
        }
        self.list = ListState::default().with_selected(Some(0));
        self.invalidate();
        let tracked = total - self.checked.len();
        self.batch_note = Some(if tracking_failed {
            format!("Tracked {tracked} of {total}. Could not track some changes.")
        } else if tracked == total {
            format!("Verified and tracking {tracked} of {total}.")
        } else {
            format!("Verified {tracked} of {total}. Check the remaining changes manually.")
        });
    }

    pub(super) fn heading(&self) -> String {
        if self.tracked_detail() {
            return "gentrail / Tracked changes / Results".into();
        }
        let unit = if self.grouped {
            "Harness finding"
        } else {
            "Suggestion"
        };
        format!(
            "gentrail / {unit} {} of {}",
            self.list.selected().unwrap_or(0) + 1,
            self.order.len()
        )
    }

    fn actions(&self, review: &Review) -> Vec<(String, Command)> {
        let mut actions = Vec::new();
        let installed = review.preview.as_ref().is_ok_and(|p| p.installed);
        if let Some(Ok(rule)) = &review.rule {
            if let Some(current) = rule.current {
                let next = current.next();
                actions.push((
                    format!("Review rule · {} → {}", current.label(), next.label()),
                    Command::Rule(next),
                ));
                if let Some(agent) = self.reviewer
                    && current != Stage::Disabled
                {
                    actions.push((
                        format!("Edit reminder with {}", agent.label()),
                        Command::Rule(current),
                    ));
                }
                if current == Stage::Warn {
                    actions.push(("Track only…".into(), Command::Rule(Stage::Observe)));
                }
                if current != Stage::Disabled {
                    actions.push(("Disable rule".into(), Command::Rule(Stage::Disabled)));
                }
                actions.push(("Remove rule…".into(), Command::Rule(Stage::Remove)));
                return actions;
            }
            if review.origin == Origin::Suggestions
                && !review.tracked
                && !installed
                && self.filter == State::Open
            {
                actions.push(("Review rule".into(), Command::Rule(Stage::Warn)));
            }
        }
        if review.origin == Origin::Tracked {
            actions.push((
                if review.tracked {
                    "Back to tracked changes"
                } else {
                    "Back to results"
                }
                .into(),
                Command::Back,
            ));
            if installed && review.preview.as_ref().is_ok_and(|p| p.owned) {
                actions.push((review.removal_label.into(), Command::Change));
            }
            return actions;
        }
        let next = if self.list.selected().unwrap_or(0) + 1 == self.order.len() {
            "Back to suggestions"
        } else if installed || review.tracked {
            if self.grouped {
                "Next finding"
            } else {
                "Next suggestion"
            }
        } else if self.grouped {
            "Skip this finding"
        } else {
            "Skip this suggestion"
        };
        if self.filter == State::Open && !installed && !review.tracked {
            let agent = (
                format!(
                    "Review with {}",
                    self.reviewer.map_or("an agent", fix::Agent::label)
                ),
                Command::Fix,
            );
            let local = if review.preview.as_ref().is_ok_and(|p| p.owned) {
                ("Review direct change".into(), Command::Change)
            } else {
                ("Save draft".into(), Command::Draft)
            };
            if !actions.is_empty() {
                if self.reviewer.is_none() {
                    actions.push(agent);
                }
                if !review.preview.as_ref().is_ok_and(|p| p.owned) {
                    actions.push(local);
                }
            } else if self.reviewer.is_some() {
                actions.extend([agent, local]);
            } else {
                actions.extend([local, agent]);
            }
        }
        actions.push((next.into(), Command::Next));
        if installed && review.preview.as_ref().is_ok_and(|p| p.owned) {
            actions.push((review.removal_label.into(), Command::Change));
        }
        actions
    }

    pub(super) fn picking(&self) -> bool {
        self.picker.is_some()
    }
    pub(super) fn commands(&self) -> Vec<(&'static str, KeyCode)> {
        use KeyCode::Char;
        let mut rows = Vec::new();
        if let Presentation::Detail(review) = &self.presentation {
            if review.origin == Origin::Suggestions && self.filter == State::Open && !review.tracked
            {
                rows.extend([("Save draft", Char('s')), ("Review with agent", Char('g'))]);
                if matches!(review.guardrail, Some(Guardrail::Candidate)) {
                    rows.push(("Preview guardrail rule", Char('l')));
                } else if matches!(review.guardrail, Some(Guardrail::Preview(_))) {
                    rows.push(("Add guardrail rule", Char('l')));
                }
            }
            if !review.has_rule() {
                rows.push((
                    if review.tracked {
                        "Stop tracking"
                    } else {
                        "Track manual change"
                    },
                    Char('t'),
                ));
            }
            rows.push((
                if review.show_evidence {
                    if review.origin == Origin::Tracked {
                        "Show results"
                    } else {
                        "Show proposal"
                    }
                } else {
                    "Show evidence"
                },
                Char('e'),
            ));
        } else {
            if self.filter == State::Open {
                rows.push(("Select or clear all", Char('a')));
                if !self.checked.is_empty() {
                    rows.push(("Review selected", Char('i')));
                }
            }
            rows.extend([
                ("Next filter", Char(']')),
                ("Previous filter", Char('[')),
                ("Priorities", Char('p')),
                ("Review scan with agent", Char('g')),
            ]);
        }
        if self.filter != State::Resolved && !self.tracked_detail() {
            rows.push((
                if self.filter == State::Open {
                    "Dismiss"
                } else {
                    "Restore"
                },
                Char('d'),
            ));
        }
        rows
    }
    pub(super) fn in_detail(&self) -> bool {
        matches!(self.presentation, Presentation::Detail(_))
    }

    fn setup(&mut self, analysis: &Analysis) {
        self.picker = Some(priorities::Picker::new(
            priorities::Field::Priorities,
            &onboarding::Profile {
                goals: analysis.ranking.priorities.clone().unwrap_or_default(),
                ..Default::default()
            },
            priorities::Purpose::Scan,
            &[],
        ));
        self.error = None;
        self.invalidate();
    }

    pub(super) fn draw_setup(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        tabs: Rect,
        body: Rect,
        footer: Rect,
    ) -> bool {
        let Some(picker) = &mut self.picker else {
            return false;
        };
        frame.render_widget(
            Paragraph::new("Suggestion priorities").style(
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            tabs,
        );
        picker.draw_page(palette, frame, body, footer);
        true
    }

    fn choose(&mut self, choice: priorities::Choice, analysis: &mut Analysis, home: &Path) {
        let Some(picker) = self.picker.take() else {
            return;
        };
        if !matches!(choice, priorities::Choice::Save) {
            return;
        }
        let mut profile = onboarding::Profile::default();
        picker.apply(&mut profile);
        let goals = profile.goals;
        if let Err(error) = gentrail_core::preferences::save(home, &goals) {
            self.error = Some(error);
            return;
        }
        analysis.ranking.priorities = Some(goals);
        self.list = ListState::default().with_selected(Some(0));
        self.presentation = Presentation::List;
    }

    pub(super) fn invalidate(&mut self) {
        self.targets.clear();
        self.viewport = Rect::default();
    }

    pub(super) fn poll_review(&mut self, analysis: &Analysis) {
        if !self.streaming() {
            return;
        }
        let on_action = !self.in_detail()
            && self.list.selected().is_some_and(|pos| {
                self.list_commands(analysis).get(pos) == Some(&Command::Implement)
            });
        if let Some(review) = &mut self.agent_review {
            review.poll(analysis);
        }
        if on_action {
            self.list.select(Some(self.indices(analysis).len()));
        }
    }
    fn streaming(&self) -> bool {
        self.agent_review
            .as_ref()
            .is_some_and(review::Review::running)
    }
    fn suggestion(&self, item: &Recommendation) -> Option<&review::Suggestion> {
        if item.state != State::Open {
            return None;
        }
        self.agent_review
            .as_ref()?
            .suggestions
            .iter()
            .find(|s| s.problem == item.suggestion())
    }

    fn indices(&self, analysis: &Analysis) -> Vec<usize> {
        let mut ranked = Self::ranked(analysis, self.filter);
        if self.filter != State::Open {
            return ranked;
        }
        let problem = |i: usize| analysis.recommendations[i].suggestion();
        let mut seen = BTreeSet::new();
        ranked.retain(|&i| seen.insert(problem(i)));
        if let Some(review) = &self.agent_review
            && !review.in_place
        {
            let position = |i: usize| {
                review
                    .suggestions
                    .iter()
                    .position(|s| s.problem == problem(i))
            };
            if review.running() {
                ranked.retain(|&i| position(i).is_some());
            }
            ranked.sort_by_key(|&i| position(i).unwrap_or(usize::MAX));
        }
        ranked
    }

    pub(super) fn highlights(analysis: &Analysis) -> Vec<usize> {
        let mut seen = BTreeSet::new();
        Self::ranked(analysis, State::Open)
            .into_iter()
            .filter(|&i| seen.insert(analysis.recommendations[i].suggestion()))
            .take(3)
            .collect()
    }

    fn ranked(analysis: &Analysis, filter: State) -> Vec<usize> {
        let mut indices: Vec<_> = analysis
            .recommendations
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                (item.state == filter && (filter != State::Open || analysis.actionable(item)))
                    .then_some(index)
            })
            .collect();
        indices.sort_by(|left, right| {
            let left = &analysis.recommendations[*left];
            let right = &analysis.recommendations[*right];
            analysis.ranking.compare(left, right)
        });
        debug_assert!(indices.windows(2).all(|pair| {
            let goals = analysis.ranking.priorities.as_deref().unwrap_or_default();
            let preferred = |index: usize| goals.contains(&analysis.recommendations[index].goal());
            preferred(pair[0]) || !preferred(pair[1])
        }));
        indices
    }

    fn list_commands(&self, analysis: &Analysis) -> Vec<Command> {
        let mut commands: Vec<_> = self
            .indices(analysis)
            .into_iter()
            .map(Command::Open)
            .collect();
        if self.filter == State::Open {
            if !self.checked.is_empty() {
                commands.push(Command::Implement);
            } else if commands.is_empty() && analysis.sessions_by_agent.is_empty() {
                commands.push(Command::ScanDetails);
            }
        }
        commands
    }

    pub(super) fn focus(&mut self, index: usize, analysis: &Analysis) {
        let Some(item) = analysis.recommendations.get(index) else {
            return;
        };
        self.filter = item.state;
        self.presentation = Presentation::List;
        let rows = self.indices(analysis);
        let pos = rows
            .iter()
            .position(|&row| row == index || analysis.same_suggestion(row).contains(&index))
            .unwrap_or(0);
        self.list.select(Some(pos));
        self.invalidate();
    }

    pub(super) fn open(
        &mut self,
        index: usize,
        analysis: &Analysis,
        configuration: &Configuration,
    ) {
        let Some(item) = analysis.recommendations.get(index) else {
            return;
        };
        self.filter = item.state;
        if !self.in_detail() {
            let rows = self.indices(analysis);
            let count = rows.len();
            self.order = rows
                .into_iter()
                .flat_map(|i| analysis.same_suggestion(i))
                .collect();
            self.grouped = self.order.len() > count;
            if !self.order.contains(&index) {
                self.order.push(index);
            }
        }
        self.list
            .select(self.order.iter().position(|candidate| *candidate == index));
        self.show_review(Review::load(
            configuration,
            item,
            analysis,
            Origin::Suggestions,
        ));
    }

    pub(super) fn open_tracked(
        &mut self,
        index: usize,
        analysis: &Analysis,
        configuration: &Configuration,
    ) {
        let item = &analysis.recommendations[index];
        debug_assert!(analysis.ranking.applied.contains(&item.id));
        self.show_review(Review::load(configuration, item, analysis, Origin::Tracked));
    }

    fn tracked_detail(&self) -> bool {
        matches!(&self.presentation, Presentation::Detail(review) if review.origin == Origin::Tracked)
    }

    fn show_review(&mut self, review: Review) {
        self.action = 0;
        self.presentation = Presentation::Detail(Box::new(review));
        self.scroll = 0;
        self.error = None;
        self.invalidate();
    }

    pub(super) fn applied(
        &mut self,
        index: usize,
        analysis: &mut Analysis,
        configuration: &Configuration,
    ) -> Result<(), String> {
        let item = &analysis.recommendations[index];
        let preview =
            gentrail_core::artifact::preview(&configuration.home, &configuration.scope, item)?;
        if !preview.installed || !preview.owned {
            return Err("Could not verify the change on disk.".into());
        }
        self.track(index, analysis, configuration)
    }

    pub(super) fn track(
        &mut self,
        index: usize,
        analysis: &mut Analysis,
        configuration: &Configuration,
    ) -> Result<(), String> {
        let item = &analysis.recommendations[index];
        gentrail_core::impact::track(
            &configuration.home,
            &configuration.scope,
            item,
            analysis.window_end_exclusive,
        )
        .map_err(|_| "Applied, but tracking failed.".to_string())?;
        analysis.ranking.applied.insert(item.id.clone());
        self.checked.remove(&index);
        if self.in_detail()
            && !self.tracked_detail()
            && self.selected_index(analysis) == Some(index)
        {
            self.open(index, analysis, configuration);
        }
        self.invalidate();
        Ok(())
    }

    fn selected_index(&self, analysis: &Analysis) -> Option<usize> {
        match &self.presentation {
            Presentation::List => self.indices(analysis).get(self.list.selected()?).copied(),
            Presentation::Detail(review) => analysis
                .recommendations
                .iter()
                .position(|item| item.id == review.id),
        }
    }

    pub(super) fn showing_preview_evidence(&self) -> bool {
        matches!(self.presentation, Presentation::List)
            && self.preview_evidence
            && self.preview_visible
    }

    pub(super) fn draw_help(&mut self, palette: &Palette, frame: &mut Frame, area: Rect) {
        let mut help = String::new();
        match self.presentation {
            Presentation::Detail(ref review) => {
                help.push_str(if review.show_evidence {
                    "↑↓ Scroll   "
                } else if review.origin == Origin::Tracked {
                    "↑↓ Move  PgDn  "
                } else {
                    "↑↓ Move  ←→ Browse  PgDn  "
                });
                let evidence = if review.show_evidence {
                    if review.origin == Origin::Tracked {
                        "^D Results"
                    } else {
                        "e Proposal"
                    }
                } else if review.origin == Origin::Tracked {
                    "^D Details"
                } else {
                    "e Evidence"
                };
                self.targets.push((
                    Rect::new(
                        area.x + help.chars().count() as u16,
                        area.y,
                        evidence.len() as u16,
                        1,
                    )
                    .intersection(area),
                    Command::Evidence,
                ));
                help.push_str(evidence);
                help.push_str("  ");
                if !review.has_rule() {
                    let label = if review.tracked {
                        "t Stop tracking"
                    } else {
                        "t Track"
                    };
                    let x = area.x + help.chars().count() as u16;
                    self.targets.push((
                        Rect::new(x, area.y, label.len() as u16, 1).intersection(area),
                        Command::Track,
                    ));
                    help.push_str(label);
                    help.push_str("  ");
                }
                let back = "Esc";
                let x = area.x + help.chars().count() as u16;
                self.targets.push((
                    Rect::new(x, area.y, back.len() as u16, 1).intersection(area),
                    Command::Back,
                ));
                help.push_str(back);
            }
            Presentation::List => {
                if self
                    .targets
                    .iter()
                    .any(|(_, cmd)| matches!(cmd, Command::Open(_)))
                {
                    if self.preview_evidence && self.preview_visible {
                        help.push_str("e Preview  esc Back");
                    } else {
                        help.push_str("^D Details");
                        if self.filter == State::Open {
                            help.push_str("  Space Toggle  a All/none");
                            if self.preview_visible {
                                help.push_str("  e Evidence");
                            }
                            if !self.checked.is_empty() {
                                help.push_str("  ⏎ Review");
                            }
                        }
                    }
                } else if self
                    .targets
                    .iter()
                    .any(|(_, cmd)| matches!(cmd, Command::ScanDetails))
                {
                    help.push_str("Enter View scan details");
                }
            }
        }
        frame.render_widget(
            Paragraph::new(help).style(Style::default().fg(palette.muted)),
            area,
        );
    }

    pub(super) fn focus_targets(&self, targets: &mut Vec<(Focus, Rect)>, analysis: &Analysis) {
        // Lists are one tab stop. Up and down move the selection within them.
        let selected = self.selected_index(analysis);
        for &(area, command) in &self.targets {
            if matches!(command, Command::Toggle(_)) {
                continue;
            }
            if let Command::Open(index) = command
                && Some(index) != selected
            {
                continue;
            }
            let focus = match command {
                Command::Open(_) => Focus::Content,
                _ => Focus::Recommendation(command),
            };
            if !area.is_empty() && !targets.iter().any(|(target, _)| *target == focus) {
                targets.push((focus, area));
            }
        }
    }

    pub(super) fn event(
        &mut self,
        event: &Event,
        analysis: &mut Analysis,
        configuration: &Configuration,
    ) -> Option<Outcome> {
        if let Some(picker) = &mut self.picker {
            if matches!(event, Event::Key(key) if key.code == KeyCode::Char('q')) {
                return None;
            }
            if let Some(choice) = picker.event(event) {
                self.choose(choice, analysis, &configuration.home);
            }
            return Some(Outcome::Continue);
        }
        let command = match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
                KeyCode::Enter if matches!(self.presentation, Presentation::List) => {
                    if self.filter == State::Open && !self.checked.is_empty() {
                        Command::Implement
                    } else {
                        *self.list_commands(analysis).get(self.list.selected()?)?
                    }
                }
                KeyCode::Esc
                    if matches!(self.presentation, Presentation::List) && self.preview_evidence =>
                {
                    self.preview_evidence = false;
                    return Some(Outcome::Continue);
                }
                KeyCode::Esc if matches!(self.presentation, Presentation::Detail(_)) => {
                    Command::Back
                }
                KeyCode::Char(' ') if !self.in_detail() && self.filter == State::Open => {
                    Command::Toggle(self.selected_index(analysis)?)
                }
                KeyCode::Char('a') if !self.in_detail() && self.filter == State::Open => {
                    Command::ToggleAll
                }
                KeyCode::Char('i') if !self.in_detail() && self.filter == State::Open => {
                    Command::Implement
                }
                KeyCode::Char('e') if matches!(self.presentation, Presentation::List) => {
                    self.preview_evidence = !self.preview_evidence;
                    return Some(Outcome::Continue);
                }
                KeyCode::Char('p') if !self.in_detail() => Command::Priorities,
                KeyCode::Char('g') if matches!(self.presentation, Presentation::List) => {
                    Command::Analyze
                }
                KeyCode::Enter | KeyCode::Up | KeyCode::Down if matches!(&self.presentation,Presentation::Detail(r) if !r.show_evidence) =>
                {
                    let Presentation::Detail(review) = &self.presentation else {
                        return None;
                    };
                    let actions = self.actions(review);
                    if key.code == KeyCode::Enter {
                        actions.get(self.action)?.1
                    } else {
                        self.action = next_focus(
                            self.action,
                            actions.len(),
                            if key.code == KeyCode::Up {
                                KeyCode::BackTab
                            } else {
                                KeyCode::Tab
                            },
                        );
                        return Some(Outcome::Continue);
                    }
                }
                KeyCode::PageDown | KeyCode::PageUp if self.in_detail() => {
                    let step = self.viewport.height.saturating_sub(6).max(1);
                    self.scroll = if key.code == KeyCode::PageUp {
                        self.scroll.saturating_sub(step)
                    } else {
                        self.scroll.saturating_add(step)
                    };
                    return Some(Outcome::Continue);
                }
                KeyCode::Left if self.in_detail() => Command::Previous,
                KeyCode::Right if self.in_detail() => Command::Next,
                KeyCode::Char('n') if self.in_detail() => Command::Next,
                KeyCode::Char('a') => Command::Change,
                KeyCode::Char('s') if self.in_detail() => Command::Draft,
                KeyCode::Char('l') if self.in_detail() => Command::Guardrail,
                KeyCode::Char('e') => Command::Evidence,
                KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    Command::Evidence
                }
                KeyCode::Char('t') if self.in_detail() => Command::Track,
                KeyCode::Char('f' | 'g') => Command::Fix,
                KeyCode::Char('d') => Command::Dismiss,
                KeyCode::Char('[' | ']') if !self.in_detail() => {
                    let next = match (self.filter, key.code) {
                        (State::Open, KeyCode::Char(']'))
                        | (State::Resolved, KeyCode::Char('[')) => State::Dismissed,
                        (State::Dismissed, KeyCode::Char(']'))
                        | (State::Open, KeyCode::Char('[')) => State::Resolved,
                        _ => State::Open,
                    };
                    Command::Filter(next)
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.move_selection(analysis, true);
                    return Some(Outcome::Continue);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.move_selection(analysis, false);
                    return Some(Outcome::Continue);
                }
                _ if self.in_detail() && key.code != KeyCode::Char('q') => {
                    return Some(Outcome::Continue);
                }
                _ => return None,
            },
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    let position = Position::new(mouse.column, mouse.row);
                    self.targets
                        .iter()
                        .find(|(area, _)| area.contains(position))?
                        .1
                }
                MouseEventKind::ScrollDown | MouseEventKind::ScrollUp
                    if self
                        .viewport
                        .contains(Position::new(mouse.column, mouse.row)) =>
                {
                    self.move_selection(analysis, mouse.kind == MouseEventKind::ScrollDown);
                    return Some(Outcome::Continue);
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(self.activate(command, analysis, configuration))
    }

    pub(super) fn activate(
        &mut self,
        command: Command,
        analysis: &mut Analysis,
        configuration: &Configuration,
    ) -> Outcome {
        if self.tracked_detail()
            && !matches!(
                command,
                Command::Back
                    | Command::Change
                    | Command::Evidence
                    | Command::Track
                    | Command::Rule(_)
            )
        {
            return Outcome::Continue;
        }
        self.batch_note = None;
        let outcome = match command {
            Command::Filter(filter) => {
                self.filter = filter;
                self.presentation = Presentation::List;
                self.list = ListState::default().with_selected(Some(0));
                self.scroll = 0;
                self.error = None;
                Outcome::Continue
            }
            Command::Toggle(index) => {
                if let Some(position) = self
                    .indices(analysis)
                    .iter()
                    .position(|&candidate| candidate == index)
                {
                    self.list.select(Some(position));
                    let members = analysis.same_suggestion(index);
                    if members.iter().all(|i| self.checked.contains(i)) {
                        self.checked.retain(|i| !members.contains(i));
                    } else {
                        self.checked.extend(members);
                    }
                    self.error = None;
                }
                Outcome::Continue
            }
            Command::ToggleAll => {
                let indices: Vec<_> = self
                    .indices(analysis)
                    .into_iter()
                    .flat_map(|i| analysis.same_suggestion(i))
                    .collect();
                if indices.iter().all(|i| self.checked.contains(i)) {
                    self.checked.clear();
                } else {
                    self.checked.extend(indices);
                }
                self.error = None;
                Outcome::Continue
            }
            Command::Implement => {
                let indices: Vec<_> = self
                    .indices(analysis)
                    .into_iter()
                    .flat_map(|i| analysis.same_suggestion(i))
                    .filter(|i| self.checked.contains(i))
                    .collect();
                if indices.is_empty() {
                    return Outcome::Continue;
                }
                if indices.iter().any(|&i| {
                    gentrail_core::artifact::preview(
                        &configuration.home,
                        &configuration.scope,
                        &analysis.recommendations[i],
                    )
                    .is_ok_and(|preview| preview.owned && !preview.installed)
                }) {
                    return Outcome::Direct(indices, implementation::Operation::Recommended);
                }
                let items: Vec<_> = indices
                    .iter()
                    .map(|&i| &analysis.recommendations[i])
                    .collect();
                let prompt = fix::implementation_prompt(&items, &configuration.scope);
                let missing = indices
                    .iter()
                    .copied()
                    .filter(|&i| {
                        gentrail_core::artifact::preview(
                            &configuration.home,
                            &configuration.scope,
                            &analysis.recommendations[i],
                        )
                        .is_ok_and(|preview| !preview.installed)
                    })
                    .collect();
                Outcome::Implement {
                    prompt,
                    task: actions::Implementation::Batch { indices, missing },
                }
            }
            Command::Open(index) => {
                if let Some(item) = analysis.recommendations.get(index)
                    && analysis.actionable(item)
                    && !analysis.ranking.applied.contains(&item.id)
                    && gentrail_core::artifact::preview(
                        &configuration.home,
                        &configuration.scope,
                        item,
                    )
                    .is_ok_and(|preview| !preview.installed && preview.owned)
                {
                    let indices = if self.grouped {
                        analysis.same_suggestion(index)
                    } else {
                        vec![index]
                    };
                    return Outcome::Direct(indices, implementation::Operation::Recommended);
                }
                self.open(index, analysis, configuration);
                Outcome::Continue
            }
            Command::Priorities => {
                self.setup(analysis);
                Outcome::Continue
            }
            Command::Evidence => {
                if !self.in_detail()
                    && let Some(index) = self.selected_index(analysis)
                {
                    self.open(index, analysis, configuration);
                }
                if let Presentation::Detail(review) = &mut self.presentation {
                    review.show_evidence = !review.show_evidence;
                    self.scroll = 0;
                }
                Outcome::Continue
            }
            Command::Rule(stage) => {
                if let Some(index) = self.selected_index(analysis)
                    && self.in_detail()
                {
                    let operation = if let Presentation::Detail(review) = &self.presentation
                        && !review.has_rule()
                    {
                        implementation::Operation::Recommended
                    } else {
                        implementation::Operation::Rule(stage)
                    };
                    return Outcome::Direct(vec![index], operation);
                }
                Outcome::Continue
            }
            Command::Track => {
                if let Presentation::Detail(review) = &self.presentation
                    && review.has_rule()
                {
                    self.error = Some("Remove the rule to stop tracking it.".into());
                    return Outcome::Continue;
                }
                if let Some(index) = self.selected_index(analysis)
                    && let Presentation::Detail(review) = &mut self.presentation
                {
                    let item = &analysis.recommendations[index];
                    let result = if review.tracked {
                        gentrail_core::impact::untrack(
                            &configuration.home,
                            &configuration.scope,
                            item,
                        )
                    } else {
                        gentrail_core::impact::track(
                            &configuration.home,
                            &configuration.scope,
                            item,
                            analysis.window_end_exclusive,
                        )
                    };
                    match result {
                        Ok(()) => {
                            self.action = 0;
                            **review = Review::load(configuration, item, analysis, review.origin);
                            if review.tracked {
                                self.checked.remove(&index);
                                analysis.ranking.applied.insert(item.id.clone());
                            } else {
                                analysis.ranking.applied.remove(&item.id);
                            }
                            self.error = None;
                            self.scroll = 0;
                        }
                        Err(error) => self.error = Some(error),
                    }
                }
                Outcome::Continue
            }
            Command::Guardrail => {
                if let Some(index) = self.selected_index(analysis)
                    && let Presentation::Detail(review) = &mut self.presentation
                    && self.filter == State::Open
                {
                    review.guardrail_step(configuration, &analysis.recommendations[index]);
                    self.error = None;
                }
                Outcome::Continue
            }
            Command::Draft => {
                if let Some(index) = self.selected_index(analysis)
                    && let Presentation::Detail(review) = &mut self.presentation
                    && self.filter == State::Open
                {
                    match gentrail_core::artifact::draft(
                        &configuration.home,
                        &analysis.recommendations[index],
                    ) {
                        Ok(path) => {
                            review.draft = Some(path);
                            self.scroll = 0;
                            self.error = None;
                        }
                        Err(error) => self.error = Some(error),
                    }
                }
                Outcome::Continue
            }
            Command::Change => {
                if let Some(index) = self.selected_index(analysis)
                    && let Presentation::Detail(review) = &self.presentation
                    && let Ok(preview) = &review.preview
                    && preview.owned
                {
                    if preview.installed {
                        return Outcome::Direct(vec![index], implementation::Operation::Undo);
                    }
                    if review.origin == Origin::Suggestions
                        && analysis.actionable(&analysis.recommendations[index])
                    {
                        return Outcome::Direct(vec![index], implementation::Operation::Apply);
                    }
                }
                Outcome::Continue
            }
            Command::Back => {
                self.close_detail(analysis);
                self.error = None;
                Outcome::Continue
            }
            Command::Previous | Command::Next => {
                if self.in_detail()
                    && let Some(pos) = self.list.selected()
                {
                    let to = if command == Command::Previous {
                        pos.saturating_sub(1)
                    } else {
                        pos + 1
                    };
                    if let Some(&next) = self.order.get(to) {
                        self.open(next, analysis, configuration);
                    } else {
                        self.close_detail(analysis);
                    }
                }
                Outcome::Continue
            }
            Command::ScanDetails => Outcome::View(View::ScanDetails),
            Command::Analyze => Outcome::Analyze,
            Command::Fix => match self.selected_index(analysis) {
                Some(index) if analysis.actionable(&analysis.recommendations[index]) => {
                    Outcome::Implement {
                        prompt: fix::implementation_prompt(
                            &[&analysis.recommendations[index]],
                            &configuration.scope,
                        ),
                        task: actions::Implementation::Single(index),
                    }
                }
                _ => Outcome::Continue,
            },
            Command::Dismiss => {
                self.toggle_dismissed(analysis, configuration);
                Outcome::Continue
            }
        };
        self.invalidate();
        outcome
    }

    pub(super) fn close_detail(&mut self, analysis: &Analysis) {
        if self.tracked_detail() {
            self.presentation = Presentation::List;
            self.invalidate();
            return;
        }
        let row = self.selected_index(analysis).and_then(|selected| {
            self.indices(analysis)
                .into_iter()
                .position(|index| analysis.same_suggestion(index).contains(&selected))
        });
        self.presentation = Presentation::List;
        self.list.select(row.or(Some(0)));
    }
    fn move_selection(&mut self, analysis: &Analysis, down: bool) {
        match self.presentation {
            Presentation::List => {
                let commands = self.list_commands(analysis);
                let open_count = commands
                    .iter()
                    .take_while(|cmd| matches!(cmd, Command::Open(_)))
                    .count();
                let count = if open_count > 0 {
                    open_count
                } else {
                    commands.len()
                };
                self.list.select(if count == 0 {
                    None
                } else {
                    let index = self.list.selected().unwrap_or(0).min(count - 1);
                    Some(if down {
                        index.saturating_add(1).min(count - 1)
                    } else {
                        index.saturating_sub(1)
                    })
                });
            }
            Presentation::Detail(_) => {
                self.scroll = if down {
                    self.scroll.saturating_add(1)
                } else {
                    self.scroll.saturating_sub(1)
                };
            }
        }
        self.targets.clear();
    }

    fn toggle_dismissed(&mut self, analysis: &mut Analysis, configuration: &Configuration) {
        let Some(index) = self.selected_index(analysis) else {
            return;
        };
        let item = &analysis.recommendations[index];
        let dismissed = match item.state {
            State::Open => true,
            State::Dismissed => false,
            State::Resolved => return,
        };
        match gentrail_core::recommendation_state::set_dismissed_at_home(
            &configuration.home,
            &configuration.scope,
            item,
            dismissed,
        ) {
            Ok(()) => {
                self.checked.remove(&index);
                analysis.recommendations[index].state = if dismissed {
                    State::Dismissed
                } else {
                    State::Open
                };
                self.presentation = Presentation::List;
                self.scroll = 0;
                let count = self.list_commands(analysis).len();
                self.list.select(if count == 0 {
                    None
                } else {
                    Some(self.list.selected().unwrap_or(0).min(count - 1))
                });
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
        self.targets.clear();
    }

    fn draw_results(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        status: Rect,
        area: Rect,
        analysis: &Analysis,
    ) {
        let commands = self.list_commands(analysis);
        let count = commands
            .iter()
            .take_while(|cmd| matches!(cmd, Command::Open(_)))
            .count();
        let open = self.filter == State::Open;
        let muted = Style::default().fg(palette.muted);
        if open {
            if let Some(message) = self.agent_review.as_ref().and_then(review::Review::status) {
                if self.streaming() {
                    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
                    let tick = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| (d.as_millis() / 100) as usize);
                    let card_w = area.width.min(62);
                    let card_h = 7_u16.min(area.height);
                    let card_rect = Rect::new(
                        area.x + area.width.saturating_sub(card_w) / 2,
                        area.y + area.height.saturating_sub(card_h) / 3,
                        card_w,
                        card_h,
                    );
                    let card = Block::new()
                        .borders(ratatui::widgets::Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(palette.accent))
                        .padding(PANEL_PADDING);
                    let inner = card.inner(card_rect);
                    frame.render_widget(card, card_rect);
                    frame.render_widget(
                        Paragraph::new(vec![
                            Line::from(vec![
                                Span::styled(
                                    format!("{} ", FRAMES[tick % FRAMES.len()]),
                                    Style::default()
                                        .fg(palette.accent)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(
                                    message,
                                    Style::default()
                                        .fg(palette.text)
                                        .add_modifier(Modifier::BOLD),
                                ),
                            ]),
                            Line::raw(""),
                            Line::styled(
                                "Generating tailored suggestions from your scan evidence.",
                                muted,
                            ),
                        ])
                        .wrap(Wrap { trim: true }),
                        inner,
                    );
                    return;
                }
                frame.render_widget(Line::styled(message, muted), status);
            }
        } else {
            frame.render_widget(Span::styled(state_label(self.filter), muted), status);
        }
        let row = |y| Rect::new(area.x, area.y + y, area.width, 1).intersection(area);
        let mut y = 0;
        if let Some(error) = &self.error {
            frame.render_widget(
                Span::styled(display_text(error), Style::default().fg(palette.danger)),
                row(y),
            );
            y += 1;
        } else if let Some(note) = &self.batch_note {
            frame.render_widget(Span::styled(note.as_str(), muted), row(y));
            y += 1;
        }
        if open && count > 0 && !analysis.coverage.by_source.is_empty() && area.height >= 6 {
            let totals = analysis.totals();
            let sessions: u64 = analysis
                .sessions_by_agent
                .values()
                .copied()
                .map(u64::from)
                .sum();
            let fail_pct = if totals.tool_calls > 0 {
                (totals.failed_tool_calls as f64 / totals.tool_calls as f64) * 100.0
            } else {
                0.0
            };
            let bold = Style::default()
                .fg(palette.text)
                .add_modifier(Modifier::BOLD);
            let accent = Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD);
            let fail_style = if fail_pct >= 5.0 {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else if totals.failed_tool_calls > 0 {
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD)
            };
            frame.render_widget(
                Line::from(vec![
                    Span::styled(format_count(totals.tool_calls), accent),
                    Span::styled(" calls  ·  ", muted),
                    Span::styled(format_count(sessions), bold),
                    Span::styled(" sessions  ·  ", muted),
                    Span::styled(format_count(totals.failed_tool_calls), fail_style),
                    Span::styled(" failures  ·  ", muted),
                    Span::styled(format!("{fail_pct:.2}%"), fail_style),
                    Span::styled(" failure rate  ·  ", muted),
                    Span::styled("30 days", muted),
                ]),
                row(y),
            );
            y += 2;
        }
        if count == 0 {
            let hint = if !open {
                "Use [ or ] to change the filter."
            } else if analysis.sessions_by_agent.is_empty() {
                if analysis.report.coverage.files > 0 {
                    "No sessions in this project (logs found in other projects). Press p to pick a folder or scan all projects."
                } else {
                    "No local agent logs found. Press r to rescan."
                }
            } else if analysis.ranking.applied.is_empty() {
                "No open suggestions. Patterns must appear in at least two sessions."
            } else {
                "No new suggestions. See Tracked changes for results."
            };
            frame.render_widget(Span::styled(hint, muted), row(y));
            y += 2;
        }
        let content = Rect::new(
            area.x,
            area.y + y,
            area.width,
            area.height.saturating_sub(y),
        );
        if content.is_empty() || commands.is_empty() {
            return;
        }
        let selected = self.list.selected().unwrap_or(0).min(commands.len() - 1);
        self.list.select(Some(selected));
        let pinned = false;
        let mut list = content;
        let preview_index = match commands[selected] {
            Command::Open(index) => Some(index),
            _ => commands.iter().rev().find_map(|cmd| match cmd {
                Command::Open(index) => Some(*index),
                _ => None,
            }),
        };
        self.preview_visible = false;
        if open
            && content.width >= 88
            && content.height >= 14
            && let Some(index) = preview_index
        {
            self.preview_visible = true;
            let [left, _, right] = Layout::horizontal([
                Constraint::Percentage(46),
                Constraint::Length(3),
                Constraint::Fill(1),
            ])
            .areas(content);
            let show_inline_evidence = right.height >= 26;
            let card_title = if self.preview_evidence {
                " Evidence "
            } else {
                " Preview "
            };
            let panel = Block::new()
                .title(Line::styled(card_title, Style::default().fg(palette.muted)))
                .borders(ratatui::widgets::Borders::ALL)
                .border_type(ratatui::widgets::BorderType::Rounded)
                .border_style(Style::default().fg(if self.preview_evidence {
                    palette.accent
                } else {
                    palette.border
                }))
                .padding(PANEL_PADDING);
            let inner_width = right.width.saturating_sub(6).max(1);

            if self.preview_evidence {
                let item = &analysis.recommendations[index];
                let bold = Style::default()
                    .fg(palette.text)
                    .add_modifier(Modifier::BOLD);
                let finding = analysis.finding(index);
                let mut ev_lines = vec![
                    Line::styled(display_text(&item.title), bold),
                    Line::styled(summary(&finding), muted),
                    Line::raw(""),
                    Line::styled(
                        "MATCHED SESSIONS",
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Line::raw(""),
                ];
                if let Some(sample) = finding.sample() {
                    ev_lines.insert(4, Line::styled(sample, muted));
                }
                let heading = Paragraph::new(ev_lines.clone()).wrap(Wrap { trim: true });
                let rows = usize::from(right.height)
                    .saturating_sub(4 + heading.line_count(inner_width))
                    .max(1);
                ev_lines.extend(evidence_lines(
                    &finding,
                    rows,
                    if finding.members.len() == 1 {
                        "press ^D to scroll all"
                    } else {
                        "press ^D for all, then ←→ for each agent"
                    },
                    palette,
                ));
                let paragraph = Paragraph::new(ev_lines).wrap(Wrap { trim: true });
                let card_h = (paragraph.line_count(inner_width) as u16)
                    .saturating_add(4)
                    .clamp(6, right.height);
                let card_rect = Rect {
                    height: card_h,
                    ..right
                };
                let inner = panel.inner(card_rect);
                frame.render_widget(panel, card_rect);
                frame.render_widget(paragraph, inner);
                list = left;
            } else {
                let inner = panel.inner(right);
                frame.render_widget(panel, right);
                let item = &analysis.recommendations[index];
                let suggestion = self.suggestion(item);
                let reason = suggestion.map_or_else(
                    || item.reason(),
                    |s| {
                        if s.details.is_empty() {
                            s.reason.as_str()
                        } else {
                            s.details.as_str()
                        }
                    },
                );
                let proposal = match suggestion {
                    Some(s) => s.proposed_change.as_str(),
                    None => item.proposed_change(),
                };
                let bold = Style::default()
                    .fg(palette.text)
                    .add_modifier(Modifier::BOLD);
                let finding = analysis.finding(index);

                let (prio_label, prio_color) =
                    priority_badge(finding.matches, finding.sessions, palette);
                let kind_label = change_kind_label(item);
                let mut head_lines = vec![
                    Line::styled(display_text(&item.title), bold),
                    Line::from(vec![
                        Span::styled(
                            prio_label,
                            Style::default().fg(prio_color).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(" · {kind_label} · "),
                            Style::default().fg(palette.accent),
                        ),
                        Span::styled(summary(&finding), muted),
                    ]),
                    Line::raw(""),
                ];
                let about = analysis.about_line(&finding.members);
                let named = about.is_some();
                if let Some(about) = about {
                    head_lines.push(Line::raw(display_text(&about)));
                    head_lines.push(Line::raw(""));
                }
                head_lines.push(Line::raw(display_text(reason)));
                let head_para = Paragraph::new(head_lines).wrap(Wrap { trim: true });
                let head_h = if named {
                    (head_para.line_count(inner.width) as u16).max(5)
                } else {
                    5
                };

                let diff_lines: Vec<Line<'static>> = display_text(proposal)
                    .lines()
                    .map(|line| {
                        Line::styled(format!("+ {line}"), Style::default().fg(palette.success))
                    })
                    .collect();
                let diff_para = Paragraph::new(diff_lines).wrap(Wrap { trim: false });
                let diff_w = inner.width.saturating_sub(4).max(1);
                let diff_h = (diff_para.line_count(diff_w) as u16)
                    .saturating_add(2)
                    .clamp(4, inner.height.saturating_sub(9 + head_h).clamp(4, 16));
                let mut ev_h = if show_inline_evidence {
                    (finding.evidence().count() + 2).clamp(3, 8) as u16
                } else {
                    0
                };
                // With names the head is taller. The evidence gives up the rows,
                // so that the proposed change stays whole.
                if named {
                    let room = inner.height.saturating_sub(head_h + 6 + diff_h);
                    ev_h = if room < 3 { 0 } else { ev_h.min(room) };
                }
                let show_inline_evidence = ev_h > 0;

                let [head, metrics_area, _, diff_area, _, ev_area, _] = Layout::vertical([
                    Constraint::Length(head_h),
                    Constraint::Length(4),
                    Constraint::Length(1),
                    Constraint::Length(diff_h),
                    Constraint::Length(u16::from(show_inline_evidence)),
                    Constraint::Length(ev_h),
                    Constraint::Min(0),
                ])
                .areas(inner);
                frame.render_widget(head_para, head);

                let metric_block = Block::new()
                    .borders(ratatui::widgets::Borders::ALL)
                    .border_type(ratatui::widgets::BorderType::Rounded)
                    .border_style(Style::default().fg(palette.border));
                let metric_inner = metric_block.inner(metrics_area);
                frame.render_widget(metric_block, metrics_area);
                let cols = Layout::horizontal([
                    Constraint::Ratio(1, 3),
                    Constraint::Ratio(1, 3),
                    Constraint::Ratio(1, 3),
                ])
                .split(metric_inner);
                let metric = |value: String, label: &'static str, color: Color| {
                    Paragraph::new(vec![
                        Line::styled(
                            value,
                            Style::default().fg(color).add_modifier(Modifier::BOLD),
                        ),
                        Line::styled(label, muted),
                    ])
                };
                frame.render_widget(
                    metric(format_count(finding.matches), "matches", palette.danger),
                    cols[0],
                );
                frame.render_widget(
                    metric(format_count(finding.sessions), "sessions", palette.text),
                    cols[1],
                );
                frame.render_widget(
                    metric(
                        format_count(finding.members.len() as u64),
                        if finding.members.len() == 1 {
                            "agent"
                        } else {
                            "agents"
                        },
                        palette.accent,
                    ),
                    cols[2],
                );

                let diff_block = Block::new()
                    .title(Line::styled(" PROPOSED CHANGE ", muted))
                    .borders(ratatui::widgets::Borders::ALL)
                    .border_type(ratatui::widgets::BorderType::Rounded)
                    .border_style(Style::default().fg(palette.border))
                    .padding(COMPACT_PADDING);
                frame.render_widget(diff_para.block(diff_block), diff_area);

                if show_inline_evidence {
                    let ev_block = Block::new()
                        .title(Line::styled(" EVIDENCE ", muted))
                        .borders(ratatui::widgets::Borders::ALL)
                        .border_type(ratatui::widgets::BorderType::Rounded)
                        .border_style(Style::default().fg(palette.border))
                        .padding(COMPACT_PADDING);
                    let rows = usize::from(ev_h.saturating_sub(2));
                    let ev_lines = evidence_lines(&finding, rows, "press e to list all", palette);
                    frame.render_widget(
                        Paragraph::new(ev_lines)
                            .wrap(Wrap { trim: true })
                            .block(ev_block),
                        ev_area,
                    );
                }
                list = left;
            }
        }
        let split = list != content;

        let available = content.height - u16::from(pinned);
        let stride = if available >= 4 || (count == 1 && available >= 3) {
            4
        } else if split {
            3
        } else if available >= 2 && count <= 1 {
            2
        } else {
            1
        };
        let capacity =
            usize::from((available.saturating_add(u16::from(stride >= 3)) / stride).max(1));
        let scrolling_rows = if pinned { count } else { commands.len() };
        let first = selected
            .min(scrolling_rows.saturating_sub(1))
            .saturating_add(1)
            .saturating_sub(capacity);
        let first = self
            .list
            .offset()
            .clamp(first, selected.min(scrolling_rows.saturating_sub(capacity)));
        *self.list.offset_mut() = first;
        let visible = capacity.min(scrolling_rows);
        debug_assert!(selected >= scrolling_rows || (first..first + visible).contains(&selected));
        if scrolling_rows > visible {
            let position = if visible == 1 {
                format!("{} of {scrolling_rows}", first + 1)
            } else {
                format!("{}–{} of {}", first + 1, first + visible, scrolling_rows)
            };
            frame.render_widget(
                Paragraph::new(position)
                    .style(muted)
                    .alignment(Alignment::Right),
                status,
            );
        }
        for (position, &command) in commands.iter().enumerate() {
            let y = if pinned && position >= count {
                content.y
                    + if split {
                        available
                    } else {
                        (visible as u16 * stride).min(available)
                    }
            } else if (first..first + visible).contains(&position) {
                content.y + (position - first) as u16 * stride
            } else {
                continue;
            };
            let focused = position == selected;
            let title = match command {
                Command::Open(index) => {
                    let title = display_text(
                        self.suggestion(&analysis.recommendations[index])
                            .map_or_else(
                                || analysis.recommendations[index].suggestion(),
                                |s| s.title.as_str(),
                            ),
                    );
                    let mark = if open {
                        self.targets
                            .push((Rect::new(content.x + 2, y, 3, 1), Command::Toggle(index)));
                        let members = analysis.same_suggestion(index);
                        Some(if members.iter().all(|i| self.checked.contains(i)) {
                            ListMark::Checkbox(true)
                        } else if members.iter().any(|i| self.checked.contains(i)) {
                            ListMark::Partial
                        } else {
                            ListMark::Checkbox(false)
                        })
                    } else {
                        None
                    };
                    palette.list_line(focused, mark, title)
                }
                Command::Implement => {
                    let selected_count = commands
                        .iter()
                        .filter(|cmd| match cmd {
                            Command::Open(index) => analysis
                                .same_suggestion(*index)
                                .iter()
                                .any(|i| self.checked.contains(i)),
                            _ => false,
                        })
                        .count();
                    let noun = if selected_count == 1 {
                        "suggestion"
                    } else {
                        "suggestions"
                    };
                    Line::raw(format!(
                        "Review {selected_count} selected {noun}{}",
                        self.reviewer
                            .map_or_else(String::new, |agent| format!(" with {}", agent.label()))
                    ))
                }
                Command::ScanDetails => palette.list_line(focused, None, "View scan details"),
                _ => unreachable!("not a result row"),
            };
            let mut lines = if command == Command::Implement {
                let label = title.to_string();
                let cta_style = if focused {
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD)
                };
                let width = usize::from(list.width).max(label.chars().count() + 6);
                let full_blank = " ".repeat(width);
                let prefix = if focused { "› " } else { "  " };
                let inner_pad = width.saturating_sub(label.chars().count() + 5);
                let mid = format!("{prefix}{label}{}⏎  ", " ".repeat(inner_pad));
                vec![
                    Line::styled(full_blank.clone(), cta_style),
                    Line::styled(mid, cta_style),
                    Line::styled(full_blank, cta_style),
                ]
            } else {
                vec![title]
            };
            if let Command::Open(index) = command
                && stride >= 2
            {
                let item = &analysis.recommendations[index];
                let finding = analysis.finding(index);
                let indent = if open { "     " } else { " " };
                let sub_line = |text: String| -> Line<'static> {
                    if focused {
                        let bg = palette.surface_bg();
                        Line::from(vec![
                            Span::styled(
                                "▌",
                                Style::default()
                                    .fg(palette.accent)
                                    .bg(bg)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(format!("{indent}{text}"), muted.bg(bg)),
                        ])
                    } else {
                        Line::styled(format!(" {indent}{text}"), muted)
                    }
                };
                if stride == 4 {
                    let reason = self
                        .suggestion(item)
                        .map_or_else(|| item.reason(), |s| s.reason.as_str());
                    lines.push(sub_line(reason.to_owned()));
                }
                let tracked = if !open
                    && finding
                        .members
                        .iter()
                        .all(|item| analysis.ranking.applied.contains(&item.id))
                {
                    " · Tracked"
                } else {
                    ""
                };
                let (prio_label, prio_color) =
                    priority_badge(finding.matches, finding.sessions, palette);
                let kind_label = change_kind_label(item);
                let prio_cell = format!("{prio_label:<6}");
                let kind_cell = format!("  {kind_label:<13}");
                let agent_cell = format!("{:<10}", agent_names(&finding, ","));
                let rest_cell = format!(
                    "  {agent_cell}  {} matches{tracked}",
                    format_count(finding.matches)
                );
                let meta_line = if focused {
                    let bg = palette.surface_bg();
                    Line::from(vec![
                        Span::styled(
                            "▌",
                            Style::default()
                                .fg(palette.accent)
                                .bg(bg)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(indent, muted.bg(bg)),
                        Span::styled(
                            prio_cell,
                            Style::default()
                                .fg(prio_color)
                                .bg(bg)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(kind_cell, Style::default().fg(palette.accent).bg(bg)),
                        Span::styled(rest_cell, muted.bg(bg)),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled(format!(" {indent}"), muted),
                        Span::styled(
                            prio_cell,
                            Style::default().fg(prio_color).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(kind_cell, Style::default().fg(palette.accent)),
                        Span::styled(rest_cell, muted),
                    ])
                };
                lines.push(meta_line);
            }
            let width = if split && matches!(command, Command::Open(_)) {
                list.width - 1
            } else {
                content.width
            };
            let target = Rect::new(content.x, y, width, lines.len() as u16);
            frame.render_widget(Paragraph::new(lines), target);
            self.targets.push((target, command));
        }
    }

    pub(super) fn draw(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        status: Rect,
        area: Rect,
        analysis: &Analysis,
    ) {
        self.targets.clear();
        self.viewport = area;
        if !self.in_detail() {
            self.draw_results(palette, frame, status, area, analysis);
            return;
        }
        let area = Rect {
            width: area.width.min(78),
            ..area
        };
        let gap = Constraint::Length(u16::from(area.height > 7 || self.error.is_some()));
        let buttons = match &self.presentation {
            Presentation::Detail(review) if !review.show_evidence => self.actions(review),
            _ => Vec::new(),
        };
        let [content, notice, controls] = Layout::vertical([
            Constraint::Min(1),
            gap,
            Constraint::Length(buttons.len() as u16),
        ])
        .areas(area);
        let selected = self
            .selected_index(analysis)
            .map(|index| &analysis.recommendations[index]);
        for (index, (label, command)) in buttons.into_iter().enumerate() {
            let selected = self.action == index;
            let line = palette.action_line(selected, &label);
            let rectangle = Rect::new(
                controls.x,
                controls.y + index as u16,
                line.width() as u16,
                1,
            )
            .intersection(controls);
            frame.render_widget(line, rectangle);
            self.targets.push((rectangle, command));
        }
        if let Some(error) = &self.error {
            frame.render_widget(
                Paragraph::new(display_text(error)).style(Style::default().fg(palette.danger)),
                notice,
            );
        }
        match &self.presentation {
            Presentation::List => unreachable!("list drawn above"),
            Presentation::Detail(review) => {
                let Some(item) = selected else { return };
                if review.origin == Origin::Tracked && !review.show_evidence {
                    let (lines, results) = review.results(item, palette);
                    if draw_section(palette, frame, content, &lines, results) {
                        self.scroll = 0;
                    } else {
                        draw_scrolled(palette, frame, content, lines, &mut self.scroll);
                    }
                    return;
                }
                let suggestion = self.suggestion(item);
                let mut lines = vec![
                    Line::styled(
                        display_text(
                            suggestion.map_or_else(|| item.suggestion(), |s| s.title.as_str()),
                        ),
                        Style::default()
                            .fg(palette.text)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Line::styled(
                        summary(&Finding::of(item)),
                        Style::default().fg(palette.muted),
                    ),
                ];
                if let Some(about) = analysis.about_line(&[item]) {
                    lines.push(Line::raw(display_text(&about)));
                }
                if let Some(Err(error)) = &review.rule {
                    lines.push(Line::styled(
                        format!("Rule unavailable: {error}"),
                        Style::default().fg(palette.warning),
                    ));
                }
                if let Some(note) = review.verification {
                    lines.push(Line::styled(note, Style::default().fg(palette.muted)));
                }
                if review.show_evidence && review.origin == Origin::Tracked {
                    let target = if let Some(Ok(policy)) = &review.rule
                        && policy.current.is_some()
                    {
                        Some(policy.path.to_string_lossy().into_owned())
                    } else {
                        review
                            .preview
                            .as_ref()
                            .ok()
                            .filter(|p| p.installed)
                            .map(|p| p.target.clone())
                    };
                    if let Some(target) = target {
                        lines.push(Line::raw(display_text(&target)));
                    }
                }
                if let Some(path) = &review.draft {
                    lines.push(Line::styled(
                        format!("Draft saved: {}", display_text(path)),
                        Style::default().fg(palette.success),
                    ));
                }
                if let Some(impact) = &review.impact
                    && (review.show_evidence || review.tracked)
                    && review.verification.is_none()
                {
                    lines.extend(
                        impact
                            .lines()
                            .take(if review.show_evidence { usize::MAX } else { 1 })
                            .map(|line| {
                                Line::styled(line.to_owned(), Style::default().fg(palette.muted))
                            }),
                    );
                }
                lines.push(Line::raw(""));
                if !review.show_evidence {
                    let heading = Style::default()
                        .fg(palette.text)
                        .add_modifier(Modifier::BOLD);
                    if let Some(s) = suggestion {
                        let body = if s.details.is_empty() {
                            s.reason.as_str()
                        } else {
                            s.details.as_str()
                        };
                        for line in body.lines() {
                            lines.push(Line::raw(line.to_owned()));
                        }
                        lines.push(Line::raw(""));
                        lines.push(Line::raw(format!(
                            "Agent proposal ({} confidence): {}",
                            s.confidence.label(),
                            s.proposed_change
                        )));
                    } else {
                        lines.push(Line::raw(item.reason()));
                    }
                    lines.push(Line::raw(""));
                    let proposal_start = lines.len();
                    lines.push(Line::styled(
                        if review.preview.as_ref().is_ok_and(|p| p.installed) {
                            "Current guidance summary"
                        } else if suggestion.is_some() {
                            "Local guidance"
                        } else {
                            "What to change"
                        },
                        heading,
                    ));
                    if let Ok(preview) = &review.preview
                        && preview.installed
                    {
                        lines.push(Line::styled(
                            format!("Installed in {}", display_text(&preview.target)),
                            Style::default().fg(palette.success),
                        ));
                        lines.push(Line::raw(""));
                    }
                    lines.extend(
                        review
                            .preview
                            .as_ref()
                            .ok()
                            .and_then(|p| p.revision.as_deref())
                            .unwrap_or_else(|| item.proposed_change())
                            .lines()
                            .map(|line| Line::raw(display_text(line))),
                    );
                    let proposal_end = lines.len();
                    lines.extend(review.guardrail_lines(palette));
                    if draw_section(
                        palette,
                        frame,
                        content,
                        &lines,
                        proposal_start..proposal_end,
                    ) {
                        self.scroll = 0;
                        return;
                    }
                } else {
                    if let Err(error) = &review.preview {
                        lines.push(Line::styled(
                            display_text(error),
                            Style::default().fg(palette.warning),
                        ));
                        lines.push(Line::raw(""));
                    }
                    lines.push(Line::styled(
                        "Full guidance",
                        Style::default().add_modifier(Modifier::BOLD),
                    ));
                    lines.extend(
                        item.action
                            .lines()
                            .map(|line| Line::raw(display_text(line))),
                    );
                    lines.push(Line::raw(""));
                    if let Some(top) = item.evidence.iter().max_by_key(|row| row.count)
                        && top.count > item.count / 2
                        && top.count < item.count
                    {
                        lines.push(Line::styled(
                            format!(
                                "One session accounts for {} of {} matches.",
                                top.count, item.count
                            ),
                            Style::default().fg(palette.warning),
                        ));
                    }
                    if let Some(sample) = Finding::of(item).sample() {
                        lines.push(Line::styled(sample, Style::default().fg(palette.muted)));
                        lines.push(Line::raw(""));
                    }
                    let rows: Vec<_> = item
                        .evidence
                        .iter()
                        .map(|evidence| {
                            vec![
                                (display_text(&evidence.session), palette.text),
                                (display_text(&evidence.date), palette.muted),
                                (format_count(evidence.count), palette.text),
                            ]
                        })
                        .collect();
                    let table = table_lines(
                        palette,
                        &["SESSION", "DATE", "COUNT"],
                        &rows,
                        TableLayout::Counts,
                    );
                    if rows.is_empty() {
                        lines.push(Line::styled(
                            "Session evidence unavailable.",
                            Style::default().fg(palette.muted),
                        ));
                    } else if table[0].width() < usize::from(content.width) {
                        lines.extend(table);
                    } else {
                        for row in rows {
                            lines.push(Line::raw(format!("{}    count {}", row[1].0, row[2].0)));
                            lines.push(Line::raw(row[0].0.clone()));
                            lines.push(Line::raw(""));
                        }
                    }
                }
                draw_scrolled(palette, frame, content, lines, &mut self.scroll);
            }
        }
    }
}

pub(super) fn display_text(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}

fn change_kind_label(item: &Recommendation) -> &'static str {
    if item.skill().is_some() {
        "Skill"
    } else if item.id.contains("nix-recovery")
        || item.id.contains("missing-command")
        || item.id.contains("rule")
        || item.id.contains("guard")
    {
        "Gentrail rule"
    } else {
        "AGENTS.md"
    }
}

pub(super) fn priority_badge(
    matches: u64,
    sessions: u64,
    palette: &Palette,
) -> (&'static str, Color) {
    if matches >= 20 || sessions >= 5 {
        ("HIGH", palette.danger)
    } else if matches >= 5 || sessions >= 3 {
        ("MEDIUM", palette.warning)
    } else {
        ("LOW", palette.muted)
    }
}

fn agent_names(finding: &Finding, separator: &str) -> String {
    let names: Vec<_> = finding
        .members
        .iter()
        .map(|item| item.agent.as_str())
        .collect();
    display_text(&names.join(separator))
}

fn summary(finding: &Finding) -> String {
    format!(
        "{} matches across {} sessions    {}",
        format_count(finding.matches),
        format_count(finding.sessions),
        agent_names(finding, ", ")
    )
}

/// One line per matched session. The last line counts the sessions that don't fit.
fn evidence_lines(
    finding: &Finding,
    rows: usize,
    route: &str,
    palette: &Palette,
) -> Vec<Line<'static>> {
    let muted = Style::default().fg(palette.muted);
    let listed = finding.evidence().count();
    let shown = if listed > rows {
        rows.saturating_sub(1)
    } else {
        listed
    };
    let mut lines: Vec<_> = finding
        .evidence()
        .take(shown)
        .map(|row| {
            Line::from(vec![
                Span::styled("• ", Style::default().fg(palette.accent)),
                Span::styled(
                    display_text(&row.date),
                    Style::default()
                        .fg(palette.text)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "  {} {}",
                        format_count(row.count),
                        if row.count == 1 { "match" } else { "matches" }
                    ),
                    muted,
                ),
            ])
        })
        .collect();
    if shown < listed {
        let sessions = navigation::widgets::plural((listed - shown) as u64, "more session");
        lines.push(Line::styled(format!("+ {sessions} · {route}"), muted));
    }
    lines
}

fn state_label(state: State) -> &'static str {
    match state {
        State::Open => "Open",
        State::Dismissed => "Dismissed",
        State::Resolved => "Resolved",
    }
}
