//! "From your workspace": the suggestions that the person's workspace asked
//! this computer to review. The workspace is asked only when the person opens
//! this view, decides here, or scans again after that.
use super::*;
use crate::recommendations::display_text;
use engine::analysis::Analysis;
use engine::workspace_suggestions::{Entry, Event as Decision, Status};
use saas::saas::suggestions::{self, View as Listing};
use std::path::Path;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "workspace_tests.rs"]
mod tests;

/// Whether there is a sign-in to open this view with. It only looks for files.
pub(crate) fn available(home: &Path) -> bool {
    engine::agent::Agent::ALL
        .into_iter()
        .any(|agent| saas::saas::Connection::saved(home, agent.name()))
}

pub(crate) const HINT: &str = "From your workspace · press w";

enum Job {
    Open,
    Record(Vec<String>, Option<Decision>),
}

struct Review {
    session: implementation::Session,
    /// Holds only the suggestion under review.
    analysis: Analysis,
    panel: recommendations::Panel,
    id: String,
    undo: bool,
}

#[derive(Default)]
pub(crate) struct Panel {
    pub(crate) open: bool,
    listing: Option<Listing>,
    task: Option<mpsc::Receiver<Result<Listing, String>>>,
    queue: Vec<Job>,
    selected: usize,
    message: Option<String>,
    error: Option<String>,
    review: Option<Box<Review>>,
    scroll: u16,
}

impl Panel {
    pub(crate) fn show(&mut self, configuration: &Configuration) {
        self.open = true;
        self.selected = 0;
        self.scroll = 0;
        self.message = None;
        if configuration.scope == Scope::User {
            self.start(&configuration.home, Job::Open);
        }
    }

    /// Something that may change a state happened, such as a scan or a change
    /// from the list of this computer. Nothing is asked before the first open.
    pub(crate) fn refresh(&mut self, home: &Path) {
        let ids: Vec<String> = match &self.listing {
            Some(listing) => listing.entries.iter().map(|e| e.id.clone()).collect(),
            None => return,
        };
        self.start(home, Job::Record(ids, None));
    }

    fn start(&mut self, home: &Path, job: Job) {
        if self.task.is_some() {
            self.queue.push(job);
            return;
        }
        let home = home.to_owned();
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("gentrail-workspace".into())
            .spawn(move || {
                let _ = sender.send(match job {
                    Job::Open => suggestions::open(&home),
                    Job::Record(ids, event) => suggestions::record(&home, &ids, event),
                });
            });
        match worker {
            Ok(_) => self.task = Some(receiver),
            Err(_) => self.error = Some("Cannot start the request.".into()),
        }
    }

    pub(crate) fn busy(&self) -> bool {
        self.task.is_some()
    }

    pub(crate) fn poll(&mut self, configuration: &Configuration) {
        if let Some(receiver) = &self.task {
            match receiver.try_recv() {
                Ok(result) => {
                    self.task = None;
                    match result {
                        Ok(listing) => {
                            self.error = None;
                            self.selected =
                                self.selected.min(listing.entries.len().saturating_sub(1));
                            self.listing = Some(listing);
                        }
                        Err(error) => self.error = Some(error),
                    }
                    if !self.queue.is_empty() {
                        let job = self.queue.remove(0);
                        self.start(&configuration.home, job);
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.task = None;
                    self.error = Some("The request stopped.".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(review) = &mut self.review {
            review.session.poll(&review.analysis, configuration);
            if review.session.completion().is_some() {
                self.finish(&configuration.home);
            }
        }
    }

    fn finish(&mut self, home: &Path) {
        let Some(review) = self.review.take() else {
            return;
        };
        if let (false, Some(reason)) = (review.undo, review.session.unavailable()) {
            // There was nothing to approve, so there is no answer to send.
            self.message = Some(format!(
                "{}. Nothing was changed, and your workspace was not told.",
                reason.trim_end_matches('.')
            ));
            return;
        }
        let (event, message) = review.session.shared_result(review.undo);
        self.message = message.or_else(|| review.session.unavailable().map(str::to_owned));
        self.start(home, Job::Record(vec![review.id], event));
    }

    fn entry(&self) -> Option<&Entry> {
        self.listing.as_ref()?.entries.get(self.selected)
    }

    /// Whether the view takes the event. Otherwise the app handles it.
    pub(crate) fn event(
        &mut self,
        event: &Event,
        analysis: Option<&Analysis>,
        reviewer: Option<fix::Agent>,
        configuration: &Configuration,
    ) -> bool {
        if let Some(review) = &mut self.review {
            let closed = review.session.event(
                event,
                &mut review.analysis,
                &mut review.panel,
                configuration,
            );
            if closed {
                self.review = None;
            } else if review.session.completion().is_some() {
                self.finish(&configuration.home);
            }
            return true;
        }
        let Event::Key(key) = event else {
            return matches!(event, Event::Mouse(_));
        };
        if key.kind == KeyEventKind::Release {
            return true;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return false;
        }
        match key.code {
            KeyCode::Char('q') => return false,
            KeyCode::Esc => self.open = false,
            KeyCode::Up | KeyCode::Char('k') => self.move_to(self.selected.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.move_to(self.selected + 1),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
            KeyCode::Char('r') if configuration.scope == Scope::User => {
                self.message = None;
                self.start(&configuration.home, Job::Open);
            }
            _ if configuration.scope != Scope::User || self.busy() => {}
            KeyCode::Enter => {
                if self.entry().is_some_and(reviewable) {
                    self.begin(analysis, reviewer, false, configuration);
                }
            }
            KeyCode::Char('u') => {
                if self.entry().is_some_and(|e| e.status() == Status::Applied) {
                    self.begin(analysis, reviewer, true, configuration);
                }
            }
            KeyCode::Char('d') => {
                let decision = match self.entry().map(Entry::status) {
                    Some(Status::Waiting | Status::RolledBack | Status::Failed) => {
                        Some(Decision::Dismissed)
                    }
                    Some(Status::Dismissed) => Some(Decision::Restored),
                    _ => None,
                };
                if let (Some(decision), Some(entry)) = (decision, self.entry()) {
                    let job = Job::Record(vec![entry.id.clone()], Some(decision));
                    self.message = None;
                    self.start(&configuration.home, job);
                }
            }
            _ => {}
        }
        true
    }

    fn move_to(&mut self, index: usize) {
        let last = self
            .listing
            .as_ref()
            .map_or(0, |l| l.entries.len().saturating_sub(1));
        self.selected = index.min(last);
        self.scroll = 0;
    }

    fn begin(
        &mut self,
        analysis: Option<&Analysis>,
        reviewer: Option<fix::Agent>,
        undo: bool,
        configuration: &Configuration,
    ) {
        let Some(analysis) = analysis else {
            self.message = Some("Scan first: press Esc, then r.".into());
            return;
        };
        let Some((id, item, counts)) = self.entry().and_then(|entry| {
            let counts = format!(
                "{} (rule version {}, confidence {})",
                entry.evidence().text(),
                entry.evidence().rule_version,
                entry.confidence().unwrap_or("not known")
            );
            Some((entry.id.clone(), entry.recommendation()?, counts))
        }) else {
            return;
        };
        let note = if undo {
            "Your workspace will see: rolled back and the time.".to_owned()
        } else {
            format!(
                "Your workspace will see: applied, the time, and this count: {counts}. After 30 \
                 days also the sessions with a match before and after."
            )
        };
        let mut shared = analysis.clone();
        // A change that someone removed can be applied again.
        shared.ranking.applied.remove(&item.id);
        shared.recommendations = vec![item];
        let mut session = implementation::Session::shared(
            if undo {
                implementation::Operation::Undo
            } else {
                implementation::Operation::Apply
            },
            note,
            &shared,
            configuration,
        );
        session.reviewer = reviewer;
        self.message = None;
        self.review = Some(Box::new(Review {
            session,
            analysis: shared,
            panel: recommendations::Panel::default(),
            id,
            undo,
        }));
        if self
            .review
            .as_ref()
            .is_some_and(|review| review.session.completion().is_some())
        {
            self.finish(&configuration.home);
        }
    }

    pub(crate) fn draw(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        palette: &Palette,
        configuration: &Configuration,
    ) {
        if let Some(review) = &mut self.review {
            review
                .session
                .draw(frame, area, palette, &review.analysis, configuration);
            return;
        }
        let PageLayout {
            header,
            main,
            footer,
        } = PageLayout::new(area, area.width);
        draw_header(palette, frame, header, "From your workspace");
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let muted = Style::default().fg(palette.muted);
        let warning = Style::default().fg(palette.warning);
        let mut lines = Vec::new();
        let mut keys = "Esc Back";
        if configuration.scope != Scope::User {
            lines.push(Line::raw(
                "This works in user scope only. Press Esc, then p to change the scope.",
            ));
        } else {
            if self.busy() {
                lines.push(Line::styled("Asking your workspace…", muted));
            }
            if let Some(error) = &self.error {
                lines.push(Line::styled(display_text(error), warning));
            }
            if let Some(message) = &self.message {
                lines.push(Line::styled(display_text(message), warning));
            }
            if let Some(listing) = &self.listing {
                if let Some(problem) = listing.problem {
                    lines.push(Line::styled(problem.text(), warning));
                }
                if listing.unsent() {
                    lines.push(Line::styled(
                        "Not sent yet. It is sent the next time you open this view.",
                        warning,
                    ));
                }
                if listing.entries.is_empty() && !self.busy() && listing.problem.is_none() {
                    lines.push(Line::raw("Nothing was sent to this computer."));
                }
                if !listing.entries.is_empty() {
                    lines.push(Line::default());
                }
                for (index, entry) in listing.entries.iter().enumerate() {
                    let selected = index == self.selected;
                    lines.push(Line::from(vec![
                        Span::styled(
                            if selected { "› " } else { "  " },
                            Style::default().fg(palette.accent),
                        ),
                        Span::styled(title(entry), if selected { bold } else { muted }),
                        Span::styled(format!("  ·  {}", entry.state_text()), muted),
                    ]));
                }
                if let Some(entry) = listing.entries.get(self.selected) {
                    keys = detail(entry, bold, muted, &mut lines);
                }
            }
        }
        let text = Paragraph::new(lines).wrap(Wrap { trim: false });
        let overflow = text
            .line_count(main.width)
            .saturating_sub(usize::from(main.height));
        self.scroll = self.scroll.min(overflow.try_into().unwrap_or(u16::MAX));
        frame.render_widget(text.scroll((self.scroll, 0)), main);
        frame.render_widget(Paragraph::new(keys).style(muted), footer);
    }
}

fn title(entry: &Entry) -> String {
    match entry.recommendation() {
        Some(item) => format!("{} · {}", item.agent, item.suggestion()),
        // Nothing that the workspace wrote is shown.
        None => "A suggestion this version does not know".into(),
    }
}

fn reviewable(entry: &Entry) -> bool {
    let removed = entry.state_text() == "Removed by hand";
    removed
        || matches!(
            entry.status(),
            Status::Waiting | Status::RolledBack | Status::Failed | Status::Dismissed
        )
}

/// Adds what is known about one suggestion and returns the keys for it.
fn detail(
    entry: &Entry,
    bold: Style,
    muted: Style,
    lines: &mut Vec<Line<'static>>,
) -> &'static str {
    lines.push(Line::default());
    let Some(item) = entry.recommendation() else {
        lines.push(Line::raw(entry.state_text()));
        return "↑↓ Move  r Check again  Esc Back";
    };
    lines.push(Line::styled(title(entry), bold));
    lines.push(Line::raw(item.action));
    lines.push(Line::default());
    for (label, count) in entry.counts().into_iter().chain(entry.details()) {
        lines.push(Line::from(vec![
            Span::styled(format!("{label:<16}"), muted),
            Span::raw(count),
        ]));
    }
    if let Some(outcome) = entry.outcome_text() {
        lines.push(Line::from(vec![
            Span::styled(format!("{:<16}", "Result"), muted),
            Span::raw(outcome),
        ]));
    }
    lines.push(Line::default());
    match entry.status() {
        Status::Applied => "↑↓ Move  u Undo  r Check again  Esc Back",
        Status::Dismissed => "↑↓ Move  Enter Review  d Restore  r Check again  Esc Back",
        _ if reviewable(entry) => {
            lines.push(Line::styled(
                "Sent from your workspace. Nothing changes until you approve it here.",
                muted,
            ));
            lines.push(Line::styled(
                "If you approve or dismiss it, your workspace sees that, the time and this computer's count.",
                muted,
            ));
            "↑↓ Move  Enter Review  d Dismiss  r Check again  Esc Back"
        }
        _ => {
            lines.push(Line::styled(
                "Check the instruction file and edit it by hand.",
                muted,
            ));
            "↑↓ Move  r Check again  Esc Back"
        }
    }
}
