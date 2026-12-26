//! The page for the problems that name a model, a purpose, a tool or a project.

use super::*;
use gentrail_core::comparison::Trend;
use gentrail_core::findings::Problem;
use gentrail_core::problem_changes;
use std::time::SystemTime;

/// The problems of the last scan, then those that the person did something about
/// and that it no longer shows.
pub(super) fn entries(analysis: &Analysis) -> Vec<&Problem> {
    let current = &analysis.report.problems;
    let changes = analysis.ranking.changes.values();
    let earlier = changes
        .map(|change| &change.problem)
        .filter(|earlier| current.iter().all(|problem| problem.id() != earlier.id()));
    current.iter().chain(earlier).collect()
}

#[derive(Default)]
pub(super) struct Panel {
    selected: usize,
    moved: bool,
    /// `u` was pressed once. It ends the time after the change, so it asks again.
    ending: bool,
    pager: Pager,
}

impl Panel {
    pub(super) fn draw(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        area: Rect,
        keys: Rect,
        analysis: &Analysis,
        focus: &mut Vec<(Focus, Rect)>,
    ) {
        let entries = entries(analysis);
        self.selected = self.selected.min(entries.len().saturating_sub(1));
        let muted = Style::default().fg(palette.muted);
        let mut lines = vec![Line::styled("Last 30 days", muted)];
        for (index, problem) in entries.iter().enumerate() {
            let selected = index == self.selected;
            if selected && std::mem::take(&mut self.moved) {
                let above = Paragraph::new(lines.clone()).wrap(Wrap { trim: false });
                let above = if index == 0 {
                    0
                } else {
                    above.line_count(area.width)
                };
                self.pager.offset = u16::try_from(above).unwrap_or(u16::MAX);
            }
            lines.push(Line::raw(""));
            lines.push(palette.list_line(selected, None, problem.headline()));
            if index < analysis.report.problems.len() {
                let details = problem.details(analysis.window_start, analysis.window_end_exclusive);
                lines.extend(
                    details
                        .into_iter()
                        .map(|line| Line::raw(format!("  {line}"))),
                );
            } else {
                lines.push(Line::raw("  The last scan no longer shows this."));
            }
            lines.push(Line::styled(format!("  Step: {}", problem.action()), muted));
            let change = analysis.ranking.changes.get(&problem.id());
            if let Some(change) = change {
                let result = &change.comparison;
                let color = match result.trend {
                    Some(Trend::Lower) => palette.success,
                    Some(Trend::Higher) => palette.danger,
                    _ => palette.accent,
                };
                let done = format!("  You did this on {}.", result.started.format("%Y-%m-%d"));
                lines.push(Line::raw(done));
                for (row, line) in result.text().lines().enumerate() {
                    let style = Style::default().fg(if row == 0 { color } else { palette.text });
                    lines.push(Line::styled(format!("  {line}"), style));
                }
            }
            if selected {
                let (key, label) = if change.is_some() && self.ending {
                    (
                        "u",
                        "Press again if you changed it back. Any other key keeps it.",
                    )
                } else if change.is_some() {
                    ("u", "I changed it back")
                } else {
                    ("i", "I did this")
                };
                let bold = Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD);
                lines.push(Line::from(vec![
                    Span::styled(format!("  {key}"), bold),
                    Span::raw(format!(" {label}")),
                ]));
            }
        }
        self.pager.draw(frame, area, lines);
        let hint = "↑↓ Select  PgUp/PgDn Page";
        let target = Rect::new(keys.x, keys.y, keys.width.min(25), keys.height);
        frame.render_widget(Span::styled(hint, muted), target);
        focus.push((Focus::Content, target));
    }

    /// Nothing in an agent's settings changes here. The person says what they did.
    pub(super) fn key(
        &mut self,
        code: KeyCode,
        analysis: &mut Analysis,
        configuration: &Configuration,
    ) -> Result<(), String> {
        let entries = entries(analysis);
        let ending = std::mem::take(&mut self.ending);
        match code {
            KeyCode::Down | KeyCode::Char('j') if self.selected + 1 < entries.len() => {
                self.selected += 1;
                self.moved = true;
            }
            KeyCode::Up | KeyCode::Char('k') if self.selected > 0 => {
                self.selected -= 1;
                self.moved = true;
            }
            KeyCode::Char(key @ ('i' | 'u')) => {
                let Some(&problem) = entries.get(self.selected) else {
                    return Ok(());
                };
                let (home, scope) = (&configuration.home, &configuration.scope);
                let end = analysis.window_end_exclusive;
                let now = SystemTime::now().into();
                let marked = analysis.ranking.changes.contains_key(&problem.id());
                if key == 'i' {
                    problem_changes::mark(home, scope, problem, end, now)?;
                } else if marked && ending {
                    problem_changes::unmark(home, scope, problem, now)?;
                } else {
                    self.ending = marked;
                    return Ok(());
                }
                let history = gentrail_core::history::History::open(home)?;
                analysis.ranking.changes = problem_changes::list(&history, scope, end)?;
            }
            code => self.pager.key(code),
        }
        Ok(())
    }
}
