//! The page for the problems that name a model, a purpose, a tool or a project.

use super::*;

pub(super) fn lines(palette: &Palette, analysis: &Analysis) -> Vec<Line<'static>> {
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(palette.muted);
    let mut lines = vec![Line::styled("Last 30 days", muted)];
    for problem in &analysis.report.problems {
        lines.push(Line::raw(""));
        lines.push(Line::styled(problem.headline(), bold));
        lines.extend(
            problem
                .details(analysis.window_start, analysis.window_end_exclusive)
                .into_iter()
                .map(|line| Line::raw(format!("  {line}"))),
        );
        lines.push(Line::styled(format!("  Step: {}", problem.action()), muted));
    }
    lines
}
