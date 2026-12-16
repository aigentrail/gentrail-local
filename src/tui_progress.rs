use super::*;
use crate::impact::Comparison;
use ratatui::widgets::{List, ListItem, ListState};
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Panel {
    list: ListState,
    targets: Vec<(Rect, usize)>,
    rules: BTreeMap<String, Option<(crate::test_rule::Stage, String)>>,
    comparisons: BTreeMap<String, Result<Option<Comparison>, String>>,
}

impl Panel {
    pub(super) fn invalidate(&mut self) {
        self.targets.clear();
    }

    pub(super) fn invalidate_status(&mut self) {
        self.comparisons.clear();
        self.rules.clear();
    }

    pub(super) fn select_tracked(&mut self, analysis: &Analysis, index: usize) {
        let id = &analysis.recommendations[index].id;
        self.list.select(
            analysis
                .ranking
                .applied
                .iter()
                .position(|candidate| candidate == id),
        );
        self.invalidate();
    }

    pub(super) fn selected(&self, analysis: &Analysis) -> Option<usize> {
        let id = analysis
            .ranking
            .applied
            .iter()
            .nth(self.list.selected().unwrap_or(0))?;
        analysis
            .recommendations
            .iter()
            .position(|item| &item.id == id)
    }

    pub(super) fn move_selection(&mut self, analysis: &Analysis, down: bool) {
        let count = analysis.ranking.applied.len();
        self.list.select(if count == 0 {
            None
        } else {
            let index = self.list.selected().unwrap_or(0);
            Some(if down {
                index.saturating_add(1).min(count - 1)
            } else {
                index.saturating_sub(1)
            })
        });
        self.invalidate();
    }

    pub(super) fn click(&mut self, position: Position, analysis: &Analysis) -> Option<usize> {
        let (_, index) = self
            .targets
            .iter()
            .find(|(area, _)| area.contains(position))?;
        self.list.select(Some(*index));
        self.selected(analysis)
    }

    pub(super) fn draw(
        &mut self,
        palette: &Palette,
        frame: &mut Frame,
        area: Rect,
        analysis: &Analysis,
        configuration: &Configuration,
    ) -> bool {
        self.invalidate();
        let count = analysis.ranking.applied.len();
        debug_assert!(count > 0);
        self.list
            .select(Some(self.list.selected().unwrap_or(0).min(count - 1)));
        let compact = area.height < 5 || (count > 1 && area.height < 10);
        let height = if compact { 1 } else { 6 };
        let [list, detail] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(if compact { 2 } else { 0 }),
        ])
        .areas(area);
        let muted = Style::default().fg(palette.muted);
        let mut history = None;
        let mut detail_text = None;
        let mut rows = Vec::new();
        let mut has_results = false;
        for id in &analysis.ranking.applied {
            let item = analysis.recommendations.iter().find(|item| &item.id == id);
            let title =
                recommendations::display_text(item.map_or(id.as_str(), |item| item.suggestion()));
            let comparison = item.map(|item| {
                self.comparisons.entry(id.clone()).or_insert_with(|| {
                    let history = history
                        .get_or_insert_with(|| crate::history::History::open(&configuration.home));
                    crate::impact::comparison(
                        history.as_ref().map_err(Clone::clone)?,
                        &configuration.scope,
                        item,
                        analysis.window_end_exclusive,
                    )
                })
            });
            let mut context = item
                .map(|item| recommendations::display_text(&item.agent))
                .unwrap_or_default();
            let (text, color) = match comparison {
                Some(Ok(Some(result))) => {
                    context.push_str(&format!(
                        " · Tracking since {}",
                        result.started.format("%d %b %Y")
                    ));
                    if analysis.window_end_exclusive < result.started {
                        (String::new(), palette.muted)
                    } else if let Some(summary) = &result.summary {
                        has_results = true;
                        let color = match result.trend {
                            _ if item.is_some_and(|item| item.skill().is_some()) => palette.text,
                            Some(Ordering::Less) => palette.success,
                            Some(Ordering::Greater) => palette.danger,
                            _ => palette.muted,
                        };
                        (summary.clone(), color)
                    } else {
                        (String::new(), palette.muted)
                    }
                }
                Some(Ok(None)) => (String::new(), palette.muted),
                Some(Err(error)) => (recommendations::display_text(error), palette.warning),
                None => ("Rescan to refresh this suggestion.".into(), palette.muted),
            };
            let rule = item
                .and_then(crate::test_rule::Tool::for_item)
                .and_then(|tool| {
                    self.rules
                        .entry(id.clone())
                        .or_insert_with(|| {
                            let policy = crate::test_rule::Policy::load(
                                &configuration.home,
                                &configuration.scope,
                                tool,
                            )
                            .ok()?;
                            let stage = policy.current?;
                            Some((stage, policy.audit().unwrap_or_else(|error| error)))
                        })
                        .as_ref()
                });
            let (text, color) = if let Some((stage, audit)) = rule {
                has_results = true;
                context = format!(
                    "{} · Gentrail rule · {}",
                    item.map_or("", |i| i.agent.as_str()),
                    stage.label()
                );
                (audit.clone(), palette.text)
            } else {
                (text, color)
            };
            let selected = self.list.selected() == Some(rows.len());
            let style = if selected {
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(palette.text)
            };
            let mut lines = vec![Line::styled(title, style)];
            let meta = Line::styled(context, muted);
            let outcome = Line::styled(text, Style::default().fg(color));
            if !compact {
                lines.extend([
                    meta,
                    Line::default(),
                    outcome,
                    Line::default(),
                    Line::default(),
                ]);
            } else if selected {
                detail_text = Some(vec![meta, outcome]);
            }
            rows.push(ListItem::new(lines));
        }
        frame.render_stateful_widget(List::new(rows).highlight_symbol("› "), list, &mut self.list);
        for row in 0..list.height / height {
            let index = self.list.offset() + usize::from(row);
            if index < count {
                self.targets.push((
                    Rect::new(list.x, list.y + row * height, list.width, height.min(4)),
                    index,
                ));
            }
        }
        if let Some(text) = detail_text {
            frame.render_widget(
                Paragraph::new(text),
                detail.inner(Margin {
                    horizontal: 2,
                    vertical: 0,
                }),
            );
        }
        has_results
    }
}
