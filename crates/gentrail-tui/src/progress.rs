use super::*;
use gentrail_core::comparison::{Comparison, State, Trend};
use ratatui::widgets::{List, ListItem, ListState};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Panel {
    list: ListState,
    targets: Vec<(Rect, usize)>,
    rules: BTreeMap<String, Option<(gentrail_guard::test_rule::Stage, String)>>,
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
        let split = !compact && area.width >= 88 && area.height >= 12;
        let height = if compact {
            1
        } else if split {
            4
        } else {
            6
        };
        let (list, right_pane, detail) = if split {
            let [left, _, right] = Layout::horizontal([
                Constraint::Percentage(46),
                Constraint::Length(3),
                Constraint::Fill(1),
            ])
            .areas(area);
            (left, Some(right), Rect::default())
        } else {
            let [list, detail] = Layout::vertical([
                Constraint::Min(1),
                Constraint::Length(if compact { 2 } else { 0 }),
            ])
            .areas(area);
            (list, None, detail)
        };
        let muted = Style::default().fg(palette.muted);
        let mut history = None;
        let mut detail_text = None;
        let mut selected_card: Option<(String, String, String, Color, Option<String>)> = None;
        let mut selected_side = Vec::new();
        let mut rows = Vec::new();
        let mut has_results = false;
        for id in &analysis.ranking.applied {
            let item = analysis.recommendations.iter().find(|item| &item.id == id);
            let title =
                recommendations::display_text(item.map_or(id.as_str(), |item| item.suggestion()));
            let comparison = item.map(|item| {
                self.comparisons.entry(id.clone()).or_insert_with(|| {
                    let history = history.get_or_insert_with(|| {
                        gentrail_core::history::History::open(&configuration.home)
                    });
                    gentrail_core::impact::comparison(
                        history.as_ref().map_err(Clone::clone)?,
                        &configuration.scope,
                        &item.id,
                        analysis.window_end_exclusive,
                    )
                })
            });
            let mut context = item
                .map(|item| recommendations::display_text(&item.agent))
                .unwrap_or_default();
            let mut side: &[String] = &[];
            let (text, color) = match comparison {
                Some(Ok(Some(result))) => {
                    side = &result.side;
                    context.push_str(&format!(
                        " · Tracking since {}",
                        result.started.format("%d %b %Y")
                    ));
                    has_results |= matches!(result.state, State::Early | State::Ready);
                    let color = match result.trend {
                        _ if item.is_some_and(|item| item.skill().is_some()) => palette.text,
                        Some(Trend::Lower) => palette.success,
                        Some(Trend::Higher) => palette.danger,
                        _ => palette.muted,
                    };
                    (result.headline(), color)
                }
                Some(Ok(None)) => (String::new(), palette.muted),
                Some(Err(error)) => (recommendations::display_text(error), palette.warning),
                None => ("Rescan to refresh this suggestion.".into(), palette.muted),
            };
            let rule = item
                .and_then(gentrail_guard::test_rule::Tool::for_item)
                .and_then(|tool| {
                    self.rules
                        .entry(id.clone())
                        .or_insert_with(|| {
                            let policy = gentrail_guard::test_rule::Policy::load(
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
            if selected {
                selected_side = side.to_vec();
                selected_card = Some((
                    title.clone(),
                    context.clone(),
                    text.clone(),
                    color,
                    item.map(|i| recommendations::display_text(i.proposed_change())),
                ));
            }
            let mut lines = vec![palette.list_line(selected, None, title)];
            let meta = Line::styled(format!("  {context}"), muted);
            let outcome = Line::styled(format!("  {text}"), Style::default().fg(color));
            if split {
                lines.extend([meta, outcome, Line::default()]);
            } else if !compact {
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
        frame.render_stateful_widget(List::new(rows), list, &mut self.list);
        if split {
            let cta_y = list
                .y
                .saturating_add(count as u16 * height)
                .saturating_add(1);
            if cta_y.saturating_add(3) <= list.bottom() {
                let cta_w = list.width.min(34);
                let cta_rect = Rect::new(list.x, cta_y, cta_w, 3);
                let cta_style = palette.primary_action(true);
                frame.render_widget(
                    Paragraph::new(vec![
                        Line::styled(" ".repeat(usize::from(cta_w)), cta_style),
                        Line::styled(
                            format!(
                                "{:<width$}",
                                "  Set up rule hooks (3) →",
                                width = usize::from(cta_w)
                            ),
                            cta_style,
                        ),
                        Line::styled(" ".repeat(usize::from(cta_w)), cta_style),
                    ]),
                    cta_rect,
                );
            }
        }
        if let (Some(right), Some((title, context, outcome_text, outcome_color, applied))) =
            (right_pane, selected_card)
        {
            let bold = Style::default()
                .fg(palette.text)
                .add_modifier(Modifier::BOLD);
            let card_w = right.width.min(84);
            let mut card_lines = vec![Line::styled(title, bold), Line::styled(context, muted)];
            if !outcome_text.is_empty() {
                card_lines.push(Line::raw(""));
                card_lines.push(Line::styled(
                    outcome_text,
                    Style::default().fg(outcome_color),
                ));
            }
            let side_check = !selected_side.is_empty();
            if side_check {
                card_lines.push(Line::raw(""));
                let style = Style::default().fg(palette.text);
                card_lines.extend(
                    selected_side
                        .into_iter()
                        .map(|line| Line::styled(line, style)),
                );
            }
            if let Some(change) = applied {
                card_lines.push(Line::raw(""));
                card_lines.push(Line::styled(
                    "APPLIED CHANGE",
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ));
                for line in change.lines() {
                    card_lines.push(Line::styled(
                        format!("+ {line}"),
                        Style::default().fg(palette.success),
                    ));
                }
            }
            card_lines.push(Line::raw(""));
            card_lines.push(Line::from(vec![
                Span::styled("⏎", bold),
                Span::styled(" View / Undo", muted),
            ]));
            let block = Block::new()
                .borders(ratatui::widgets::Borders::ALL)
                .padding(PANEL_PADDING);
            let mut card_h = card_lines.len() as u16 + 5;
            // The lines of the side check are long and wrap in a narrow card.
            if side_check {
                let area = Rect::new(0, 0, card_w, right.height);
                let text = Paragraph::new(card_lines.clone()).wrap(Wrap { trim: true });
                let rows = text.line_count(block.inner(area).width);
                let frame_rows = area.height.saturating_sub(block.inner(area).height);
                card_h = card_h.max(
                    u16::try_from(rows)
                        .unwrap_or(u16::MAX)
                        .saturating_add(frame_rows),
                );
            }
            let card_h = card_h.min(right.height);
            let card_rect = Rect {
                width: card_w,
                height: card_h,
                ..right
            };
            let card = Block::new()
                .title(Line::styled(" Tracked change ", muted))
                .borders(ratatui::widgets::Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(palette.border))
                .padding(PANEL_PADDING);
            let inner = card.inner(card_rect);
            frame.render_widget(card, card_rect);
            frame.render_widget(Paragraph::new(card_lines).wrap(Wrap { trim: true }), inner);
            self.targets
                .push((card_rect, self.list.selected().unwrap_or(0)));

            let next_y = card_rect.bottom().saturating_add(1);
            let next_avail = right.bottom().saturating_sub(next_y);
            if next_avail >= 7 {
                let next_lines = vec![
                    Line::from(vec![
                        Span::styled(
                            "1. ",
                            Style::default()
                                .fg(palette.accent)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled("Press ", muted),
                        Span::styled("3", bold),
                        Span::styled(
                            " to install rule hooks so agents catch these automatically.",
                            muted,
                        ),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            "2. ",
                            Style::default()
                                .fg(palette.accent)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled("Run a few sessions, then press ", muted),
                        Span::styled("r", bold),
                        Span::styled(" to measure whether failures dropped.", muted),
                    ]),
                ];
                let next_rect = Rect {
                    y: next_y,
                    width: card_w,
                    height: 6_u16.min(next_avail),
                    ..right
                };
                let next_card = Block::new()
                    .title(Line::styled(" What happens next ", muted))
                    .borders(ratatui::widgets::Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(palette.border))
                    .padding(PANEL_PADDING);
                let next_inner = next_card.inner(next_rect);
                frame.render_widget(next_card, next_rect);
                frame.render_widget(
                    Paragraph::new(next_lines).wrap(Wrap { trim: true }),
                    next_inner,
                );
            }
        }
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
