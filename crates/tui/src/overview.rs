use super::*;

pub(super) fn source_details(
    lines: &mut Vec<Line<'static>>,
    analysis: &Analysis,
    palette: &Palette,
) {
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let warning = Style::default().fg(palette.warning);
    let muted = Style::default().fg(palette.muted);
    for (source, c) in &analysis.coverage.by_source {
        let sessions = analysis
            .sessions_by_agent
            .get(source)
            .copied()
            .unwrap_or_default();
        lines.push(Line::styled(
            format!(
                "{} · {} session{} counted · {} file{} checked",
                source.identity().1,
                format_count(sessions.into()),
                if sessions == 1 { "" } else { "s" },
                format_count(c.files.into()),
                if c.files == 1 { "" } else { "s" }
            ),
            bold,
        ));
        if c.roots == 0 && c.unreadable == 0 {
            lines.push(Line::styled(
                "  No history folder. Check the agent's storage location.",
                warning,
            ));
        }
        if c.limited {
            lines.push(Line::styled(
                "  Scan limit reached. Some history was skipped.",
                warning,
            ));
        }
        coverage_group(
            lines,
            "  Outside your selection",
            muted,
            &[
                (c.outside_scope.into(), "file", "from another project"),
                (c.outside_window.into(), "session", "outside the date range"),
            ],
        );
        let file_reason = if *source == Source::Agy {
            "with an unsupported database or journal"
        } else {
            "with no project path"
        };
        coverage_group(
            lines,
            "  Skipped",
            warning,
            &[
                (c.unsupported.into(), "file", file_reason),
                (c.invalid_records, "record", "with invalid data"),
                (c.unsupported_records, "record", "in an unsupported format"),
                (c.undated_records, "record", "without a date"),
                (
                    c.unattributed_records,
                    "record",
                    "before the first project path",
                ),
            ],
        );
        if c.unreadable > 0 {
            lines.push(Line::styled(
                format!(
                    "  Unreadable entries: {}. Check folder permissions.",
                    format_count(c.unreadable.into())
                ),
                warning,
            ));
        }
        // Earlier saved reports only recorded the total.
        if c.skipped_records > 0
            && [
                c.invalid_records,
                c.unsupported_records,
                c.undated_records,
                c.unattributed_records,
            ] == [0; 4]
        {
            lines.push(Line::styled(
                format!(
                    "  Skipped records: {}. Rescan for details.",
                    format_count(c.skipped_records)
                ),
                warning,
            ));
        }
        coverage_group(
            lines,
            "  Tool calls and results",
            warning,
            &[
                (c.unknown, "result", "with unknown status"),
                (c.unmatched, "result", "without a matching call"),
                (c.unresolved, "call", "without a result"),
                (
                    c.left_out_calls,
                    "call",
                    "left out (no ID or name, or too many open)",
                ),
            ],
        );
        if sessions == 0 && c.roots > 0 {
            lines.push(Line::raw(
                "  No activity counted. Press r to review scope and dates.",
            ));
        }
    }
}

pub(super) fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        text.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
    }
}

/// The totals of the projects section: projects and tokens, then spend and savings.
pub(super) fn usage_totals(
    palette: &Palette,
    analysis: &Analysis,
    usage: &engine::usage::Usage,
) -> [Vec<Span<'static>>; 2] {
    let muted = Style::default().fg(palette.muted);
    let bold = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
    let projects = analysis.report.projects.len() as u64;
    let label = if projects == 1 {
        " project  ·  tokens "
    } else {
        " projects  ·  tokens "
    };
    [
        vec![
            Span::styled(format_count(projects), bold(palette.text)),
            Span::styled(label, muted),
            Span::styled(usage.tokens_text(), bold(palette.accent)),
        ],
        vec![
            Span::styled("est. spend ", muted),
            Span::styled(usage.cost_text(), bold(palette.warning)),
            Span::styled("  ·  savings ", muted),
            Span::styled(usage.savings_text(), bold(palette.success)),
        ],
    ]
}

/// How the savings add up to the total above them. Empty without savings.
pub(super) fn savings_lines(
    palette: &Palette,
    report: &Report,
    usage: &engine::usage::Usage,
) -> Vec<Line<'static>> {
    let muted = Style::default().fg(palette.muted);
    let line = |row: engine::savings::SavingsRow| {
        Line::from(vec![
            Span::styled(
                format!("{:>8}  ", row.net),
                Style::default().fg(palette.success),
            ),
            Span::styled(
                format!("{:<19}  ", row.label),
                Style::default().fg(palette.text),
            ),
            Span::styled(row.how, muted),
        ])
    };
    let mut lines: Vec<_> = usage.savings_rows().into_iter().map(line).collect();
    if let Some(most) = report.most_failed_tool().filter(|_| !lines.is_empty()) {
        lines.push(Line::styled(most, muted));
    }
    lines
}

/// At most `limit` rows, by spend, but never none for a report with projects. The
/// last row adds up the projects left out, so the rows always match the total.
pub(super) fn project_rows(
    report: &engine::report::Report,
    limit: usize,
) -> Vec<(String, engine::report::ProjectMetrics)> {
    let mut rows: Vec<_> = report
        .projects
        .iter()
        .map(|(name, metrics)| (name.clone(), metrics.clone()))
        .collect();
    rows.sort_by(|(_, a), (_, b)| {
        b.estimated_cost_micros
            .cmp(&a.estimated_cost_micros)
            .then_with(|| b.tool_calls.cmp(&a.tool_calls))
    });
    if rows.len() > limit {
        let rest = rows.split_off(limit.saturating_sub(1));
        let mut sum = engine::report::ProjectMetrics::default();
        for (_, metrics) in &rest {
            sum.merge(metrics);
        }
        let label = if rows.is_empty() {
            "project"
        } else {
            "more project"
        };
        rows.push((navigation::widgets::plural(rest.len() as u64, label), sum));
    }
    rows
}

pub(super) struct OverviewView<'a> {
    pub(super) scored: &'a [engine::factory::ScoredFinding],
    pub(super) see_focus: SeeFocus,
    pub(super) see_selected: usize,
    pub(super) guardrails: &'a guardrails::Status,
}

pub(super) fn draw_overview_dashboard(
    palette: &Palette,
    frame: &mut Frame,
    area: Rect,
    analysis: &Analysis,
    view: OverviewView<'_>,
) {
    let OverviewView {
        scored,
        see_focus,
        see_selected,
        guardrails,
    } = view;
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(palette.muted);
    let accent = Style::default()
        .fg(palette.accent)
        .add_modifier(Modifier::BOLD);
    let total = analysis.totals();
    let sessions: u64 = analysis
        .sessions_by_agent
        .values()
        .copied()
        .map(u64::from)
        .sum();
    let fail_pct = if total.tool_calls > 0 {
        (total.failed_tool_calls as f64 / total.tool_calls as f64) * 100.0
    } else {
        0.0
    };

    if sessions == 0 {
        let has_other_logs = analysis.report.coverage.files > 0;
        let cta_style = Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let card = panel(palette, "No sessions in this project");
        let card_rect = Rect {
            width: area.width.min(64),
            height: area.height.min(7),
            ..area
        };
        let inner = card.inner(card_rect);
        frame.render_widget(card, card_rect);
        let body = if has_other_logs {
            vec![
                Line::styled(
                    format!(
                        "{} logs found in other projects.",
                        format_count(u64::from(analysis.report.coverage.files))
                    ),
                    muted,
                ),
                Line::raw(""),
                Line::from(vec![
                    Span::styled(" ↵ Scan all projects ", cta_style),
                    Span::styled("   p Pick folder   r Rescan", muted),
                ]),
            ]
        } else {
            vec![
                Line::styled("No local agent logs found.", muted),
                Line::raw(""),
                Line::from(vec![Span::styled(" r Scan now ", cta_style)]),
            ]
        };
        frame.render_widget(Paragraph::new(body), inner);
        return;
    }
    let mut by_tool: Vec<_> = total
        .tool_stats
        .iter()
        .filter(|(_, s)| s.failures > 0)
        .collect();
    by_tool.sort_by(|a, b| {
        b.1.failures
            .cmp(&a.1.failures)
            .then_with(|| b.1.calls.cmp(&a.1.calls))
    });
    let mut cats: Vec<_> = total.failure_categories.iter().collect();
    cats.sort_by(|a, b| b.1.cmp(a.1));

    let top_findings: Vec<_> = recommendations::Panel::highlights(analysis)
        .into_iter()
        .map(|i| (&analysis.recommendations[i], analysis.finding(i)))
        .collect();
    let usage = analysis.report.usage();
    let list_rows = by_tool.len().max(cats.len()).clamp(1, 6) as u16;
    let see_height = 11 + list_rows;
    let findings_height = if top_findings.is_empty() {
        0
    } else {
        4 + top_findings.len() as u16
    };
    let ctrl_height = if scored.is_empty() {
        7
    } else {
        7 + scored.len().min(4) as u16
    };
    let single_stats_row = area.width >= 150;
    let note_height = usage.notes.len() as u16;
    let tested = analysis
        .report
        .verification
        .as_ref()
        .map(|summary| summary.lines().swap_remove(0));
    let stats_height = if single_stats_row { 2 } else { 3 } + u16::from(tested.is_some());
    // List as many projects as fit beside the other sections. When none fit, SEE
    // gives up its spare tool rows.
    let used = stats_height
        + see_height
        + findings_height
        + u16::from(findings_height > 0)
        + ctrl_height
        + 3;
    let fitting = |spare: u16, text_height: u16| {
        (1..=6)
            .rev()
            .map(|rows| project_rows(&analysis.report, rows))
            .find(|rows| used + 3 + rows.len() as u16 + text_height <= area.height + spare)
            .map(|rows| (rows, spare, text_height))
    };
    let mut savings = savings_lines(palette, &analysis.report, &usage);
    let full_height = savings.len() as u16 + note_height;
    // Scan details always has the parts of the savings, so here they are the first to go.
    let projects = [full_height, note_height]
        .into_iter()
        .find_map(|text_height| fitting(0, text_height).or_else(|| fitting(3, text_height)));
    let (projects, spare, text_height) = match projects {
        Some((rows, spare, text_height)) => (Some(rows), spare, text_height),
        None => (None, 0, 0),
    };
    if text_height < full_height {
        savings.clear();
    }
    let see_height = see_height - spare;
    let projects_height = projects
        .as_ref()
        .map_or(0, |rows| 3 + rows.len() as u16 + text_height);
    // The totals and the reason move up when the projects have no room.
    let stats_height = stats_height + if projects.is_none() { note_height } else { 0 };
    let hidden = projects.is_none();
    let projects = projects.unwrap_or_default();
    let [
        stats_row,
        _,
        see_row,
        _,
        findings_row,
        _,
        projects_row,
        _,
        ctrl_row,
        _,
    ] = Layout::vertical([
        Constraint::Length(stats_height),
        Constraint::Length(1),
        Constraint::Length(see_height),
        Constraint::Length(1),
        Constraint::Length(findings_height),
        Constraint::Length(u16::from(findings_height > 0)),
        Constraint::Length(projects_height),
        Constraint::Length(u16::from(projects_height > 0)),
        Constraint::Length(ctrl_height),
        Constraint::Min(0),
    ])
    .areas(area);

    let danger = Style::default()
        .fg(palette.danger)
        .add_modifier(Modifier::BOLD);
    let warning = Style::default()
        .fg(palette.warning)
        .add_modifier(Modifier::BOLD);
    let success = Style::default()
        .fg(palette.success)
        .add_modifier(Modifier::BOLD);
    let fail_style = if fail_pct >= 5.0 {
        danger
    } else if total.failed_tool_calls > 0 {
        warning
    } else {
        success
    };
    let core_spans = vec![
        Span::styled(format_count(total.tool_calls), accent),
        Span::styled(" calls  ·  ", muted),
        Span::styled(format_count(sessions), bold),
        Span::styled(" sessions  ·  ", muted),
        Span::styled(format_count(total.failed_tool_calls), fail_style),
        Span::styled(" failures  ·  ", muted),
        Span::styled(format!("{fail_pct:.2}%"), fail_style),
        Span::styled(" failure rate  ·  ", muted),
        Span::styled("30 days", muted),
    ];
    let count_style = |n: u64, hot: Style| if n > 0 { hot } else { muted };
    let friction_spans = vec![
        Span::styled(
            format_count(total.frustration.tool_failure_streaks),
            count_style(total.frustration.tool_failure_streaks, danger),
        ),
        Span::styled(" failure streaks  ·  ", muted),
        Span::styled(
            format_count(total.repeated_tool_approaches.max(total.retry_loops)),
            count_style(
                total.repeated_tool_approaches.max(total.retry_loops),
                warning,
            ),
        ),
        Span::styled(" retry loops  ·  ", muted),
        Span::styled(
            format_count(total.frustration.rapid_aborts),
            count_style(total.frustration.rapid_aborts, warning),
        ),
        Span::styled(" rapid aborts  ·  ", muted),
        Span::styled(
            format_count(total.frustration.repeated_prompts),
            count_style(total.frustration.repeated_prompts, warning),
        ),
        Span::styled(" repeated prompts  ·  ", muted),
        Span::styled(
            format_count(total.frustration.correction_turns),
            count_style(total.frustration.correction_turns, warning),
        ),
        Span::styled(" messages after a failed call", muted),
    ];
    let mut stats_lines = if single_stats_row {
        let mut combined = core_spans;
        combined.push(Span::styled("  ·  ", muted));
        combined.extend(friction_spans);
        vec![Line::from(combined)]
    } else {
        vec![Line::from(core_spans), Line::from(friction_spans)]
    };
    let [tokens, spend] = usage_totals(palette, analysis, &usage);
    stats_lines.push(Line::from(
        [tokens, vec![Span::styled("  ·  ", muted)], spend].concat(),
    ));
    stats_lines.extend(tested.map(Line::raw));
    if hidden {
        stats_lines.extend(
            usage
                .notes
                .iter()
                .map(|note| Line::styled(note.clone(), muted)),
        );
    }
    frame.render_widget(Paragraph::new(stats_lines), stats_row);

    // TOP FINDINGS card (top 3 actionable recommendations with interactive selector)
    if !top_findings.is_empty() && findings_row.height >= 4 {
        let f_focused = see_focus == SeeFocus::TopFindings;
        let f_title = "TOP FINDINGS";
        let f_card = if f_focused {
            focused_panel(palette, f_title)
        } else {
            panel(palette, f_title)
        };
        let f_inner = f_card.inner(findings_row);
        frame.render_widget(f_card, findings_row);
        let selected_idx = see_selected.min(top_findings.len().saturating_sub(1));
        let max_title_w = usize::from(f_inner.width)
            .saturating_sub(56 + TABLE_COL_GAP)
            .max(24);
        let natural_title_w = top_findings
            .iter()
            .map(|(item, _)| {
                format!("{} — {}", item.suggestion(), item.reason())
                    .chars()
                    .count()
            })
            .max()
            .unwrap_or(24);
        let title_w = natural_title_w.min(max_title_w);
        let gap = " ".repeat(TABLE_COL_GAP);
        let bg = palette.surface_bg();
        let mut f_lines = Vec::new();
        for (idx, (item, finding)) in top_findings.iter().enumerate() {
            let focused = idx == selected_idx;
            let (label, color) =
                recommendations::priority_badge(finding.matches, finding.sessions, palette);
            let prio = format!("{label:<6}");
            let prio_style = if color == palette.muted {
                muted
            } else {
                Style::default().fg(color).add_modifier(Modifier::BOLD)
            };
            let dest = if item.skill().is_some() {
                "Skill        "
            } else if item.id.contains("nix-recovery")
                || item.id.contains("missing-command")
                || item.id.contains("rule")
                || item.id.contains("guard")
            {
                "Gentrail rule"
            } else {
                "AGENTS.md    "
            };
            let full_title = format!("{} — {}", item.suggestion(), item.reason());
            let title_text = format!("{:<title_w$}{gap}", truncate_chars(&full_title, title_w));
            let stats_text = format!(
                "{} matches · {} sessions",
                format_count(finding.matches),
                format_count(finding.sessions)
            );
            if focused {
                f_lines.push(Line::from(vec![
                    Span::styled("▌ › ", accent.bg(bg)),
                    Span::styled(prio, prio_style.bg(bg)),
                    Span::styled(format!("  {dest}  "), accent.bg(bg)),
                    Span::styled(title_text, bold.bg(bg)),
                    Span::styled(stats_text, muted.bg(bg)),
                ]));
            } else {
                f_lines.push(Line::from(vec![
                    Span::styled("    ", muted),
                    Span::styled(prio, prio_style),
                    Span::styled(format!("  {dest}  "), accent),
                    Span::styled(title_text, bold),
                    Span::styled(stats_text, muted),
                ]));
            }
        }
        frame.render_widget(Paragraph::new(f_lines), f_inner);
    }

    // SEE card: top 4 turn metrics + bottom 2-col (TOOL FAILURES bar chart | WHERE YOUR AGENTS STRUGGLE)
    let see_card = section_panel(palette, "SEE");
    let see_inner = see_card.inner(see_row);
    frame.render_widget(see_card, see_row);
    let [see_metrics, _, see_lists] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .areas(see_inner);

    let [m1, m2, m3, m4] = Layout::horizontal([
        Constraint::Ratio(1, 4),
        Constraint::Ratio(1, 4),
        Constraint::Ratio(1, 4),
        Constraint::Ratio(1, 4),
    ])
    .areas(see_metrics);
    let metric = |value: String, label: &str, style: Style| {
        vec![
            Line::styled(value, style),
            Line::styled(label.to_owned(), muted),
        ]
    };
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.tasks),
            "Main user messages",
            accent,
        )),
        m1,
    );
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.turns_with_errors),
            "Turns with errors",
            count_style(total.turns_with_errors, warning),
        )),
        m2,
    );
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.turns_with_three_plus_errors),
            "Turns with 3+ errors",
            count_style(total.turns_with_three_plus_errors, danger),
        )),
        m3,
    );
    frame.render_widget(
        Paragraph::new(metric(
            format_count(total.turns_with_fifty_plus_calls),
            "Turns with 50+ calls",
            count_style(total.turns_with_fifty_plus_calls, warning),
        )),
        m4,
    );

    let [work_col, struggle_col] =
        Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)]).areas(see_lists);
    let work_col = Rect {
        width: work_col.width.saturating_sub(4),
        ..work_col
    };

    // Left: WHERE YOUR AGENTS WORK (top tools by total calls)
    let mut by_calls: Vec<_> = total
        .tool_stats
        .iter()
        .filter(|(_, s)| s.calls > 0)
        .collect();
    by_calls.sort_by(|a, b| b.1.calls.cmp(&a.1.calls).then_with(|| a.0.cmp(b.0)));
    let max_calls = by_calls.first().map(|(_, s)| s.calls).unwrap_or(1).max(1);
    let max_rows = work_col.height.saturating_sub(3) as usize;
    let name_w = (usize::from(work_col.width) / 4).clamp(12, 20);
    let bar_w = usize::from(work_col.width)
        .saturating_sub(name_w + 10)
        .clamp(10, 40);
    let mut work_lines = vec![
        Line::styled("WHERE YOUR AGENTS WORK", bold),
        Line::styled(
            format!("{:<name_w$} {:<bar_w$} {:>7}", "TOOL", "VOLUME", "CALLS"),
            muted,
        ),
        Line::raw(""),
    ];
    if by_calls.is_empty() {
        work_lines.push(Line::styled("No tool calls recorded.", muted));
    } else {
        for (tool, stats) in by_calls.into_iter().take(max_rows) {
            let bar_len = ((stats.calls * bar_w as u64) / max_calls).max(1) as usize;
            let bar = "█".repeat(bar_len);
            let pad = " ".repeat(bar_w.saturating_sub(bar_len));
            work_lines.push(Line::from(vec![
                Span::styled(format!("{:<name_w$} ", truncate_chars(tool, name_w)), bold),
                Span::styled(bar, Style::default().fg(palette.accent)),
                Span::raw(pad),
                Span::styled(format!(" {:>7}", format_count(stats.calls)), muted),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(work_lines), work_col);

    // Right: WHERE THEY STRUGGLE (top tools by failures with semantic heat colors)
    let s_name_w = (usize::from(struggle_col.width) / 4).clamp(12, 20);
    let s_bar_w = usize::from(struggle_col.width)
        .saturating_sub(s_name_w + 16)
        .clamp(10, 40);
    let mut struggle_lines = vec![
        Line::styled("WHERE THEY STRUGGLE", bold),
        Line::styled(
            format!(
                "{:<s_name_w$} {:<s_bar_w$} {:>5}  {:>5}",
                "TOOL", "FAILURES", "COUNT", "RATE"
            ),
            muted,
        ),
        Line::raw(""),
    ];
    let max_fail = by_tool.first().map(|(_, s)| s.failures).unwrap_or(1).max(1);
    if by_tool.is_empty() {
        struggle_lines.push(Line::styled("No tool failures recorded.", muted));
    } else {
        for (tool, stats) in by_tool.into_iter().take(max_rows) {
            let pct = if stats.calls > 0 {
                (stats.failures as f64 / stats.calls as f64) * 100.0
            } else {
                0.0
            };
            let bar_color = if pct >= 15.0 {
                palette.danger
            } else if pct >= 5.0 {
                palette.warning
            } else {
                palette.accent
            };
            let bar_len = ((stats.failures * s_bar_w as u64) / max_fail).max(1) as usize;
            let bar = "█".repeat(bar_len);
            let pad = " ".repeat(s_bar_w.saturating_sub(bar_len));
            struggle_lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<s_name_w$} ", truncate_chars(tool, s_name_w)),
                    bold,
                ),
                Span::styled(bar, Style::default().fg(bar_color)),
                Span::raw(pad),
                Span::styled(
                    format!(" {:>5}  {:>5.1}%", stats.failures, pct),
                    Style::default().fg(bar_color),
                ),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(struggle_lines), struggle_col);

    // PROJECTS card (per-project tokens, estimated cost, duration, sub-agents, models)
    if projects_row.height > 0 {
        let mut p_title = format!(
            "PROJECTS · Est. spend {} · Potential savings {}",
            usage.cost_text(),
            usage.savings_text(),
        );
        if let Some(savings) = &usage.savings {
            p_title.push_str(&format!(" ({}% recoverable)", savings.recoverable_pct));
        }
        let p_card = section_panel(palette, &p_title);
        let p_inner = p_card.inner(projects_row);
        frame.render_widget(p_card, projects_row);
        let mut p_lines = Vec::new();
        if !projects.is_empty() {
            p_lines.push(Line::from(vec![
                Span::styled(format!("{:<22} ", "PROJECT"), muted),
                Span::styled(format!("{:>8} ", "SESSIONS"), muted),
                Span::styled(format!("{:>10} ", "TOKENS"), muted),
                Span::styled(format!("{:>9} ", "EST COST"), muted),
                Span::styled(format!("{:>8} ", "DURATION"), muted),
                Span::styled(format!("{:>10} ", "SUB-AGENTS"), muted),
                Span::styled("MODELS", muted),
            ]));
        }
        for (name, m) in &projects {
            let usage = m.usage();
            let mins = m.duration_ms as f64 / 60_000.0;
            let models = if m.models.is_empty() {
                "—".to_owned()
            } else {
                m.models
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            p_lines.push(Line::from(vec![
                Span::styled(format!("{:<22} ", truncate_chars(name, 22)), bold),
                Span::styled(
                    format!("{:>8} ", format_count(u64::from(m.sessions))),
                    muted,
                ),
                Span::styled(format!("{:>10} ", usage.tokens_text()), accent),
                Span::styled(format!("{:>9} ", usage.cost_text()), warning),
                Span::styled(format!("{:>7.1}m ", mins), muted),
                Span::styled(
                    format!("{:>10} ", format_count(u64::from(m.sub_agents))),
                    muted,
                ),
                Span::styled(models, muted),
            ]));
        }
        p_lines.extend(savings);
        p_lines.extend(
            usage
                .notes
                .iter()
                .map(|note| Line::styled(note.clone(), muted)),
        );
        frame.render_widget(Paragraph::new(p_lines), p_inner);
    }

    // CONTROL · Suggested rules based on your activity (factory scorer simulation)
    let ctrl_focused = see_focus == SeeFocus::Control && !scored.is_empty();
    let ctrl_title = "CONTROL";
    let ctrl_card = if ctrl_focused {
        focused_panel(palette, ctrl_title)
    } else {
        panel(palette, ctrl_title)
    };
    let ctrl_inner = ctrl_card.inner(ctrl_row);
    frame.render_widget(ctrl_card, ctrl_row);
    let mut ctrl_lines = vec![
        Line::from(vec![
            Span::styled(
                format_count(total.tool_call_pii_inputs),
                count_style(total.tool_call_pii_inputs, danger),
            ),
            Span::styled(" tool-call PII inputs  ·  ", muted),
            Span::styled(
                format_count(total.potential_pii_outputs),
                count_style(total.potential_pii_outputs, warning),
            ),
            Span::styled(" provider PII outputs  ·  ", muted),
            Span::styled(
                format_count(total.potentially_risky_actions),
                count_style(total.potentially_risky_actions, warning),
            ),
            Span::styled(" risky command matches", muted),
            Span::styled("  ·  ", muted),
            Span::styled(
                format!("{} (G)", guardrails.label()),
                match guardrails {
                    guardrails::Status::Unavailable(_) => warning,
                    status if status.active() => success,
                    _ => muted,
                },
            ),
        ]),
        Line::raw(""),
    ];
    if scored.is_empty() {
        ctrl_lines.push(Line::styled(
            "No historical rule triggers detected. Press 3 Control to configure hooks.",
            muted,
        ));
    } else {
        let max_rule_w = (usize::from(ctrl_inner.width) * 45 / 100).max(28);
        let natural_rule_w = scored
            .iter()
            .take(4)
            .map(|r| r.rule_name.chars().count())
            .max()
            .unwrap_or(12)
            .max(12);
        let rule_w = natural_rule_w.min(max_rule_w) + TABLE_COL_GAP;
        let max_sig_w = usize::from(ctrl_inner.width)
            .saturating_sub(rule_w + 18)
            .max(20);
        let natural_sig_w = scored
            .iter()
            .take(4)
            .map(|r| r.signal_summary.chars().count())
            .max()
            .unwrap_or(17)
            .max(17);
        let sig_w = natural_sig_w.min(max_sig_w) + TABLE_COL_GAP;
        ctrl_lines.push(Line::from(vec![
            Span::styled(format!("{:<rule_w$} ", "RULE"), muted),
            Span::styled(format!("{:<sig_w$} ", "HISTORICAL SIGNAL"), muted),
            Span::styled("PROPOSED ACTION", muted),
        ]));
        for finding in scored.iter().take(4) {
            let gate_label = finding.proposed_gate.label();
            let gate_style = match gate_label {
                "BLOCK" => danger,
                "ASK FIRST" | "NOTIFY" => warning,
                _ => success,
            };
            ctrl_lines.push(Line::from(vec![
                Span::styled(
                    format!("{:<rule_w$} ", truncate_chars(&finding.rule_name, rule_w)),
                    bold,
                ),
                Span::styled(
                    format!(
                        "{:<sig_w$} ",
                        truncate_chars(&finding.signal_summary, sig_w)
                    ),
                    muted,
                ),
                Span::styled(gate_label, gate_style),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(ctrl_lines), ctrl_inner);
}

pub(super) fn scan_details(
    palette: &Palette,
    analysis: &Analysis,
    scope: &Scope,
    width: u16,
) -> Vec<Line<'static>> {
    let bold = Style::default()
        .fg(palette.text)
        .add_modifier(Modifier::BOLD);
    let muted = Style::default().fg(palette.muted);
    let warning = Style::default().fg(palette.warning);
    let coverage = &analysis.coverage;
    let sessions: u64 = analysis
        .sessions_by_agent
        .values()
        .copied()
        .map(u64::from)
        .sum();
    let mut lines = vec![Line::styled(
        format!(
            "Last 30 days · {} session{}",
            format_count(sessions),
            if sessions == 1 { "" } else { "s" }
        ),
        bold,
    )];
    let usage = analysis.report.usage();
    if sessions > 0 {
        lines.extend(usage_totals(palette, analysis, &usage).map(Line::from));
        lines.extend(savings_lines(palette, &analysis.report, &usage));
        if let Some(tested) = &analysis.report.verification {
            lines.extend(tested.lines().into_iter().map(Line::raw));
        }
        lines.extend(
            usage
                .notes
                .iter()
                .map(|note| Line::styled(note.clone(), muted)),
        );
    }
    if !coverage.by_source.is_empty() {
        lines.push(Line::styled(result_title(analysis), bold));
        if analysis.open_suggestions() == 0 && !coverage.uncertain() && sessions > 0 {
            lines.push(Line::raw(
                "Suggestions need a pattern in at least two sessions.",
            ));
            lines.push(Line::raw("Check tracked or dismissed suggestions too."));
        }
        lines.push(Line::raw(
            "r Review sources and dates · 1 Suggestions · h Agent hooks",
        ));
        lines.push(Line::raw(""));
        source_details(&mut lines, analysis, palette);
        lines.push(Line::raw(""));
        lines.push(Line::raw(
            "We check whole files but count activity only within your dates.",
        ));
        if coverage.unknown_tool_outcomes > 0 || coverage.unmatched_tool_results > 0 {
            lines.push(Line::raw(
                "One result can lack both a status and a matching call.",
            ));
            lines.push(Line::raw(
                "Don’t add those counts. Unknown doesn’t mean success.",
            ));
        }
    }
    if coverage.bounded.is_some() {
        lines.push(Line::styled(
            "Partial scan: some history exceeded scan limits.",
            warning,
        ));
    } else if coverage.has_read_gaps() {
        lines.push(Line::styled(
            "Some history could not be read. See Scan coverage below.",
            warning,
        ));
    }
    lines.push(Line::raw(""));
    let total = analysis.totals();
    let agents: Vec<_> = analysis
        .sources()
        .into_iter()
        .filter_map(|(source, counts)| {
            let n = u64::from(
                analysis
                    .sessions_by_agent
                    .get(&source)
                    .copied()
                    .unwrap_or_default(),
            );
            (n > 0 || counts != &Counts::default()).then_some((source.identity().1, counts, n))
        })
        .collect();
    if agents.is_empty() {
        lines.push(Line::styled("No session activity found.", muted));
    } else {
        let rows = agents.iter().copied().chain([("Total", &total, sessions)]);
        lines.extend(detail_table(
            palette,
            width,
            [
                "Sessions", "Tasks", "Calls", "Failed", "Retries", "Risk", "PII",
            ],
            [
                palette.text,
                palette.text,
                palette.text,
                palette.danger,
                palette.warning,
                palette.warning,
                palette.danger,
            ],
            rows.clone().map(|(name, c, n)| {
                (
                    name,
                    [
                        n,
                        c.tasks,
                        c.tool_calls,
                        c.failed_tool_calls,
                        c.retry_loops,
                        c.potentially_risky_actions,
                        c.potential_pii_outputs,
                    ],
                )
            }),
        ));
        if total.frustration.total() > 0 {
            lines.push(Line::raw(""));
            lines.push(Line::styled("Session friction", bold));
            lines.push(Line::raw(""));
            lines.extend(detail_table(
                palette,
                width,
                ["After failures", "Repeats", "Aborts", "Fail streaks"],
                [
                    palette.warning,
                    palette.warning,
                    palette.warning,
                    palette.danger,
                ],
                rows.filter(|(_, c, _)| c.frustration.total() > 0)
                    .map(|(name, c, _)| {
                        let f = c.frustration;
                        (
                            name,
                            [
                                f.correction_turns,
                                f.repeated_prompts,
                                f.rapid_aborts,
                                f.tool_failure_streaks,
                            ],
                        )
                    }),
            ));
        }
    }
    if !analysis.report.projects.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled("Projects", bold));
        lines.push(Line::raw(""));
        let rows: Vec<_> = project_rows(&analysis.report, usize::MAX)
            .into_iter()
            .map(|(name, metrics)| {
                let usage = metrics.usage();
                vec![
                    (recommendations::display_text(&name), palette.text),
                    (format_count(metrics.sessions.into()), palette.text),
                    (usage.tokens_text(), palette.accent),
                    (usage.cost_text(), palette.warning),
                ]
            })
            .collect();
        lines.extend(table_lines(
            palette,
            &["Project", "Sessions", "Tokens", "Est. cost"],
            &rows,
            TableLayout::Details { width },
        ));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("Scan coverage", bold));
    lines.extend(scan_coverage(palette, analysis, scope));
    lines
}

pub(super) fn scan_coverage(
    palette: &Palette,
    analysis: &Analysis,
    scope: &Scope,
) -> Vec<Line<'static>> {
    let coverage = &analysis.coverage;
    let muted = Style::default().fg(palette.muted);
    let warning = Style::default().fg(palette.warning);
    let mut lines = Vec::new();
    lines.push(Line::raw(""));
    let mut files = format!(
        "{} file{} read",
        format_count(u64::from(coverage.files)),
        if coverage.files == 1 { "" } else { "s" }
    );
    if coverage.files > 0 && !coverage.has_read_gaps() {
        files.push_str(" · No unreadable files");
    }
    lines.push(Line::raw(files));
    let bounds = coverage.bounded.as_ref();
    if bounds.is_some_and(|b| b.traversal_limited) {
        lines.push(Line::styled("Directory traversal limit reached", warning));
    }
    for (label, value) in [
        (
            "Oversized records",
            bounds.map_or(0, |b| b.oversized_records),
        ),
        (
            "Excluded files",
            bounds.map_or(0, |b| u64::from(b.skipped_files)),
        ),
        ("Unreadable entries", u64::from(coverage.unreadable_entries)),
        ("Unsupported files", u64::from(coverage.unsupported_files)),
        ("Unsupported records", coverage.unsupported_records),
        ("Invalid records", coverage.invalid_records),
        ("Undated records", coverage.undated_records),
        ("Unmatched results", coverage.unmatched_tool_results),
        ("Unknown outcomes", coverage.unknown_tool_outcomes),
        ("Unresolved calls", coverage.unresolved_tool_calls),
        ("Calls left out", coverage.left_out_calls),
    ] {
        if value > 0 {
            lines.push(Line::styled(
                format!("{label}: {}", format_count(value)),
                warning,
            ));
        }
    }
    if coverage.missing_roots > 0 && coverage.by_source.is_empty() {
        lines.push(Line::styled(
            format!("Session folders not found: {}", coverage.missing_roots),
            muted,
        ));
    }
    if !matches!(scope, Scope::User) {
        lines.push(Line::styled(
            "Antigravity cannot be attributed to this scope.",
            warning,
        ));
    }
    lines.push(Line::styled(
        format!(
            "{} → {} UTC (end exclusive)",
            analysis.window_start.format("%d %b %Y %T"),
            analysis.window_end_exclusive.format("%d %b %Y %T")
        ),
        muted,
    ));
    lines
}

pub(super) fn detail_table<const N: usize>(
    palette: &Palette,
    width: u16,
    labels: [&str; N],
    colors: [Color; N],
    rows: impl Iterator<Item = (&'static str, [u64; N])>,
) -> Vec<Line<'static>> {
    let mut rows: Vec<_> = rows.collect();
    // Use the total to hide metrics with no observations.
    let Some((_, totals)) = rows.last() else {
        return Vec::new();
    };
    let columns: Vec<_> = (0..N).filter(|&i| totals[i] > 0).collect();
    if rows.len() == 2 {
        rows.pop();
    }
    let mut headings = vec!["Agent"];
    headings.extend(columns.iter().map(|&i| labels[i]));
    let cells: Vec<Vec<_>> = rows
        .iter()
        .map(|(name, values)| {
            let mut row = vec![(name.to_string(), palette.text)];
            row.extend(columns.iter().map(|&i| {
                (
                    format_count(values[i]),
                    if values[i] == 0 {
                        palette.muted
                    } else {
                        colors[i]
                    },
                )
            }));
            row
        })
        .collect();
    table_lines(palette, &headings, &cells, TableLayout::Details { width })
}

pub(super) enum TableLayout {
    Labels,
    Counts,
    Details { width: u16 },
}

pub(super) fn table_lines(
    palette: &Palette,
    headings: &[&str],
    rows: &[Vec<(String, Color)>],
    layout: TableLayout,
) -> Vec<Line<'static>> {
    debug_assert!(rows.iter().all(|row| row.len() == headings.len()));
    let widths: Vec<usize> = headings
        .iter()
        .enumerate()
        .map(|(index, heading)| {
            rows.iter()
                .map(|row| row[index].0.chars().count())
                .max()
                .unwrap_or(0)
                .max(heading.len())
        })
        .collect();
    let mut padding = " ";
    if let TableLayout::Details { width } = layout {
        let compact_width = widths.iter().sum::<usize>() + widths.len() + 1;
        if compact_width > usize::from(width) {
            // Stack large counters rather than truncating them.
            let mut lines = Vec::new();
            for row in rows {
                lines.push(Line::styled(
                    row[0].0.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ));
                for (label, (value, _)) in headings.iter().zip(row).skip(1) {
                    lines.push(Line::raw(format!("  {label}  {value}")));
                }
            }
            return lines;
        }
        if compact_width + 2 * widths.len() > usize::from(width) {
            padding = "";
        }
    }
    let border = |left: &str, middle: &str, right: &str| {
        Line::styled(
            format!(
                "{left}{}{right}",
                widths
                    .iter()
                    .map(|width| "─".repeat(width + 2 * padding.len()))
                    .collect::<Vec<_>>()
                    .join(middle)
            ),
            Style::default().fg(palette.border),
        )
    };
    let row_line = |cells: &[(String, Color)], bold: bool| {
        let mut spans = vec![Span::styled("│", Style::default().fg(palette.border))];
        for (index, (text, color)) in cells.iter().enumerate() {
            let value = if index > 0 && !matches!(layout, TableLayout::Labels) {
                format!("{padding}{text:>width$}{padding}", width = widths[index])
            } else {
                format!("{padding}{text:<width$}{padding}", width = widths[index])
            };
            spans.push(Span::styled(
                value,
                Style::default().fg(*color).add_modifier(if bold {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
            ));
            spans.push(Span::styled("│", Style::default().fg(palette.border)));
        }
        Line::from(spans)
    };
    let mut lines = vec![
        border("╭", "┬", "╮"),
        row_line(
            &headings
                .iter()
                .map(|text| (text.to_string(), palette.text))
                .collect::<Vec<_>>(),
            true,
        ),
        border("├", "┼", "┤"),
    ];
    for (index, row) in rows.iter().enumerate() {
        let total =
            matches!(layout, TableLayout::Details { .. }) && index > 0 && index + 1 == rows.len();
        if total {
            lines.push(border("├", "┼", "┤"));
        }
        lines.push(row_line(row, total));
    }
    lines.push(border("╰", "┴", "╯"));
    lines
}
