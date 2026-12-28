use super::*;
use recommendations::display_text;

fn review_panel(palette: &Palette, label: &str, style: Style, pad: u16) -> Block<'static> {
    panel(palette, "")
        .title(Line::styled(format!(" {label} "), style))
        .padding(Padding::new(GUTTER_X, GUTTER_X, pad, pad))
}

fn review_field(
    lines: &mut Vec<Line<'static>>,
    label: &str,
    value: &str,
    bold: Style,
    spacious: bool,
) {
    if spacious {
        if !lines.is_empty() {
            lines.push(Line::default());
        }
        lines.push(Line::styled(label.to_owned(), bold));
        lines.push(Line::raw(format!("  {value}")));
    } else {
        lines.push(Line::from(vec![
            Span::styled(format!("{label}  "), bold),
            Span::raw(value.to_owned()),
        ]));
    }
}

impl Session {
    pub(crate) fn draw(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        palette: &Palette,
        analysis: &Analysis,
        configuration: &Configuration,
    ) {
        self.controls = Controls::default();
        let layout = PageLayout::new(area, if area.width >= 115 { area.width } else { 82 });
        if self.rule().is_some() {
            self.draw_rule(frame, palette, layout, analysis);
            return;
        }
        let PageLayout {
            header,
            main,
            footer: keys,
        } = layout;
        let roomy = main.height >= 21;
        let gap = u16::from(roomy);
        let undo = matches!(self.turn, Turn::Local(Operation::Undo));
        let Proposal::Guidance(guidance) = &self.proposal else {
            return;
        };
        let preview = &guidance.preview;
        let next = self.next();
        let item = &analysis.recommendations[self.indices[next]];
        draw_header(
            palette,
            frame,
            header,
            if undo && item.skill().is_some() {
                "gentrail / Remove skill"
            } else if undo {
                "gentrail / Remove instructions"
            } else {
                if header.width >= 115 {
                    "Review change"
                } else {
                    "gentrail / Review suggested change"
                }
            },
        );
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let muted = Style::default().fg(palette.muted);
        // The suggestion list groups identical guidance across harnesses. Keep
        // that numbering while reviewing each destination independently.
        let groups: Vec<_> = self
            .indices
            .chunk_by(|&a, &b| {
                analysis.recommendations[a].suggestion() == analysis.recommendations[b].suggestion()
            })
            .collect();
        let count = groups.len();
        let mut start = 0;
        let mut current = 0;
        while start + groups[current].len() <= next {
            start += groups[current].len();
            current += 1;
        }
        let destinations = groups[current].len();
        if count > 1 {
            frame.render_widget(
                Paragraph::new(format!("{} of {count}", current + 1))
                    .alignment(Alignment::Right)
                    .style(muted),
                header,
            );
        }
        let rows = if roomy { count.min(3) } else { 1 };
        let first = current.saturating_sub(rows / 2).min(count - rows);
        let label_height = u16::from(main.height >= 12);
        let [label, titles, _, mut body] = Layout::vertical([
            Constraint::Length(label_height),
            Constraint::Length(rows as u16),
            Constraint::Length(gap),
            Constraint::Min(1),
        ])
        .areas(main);
        frame.render_widget(
            Line::styled(
                if undo {
                    "Installed change"
                } else if count == 1 {
                    "Suggested improvement"
                } else {
                    if header.width >= 115 {
                        "Queue"
                    } else {
                        "Suggested improvements"
                    }
                },
                muted,
            ),
            label,
        );
        // Never clip a long explanation. Leave it in the scrollable conversation.

        if main.height >= 17
            && let Some((_, Message::Reply(text))) = self
                .transcript
                .iter()
                .enumerate()
                .find(|(_, m)| !matches!(m, Message::Status(_)))
        {
            let (prose, _) = split_reply(text);
            let why = markdown::render(prose, palette, body.width);
            let height = wrapped_height(&why, body.width);
            if height > 0 && height <= 4 && body.height >= height + 12 + 3 * gap {
                let [heading, reason, _, rest] = Layout::vertical([
                    Constraint::Length(1),
                    Constraint::Length(height),
                    Constraint::Length(1),
                    Constraint::Min(1),
                ])
                .areas(body);
                frame.render_widget(
                    Line::styled(
                        if count == 1 {
                            format!("Why {} recommends this", self.agent_label())
                        } else {
                            format!("Why {} recommends these changes", self.agent_label())
                        },
                        bold,
                    ),
                    heading,
                );
                frame.render_widget(Paragraph::new(why).wrap(Wrap { trim: false }), reason);

                body = rest;
            }
        }
        let mut offset = groups[..first]
            .iter()
            .map(|group| group.len())
            .sum::<usize>();
        for (row, group) in groups[first..first + rows].iter().enumerate() {
            let pos = first + row;
            let end = offset + group.len();
            let (symbol, color) = if pos < current {
                let outcomes = &self.results[offset..end];
                if outcomes.iter().any(|r| matches!(r, ResultKind::Failed(_))) {
                    ("! ", palette.danger)
                } else if outcomes.iter().all(|r| matches!(r, ResultKind::Applied)) {
                    ("✓ ", palette.success)
                } else if outcomes.iter().any(|r| matches!(r, ResultKind::Applied)) {
                    ("◐ ", palette.success)
                } else {
                    ("– ", palette.muted)
                }
            } else if label_height == 0 {
                ("Suggestion: ", palette.muted)
            } else if count == 1 {
                ("", palette.text)
            } else if pos == current {
                ("› ", palette.accent)
            } else {
                ("○ ", palette.muted)
            };
            offset = end;
            let text = analysis.recommendations[group[0]].suggestion();
            frame.render_widget(
                Line::from(vec![
                    Span::styled(symbol, bold.fg(color)),
                    Span::styled(text, if pos == current { bold } else { muted }),
                ]),
                Rect::new(titles.x, titles.y + row as u16, titles.width, 1),
            );
        }
        let scope = match configuration.scope {
            Scope::User => "User",
            Scope::Repo(_) => "Repository",
            Scope::Dir(_) => "Directory",
        };
        let kind = if item.skill().is_some() {
            "skill"
        } else if matches!(item.agent.as_str(), "pi" | "Codex") {
            "AGENTS.md update"
        } else {
            "instructions update"
        };
        let target = std::path::Path::new(&preview.target);
        let target = target
            .strip_prefix(&configuration.home)
            .map(|relative| format!("~/{}", relative.display()))
            .unwrap_or_else(|_| preview.target.clone());
        let mut info = format!("{} · {scope} {kind}", item.agent);
        if let Some(skill) = item.skill() {
            info.push_str(&format!(" · {skill}"));
        }
        if destinations > 1 {
            info.push_str(&format!(" · Target {} of {destinations}", next - start + 1));
        }
        let mut lines = vec![Line::styled(info, bold)];
        if let Some(note) = &self.note {
            lines.push(Line::styled(note.clone(), muted));
        }
        if undo {
            lines.push(Line::raw(if item.skill().is_some() {
                "This will remove the installed skill and stop tracking it."
            } else {
                "This will remove the instructions below and stop tracking this change."
            }));
        }
        if self.show_markers {
            lines.push(Line::styled(
                display_text(&target),
                Style::default().fg(palette.accent),
            ));
        }
        if roomy {
            lines.push(Line::default());
        }
        let revised = preview.revision.is_some();
        let label = if self.show_markers {
            "Full diff"
        } else if undo {
            "What will be removed"
        } else if revised {
            "Revised change"
        } else {
            "Proposed change"
        };
        let framed = body.height >= 11;
        let pad = u16::from(body.height >= 19);
        let border = review_panel(
            palette,
            label,
            if revised {
                bold.fg(palette.warning)
            } else {
                muted
            },
            pad,
        );
        let inner = if framed { border.inner(body) } else { body };
        // Keep the addition marker in a separate gutter so even long tokens wrap
        // under the text. The full diff always includes the literal file heading.
        let width = inner.width.saturating_sub(2);
        let mut additions = Vec::new();
        let mut height = wrapped_height(&lines, width);
        let content = if self.show_markers || item.skill().is_some() {
            preview.content.as_str()
        } else {
            preview
                .revision
                .as_deref()
                .unwrap_or_else(|| item.action.trim_end_matches('\n'))
        };
        for line in content.lines() {
            let marker = line.starts_with("<!-- gentrail-artifact:")
                || line.starts_with("<!-- /gentrail-artifact:");
            if !self.show_markers && marker {
                continue;
            }
            let style = if marker {
                muted
            } else if undo {
                Style::default().fg(palette.danger)
            } else {
                Style::default().fg(palette.success)
            };
            additions.push((height, style));
            let row = Line::styled(line, style);
            height = height.saturating_add(wrapped_height(std::slice::from_ref(&row), width));
            lines.push(row);
        }
        let desired = height.saturating_add(body.height - inner.height);
        let (diff, chat, actions) = self.review_layout(body, desired, gap);
        self.controls.diff = diff;
        let mut content = if framed {
            let inner = border.inner(diff);
            frame.render_widget(border, diff);
            inner
        } else {
            diff
        };
        let gutter = content.x;
        content.x += 2;
        content.width = width;
        self.diff.draw(frame, content, lines);
        for (row, style) in additions {
            if let Some(y) = row
                .checked_sub(self.diff.offset)
                .filter(|&y| y < content.height)
            {
                frame.render_widget(
                    Span::styled(if undo { "−" } else { "+" }, style),
                    Rect::new(gutter, content.y + y, 1, 1),
                );
            }
        }
        self.draw_controls(frame, palette, chat, actions, keys);
    }

    fn draw_rule(
        &mut self,
        frame: &mut Frame,
        palette: &Palette,
        layout: PageLayout,
        analysis: &Analysis,
    ) {
        let Proposal::Rule(rule) = &self.proposal else {
            return;
        };

        let policy = &rule.policy;
        let item = &analysis.recommendations[self.indices[self.next()]];
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let muted = Style::default().fg(palette.muted);
        let PageLayout {
            header,
            main,
            footer: keys,
        } = layout;
        draw_header(
            palette,
            frame,
            header,
            if rule.stage == Stage::Remove {
                "gentrail / Remove rule"
            } else {
                if header.width >= 115 {
                    "Review change"
                } else {
                    "gentrail / Review suggested change"
                }
            },
        );
        let sample = analysis.diagnostics.replay[policy.tool as usize].for_trigger(policy.trigger);
        let warning = Style::default().fg(palette.warning);
        let observing = rule.stage == Stage::Observe;
        let mut title = display_text(item.suggestion());
        let mut context = Vec::new();
        let creating = policy.current.is_none();
        let agent = &item.agent;
        let condition = match policy.trigger {
            Trigger::Exact(test) => {
                let name = match test {
                    ExactTest::CargoTest => "Rust",
                    ExactTest::GoTest => "Go",
                    ExactTest::NpmTest => "npm",
                    ExactTest::Pytest => "Python",
                };
                title = format!("Run {name} tests in the project's Nix environment");
                format!(
                    "{agent} runs `{}` without arguments or a nix develop wrapper.",
                    test.command()
                )
            }
            Trigger::Direct if policy.tool == Tool::PiPython => {
                format!("{agent} runs python3 directly.")
            }
            Trigger::Direct => {
                format!("{agent} runs tests without a nix develop wrapper.")
            }
        };
        context.push(Line::styled(title, bold));
        if creating {
            let evidence = match policy.trigger {
                Trigger::Exact(test) => {
                    let recoveries = analysis.diagnostics.replay[policy.tool as usize].exact
                        [test as usize]
                        .recoveries;
                    let times = if recoveries == 1 {
                        "once".to_owned()
                    } else {
                        format!("{recoveries} times")
                    };
                    format!(
                        "All {} direct runs of `{}` failed. After repeated failures, the same test passed in nix develop {times}.",
                        sample.failed,
                        test.command()
                    )
                }
                Trigger::Direct if policy.tool == Tool::PiPython => format!(
                    "All {} matching commands failed because python3 was missing.",
                    sample.missing
                ),
                Trigger::Direct => format!(
                    "All {} test commands without a nix develop wrapper failed.",
                    sample.failed
                ),
            };
            context.push(Line::styled(format!("  {evidence}"), muted));
            if policy.tool != Tool::PiPython && policy.trigger == Trigger::Direct {
                context.push(Line::styled(
                    format!(
                        "  In {} sessions, the same test then passed in nix develop.",
                        item.sessions
                    ),
                    muted,
                ));
            }
        }
        if self.indices.len() > 1 {
            frame.render_widget(
                Paragraph::new(format!("{} of {}", self.next() + 1, self.indices.len()))
                    .alignment(Alignment::Right)
                    .style(muted),
                header,
            );
        }
        let mut lines = Vec::new();
        let context_height = wrapped_height(&context, main.width);
        let main = if main.height >= context_height + 13 {
            let [area, _, rest] = Layout::vertical([
                Constraint::Length(context_height),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .areas(main);
            frame.render_widget(Paragraph::new(context).wrap(Wrap { trim: false }), area);
            rest
        } else {
            lines = context;
            lines.push(Line::default());
            main
        };
        let main = if creating {
            let roomy = main.height >= 16;
            let [heading, choices, _, rest] = Layout::vertical([
                Constraint::Length(u16::from(roomy)),
                Constraint::Length(1),
                Constraint::Length(u16::from(main.height >= 13)),
                Constraint::Min(1),
            ])
            .areas(main);
            if roomy {
                frame.render_widget(Line::styled("How should Gentrail respond?", bold), heading);
            }
            let mut x = choices.x;
            for (index, (stage, label)) in RuleReview::CHOICES.into_iter().enumerate() {
                let selected = rule.stage == stage;
                let text = if selected {
                    format!("[ {label} ]")
                } else {
                    format!("  {label}  ")
                };
                let target = Rect::new(x, choices.y, text.len() as u16, 1);
                self.controls.choices[index] = target;
                frame.render_widget(
                    Line::styled(
                        text,
                        if selected {
                            bold.fg(palette.accent)
                        } else {
                            muted
                        },
                    ),
                    target,
                );
                x = target.right() + 1;
            }
            rest
        } else {
            main
        };
        let scope = rule.scope;
        let gap = u16::from(main.height >= 10);
        let budget = self.review_limit(main, gap);
        let spacious = budget >= 13;
        review_field(&mut lines, "When", &condition, bold, spacious);
        match rule.stage {
            Stage::Warn => review_field(
                &mut lines,
                &format!("Remind {}", item.agent),
                &policy.message,
                bold,
                spacious,
            ),
            Stage::Block => review_field(
                &mut lines,
                "Reason for blocking",
                &policy.message,
                bold,
                spacious,
            ),
            Stage::Observe | Stage::Disabled | Stage::Remove => {}
        }
        review_field(&mut lines, "Applies to", scope, bold, spacious);
        let effect = match rule.stage {
            Stage::Observe if rule.save_only => "Save the rule without recording calls.",
            Stage::Observe => "Gentrail will track matches without warnings or blocks.",
            Stage::Warn => "The command can still run. Gentrail will track each match.",
            Stage::Block => "Gentrail will block matching commands and track each attempt.",
            Stage::Disabled => "Stop checking this rule but keep its settings.",
            Stage::Remove => "Delete this rule and stop tracking it.",
        };
        let mut notes = vec![Line::styled(effect, muted)];
        if !rule.save_only {
            match rule.activation() {
                Activation::Keep => {}
                Activation::Install(Mode::Observe) => notes.push(Line::styled(
                    format!(
                        "Gentrail will install a hook. Restart {} to start tracking.",
                        item.agent
                    ),
                    muted,
                )),
                Activation::Install(Mode::Enforce) | Activation::Promote => {
                    if rule.activates_other_rules() {
                        notes.push(Line::styled(format!("This also activates other {} rules in {scope}. They may warn or block commands.", item.agent), warning));
                    }
                    let action = if rule.activation() == Activation::Promote {
                        "update"
                    } else {
                        "install"
                    };
                    notes.push(Line::styled(
                        format!(
                            "Gentrail will {action} the hook. Restart {} to activate it.",
                            item.agent
                        ),
                        muted,
                    ));
                }
            }
        }
        if (self.show_markers || !creating)
            && matches!(rule.stage, Stage::Block | Stage::Warn | Stage::Observe)
        {
            lines.push(Line::default());
            let evidence = if policy.tool == Tool::PiPython {
                format!(
                    "{} matches · {} reported python3 missing · {} succeeded",
                    sample.matches, sample.missing, sample.passed
                )
            } else {
                format!(
                    "{} matches · {} failed · {} succeeded",
                    sample.matches, sample.failed, sample.passed
                )
            };
            lines.push(Line::raw(evidence));
            if sample.passed > 0 {
                lines.push(Line::styled(
                    "The rule also matches commands that succeeded.",
                    warning,
                ));
            }
            if analysis.coverage.has_read_gaps() {
                lines.push(Line::styled(
                    "Partial scan. Some calls couldn’t be checked.",
                    warning,
                ));
            }
            if observing {
                lines.push(Line::styled(
                    format!("Reminder if enabled later: {}", policy.message),
                    muted,
                ));
            }
        }
        if self.show_markers {
            lines.extend([
                Line::default(),
                Line::styled("Rule details", bold),
                Line::styled(display_text(&policy.path.to_string_lossy()), muted),
                Line::raw(policy.tool.expression(policy.trigger)),
            ]);
            lines.push(Line::default());
            lines.push(Line::styled("Last scan · UTC", bold));
            lines.extend(rule.replay.lines().map(|line| Line::raw(line.to_owned())));
            for (day, tools) in analysis.diagnostics.replay_days.iter().rev().take(31) {
                let row = tools[policy.tool as usize].for_trigger(policy.trigger);
                if row.matches > 0 {
                    lines.push(Line::raw(format!(
                        "{day}   {} matched · {} failed · {} succeeded",
                        row.matches, row.failed, row.passed
                    )));
                }
            }
        }
        let label = match rule.stage {
            Stage::Remove => "Rule to remove",
            Stage::Disabled => "Rule to disable",
            _ if self.show_markers => "Rule details",
            _ => "Proposed rule",
        };
        let framed = budget >= 6;
        let border = review_panel(palette, label, muted, u16::from(budget >= 16));
        let inner = if framed { border.inner(main) } else { main };
        let note_height = wrapped_height(&notes, main.width);
        let outside = budget >= note_height + 6;
        let extra = if outside {
            note_height + 1
        } else {
            lines.push(Line::default());
            lines.append(&mut notes);
            0
        };
        let desired =
            wrapped_height(&lines, inner.width).saturating_add(main.height - inner.height + extra);
        let (diff, chat, actions) = self.review_layout(main, desired, gap);
        let mut content = diff;
        if outside {
            content.height = content.height.saturating_sub(extra);
            let area = Rect::new(diff.x, content.bottom() + 1, diff.width, note_height);
            frame.render_widget(Paragraph::new(notes).wrap(Wrap { trim: false }), area);
        }
        self.controls.diff = content;
        if framed {
            let inner = border.inner(content);
            frame.render_widget(border, content);
            content = inner;
        }
        self.diff.draw(frame, content, lines);
        self.draw_controls(frame, palette, chat, actions, keys);
    }

    fn action_height(&self, area: Rect) -> u16 {
        2 + u16::from(self.can_message()) + u16::from(self.rule().is_none() && area.height >= 13)
    }

    fn review_limit(&self, area: Rect, gap: u16) -> u16 {
        let reserve = if self.transcript.is_empty() && !self.guardrail_visible() {
            0
        } else {
            (area.height / 3).clamp(2, 8)
        };
        area.height
            .saturating_sub(self.action_height(area) + gap + reserve)
            .max(1)
    }

    fn review_layout(&self, area: Rect, desired: u16, gap: u16) -> (Rect, Rect, Rect) {
        let limit = self.review_limit(area, gap);
        let [proposal, _, conversation, controls] = Layout::vertical([
            Constraint::Length(desired.min(limit)),
            Constraint::Length(gap),
            Constraint::Min(0),
            Constraint::Length(self.action_height(area)),
        ])
        .areas(area);
        (proposal, conversation, controls)
    }

    fn draw_chat(&mut self, frame: &mut Frame, palette: &Palette, area: Rect) {
        let mut lines = Vec::new();
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        for (index, message) in self.transcript.iter().enumerate() {
            if !lines.is_empty() && area.height >= 5 {
                lines.push(Line::default());
            }
            match message {
                Message::Reply(text) => {
                    let (prose, _) = split_reply(text);
                    let label = if prose.is_empty() && matches!(self.turn, Turn::Working(_)) {
                        format!("{} · Thinking…", self.agent_label())
                    } else if index == 0 {
                        format!("Why {} recommends this", self.agent_label())
                    } else {
                        self.agent_label().to_owned()
                    };
                    let mut reply = markdown::render(prose, palette, area.width);
                    if area.height == 1 && !reply.is_empty() {
                        lines.extend(reply);
                        continue;
                    }
                    if area.height < 5
                        && let Some(first) = reply.first_mut()
                    {
                        first.spans.insert(
                            0,
                            Span::styled(
                                format!("{}: ", self.agent_label()),
                                bold.fg(palette.accent),
                            ),
                        );
                    } else {
                        lines.push(Line::styled(label, bold.fg(palette.accent)));
                    }
                    lines.extend(reply);
                }
                Message::User(text) => {
                    lines.push(Line::from(vec![
                        Span::styled("You: ", bold),
                        Span::raw(text.as_str()),
                    ]));
                }
                Message::Status(text) => lines.push(Line::styled(
                    display_text(text),
                    Style::default().fg(palette.muted),
                )),
            }
        }
        if self.chat.height != area.height && self.chat.offset == self.chat.max_offset {
            self.chat.offset = u16::MAX;
        }
        self.chat.draw(frame, area, lines);
    }

    fn draw_guardrail(&self, frame: &mut Frame, palette: &Palette, area: Rect) {
        if area.is_empty() {
            return;
        }
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let muted = Style::default().fg(palette.muted);
        match self.guardrail() {
            Some(Guardrail::Ready(preview)) => {
                let mut lines = vec![
                    Line::styled(
                        format!("{} {}", preview.rule.action.as_str(), preview.rule.name),
                        bold,
                    ),
                    Line::styled(preview.rule.expression.as_str(), muted),
                    Line::raw(preview.summary()),
                ];
                if area.height >= 6 {
                    lines.push(Line::styled(
                        "Press Ctrl+L to add this rule to rules.json.",
                        muted,
                    ));
                    let block = review_panel(
                        palette,
                        "Guardrail rule (replay-verified)",
                        bold.fg(palette.accent),
                        0,
                    );
                    let target = Rect {
                        height: area.height.min(6),
                        ..area
                    };
                    let inner = block.inner(target);
                    frame.render_widget(block, target);
                    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
                } else {
                    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
                }
            }
            Some(Guardrail::Applied(message)) => {
                frame.render_widget(
                    Paragraph::new(display_text(message))
                        .style(Style::default().fg(palette.success))
                        .wrap(Wrap { trim: false }),
                    area,
                );
            }
            Some(Guardrail::Failed(message)) => {
                frame.render_widget(
                    Paragraph::new(display_text(message))
                        .style(Style::default().fg(palette.warning))
                        .wrap(Wrap { trim: false }),
                    area,
                );
            }
            None | Some(Guardrail::Replaying(..)) => {}
        }
    }

    fn draw_controls(
        &mut self,
        frame: &mut Frame,
        palette: &Palette,
        chat_area: Rect,
        actions: Rect,
        keys: Rect,
    ) {
        if self.focus == Focus::Chat && !self.transcript.is_empty() {
            self.draw_chat(frame, palette, chat_area);
        } else if self.focus != Focus::Chat {
            self.draw_guardrail(frame, palette, chat_area);
        }
        let muted = Style::default().fg(palette.muted);
        let normal = Style::default().fg(palette.text);
        let selected = normal.fg(palette.accent).add_modifier(Modifier::BOLD);
        let waiting = matches!(self.turn, Turn::Working(_));
        let more = self.diff.offset < self.diff.max_offset;
        let mut y = actions.y;
        let chat = self.can_message();
        let undo = matches!(self.turn, Turn::Local(Operation::Undo));
        if actions.height > 2 + u16::from(chat) {
            frame.render_widget(
                Line::styled(
                    "What would you like to do?",
                    normal.add_modifier(Modifier::BOLD),
                ),
                Rect::new(actions.x, y, actions.width, 1),
            );
            y += 1;
        }
        for (focus, label) in [
            (
                Focus::Approve,
                if let Some(rule) = self.rule() {
                    match rule.stage {
                        Stage::Observe if rule.save_only => "1. Save rule only",
                        Stage::Observe => "1. Track only",
                        Stage::Warn if rule.activates_other_rules() => {
                            "1. Enable rules and remind agent"
                        }
                        Stage::Block if rule.activates_other_rules() => {
                            "1. Enable rules and block command"
                        }
                        Stage::Warn => "1. Remind agent",
                        Stage::Block => "1. Block command",
                        Stage::Disabled => "1. Disable rule",
                        Stage::Remove => "1. Confirm removal",
                    }
                } else if undo {
                    "1. Confirm removal"
                } else {
                    "1. Approve change"
                },
            ),
            (Focus::Chat, "2. Message agent"),
            (
                Focus::Skip,
                if chat {
                    if self
                        .rule()
                        .is_some_and(|rule| rule.policy.current.is_some())
                        && self.indices.len() == 1
                    {
                        "3. Cancel"
                    } else if self.rule().is_some() {
                        "3. Skip rule"
                    } else {
                        "3. Skip change"
                    }
                } else if undo || (self.rule().is_some() && self.indices.len() == 1) {
                    "2. Cancel"
                } else {
                    "2. Skip change"
                },
            ),
        ] {
            if !chat && focus == Focus::Chat {
                continue;
            }
            let row = Rect::new(actions.x, y, actions.width, 1);
            y += 1;
            let focused = self.focus == focus;
            let disabled = match focus {
                Focus::Chat => false,
                Focus::Approve => waiting || more,
                Focus::Skip => waiting,
            };
            let style = if disabled {
                muted
            } else if focused {
                selected
            } else {
                normal
            };
            let mut line = Line::from(vec![
                Span::styled(if focused { "› " } else { "  " }, selected),
                Span::styled(label, style),
            ]);
            let target = Rect {
                width: line.width() as u16,
                ..row
            };
            match focus {
                Focus::Approve => {
                    if !waiting {
                        self.controls.approve = target;
                    }
                    let note = if let Turn::Working(start) = self.turn {
                        format!(
                            "{} {} · {}s",
                            spinner(start.elapsed()),
                            self.agent_label(),
                            start.elapsed().as_secs()
                        )
                    } else if more && self.rule().is_some() {
                        "PgDn Review".into()
                    } else if more {
                        "PgDn to read diff before approving".into()
                    } else if self.rule().is_some() && !self.show_markers {
                        "^D Details".into()
                    } else if self.show_markers {
                        "^D Back to preview".into()
                    } else {
                        "^D View full diff".into()
                    };
                    line.push_span(Span::styled(format!("   {note}"), muted));
                }

                Focus::Chat => {
                    line.push_span("  ");
                    self.controls.input = row;
                    if focused {
                        // Inline mode keeps the terminal cursor at the viewport origin for reflow.
                        let mut available = usize::from(row.width).saturating_sub(line.width() + 1);
                        let mut start = self.cursor;
                        for (index, c) in self.input[..self.cursor].char_indices().rev() {
                            let width = Span::raw(c.to_string()).width();
                            if width > available {
                                break;
                            }
                            available -= width;
                            start = index;
                        }
                        line.push_span(Span::styled(&self.input[start..self.cursor], normal));
                        let caret = if self.blink.elapsed().as_millis() % 1000 < 500 {
                            "▏"
                        } else {
                            " "
                        };
                        line.push_span(Span::styled(caret, selected));
                        line.push_span(Span::styled(&self.input[self.cursor..], normal));
                    }
                }
                Focus::Skip => {
                    if !waiting {
                        self.controls.skip = target;
                    }
                }
            }
            frame.render_widget(line, row);
        }
        let chat_help;
        let help = if self.focus == Focus::Chat {
            chat_help = if self.reviewer.is_none() {
                "Ctrl+R Choose a reviewer   Esc Back".to_owned()
            } else {
                format!(
                    "Enter Send to {} (can read project files){}  Esc Back",
                    self.agent_label(),
                    if self.conversation.is_none() {
                        "  ^R Change"
                    } else {
                        "  ^C Stop"
                    }
                )
            };
            &chat_help
        } else if self.alternative_rule().is_some() {
            "↑↓ Move   Enter Select   ^G Review rule   Esc Back"
        } else if let Some(rule) = self.rule()
            && rule.policy.current.is_none()
        {
            if rule.save_only {
                "←→ Mode  ↑↓ Move  Enter Select  ^G Guidance  ^S Include hook  Esc Back"
            } else if rule.activation() == Activation::Install(Mode::Observe) {
                "←→ Mode  ↑↓ Move  Enter Select  ^G Guidance  ^S Save only  Esc Back"
            } else {
                "←→ Mode   ↑↓ Move   Enter Select   ^G Guidance   Esc Back"
            }
        } else if self.guardrail_ready()
            && (!chat || matches!(self.turn, Turn::Local(_) | Turn::Failed))
        {
            "↑↓ Move   Enter Select   ^L Add rule   Esc Back"
        } else if !chat || matches!(self.turn, Turn::Local(_) | Turn::Failed) {
            "↑↓ Move   Enter Select   Esc Back"
        } else {
            "↑↓ Move   Enter Select   Esc Minimize   ^C Stop"
        };
        frame.render_widget(Line::styled(help, muted), keys);
    }
}
