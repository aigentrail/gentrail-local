use super::*;
use crate::{hooks, pii, update};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Page {
    Hooks,
    Pii,
    Connect,
}

#[derive(Clone, Copy)]
enum Command {
    Scope,
    Mode,
    Install,
    Remove,
    Edit,
    Detect,
    Redact,
    Preview,
    Update,
    Confirm,
    Cancel,
    Back,
}

#[derive(Clone, Copy)]
enum Confirmation {
    Install(Mode),
    Remove,
    Update,
}

enum UpdateState {
    Idle,
    Loading(Receiver<Result<String, String>>),
}

pub(super) struct Screen {
    page: Page,
    selected: usize,
    height: u16,
    scroll: u16,
    mode: Mode,
    scope: Scope,
    hook_status: Result<Vec<hooks::Status>, String>,
    input: String,
    editing: bool,
    confirmation: Option<Confirmation>,
    update: UpdateState,
    output: String,
    targets: Vec<(Rect, usize, Command)>,
}

impl Screen {
    pub(super) fn new(page: Page, configuration: &Configuration) -> Self {
        Self {
            page,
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
                    Some(&configuration.home),
                )
            } else {
                Ok(Vec::new())
            },
            input: String::new(),
            editing: false,
            confirmation: None,
            update: UpdateState::Idle,
            output: String::new(),
            targets: Vec::new(),
        }
    }

    fn commands(&self) -> Vec<(&'static str, Command)> {
        if self.confirmation.is_some() {
            return vec![("Confirm", Command::Confirm), ("Cancel", Command::Cancel)];
        }
        let mut commands = match self.page {
            Page::Hooks => vec![
                ("Scope", Command::Scope),
                ("Mode", Command::Mode),
                ("Install / Apply", Command::Install),
                ("Remove", Command::Remove),
            ],
            Page::Pii => vec![
                ("Enter / paste text", Command::Edit),
                ("Check PII", Command::Detect),
                ("Preview masked text", Command::Redact),
            ],
            Page::Connect => vec![
                ("Preview sync summary locally", Command::Preview),
                ("Check for updates", Command::Update),
            ],
        };
        commands.push(("Back to Home", Command::Back));
        commands
    }

    pub(super) fn poll(&mut self) {
        let UpdateState::Loading(receiver) = &self.update else {
            return;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("Update check stopped unexpectedly.".into()),
        };
        self.output = result.unwrap_or_else(|error| error);
        self.update = UpdateState::Idle;
    }

    pub(super) fn invalidate(&mut self) {
        self.targets.clear();
    }

    pub(super) fn event(
        &mut self,
        event: Event,
        configuration: &Configuration,
        scan: &ScanState,
    ) -> bool {
        let command = match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if self.editing {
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
                    return false;
                }
                match key.code {
                    KeyCode::Esc => {
                        if self.confirmation.take().is_none() {
                            return true;
                        }
                        self.selected = 0;
                        return false;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.selected = (self.selected + 1).min(self.commands().len() - 1);
                        self.reveal_selection();
                        return false;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.selected = self.selected.saturating_sub(1);
                        self.reveal_selection();
                        return false;
                    }
                    KeyCode::Enter => self.commands()[self.selected].1,
                    KeyCode::Char(number @ '1'..='5') => {
                        let index = number as usize - '1' as usize;
                        let Some(&(_, command)) = self.commands().get(index) else {
                            return false;
                        };
                        self.selected = index;
                        command
                    }
                    _ => return false,
                }
            }
            Event::Paste(text) if self.editing => {
                self.append(&text);
                return false;
            }
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    let position = Position::new(mouse.column, mouse.row);
                    let Some(&(_, index, command)) = self
                        .targets
                        .iter()
                        .find(|(area, _, _)| area.contains(position))
                    else {
                        return false;
                    };
                    self.selected = index;
                    self.reveal_selection();
                    command
                }
                MouseEventKind::ScrollDown => {
                    self.scroll = self.scroll.saturating_add(1);
                    return false;
                }
                MouseEventKind::ScrollUp => {
                    self.scroll = self.scroll.saturating_sub(1);
                    return false;
                }
                _ => return false,
            },
            _ => return false,
        };
        self.activate(command, configuration, scan)
    }

    fn reveal_selection(&mut self) {
        let row = if self.page == Page::Hooks && self.confirmation.is_none() {
            match self.selected {
                0 | 1 => 0,
                index => index as u16 * 2 + 6,
            }
        } else {
            self.selected as u16 * 2 + u16::from(self.confirmation.is_some())
        };
        self.scroll = self.scroll.min(row);
        if row >= self.scroll.saturating_add(self.height) {
            self.scroll = row + 1 - self.height;
        }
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

    fn activate(
        &mut self,
        command: Command,
        configuration: &Configuration,
        scan: &ScanState,
    ) -> bool {
        let result = match command {
            Command::Back => return true,
            Command::Cancel => {
                self.confirmation = None;
                self.selected = 0;
                return false;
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
                            Some(&configuration.home),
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
                            Some(&configuration.home),
                        );
                        self.output = format!("{error}. User scope selected.");
                    }
                }
                return false;
            }
            Command::Mode => {
                self.mode = match self.mode {
                    Mode::Observe => Mode::Enforce,
                    Mode::Enforce => Mode::Observe,
                };
                return false;
            }
            Command::Install => {
                self.confirmation = Some(Confirmation::Install(self.mode));
                self.selected = 0;
                return false;
            }
            Command::Remove => {
                self.confirmation = Some(Confirmation::Remove);
                self.selected = 0;
                return false;
            }
            Command::Update => {
                if !matches!(self.update, UpdateState::Loading(_)) {
                    self.confirmation = Some(Confirmation::Update);
                    self.selected = 0;
                }
                return false;
            }
            Command::Edit => {
                self.editing = true;
                return false;
            }
            Command::Confirm => {
                let confirmation = self.confirmation.take();
                self.selected = 0;
                match confirmation {
                    Some(Confirmation::Install(mode)) => {
                        self.hooks(hooks::Action::Install, mode, configuration)
                    }
                    Some(Confirmation::Remove) => {
                        self.hooks(hooks::Action::Remove, self.mode, configuration)
                    }
                    Some(Confirmation::Update) => {
                        let (sender, receiver) = mpsc::sync_channel(1);
                        match std::thread::Builder::new()
                            .name("gentrail-update-check".into())
                            .spawn(move || {
                                let _ = sender.send(update::run(true).map(|message| {
                                    message.replace(
                                        " Run gentrail update to install.",
                                        " No update was installed.",
                                    )
                                }));
                            }) {
                            Ok(_) => {
                                self.update = UpdateState::Loading(receiver);
                                Ok("Checking release metadata…".into())
                            }
                            Err(_) => Err("Cannot start update check.".into()),
                        }
                    }
                    None => return false,
                }
            }
            Command::Detect => pii::detect(&self.input).and_then(|findings| {
                serde_json::to_string_pretty(&findings)
                    .map_err(|_| "Cannot format findings.".into())
            }),
            Command::Redact => pii::redact(&self.input),
            Command::Preview => match scan {
                ScanState::Ready(report) => serde_json::to_string_pretty(report)
                    .map_err(|_| "Cannot format summary.".into()),
                _ => Err("Scan local sessions on Home first. No summary was sent or saved.".into()),
            },
        };
        self.output = result.unwrap_or_else(|error| error);
        self.scroll = 0;
        false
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
            Some(&configuration.home),
        )?;
        self.hook_status = Ok(statuses);
        Ok(if action == hooks::Action::Remove {
            "Hooks removed."
        } else {
            "Hooks applied. Restart agents."
        }
        .into())
    }

    pub(super) fn title(&self) -> &'static str {
        match self.page {
            Page::Hooks => "AGENT HOOKS",
            Page::Pii => "CHECK / REDACT PII",
            Page::Connect => "CONNECT / UPDATE",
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
        self.height = area.height.max(1);
        let mut lines = Vec::new();
        let mut button_rows = Vec::new();
        if self.confirmation.is_some() {
            let question = match self.confirmation {
                Some(Confirmation::Install(mode)) => format!("Apply {} hooks?", mode_label(mode)),
                Some(Confirmation::Remove) => "Remove Gentrail hooks?".into(),
                Some(Confirmation::Update) => "Check release metadata on api.github.com?".into(),
                None => unreachable!("pending confirmation"),
            };
            lines.push(Line::styled(question, Style::default().fg(palette.warning)));
            if self.page == Page::Hooks {
                // Keep the selected scope visible before a confirmed write.
                lines[0] = Line::styled(
                    format!("{} · {}", lines[0], self.scope.name()),
                    Style::default().fg(palette.warning),
                );
            }
        }
        for (index, (label, command)) in self.commands().into_iter().enumerate() {
            if index > 0 && !(self.page == Page::Hooks && self.confirmation.is_none() && index == 1)
            {
                lines.push(Line::raw(""));
            }
            if self.page == Page::Hooks && self.confirmation.is_none() && index == 2 {
                let mut rows = Vec::new();
                for agent in [hooks::Agent::Claude, hooks::Agent::Codex, hooks::Agent::Pi] {
                    let name = match agent {
                        hooks::Agent::Claude => "Claude Code",
                        hooks::Agent::Codex => "Codex",
                        hooks::Agent::Pi => "pi",
                    };
                    let status =
                        self.hook_status.as_ref().ok().and_then(|statuses| {
                            statuses.iter().find(|status| status.agent == agent)
                        });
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
                lines.extend(table_lines(
                    palette,
                    &["AGENT", "STATUS", "MODE"],
                    &rows,
                    Alignment::Left,
                ));
                lines.push(Line::raw(""));
            }
            let label = if self.page == Page::Hooks && self.confirmation.is_none() {
                match command {
                    Command::Scope => format!("Scope: {}", self.scope.name()),
                    Command::Mode => format!("Mode: {}", mode_label(self.mode)),
                    _ => label.into(),
                }
            } else {
                label.into()
            };
            let text = format!("[{} {label}]", index + 1);
            let inline = self.page == Page::Hooks && self.confirmation.is_none() && index == 1;
            let row = if inline { 0 } else { lines.len() as u16 };
            let column = if inline {
                lines[0].width() as u16 + 2
            } else {
                0
            };
            button_rows.push((row, column, text.len() as u16, index, command));
            let button = Line::styled(
                text,
                Style::default()
                    .fg(if index == self.selected {
                        palette.success
                    } else {
                        palette.accent
                    })
                    .add_modifier(if index == self.selected {
                        Modifier::BOLD | Modifier::UNDERLINED
                    } else {
                        Modifier::empty()
                    }),
            );
            if inline {
                lines[0].spans.push(Span::raw("  "));
                lines[0].spans.extend(button.spans);
            } else {
                lines.push(button);
            }
        }
        let details = match self.page {
            Page::Hooks => Vec::new(),
            Page::Pii => vec![
                Line::raw("Enter text locally. Input is hidden. Esc / Enter finishes editing."),
                Line::raw(format!(
                    "Input: {} bytes{}",
                    self.input.len(),
                    if self.editing { " · Editing" } else { "" }
                )),
                Line::raw("Checks email, dashed SSNs, Luhn cards and typed placeholders."),
                Line::raw("Not a full secret detector. Zero hits do not prove safety."),
                Line::raw("Masked preview only. No files are changed or text uploaded."),
            ],
            Page::Connect => vec![
                Line::raw("Sync preview contains only counters and dates from your last scan."),
                Line::raw("Preview stays local. No upload, saved file or automatic sync."),
                Line::raw("Update check contacts GitHub only after confirmation."),
                Line::raw("Checks version metadata only. Does not download or install a binary."),
            ],
        };
        lines.push(Line::raw(""));
        lines.extend(details);
        if self.page == Page::Hooks {
            if let Err(error) = &self.hook_status {
                lines.push(Line::styled(
                    error.clone(),
                    Style::default().fg(palette.warning),
                ));
            }
            if self.confirmation.is_some() {
                let root = match &self.scope {
                    Scope::User => &configuration.home,
                    Scope::Repo(root) | Scope::Dir(root) => root,
                };
                lines.push(Line::raw(format!(
                    "Root: {}",
                    root.to_string_lossy()
                        .chars()
                        .filter(|character| !character.is_control())
                        .collect::<String>()
                )));
            }
        }
        if let Some(Confirmation::Install(mode)) = self.confirmation {
            lines.push(Line::raw(match mode {
                Mode::Observe => "Record only logs locally. Restart agents after applying.",
                Mode::Enforce => {
                    "Enforce can block tool calls. Restart agents and review trust prompts."
                }
            }));
        }
        if let Some(Confirmation::Update) = self.confirmation {
            lines.push(Line::styled(
                "No session data is sent. No binary is installed.",
                Style::default().fg(palette.warning),
            ));
        }
        if !self.output.is_empty() {
            lines.push(Line::raw(""));
            lines.extend(self.output.lines().map(|line| {
                Line::raw(
                    line.chars()
                        .filter(|character| !character.is_control())
                        .collect::<String>(),
                )
            }));
        }
        draw_scrolled(palette, frame, area, lines, &mut self.scroll);
        for (row, column, width, index, command) in button_rows {
            if row >= self.scroll && row - self.scroll < area.height {
                self.targets.push((
                    Rect::new(
                        area.x + column,
                        area.y + row - self.scroll,
                        width.min(area.width.saturating_sub(column)),
                        1,
                    ),
                    index,
                    command,
                ));
            }
        }
    }
}
