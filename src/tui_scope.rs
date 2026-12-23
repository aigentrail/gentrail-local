use super::*;
use ratatui::widgets::Clear;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
struct ScopeEntry {
    label: String,
    detail: String,
    scope: Scope,
    frecency: u64,
}

fn dir_frecency(path: &Path) -> u64 {
    let probe = path.join(".git/HEAD");
    let modified = std::fs::metadata(&probe)
        .or_else(|_| std::fs::metadata(path))
        .and_then(|m| m.modified())
        .ok();
    let age_secs = modified
        .and_then(|t| std::time::SystemTime::now().duration_since(t).ok())
        .map_or(u64::MAX, |d| d.as_secs());
    let recency = if age_secs < 3_600 {
        1_000
    } else if age_secs < 86_400 {
        600
    } else if age_secs < 7 * 86_400 {
        300
    } else if age_secs < 30 * 86_400 {
        100
    } else {
        10
    };
    let git_bonus = if probe.exists() { 200 } else { 0 };
    recency + git_bonus
}

#[derive(Clone, Debug)]
pub(super) struct ScopePicker {
    query: String,
    selected: usize,
    entries: Vec<ScopeEntry>,
}

impl ScopePicker {
    pub(super) fn open(home: &Path, current: &Scope) -> Self {
        let mut entries = vec![ScopeEntry {
            label: "All projects".to_owned(),
            detail: "Every local agent session".to_owned(),
            scope: Scope::User,
            frecency: u64::MAX,
        }];
        if let Ok(default_scope) = Scope::tui_default()
            && let Scope::Repo(path) | Scope::Dir(path) = &default_scope
        {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Current folder");
            entries.push(ScopeEntry {
                label: format!("{name} (current)"),
                detail: display_path(home, path),
                scope: default_scope,
                frecency: u64::MAX - 1,
            });
        }
        let pinned_count = entries.len();
        let mut seen: std::collections::HashSet<PathBuf> = entries
            .iter()
            .filter_map(|e| match &e.scope {
                Scope::Repo(p) | Scope::Dir(p) => Some(p.clone()),
                Scope::User => None,
            })
            .collect();

        // Collect immediate project folders from ~/projects, ~/code, ~/src, ~/dev, and ~.
        let roots = [
            home.join("projects"),
            home.join("code"),
            home.join("src"),
            home.join("dev"),
            home.to_path_buf(),
        ];
        for root in roots {
            let Ok(read_dir) = std::fs::read_dir(&root) else {
                continue;
            };
            let mut dirs: Vec<PathBuf> = read_dir
                .filter_map(Result::ok)
                .filter_map(|entry| {
                    let name = entry.file_name();
                    if name.to_string_lossy().starts_with('.') {
                        return None;
                    }
                    let path = entry.path();
                    path.is_dir().then_some(path)
                })
                .collect();
            dirs.sort();
            for path in dirs {
                if entries.len() >= 200 {
                    break;
                }
                if !seen.insert(path.clone()) {
                    continue;
                }
                let label = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_owned();
                let scope = if path.join(".git").exists() {
                    Scope::Repo(path.clone())
                } else {
                    Scope::Dir(path.clone())
                };
                entries.push(ScopeEntry {
                    label,
                    detail: display_path(home, &path),
                    scope,
                    frecency: dir_frecency(&path),
                });
            }
        }
        // Keep All projects + Current pinned at top; rank remaining folders by frecency.
        entries[pinned_count..].sort_by(|a, b| {
            b.frecency
                .cmp(&a.frecency)
                .then_with(|| a.label.cmp(&b.label))
        });

        let selected = entries
            .iter()
            .position(|entry| &entry.scope == current)
            .unwrap_or(0);

        Self {
            query: String::new(),
            selected,
            entries,
        }
    }

    fn filtered(&self, home: &Path) -> Vec<ScopeEntry> {
        let query = self.query.trim();
        if query.is_empty() {
            return self.entries.clone();
        }
        let mut matches: Vec<(usize, std::cmp::Reverse<u64>, ScopeEntry)> = self
            .entries
            .iter()
            .filter_map(|entry| {
                let score = fuzzy_score(query, &entry.label)
                    .or_else(|| fuzzy_score(query, &entry.detail))?;
                let bonus = (entry.frecency.min(1_200) / 100) as usize;
                Some((
                    score.saturating_sub(bonus),
                    std::cmp::Reverse(entry.frecency),
                    entry.clone(),
                ))
            })
            .collect();
        matches.sort_by_key(|(score, rev_frecency, _)| (*score, *rev_frecency));
        let mut results: Vec<ScopeEntry> = matches.into_iter().map(|(_, _, e)| e).collect();

        // Allow typing an explicit path (supports leading ~/).
        let expanded = expand_tilde(home, query);
        if expanded.is_absolute() && expanded.is_dir() {
            let already = results.iter().any(|e| match &e.scope {
                Scope::Repo(p) | Scope::Dir(p) => p == &expanded,
                Scope::User => false,
            });
            if !already {
                let label = expanded
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(query)
                    .to_owned();
                let scope = if expanded.join(".git").exists() {
                    Scope::Repo(expanded.clone())
                } else {
                    Scope::Dir(expanded.clone())
                };
                results.insert(
                    0,
                    ScopeEntry {
                        label,
                        detail: display_path(home, &expanded),
                        scope,
                        frecency: dir_frecency(&expanded),
                    },
                );
            }
        }
        results
    }

    pub(super) fn query_is_empty(&self) -> bool {
        self.query.is_empty()
    }

    pub(super) fn clear_query(&mut self) {
        self.query.clear();
        self.selected = 0;
    }

    pub(super) fn paste(&mut self, text: &str) {
        for ch in text.chars() {
            if !ch.is_control() && self.query.len().saturating_add(ch.len_utf8()) <= 512 {
                self.query.push(ch);
            }
        }
        self.selected = 0;
    }

    pub(super) fn key(
        &mut self,
        home: &Path,
        code: KeyCode,
        modifiers: KeyModifiers,
    ) -> ScopeAction {
        let count = self.filtered(home).len();
        if modifiers.contains(KeyModifiers::CONTROL) {
            match code {
                KeyCode::Char('u') => {
                    self.query.clear();
                    self.selected = 0;
                }
                KeyCode::Char('w') => {
                    while self.query.ends_with(char::is_whitespace) {
                        self.query.pop();
                    }
                    while !self.query.is_empty() && !self.query.ends_with(char::is_whitespace) {
                        self.query.pop();
                    }
                    self.selected = 0;
                }
                KeyCode::Char('h') => {
                    self.query.pop();
                    self.selected = 0;
                }
                KeyCode::Char('n') | KeyCode::Char('j') if count > 0 => {
                    self.selected = (self.selected + 1).min(count - 1);
                }
                KeyCode::Char('p') | KeyCode::Char('k') if count > 0 => {
                    self.selected = self.selected.saturating_sub(1);
                }
                _ => {}
            }
            return ScopeAction::Continue;
        }
        match code {
            KeyCode::Esc => ScopeAction::Cancel,
            KeyCode::Enter => {
                let items = self.filtered(home);
                if let Some(entry) = items.get(self.selected) {
                    ScopeAction::Select(entry.scope.clone())
                } else {
                    ScopeAction::Cancel
                }
            }
            KeyCode::Up => {
                if count > 0 {
                    self.selected = self.selected.saturating_sub(1);
                }
                ScopeAction::Continue
            }
            KeyCode::Down => {
                if count > 0 {
                    self.selected = (self.selected + 1).min(count - 1);
                }
                ScopeAction::Continue
            }
            KeyCode::Backspace => {
                self.query.pop();
                self.selected = 0;
                ScopeAction::Continue
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                self.query.push(ch);
                self.selected = 0;
                ScopeAction::Continue
            }
            _ => ScopeAction::Continue,
        }
    }

    pub(super) fn select_index(&self, home: &Path, idx: usize) -> Option<Scope> {
        self.filtered(home).get(idx).map(|e| e.scope.clone())
    }

    pub(super) fn draw_inline(
        &self,
        frame: &mut Frame,
        inner: Rect,
        palette: &Palette,
        home: &Path,
    ) -> Vec<(Rect, usize)> {
        let mut row_targets = Vec::new();
        if inner.height < 3 {
            return row_targets;
        }
        let [input_area, _, list_area] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .areas(inner);

        let muted = Style::default().fg(palette.muted);
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let prompt = if self.query.is_empty() {
            Line::from(vec![
                Span::styled("> ", Style::default().fg(palette.accent)),
                Span::styled("Type to filter or enter a path...", muted),
            ])
        } else {
            Line::from(vec![
                Span::styled("> ", Style::default().fg(palette.accent)),
                Span::styled(self.query.clone(), bold),
            ])
        };
        frame.render_widget(Paragraph::new(prompt), input_area);

        let items = self.filtered(home);
        let max_rows = list_area.height as usize;
        let offset = self.selected.saturating_sub(max_rows.saturating_sub(1));
        let mut lines = Vec::new();
        if items.is_empty() {
            lines.push(Line::styled("  No matching folders.", muted));
        } else {
            for (row_offset, (idx, entry)) in items
                .iter()
                .enumerate()
                .skip(offset)
                .take(max_rows)
                .enumerate()
            {
                let focused = idx == self.selected;
                let bg = if focused {
                    Style::default().bg(palette.surface_bg())
                } else {
                    Style::default()
                };
                let bar = if focused {
                    Span::styled("▌ ", bold.fg(palette.accent).patch(bg))
                } else {
                    Span::raw("  ")
                };
                lines.push(Line::from(vec![
                    bar,
                    Span::styled(
                        format!("{:<24} ", truncate_chars(&entry.label, 24)),
                        bold.patch(bg),
                    ),
                    Span::styled(entry.detail.clone(), muted.patch(bg)),
                ]));
                row_targets.push((
                    Rect::new(
                        list_area.x,
                        list_area.y + row_offset as u16,
                        list_area.width,
                        1,
                    ),
                    idx,
                ));
            }
        }
        frame.render_widget(Paragraph::new(lines), list_area);
        row_targets
    }

    pub(super) fn draw(&self, frame: &mut Frame, area: Rect, palette: &Palette, home: &Path) {
        if area.width < 4 || area.height < 4 {
            return;
        }
        let width = area.width.min(72);
        let height = area.height.saturating_sub(2).clamp(4, 18).min(area.height);
        let modal = Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        );
        frame.render_widget(Clear, modal);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(palette.accent))
            .title(Line::styled(
                " Scope ",
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ))
            .padding(PANEL_PADDING);
        let inner = block.inner(modal);
        frame.render_widget(block, modal);

        let [input_area, _, list_area] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .areas(inner);

        let muted = Style::default().fg(palette.muted);
        let bold = Style::default()
            .fg(palette.text)
            .add_modifier(Modifier::BOLD);
        let prompt = if self.query.is_empty() {
            Line::from(vec![
                Span::styled("> ", Style::default().fg(palette.accent)),
                Span::styled("Filter or type a folder path...", muted),
            ])
        } else {
            Line::from(vec![
                Span::styled("> ", Style::default().fg(palette.accent)),
                Span::styled(self.query.clone(), bold),
            ])
        };
        frame.render_widget(Paragraph::new(prompt), input_area);

        let items = self.filtered(home);
        let max_rows = list_area.height as usize;
        let offset = self.selected.saturating_sub(max_rows.saturating_sub(1));
        let mut lines = Vec::new();
        if items.is_empty() {
            lines.push(Line::styled("No matching folders.", muted));
        } else {
            for (idx, entry) in items.iter().enumerate().skip(offset).take(max_rows) {
                let focused = idx == self.selected;
                let bg = if focused {
                    Style::default().bg(palette.surface_bg())
                } else {
                    Style::default()
                };
                let bar = if focused {
                    Span::styled("▌ ", bold.fg(palette.accent).patch(bg))
                } else {
                    Span::raw("  ")
                };
                lines.push(Line::from(vec![
                    bar,
                    Span::styled(
                        format!("{:<24} ", truncate_chars(&entry.label, 24)),
                        bold.patch(bg),
                    ),
                    Span::styled(entry.detail.clone(), muted.patch(bg)),
                ]));
            }
        }
        frame.render_widget(Paragraph::new(lines), list_area);
    }
}

pub(super) enum ScopeAction {
    Continue,
    Cancel,
    Select(Scope),
}

fn display_path(home: &Path, path: &Path) -> String {
    if let Ok(rest) = path.strip_prefix(home) {
        if rest.as_os_str().is_empty() {
            "~".to_owned()
        } else {
            format!("~/{}", rest.display())
        }
    } else {
        path.display().to_string()
    }
}

fn expand_tilde(home: &Path, input: &str) -> PathBuf {
    if input == "~" {
        home.to_path_buf()
    } else if let Some(rest) = input.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(input)
    }
}

fn fuzzy_score(query: &str, candidate: &str) -> Option<usize> {
    let q: Vec<char> = query.to_lowercase().chars().collect();
    let c: Vec<char> = candidate.to_lowercase().chars().collect();
    let mut qi = 0;
    let mut score = 0;
    let mut last = None;
    for (ci, &ch) in c.iter().enumerate() {
        if qi < q.len() && ch == q[qi] {
            if let Some(prev) = last {
                score += ci.saturating_sub(prev + 1);
            } else {
                score += ci;
            }
            last = Some(ci);
            qi += 1;
        }
    }
    (qi == q.len()).then_some(score)
}
