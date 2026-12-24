//! Rendering and input helpers shared by the TUI screens.

use crate::report::format_count;
use crate::tui::{Palette, section_style, side_panel};
use crossterm::event::MouseEvent;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, Borders};

impl Palette {
    pub(in crate::tui) fn bold(&self) -> Style {
        Style::default().fg(self.text).add_modifier(Modifier::BOLD)
    }

    pub(in crate::tui) fn muted(&self) -> Style {
        Style::default().fg(self.muted)
    }

    pub(in crate::tui) fn accent(&self) -> Style {
        Style::default().fg(self.accent)
    }

    pub(in crate::tui) fn accent_bold(&self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    pub(in crate::tui) fn text(&self) -> Style {
        Style::default().fg(self.text)
    }

    pub(in crate::tui) fn toggle_style(&self, active: bool) -> Style {
        Style::default().fg(if active { self.success } else { self.muted })
    }
}

/// Renders `block` over `area` and returns the area inside its borders and padding.
pub(in crate::tui) fn render_block(frame: &mut Frame, block: Block<'_>, area: Rect) -> Rect {
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}

/// A divider drawn along `borders` in the border color.
pub(in crate::tui) fn rule(palette: &Palette, borders: Borders) -> Block<'static> {
    Block::new()
        .borders(borders)
        .border_style(Style::default().fg(palette.border))
}

/// Splits a wide page into a 36-column menu under `heading` and a detail pane
/// behind a side rule. Returns `(details, controls)`.
pub(in crate::tui) fn draw_menu_split(
    frame: &mut Frame,
    palette: &Palette,
    area: Rect,
    heading: &str,
) -> (Rect, Rect) {
    let [menu, details] =
        Layout::horizontal([Constraint::Length(36), Constraint::Min(0)]).areas(area);
    let inner = render_block(frame, side_panel(palette), details);
    let details = Rect {
        y: inner.y.saturating_add(1),
        height: inner.height.saturating_sub(1),
        ..inner
    };
    let [_, heading_area, _, controls] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(menu);
    frame.render_widget(Span::styled(heading, section_style(palette)), heading_area);
    (details, controls)
}

/// Renders focusable `list_line` rows inside `bounds` and records hit targets.
pub(in crate::tui) fn draw_menu_rows<'a, T: Copy + PartialEq>(
    frame: &mut Frame,
    palette: &Palette,
    bounds: Rect,
    stride: u16,
    focused: T,
    items: impl IntoIterator<Item = (T, &'a str)>,
    targets: &mut Vec<(Rect, T)>,
) {
    for (row, (id, label)) in items.into_iter().enumerate() {
        let target = Rect::new(bounds.x, bounds.y + row as u16 * stride, bounds.width, 1)
            .intersection(bounds);
        frame.render_widget(palette.list_line(focused == id, None, label), target);
        targets.push((target, id));
    }
}

/// Returns the first target whose rectangle contains the mouse event position.
pub(in crate::tui) fn hit_test<T: Copy>(targets: &[(Rect, T)], mouse: MouseEvent) -> Option<T> {
    let point = Position::new(mouse.column, mouse.row);
    targets
        .iter()
        .find(|(rect, _)| rect.contains(point))
        .map(|(_, value)| *value)
}

/// Steps `index` cyclically through `0..count` by `delta`.
pub(in crate::tui) fn wrap_step(index: usize, count: usize, delta: isize) -> usize {
    if count == 0 {
        return 0;
    }
    ((index as isize + delta).rem_euclid(count as isize)) as usize
}

/// Steps `index` within `0..count` without wrapping.
pub(in crate::tui) fn clamp_step(index: usize, count: usize, delta: isize) -> usize {
    if count == 0 {
        return 0;
    }
    if delta < 0 {
        index.saturating_sub(delta.unsigned_abs())
    } else {
        index.saturating_add(delta as usize).min(count - 1)
    }
}

/// Returns the first visible row index so `selected` stays within `visible` rows.
pub(in crate::tui) fn list_window(selected: usize, visible: usize) -> usize {
    (selected + 1).saturating_sub(visible)
}

/// Formats `count` with `singular` or `singular + "s"`.
pub(in crate::tui) fn plural(count: u64, singular: &str) -> String {
    format!(
        "{} {singular}{}",
        format_count(count),
        if count == 1 { "" } else { "s" }
    )
}

/// Drops terminal control characters from untrusted text before display.
pub(in crate::tui) fn printable(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .collect()
}
