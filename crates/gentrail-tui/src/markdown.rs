//! Display-only Markdown for pi replies. Never interpret terminal escapes or open URLs.
use super::{Line, Modifier, Palette, Span, Style};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

struct Reply {
    width: usize,
    muted: Style,
    marker: Option<String>,
    lines: Vec<Line<'static>>,
    line: Line<'static>,
    lists: Vec<Option<u64>>,
    quotes: usize,
    gap: bool,
}

impl Reply {
    fn flush(&mut self) {
        if self.line.spans.is_empty() && self.marker.is_none() {
            return;
        }
        if self.gap && !self.lines.is_empty() {
            self.lines.push(Line::default());
        }
        self.gap = false;
        let body = std::mem::take(&mut self.line);
        if self.quotes == 0 && self.lists.is_empty() {
            self.lines.push(body);
            return;
        }
        // Bound indentation even for deeply nested lists and quotes.
        let indent = "  ".repeat(self.lists.len().saturating_sub(1).min(6));
        let bar = "│ ".repeat(self.quotes.min(4));
        let marker = self.marker.take().unwrap_or_default();
        let pad = if !marker.is_empty() {
            marker.chars().count()
        } else {
            match self.lists.last() {
                Some(Some(_)) => 3,
                Some(None) => 2,
                None => 0,
            }
        };
        let continuation = format!("{indent}{}{bar}", " ".repeat(pad));
        let prefix = if marker.is_empty() {
            continuation.clone()
        } else {
            format!("{indent}{marker}{bar}")
        };
        let mut row = Line::from(Span::styled(prefix, self.muted));
        let mut used = row.width();
        // A single word can span several styles, as in (`path`):.
        let mut word = Line::default();
        let mut spaces = 0;
        for span in body.spans {
            for part in span.content.split_inclusive(' ') {
                let text = part.strip_suffix(' ').unwrap_or(part);
                if !text.is_empty() {
                    word.push_span(Span::styled(text.to_owned(), span.style));
                }
                if part.ends_with(' ') {
                    if !word.spans.is_empty() {
                        self.wrap_word(
                            &mut row,
                            &mut used,
                            std::mem::take(&mut word),
                            spaces,
                            &continuation,
                        );
                        spaces = 0;
                    }
                    spaces += 1;
                }
            }
        }
        if !word.spans.is_empty() {
            self.wrap_word(&mut row, &mut used, word, spaces, &continuation);
        }
        self.lines.push(row);
    }

    fn wrap_word(
        &mut self,
        row: &mut Line<'static>,
        used: &mut usize,
        word: Line<'static>,
        spaces: usize,
        continuation: &str,
    ) {
        let width = word.width();
        if spaces > 0 && *used + spaces + width > self.width {
            let next = Line::from(Span::styled(continuation.to_owned(), self.muted));
            self.lines.push(std::mem::replace(row, next));
            *used = row.width();
        } else if spaces > 0 {
            row.push_span(Span::styled(" ".repeat(spaces), word.spans[0].style));
            *used += spaces;
        }
        row.spans.extend(word.spans);
        *used += width;
    }

    fn push(&mut self, text: String, style: Style) {
        self.line.push_span(Span::styled(text, style));
    }
}

pub(super) fn render(source: &str, palette: &Palette, width: u16) -> Vec<Line<'static>> {
    let muted = Style::default().fg(palette.muted);
    let mut style = Style::default().fg(palette.text);
    let mut styles = Vec::new();
    let mut reply = Reply {
        width: usize::from(width),
        muted,
        marker: None,
        lines: Vec::new(),
        line: Line::default(),
        lists: Vec::new(),
        quotes: 0,
        gap: false,
    };
    let options = Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    for event in Parser::new_ext(source, options) {
        match event {
            Event::Start(tag) => {
                styles.push(style);
                match tag {
                    Tag::Heading { .. } | Tag::Strong => style = style.add_modifier(Modifier::BOLD),
                    Tag::Emphasis => style = style.add_modifier(Modifier::ITALIC),
                    Tag::Strikethrough => style = style.add_modifier(Modifier::CROSSED_OUT),
                    Tag::Link { .. } | Tag::Image { .. } => {
                        style = style.add_modifier(Modifier::UNDERLINED)
                    }
                    Tag::CodeBlock(_) => {
                        reply.flush();
                        style = style.fg(palette.accent);
                    }
                    Tag::BlockQuote(_) => {
                        reply.flush();
                        reply.quotes += 1;
                    }
                    Tag::List(start) => {
                        reply.flush();
                        reply.lists.push(start);
                    }
                    Tag::Item => {
                        let marker = match reply.lists.last_mut() {
                            Some(Some(n)) => {
                                let marker = format!("{n}. ");
                                *n = n.saturating_add(1);
                                marker
                            }
                            _ => "• ".into(),
                        };
                        reply.marker = Some(marker);
                    }
                    _ => {}
                }
            }
            Event::End(tag) => {
                style = styles.pop().unwrap_or_default();
                match tag {
                    TagEnd::BlockQuote(_) => {
                        reply.flush();
                        reply.quotes -= 1;
                    }
                    TagEnd::List(_) => {
                        reply.flush();
                        reply.lists.pop();
                    }
                    TagEnd::Item => reply.flush(),
                    TagEnd::Paragraph
                    | TagEnd::Heading(_)
                    | TagEnd::CodeBlock
                    | TagEnd::HtmlBlock => reply.flush(),
                    _ => continue,
                }
                reply.gap = reply.lists.is_empty()
                    || matches!(tag, TagEnd::Paragraph | TagEnd::BlockQuote(_))
                    || (matches!(tag, TagEnd::Item) && reply.gap);
            }
            Event::Text(text) | Event::Html(text) | Event::InlineHtml(text) => {
                for part in text.split_inclusive('\n') {
                    // Numeric character references can decode into controls after RPC filtering.
                    reply.push(super::recommendations::display_text(part), style);
                    if part.ends_with('\n') {
                        reply.flush();
                    }
                }
            }
            Event::Code(code) => reply.push(
                super::recommendations::display_text(&code),
                style.fg(palette.accent),
            ),
            Event::SoftBreak => reply.push(" ".into(), style),
            Event::HardBreak => reply.flush(),
            Event::Rule => {
                reply.push("────────".into(), muted);
                reply.flush();
            }
            Event::TaskListMarker(checked) => {
                reply.push(if checked { "[✓] " } else { "[ ] " }.into(), muted)
            }
            Event::InlineMath(_) | Event::DisplayMath(_) | Event::FootnoteReference(_) => {
                unreachable!("disabled parser extensions")
            }
        }
    }
    reply.flush();
    reply.lines
}

#[cfg(test)]
#[hegel::test]
fn wrapped_quotes_preserve_text_and_styles(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let width = tc.draw(gs::integers::<u16>().min_value(24).max_value(82));
    let repeats = tc.draw(gs::integers::<u8>().min_value(1).max_value(10));
    let palette = if tc.draw(gs::booleans()) {
        &Palette::DARK
    } else {
        &Palette::LIGHT
    };
    let body = "Run **tests** in (`nix develop`). ".repeat(usize::from(repeats));
    let lines = render(&format!("> {body}"), palette, width);
    let mut words = Vec::new();
    let mut bold = 0;
    for line in lines {
        assert!(line.width() <= usize::from(width));
        assert_eq!(line.spans[0].content, "│ ");
        for span in line.spans.into_iter().skip(1) {
            if span.content == "tests" {
                assert!(span.style.add_modifier.contains(Modifier::BOLD));
                bold += 1;
            }
            if span.content == "nix" || span.content == "develop" {
                assert_eq!(span.style.fg, Some(palette.accent));
            }
            words.push(span.content.into_owned());
        }
        words.push(" ".to_owned());
    }
    assert_eq!(bold, repeats);
    assert_eq!(
        words.concat(),
        "Run tests in (nix develop). ".repeat(usize::from(repeats))
    );
}
