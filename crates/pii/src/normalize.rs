use std::borrow::Cow;
use std::ops::Range;

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::{FINDINGS_MAX, Finding, Kind, PLACEHOLDER};

pub(crate) struct NormalizedText<'a> {
    pub text: Cow<'a, str>,
    original: &'a str,
    origin_of_byte: Option<Vec<u32>>,
    placeholders: Vec<Range<usize>>,
    numeric_spans: Vec<Range<usize>>,
}

impl<'a> NormalizedText<'a> {
    pub fn new(original: &'a str, ascii_has_bracket: Option<bool>) -> Result<Self, String> {
        let (text, origin_of_byte, has_bracket) = if original.is_ascii() {
            let has_bracket = ascii_has_bracket
                .unwrap_or_else(|| memchr::memchr(b'[', original.as_bytes()).is_some());
            (Cow::Borrowed(original), None, has_bracket)
        } else {
            let mut text = String::with_capacity(original.len());
            let mut origins = Vec::with_capacity(original.len() + 1);
            // Match Go's per-rune NFKC, not whole-string canonical composition.
            for (offset, character) in original.char_indices() {
                // Mixed-language tool output is mostly ASCII, which NFKC leaves unchanged.
                if character.is_ascii() {
                    if text.len() == crate::RECORD_BYTES_MAX {
                        return Err("local PII normalization limit exceeded".into());
                    }
                    text.push(character);
                    origins.push(offset as u32);
                    continue;
                }
                for folded in std::iter::once(fold_character(character)).flatten().nfkc() {
                    if text.len() + folded.len_utf8() > crate::RECORD_BYTES_MAX {
                        return Err("local PII normalization limit exceeded".into());
                    }
                    text.push(folded);
                    origins.extend(std::iter::repeat_n(offset as u32, folded.len_utf8()));
                }
            }
            origins.push(original.len() as u32);
            debug_assert_eq!(origins.len(), text.len() + 1);
            let has_bracket = memchr::memchr(b'[', text.as_bytes()).is_some();
            (Cow::Owned(text), Some(origins), has_bracket)
        };
        let placeholders: Vec<_> = if has_bracket {
            PLACEHOLDER
                .find_iter(&text)
                .take(FINDINGS_MAX as usize + 1)
                .map(|token| token.range())
                .collect()
        } else {
            Vec::new()
        };
        if placeholders.len() > FINDINGS_MAX as usize {
            return Err("local PII analysis limit exceeded".into());
        }
        Ok(Self {
            text,
            original,
            origin_of_byte,
            placeholders,
            numeric_spans: Vec::new(),
        })
    }

    pub fn placeholders(&self) -> &[Range<usize>] {
        &self.placeholders
    }

    pub fn numeric_spans(&self) -> &[Range<usize>] {
        &self.numeric_spans
    }

    pub fn compute_numeric_spans(&mut self) {
        self.numeric_spans = numeric_spans(&self.text);
    }

    pub fn push_finding(
        &self,
        findings: &mut Vec<Finding>,
        kind: Kind,
        range: Range<usize>,
    ) -> Result<(), String> {
        if findings.len() >= FINDINGS_MAX as usize {
            return Err("local PII analysis limit exceeded".into());
        }
        debug_assert!(range.start < range.end && range.end <= self.text.len());
        let (start, end) = if let Some(origins) = &self.origin_of_byte {
            let last = origins[range.end - 1];
            // NFKC may expand one source rune into several matching characters.
            // Include its complete source rune and any removed trailing runes.
            let next = origins[range.end..].partition_point(|offset| *offset <= last);
            (origins[range.start], origins[range.end + next])
        } else {
            (range.start as u32, range.end as u32)
        };
        debug_assert!(
            start < end
                && self.original.is_char_boundary(start as usize)
                && self.original.is_char_boundary(end as usize)
        );
        findings.push(Finding {
            kind,
            start_byte: start,
            end_byte: end,
        });
        Ok(())
    }

    pub fn numeric_matches<'s>(
        &'s self,
        pattern: &'s Regex,
    ) -> impl Iterator<Item = Range<usize>> + 's {
        self.numeric_spans.iter().flat_map(move |window| {
            pattern
                .find_iter(&self.text[window.clone()])
                .map(move |found| window.start + found.start()..window.start + found.end())
        })
    }

    fn inside_placeholder(&self, index: usize) -> bool {
        let next = self.placeholders.partition_point(|span| span.end <= index);
        self.placeholders
            .get(next)
            .is_some_and(|span| span.start <= index)
    }

    pub fn alphanumeric_at(&self, index: usize) -> bool {
        self.text
            .as_bytes()
            .get(index)
            .is_some_and(u8::is_ascii_alphanumeric)
            || self.inside_placeholder(index)
    }

    pub fn digit_at(&self, index: usize) -> bool {
        self.text
            .as_bytes()
            .get(index)
            .is_some_and(u8::is_ascii_digit)
            || self.inside_placeholder(index)
    }

    pub fn isolated(&self, span: &Range<usize>) -> bool {
        let before = span.start.checked_sub(1);
        !before
            .is_some_and(|index| self.alphanumeric_at(index) || self.text.as_bytes()[index] == b'-')
            && !self.alphanumeric_at(span.end)
            && self.text.as_bytes().get(span.end) != Some(&b'-')
    }

    pub fn context_before(&self, start: usize, words: &[&str]) -> bool {
        let window = &self.text.as_bytes()[start.saturating_sub(40)..start];
        words.iter().any(|word| {
            window
                .windows(word.len())
                .any(|part| part.eq_ignore_ascii_case(word.as_bytes()))
        })
    }
}

fn fold_character(character: char) -> Option<char> {
    match character {
        '\u{ad}' | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}' => None,
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{fe58}' | '\u{fe63}' | '\u{ff0d}' => Some('-'),
        '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => {
            Some(' ')
        }
        other => Some(other),
    }
}

fn numeric_spans(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut start = None;
    let mut digits = 0;
    let mut separators = 0;
    let mut last_digit_end = 0;
    for index in 0..=bytes.len() {
        if bytes.get(index).is_some_and(u8::is_ascii_digit) {
            if start.is_none() {
                start = Some(if index > 0 && matches!(bytes[index - 1], b'+' | b'(') {
                    index - 1
                } else {
                    index
                });
            }
            digits += 1;
            separators = 0;
            last_digit_end = index + 1;
        } else if start.is_some()
            && separators < 2
            && bytes.get(index).is_some_and(|byte| b" -.()".contains(byte))
        {
            separators += 1;
        } else {
            if let Some(start) = start
                && digits >= 8
            {
                spans.push(start..last_digit_end);
            }
            start = None;
            digits = 0;
            separators = 0;
        }
    }
    spans
}
