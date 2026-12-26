//! Admit a conservative Go/RE2 subset, translating ASCII Perl classes/boundaries.
use cel::common::types::{CelBool, CelString};
use cel::{Env, ExecutionError};
use regex::Regex;
use regex_syntax::ast::{self, Ast, ClassSetItem, Visitor};

const UNSUPPORTED: &str = "regex syntax is outside the supported Go/RE2 subset";
const IGNORE_CASE: &str = "(?i)";

pub fn register(environment: &mut Env) -> Result<(), String> {
    cel::add_member_overload!(environment, fn regex_matches: (CelString, CelString) -> Result<CelBool>,
        name = "matches")
        .map_err(|_| "cannot register Go regex matching")?;
    cel::add_overload!(environment, fn regex_matches: (CelString, CelString) -> Result<CelBool>,
        name = "matches")
    .map_err(|_| "cannot register Go regex matching")?;
    Ok(())
}

fn regex_matches(this: &CelString<'_>, pattern: &CelString<'_>) -> Result<CelBool, ExecutionError> {
    let compiled = compile(pattern.inner()).map_err(|_| ExecutionError::FunctionError {
        function: "matches".into(),
        message: UNSUPPORTED.into(),
    })?;
    Ok(CelBool::from(
        compiled.is_some_and(|regex| regex.is_match(this.inner())),
    ))
}

pub fn compile(pattern: &str) -> Result<Option<Regex>, String> {
    if pattern.len() > 16_384 {
        return Err("regex exceeds source limit".into());
    }
    // At the start, this flag covers the whole pattern in Go and Rust. Both add
    // the simple Unicode case folds to a class before they negate it.
    let (flags, pattern) = match pattern.strip_prefix(IGNORE_CASE) {
        Some(rest) => (IGNORE_CASE, rest),
        None => ("", pattern),
    };
    let mut completed = None;
    let tree = match ast::parse::ParserBuilder::new()
        .nest_limit(64)
        .build()
        .parse(pattern)
    {
        Ok(tree) => tree,
        // A single unclosed group is invalid in Go too. Inspect the completed
        // AST before returning nonmatch, so malformed unsupported constructs
        // cannot bypass admission. The completed pattern is never evaluated.
        Err(error) if matches!(error.kind(), ast::ErrorKind::GroupUnclosed) => {
            let source = completed.insert(format!("{pattern})"));
            ast::parse::ParserBuilder::new()
                .nest_limit(64)
                .build()
                .parse(source)
                .map_err(|_| UNSUPPORTED)?
        }
        Err(_) => return Err(UNSUPPORTED.into()),
    };
    let mut replacements = ast::visit(
        &tree,
        Admission {
            pattern: completed.as_deref().unwrap_or(pattern),
            replacements: Vec::new(),
            repetition_depth: 0,
        },
    )?;
    if completed.is_some() {
        return Ok(None);
    }
    replacements.sort_unstable_by_key(|(start, _, _)| *start);
    let mut translated = pattern.to_owned();
    for (start, end, replacement) in replacements.into_iter().rev() {
        translated.replace_range(start..end, replacement);
    }
    Regex::new(&format!("{flags}{translated}"))
        .map(Some)
        .map_err(|_| UNSUPPORTED.into())
}

struct Admission<'a> {
    pattern: &'a str,
    replacements: Vec<(usize, usize, &'static str)>,
    repetition_depth: u32,
}

impl Admission<'_> {
    fn perl_class(&mut self, class: &ast::ClassPerl) {
        let replacement = match (&class.kind, class.negated) {
            (ast::ClassPerlKind::Digit, false) => "[0-9]",
            (ast::ClassPerlKind::Digit, true) => "[^0-9]",
            (ast::ClassPerlKind::Space, false) => "[ \\t\\n\\f\\r]",
            (ast::ClassPerlKind::Space, true) => "[^ \\t\\n\\f\\r]",
            (ast::ClassPerlKind::Word, false) => "[A-Za-z0-9_]",
            (ast::ClassPerlKind::Word, true) => "[^A-Za-z0-9_]",
        };
        self.replace(&class.span, replacement);
    }

    fn replace(&mut self, span: &ast::Span, replacement: &'static str) {
        self.replacements
            .push((span.start.offset, span.end.offset, replacement));
    }
}

fn literal_supported(literal: &ast::Literal) -> Result<(), String> {
    match literal.kind {
        ast::LiteralKind::HexFixed(
            ast::HexLiteralKind::UnicodeShort | ast::HexLiteralKind::UnicodeLong,
        )
        | ast::LiteralKind::HexBrace(
            ast::HexLiteralKind::UnicodeShort | ast::HexLiteralKind::UnicodeLong,
        )
        | ast::LiteralKind::Octal => Err(UNSUPPORTED.into()),
        _ => Ok(()),
    }
}

impl Visitor for Admission<'_> {
    type Output = Vec<(usize, usize, &'static str)>;
    type Err = String;

    fn finish(self) -> Result<Self::Output, Self::Err> {
        Ok(self.replacements)
    }

    fn visit_pre(&mut self, tree: &Ast) -> Result<(), String> {
        match tree {
            Ast::Flags(_) | Ast::ClassUnicode(_) => return Err(UNSUPPORTED.into()),
            Ast::Group(group) => match &group.kind {
                ast::GroupKind::CaptureIndex(_) => {}
                ast::GroupKind::NonCapturing(flags) if flags.items.is_empty() => {}
                _ => return Err(UNSUPPORTED.into()),
            },
            Ast::ClassPerl(class) => self.perl_class(class),
            Ast::Literal(literal) => literal_supported(literal)?,
            Ast::Assertion(assertion) => match assertion.kind {
                ast::AssertionKind::WordBoundary => self.replace(&assertion.span, r"(?-u:\b)"),
                ast::AssertionKind::NotWordBoundary => self.replace(&assertion.span, r"(?-u:\B)"),
                ast::AssertionKind::StartLine
                | ast::AssertionKind::EndLine
                | ast::AssertionKind::StartText
                | ast::AssertionKind::EndText => {}
                _ => return Err(UNSUPPORTED.into()),
            },
            Ast::Repetition(repetition) => {
                // Reject nested repetitions rather than admit Rust expressions
                // that exceed RE2's aggregate counted-repetition limit.
                if self.repetition_depth != 0 {
                    return Err(UNSUPPORTED.into());
                }
                self.repetition_depth += 1;
                if let ast::RepetitionKind::Range(range) = &repetition.op.kind {
                    // Go treats leading-zero repeat counts as literal text,
                    // while Rust treats them as quantifiers.
                    let operator = &self.pattern
                        [repetition.op.span.start.offset..repetition.op.span.end.offset];
                    if operator
                        .trim_matches(['{', '}', '?'])
                        .split(',')
                        .any(|count| count.len() > 1 && count.starts_with('0'))
                    {
                        return Err(UNSUPPORTED.into());
                    }
                    let count = match *range {
                        ast::RepetitionRange::Exactly(count)
                        | ast::RepetitionRange::AtLeast(count) => count,
                        ast::RepetitionRange::Bounded(_, count) => count,
                    };
                    if count > 1000 {
                        return Err(UNSUPPORTED.into());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn visit_post(&mut self, tree: &Ast) -> Result<(), String> {
        if matches!(tree, Ast::Repetition(_)) {
            self.repetition_depth -= 1;
        }
        Ok(())
    }

    fn visit_class_set_item_pre(&mut self, item: &ClassSetItem) -> Result<(), String> {
        match item {
            ClassSetItem::Perl(class) => self.perl_class(class),
            ClassSetItem::Literal(literal) => literal_supported(literal)?,
            ClassSetItem::Range(range) => {
                literal_supported(&range.start)?;
                literal_supported(&range.end)?;
            }
            ClassSetItem::Unicode(_) | ClassSetItem::Bracketed(_) => return Err(UNSUPPORTED.into()),
            _ => {}
        }
        Ok(())
    }

    fn visit_class_set_binary_op_pre(&mut self, _: &ast::ClassSetBinaryOp) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }
}
