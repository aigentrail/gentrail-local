//! Bounded, local per-event CEL predicates. This is not a stateful policy evaluator.

mod go_regex;
mod matcher;

pub use matcher::{Condition, MatchResult, Matcher, condition_to_cel};
