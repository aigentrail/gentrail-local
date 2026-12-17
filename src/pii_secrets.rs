//! Local Gitleaks rules. Only matching spans leave this module, never their values.
use crate::pii::{Finding, Kind};
use crate::pii_normalize::NormalizedText;
use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::sync::{LazyLock, OnceLock};

#[derive(Deserialize)]
struct Rules {
    global_allowlist: Allowlist,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    regex: Pattern,
    secret_group: usize,
    entropy: f64,
    keywords: Vec<String>,
    allowlists: Vec<Allowlist>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Pattern {
    source: String,
    #[serde(skip)]
    compiled: OnceLock<Regex>,
}

impl Pattern {
    #[expect(
        clippy::expect_used,
        reason = "all embedded rules are validated before release"
    )]
    fn regex(&self) -> &Regex {
        self.compiled.get_or_init(|| {
            // RE2 uses ASCII word classes. A byte regex also permits negated classes.
            RegexBuilder::new(&self.source)
                .unicode(false)
                .build()
                .expect("validated Gitleaks regex")
        })
    }
}

#[derive(Deserialize)]
struct Allowlist {
    regex_target: Target,
    regexes: Vec<Pattern>,
    stopwords: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Target {
    Secret,
    Match,
    Line,
}

struct Detector {
    data: Rules,
    keywords: AhoCorasick,
    owners: Vec<usize>,
}

#[expect(
    clippy::expect_used,
    reason = "all embedded rules are validated before release"
)]
static DETECTOR: LazyLock<Detector> = LazyLock::new(|| {
    let data: Rules =
        serde_json::from_str(include_str!("gitleaks_rules.json")).expect("embedded Gitleaks rules");
    let mut owners = Vec::new();
    let mut words = Vec::new();
    for (index, rule) in data.rules.iter().enumerate() {
        for word in &rule.keywords {
            words.push(word);
            owners.push(index);
        }
    }
    let keywords = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(words)
        .expect("static secret keywords");
    Detector {
        data,
        keywords,
        owners,
    }
});

pub(crate) fn detect(
    normalized: &NormalizedText<'_>,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    let text = normalized.text.as_ref();
    let detector = &*DETECTOR;
    let mut active = vec![false; detector.data.rules.len()];
    for hit in detector.keywords.find_overlapping_iter(text) {
        active[detector.owners[hit.pattern().as_usize()]] = true;
    }
    for (rule, enabled) in detector.data.rules.iter().zip(active) {
        if !enabled {
            continue;
        }
        let mut line = 0..0;
        for captures in rule.regex.regex().captures_iter(text.as_bytes()) {
            let Some(full) = captures.get(0) else {
                continue;
            };
            let secret = if rule.secret_group == 0 {
                captures
                    .iter()
                    .skip(1)
                    .flatten()
                    .find(|m| !m.is_empty())
                    .unwrap_or(full)
            } else {
                let Some(group) = captures.get(rule.secret_group) else {
                    continue;
                };
                group
            };
            if secret.is_empty()
                || (rule.entropy > 0.0 && entropy(secret.as_bytes()) <= rule.entropy)
            {
                continue;
            }
            let lower = secret.as_bytes().to_ascii_lowercase();
            let allowed = std::iter::once(&detector.data.global_allowlist)
                .chain(&rule.allowlists)
                .any(|list| {
                    let target = match list.regex_target {
                        Target::Secret => secret.as_bytes(),
                        Target::Match => full.as_bytes(),
                        Target::Line => {
                            if full.end() > line.end {
                                let bytes = text.as_bytes();
                                let start = memchr::memrchr(b'\n', &bytes[..full.start()])
                                    .map_or(0, |i| i + 1);
                                let end = memchr::memchr(b'\n', &bytes[full.end()..])
                                    .map_or(bytes.len(), |i| full.end() + i);
                                line = start..end;
                            }
                            &text.as_bytes()[line.clone()]
                        }
                    };
                    list.regexes
                        .iter()
                        .any(|pattern| pattern.regex().is_match(target))
                        || list
                            .stopwords
                            .iter()
                            .any(|word| memchr::memmem::find(&lower, word.as_bytes()).is_some())
                });
            if !allowed {
                let kind = if rule.id == "aws-access-token" {
                    Kind::AwsKey
                } else {
                    Kind::Secret
                };
                let span =
                    text.floor_char_boundary(secret.start())..text.ceil_char_boundary(secret.end());
                normalized.push_finding(findings, kind, span)?;
            }
        }
    }
    Ok(())
}

fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0_u32; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    counts
        .into_iter()
        .filter(|&n| n > 0)
        .map(|n| {
            let p = f64::from(n) / bytes.len() as f64;
            -p * p.log2()
        })
        .sum()
}

// Exhaustive: Compile every embedded pattern and validate all capture groups.
#[test]
fn embedded_rules_compile_and_have_valid_groups() {
    let data = &DETECTOR.data;
    assert_eq!(data.rules.len(), 217);
    for rule in &data.rules {
        assert!(!rule.keywords.is_empty());
        assert!(
            rule.secret_group < rule.regex.regex().captures_len(),
            "{}",
            rule.id
        );
    }
    for list in std::iter::once(&data.global_allowlist)
        .chain(data.rules.iter().flat_map(|rule| &rule.allowlists))
    {
        for pattern in &list.regexes {
            pattern.regex();
        }
    }
}
