//! Local Gitleaks rules. Only matching spans leave this module, never their values.
use crate::normalize::NormalizedText;
use crate::{Finding, Kind};
use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/gitleaks_keywords.rs"));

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

static DETECTOR: OnceLock<Detector> = OnceLock::new();

#[expect(
    clippy::expect_used,
    reason = "all embedded rules are validated before release"
)]
fn detector() -> &'static Detector {
    DETECTOR.get_or_init(|| {
        let data: Rules = serde_json::from_str(include_str!("gitleaks_rules.json"))
            .expect("embedded Gitleaks rules");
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
    })
}

/// Zero-allocation prefilter matching the exact Gitleaks keyword set (ASCII
/// case-insensitive). Lets cold `gentrail hook` invocations skip parsing
/// `gitleaks_rules.json` and compiling `AhoCorasick` on benign inputs.
pub(crate) fn has_keyword_hit(bytes: &[u8]) -> bool {
    if KEYWORDS.is_empty() {
        return true;
    }
    if bytes.len() < 2 {
        return false;
    }
    for i in 0..bytes.len() - 1 {
        let a = bytes[i].to_ascii_lowercase();
        let b = bytes[i + 1].to_ascii_lowercase();
        let idx = (((a & 0x3f) as usize) << 6) | ((b & 0x3f) as usize);
        if (KEYWORD_BIGRAM_BITS[idx >> 6] & (1u64 << (idx & 63))) == 0 {
            continue;
        }
        let prefix = [a, b];
        let start = KEYWORDS.partition_point(|kw| &kw[..2] < prefix.as_slice());
        for &kw in &KEYWORDS[start..] {
            if kw[..2] != prefix {
                break;
            }
            if bytes.len() - i >= kw.len() && bytes[i..i + kw.len()].eq_ignore_ascii_case(kw) {
                return true;
            }
        }
    }
    false
}

/// Fast keyword prefilter: uses SIMD Aho-Corasick once the rule table is warm,
/// and the zero-allocation bigram prefilter on cold startup (e.g. live hooks).
pub(crate) fn has_fast_keyword_hit(bytes: &[u8]) -> bool {
    if let Some(detector) = DETECTOR.get() {
        detector.keywords.is_match(bytes)
    } else {
        has_keyword_hit(bytes)
    }
}

pub(crate) fn detect(
    normalized: &NormalizedText<'_>,
    findings: &mut Vec<Finding>,
) -> Result<(), String> {
    let text = normalized.text.as_ref();
    let detector = match DETECTOR.get() {
        Some(detector) => detector,
        None => {
            if !has_keyword_hit(text.as_bytes()) {
                return Ok(());
            }
            detector()
        }
    };
    const BITSET_WORDS: usize = 4;
    debug_assert!(detector.data.rules.len() <= BITSET_WORDS * 64);
    let mut active = [0u64; BITSET_WORDS];
    let mut any = false;
    for hit in detector.keywords.find_overlapping_iter(text) {
        let rule_idx = detector.owners[hit.pattern().as_usize()];
        active[rule_idx >> 6] |= 1u64 << (rule_idx & 63);
        any = true;
    }
    if !any {
        return Ok(());
    }
    for (word_idx, mut bits) in active.into_iter().enumerate() {
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let rule = &detector.data.rules[(word_idx << 6) | bit];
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
                    let span = text.floor_char_boundary(secret.start())
                        ..text.ceil_char_boundary(secret.end());
                    normalized.push_finding(findings, kind, span)?;
                }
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

// Exhaustive: Compile every embedded pattern, validate capture groups, and verify keyword prefilter parity.
#[test]
fn embedded_rules_compile_and_have_valid_groups() {
    let data = &detector().data;
    assert_eq!(data.rules.len(), 217);
    let mut expected_keywords: Vec<Vec<u8>> = Vec::new();
    for rule in &data.rules {
        assert!(!rule.keywords.is_empty());
        for kw in &rule.keywords {
            assert!(kw.is_ascii() && kw.len() >= 2, "{}", rule.id);
            let lower = kw.to_ascii_lowercase();
            assert!(has_keyword_hit(lower.as_bytes()), "{lower}");
            assert!(has_keyword_hit(kw.to_ascii_uppercase().as_bytes()), "{kw}");
            expected_keywords.push(lower.into_bytes());
        }
        assert!(
            rule.secret_group < rule.regex.regex().captures_len(),
            "{}",
            rule.id
        );
    }
    expected_keywords.sort();
    expected_keywords.dedup();
    let compiled_keywords: Vec<Vec<u8>> = KEYWORDS.iter().map(|kw| kw.to_vec()).collect();
    assert_eq!(compiled_keywords, expected_keywords);
    assert!(!has_keyword_hit(
        br#"{"command":"cargo test --workspace","description":"Run the test suite"}"#
    ));
    for list in std::iter::once(&data.global_allowlist)
        .chain(data.rules.iter().flat_map(|rule| &rule.allowlists))
    {
        for pattern in &list.regexes {
            pattern.regex();
        }
    }
}
