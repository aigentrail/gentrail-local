//! Model list-price table synced from `https://models.dev/api.json` via
//! `tools/sync-model-prices.sh` into `model_prices.tsv`. The table is parsed
//! once into a sorted slice, so lookups are binary searches with no allocation.

use crate::tokens::Tokens;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const SOURCE: &str = include_str!("model_prices.tsv");
const AS_OF_PREFIX: &str = "# as_of\t";

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ModelPrice {
    /// USD per 1M uncached input tokens.
    pub input: f64,
    /// USD per 1M output tokens.
    pub output: f64,
    /// USD per 1M cache-read tokens. Without a rate (0.0) they cost as much as input.
    pub cache_read: f64,
    /// USD per 1M cache-write tokens. Without a rate (0.0) they cost as much as input.
    pub cache_write: f64,
}

struct PriceTable {
    as_of: &'static str,
    prices: Vec<(&'static str, ModelPrice)>,
}

fn table() -> &'static PriceTable {
    static TABLE: OnceLock<PriceTable> = OnceLock::new();
    TABLE.get_or_init(|| parse_table(SOURCE))
}

/// Lines starting with `#` are comments, except the `# as_of<TAB>date` header.
/// Every other line is `model<TAB>input<TAB>output<TAB>cache_read<TAB>cache_write`.
fn parse_table(source: &'static str) -> PriceTable {
    let mut as_of = "";
    let mut prices = Vec::new();
    for line in source.lines() {
        if let Some(date) = line.strip_prefix(AS_OF_PREFIX) {
            as_of = date;
        } else if !line.starts_with('#') {
            let row = parse_row(line);
            debug_assert!(row.is_some(), "malformed model price row: {line:?}");
            prices.extend(row);
        }
    }
    prices.sort_unstable_by_key(|(key, _)| *key);
    PriceTable { as_of, prices }
}

fn parse_row(line: &'static str) -> Option<(&'static str, ModelPrice)> {
    let mut fields = line.split('\t');
    let key = fields.next().filter(|key| !key.is_empty())?;
    let mut rate = || fields.next()?.parse::<f64>().ok();
    let price = ModelPrice {
        input: rate()?,
        output: rate()?,
        cache_read: rate()?,
        cache_write: rate()?,
    };
    fields.next().is_none().then_some((key, price))
}

const HAIKU: &str = "claude-haiku-5-5";
/// How OpenRouter writes [`HAIKU`].
const HAIKU_DOTTED: &str = "claude-haiku-5.5";
/// Marks a call as one with a long prompt in the name of its model.
const LONG_PROMPT_TAG: &str = ":long-prompt";
/// The key for the calls of [`HAIKU`] with more prompt tokens than
/// [`HAIKU_LONG_PROMPT_TOKENS`]. Workspaces use the same key and limit.
const HAIKU_LONG_PROMPT: &str = "claude-haiku-5-5:long-prompt";
const HAIKU_LONG_PROMPT_TOKENS: u64 = 100_000;
/// <https://platform.claude.com/docs/en/about-claude/pricing> (read 2026-12-05).
/// The synced table has one price for each model.
const HAIKU_LONG_PROMPT_PRICE: ModelPrice = ModelPrice {
    input: 0.5,
    output: 2.5,
    cache_read: 0.05,
    cache_write: 0.625,
};

/// Prices that models.dev doesn't have. Workspaces have the same ones.
const EXTRA_PRICES: &[(&str, ModelPrice)] = &[
    // <https://platform.claude.com/docs/en/about-claude/pricing> (read 2026-12-29).
    (
        "claude-mythos-5-1",
        ModelPrice {
            input: 10.0,
            output: 50.0,
            cache_read: 0.25,
            cache_write: 12.5,
        },
    ),
    (
        "claude-mythos-5-2",
        ModelPrice {
            input: 8.0,
            output: 40.0,
            cache_read: 0.2,
            cache_write: 10.0,
        },
    ),
    (
        "claude-mythos-5",
        ModelPrice {
            input: 10.0,
            output: 50.0,
            cache_read: 1.0,
            cache_write: 12.5,
        },
    ),
    // Grok 4.7 Fast costs twice the rates of Grok 4.7 and is only sold in Grok
    // Build: <https://docs.x.ai/developers/pricing> (read 2026-12-29). As for
    // `grok-4.7`, the page's higher rates for prompts of 200K tokens and more
    // (6, 18 and 1.50) are not applied, so such calls are priced low.
    (
        "grok-4.7-fast",
        ModelPrice {
            input: 4.0,
            output: 12.0,
            cache_read: 1.0,
            cache_write: 0.0,
        },
    ),
];

/// Changes with any price, so that sessions which were read with other prices are
/// read again. A new rule for names needs a new `ANALYSIS_VERSION`.
pub(crate) fn version() -> String {
    let rows = SOURCE.lines().filter(|line| !line.starts_with('#'));
    let mut hash = Sha256::new();
    rows.for_each(|row| hash.update(format!("{row}\n")));
    hash.update(format!("{EXTRA_PRICES:?}{HAIKU_LONG_PROMPT_PRICE:?}"));
    let hash = hash.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        hash[0], hash[1], hash[2], hash[3]
    )
}

#[cfg(test)]
pub(crate) fn names() -> impl Iterator<Item = &'static str> {
    table().prices.iter().map(|(name, _)| *name)
}

pub fn as_of() -> &'static str {
    table().as_of
}

/// A route puts these around a model name. What is left after removing them must
/// be in the table exactly. Never list a part that changes the model or its
/// price, such as `:free`, `-fast` or `:thinking`. A thinking level stays in the
/// name and is only left out to find the price (see [`THINKING_LEVELS`]).
const ROUTE_PREFIXES: &[&str] = &[
    // Routes and coding-agent providers.
    "openrouter/",
    "bedrock/",
    "amazon-bedrock/",
    "vertex/",
    "vertex_ai/",
    "google-vertex/",
    "google-vertex-anthropic/",
    "azure/",
    "github-copilot/",
    "openai-codex/",
    "google-ai-ultra/",
    "cursor/",
    // Bedrock regions. Some cost more than the list price.
    "global.",
    "us.",
    "eu.",
    "au.",
    "ca.",
    "in.",
    "jp.",
    // Vendors. Z.AI is not one of them: its price outside China is higher than
    // the zhipuai price in the table.
    "anthropic/",
    "anthropic.",
    "openai/",
    "openai.",
    "google/",
    "deepseek/",
    "deepseek-ai/",
    "xai/",
    "xai.",
    "x-ai/",
    "mistral/",
    "mistralai/",
    "moonshotai/",
    "moonshotai.",
    "alibaba/",
    "qwen/",
    "zhipuai/",
];
const ROUTE_SUFFIXES: &[&str] = &["-v1:0", "-v1", "@default", "-maas"];

/// The first GPT-4o cost twice as much as the later `gpt-4o`, so its date must stay.
const FIRST_GPT_4O: &str = "gpt-4o-2024-05-13";

/// Maps a model name as agents and routes write it (`claude-opus-4-8[1m]`,
/// `openrouter/x-ai/grok-4.7`, `us.anthropic.claude-haiku-4-5-20251001-v1:0`,
/// `claude-opus-5-6@default`) to the key in the price table.
pub fn normalize(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let mut name = lower.split('[').next().unwrap_or_default();
    let tagged = name.strip_suffix(LONG_PROMPT_TAG);
    name = tagged.unwrap_or(name);
    while let Some(inner) = unwrap_route(name) {
        name = inner;
    }
    // No other model has a price of its own for long prompts here.
    if tagged.is_some() && is_haiku(name) {
        name = HAIKU_LONG_PROMPT;
    }
    name.to_owned()
}

/// Whether a name without routes is [`HAIKU`].
fn is_haiku(name: &str) -> bool {
    name == HAIKU || name == HAIKU_DOTTED
}

/// The model without the mark for a long prompt, which is no model of its own.
pub(crate) fn untagged(model: &str) -> &str {
    model.strip_suffix(LONG_PROMPT_TAG).unwrap_or(model)
}

/// The name without one route part or date, or `None` when nothing is left to remove.
fn unwrap_route(name: &str) -> Option<&str> {
    let mut prefixes = ROUTE_PREFIXES.iter();
    let mut suffixes = ROUTE_SUFFIXES.iter();
    prefixes
        .find_map(|prefix| name.strip_prefix(prefix))
        .or_else(|| suffixes.find_map(|suffix| name.strip_suffix(suffix)))
        .or_else(|| strip_date(name))
}

/// Removes a date after `-` or `@`. Only Anthropic and OpenAI date a model without
/// changing its price. A dated Qwen or `DeepSeek` name can have a price of its own.
fn strip_date(name: &str) -> Option<&str> {
    let same_price = name.starts_with("claude-") || name.starts_with("gpt-");
    if !same_price || name == FIRST_GPT_4O {
        return None;
    }
    ["20dddddd", "20dd-dd-dd"].iter().find_map(|shape| {
        let (model, date) = name.split_at_checked(name.len().checked_sub(shape.len())?)?;
        let fits = date
            .bytes()
            .zip(shape.bytes())
            .all(|(byte, want)| match want {
                b'd' => byte.is_ascii_digit(),
                _ => byte == want,
            });
        fits.then_some(model)?.strip_suffix(['-', '@'])
    })
}

/// Other names of a model and the ones their vendor serves it as now. Add a name
/// only when the vendor says so, or with the evidence as it is.
const RENAMED: &[(&str, &str)] = &[
    // https://ai.google.dev/gemini-api/docs/changelog, March 9, 2026.
    ("gemini-3-pro-preview", "gemini-3.1-pro-preview"),
    // Google has not said this. Its pages only have gemini-helium, the one Helium
    // model, and count it as a Gemini 4 model
    // (https://ai.google.dev/gemini-api/docs/caching). Two hosts on
    // https://models.dev call it gemini-4-helium, with Google's release date: ofox,
    // as another name of google/gemini-helium, and nano-gpt, at Google's price.
    // Read 2026-12-29.
    ("gemini-4-helium", "gemini-helium"),
];

/// The ends of a model name that only say how much the model thinks, by the start
/// of the name. More thinking is more output tokens, each at the same price. Add a
/// vendor only when a public page says that these are levels, never `-fast` or
/// `-tiered`. Read 2026-12-29:
/// - <https://antigravity.google/docs/models> has `gemini-helium-xhigh`, and
///   <https://antigravity.google/docs/business/models> has
///   `claude-opus-5-5-<level>` with low, medium, high and max.
/// - <https://ai.google.dev/gemini-api/docs/thinking> adds minimal for Gemini, and
///   <https://platform.claude.com/docs/en/build-with-claude/effort> xhigh for Claude.
const THINKING_LEVELS: &[(&str, &[&str])] = &[
    (
        "gemini-",
        &["-minimal", "-low", "-medium", "-high", "-xhigh"],
    ),
    ("claude-", &["-low", "-medium", "-high", "-xhigh", "-max"]),
];

/// The name without its thinking level, or `None` for a name without one. Haiku 5.5
/// is left out: its price depends on the prompt, which is only looked at under its
/// own name, and no page has it with a level.
fn without_thinking_level(name: &str) -> Option<&str> {
    let (_, levels) = THINKING_LEVELS
        .iter()
        .find(|(vendor, _)| name.starts_with(vendor))?;
    levels
        .iter()
        .find_map(|level| name.strip_suffix(level))
        .filter(|model| !model.starts_with(HAIKU) && !model.starts_with(HAIKU_DOTTED))
}

/// Whether a model bills image or audio output at another rate than text output.
/// `Tokens` has one output count and the table only the text rate, which can be
/// 20 times too low, so such a model has no price. See
/// <https://ai.google.dev/gemini-api/docs/pricing> (read 2026-12-25). Live
/// Translate and the text-to-speech models only put out audio, at one rate.
fn has_mixed_output(name: &str) -> bool {
    name.contains("image")
        || name.contains("nano-banana")
        || (name.contains("-live") && !name.contains("-live-translate"))
}

fn find_exact(key: &str) -> Option<ModelPrice> {
    if key == HAIKU_LONG_PROMPT {
        return Some(HAIKU_LONG_PROMPT_PRICE);
    }
    if let Some((_, price)) = EXTRA_PRICES.iter().find(|(name, _)| *name == key) {
        return Some(*price);
    }
    let prices = &table().prices;
    prices
        .binary_search_by_key(&key, |(k, _)| *k)
        .ok()
        .map(|idx| prices[idx].1)
        // A row of zeros is the vendor's own free offer. Other hosts charge for the
        // same model, so its cost is unknown, not zero.
        .filter(|price| price.input > 0.0 || price.output > 0.0)
}

/// Look up list pricing for `model`, trying exact normalized key first and then
/// dot/dash version alternates (e.g. `claude-sonnet-4.6` <-> `claude-sonnet-4-6`).
/// `None` for a model whose output has several rates. A name that ends in a thinking
/// level has the price of the model, unless the whole name has a price of its own.
pub fn lookup(model: &str) -> Option<ModelPrice> {
    let name = normalize(model);
    if has_mixed_output(&name) {
        return None;
    }
    find_name(&name).or_else(|| find_name(without_thinking_level(&name)?))
}

fn find_name(name: &str) -> Option<ModelPrice> {
    let renamed = RENAMED.iter().find(|(other, _)| *other == name);
    let norm = renamed.map_or(name, |(_, now)| now);
    if let Some(p) = find_exact(norm) {
        return Some(p);
    }
    if norm.contains('.')
        && let Some(p) = find_exact(&norm.replace('.', "-"))
    {
        return Some(p);
    }
    // Try replacing version hyphens like `4-6` with `4.6` (e.g. `gpt-5-4` -> `gpt-5.4`).
    let mut dot_variant = String::with_capacity(norm.len());
    let bytes = norm.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'-'
            && i > 0
            && i + 1 < bytes.len()
            && bytes[i - 1].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
        {
            dot_variant.push('.');
        } else {
            dot_variant.push(b as char);
        }
    }
    if dot_variant != norm {
        return find_exact(&dot_variant);
    }
    None
}

/// Like [`lookup`], for the tokens of one call. A total of several calls says
/// nothing about the prompt of each, so it must not come here.
pub fn lookup_call(model: &str, tokens: &Tokens) -> Option<ModelPrice> {
    let prompt = tokens.total().saturating_sub(tokens.output);
    if prompt > HAIKU_LONG_PROMPT_TOKENS && is_haiku(&normalize(model)) {
        return Some(HAIKU_LONG_PROMPT_PRICE);
    }
    lookup(model)
}

/// Every list price that a call of `model` can have.
pub(crate) fn all_prices(model: &str) -> impl Iterator<Item = ModelPrice> {
    let long = is_haiku(&normalize(model)).then_some(HAIKU_LONG_PROMPT_PRICE);
    lookup(model).into_iter().chain(long)
}

impl ModelPrice {
    /// The list price in micro-dollars. A rate of USD per 1M tokens is the same as
    /// micro-dollars per token.
    pub fn cost_micros(&self, tokens: &Tokens) -> u64 {
        let micros = tokens.input as f64 * self.input
            + tokens.output as f64 * self.output
            + tokens.cache_read as f64 * self.cache_read_rate()
            + self.cache_write_micros(tokens);
        micros.max(0.0).round() as u64
    }

    /// What the cache writes cost beyond reading the same tokens from the cache.
    pub(crate) fn cache_write_premium_micros(&self, tokens: &Tokens) -> u64 {
        let reads = tokens.cache_write as f64 * self.cache_read_rate();
        (self.cache_write_micros(tokens) - reads).max(0.0).round() as u64
    }

    fn cache_read_rate(&self) -> f64 {
        if self.cache_read > 0.0 {
            self.cache_read
        } else {
            self.input
        }
    }

    fn cache_write_micros(&self, tokens: &Tokens) -> f64 {
        let hour = tokens.cache_write_1h.min(tokens.cache_write);
        let rate = if self.cache_write > 0.0 {
            self.cache_write
        } else {
            self.input
        };
        // Anthropic bills writes to its one-hour cache at twice the input price.
        (tokens.cache_write - hour) as f64 * rate + hour as f64 * self.input * 2.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exhaustive: every data row in the embedded TSV parses into a unique price entry.
    #[test]
    fn every_embedded_row_parses() {
        let rows = SOURCE.lines().filter(|line| !line.starts_with('#')).count();
        let table = table();
        assert_eq!(table.prices.len(), rows);
        assert!(table.prices.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(table.as_of.len(), "YYYY-MM-DD".len());
        assert_eq!(
            lookup("anthropic/claude-haiku-4.5-20251001"),
            Some(ModelPrice {
                input: 1.0,
                output: 5.0,
                cache_read: 0.1,
                cache_write: 1.25,
            })
        );
    }

    // Regression: Unlisted models and cache rates had made-up prices.
    #[test]
    fn prices_come_from_the_table() {
        let tokens = Tokens {
            input: 100,
            output: 10,
            cache_read: 1000,
            cache_write: 200,
            cache_write_1h: 50,
        };
        assert_eq!(lookup("acme-coder-9"), None);
        // 100 at $1, 10 at $5, 1000 at $0.10, 150 at $1.25 and 50 at $2 per 1M.
        let haiku = lookup("claude-haiku-4-5").map(|price| price.cost_micros(&tokens));
        assert_eq!(haiku, Some(538));
        // Without cache rates, 1300 input tokens at $30 and 10 at $180 per 1M.
        let writes = Tokens {
            cache_write_1h: 0,
            ..tokens
        };
        let pro = lookup("gpt-5.4-pro").map(|price| price.cost_micros(&writes));
        assert_eq!(pro, Some(40_800));
    }

    // Exhaustive: No listed name turns into another one with a different price.
    #[test]
    fn listed_names_keep_their_own_price() {
        for (key, price) in &table().prices {
            let paid = (price.input > 0.0 || price.output > 0.0) && !has_mixed_output(key);
            assert_eq!(lookup(key), paid.then_some(*price), "{key}");
        }
    }

    // Regression: The same model had no price behind Bedrock, Vertex or a provider prefix.
    #[test]
    fn a_routed_name_has_the_price_of_the_plain_name() {
        for (routed, plain) in [
            // Bedrock.
            ("us.anthropic.claude-opus-5-6", "claude-opus-5-6"),
            ("global.anthropic.claude-opus-4-6-v1", "claude-opus-4-6"),
            ("us.anthropic.claude-opus-4-6-v1[1m]", "claude-opus-4-6"),
            (
                "eu.anthropic.claude-haiku-4-5-20251001-v1:0",
                "claude-haiku-4-5",
            ),
            ("openai.gpt-6.2-sol", "gpt-6.2-sol"),
            ("us.xai.grok-4.7", "grok-4.7"),
            ("global.zai.glm-5.4", "zai.glm-5.4"),
            ("in.moonshotai.kimi-k3", "kimi-k3"),
            ("bedrock/anthropic.claude-opus-5-6", "claude-opus-5-6"),
            (
                "amazon-bedrock/global.anthropic.claude-haiku-4-5-20251001-v1:0",
                "claude-haiku-4-5",
            ),
            // Vertex.
            ("claude-opus-5-6@default", "claude-opus-5-6"),
            ("claude-opus-4-5@20251101", "claude-opus-4-5"),
            ("vertex/google/gemini-4-neon", "gemini-4-neon"),
            ("vertex_ai/claude-opus-5-6@default", "claude-opus-5-6"),
            (
                "deepseek-ai/deepseek-v4.1-flash-1017-maas",
                "deepseek-v4.1-flash-1017",
            ),
            // OpenRouter.
            ("x-ai/grok-4.7", "grok-4.7"),
            ("zhipuai/glm-5.1", "glm-5.1"),
            ("qwen/qwen3.7-max", "qwen3.7-max"),
            ("mistralai/mistral-large-2512", "mistral-large-2512"),
            ("openrouter/x-ai/grok-4.7", "grok-4.7"),
            ("openrouter/anthropic/claude-opus-5.6", "claude-opus-5.6"),
            // Azure and coding agents.
            ("azure/gpt-6.2-sol", "gpt-6.2-sol"),
            ("github-copilot/claude-opus-5.6", "claude-opus-5.6"),
            ("openai-codex/gpt-6.2-sol", "gpt-6.2-sol"),
            ("google-ai-ultra/gemini-4-neon", "gemini-4-neon"),
            ("cursor/claude-opus-5.6", "claude-opus-5.6"),
            // Dates in both spellings.
            ("openai/gpt-5.5-2026-04-01", "gpt-5.5"),
            ("openai/gpt-5.5-20260401", "gpt-5.5"),
        ] {
            assert_eq!(normalize(routed), plain);
            assert!(lookup(plain).is_some(), "{plain} has no price");
            assert_eq!(lookup(routed), lookup(plain), "{routed}");
        }
    }

    // Regression: One call with a long prompt had the price of a short one.
    #[test]
    fn one_call_with_a_long_prompt_has_the_long_price() {
        let long = Some(HAIKU_LONG_PROMPT_PRICE);
        let short = lookup(HAIKU);
        assert_ne!(short, long);
        let prompt = |input, cache_read, cache_write| Tokens {
            input,
            // The answer is no part of the prompt.
            output: 50_000,
            cache_read,
            cache_write,
            cache_write_1h: cache_write / 2,
        };
        let (limit, over) = (prompt(0, 60_000, 40_000), prompt(1, 60_000, 40_000));
        assert_eq!(lookup_call(HAIKU, &limit), short);
        for name in [
            HAIKU,
            "claude-haiku-5-5[1m]",
            "anthropic/claude-haiku-5.5",
            "us.anthropic.claude-haiku-5-5-20261001-v1:0",
        ] {
            assert_eq!(lookup_call(name, &over), long, "{name}");
        }
        // $0.50, $2.50, $0.05, $0.625 and, for one hour, $1 per 1M.
        let cost = long.map(|price| price.cost_micros(&over));
        assert_eq!(cost, Some(1 + 125_000 + 3_000 + 12_500 + 20_000));
        // The mark means the same without the counts, also behind a route.
        assert_eq!(lookup("anthropic/claude-haiku-5-5:long-prompt"), long);
        assert_eq!(lookup("anthropic/claude-haiku-5.5:long-prompt"), long);
        assert_eq!(untagged("claude-haiku-5-5:long-prompt"), HAIKU);
        // Other models have one price here.
        for name in ["claude-haiku-4-5", "claude-sonnet-5-6", "gpt-6.2-sol"] {
            assert_eq!(lookup_call(name, &prompt(900_000, 0, 0)), lookup(name));
            assert_eq!(lookup(&format!("{name}:long-prompt")), lookup(name));
        }
    }

    // Regression: A name for something else must have no price, not a similar model's.
    #[test]
    fn a_name_with_its_own_price_does_not_match() {
        for name in [
            // Variants with a price of their own, or none.
            "z-ai/glm-5.3:free",
            "openrouter/z-ai/glm-5.3:free",
            "z-ai/glm-5.1:tee",
            "anthropic/claude-opus-5.6:thinking",
            "anthropic/claude-opus-5.6:extended",
            "claude-opus-5-5-fast",
            "azure/claude-fable-5-2-fast",
            "us.anthropic.claude-opus-5-6-fast",
            "openai/gpt-5.6-sol-pro",
            // Faster versions, also with a thinking level.
            "grok-4.6-fast",
            "claude-opus-5-5-high-fast",
            "claude-opus-5-5-fast-high",
            "gemini-helium-fast",
            // No public page says what this is.
            "gemini-4-hydrogen-tiered",
            "gemini-4-hydrogen-tiered-high",
            "gemini-4-hydrogen-tiered-xhigh",
            // Not a level of that vendor, or a vendor whose names have none.
            "claude-opus-5-5-minimal",
            "claude-opus-5-5-high-high",
            "gemini-helium-max",
            "grok-4.7-high",
            "gpt-5.1-codex-max",
            "qwen3-max-high",
            "kimi-k3.1-high",
            // The price depends on the prompt.
            "claude-haiku-5-5-high",
            "anthropic/claude-haiku-5.5-low",
            // The level doesn't change what the output is.
            "gemini-3-pro-image-high",
            // Nothing is left without the level.
            "claude-high",
            "gemini-high",
            // Aliases that a route points at a model of its choice.
            "~google/gemini-pro-latest",
            "global.moonshotai.kimi-k3.1",
            // Dated names with a price of their own.
            "openai/gpt-4o-2024-05-13",
            "gpt-4o-2024-05-13-v1:0",
            "qwen/qwen3.5-plus-20260420",
            // Z.AI prices are higher than the zhipuai prices in the table.
            "z-ai/glm-5.1",
            "us.zai.glm-5",
            "zai-org/glm-5.2-maas",
            // Free only from the vendor itself.
            "zhipuai/glm-4.7-flash",
            "google/gemma-4-31b-it",
            // Image output has its own rate, which the usage doesn't show.
            "gemini-2.5-flash-image",
            "gemini-3-pro-image",
            "gemini-3-pro-image-preview",
            "gemini-3.1-flash-image",
            "gemini-3.1-flash-image-preview",
            "google/gemini-3.1-flash-image-preview",
            "gemini-3.1-flash-lite-image",
            "gemini-nano-banana-2.1",
            "gemini-nano-banana-3",
            "openrouter/google/gemini-nano-banana-3",
            "openai/gpt-image-2",
            // So does audio output.
            "gemini-3.1-flash-live-preview",
            "gemini-3.8-live",
            // Names that Google doesn't say stand for a listed model.
            "nano-banana",
            "gemini-3.1-flash-lite-preview",
            // Other versions, unknown routes and nothing at all.
            "us.anthropic.claude-opus-5-6-v2:0",
            "deepseek/deepseek-v4.1-flash",
            "unknown-provider/gemini-4-neon",
            "openrouter/",
        ] {
            assert_eq!(lookup(name), None, "{name}");
        }
    }

    // Regression: Google's old name for a model had no price.
    #[test]
    fn a_renamed_model_has_the_price_of_the_new_name() {
        let price = lookup("gemini-3.1-pro-preview");
        assert!(price.is_some());
        for name in ["gemini-3-pro-preview", "google/gemini-3-pro-preview"] {
            assert_eq!(lookup(name), price, "{name}");
        }
        // One kind of output has one rate, so audio alone keeps its price.
        assert!(lookup("gemini-3.5-live-translate-preview").is_some());
        assert!(lookup("gemini-3.1-flash-tts-preview").is_some());
    }

    // Regression: Names that agents write for a model had no price.
    #[test]
    fn other_names_of_a_model_have_its_price() {
        for (name, input, output, cache_read) in [
            ("gemini-4-helium", 1.5, 7.5, 0.075),
            ("google/gemini-4-helium", 1.5, 7.5, 0.075),
            ("gemini-helium-xhigh", 1.5, 7.5, 0.075),
            ("gemini-4-helium-low", 1.5, 7.5, 0.075),
            ("gemini-helium-minimal", 1.5, 7.5, 0.075),
            ("claude-opus-5-5-high", 4.0, 20.0, 0.2),
            ("anthropic/claude-opus-5.5-max", 4.0, 20.0, 0.2),
            ("claude-opus-5-5-xhigh@default", 4.0, 20.0, 0.2),
            ("claude-opus-4-5-20251101-high", 5.0, 25.0, 0.5),
            ("claude-sonnet-5-5-medium", 2.0, 10.0, 0.1),
            ("gemini-4-hydrogen-medium", 1.5, 7.5, 0.075),
            ("grok-4.7-fast", 4.0, 12.0, 1.0),
            ("xai/grok-4.7-fast", 4.0, 12.0, 1.0),
            ("claude-mythos-5", 10.0, 50.0, 1.0),
            ("claude-mythos-5-2", 8.0, 40.0, 0.2),
            ("claude-mythos-5.1", 10.0, 50.0, 0.25),
            ("kimi-k3.2-flash", 0.3, 1.2, 0.006),
            ("mindlab/macaron-v1.1-venti-max", 4.0, 20.0, 0.2),
            ("mindlab/macaron-v1.1-venti-ultra", 4.0, 20.0, 0.2),
        ] {
            let price = lookup(name).map(|price| (price.input, price.output, price.cache_read));
            assert_eq!(price, Some((input, output, cache_read)), "{name}");
        }
        // The level stays in the name.
        assert_eq!(normalize("claude-opus-5-5-high"), "claude-opus-5-5-high");
    }

    // Regression: An ending must not give a listed name the price of another model.
    #[test]
    fn an_ending_never_gives_the_price_of_another_model() {
        let endings = [
            "-minimal",
            "-low",
            "-medium",
            "-high",
            "-xhigh",
            "-max",
            "-none",
            "-ultra",
            "-pro",
            "-fast",
            "-highspeed",
            "-thinking",
            "-tiered",
            "-tiered-high",
            "-high-fast",
            "-fast-high",
        ];
        let listed = table().prices.iter().map(|(name, _)| *name);
        let extra = EXTRA_PRICES.iter().map(|(name, _)| *name);
        for name in listed.chain(extra) {
            for end in endings {
                let full = format!("{name}{end}");
                let level = match end {
                    "-low" | "-medium" | "-high" | "-xhigh" => {
                        name.starts_with("claude-") || name.starts_with("gemini-")
                    }
                    "-max" => name.starts_with("claude-"),
                    "-minimal" => name.starts_with("gemini-"),
                    _ => false,
                };
                let expected = if has_mixed_output(&full) {
                    None
                } else if let Some(own) = find_exact(&full) {
                    Some(own)
                } else if level && name != HAIKU {
                    lookup(name)
                } else {
                    None
                };
                assert_eq!(lookup(&full), expected, "{full}");
            }
        }
    }
}
