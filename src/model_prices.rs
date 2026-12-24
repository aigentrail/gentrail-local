//! Model list-price table synced from `https://models.dev/api.json` via
//! `tools/sync-model-prices.sh` into `model_prices.tsv`. The table is parsed
//! once into a sorted slice, so lookups are binary searches with no allocation.

use crate::usage::Tokens;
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

pub fn as_of() -> &'static str {
    table().as_of
}

/// Normalize a raw harness model string into a canonical `models.dev` key
/// (strips provider prefixes like `anthropic/`, `openai/`, `google/`,
/// `openrouter/`, `[1m]` context tags, `:long-prompt`, `-v1:0`, and trailing
/// `-20YYYYMMDD` date stamps).
pub fn normalize(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(idx) = s.find('[') {
        s.truncate(idx);
    }
    for prefix in [
        "openrouter/",
        "anthropic/",
        "anthropic.",
        "openai/",
        "google/",
        "bedrock/",
        "vertex/",
        "deepseek/",
        "xai/",
        "mistral/",
        "moonshotai/",
        "alibaba/",
        "zhipuai/",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_owned();
        }
    }
    if let Some(rest) = s.strip_suffix("-v1:0") {
        s = rest.to_owned();
    }
    if let Some(rest) = s.strip_suffix(":long-prompt") {
        s = rest.to_owned();
    }
    // Strip trailing `-20YYYYMMDD` date suffix (9 bytes: '-' + 8 digits).
    if s.len() > 9 {
        let split = s.len() - 9;
        if s.is_char_boundary(split) {
            let tail = &s[split..];
            if tail.starts_with("-20") && tail[1..].bytes().all(|b| b.is_ascii_digit()) {
                s.truncate(split);
            }
        }
    }
    s
}

fn find_exact(key: &str) -> Option<ModelPrice> {
    let prices = &table().prices;
    prices
        .binary_search_by_key(&key, |(k, _)| *k)
        .ok()
        .map(|idx| prices[idx].1)
}

/// Look up list pricing for `model`, trying exact normalized key first and then
/// dot/dash version alternates (e.g. `claude-sonnet-4.6` <-> `claude-sonnet-4-6`).
pub fn lookup(model: &str) -> Option<ModelPrice> {
    let norm = normalize(model);
    if let Some(p) = find_exact(&norm) {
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
}
