//! Model list-price table synced from `https://models.dev/api.json` via
//! `tools/sync-model-prices.sh`. Uses binary search over a sorted static slice
//! (zero heap allocation on lookup).

#[path = "model_prices_gen.rs"]
mod table;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ModelPrice {
    /// USD per 1M uncached input tokens.
    pub input: f64,
    /// USD per 1M output tokens.
    pub output: f64,
    /// USD per 1M cache-read tokens (0.0 if provider has no cache-read rate).
    pub cache_read: f64,
    /// USD per 1M cache-write tokens (0.0 falls back to 1.25x input when writing).
    pub cache_write: f64,
}

pub fn as_of() -> &'static str {
    table::AS_OF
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
    table::PRICES
        .binary_search_by_key(&key, |(k, _)| *k)
        .ok()
        .map(|idx| table::PRICES[idx].1)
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

/// Estimate turn cost in micro-dollars (1 USD = 1_000_000 micros). Uses the
/// synced `models.dev` list price when the model is known, falling back to a
/// conservative blended estimate only for truly unknown models.
pub fn estimate_cost_micros(
    model: Option<&str>,
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
) -> u64 {
    if let Some(price) = model.and_then(lookup) {
        let cw_rate = if price.cache_write > 0.0 {
            price.cache_write
        } else {
            price.input * 1.25
        };
        let cr_rate = if price.cache_read > 0.0 {
            price.cache_read
        } else {
            price.input * 0.1
        };
        // Prices are USD per 1M tokens, which equals micro-USD per single token!
        let micros = (input as f64) * price.input
            + (output as f64) * price.output
            + (cache_read as f64) * cr_rate
            + (cache_write as f64) * cw_rate;
        return micros.max(0.0).round() as u64;
    }
    // Fallback when model is absent or unknown.
    input
        .saturating_mul(3)
        .saturating_add(output.saturating_mul(15))
        .saturating_add(cache_read / 3)
        .saturating_add(cache_write.saturating_mul(4))
}
