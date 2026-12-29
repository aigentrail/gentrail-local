//! Models that got their list price after older versions had saved numbers.

use crate::model_prices::{lookup, normalize};
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// Whether `model` has a price now and had none when the numbers from before a
/// change didn't yet keep the names of the models without one
/// (`Window::names_unpriced`). A price that is added to the table, or by a new rule
/// for thinking levels, counts as late without an entry anywhere. A new route
/// prefix or suffix doesn't: `normalize` turns the name into an old one.
pub(crate) fn priced_late(model: &str) -> bool {
    static BEFORE: LazyLock<BTreeSet<String>> =
        LazyLock::new(|| PRICED_BEFORE.split_whitespace().map(dashed).collect());
    lookup(model).is_some() && !BEFORE.contains(&dashed(&normalize(model)))
}

fn dashed(name: &str) -> String {
    name.replace('.', "-")
}

/// All names that had a price then. It is history: never change it.
const PRICED_BEFORE: &str = "
claude-fable-5 claude-fable-5-1 claude-fable-5-2 claude-haiku-4-5
claude-haiku-4-5-20251001 claude-haiku-5-5 claude-haiku-5-5:long-prompt
claude-opus-4-5 claude-opus-4-5-20251101 claude-opus-4-6 claude-opus-4-7
claude-opus-4-8 claude-opus-5 claude-opus-5-5 claude-opus-5-6 claude-sonnet-4-6
claude-sonnet-5 claude-sonnet-5-5 claude-sonnet-5-6 codestral-2508 codestral-latest
deep-research-max-preview-04-2026 deep-research-preview-04-2026 deepseek-flash
deepseek-v4-1-flash-1017 deepseek-v4-flash deepseek-v4-flash-0731
deepseek-v4-flash-vision-exp deepseek-v4-pro deepseek-v4.1-flash-1214
gemini-2.5-flash gemini-2.5-flash-lite gemini-2.5-flash-preview-tts gemini-2.5-pro
gemini-2.5-pro-preview-tts gemini-3-flash-preview gemini-3-pro-preview
gemini-3.1-flash-lite gemini-3.1-flash-tts-preview gemini-3.1-pro-preview
gemini-3.1-pro-preview-customtools gemini-3.5-flash gemini-3.5-flash-lite
gemini-3.5-live-translate-preview gemini-3.6-flash gemini-3.7-flash gemini-3.8-flash
gemini-4-argon gemini-4-carbon gemini-4-hydrogen gemini-4-neon gemini-embedding-001
gemini-embedding-2 gemini-flash-latest gemini-flash-lite-latest gemini-helium
gemini-pro-latest glm-4.5 glm-4.5-air glm-4.5v glm-4.6 glm-4.6v glm-4.7
glm-4.7-flashx glm-5 glm-5.1 glm-5.2 glm-5.2-fast-preview glm-5.3 glm-5.3-flash
glm-5.3-flashx glm-5.3-flashx-legal glm-5.3-prime glm-5.4 glm-5v-turbo gpt-4.1
gpt-4.1-mini gpt-4o gpt-4o-2024-08-06 gpt-4o-2024-11-20 gpt-4o-mini gpt-5.1 gpt-5.2
gpt-5.2-pro gpt-5.3-codex gpt-5.4 gpt-5.4-mini gpt-5.4-nano gpt-5.4-pro gpt-5.5
gpt-5.5-pro gpt-5.6 gpt-5.6-luna gpt-5.6-sol gpt-5.6-terra gpt-6-astra
gpt-6-astra-healthcare gpt-6-luna gpt-6-luna-healthcare gpt-6-sol gpt-6.1-sol
gpt-6.1-sol-healthcare gpt-6.1-terra gpt-6.1-terra-healthcare gpt-6.2-astra
gpt-6.2-astra-healthcare gpt-6.2-sol gpt-6.2-sol-healthcare gpt-6.3-astra
gpt-6.3-astra-healthcare gpt-daybreak-blue-latest gpt-daybreak-red-latest
grok-4.20-0309-non-reasoning grok-4.20-0309-reasoning grok-4.20-multi-agent-0309
grok-4.3 grok-4.5 grok-4.6 grok-4.7 kimi-k2.6 kimi-k2.7-code
kimi-k2.7-code-highspeed kimi-k3 kimi-k3.1-pro kimi-k3.1-pro-highspeed
kimi-k3.1-pro-prime kimi/kimi-k3 magistral-medium-latest mindlab/macaron-v1-tall
mindlab/macaron-v1.1-coding-venti mindlab/macaron-v1.1-venti
mindlab/macaron-v1.1-venti-pro ministral-14b-2512 ministral-14b-latest
ministral-3b-2512 ministral-3b-latest ministral-8b-2512 ministral-8b-latest
mistral-5-flash mistral-5-nano mistral-embed mistral-large-2512 mistral-large-4
mistral-large-latest mistral-medium-2604 mistral-medium-latest mistral-small-2603
mistral-small-latest qwen-flash qwen-flash-character qwen-max qwen-mt-flash
qwen-mt-lite qwen-mt-plus qwen-plus qwen-plus-character qwen-plus-character-ja
qwen-vl-ocr qwen3-coder-flash qwen3-omni-flash qwen3-vl-30b-a3b qwen3-vl-plus
qwen3.5-122b-a10b qwen3.5-27b qwen3.5-35b-a3b qwen3.5-397b-a17b qwen3.5-flash
qwen3.5-omni-flash qwen3.5-omni-plus qwen3.5-plus qwen3.6-27b qwen3.6-35b-a3b
qwen3.6-flash qwen3.6-plus qwen3.7-flash qwen3.7-max qwen3.7-plus qwen3.8-flash
qwen3.8-max qwen3.8-omni-flash qwen4-35b-a3b qwen4-max text-embedding-3-large
text-embedding-3-small text-embedding-ada-002 voxtral-small-2507
voxtral-small-latest zai-glm-5-3 zai-glm-5-3-flash zai-glm-5-4 zhipu/glm-5.2
zhipu/glm-5.3
";

#[cfg(test)]
mod tests {
    use super::*;

    // Regression: a price that was added after a change was counted as spend after it.
    #[test]
    fn a_price_is_late_when_older_versions_had_none() {
        for model in [
            "claude-opus-5-5-high",
            "anthropic/claude-opus-5.5-max",
            "gemini-4-helium",
            "gemini-helium-xhigh",
            "x-ai/grok-4.7-fast",
            "kimi-k3.2-flash",
            "mindlab/macaron-v1.1-venti-ultra",
            "claude-mythos-5",
            "claude-mythos-5.2",
        ] {
            assert!(priced_late(model), "{model}");
        }
        let before = PRICED_BEFORE.split_whitespace();
        for model in before.chain(["gemini-4-hydrogen-tiered-high", "made-up-large", ""]) {
            assert!(!priced_late(model), "{model}");
        }
        // Any other name of the table is late, also after the next sync.
        let late = crate::model_prices::names().filter(|name| priced_late(name));
        assert!(late.count() >= 3);
    }
}
