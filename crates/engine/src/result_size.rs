//! The size of a tool's result. Only this number may leave the machine.
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use std::borrow::Cow;
use std::sync::LazyLock;

#[expect(clippy::expect_used, reason = "static regex")]
static EXIT_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m-u)^(?:Process exited with code|Process exited with status|Exit code:)[ \t]*(-?[0-9]+)[ \t\r]*$")
        .expect("static exit status pattern")
});

pub(crate) fn exit_code_text(text: &str) -> Option<i64> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct ExitStatus {
        exit_code: Option<i64>,
        metadata: Option<Metadata>,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Metadata {
        exit_code: Option<i64>,
    }
    if let Ok(status) = serde_json::from_str::<Option<ExitStatus>>(text)
        && let Some(code) = status.and_then(|status| {
            status
                .exit_code
                .or(status.metadata.and_then(|metadata| metadata.exit_code))
        })
    {
        return Some(code);
    }
    // Never infer status from a command printing an exit-code lookalike.
    let header = text
        .split_once("Output:")
        .map_or(text, |(header, _)| header);
    EXIT_CODE.captures(header)?[1].parse().ok()
}

pub(crate) fn exit_code(raw: Option<&Value>) -> Option<i64> {
    let value = raw?;
    let text = match value {
        Value::String(text) => Cow::Borrowed(text.as_str()),
        Value::Array(blocks) => {
            let mut text = String::new();
            for block in blocks {
                if matches!(
                    block.get("type").and_then(Value::as_str),
                    Some("text" | "output_text")
                ) {
                    text.push_str(
                        block
                            .get("text")
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                    );
                    text.push('\n');
                }
            }
            Cow::Owned(text)
        }
        _ => Cow::Borrowed(""),
    };
    exit_code_text(&text)
}

/// Counts the characters of text in a tool's result: a string, a list of content
/// blocks, or an MCP result that holds such a list. Agents give other tools a
/// result of their own shape, which doesn't say what the model was shown, so its
/// size is unknown. So is a result with only images.
pub fn result_characters(json: &str) -> Option<u64> {
    #[derive(Deserialize)]
    struct Mcp<'a> {
        #[serde(borrow)]
        content: &'a RawValue,
    }
    #[derive(Deserialize)]
    struct Text<'a>(#[serde(borrow)] Cow<'a, str>);
    #[derive(Deserialize)]
    struct Block<'a> {
        #[serde(rename = "type", borrow)]
        kind: Option<Cow<'a, str>>,
        #[serde(borrow)]
        text: Option<Cow<'a, str>>,
    }
    let result = if json.starts_with('{') {
        let content = serde_json::from_str::<Mcp>(json).ok()?.content.get();
        content.starts_with('[').then_some(content)?
    } else {
        json
    };
    if !result.starts_with('[') {
        let text: Text = serde_json::from_str(result).ok()?;
        return Some(text.0.chars().count() as u64);
    }
    let blocks: Vec<Block> = serde_json::from_str(result).ok()?;
    let mut known = blocks.is_empty();
    let mut characters = 0;
    for block in &blocks {
        if let Some("text" | "input_text" | "output_text") = block.kind.as_deref() {
            known = true;
            characters += block.text.as_deref().map_or(0, |text| text.chars().count()) as u64;
        }
    }
    known.then_some(characters)
}

#[cfg(test)]
mod tests {
    use super::result_characters;

    // Exhaustive: Cover each shape of a result, known and unknown.
    #[test]
    fn only_text_that_the_model_was_shown_has_a_size() {
        for (result, size) in [
            (r#""""#, Some(0)),
            (r#""añ\n漢\ud83d\ude00""#, Some(5)),
            ("[]", Some(0)),
            (
                r#"[{"type":"text","text":"ab"},{"type":"image","data":"xxxx"},{"type":"text","text":"c"}]"#,
                Some(3),
            ),
            (
                r#"{"content":[{"type":"text","text":"abcd"}],"isError":false}"#,
                Some(4),
            ),
            ("", None),
            ("null", None),
            ("{}", None),
            (r#"{"success":false}"#, None),
            (r#"{"stdout":"abc","stderr":""}"#, None),
            (r#"{"filePath":"a","content":"written"}"#, None),
            (r#"[{"type":"image","data":"xxxx"}]"#, None),
            (r#"["ab"]"#, None),
            ("12", None),
        ] {
            assert_eq!(result_characters(result), size, "{result}");
        }
    }
}
