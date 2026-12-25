//! The size of a tool's result. Only this number may leave the machine.
use serde::Deserialize;
use serde_json::value::RawValue;
use std::borrow::Cow;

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
