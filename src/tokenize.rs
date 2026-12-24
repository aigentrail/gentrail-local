use gentrail_local::pii::{self, Kind, TEXT_BYTES_MAX};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;

const TOKEN_PREFIX: &str = "[GT_";
const TOKEN_LEN: usize = TOKEN_PREFIX.len() + 32 + 1;
// JSON escapes expand a byte at most sixfold, plus room for 4096 tokens.
const MAP_BYTES_MAX: u64 = 7 * TEXT_BYTES_MAX as u64;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenMap {
    version: u32,
    entries: Vec<(String, String)>,
}

pub(crate) fn save(text: &str, path: &Path) -> Result<String, String> {
    let (output, map) = protect(text)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp =
        tempfile::NamedTempFile::new_in(parent).map_err(|_| "cannot create private token map")?;
    let encoded = serde_json::to_vec(&map).map_err(|_| "cannot encode token map")?;
    temp.write_all(&encoded)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|_| "cannot write token map")?;
    temp.persist_noclobber(path)
        .map_err(|_| "cannot save token map. Choose a new file in a private directory")?;
    Ok(output)
}

pub(crate) fn load(text: &str, path: &Path) -> Result<String, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
    );
    // FILE_FLAG_OPEN_REPARSE_POINT opens a symlink itself, which is not a file.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0020_0000);
    let file = options
        .open(path)
        .map_err(|_| "cannot open private token map")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|_| "cannot inspect token map")?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err("expected a private, owner-only token map".into());
        }
    }
    let file = cap_std::fs::File::from_std(file);
    let meta = file.metadata().map_err(|_| "cannot inspect token map")?;
    if !meta.is_file() || cap_fs_ext::MetadataExt::nlink(&meta) != 1 || meta.len() > MAP_BYTES_MAX {
        return Err("expected a private, owner-only token map".into());
    }
    let file = file.into_std();
    let mut bytes = Vec::new();
    file.take(MAP_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read token map")?;
    if bytes.len() as u64 > MAP_BYTES_MAX {
        return Err("token map exceeds size limit".into());
    }
    let map: TokenMap = serde_json::from_slice(&bytes).map_err(|_| "invalid token map")?;
    if map.version != 1 {
        return Err("unsupported token map version".into());
    }
    restore(text, &map.entries)
}

fn protect(text: &str) -> Result<(String, TokenMap), String> {
    if text.contains(TOKEN_PREFIX) {
        return Err("input contains reserved token prefix".into());
    }

    let mut value_to_token = HashMap::new();
    let mut entries = Vec::new();
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0_usize;

    for finding in pii::detect(text)? {
        let start = finding.start_byte as usize;
        let end = finding.end_byte as usize;
        if finding.kind == Kind::Placeholder {
            continue;
        }

        append_bounded(&mut output, &text[cursor..start])?;
        let value = &text[start..end];
        let index = match value_to_token.entry(value) {
            std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let mut random = [0_u8; 16];
                getrandom::fill(&mut random).map_err(|_| "random token generation failed")?;
                let token = format!("[GT_{:032x}]", u128::from_be_bytes(random));
                let index = *entry.insert(entries.len());
                entries.push((token, value.to_owned()));
                index
            }
        };
        append_bounded(&mut output, &entries[index].0)?;
        cursor = end;
    }

    append_bounded(&mut output, &text[cursor..])?;
    debug_assert_eq!(entries.len(), value_to_token.len());
    let map = TokenMap {
        version: 1,
        entries,
    };
    if restore(&output, &map.entries)? != text {
        return Err("tokenization failed round-trip validation".into());
    }
    Ok((output, map))
}

fn restore(text: &str, entries: &[(String, String)]) -> Result<String, String> {
    if text.len() > TEXT_BYTES_MAX {
        return Err("input exceeds 1 MiB limit".into());
    }
    if entries.len() > pii::FINDINGS_MAX as usize {
        return Err("token map exceeds 4096 entry limit".into());
    }

    let mut token_to_value: HashMap<&str, &str> = HashMap::with_capacity(entries.len());
    for (token, value) in entries {
        if !is_valid_token(token) {
            return Err("token map contains malformed token".into());
        }
        if value.is_empty() || value.len() > TEXT_BYTES_MAX {
            return Err("token map contains invalid value length".into());
        }
        if value.contains(TOKEN_PREFIX) {
            return Err("token map value contains reserved token prefix".into());
        }
        if token_to_value
            .insert(token.as_str(), value.as_str())
            .is_some()
        {
            return Err("token map contains duplicate token".into());
        }
    }

    let mut output = String::with_capacity(text.len());
    let mut cursor = 0_usize;

    while let Some(rel_pos) = text[cursor..].find(TOKEN_PREFIX) {
        let pos = cursor + rel_pos;
        append_bounded(&mut output, &text[cursor..pos])?;

        let end = pos + TOKEN_LEN;
        let candidate = text.get(pos..end).ok_or("malformed token")?;
        let Some(&value) = token_to_value.get(candidate) else {
            return Err("unknown token".into());
        };
        // Single-pass substitution: advance past the token without re-scanning value.
        append_bounded(&mut output, value)?;
        cursor = end;
    }

    append_bounded(&mut output, &text[cursor..])?;
    Ok(output)
}

fn append_bounded(output: &mut String, piece: &str) -> Result<(), String> {
    if piece.len() > TEXT_BYTES_MAX - output.len() {
        return Err("output exceeds 1 MiB limit".into());
    }
    output.push_str(piece);
    Ok(())
}

fn is_valid_token(candidate: &str) -> bool {
    if candidate.len() != TOKEN_LEN {
        return false;
    }
    let Some(rest) = candidate.strip_prefix(TOKEN_PREFIX) else {
        return false;
    };
    let Some(hex) = rest.strip_suffix(']') else {
        return false;
    };
    hex.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
#[hegel::test]
#[allow(clippy::unwrap_used)]
fn tokens_preserve_identity_and_reject_corrupt_maps(tc: hegel::TestCase) {
    use hegel::generators as gs;
    let ids = tc.draw(
        gs::vecs(gs::integers::<u8>().max_value(7))
            .min_size(1)
            .max_size(24),
    );
    let addresses = ids
        .iter()
        .map(|id| format!("person{id}@example.com"))
        .collect::<Vec<_>>();
    let text = format!("日本 [EMAIL] {}", addresses.join(" "));
    let (masked, map) = protect(&text).unwrap();
    assert!(masked.starts_with("日本 [EMAIL] "));
    assert!(!masked.contains("@example.com"));
    assert!(protect(&masked).is_err());
    assert_eq!(
        map.entries.len(),
        ids.iter().collect::<std::collections::BTreeSet<_>>().len()
    );
    for (token, value) in &map.entries {
        assert_eq!(
            masked.matches(token).count(),
            addresses.iter().filter(|addr| *addr == value).count()
        );
    }
    let (token, value) = &map.entries[0];
    let cut = tc.draw(
        gs::integers::<u8>()
            .min_value(TOKEN_PREFIX.len() as u8)
            .max_value(TOKEN_LEN as u8 - 1),
    );
    assert!(restore(&token[..usize::from(cut)], &map.entries).is_err());
    let error = restore(token, &map.entries[1..]).unwrap_err();
    assert!(!error.contains(token) && !error.contains(value));
    assert!(restore(token, &[map.entries[0].clone(), map.entries[0].clone()]).is_err());
    assert!(restore(token, &[(token.clone(), token.clone())]).is_err());
    assert!(
        restore(
            &token.repeat(2),
            &[(token.clone(), "x".repeat(TEXT_BYTES_MAX / 2 + 1))]
        )
        .is_err()
    );
}
