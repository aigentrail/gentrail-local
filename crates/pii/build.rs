use std::fs;
use std::path::Path;

// Precompute the Gitleaks keyword prefilter so short-lived `gentrail hook`
// invocations skip parsing `gitleaks_rules.json` and building Aho-Corasick on
// benign inputs with zero false negatives.
fn main() {
    use std::fmt::Write as _;

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/gitleaks_rules.json");

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let rules_path = Path::new(&manifest_dir).join("src/gitleaks_rules.json");
    let out_dir = std::env::var("OUT_DIR").unwrap_or_else(|e| panic!("OUT_DIR: {e}"));
    let out_path = Path::new(&out_dir).join("gitleaks_keywords.rs");
    let keywords = match fs::read(&rules_path) {
        Ok(raw) => extract_gitleaks_keywords(&raw),
        Err(_) => Vec::new(),
    };
    let mut bits = [0u64; 64];
    for kw in &keywords {
        assert!(
            kw.is_ascii() && kw.len() >= 2,
            "gitleaks keyword must be >= 2 ASCII bytes: {kw:?}"
        );
        let bytes = kw.as_bytes();
        let idx = (((bytes[0] & 0x3f) as usize) << 6) | ((bytes[1] & 0x3f) as usize);
        bits[idx >> 6] |= 1u64 << (idx & 63);
    }
    let mut code = String::from("const KEYWORD_BIGRAM_BITS: [u64; 64] = [\n");
    for chunk in bits.chunks(4) {
        code.push_str("    ");
        for word in chunk {
            let _ = write!(&mut code, "0x{word:016x}, ");
        }
        code.push('\n');
    }
    code.push_str("];\nconst KEYWORDS: &[&[u8]] = &[\n");
    for kw in &keywords {
        let _ = writeln!(&mut code, "    b{kw:?},");
    }
    code.push_str("];\n");
    fs::write(&out_path, code).unwrap_or_else(|e| panic!("write {}: {e}", out_path.display()));
}

fn extract_gitleaks_keywords(raw: &[u8]) -> Vec<String> {
    let mut keywords = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'"' {
            i += 1;
            continue;
        }
        let key = parse_json_string(raw, &mut i);
        if key != "keywords" {
            continue;
        }
        skip_ws(raw, &mut i);
        if raw.get(i) != Some(&b':') {
            continue;
        }
        i += 1;
        skip_ws(raw, &mut i);
        if raw.get(i) != Some(&b'[') {
            continue;
        }
        i += 1;
        loop {
            skip_ws(raw, &mut i);
            match raw.get(i) {
                Some(&b']') => {
                    i += 1;
                    break;
                }
                Some(&b',') => i += 1,
                Some(&b'"') => keywords.push(parse_json_string(raw, &mut i).to_ascii_lowercase()),
                other => panic!("unexpected byte in gitleaks keywords array: {other:?}"),
            }
        }
    }
    keywords.sort();
    keywords.dedup();
    keywords
}

fn skip_ws(raw: &[u8], i: &mut usize) {
    while raw.get(*i).is_some_and(u8::is_ascii_whitespace) {
        *i += 1;
    }
}

fn parse_json_string(raw: &[u8], i: &mut usize) -> String {
    assert_eq!(raw.get(*i), Some(&b'"'));
    *i += 1;
    let mut out = String::new();
    while *i < raw.len() {
        let b = raw[*i];
        *i += 1;
        if b == b'"' {
            return out;
        }
        if b == b'\\' {
            let esc = *raw
                .get(*i)
                .unwrap_or_else(|| panic!("unterminated JSON escape"));
            *i += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{08}'),
                b'f' => out.push('\u{0c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let hex = std::str::from_utf8(&raw[*i..*i + 4])
                        .unwrap_or_else(|e| panic!("invalid unicode escape: {e}"));
                    *i += 4;
                    let code = u32::from_str_radix(hex, 16)
                        .unwrap_or_else(|e| panic!("invalid hex escape {hex}: {e}"));
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
                other => panic!("unsupported JSON escape: \\{}", other as char),
            }
        } else {
            out.push(b as char);
        }
    }
    panic!("unterminated JSON string in gitleaks_rules.json");
}
