use std::fs;
use std::path::Path;

// Every source file that participates in transcript discovery, parsing,
// redaction, admission, or OTLP span emission. Editing any of them rotates
// GENTRAIL_COLLECTOR_HASH at compile time so stale local checkpoints never
// skip re-importing unchanged files after a parser or emitter fix.
const COLLECTOR_FILES: &[&str] = &[
    "src/agy.rs",
    "src/agy_database.rs",
    "src/agy_proto_stream.rs",
    "src/gitleaks_rules.json",
    "src/harness.rs",
    "src/pii.rs",
    "src/pii_secrets.rs",
    "src/records.rs",
    "src/saas.rs",
    "src/saas/admission.rs",
    "src/saas/attribution.rs",
    "src/saas/conversations.rs",
    "src/saas/coverage.rs",
    "src/saas/fast_jsonl.rs",
    "src/saas/live.rs",
    "src/saas/live_usage.rs",
    "src/saas/multi.rs",
    "src/saas/otlp_proto.rs",
    "src/saas/receipts.rs",
    "src/saas/upload.rs",
    "src/saas_rollout.rs",
    "src/sqlite_snapshot.rs",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let mut hasher = Sha256::new();
    let mut complete = true;
    for &rel in COLLECTOR_FILES {
        println!("cargo:rerun-if-changed={rel}");
        hasher.update(&(rel.len() as u64).to_be_bytes());
        hasher.update(rel.as_bytes());
        if Path::new(rel).is_file() {
            let raw = fs::read(rel).unwrap_or_else(|e| panic!("read {rel}: {e}"));
            // Normalize CRLF so cross-platform builds produce identical digests.
            let mut normalized = Vec::with_capacity(raw.len());
            for (i, &b) in raw.iter().enumerate() {
                if b == b'\r' && raw.get(i + 1) == Some(&b'\n') {
                    continue;
                }
                normalized.push(b);
            }
            hasher.update(b"present:");
            hasher.update(&(normalized.len() as u64).to_be_bytes());
            hasher.update(&normalized);
        } else {
            // craneLib.buildDepsOnly builds with dummy stub sources.
            complete = false;
            hasher.update(b"missing");
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for &byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    println!("cargo:rustc-env=GENTRAIL_COLLECTOR_HASH={hex}");
    println!(
        "cargo:rustc-env=GENTRAIL_COLLECTOR_COMPLETE={}",
        if complete { "1" } else { "0" }
    );
    emit_version();
    emit_gitleaks_keywords();
}

// Nightlies share the version of the last release. The workflow names the commit
// in GENTRAIL_BUILD, so that people can tell two of them apart.
fn emit_version() {
    println!("cargo:rerun-if-env-changed=GENTRAIL_BUILD");
    let version =
        std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|e| panic!("CARGO_PKG_VERSION: {e}"));
    match std::env::var("GENTRAIL_BUILD") {
        Ok(build) if !build.is_empty() => {
            println!("cargo:rustc-env=GENTRAIL_VERSION={version} ({build})");
        }
        _ => println!("cargo:rustc-env=GENTRAIL_VERSION={version}"),
    }
}

// Precompute the Gitleaks keyword prefilter so short-lived `gentrail hook`
// invocations skip parsing `gitleaks_rules.json` and building Aho-Corasick on
// benign inputs with zero false negatives.
fn emit_gitleaks_keywords() {
    use std::fmt::Write as _;

    let out_dir = std::env::var("OUT_DIR").unwrap_or_else(|e| panic!("OUT_DIR: {e}"));
    let out_path = Path::new(&out_dir).join("gitleaks_keywords.rs");
    let keywords = match fs::read("src/gitleaks_rules.json") {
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

// Minimal self-contained SHA-256 (FIPS 180-4) so build.rs adds zero build-deps.
struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buffer_len > 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buffer_len > 56 {
            let pad = [0u8; 64];
            self.update(&pad[..64 - self.buffer_len]);
        }
        let pad = [0u8; 56];
        self.update(&pad[..56 - self.buffer_len]);
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &word) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
}
