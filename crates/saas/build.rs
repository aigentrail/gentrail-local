use std::fs;
use std::path::Path;

// Every source file that participates in transcript discovery, parsing,
// redaction, admission, or OTLP span emission. Editing any of them rotates
// GENTRAIL_COLLECTOR_HASH at compile time so stale local checkpoints never
// skip re-importing unchanged files after a parser or emitter fix. A module of
// the engine that one of these files names must be here or in NOT_IN_HASH. A
// module that only another module names isn't checked, so add it by hand.
const COLLECTOR_FILES: &[&str] = &[
    "../pii/build.rs",
    "../pii/src/decision.rs",
    "../pii/src/detect.rs",
    "../pii/src/gitleaks_rules.json",
    "../pii/src/iban_validator_gen.rs",
    "../pii/src/lib.rs",
    "../pii/src/normalize.rs",
    "../pii/src/numbers.rs",
    "../pii/src/sanitize.rs",
    "../pii/src/secrets.rs",
    "../engine/src/agent.rs",
    "../engine/src/agy.rs",
    "../engine/src/agy_database.rs",
    "../engine/src/agy_proto.rs",
    "../engine/src/agy_proto_stream.rs",
    "../engine/src/agy_usage.rs",
    "../engine/src/codex_rollout.rs",
    "../engine/src/compressed.rs",
    "../engine/src/harness.rs",
    "../engine/src/records.rs",
    "../engine/src/result_size.rs",
    "../engine/src/risk.rs",
    "../engine/src/scope.rs",
    "../engine/src/source.rs",
    "../engine/src/sqlite_snapshot.rs",
    "../engine/src/tokens.rs",
    "../engine/src/usage.rs",
    "src/saas.rs",
    "src/saas/admission.rs",
    "src/saas/attribution.rs",
    "src/saas/call_outcomes.rs",
    "src/saas/connection.rs",
    "src/saas/conversations.rs",
    "src/saas/coverage.rs",
    "src/saas/fast_jsonl.rs",
    "src/saas/jsonl.rs",
    "src/saas/live.rs",
    "src/saas/live_usage.rs",
    "src/saas/multi.rs",
    "src/saas/otlp_proto.rs",
    "src/saas/receipts.rs",
    "src/saas/retry.rs",
    "src/saas/side_counts.rs",
    "src/saas/spans.rs",
    "src/saas/upload.rs",
];

// Modules whose changes must not make every computer send its history again.
// The import takes only names of `source.rs` from the findings and the report. A
// price sets the cost of a side request of omp that has no recorded cost, so a
// finished file keeps the price of its import.
const NOT_IN_HASH: &[&str] = &["findings", "model_prices", "report"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=GENTRAIL_ENGINE_ROOT");
    println!("cargo:rerun-if-env-changed=GENTRAIL_PII_ROOT");
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let manifest_dir = Path::new(&manifest_dir);
    let engine_root = std::env::var("GENTRAIL_ENGINE_ROOT").ok();
    let pii_root = std::env::var("GENTRAIL_PII_ROOT").ok();
    let mut hasher = Sha256::new();
    let mut complete = true;
    let mut unlisted = Vec::new();
    for &rel in COLLECTOR_FILES {
        println!("cargo:rerun-if-changed={rel}");
        hasher.update(&(rel.len() as u64).to_be_bytes());
        hasher.update(rel.as_bytes());
        let path =
            if let (Some(tail), Some(root)) = (rel.strip_prefix("../pii/"), pii_root.as_deref()) {
                manifest_dir.join(root).join(tail)
            } else if let (Some(tail), Some(root)) =
                (rel.strip_prefix("../engine/"), engine_root.as_deref())
            {
                manifest_dir.join(root).join(tail)
            } else {
                manifest_dir.join(rel)
            };
        if path.is_file() {
            let raw = fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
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
            if rel.starts_with("src/") {
                unlisted.extend(unlisted_modules(&String::from_utf8_lossy(&raw)));
            }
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
    unlisted.sort();
    unlisted.dedup();
    println!(
        "cargo:rustc-env=GENTRAIL_COLLECTOR_UNLISTED={}",
        unlisted.join(" ")
    );
}

/// The modules after `engine::` in this source that have no place in the lists
/// above. In `engine::{a::B, c}` these are `a` and `c`.
fn unlisted_modules(source: &str) -> Vec<String> {
    let code = |line: &'_ str| line.split("//").next().unwrap_or_default().to_owned();
    let source = source.lines().map(code).collect::<Vec<_>>().join("\n");
    let mut found = Vec::new();
    for (start, prefix) in source.match_indices("engine::") {
        let (mut depth, mut name, mut first) = (0, String::new(), true);
        for c in source[start + prefix.len()..].chars() {
            if c.is_alphanumeric() || c == '_' {
                if first {
                    name.push(c);
                }
                continue;
            }
            if !name.is_empty() {
                found.push(std::mem::take(&mut name));
            }
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            // A name of the list starts after its brace or a comma.
            first = depth == 1 && (c == '{' || c == ',' || first && c.is_whitespace());
            if depth <= 0 {
                break;
            }
        }
    }
    found.retain(|name| {
        // Types and constants at the root of the engine start with a capital.
        name.starts_with(|c: char| c.is_ascii_lowercase())
            && name != "self"
            && !COLLECTOR_FILES.contains(&format!("../engine/src/{name}.rs").as_str())
            && !NOT_IN_HASH.contains(&name.as_str())
    });
    found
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
