//! Antithesis-style Deterministic Simulation Testing (DST) primitives:
//! seeded PRNG, `always` (safety) assertions, `sometimes` (liveness /
//! reachability) assertions, and structured JSONL pre-observability telemetry
//! with exact seed reproduction on failure.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

/// Deterministic xorshift64* PRNG so any failing simulation reproduces
/// byte-for-byte with `GENTRAIL_SWARM_SEED=<seed>`.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        // Mix consecutive seeds with SplitMix64 so `base + 0`, `base + 1`, ...
        // start in independent xorshift64* states while preserving exact
        // single-seed reproducibility.
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Self {
            state: if z == 0 { 0x9E37_79B9_7F4A_7C15 } else { z },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn gen_bool(&mut self, numerator: u64, denominator: u64) -> bool {
        debug_assert!(denominator > 0);
        (self.next_u64() % denominator) < numerator
    }

    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % slice.len();
        &slice[idx]
    }
}

/// Tracks `always` (safety) and `sometimes` (liveness) properties across a
/// multi-seed simulation run, optionally streaming structured JSONL telemetry
/// (`GENTRAIL_DST_TELEMETRY_PATH`) for pre-observability queries.
#[derive(Default)]
pub struct SimTracker {
    always_checks: u64,
    sometimes_hits: BTreeMap<&'static str, u64>,
    telemetry: Option<BufWriter<File>>,
}

impl SimTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a tracker that streams structured JSONL telemetry when
    /// `GENTRAIL_DST_TELEMETRY_PATH` is set.
    pub fn from_env() -> Self {
        let path = std::env::var_os("GENTRAIL_DST_TELEMETRY_PATH").map(PathBuf::from);
        Self::with_telemetry(path)
    }

    pub fn with_telemetry(path: Option<PathBuf>) -> Self {
        let telemetry = path.and_then(|p| {
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(p)
                .ok()
                .map(BufWriter::new)
        });
        Self {
            always_checks: 0,
            sometimes_hits: BTreeMap::new(),
            telemetry,
        }
    }

    /// Emit a structured event into the pre-observability JSONL stream.
    pub fn record_event(&mut self, seed: u64, kind: &str, data: Value) {
        if let Some(writer) = self.telemetry.as_mut() {
            let line = json!({
                "seed": seed,
                "kind": kind,
                "data": data,
            });
            let _ = serde_json::to_writer(&mut *writer, &line);
            let _ = writer.write_all(b"\n");
        }
    }

    /// Safety property: must hold on EVERY evaluation of EVERY seed.
    pub fn always(&mut self, seed: u64, name: &'static str, condition: bool, detail: &str) {
        self.always_checks += 1;
        if !condition {
            self.record_event(
                seed,
                "always_violation",
                json!({ "name": name, "detail": detail }),
            );
            if let Some(writer) = self.telemetry.as_mut() {
                let _ = writer.flush();
            }
        }
        assert!(
            condition,
            "DST ALWAYS VIOLATION [{name}] (reproduce with GENTRAIL_SWARM_SEED={seed}): {detail}"
        );
    }

    /// Liveness/reachability property: must be observed true AT LEAST ONCE
    /// across the simulation campaign.
    pub fn sometimes(&mut self, name: &'static str, condition: bool) {
        let entry = self.sometimes_hits.entry(name).or_insert(0);
        if condition {
            *entry += 1;
        }
    }

    /// Verify every registered `sometimes` property was reached at least once
    /// and flush the pre-observability summary record.
    pub fn finish(mut self) {
        let unreached: Vec<&str> = self
            .sometimes_hits
            .iter()
            .filter(|&(_, hits)| *hits == 0)
            .map(|(&name, _)| name)
            .collect();
        self.record_event(
            0,
            "summary",
            json!({
                "always_checks": self.always_checks,
                "sometimes_hits": self.sometimes_hits,
                "unreached": unreached,
            }),
        );
        if let Some(writer) = self.telemetry.as_mut() {
            let _ = writer.flush();
        }
        assert!(
            unreached.is_empty(),
            "DST SOMETIMES VIOLATION: unreached states across all seeds: {unreached:?}"
        );
    }
}

/// Read the base seed (`GENTRAIL_SWARM_SEED`) and seed count (`GENTRAIL_SWARM_SEEDS`).
pub fn swarm_config(default_seeds: u64) -> (u64, u64) {
    let base_seed = std::env::var("GENTRAIL_SWARM_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5EED_6E47_A110_0001);
    let count = std::env::var("GENTRAIL_SWARM_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default_seeds)
        .max(1);
    (base_seed, count)
}
