//! Antithesis-style Deterministic Simulation Testing (DST) primitives:
//! - SplitMix64-seeded xorshift64* PRNG for exact single-seed replay
//! - `Frontier<A>` novelty-guided state-space explorer ("panning for gold" +
//!   save-scum checkpoint branching over `BitSet64` feature coverage)
//! - `RewindConfig` time-travel stop/preserve (`GENTRAIL_SWARM_STOP_AT`)
//! - `SimTracker` with `always` (safety), `sometimes` (liveness), and
//!   step-level JSONL pre-observability telemetry (`GENTRAIL_DST_TELEMETRY_PATH`)

use crate::structures::BitSet64;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static TELEMETRY_LOCK: Mutex<()> = Mutex::new(());

/// Deterministic SplitMix64-seeded xorshift64* PRNG so any failing simulation
/// reproduces byte-for-byte with `GENTRAIL_SWARM_SEED=<seed>`.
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

    pub fn gen_range(&mut self, max_exclusive: u64) -> u64 {
        debug_assert!(max_exclusive > 0);
        if max_exclusive == 0 {
            return 0;
        }
        self.next_u64() % max_exclusive
    }

    pub fn gen_usize(&mut self, max_exclusive: usize) -> usize {
        self.gen_range(max_exclusive as u64) as usize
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

/// One saved checkpoint ("nugget of gold") in the multiverse frontier, stored
/// compactly by its seed and deterministic action prefix so any worker can
/// rewind to the exact intermediate state and branch further.
#[derive(Clone, Debug)]
pub struct FrontierEntry<A> {
    pub seed: u64,
    pub actions: Vec<A>,
    pub features: BitSet64,
    pub score: u64,
}

/// Bounded novelty-guided frontier pool for stateful multiverse exploration.
#[derive(Clone, Debug)]
pub struct Frontier<A> {
    entries: Vec<FrontierEntry<A>>,
    capacity: usize,
    seen_features: BitSet64,
    branches_forked: u64,
}

impl<A: Clone> Frontier<A> {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            capacity: capacity.max(1),
            seen_features: BitSet64::EMPTY,
            branches_forked: 0,
        }
    }

    /// Score a reached state using newly discovered feature bits + richness +
    /// depth, updating the bounded frontier if this state is a "nugget of gold".
    /// Returns `(kept_in_frontier, score, newly_discovered_bits)`.
    pub fn consider(
        &mut self,
        seed: u64,
        actions: &[A],
        features: BitSet64,
        depth_bonus: u64,
    ) -> (bool, u64, u32) {
        let novel = features.difference(self.seen_features);
        let novel_count = novel.count();
        self.seen_features = self.seen_features.union(features);

        let score = u64::from(novel_count) * 100 + u64::from(features.count()) * 10 + depth_bonus;
        let should_keep = novel_count > 0
            || self.entries.len() < self.capacity
            || self.entries.iter().any(|e| score > e.score);
        if !should_keep {
            return (false, score, novel_count);
        }

        let entry = FrontierEntry {
            seed,
            actions: actions.to_vec(),
            features,
            score,
        };
        if self.entries.len() < self.capacity {
            self.entries.push(entry);
        } else if let Some((min_idx, _)) = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| (e.score, e.features.count()))
        {
            self.entries[min_idx] = entry;
        }
        (true, score, novel_count)
    }

    /// Select a frontier checkpoint to rewind and branch from, biasing toward
    /// higher-scoring / higher-coverage states.
    pub fn pick_branch(&mut self, rng: &mut Rng) -> Option<FrontierEntry<A>> {
        if self.entries.is_empty() {
            return None;
        }
        let total_weight: u64 = self.entries.iter().map(|e| e.score.max(1)).sum();
        let mut cursor = rng.gen_range(total_weight.max(1));
        for entry in &self.entries {
            let w = entry.score.max(1);
            if cursor < w {
                self.branches_forked += 1;
                return Some(entry.clone());
            }
            cursor -= w;
        }
        self.branches_forked += 1;
        self.entries.last().cloned()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn seen_features(&self) -> BitSet64 {
        self.seen_features
    }

    pub fn branches_forked(&self) -> u64 {
        self.branches_forked
    }
}

/// Time-travel debugging configuration (`GENTRAIL_SWARM_STOP_AT=<step>` and
/// optional `GENTRAIL_SWARM_KEEP_DIR=<dir>`) to preserve the exact filesystem
/// and captured payloads at step `k` for counterfactual investigation.
#[derive(Clone, Debug, Default)]
pub struct RewindConfig {
    pub stop_at_step: Option<usize>,
    pub keep_dir: Option<PathBuf>,
}

impl RewindConfig {
    pub fn from_env() -> Self {
        let stop_at_step = std::env::var("GENTRAIL_SWARM_STOP_AT")
            .ok()
            .and_then(|s| s.parse::<usize>().ok());
        let keep_dir = std::env::var_os("GENTRAIL_SWARM_KEEP_DIR").map(PathBuf::from);
        Self {
            stop_at_step,
            keep_dir,
        }
    }

    pub fn should_stop(&self, step: usize) -> bool {
        self.stop_at_step == Some(step)
    }

    /// Snapshot `source_home` and write `rewind-manifest.json` so the engineer
    /// can inspect SQLite/files or run counterfactual CLI commands safely.
    pub fn preserve_snapshot(
        &self,
        source_home: &Path,
        seed: u64,
        step: usize,
        manifest: Value,
    ) -> io::Result<PathBuf> {
        let dest = self.keep_dir.clone().unwrap_or_else(|| {
            PathBuf::from("target/dst-rewind").join(format!("seed-{seed}-step-{step}"))
        });
        if dest.exists() {
            let _ = fs::remove_dir_all(&dest);
        }
        let home_copy = dest.join("home");
        copy_dir_recursive(source_home, &home_copy)?;
        let manifest_path = dest.join("rewind-manifest.json");
        let pretty = serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_owned());
        fs::write(&manifest_path, pretty)?;
        Ok(dest)
    }
}

/// Recursively copy a directory tree (best-effort on permissions/symlinks so
/// chaos directories snapshot cleanly without aborting).
pub fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_symlink() {
            #[cfg(unix)]
            if let Ok(target) = fs::read_link(&src_path) {
                let _ = std::os::unix::fs::symlink(target, &dst_path);
            }
        } else if file_type.is_dir() {
            let _ = copy_dir_recursive(&src_path, &dst_path);
        } else {
            let _ = fs::copy(&src_path, &dst_path);
        }
    }
    Ok(())
}

/// Tracks `always` (safety) and `sometimes` (liveness) properties across a
/// multi-seed simulation run, optionally streaming structured step-level JSONL
/// telemetry (`GENTRAIL_DST_TELEMETRY_PATH`) for pre-observability queries.
#[derive(Default)]
pub struct SimTracker {
    always_checks: u64,
    steps_recorded: u64,
    commit: String,
    sometimes_hits: BTreeMap<&'static str, u64>,
    telemetry: Option<File>,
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
        let commit = std::env::var("GENTRAIL_DST_COMMIT")
            .or_else(|_| std::env::var("GITHUB_SHA"))
            .unwrap_or_else(|_| "local".to_owned());
        let telemetry = path.and_then(|p| {
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            OpenOptions::new().create(true).append(true).open(p).ok()
        });
        Self {
            always_checks: 0,
            steps_recorded: 0,
            commit,
            sometimes_hits: BTreeMap::new(),
            telemetry,
        }
    }

    fn write_json_line(&mut self, line: &Value) {
        if let Some(file) = self.telemetry.as_mut()
            && let Ok(mut bytes) = serde_json::to_vec(line)
        {
            bytes.push(b'\n');
            let _guard = TELEMETRY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let _ = file.write_all(&bytes);
        }
    }

    /// Emit a structured event into the pre-observability JSONL stream.
    pub fn record_event(&mut self, seed: u64, kind: &str, data: Value) {
        let line = json!({
            "commit": self.commit,
            "seed": seed,
            "kind": kind,
            "data": data,
        });
        self.write_json_line(&line);
    }

    /// Emit one per-step pre-observability trace record so historical queries
    /// can search anomalies, correlate preceding actions, and bisect drifts.
    pub fn record_step(
        &mut self,
        seed: u64,
        step: usize,
        action: &str,
        duration_ms: u64,
        ok: bool,
        detail: Value,
    ) {
        self.steps_recorded += 1;
        let line = json!({
            "commit": self.commit,
            "seed": seed,
            "kind": "step",
            "step": step,
            "action": action,
            "duration_ms": duration_ms,
            "ok": ok,
            "data": detail,
        });
        self.write_json_line(&line);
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
                "steps_recorded": self.steps_recorded,
                "sometimes_hits": self.sometimes_hits,
                "unreached": unreached,
            }),
        );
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
