//! Antithesis-style Deterministic Simulation Testing (DST) primitives:
//! seeded PRNG, `always` (safety) assertions, and `sometimes` (liveness /
//! reachability) assertions with exact seed reproduction on failure.

use std::collections::BTreeMap;

/// Deterministic xorshift64* PRNG so any failing simulation reproduces
/// byte-for-byte with `GENTRAIL_SWARM_SEED=<seed>`.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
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
/// multi-seed simulation run.
#[derive(Default)]
pub struct SimTracker {
    sometimes_hits: BTreeMap<&'static str, u64>,
}

impl SimTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Safety property: must hold on EVERY evaluation of EVERY seed.
    pub fn always(&self, seed: u64, name: &'static str, condition: bool, detail: &str) {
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

    /// Verify every registered `sometimes` property was reached at least once.
    pub fn finish(self) {
        let unreached: Vec<&str> = self
            .sometimes_hits
            .iter()
            .filter(|&(_, hits)| *hits == 0)
            .map(|(&name, _)| name)
            .collect();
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
