#!/usr/bin/env bash
set -euo pipefail

# Unified local pre-push gate mirroring .github/workflows/ci.yml.
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
bash tools/smoke-onboarding.sh target/debug/gentrail
