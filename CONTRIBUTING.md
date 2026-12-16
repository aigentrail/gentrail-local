# Contributing

Work from this standalone `gentrail-local` repository. Its Cargo build and tests do not require a parent repository or another checkout.

For a bug report, include the commit or version, operating system, exact command, expected behavior, and a minimal synthetic reproduction. For a substantial behavior change, discuss the scope in an issue first. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Development and releases

Open pull requests here against `main`. Maintainers integrate changes to `src/`, `tests/`, `Cargo.toml`, `Cargo.lock` and `README.md` in the upstream monorepo and review the resulting public changes here. Contributors do not need access to the monorepo. This repository owns its standalone workflows, packaging, demo and releases.

After Linux and macOS CI pass on public `main`, a maintainer can tag that commit manually. From a clean checkout of this repository:

```sh
git switch main
git pull --ff-only
version=$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')
git tag "v$version"
git push origin "refs/tags/v$version"
```

Only a matching release tag starts the four-platform release. The workflow signs and publishes the archives, then updates the Homebrew tap and the checksums in [install.sh](install.sh). If distribution fails, rerun the failed job without moving the tag.

## Development checks

Install Rust 1.99.1, Cargo, rustfmt, Clippy, and a native C compiler. On Nix:

```sh
nix develop . -c check
nix build .
```

Without Nix, run these Cargo checks from the repository root:

```sh
cargo fmt --all -- --check
cargo test --locked -j 8
cargo clippy --locked --all-targets -j 8 -- -D warnings
cargo build --release --locked -j 8
./target/release/gentrail --help
```

Apply formatting with `cargo fmt --all` before rerunning the checks. CI runs formatting, Clippy and locked tests on Linux and macOS. The smoke checks use the CLI built by the integration tests. Only successful pushes to `main` save Cargo dependency caches. Pull requests can reuse them, but release builds start clean.

`nix build .` uses Crane to build dependencies separately, so editing Rust sources doesn’t rebuild dependencies. The package runs tests, formatting and Clippy before installation. Build tools may download dependencies. Use `--offline` only when the required dependencies are cached.

## Change and test expectations

- Keep patches focused. Describe the behavior changed, why it matters, and the checks you ran, including any platform limitations.
- Use synthetic sessions and temporary homes for tests. Never commit real transcripts, credentials, agent settings, or personal data. Do not exercise scans or hook installs against your real home just to verify a patch.
- Cover the affected behavior using existing tests in `tests/` or the module tests in `src/`. Preserve coverage disclosures, bounded input handling, fail-open hook behavior, and explicit consent for networking.
- Review snapshot changes as observable output changes. Do not accept regenerated output without checking its meaning. Review conformance inputs and expected results independently rather than deriving expected values from the implementation under test.
- Update user documentation for changed flags, privacy behavior, or detection limits. Do not add telemetry, automatic network calls, or broader security guarantees implicitly.
- Stage only intended files. This repository uses a default-deny ignore policy, so a new source or documentation path may need maintainer allowlisting. Do not broadly disable ignore rules to include generated artifacts.

Submit a pull request with a concise summary and verification results. Keep build outputs and local logs out of the patch. Contributions are to an ELv2 source-available project, not an OSI-licensed open-source project. See the [license terms](LICENSE).
