# Contributing

Work from this standalone `gentrail-local` repository. Its Cargo build and tests
do not require a parent repository or another checkout.

For a bug report, include the commit or version, operating system, exact
command, expected behavior, and a minimal synthetic reproduction. For a
substantial behavior change, discuss the scope in an issue first. Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Rust style

Follow the
[Google Rust Style Guide](https://google.github.io/styleguide/rustguide.html).
Use the pinned stable rustfmt with the repository’s Rust 2024 settings and
100-column default. Review naming, module boundaries, and error handling
separately. Formatters cannot check those decisions.

Run `nix develop . -c cargo fmt --all` to format Rust, then
`nix develop . -c check` to verify the changes. CI checks formatting and treats
Clippy warnings as errors on both Linux and macOS. Linux also checks Nix
formatting and runs the ast-grep rules and their fixtures.

## Markdown style

Wrap prose at 80 columns. Run `nix develop . -c mdformat --wrap 80 --number`
with the paths you changed. CI checks the same formatting without rewriting
files.

## Verification

Retire example-based unit tests as their guarantees move into types, checked
constructors and assertions at the point where a value is produced. Validate
external input in release builds. Never put side effects in assertions.

Use Hegel for general laws and generated sequences, snapshots for observable
output, and integration checks for filesystem, process, network and CLI
boundaries. Keep a regression case when those checks cannot express the failure.
Before removing a test, identify which guarantee replaces it.

In `src/` and `crates/`, use `#[hegel::test]` for properties. A plain `#[test]`
must call an Insta snapshot macro or explain its contract immediately above the
attribute:

- `// Integration:` Name the boundary and the observable outcome.
- `// Exhaustive:` Identify the finite set of cases the check covers.
- `// Regression:` Explain the specific failure a general check would miss.

The ast-grep rules in `.ast-grep/` check the annotation, not the strength of the
guarantee. Review the reason along with the code. CLI integration tests in
`tests/` are outside this rule. Rule finding ceilings are ratcheted downward in
`.ast-grep/sloppy-ceiling.tsv` by `tools/slop` (`nix develop . -c check-policy`,
and `cargo run --locked -p gentrail-policy-ratchet --bin slop -- update` after a
reviewed debt reduction or rule addition).

Clippy rejects `unwrap()` and `expect()` by default. Handle operational failures
explicitly. For a static invariant, use a narrow
`#[expect(clippy::expect_used, reason = "...")]`. Don't disable these lints for
production modules.

## Development and releases

Open pull requests against `main` in this repository. Gentrail Local source,
packaging, and releases live here. No monorepo checkout is required.

Wait for [CI](.github/workflows/ci.yml) to pass on the target `main` commit
before tagging a release. From a clean checkout of this repository:

```sh
git switch main
git pull --ff-only
version=$(cargo metadata --no-deps --format-version 1 |
  jq -r '.packages[] | select(.name == "gentrail-local") | .version')
git tag "v$version"
git push origin "refs/tags/v$version"
```

A matching `v*` tag triggers [Release](.github/workflows/release.yml), which
builds and smoke-tests the release archives across Linux, macOS, and Windows,
signs the checksums, publishes the GitHub release, and pins
[install.sh](install.sh).
[Nightly release](.github/workflows/nightly-release.yml) publishes the `nightly`
channel after `ci` passes on `main`. It takes the newest commit that passed, and
does nothing when that commit is published already.

## Development checks

Install Rust 1.99.1, Cargo, rustfmt, Clippy, and a native C compiler. On Nix:

```sh
nix develop . -c check
nix build .
```

The Nix dev shell also provides Bazel 9 wired to `hermetic-llvm` and `rules_rs`
for fast incremental `-O3` builds, Clippy checks, tests, and zero-sysroot
release cross-compilation across Linux, macOS, and Windows:

```sh
nix develop . -c bazel test //...
nix develop . -c bazel build --config=clippy //...
nix develop . -c bazel build --config=opt //:gentrail
nix develop . -c bazel build --config=opt-ir-thinlto //:gentrail
nix develop . -c bazel build --config=release-linux-x86_64 //:gentrail
nix develop . -c bazel build --config=release-linux-arm64 //:gentrail
nix develop . -c bazel build --config=release-darwin-arm64 //:gentrail
nix develop . -c bazel build --config=release-darwin-x86_64 //:gentrail
nix develop . -c bazel build --config=release-windows-x86_64 //:gentrail
```

On x86-64 Linux with KVM, run the packaged TUI in a NixOS VM:

```sh
nix build --no-link -L .#checks.x86_64-linux.tui
```

The test runs as a regular user with synthetic Claude Code sessions. It checks
consent, scans the fixtures, resizes the terminal and opens the evidence view.

Without Nix, run these Cargo checks from the repository root:

```sh
cargo fmt --all --check
GENTRAIL_CREDSTORE=file cargo test --workspace --locked -j 8
cargo clippy --workspace --locked --all-targets -j 8 -- -D warnings
cargo build --release --locked -j 8
./target/release/gentrail --help
```

Pull requests and pushes to `main` run [CI](.github/workflows/ci.yml) across
Linux (Bazel 9 + `hermetic-llvm`), macOS, and Windows.

`nix build .` uses Crane to build dependencies separately, so editing Rust
sources doesn’t rebuild dependencies. The package runs tests, formatting and
Clippy before installation. Build tools may download dependencies. Use
`--offline` only when the required dependencies are cached.

## Cross-compile release binaries on Linux

Bazel cross-compiles all five release targets from Linux without an Xcode SDK,
MinGW sysroot, or musl host toolchain via `hermetic-llvm` and `rules_rs`:

```sh
nix develop . -c bazel build --config=release-darwin-arm64 //:gentrail
nix develop . -c bazel build --config=release-darwin-x86_64 //:gentrail
nix develop . -c bazel build --config=release-windows-x86_64 //:gentrail
```

Check Mach-O deployment targets against the native release minimums (macOS 11.0
for Apple Silicon and 10.12 for Intel) with
`llvm-objdump --macho --private-headers bazel-bin/gentrail`. These headers don't
prove runtime compatibility. The release workflow smoke-tests candidate binaries
on native Linux, macOS, and Windows runners before publishing.

## Change and test expectations

- Keep patches focused. Describe the behavior changed, why it matters, and the
  checks you ran, including any platform limitations.
- Use synthetic sessions and temporary homes for tests. Never commit real
  transcripts, credentials, agent settings, or personal data. Do not exercise
  scans or hook installs against your real home just to verify a patch.
- Cover the affected behavior using existing tests in `tests/` or the module
  tests in `src/` and `crates/`. Preserve coverage disclosures, bounded input
  handling, fail-open hook behavior, and explicit consent for networking.
- Review snapshot changes as observable output changes. Do not accept
  regenerated output without checking its meaning. Review conformance inputs and
  expected results independently rather than deriving expected values from the
  implementation under test.
- Update user documentation for changed flags, privacy behavior, or detection
  limits. Do not add telemetry, automatic network calls, or broader security
  guarantees implicitly.
- Stage only intended files. This repository uses a default-deny ignore policy,
  so a new source or documentation path may need maintainer allowlisting. Do not
  broadly disable ignore rules to include generated artifacts.

Submit a pull request with a concise summary and verification results. Keep
build outputs and local logs out of the patch. Contributions are to an ELv2
source-available project, not an OSI-licensed open-source project. See the
[license terms](LICENSE).
