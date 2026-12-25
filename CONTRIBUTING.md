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

In `src/`, use `#[hegel::test]` for properties. A plain `#[test]` must call an
Insta snapshot macro or explain its contract immediately above the attribute:

- `// Integration:` Name the boundary and the observable outcome.
- `// Exhaustive:` Identify the finite set of cases the check covers.
- `// Regression:` Explain the specific failure a general check would miss.

The ast-grep rule checks the annotation, not the strength of the guarantee.
Review the reason along with the code. CLI integration tests in `tests/` are
outside this rule.

Clippy rejects `unwrap()` and `expect()` by default. Handle operational failures
explicitly. For a static invariant, use a narrow
`#[expect(clippy::expect_used, reason = "...")]`. Don't disable these lints for
production modules.

## Development and releases

Open pull requests against `main` in this repository. Gentrail Local source,
packaging, and releases live here. No monorepo checkout is required.

Wait for both `ci` and [Release candidate](.github/workflows/candidate.yml) to
pass on the same public `main` commit. Check that the candidate run uploaded
four tested archives before tagging that commit. From a clean checkout of this
repository:

```sh
git switch main
git pull --ff-only
version=$(cargo metadata --no-deps --format-version 1 |
  jq -r '.packages[0].version')
git tag "v$version"
git push origin "refs/tags/v$version"
```

A matching tag promotes the tested archives by artifact ID without rebuilding
them. The release workflow signs the checksums, publishes the archives and
updates [install.sh](install.sh). Candidates expire after 14 days. If a
candidate expires, rerun all jobs on its original main push before tagging. If
distribution fails, rerun the failed job without moving the tag.

### Registry packages

Run [Registry packages](.github/workflows/packages.yml) from `main` in
**preview** mode after the installer pins the latest release. It verifies the
signed checksums before extracting the four native executables. One npm tarball
includes all targets. Each Python wheel contains one target. No install script
fetches additional binaries.

Check the workflow artifacts before publishing. For the first release, configure
[PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/) for the
pending project `gentrail-local` and
[npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) for the
same name. If npm needs an initial publication before trust can be configured,
publish the reviewed preview tarball from the authorized maintainer account. Use
repository `aigentrail/gentrail-local`, workflow `packages.yml` and the matching
GitHub environment (`pypi` or `npm`). Restrict each environment to `main` with
required approval.

Dispatch with `npm`, `pypi` or `both` to publish only missing versions. After
publication, verify `npx gentrail-local --version` and
`uvx gentrail-local --version` against the release. For persistent installs,
test `npm install -g gentrail-local`, `uv tool install gentrail-local` or
`pip install gentrail-local` in separate environments. Both command names must
resolve to the same version.

## Development checks

Install Rust 1.99.1, Cargo, rustfmt, Clippy, and a native C compiler. On Nix:

```sh
nix develop . -c check
nix build .
```

The Nix dev shell also provides Bazel 9 wired to `hermetic-llvm` and `rules_rs`
for fast incremental `-O3` builds, Clippy checks, tests, and zero-sysroot static
Linux musl releases:

```sh
nix develop . -c bazel test //...
nix develop . -c bazel build --config=clippy //...
nix develop . -c bazel build --config=opt //:gentrail
nix develop . -c bazel build --config=opt-thinlto //:gentrail
nix develop . -c bazel build --config=release-linux-x86_64 //:gentrail
nix develop . -c bazel build --config=release-linux-arm64 //:gentrail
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
GENTRAIL_CREDSTORE=file cargo test --locked -j 8
cargo clippy --locked --all-targets -j 8 -- -D warnings
cargo build --release --locked -j 8
./target/release/gentrail --help
```

Pull requests run the full checks once per platform. Linux uses the Crane
package for smoke, VM and upgrade checks. macOS uses the CLI built by Cargo’s
integration tests.

On `main`, CI compares GitHub’s recorded PR checkouts with the merged Git tree.
Both jobs must have passed on the same merge of the previous main commit and the
PR head. Direct pushes, forks, changes to the CI workflow, missing evidence and
mismatches run full CI instead. Run the `ci` workflow manually on `main` to
force full checks and refresh dependency caches. PRs can read these caches but
never publish them.

When the Cargo version differs from the installer pin, a push to `main` builds
all four archives on Linux in parallel with CI. Linux runners check static
linking. Each Mac runs the matching Linux-built archive. All four platforms test
the packaged CLI in a temporary home. They check consent before importing a
synthetic session, scan counts, redaction, pi hook installation and removal, and
history migration from the installer-pinned release. PRs that change the release
workflows or flake exercise the same builds, but their artifacts cannot be
promoted.

`nix build .` uses Crane to build dependencies separately, so editing Rust
sources doesn’t rebuild dependencies. The package runs tests, formatting and
Clippy before installation. Build tools may download dependencies. Use
`--offline` only when the required dependencies are cached.

The Linux Nix job caches the store in GitHub Actions by default. To share
binaries with Nix users, configure a public Cachix cache, set the repository
variable `CACHIX_CACHE_NAME` and add a cache-scoped write token as
`CACHIX_AUTH_TOKEN`. After successful push CI on `main`, a separate workflow
builds that commit and uploads the package and Crane dependencies without
blocking the release. Pull requests only read the cache. Users can opt in with
`cachix use CACHE_NAME` after verifying the cache and its signing key.

## Build macOS binaries on Linux

From the repository root, use the separate Zig shell. It pins Zig and
cargo-zigbuild through Nix. Rustup downloads the matching upstream compiler and
target libraries. No Xcode SDK is required.

```sh
nix develop .#darwin
rustup toolchain install 1.99.1 --profile minimal --no-self-update \
  --target aarch64-apple-darwin,x86_64-apple-darwin
cargo zigbuild --release --locked --bin gentrail \
  --target aarch64-apple-darwin --target x86_64-apple-darwin
objdump --macho --private-headers \
  target/zig-darwin/*-apple-darwin/release/gentrail
```

Rust may warn that it cannot find `xcrun`. Zig supplies the system library
stubs. Check the Mach-O deployment targets against the native builds: macOS 11.0
for Apple Silicon and 10.12 for Intel. These headers don't prove runtime
compatibility. The candidate workflow checks both binaries on native Mac runners
before uploading the tested archives.

## Change and test expectations

- Keep patches focused. Describe the behavior changed, why it matters, and the
  checks you ran, including any platform limitations.
- Use synthetic sessions and temporary homes for tests. Never commit real
  transcripts, credentials, agent settings, or personal data. Do not exercise
  scans or hook installs against your real home just to verify a patch.
- Cover the affected behavior using existing tests in `tests/` or the module
  tests in `src/`. Preserve coverage disclosures, bounded input handling,
  fail-open hook behavior, and explicit consent for networking.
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
