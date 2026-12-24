# Install Gentrail Local

On macOS or Linux, download the [installer](install.sh), review it and run it:

```sh
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh -o install.sh
less install.sh
sh install.sh
~/.local/bin/gentrail
```

The installer selects the Apple Silicon, Intel Mac, Linux ARM64 or Linux x86-64
archive and checks its pinned SHA-256 digest before extraction. It needs `curl`,
`tar` and either `sha256sum` or `shasum`. It doesn’t use sudo or change your
shell configuration.

For a reproducible roll-out, obtain the reviewed installer at its full commit ID
and the SHA-256 of the release's `SHA256SUMS` from your deployment record. Run
`sh install.sh --version "$TAG" --checksums-sha256 "$CHECKSUMS_SHA256"`. This
checks the manifest before using its platform-specific archive digest. Using
`--version` alone downloads both files from the release.

On a repeat install, the installer compares the executable with a fresh verified
download and checks the alias. An exact match prints the launch path. Any other
existing file or link stops the install without being run or replaced. To keep a
separate copy, run `GENTRAIL_BIN_DIR="$HOME/.local/gentrail/bin" sh install.sh`.
Use the full path printed by the installer if
[another CLI](docs/guide.md#which-gentrail-is-running) has the same name.

To update the standalone copy, run `~/.local/bin/gentrail update`, then
`~/.local/bin/gentrail doctor` to check that your agent hooks are current. To
uninstall it, remove the executable and its `gentrail-local` symlink.

If an upgrade changes the executable path,
[check and repair protection hooks](docs/protection.md#after-an-upgrade) before
using the affected agents.

## Package managers

The npm and PyPI package name is `gentrail-local`. **These packages are not
published yet.** Use the installer above until the
[release notes](https://github.com/aigentrail/gentrail-local/releases) announce
registry availability. The `gentrail` package on PyPI is a separate SDK.

Both package formats provide `gentrail` and `gentrail-local`. Use a permanent
installation for hooks because agents store the executable path. Temporary
environments created by npx and uvx may be removed. Update registry installs
with the same package manager, not `gentrail update`.

## Switch from Homebrew

The old tap stops at v0.4.0. Install the standalone copy first, then check that
it runs:

```sh
~/.local/bin/gentrail --version
~/.local/bin/gentrail --help
```

If you installed hooks with Homebrew, remove them with the old executable before
uninstalling it. Hooks refer to the executable by its full path. Keep a note of
your agents, scopes and modes so you can restore them.

Once you’ve verified the standalone copy, remove the old package and tap:

```sh
brew uninstall aigentrail/tap/gentrail
brew untap aigentrail/tap
```

Reinstall any [hooks](docs/protection.md) with `~/.local/bin/gentrail`, restart
the affected agents and run `~/.local/bin/gentrail verify` for protection hooks.
Use `type -a gentrail` to check which copy your shell finds.

## Check the publisher

For independent verification, download `SHA256SUMS` and
`SHA256SUMS.sigstore.json` from the
[release](https://github.com/aigentrail/gentrail-local/releases) named in the
installer. Set `tag` to that release tag. With
[Cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
installed, verify that the release workflow signed the checksums:

```sh
tag=$(sed -nE 's|.*releases/download/(v[0-9]+\.[0-9]+\.[0-9]+)/.*|\1|p' install.sh)
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/aigentrail/gentrail-local/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

Compare the line for your archive with the digest in `install.sh` before running
it.
