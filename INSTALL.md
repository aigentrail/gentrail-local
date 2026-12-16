# Install Gentrail Local

On macOS or Linux, download the [installer](install.sh), review it and run it:

```sh
curl -fsSL https://raw.githubusercontent.com/aigentrail/gentrail-local/main/install.sh -o install.sh
less install.sh
sh install.sh
~/.local/bin/gentrail
```

The installer selects the Apple Silicon, Intel Mac, Linux ARM64 or Linux x86-64 archive and checks its pinned SHA-256 digest before extraction. It needs `curl`, `tar` and either `sha256sum` or `shasum`. It doesn’t use sudo or change your shell configuration.

If `~/.local/bin/gentrail` already exists, the installer stops. To keep a separate copy, run `GENTRAIL_BIN_DIR="$HOME/.local/gentrail/bin" sh install.sh`. Use the full path printed by the installer if [another CLI](docs/guide.md#which-gentrail-is-running) has the same name.

To update the standalone copy, run `~/.local/bin/gentrail update`. To uninstall it, remove that executable.

## Switch from Homebrew

The old tap stops at v0.4.0. Install the standalone copy first, then check that it runs:

```sh
~/.local/bin/gentrail --version
~/.local/bin/gentrail --help
```

If you installed hooks with Homebrew, remove them with the old executable before uninstalling it. Hooks refer to the executable by its full path. Keep a note of your agents, scopes and modes so you can restore them.

Once you’ve verified the standalone copy, remove the old package and tap:

```sh
brew uninstall aigentrail/tap/gentrail
brew untap aigentrail/tap
```

Reinstall any [hooks](docs/protection.md) with `~/.local/bin/gentrail`, restart the affected agents and run `~/.local/bin/gentrail verify` for protection hooks. Use `type -a gentrail` to check which copy your shell finds.

## Check the publisher

For independent verification, download `SHA256SUMS` and `SHA256SUMS.sigstore.json` from the [release](https://github.com/aigentrail/gentrail-local/releases) named in the installer. Set `tag` to that release tag. With [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) installed, verify that the release workflow signed the checksums:

```sh
tag=$(sed -nE 's|.*releases/download/(v[0-9]+\.[0-9]+\.[0-9]+)/.*|\1|p' install.sh)
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/aigentrail/gentrail-local/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

Compare the line for your archive with the digest in `install.sh` before running it.
