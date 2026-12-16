# Install Gentrail Local without Homebrew

This command installs [v0.4.0](https://github.com/aigentrail/gentrail-local/releases/tag/v0.4.0) into `~/.local/bin`. It selects the archive for your machine and checks the pinned SHA-256 digest before extraction. It won’t overwrite an existing executable. You need `curl`, `tar`, and either `sha256sum` or `shasum`.

```sh
(
  set -eu
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=1556fddcd62ef7d9d5e93e81f5d610d1d8e9861051e71689c7a0d1a52792f8ad ;;
    Darwin-x86_64) target=darwin-x86_64; digest=f241f90c81ad53333f17f1dc33a80f0b72927b594ce03cc0b8541ef48e7856e1 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=cb21a27dbe67515a7b9fc4d9b9c254af41dd72b58f811e4387c7758fb6effe3c ;;
    Linux-x86_64) target=linux-x86_64; digest=99c521b29d101304b51cd0b0fdab74bab29e23c1e7426ee117699d7480375d0d ;;
    *) echo 'Unsupported operating system or architecture' >&2; exit 1 ;;
  esac
  dir="$HOME/.local/bin"
  mkdir -p "$dir"
  tmp=$(mktemp -d "$dir/.gentrail.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -fLsS --proto '=https' --proto-redir '=https' -o archive.tar.gz \
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.4.0/gentrail-$target.tar.gz"
  if command -v sha256sum >/dev/null; then
    printf '%s  archive.tar.gz\n' "$digest" | sha256sum -c -
  else
    printf '%s  archive.tar.gz\n' "$digest" | shasum -a 256 -c -
  fi
  tar -xzf archive.tar.gz gentrail
  test ! -d "$dir/gentrail"
  ln gentrail "$dir/gentrail"
  "$dir/gentrail" --version
)
```

Run `~/.local/bin/gentrail`. If `~/.local/bin` is on your `PATH`, you can just run `gentrail`. To uninstall this copy, remove `~/.local/bin/gentrail`.

## Check the publisher

For independent verification, download `SHA256SUMS` and `SHA256SUMS.sigstore.json` from the release. With [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) installed, verify that the release workflow signed the checksums:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity 'https://github.com/aigentrail/gentrail-local/.github/workflows/release.yml@refs/tags/v0.4.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

Compare the line for your archive with the digest in the install command before running it.
