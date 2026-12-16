# Install Gentrail Local without Homebrew

This command installs [v0.2.0](https://github.com/aigentrail/gentrail-local/releases/tag/v0.2.0) into `~/.local/bin`. It selects the archive for your machine and checks the pinned SHA-256 digest before extraction. It won’t overwrite an existing executable. You need `curl`, `tar`, and either `sha256sum` or `shasum`.

```sh
(
  set -eu
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=3a714fbbcf35250339b5b1692524e74f97af923eee024592b7ccb1153bac53f9 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=2baecf4d05164c8eba5db239862de69243c51df01786a60a43fab4dbc0a826e5 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=661e09f648af99809e648dc4aa00cb6db003f8b89fb6565208572601a2629556 ;;
    Linux-x86_64) target=linux-x86_64; digest=820a450d002a530e7f378cf5d98dcd29bf61b655943ee759ccfa474db2259052 ;;
    *) echo 'Unsupported operating system or architecture' >&2; exit 1 ;;
  esac
  dir="$HOME/.local/bin"
  mkdir -p "$dir"
  tmp=$(mktemp -d "$dir/.gentrail.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -fLsS --proto '=https' --proto-redir '=https' -o archive.tar.gz \
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.2.0/gentrail-$target.tar.gz"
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
  --certificate-identity 'https://github.com/aigentrail/gentrail-local/.github/workflows/release.yml@refs/tags/v0.2.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

Compare the line for your archive with the digest in the install command before running it.
