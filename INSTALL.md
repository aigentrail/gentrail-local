# Install Gentrail Local without Homebrew

This command installs [v0.1.0](https://github.com/aigentrail/gentrail-local/releases/tag/v0.1.0) into `~/.local/bin`. It selects the archive for your machine and checks the pinned SHA-256 digest before extraction. It won’t overwrite an existing executable. You need `curl`, `tar`, and either `sha256sum` or `shasum`.

```sh
(
  set -eu
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=1908ba346d638e2b67e0784b1a759fee85cdc83465ca5f2da27a078fd998ebb4 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=b44ce902b56bf0e6debdba9ef341f3ba4ac29b0cb6c46838249ff787e047747d ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=3f0f50dd73894e3eda6a1a8a0c154c648de37cc0634b53d6c0ee1460db7658a4 ;;
    Linux-x86_64) target=linux-x86_64; digest=364d3fcdd6ec96bdfd2ecde458a9b38ee9baa4c3e4ff5d1fb717b38ed002908f ;;
    *) echo 'Unsupported operating system or architecture' >&2; exit 1 ;;
  esac
  dir="$HOME/.local/bin"
  mkdir -p "$dir"
  tmp=$(mktemp -d "$dir/.gentrail.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -fLsS --proto '=https' --proto-redir '=https' -o archive.tar.gz \
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.1.0/gentrail-$target.tar.gz"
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
  --certificate-identity 'https://github.com/aigentrail/gentrail-local/.github/workflows/release.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

Compare the line for your archive with the digest in the install command before running it.
