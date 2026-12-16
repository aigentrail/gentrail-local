#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=0af3a28fcd470a960d3e5b82748203b5183f50a39f4d99b7748b04f47f746177 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=5e96b4a41b9318653a3362e243a7be9bc18c3a3a65e0a44c52b1512cc3ba2817 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=b3e2e2a5e512c2b248b063be52daa0c574f40475b72eaf92e8055236079dc087 ;;
    Linux-x86_64) target=linux-x86_64; digest=a58696c86ecefd9cec40a952c98f983ade398336208cbf568bda078a0d562bb9 ;;
    *) echo 'Unsupported operating system or architecture' >&2; exit 1 ;;
  esac
  dir="${GENTRAIL_BIN_DIR:-$HOME/.local/bin}"
  case "$dir" in
    /*) ;;
    *) echo 'GENTRAIL_BIN_DIR must be an absolute path.' >&2; exit 1 ;;
  esac
  for name in gentrail gentrail-local; do
    if [ -e "$dir/$name" ] || [ -L "$dir/$name" ]; then
      echo "Refusing to replace $dir/$name. Set GENTRAIL_BIN_DIR to another directory." >&2
      exit 1
    fi
  done
  mkdir -p "$dir"
  tmp=$(mktemp -d "$dir/.gentrail.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o archive.tar.gz \
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.5.0/gentrail-$target.tar.gz"
  if command -v sha256sum >/dev/null; then
    printf '%s  archive.tar.gz\n' "$digest" | sha256sum -c -
  else
    printf '%s  archive.tar.gz\n' "$digest" | shasum -a 256 -c -
  fi
  tar -xzf archive.tar.gz gentrail
  chmod 755 gentrail
  ./gentrail --version
  ln gentrail "$dir/"
  ln -s gentrail "$dir/gentrail-local"
  printf 'Installed Gentrail Local. Run: "%s/gentrail"\n' "$dir"
)
