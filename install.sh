#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=1556fddcd62ef7d9d5e93e81f5d610d1d8e9861051e71689c7a0d1a52792f8ad ;;
    Darwin-x86_64) target=darwin-x86_64; digest=f241f90c81ad53333f17f1dc33a80f0b72927b594ce03cc0b8541ef48e7856e1 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=cb21a27dbe67515a7b9fc4d9b9c254af41dd72b58f811e4387c7758fb6effe3c ;;
    Linux-x86_64) target=linux-x86_64; digest=99c521b29d101304b51cd0b0fdab74bab29e23c1e7426ee117699d7480375d0d ;;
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
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.4.0/gentrail-$target.tar.gz"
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
