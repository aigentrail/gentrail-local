#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=d656a445815556138b1bf20967361f2e51ba0f714a3daadfdb098608b3ea662a ;;
    Darwin-x86_64) target=darwin-x86_64; digest=0ef0368ba7c748f5734b3d6caa0704ee124b58b03d30a6eb1a39e79e4431f6fc ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=e0c4bc1d47d982affc7f6f3a40b718894ef21b0d8f4ff0fd46e7715355e8ddc5 ;;
    Linux-x86_64) target=linux-x86_64; digest=0f4fb73856721df3661324d9fba1d42f14db60ad2e5baae6c58c8ad1d0a2cc73 ;;
    *) echo 'Unsupported operating system or architecture' >&2; exit 1 ;;
  esac
  dir="${GENTRAIL_BIN_DIR:-$HOME/.local/bin}"
  case "$dir" in
    /*) ;;
    *) echo 'GENTRAIL_BIN_DIR must be an absolute path.' >&2; exit 1 ;;
  esac
  # Only compare regular files. Never invoke a binary found at the destination.
  existing=false
  if [ -f "$dir/gentrail" ] && [ ! -L "$dir/gentrail" ] && [ -x "$dir/gentrail" ] &&
     [ -L "$dir/gentrail-local" ] && [ "$(readlink "$dir/gentrail-local")" = gentrail ]; then
    existing=true
  elif [ -e "$dir/gentrail" ] || [ -L "$dir/gentrail" ] ||
       [ -e "$dir/gentrail-local" ] || [ -L "$dir/gentrail-local" ]; then
    echo "Refusing to replace existing files in $dir. Set GENTRAIL_BIN_DIR to another directory." >&2
    exit 1
  fi
  mkdir -p "$dir"
  tmp=$(mktemp -d "$dir/.gentrail.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o archive.tar.gz \
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.8.2/gentrail-$target.tar.gz"
  if command -v sha256sum >/dev/null; then
    printf '%s  archive.tar.gz\n' "$digest" | sha256sum -c -
  else
    printf '%s  archive.tar.gz\n' "$digest" | shasum -a 256 -c -
  fi
  tar -xzf archive.tar.gz gentrail
  chmod 755 gentrail
  if [ "$existing" = true ]; then
    if cmp -s gentrail "$dir/gentrail"; then
      printf 'Gentrail Local is already installed. Run: "%s/gentrail"\n' "$dir"
      exit 0
    fi
    echo "Existing binary differs. Nothing replaced. If you trust this Local installation, use its update command. Otherwise set GENTRAIL_BIN_DIR to another directory." >&2
    exit 1
  fi
  ./gentrail --version
  ln gentrail "$dir/"
  ln -s gentrail "$dir/gentrail-local"
  printf 'Installed Gentrail Local. Run: "%s/gentrail"\n' "$dir"
)
