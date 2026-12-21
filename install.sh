#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=e2cfc88cdfd0d41eb9a4e74788a570b402759279816d170af92c23b36cf566f3 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=295516aad7ed7bb78f42184495e917850f001f885c1edf6862773585e5ec5d44 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=5f362ce34fa641dde6b9a683f80ced8715b0cc7f5286944ac2fbc3a56be9dda0 ;;
    Linux-x86_64) target=linux-x86_64; digest=fd983aa2ecdf1e6114234f801737c52e01363df5f3be08f7ea74786e82ef52de ;;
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
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.8.0/gentrail-$target.tar.gz"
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
