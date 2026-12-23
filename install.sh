#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  channel="${GENTRAIL_CHANNEL:-stable}"
  for arg in "$@"; do
    case "$arg" in
      --nightly) channel=nightly ;;
      --stable)  channel=stable ;;
      *) echo "Unknown option: $arg (expected --nightly or --stable)" >&2; exit 1 ;;
    esac
  done
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=1a40a286573d2cd61d69f8514510a3966dc0dc1d07b41c7d573c51d2f4f019e9 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=10e46b5b5accd5031fde2dd250781bdcf981afd4365c3eb42bebc96eb0a14bd4 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=ad3c884c138d3a82b3982672f402800e9accfe33b08eb18c853aef55932ecd27 ;;
    Linux-x86_64) target=linux-x86_64; digest=ae96d7cf846eb4d1cfb3eb923ff8a91074a6387b4e4f3411bdda9867bacf3ea7 ;;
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
  if [ "$channel" = nightly ]; then
    curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o archive.tar.gz \
      "https://github.com/aigentrail/gentrail-local/releases/download/nightly/gentrail-$target.tar.gz"
    curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o SHA256SUMS \
      "https://github.com/aigentrail/gentrail-local/releases/download/nightly/SHA256SUMS"
    digest=$(awk -v f="gentrail-$target.tar.gz" '$2 == f { print $1; exit }' SHA256SUMS)
    if [ -z "$digest" ]; then
      echo "Could not find checksum for gentrail-$target.tar.gz in nightly SHA256SUMS" >&2
      exit 1
    fi
  else
    curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o archive.tar.gz \
      "https://github.com/aigentrail/gentrail-local/releases/download/v0.8.5/gentrail-$target.tar.gz"
  fi
  if command -v sha256sum >/dev/null; then
    printf '%s  archive.tar.gz\n' "$digest" | sha256sum -c -
  else
    printf '%s  archive.tar.gz\n' "$digest" | shasum -a 256 -c -
  fi
  tar -xzf archive.tar.gz gentrail
  chmod 755 gentrail
  if [ "$existing" = true ]; then
    if cmp -s gentrail "$dir/gentrail"; then
      printf 'Gentrail Local (%s) is already up to date. Run: "%s/gentrail"\n' "$channel" "$dir"
      exit 0
    fi
    if [ "$channel" = nightly ]; then
      mv -f gentrail "$dir/gentrail"
      "$dir/gentrail" --version
      printf 'Updated Gentrail Local (nightly). Run: "%s/gentrail"\n' "$dir"
      exit 0
    fi
    echo "Existing binary differs. Nothing replaced. If you trust this Local installation, use its update command. Otherwise set GENTRAIL_BIN_DIR to another directory." >&2
    exit 1
  fi
  ./gentrail --version
  ln gentrail "$dir/"
  ln -s gentrail "$dir/gentrail-local"
  printf 'Installed Gentrail Local (%s). Run: "%s/gentrail"\n' "$channel" "$dir"
)
