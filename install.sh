#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=b4ae4d03e1f29a29fb67e11347adc10b5ec3075cafea0b3e40e9ade26e283ca0 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=a97afaae3e9e6000971b3608af1c65c2640f1796ab77bb8ebc4fc1fe5d19628f ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=61a93015833c5eb2620497caf0dc4d465217a01c2d5c9e2d928b5b979f2bfd9e ;;
    Linux-x86_64) target=linux-x86_64; digest=d19b01ffe7483314c19d28e8d24ffe0822413e04290de3dc7c0fb91a7ec4c8aa ;;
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
    "https://github.com/aigentrail/gentrail-local/releases/download/v0.6.0/gentrail-$target.tar.gz"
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
