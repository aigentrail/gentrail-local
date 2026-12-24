#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  channel="${GENTRAIL_CHANNEL:-stable}"
  version=""
  manifest_digest=""
  force=false
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --nightly) channel=nightly ;;
      --stable)  channel=stable ;;
      --force)   force=true ;;
      --version)
        shift
        if [ "$#" -eq 0 ]; then
          echo "--version requires a release tag (e.g. vX.Y.Z)" >&2
          exit 1
        fi
        channel=version
        version="$1"
        ;;
      --checksums-sha256)
        shift
        if [ "$#" -eq 0 ] || ! printf '%s' "$1" | LC_ALL=C grep -Eq '^[a-f0-9]{64}$' || [ "${#1}" -ne 64 ]; then
          echo "--checksums-sha256 requires a 64-character lowercase SHA-256 digest." >&2
          exit 1
        fi
        manifest_digest="$1"
        ;;
      *) echo "Unknown option: $1 (expected --nightly, --stable, --force, --version TAG or --checksums-sha256 HEX)" >&2; exit 1 ;;
    esac
    shift
  done
  if [ -n "$manifest_digest" ] && [ "$channel" != version ]; then
    echo "--checksums-sha256 requires --version TAG." >&2
    exit 1
  fi
  if [ "$channel" = version ]; then
    case "$version" in
      ""|*[!0-9a-zA-Z._-]*|.*)
        echo "Invalid release tag." >&2
        exit 1 ;;
    esac
  fi
  verify_digest() {
    if command -v sha256sum >/dev/null; then
      printf '%s  %s\n' "$1" "$2" | sha256sum -c -
    else
      printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c -
    fi
  }
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)  target=darwin-arm64;  digest=a3075bec364075d7747e17ca8977b918ce3ea3a854700c843cf6d8c5c9dc2431 ;;
    Darwin-x86_64) target=darwin-x86_64; digest=d001227b430cbfeae216c79f820c9df2a8bd47b0d8949a362b2a8abe42f2408a ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=4f78741d99adb67b3d36ac5496f6918e3193f531b3784e66fcf12e81308aafcf ;;
    Linux-x86_64) target=linux-x86_64; digest=9f018cbf572ecddae1a671567f67ab885f79197900fe9241a8ad7beb1d902e23 ;;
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
    if [ "$force" != true ] || [ -d "$dir/gentrail" ] || [ -d "$dir/gentrail-local" ]; then
      echo "Refusing to replace existing files in $dir. Re-run with --force or set GENTRAIL_BIN_DIR." >&2
      exit 1
    fi
  fi
  mkdir -p "$dir"
  tmp=$(mktemp -d "$dir/.gentrail.XXXXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  if [ "$channel" = nightly ] || [ "$channel" = version ]; then
    release_tag="$channel"
    if [ "$channel" = version ]; then
      release_tag="$version"
    fi
    curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o archive.tar.gz \
      "https://github.com/aigentrail/gentrail-local/releases/download/$release_tag/gentrail-$target.tar.gz"
    curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o SHA256SUMS \
      "https://github.com/aigentrail/gentrail-local/releases/download/$release_tag/SHA256SUMS"
    if [ -n "$manifest_digest" ]; then
      verify_digest "$manifest_digest" SHA256SUMS
    fi
    digest=$(awk -v f="gentrail-$target.tar.gz" '$2 == f { print $1 }' SHA256SUMS)
    if [ "${#digest}" -ne 64 ] || ! printf '%s' "$digest" | LC_ALL=C grep -Eq '^[a-f0-9]{64}$'; then
      echo "Expected a single SHA-256 digest for gentrail-$target.tar.gz in $release_tag SHA256SUMS." >&2
      exit 1
    fi
  else
    curl -q -fLsS --retry 3 --proto '=https' --proto-redir '=https' -o archive.tar.gz \
      "https://github.com/aigentrail/gentrail-local/releases/download/v0.8.10/gentrail-$target.tar.gz"
  fi
  verify_digest "$digest" archive.tar.gz
  tar -xzf archive.tar.gz gentrail
  chmod 755 gentrail
  path_hint() {
    case ":${PATH:-}:" in
      *":$dir:"*) ;;
      *)
        printf 'Note: %s is not on PATH. Add it to your shell with:\n  export PATH="%s:$PATH"\n' "$dir" "$dir"
        ;;
    esac
  }
  if [ "$existing" = true ]; then
    if cmp -s gentrail "$dir/gentrail"; then
      printf 'Gentrail Local (%s) is already up to date. Run: "%s/gentrail"\n' "$channel" "$dir"
      path_hint
      exit 0
    fi
    ./gentrail --version
    mv -f gentrail "$dir/gentrail"
    printf 'Updated Gentrail Local (%s). Run: "%s/gentrail"\n' "$channel" "$dir"
    path_hint
    exit 0
  fi
  ./gentrail --version
  if [ "$force" = true ]; then
    rm -f "$dir/gentrail" "$dir/gentrail-local"
  fi
  ln gentrail "$dir/"
  ln -s gentrail "$dir/gentrail-local"
  printf 'Installed Gentrail Local (%s). Run: "%s/gentrail"\n' "$channel" "$dir"
  path_hint
)
