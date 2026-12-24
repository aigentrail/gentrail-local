#!/bin/sh
# The release workflow pins the archive URL and all four SHA-256 digests together.
# Parse the entire installer before starting a piped installation.
(
  set -eu
  umask 077
  channel="${GENTRAIL_CHANNEL:-stable}"
  version=""
  manifest_digest=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --nightly) channel=nightly ;;
      --stable)  channel=stable ;;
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
      *) echo "Unknown option: $1 (expected --nightly, --stable, --version TAG or --checksums-sha256 HEX)" >&2; exit 1 ;;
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
    Darwin-arm64)  target=darwin-arm64;  digest=28ddbae445a5b6a6b3cbf00fb29f6d6fb400804949722e25bb7b1fdc30aad28e ;;
    Darwin-x86_64) target=darwin-x86_64; digest=94d648598698b0406df1a57809e7190b4e55d8eeab3a680df01477319d0f0fd5 ;;
    Linux-aarch64|Linux-arm64) target=linux-aarch64; digest=9a77c327bc7ea0ce2e45fabfb7eec1c08d00909103126ab719ae09ac166b07a2 ;;
    Linux-x86_64) target=linux-x86_64; digest=82791dadb484f5c19260d42f2f588a74fa9d3590549030506a5539645a61765e ;;
    *) echo 'Unsupported operating system or architecture' >&2; exit 1 ;;
  esac
  dir="${GENTRAIL_BIN_DIR:-$HOME/.local/bin}"
  case "$dir" in
    /*) ;;
    *) echo 'GENTRAIL_BIN_DIR must be an absolute path.' >&2; exit 1 ;;
  esac
  for name in gentrail gentrail-local; do
    if [ -d "$dir/$name" ] && [ ! -L "$dir/$name" ]; then
      echo "Refusing to replace directory $dir/$name. Set GENTRAIL_BIN_DIR to another directory." >&2
      exit 1
    fi
  done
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
      "https://github.com/aigentrail/gentrail-local/releases/download/v0.8.11/gentrail-$target.tar.gz"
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
  if [ -f "$dir/gentrail" ] && [ ! -L "$dir/gentrail" ] && [ -x "$dir/gentrail" ] &&
     [ -L "$dir/gentrail-local" ] && [ "$(readlink "$dir/gentrail-local")" = gentrail ] &&
     cmp -s gentrail "$dir/gentrail"; then
    printf 'Gentrail Local (%s) is already up to date. Run: "%s/gentrail"\n' "$channel" "$dir"
    path_hint
    exit 0
  fi
  verb=Installed
  if [ -e "$dir/gentrail" ] || [ -L "$dir/gentrail" ]; then
    verb=Updated
  fi
  ./gentrail --version
  mv -f gentrail "$dir/gentrail"
  ln -s gentrail gentrail-local
  mv -f gentrail-local "$dir/gentrail-local"
  printf '%s Gentrail Local (%s). Run: "%s/gentrail"\n' "$verb" "$channel" "$dir"
  if [ "$verb" = Updated ]; then
    printf 'Agent hooks were not changed. Check them with: "%s/gentrail" doctor\n' "$dir"
  fi
  path_hint
)
