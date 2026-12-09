#!/usr/bin/env bash
set -euo pipefail

base="https://packages.alpacax.com/$RELEASE_PREFIX"
case "$(uname -m):$ALPAMON_ARCH" in
  x86_64:amd64|arm64:arm64) ;;
  *) echo "Runner does not match the expected $ALPAMON_ARCH architecture" >&2; exit 1 ;;
esac

{
  printf '\n'
  printf '0.0.0.0 %s\n' github.com api.github.com raw.githubusercontent.com \
    release-assets.githubusercontent.com objects.githubusercontent.com
} | sudo tee -a /etc/hosts >/dev/null
sudo dscacheutil -flushcache

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

download() {
  local status
  status=$(curl -fsS --proto '=https' --max-time 120 -w '%{http_code}' -o "$2" "$1")
  if [[ "$status" != 200 ]]; then
    echo "Unexpected HTTP $status for $1" >&2
    return 1
  fi
}

verify_hash() {
  local line
  line=$(shasum -a 256 "$1")
  if [[ "${line%% *}" != "$2" ]]; then
    echo "SHA-256 mismatch for ${1##*/}" >&2
    return 1
  fi
}

probe() {
  local tag=$1 manifest_hash=${2:-} version archive manifest url expected actual
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]
  version=${tag#v}
  archive="alpamon-$version-darwin-$ALPAMON_ARCH.tar.gz"
  manifest="alpamon-$version-checksums.sha256"
  url="$base/releases/$tag"
  download "$url/$manifest" "$work/$manifest"
  if [[ -n "$manifest_hash" ]]; then
    verify_hash "$work/$manifest" "$manifest_hash"
  fi

  expected=$(LC_ALL=C awk -v target="$archive" '
    {
      hash = substr($0, 1, 64)
      sep = substr($0, 65, 2)
      name = substr($0, 67)
      if (length(hash) != 64 || hash ~ /[^0-9A-Fa-f]/ ||
          (sep != "  " && sep != " *") || name !~ /^[A-Za-z0-9._-]+$/) invalid = 1
      if (name == target) { matches++; expected = tolower(hash) }
    }
    END { if (invalid || matches != 1) exit 1; print expected }
  ' "$work/$manifest")
  download "$url/$archive" "$work/$archive"
  verify_hash "$work/$archive" "$expected"
  tar -xzf "$work/$archive" -C "$work" alpamon
  actual=$("$work/alpamon" --version)
  if [[ "$actual" != "$version" ]]; then
    echo "Unexpected Alpamon version for $tag: $actual" >&2
    return 1
  fi
  printf 'Verified Alpamon %s with GitHub blocked\n' "$actual"
}

probe "$RELEASE_TAG"
if [[ "$LATEST_AVAILABLE" == true ]]; then
  download "$base/latest.json" "$work/latest.json"
  latest_tag=$(jq -er '.tag_name | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' "$work/latest.json")
  latest_hash=$(jq -er '.checksums_sha256 | select(test("^[0-9a-fA-F]{64}$")) | ascii_downcase' "$work/latest.json")
  probe "$latest_tag" "$latest_hash"
fi
