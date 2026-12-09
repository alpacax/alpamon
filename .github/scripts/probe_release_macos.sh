#!/usr/bin/env bash
set -euo pipefail

base="https://packages.alpacax.com/$RELEASE_PREFIX"
case "$(uname -m):$ALPAMON_ARCH" in
  x86_64:amd64|arm64:arm64) ;;
  *) echo "Runner does not match the expected $ALPAMON_ARCH architecture" >&2; exit 1 ;;
esac

github_hosts=(github.com api.github.com raw.githubusercontent.com
  release-assets.githubusercontent.com objects.githubusercontent.com)
{
  printf '\n'
  for host in "${github_hosts[@]}"; do
    printf '0.0.0.0 %s\n:: %s\n' "$host" "$host"
  done
} | sudo tee -a /etc/hosts >/dev/null
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder
for host in "${github_hosts[@]:0:3}"; do
  status=$(curl -sI --connect-timeout 3 --max-time 5 -o /dev/null -w '%{http_code}' "https://$host" || true)
  if [[ "$status" != 000 ]]; then
    printf 'GitHub is still reachable at https://%s\n' "$host" >&2
    exit 1
  fi
done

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

extract_verified() {
  verify_hash "$1" "$2" || return 1
  tar -xzf "$1" -C "$work" alpamon
}

probe() {
  local tag=$1 manifest_hash=${2:-} version archive manifest url expected actual rejection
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
  cp "$work/$archive" "$work/tampered.tar.gz"
  # Flip the low bit of the gzip magic byte (0x1f).
  printf '\036' | dd of="$work/tampered.tar.gz" bs=1 count=1 conv=notrunc 2>/dev/null
  if rejection=$(extract_verified "$work/tampered.tar.gz" "$expected" 2>&1) ||
    [[ "$rejection" != 'SHA-256 mismatch for tampered.tar.gz' ]]; then
    printf 'Expected the tampered archive to fail before extraction. Got: %s\n' "$rejection" >&2
    return 1
  fi
  extract_verified "$work/$archive" "$expected"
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
  tag_pattern='^v[0-9]+\.[0-9]+\.[0-9]+'
  if [[ "$RELEASE_PREFIX" == alpamon-rehearsal ]]; then
    tag_pattern+='(-[0-9A-Za-z.-]+)?'
  fi
  latest_tag=$(jq -er --arg pattern "$tag_pattern\$" '.tag_name | select(test($pattern))' "$work/latest.json")
  latest_hash=$(jq -er '.checksums_sha256 | select(test("^[0-9a-fA-F]{64}$")) | ascii_downcase' "$work/latest.json")
  probe "$latest_tag" "$latest_hash"
fi
