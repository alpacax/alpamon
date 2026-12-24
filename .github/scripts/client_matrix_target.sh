#!/usr/bin/env bash
# Runs inside a target container for client_matrix.py. It reports facts on "##matrix" lines and leaves the verdict to
# the caller, because a refused key and an unreachable repository both look like a failed command here.
set -euo pipefail
# Docker carries the two streams separately, which can move an error past the marker that follows it.
exec 2>&1
export LC_ALL=C DEBIAN_FRONTEND=noninteractive

report() {
  printf '##matrix %s\n' "$*"
}

# Dependencies come from the distribution, so install them here, then drop the distribution's repositories. The cases
# reach only our repository, and the committed image stays small.
prepare() {
  case "$FAMILY" in
    apt)
      apt-get update
      apt-get install -y ca-certificates curl util-linux zip sqlite3 nftables
      apt-get clean
      rm -rf /var/lib/apt/lists/* /etc/apt/sources.list /etc/apt/sources.list.d/*
      ;;
    rpm)
      # curl conflicts with the curl-minimal that some images ship.
      command -v curl >/dev/null || yum install -y curl
      # A mirror that is halfway through an update can offer a package without its new dependency.
      yum install -y --setopt=best=False util-linux zip sqlite nftables
      yum clean all
      rm -f /etc/yum.repos.d/*.repo
      ;;
    suse)
      zypper --non-interactive refresh
      zypper --non-interactive install ca-certificates curl util-linux zip sqlite3 nftables
      zypper clean --all
      rm -f /etc/zypp/repos.d/*.repo
      ;;
  esac
}

report_client() {
  case "$FAMILY" in
    apt)
      report "client $(apt-get --version | head -n1)"
      if command -v sqv >/dev/null; then
        report "client $(sqv --version 2>&1 | head -n1)"
      else
        report "client $(gpgv --version | head -n1)"
      fi
      ;;
    rpm) report "client $(basename "$(readlink -f "$(command -v yum)")") $(yum --version | head -n1), $(rpm --version)" ;;
    suse) report "client $(zypper --version), $(rpm --version)" ;;
  esac
}

installed_version() {
  if [[ "$FAMILY" == apt ]]; then
    # shellcheck disable=SC2016
    dpkg-query -W -f='${db:Status-Status} ${Version}' alpamon 2>/dev/null | sed -n 's/^installed //p'
  else
    rpm -q --qf '%{VERSION}-%{RELEASE}' alpamon 2>/dev/null || true
  fi | grep -v 'not installed' || true
}

# Same check as the install script: nothing is configured until the key file matches its SHA-256.
fetch_key() {
  curl -fsSL "$KEY_URL" -o /tmp/key
  printf '%s  /tmp/key\n' "$KEY_SHA256" | sha256sum -c -
}

add_repository() {
  local gpgkey repo
  if [[ "$FAMILY" == apt ]]; then
    install -D -m 0644 /tmp/key /usr/share/keyrings/alpacax-archive-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/alpacax-archive-keyring.gpg] $BASE/apt/$PREFIX any main" \
      > /etc/apt/sources.list.d/alpacax_alpamon_any.list
    return
  fi
  if [[ "$FAMILY" == suse ]]; then
    repo=/etc/zypp/repos.d/alpamon.repo
    gpgkey=$KEY_URL
    if [[ "$CASE" != gpgkey-only ]]; then
      rpm --import /tmp/key
    fi
  else
    repo=/etc/yum.repos.d/alpamon.repo
    gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-alpacax
    install -D -m 0644 /tmp/key /etc/pki/rpm-gpg/RPM-GPG-KEY-alpacax
  fi
  {
    # shellcheck disable=SC2016
    printf '[alpamon]\nname=Alpamon\nbaseurl=%s/yum/%s/$basearch\nenabled=1\nrepo_gpgcheck=1\ngpgkey=%s\n' \
      "$BASE" "$PREFIX" "$gpgkey"
    if [[ "$FAMILY" == suse ]]; then
      printf 'pkg_gpgcheck=0\ntype=rpm-md\nautorefresh=1\n'
    else
      printf 'gpgcheck=0\nsslverify=1\n'
    fi
  } > "$repo"
}

refresh() {
  case "$FAMILY" in
    apt)
      apt-get update -o Dir::Etc::sourcelist=sources.list.d/alpacax_alpamon_any.list -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any
      ;;
    rpm) yum -y --disablerepo='*' --enablerepo=alpamon --setopt=alpamon.skip_if_unavailable=false makecache ;;
    suse) zypper --non-interactive refresh alpamon ;;
  esac
}

# Newest first, from our repository only.
list_versions() {
  case "$FAMILY" in
    apt)
      apt-cache madison alpamon | awk -F'|' -v origin="$BASE/apt/$PREFIX" '
        {gsub(/^ +/, "", $3); split($3, source, " "); sub(/\/$/, "", source[1])}
        source[1] == origin {gsub(/ /, "", $2); print $2}'
      ;;
    rpm)
      yum -y --disablerepo='*' --enablerepo=alpamon list --showduplicates alpamon |
        awk '$1 ~ /^alpamon[.]/ {sub(/^[0-9]+:/, "", $2); print $2}'
      ;;
    suse)
      zypper --non-interactive search -s -r alpamon -x alpamon |
        awk -F'|' '$2 ~ /^ *alpamon *$/ {gsub(/ /, "", $4); print $4}'
      ;;
  esac | sort -Vru
}

install_newest() {
  case "$FAMILY" in
    apt) apt-get install -y alpamon ;;
    rpm) yum install -y alpamon ;;
    suse) zypper --non-interactive install alpamon ;;
  esac
}

install_version() {
  case "$FAMILY" in
    apt) apt-get install -y --allow-downgrades "alpamon=$1" ;;
    # "install" keeps the newer package on dnf 4.
    rpm) yum downgrade -y "alpamon-$1" ;;
    suse) zypper --non-interactive install --oldpackage "alpamon=$1" ;;
  esac
}

# Reports the exit status instead of stopping, so that the caller sees every fact.
step() {
  local name=$1 status=0
  shift
  "$@" || status=$?
  report "$name exit=$status"
  return "$status"
}

run_case() {
  local newest older versions
  report_client
  fetch_key
  add_repository
  report ready
  if ! step refresh refresh; then
    # A client may install from a repository it could not verify, so try before calling it a refusal.
    step install install_newest || true
    report "installed $(installed_version)"
    return
  fi
  versions=$(list_versions)
  newest=$(sed -n 1p <<< "$versions")
  older=$(sed -n 2p <<< "$versions")
  if [[ -n "$OLDER_VERSION" ]]; then
    older=$(grep -Ex -- "${OLDER_VERSION//./[.]}(-[0-9]+)?" <<< "$versions" | head -n1 || true)
  fi
  report "newest $newest"
  report "older $older"
  step install install_newest || true
  report "installed $(installed_version)"
  if [[ -n "$older" ]]; then
    step pin install_version "$older" || true
    report "pinned $(installed_version)"
    report "binary $(alpamon --version || true)"
  fi
}

case "$1" in
  prepare) prepare ;;
  case) run_case ;;
  *) echo "Unknown mode: $1" >&2; exit 2 ;;
esac
