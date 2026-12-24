#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} != container ]]; then
  script=$(realpath "$0")
  script_dir=$(dirname "$script")
  key_dir=$script_dir/../package-keys
  probe_config=$(cd "$script_dir" && python3 -B -c '
import sys
from mirror_packages import CHANNELS

config = CHANNELS.get(sys.argv[1])
if config is None:
    sys.exit("Invalid package channel")
print(config.package, config.prefix, *config.key_files, *config.published_key_files)
' "$CHANNEL")
  read -r PACKAGE PREFIX apt_key_file rpm_key_file APT_KEY_NAME RPM_KEY_NAME <<< "$probe_config"
  APT_SHA256=$(awk -v file="$apt_key_file" '$2 == file {print $1}' "$key_dir/SHA256SUMS")
  RPM_SHA256=$(awk -v file="$rpm_key_file" '$2 == file {print $1}' "$key_dir/SHA256SUMS")
  if [[ ! "$APT_SHA256" =~ ^[a-f0-9]{64}$ || ! "$RPM_SHA256" =~ ^[a-f0-9]{64}$ ]]; then
    printf 'Expected 64 lowercase hex digits for each %s key SHA-256, got APT=%q and RPM=%q\n' \
      "$CHANNEL" "$APT_SHA256" "$RPM_SHA256" >&2
    exit 1
  fi
  APT_KEY=$(base64 -w0 "$key_dir/$apt_key_file")
  RPM_KEY=$(base64 -w0 "$key_dir/$rpm_key_file")
  export PACKAGE PREFIX APT_KEY APT_KEY_NAME APT_SHA256 RPM_KEY RPM_KEY_NAME RPM_SHA256
  hosts=(packagecloud.io github.com api.github.com objects.githubusercontent.com release-assets.githubusercontent.com)
  args=()
  for host in "${hosts[@]}"; do
    args+=(--add-host "$host:0.0.0.0")
  done
  if [[ "$PACKAGE" != alpamon ]]; then
    args+=(-v "$key_dir:/package-keys:ro")
  fi
  run_probe() {
    local mode=$1 status=0 log
    log=$(mktemp)
    docker run --rm --entrypoint /bin/bash "${args[@]}" \
      -e IMAGE -e FAMILY -e PACKAGE -e PREFIX -e APT_KEY -e APT_KEY_NAME -e APT_SHA256 \
      -e RPM_KEY -e RPM_KEY_NAME -e RPM_SHA256 \
      -e RELEASE_VERSION -e DEB_VERSION -e RPM_VERSION \
      -v "$script:/probe.sh:ro" "$IMAGE" /probe.sh container "$mode" | tee "$log" || status=$?
    {
      printf '\n- %s, %s: exit %s\n' "$IMAGE" "$mode" "$status"
      sed -n 's/^RESULT: /  - /p' "$log"
    } >> "$GITHUB_STEP_SUMMARY"
    rm -f -- "$log"
    return "$status"
  }
  if [[ ${1:-} == by-name ]]; then
    run_probe by-name
    exit
  fi
  status=0
  run_probe by-name || status=1
  run_probe pinned || status=1
  if [[ "$TAMPER" == true ]]; then
    run_probe tamper || status=1
  fi
  exit "$status"
fi

mode=$2
origin=https://packages.alpacax.com
export LC_ALL=C
apt_key_path=/usr/share/keyrings/$APT_KEY_NAME
rpm_key_path=/etc/pki/rpm-gpg/$RPM_KEY_NAME

record() {
  printf 'RESULT: %s\n' "$*"
}

assert_packagecloud_blocked() {
  if ! grep -Eq '^0\.0\.0\.0[[:blank:]]+packagecloud\.io([[:blank:]]|$)' /etc/hosts ||
    curl --noproxy '*' --connect-timeout 2 --max-time 5 -sS -o /dev/null https://packagecloud.io 2>/dev/null; then
    echo 'Probe container can route to Packagecloud'
    exit 1
  fi
  record 'Packagecloud blackhole is active'
}

apt_versions() {
  apt-cache madison "$1" | awk -F'|' -v origin="$origin/apt/$PREFIX" '
    {sub(/^ */, "", $3); split($3, source, " "); sub(/\/$/, "", source[1])}
    source[1] == origin {gsub(/ /, "", $2); print $2}
  '
}

apt_install() {
  local native candidate installed
  export DEBIAN_FRONTEND=noninteractive
  # Debian 11's security suite left deb.debian.org when LTS ended.
  # Use the Debian archive over HTTP to bootstrap the CA certificates.
  if grep -qx 'VERSION_CODENAME=bullseye' /etc/os-release; then
    sed -i 's|^deb http://deb\.debian\.org/debian-security bullseye-security |deb http://archive.debian.org/debian-security bullseye-security |' /etc/apt/sources.list
  fi
  apt-get update
  apt-get install -y ca-certificates curl systemd
  assert_packagecloud_blocked
  curl -fsS "$origin/apt/$PREFIX/$APT_KEY_NAME" | sha256sum -c <(printf '%s  -\n' "$APT_SHA256")
  install -d -m 0755 /usr/share/keyrings &&
    echo "$APT_KEY" | base64 -d > "$apt_key_path" &&
    echo "$APT_SHA256  $apt_key_path" | sha256sum -c - &&
    echo "deb [signed-by=$apt_key_path] $origin/apt/$PREFIX/ any main" > "/etc/apt/sources.list.d/$PACKAGE.list" &&
    apt-get update || return 1
  if [[ "$mode" == tamper ]]; then
    tamper_apt
    return
  fi
  native=$(apt_versions "$PACKAGE")
  if [[ -n "$DEB_VERSION" ]] && ! grep -Fxq -- "$DEB_VERSION" <<< "$native"; then
    echo "$PACKAGE $DEB_VERSION missing from APT index"
    exit 1
  fi
  candidate=${native%%$'\n'*}
  if [[ -z "$candidate" ]]; then
    printf 'Expected a non-empty APT candidate for %s, got %q\n' "$PACKAGE" "$candidate" >&2
    exit 1
  fi
  if [[ "$mode" == by-name ]]; then
    apt-get install -y "$PACKAGE"
  else
    candidate=${DEB_VERSION:-$candidate}
    apt-get install -y "$PACKAGE=$candidate"
  fi
  # shellcheck disable=SC2016
  installed=$(dpkg-query -W -f='${Version}' "$PACKAGE")
  if [[ "$installed" != "$candidate" ]]; then
    printf 'Expected APT to install %s version %q, got %q\n' "$PACKAGE" "$candidate" "$installed" >&2
    exit 1
  fi
  assert_binary "$installed"
  if [[ "$mode" == by-name && "$PACKAGE" == alpamon ]]; then
    if [[ -n $(apt_versions alpamon-pam) ]]; then
      if [[ $(dpkg-query -W -f='${db:Status-Status}' alpamon-pam 2>/dev/null) == installed ]]; then
        record 'PAM installed as a recommendation'
      elif apt-get install -y alpamon-pam && [[ $(dpkg-query -W -f='${db:Status-Status}' alpamon-pam) == installed ]]; then
        record 'PAM installed explicitly'
      else
        record 'PAM installation failed'
        return 1
      fi
    else
      record 'PAM not yet published'
    fi
    if [[ ${IMAGE%%@*} == ubuntu:24.04 && $(dpkg --print-architecture) == amd64 ]]; then
      local i386_index="$origin/apt/$PREFIX/dists/any/main/binary-i386/Packages"
      # APT can skip downloads for indexes whose signed size is zero.
      if dpkg --add-architecture i386 &&
        apt-get --error-on=any -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/alpamon.list \
          -o Dir::Etc::sourceparts=- update &&
        /usr/lib/apt/apt-helper download-file "$i386_index" /tmp/alpamon-i386-Packages; then
        record 'APT update and index download with i386 enabled succeeded'
      else
        record 'APT update or index download with i386 enabled failed'
        return 1
      fi
    fi
  fi
}

rpm_install() {
  local native candidate installed manager pkgdir=/etc/yum.repos.d basearch="\$basearch"
  if [[ "$FAMILY" == suse ]]; then
    manager=zypper
    pkgdir=/etc/zypp/repos.d
    if ! command -v curl >/dev/null; then
      zypper --non-interactive install ca-certificates curl
    fi
    install -d -m 0755 /etc/pki/rpm-gpg
  elif command -v dnf >/dev/null; then
    manager=dnf
  else
    manager=yum
  fi
  if ! command -v curl >/dev/null; then
    "$manager" -y install ca-certificates curl
  fi
  assert_packagecloud_blocked
  curl -fsS "$origin/yum/$PREFIX/$RPM_KEY_NAME" | sha256sum -c <(printf '%s  -\n' "$RPM_SHA256")
  install -d -m 0755 /etc/pki/rpm-gpg &&
    echo "$RPM_KEY" | base64 -d > "$rpm_key_path" &&
    echo "$RPM_SHA256  $rpm_key_path" | sha256sum -c - &&
    rpm --import "$rpm_key_path" &&
    printf '[%s]\nname=%s\nbaseurl=https://packages.alpacax.com/yum/%s/%s\nenabled=1\nrepo_gpgcheck=1\ngpgcheck=0\ngpgkey=file://%s\n' \
      "$PACKAGE" "${PACKAGE^}" "$PREFIX" "$basearch" "$rpm_key_path" > "$pkgdir/$PACKAGE.repo" || return 1
  if [[ "$FAMILY" == suse ]]; then
    printf 'autorefresh=1\ntype=rpm-md\npkg_gpgcheck=0\n' >> "$pkgdir/$PACKAGE.repo"
    zypper --non-interactive refresh "$PACKAGE"
  fi
  if [[ "$mode" == tamper ]]; then
    tamper_rpm "$manager" "$pkgdir"
    return
  fi
  # Plugin postinstall scripts require systemctl even in a container.
  if [[ "$PACKAGE" == alpamon-* ]] && ! command -v systemctl >/dev/null; then
    install_rpm systemd
  fi
  if [[ "$FAMILY" == suse ]]; then
    native=$(zypper --non-interactive search -s -r "$PACKAGE" -x "$PACKAGE" |
      awk -F'|' -v package="$PACKAGE" '$2 == " " package " " {gsub(/ /,"",$4); print $4}')
    candidate=${native%%$'\n'*}
  else
    native=$(rpm_versions "$manager" "$PACKAGE" --showduplicates)
    candidate=$(rpm_versions "$manager" "$PACKAGE")
  fi
  if [[ -n "$RPM_VERSION" ]] && ! grep -Fxq -- "$RPM_VERSION" <<< "$native"; then
    echo "$PACKAGE $RPM_VERSION missing from RPM-MD index"
    exit 1
  fi
  if [[ -z "$candidate" ]]; then
    printf 'Expected a non-empty RPM candidate for %s, got %q\n' "$PACKAGE" "$candidate" >&2
    exit 1
  fi
  if [[ "$mode" == by-name ]]; then
    install_rpm "$PACKAGE"
  else
    candidate=${RPM_VERSION:-$candidate}
    install_rpm "$PACKAGE-$candidate"
  fi
  installed=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$PACKAGE")
  if [[ "$installed" != "$candidate" ]]; then
    printf 'Expected the RPM client to install %s version %q, got %q\n' "$PACKAGE" "$candidate" "$installed" >&2
    exit 1
  fi
  assert_binary "${installed%-1}"
  if [[ "$mode" == by-name && "$PACKAGE" == alpamon ]]; then
    if rpm -q alpamon-pam >/dev/null; then
      record 'PAM installed as a recommendation'
      return
    elif [[ ${IMAGE%%@*} == amazonlinux:2 ]]; then
      probe_amazon_linux_2_pam "$manager"
      return
    elif [[ "$FAMILY" == suse ]]; then
      native=$(zypper --non-interactive search -s -r alpamon -x alpamon-pam || true)
    else
      native=$(rpm_versions "$manager" alpamon-pam || true)
    fi
    if [[ -z "$native" || "$native" == *'No matching items found'* ]]; then
      record 'PAM not yet published'
    elif install_rpm alpamon-pam && rpm -q alpamon-pam; then
      record 'PAM installed explicitly'
    else
      record 'PAM installation failed'
      return 1
    fi
  fi
}

probe_amazon_linux_2_pam() {
  local manager=$1 output status=0
  # Yum exits with an error for an empty match. Include the agent so an unpublished PAM package is unambiguous.
  if ! output=$("$manager" -y --disablerepo='*' "--enablerepo=$PACKAGE" "--setopt=$PACKAGE.skip_if_unavailable=false" \
    list --showduplicates all "$PACKAGE" alpamon-pam) || ! grep -q '^alpamon\.' <<< "$output"; then
    record 'PAM repository query failed'
    return 1
  fi
  if ! grep -q '^alpamon-pam\.' <<< "$output"; then
    record 'PAM not yet published'
    return 0
  fi
  output=$("$manager" -y install alpamon-pam 2>&1) || status=$?
  printf '%s\n' "$output"
  if (( status == 0 )) && rpm -q alpamon-pam; then
    record 'PAM installed explicitly'
  elif (( status == 1 )) && missing_pam_requirement <<< "$output"; then
    record "PAM isn't available on Amazon Linux 2"
  else
    record 'PAM installation failed'
    return 1
  fi
}

missing_pam_requirement() {
  # Yum also prints dependencies it can satisfy. Only accept its final errors for alpamon-pam.
  awk '
    function known(dep) { return dep ~ /^libjansson[.]so[.]4(\(|$)/ || dep == "rpmlib(PayloadIsZstd)" }
    /^Error: Package: alpamon-pam-[0-9]/ { pam = 1; next }
    /^Error:/ { other = 1 }
    $1 == "Requires:" {
      if (pam && known($2)) missing = 1
      else other = 1
    }
    / is needed by / {
      if ($NF ~ /^alpamon-pam-[0-9]/ && known($1)) missing = 1
      else other = 1
    }
    END { exit !(missing && !other) }
  '
}

rpm_versions() {
  local manager=$1 package=$2 available=--available
  shift 2
  if [[ "$manager" == yum ]]; then
    available=available
  fi
  "$manager" -y --disablerepo='*' "--enablerepo=$PACKAGE" list "$@" "$available" "$package" |
    awk -v package="$package" '$1 == package ".x86_64" || $1 == package ".aarch64" {sub(/^0:/,"",$2); print $2}'
}

install_rpm() {
  if [[ "$FAMILY" == suse ]]; then
    zypper --non-interactive install "$1"
  else
    dnf -y install "$1" || yum -y install "$1"
  fi
}

assert_binary() {
  local expected=$1 actual
  if [[ "$mode" == pinned && -n "$RELEASE_VERSION" ]]; then
    expected=$RELEASE_VERSION
  else
    expected=${expected//\~/-}
    expected=${expected//_/-}
  fi
  if [[ "$PACKAGE" == alpacon ]]; then
    # Older CLI releases lack the --version flag. The package manager checked the version.
    local help
    if ! help=$(ALPACON_OUTPUT=json alpacon --help 2>&1); then
      printf '%s\n' "$help" >&2
      return 1
    fi
  elif [[ "$PACKAGE" == alpamon-* ]]; then
    # Plugins expose --help but no --version flag.
    "/usr/local/bin/$PACKAGE" --help >/dev/null
  else
    actual=$(alpamon --version)
    if [[ "$actual" != "$expected" && "$actual" != "v$expected" ]]; then
      printf 'Expected %s --version to report %q or %q, got %q\n' "$PACKAGE" "$expected" "v$expected" "$actual" >&2
      exit 1
    fi
  fi
  record "Installed $PACKAGE $expected"
}

tamper_apt() {
  local arch base mirror=/tmp/apt-test offset hash
  arch=$(dpkg --print-architecture)
  base="$mirror/dists/any"
  install -d -m 0755 "$base/main/binary-$arch" /tmp/apt-before /tmp/apt-after
  curl -fsS "$origin/apt/$PREFIX/dists/any/InRelease" -o "$base/InRelease"
  curl -fsS "$origin/apt/$PREFIX/dists/any/main/binary-$arch/Packages.gz" -o "$base/main/binary-$arch/Packages.gz"
  hash=$(sha256sum "$base/main/binary-$arch/Packages.gz" | cut -d' ' -f1)
  install -D -m 0644 "$base/main/binary-$arch/Packages.gz" "$base/main/binary-$arch/by-hash/SHA256/$hash"
  echo "deb [signed-by=$apt_key_path] file:$mirror any main" > /tmp/apt-test.list
  local options=(-o Dir::Etc::sourcelist=/tmp/apt-test.list -o Dir::Etc::sourceparts=-)
  apt-get "${options[@]}" -o Dir::State::lists=/tmp/apt-before update
  if ! offset=$(LC_ALL=C grep -abo 'Origin: packagecloud.io' "$base/InRelease" | cut -d: -f1) ||
    [[ ! "$offset" =~ ^[0-9]+$ ]]; then
    printf 'Expected a numeric InRelease offset for %q, got %q\n' 'Origin: packagecloud.io' "$offset" >&2
    exit 1
  fi
  printf 'X' | dd of="$base/InRelease" bs=1 seek="$((offset + 8))" conv=notrunc status=none
  if apt-get "${options[@]}" -o Dir::State::lists=/tmp/apt-after update > /tmp/tamper.log 2>&1; then
    echo 'APT accepted modified InRelease'
    exit 1
  fi
  cat /tmp/tamper.log
  grep -Ei 'BADSIG|invalid signature|signature verification' /tmp/tamper.log
  record 'APT refused the modified InRelease signature'
}

tamper_rpm() {
  local manager=$1 pkgdir=$2 arch repo file offset current replacement=0
  arch=$(rpm --eval '%{_arch}')
  repo="$origin/yum/$PREFIX/$arch"
  install -d -m 0755 /tmp/rpm-test/repodata
  curl -fsS "$repo/repodata/repomd.xml" -o /tmp/rpm-test/repodata/repomd.xml
  curl -fsS "$repo/repodata/repomd.xml.asc" -o /tmp/rpm-test/repodata/repomd.xml.asc
  while IFS= read -r file; do
    if [[ ! "$file" =~ ^repodata/[A-Za-z0-9._-]+$ ]]; then
      printf 'Expected a repomd.xml path matching %s, got %q\n' '^repodata/[A-Za-z0-9._-]+$' "$file" >&2
      exit 1
    fi
    curl -fsS "$repo/$file" -o "/tmp/rpm-test/$file"
  done < <(sed -n 's|.*<location href="\([^"]*\)".*|\1|p' /tmp/rpm-test/repodata/repomd.xml)
  sed "s|^baseurl=.*|baseurl=file:///tmp/rpm-test/|; s/^\[$PACKAGE\]/[$PACKAGE-tamper]/" \
    "$pkgdir/$PACKAGE.repo" > "$pkgdir/$PACKAGE-tamper.repo"
  local before after
  if [[ "$FAMILY" == suse ]]; then
    before=(zypper --non-interactive refresh -f "$PACKAGE-tamper")
    after=("${before[@]}")
  else
    local options=("$manager" -y --disablerepo='*' "--enablerepo=$PACKAGE-tamper"
      "--setopt=$PACKAGE-tamper.skip_if_unavailable=false")
    before=("${options[@]}" --setopt=cachedir=/tmp/rpm-before makecache)
    after=("${options[@]}" --setopt=cachedir=/tmp/rpm-after makecache)
  fi
  "${before[@]}"
  if ! offset=$(LC_ALL=C grep -abo '<timestamp>' /tmp/rpm-test/repodata/repomd.xml | awk -F: 'NR == 1 {print $1}') ||
    [[ ! "$offset" =~ ^[0-9]+$ ]]; then
    printf 'Expected a numeric repomd.xml offset for %q, got %q\n' '<timestamp>' "$offset" >&2
    exit 1
  fi
  offset=$((offset + 11))
  current=$(dd if=/tmp/rpm-test/repodata/repomd.xml bs=1 skip="$offset" count=1 status=none)
  if [[ ! "$current" =~ ^[0-9]$ ]]; then
    printf 'Expected a timestamp digit in repomd.xml at byte %s, got %q\n' "$offset" "$current" >&2
    exit 1
  fi
  if [[ "$current" == "$replacement" ]]; then
    replacement=1
  fi
  printf '%s' "$replacement" | dd of=/tmp/rpm-test/repodata/repomd.xml bs=1 seek="$offset" conv=notrunc status=none
  if "${after[@]}" > /tmp/tamper.log 2>&1; then
    echo 'RPM client accepted modified repomd.xml'
    exit 1
  fi
  cat /tmp/tamper.log
  grep -Ei 'bad (GPG )?signature|GPG.*verification|signature.*(failed|invalid)' /tmp/tamper.log
  record 'RPM client refused the modified repomd.xml signature'
}

if [[ "$PACKAGE" != alpamon ]]; then
  alpamon_apt_key=/usr/share/keyrings/alpacax-archive-keyring.gpg
  alpamon_rpm_key=/etc/pki/rpm-gpg/RPM-GPG-KEY-alpacax
  install -D -m 0644 /package-keys/stable.gpg "$alpamon_apt_key"
  install -D -m 0644 /package-keys/stable.asc "$alpamon_rpm_key"
  alpamon_key_hashes=$(sha256sum "$alpamon_apt_key" "$alpamon_rpm_key")
fi

case "$FAMILY" in
  apt) apt_install ;;
  rpm|suse) rpm_install ;;
  *) exit 1 ;;
esac

if [[ "$PACKAGE" != alpamon ]]; then
  sha256sum -c <<< "$alpamon_key_hashes"
fi
