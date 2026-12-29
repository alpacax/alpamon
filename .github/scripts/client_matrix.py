"""Check that each supported package manager accepts a repository signed with our key and refuses one that is not.

  client_matrix.py fixture --out DIR
      Download two releases and build a repository from them, signed with a throwaway test key.
  client_matrix.py run (--url URL | --dir DIR) --key-file FILE [--prefix stable]
      Install from the repository on every target. DIR is served over HTTP.

The repository holds apt/<prefix> and yum/<prefix>/<arch>, as packages.alpacax.com does. Needs Docker, curl and
Python 3.11 or later.

Cases, each in a fresh container:
  trusted      The key file as given: install the newest version, then an older one.
  second-key   The key file rearranged so that the signing key comes second: same installs.
  untrusted    The key file without the signing key: the client must refuse the metadata.
  gpgkey-only  zypper gets the key only from gpgkey=, without rpm --import. Reported, not judged.

Rearranging the key file tests the second position without a second signature, so it works on any repository. To test
a signature by the next key itself, run against a repository that key signed (fixture --sign-with next).
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import uuid

from mirror_packages import ARCHES, fetch, verify_digest


SCRIPTS = Path(__file__).resolve().parent
TOOLS_IMAGE = "alpamon-client-matrix-tools"
RELEASES = "https://github.com/alpacax/alpamon/releases/download"
FIXTURE_VERSIONS = ("2.12.0", "2.11.3")
CASE_TIMEOUT = 600
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)


@dataclass(frozen=True)
class Target:
    image: str
    family: str
    # The client this target is here to cover. A base image that changes it must fail, not pass quietly.
    client: str
    # What the client prints when the metadata is signed by a key it does not have.
    refusal: str


GPGV_REFUSAL = r"NO_PUBKEY [0-9A-F]{16}"
# DNF and yum 3 do not say which key is missing.
DNF_REFUSAL = r"repomd\.xml GPG signature verification error: .+"
# Bump the digests by hand. The slowest target goes first, which shortens a parallel run.
TARGETS = {
    "opensuse-leap-15.6": Target(
        "opensuse/leap:15.6@sha256:79be7751205ea84559990fb76b1bec71e38d6fad41c70a4f6c921b803b58f421",
        "suse", r"zypper 1\.", r"signed with an unknown key '[0-9A-F]{16}'"),
    "debian-12": Target(
        "debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6",
        "apt", r"gpgv ", GPGV_REFUSAL),
    "ubuntu-24.04": Target(
        "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09",
        "apt", r"gpgv ", GPGV_REFUSAL),
    "debian-13": Target(
        "debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c",
        "apt", r"sqv ", r"sqv.*Missing key [0-9A-F]{40}"),
    "amazon-linux-2": Target(
        "amazonlinux:2@sha256:bd5f27d2bb8c3d27812a04d138e17721ab2d1bc714472d00afbb3658ca3346ee",
        "rpm", r"yum 3\.", r"repomd\.xml signature could not be verified"),
    "rocky-8": Target(
        "rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6",
        "rpm", r"dnf-3 4\.", DNF_REFUSAL),
    "rocky-9": Target(
        "rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4",
        "rpm", r"dnf-3 4\.", DNF_REFUSAL),
    # Fedora 45 crashes with "Illegal instruction" in Docker Desktop on Apple M4.
    "fedora-44": Target(
        "fedora:44@sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e",
        "rpm", r"dnf5 ", DNF_REFUSAL),
}
JUDGED_CASES = ("trusted", "second-key", "untrusted")


class MatrixError(Exception):
    """A failure whose message is enough for the user."""


# --- Key files ---

ARMOR = re.compile(rb"-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)-----END PGP PUBLIC KEY BLOCK-----", re.DOTALL)


def dearmor(data):
    """Return the binary key packets of an armored or binary key file."""
    # The file is served to the containers and stays readable on the host while the matrix runs.
    if b"PRIVATE KEY BLOCK" in data:
        raise MatrixError("The key file holds a private key")
    blocks = ARMOR.findall(data)
    if not blocks:
        if data.lstrip().startswith(b"-----BEGIN"):
            raise MatrixError("The key file is armored but holds no public key block")
        return data
    if not ARMOR.sub(b"", data).isascii():
        raise MatrixError("The key file holds binary data next to an armored key")
    decoded = b""
    for block in blocks:
        # Armor headers end at the first blank line. The checksum line starts with "=".
        _, _, body = (b"\n" + block.replace(b"\r", b"")).partition(b"\n\n")
        lines = [line for line in body.splitlines() if not line.startswith(b"=")]
        decoded += base64.b64decode(b"".join(lines), validate=True)
    return decoded


def armor(data):
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc = (crc << 1) ^ (0x1864CFB if crc & 0x800000 else 0)
    body = base64.b64encode(data)
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    checksum = b"=" + base64.b64encode(crc.to_bytes(3, "big"))
    return b"\n".join([b"-----BEGIN PGP PUBLIC KEY BLOCK-----", b"", *lines, checksum,
                       b"-----END PGP PUBLIC KEY BLOCK-----", b""])


def packets(data):
    """Yield (tag, start) for each OpenPGP packet."""
    position = 0
    while position < len(data):
        start, header = position, data[position]
        try:
            if not header & 0x80:
                raise MatrixError("The key file is not an OpenPGP public key")
            first = data[position + 1]
            if header & 0x40:
                tag = header & 0x3F
                if first < 192:
                    length, size = first, 2
                elif first < 224:
                    length, size = ((first - 192) << 8) + data[position + 2] + 192, 3
                elif first == 255:
                    length, size = int.from_bytes(data[position + 2:position + 6], "big"), 6
                else:
                    raise MatrixError("The key file uses partial packet lengths")
            else:
                tag, width = (header >> 2) & 0xF, 1 << (header & 3)
                if width == 8:
                    raise MatrixError("The key file uses an indeterminate packet length")
                length, size = int.from_bytes(data[position + 1:position + 1 + width], "big"), 1 + width
        except IndexError:
            raise MatrixError("The key file is truncated") from None
        position += size + length
        if position > len(data):
            raise MatrixError("The key file is truncated")
        yield tag, start


def split_keys(data):
    """Split binary key packets into one byte string per primary key, unchanged."""
    found = list(packets(data))
    if any(tag in (5, 7) for tag, _ in found):
        raise MatrixError("The key file holds a private key")
    starts = [start for tag, start in found if tag == 6]
    if not starts or starts[0] != 0:
        raise MatrixError("The key file does not start with a public key")
    return [data[start:end] for start, end in zip(starts, starts[1:] + [len(data)])]


def case_key_files(given, keys, signer, spare):
    """Return {case: (binary, armored)}. The given bytes are used as they are where the form matches."""
    binary = b"".join(keys)
    others = keys[:signer] + keys[signer + 1:] or [spare]
    second = b"".join([others[0], keys[signer], *others[1:]])
    untrusted = b"".join(others)
    return {
        "trusted": (binary, armor(binary) if given == binary else given),
        "second-key": (second, armor(second)),
        "untrusted": (untrusted, armor(untrusted)),
    }


# --- Verdicts ---

SUBJECT = re.compile(r"\b(key|keys|signature|signatures|signed|openpgp|algorithm|digest|rsa\d*|sha-?1|crypto\w*)\b", re.I)
COMPLAINT = re.compile(
    r"^W:|\bwarning\b|\bweak\b|\bdeprecated\b|\binsecure\b|\blegacy\b|\bnot (?:considered )?secure\b|"
    r"\bwill be rejected\b|\bpolicy\b|\btoo (?:short|small)\b|\bunsupported\b", re.I)


def key_warnings(output):
    """Lines that complain about a key, signature or algorithm, without duplicates."""
    lines = (line.strip() for line in output.splitlines() if not line.startswith("##matrix"))
    return list(dict.fromkeys(line for line in lines if SUBJECT.search(line) and COMPLAINT.search(line)))


def facts(output):
    found = {}
    for line in output.splitlines():
        match = re.fullmatch(r"##matrix (\S+) ?(.*)", line)
        if match:
            found.setdefault(match[1], []).append(match[2].strip())
    return {name: "; ".join(values) for name, values in found.items()}


def judge(target, case, output):
    """Return (passed, reason) for one case."""
    seen = facts(output)
    if not re.search(target.client, seen.get("client", "")):
        return False, f"expected a client matching {target.client!r}, got {seen.get('client', 'none')!r}"
    if "ready" not in seen:
        return False, "stopped before the repository was added"
    installed = seen.get("installed")
    if installed is None:
        return False, "stopped before the package was checked"
    if case == "untrusted":
        if installed:
            return False, f"installed {installed} from metadata signed by an untrusted key"
        if seen.get("refresh") == "exit=0":
            return False, "accepted metadata signed by an untrusted key"
        # The refusal has to come from the refresh. A network error also fails, and proves nothing.
        refresh_output = output.partition("##matrix ready")[2].partition("##matrix refresh ")[0]
        match = re.search(target.refusal, refresh_output)
        if not match:
            return False, "failed, but not because of the key"
        return True, f"refused: {match[0]}"
    if seen.get("refresh") != "exit=0":
        return False, "refused the repository metadata"
    newest, older, pinned = seen.get("newest"), seen.get("older"), seen.get("pinned")
    if not newest or installed != newest or seen.get("install") != "exit=0":
        return False, f"expected to install {newest or 'a version'}, got {installed or 'nothing'}"
    if not older or older == newest:
        return False, f"the repository has no {seen.get('requested') or 'version'} older than {newest}"
    if pinned != older or seen.get("pin") != "exit=0":
        return False, f"expected to pin {older}, got {pinned or 'nothing'}"
    # Packages spell a prerelease 1.0.0~rc.1, and the binary reports 1.0.0-rc.1.
    if seen.get("binary", "").removeprefix("v") != re.sub(r"-\d+$", "", older).replace("~", "-"):
        return False, f"expected alpamon --version to report {older}, got {seen.get('binary')!r}"
    return True, f"installed {newest}, then {older}"


# --- Docker ---

def docker(*args, stderr=subprocess.STDOUT, **options):
    # In its own session, Ctrl-C does not reach the CLI. The daemon would still finish creating the container that an
    # interrupted "docker run" asked for, after the cleanup looked for it.
    return subprocess.run(["docker", *args], text=True, errors="replace", stdout=subprocess.PIPE, stderr=stderr,
                          start_new_session=True, **options)


def docker_checked(*args, **options):
    """Return stdout alone: the CLI can succeed and still warn on stderr."""
    result = docker(*args, stderr=subprocess.PIPE, **options)
    if result.returncode:
        raise MatrixError(f"docker {args[0]} failed:\n{(result.stdout + result.stderr).strip()}")
    return result.stdout.strip()


def cached_arch(image):
    return docker("image", "inspect", "--format", "{{.Architecture}}", image, stderr=subprocess.PIPE).stdout.strip()


def native_digest(image, arch):
    for manifest in json.loads(docker_checked("manifest", "inspect", image)).get("manifests", []):
        if (manifest["platform"]["os"], manifest["platform"]["architecture"]) == ("linux", arch):
            return f"{re.sub(r'(:[^:/@]+)?@.*', '', image)}@{manifest['digest']}"
    raise MatrixError(f"{image} has no linux/{arch} image")


def native_image(image, arch):
    """Return a name for the image that runs natively.

    Docker's classic image store holds one architecture per digest. With another one cached under the pinned digest,
    "docker run" emulates it, and "--platform" fails with "cannot overwrite digest". Only then is the registry asked
    for the digest of the native image, because each lookup counts toward its rate limit.
    """
    return image if cached_arch(image) in ("", arch) else native_digest(image, arch)


def build_tools():
    docker_checked("build", "-q", "-t", TOOLS_IMAGE, "-", input=(SCRIPTS / "client_matrix_tools.Dockerfile").read_text())


# --- Fixture ---

MAKE_KEYS = r"""
set -euo pipefail
export GNUPGHOME=$(mktemp -d)
for name in $NAMES; do
  gpg --batch --quiet --passphrase '' --quick-gen-key "Alpamon $name TEST KEY (DO NOT TRUST)" "$ALGORITHM" sign never
  gpg --batch --export "Alpamon $name TEST KEY (DO NOT TRUST)" > "/out/$name.gpg"
done
"""

BUILD_REPOSITORY = r"""
sign() {
  gpg --batch --yes --quiet --digest-algo SHA256 --local-user "Alpamon $SIGNER TEST KEY (DO NOT TRUST)" "$@"
}
cd /out/repo/apt/stable
for arch in amd64 arm64; do
  mkdir -p "dists/any/main/binary-$arch"
  apt-ftparchive --arch "$arch" packages pool > "dists/any/main/binary-$arch/Packages"
  gzip -9nk "dists/any/main/binary-$arch/Packages"
done
apt-ftparchive -o APT::FTPArchive::Release::Origin=alpamon-test -o APT::FTPArchive::Release::Label=alpamon-test \
  -o APT::FTPArchive::Release::Suite=any -o APT::FTPArchive::Release::Codename=any \
  -o APT::FTPArchive::Release::Architectures='amd64 arm64' -o APT::FTPArchive::Release::Components=main \
  release dists/any > /tmp/Release
mv /tmp/Release dists/any/Release
sign --clearsign -o dists/any/InRelease dists/any/Release
sign --armor --detach-sign -o dists/any/Release.gpg dists/any/Release
for arch in x86_64 aarch64; do
  createrepo_c --quiet "/out/repo/yum/stable/$arch"
  sign --armor --detach-sign "/out/repo/yum/stable/$arch/repodata/repomd.xml"
done
"""


def make_keys(out, names, algorithm="rsa4096", then=""):
    docker_checked("run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                   "-e", f"NAMES={' '.join(names)}", "-e", f"ALGORITHM={algorithm}", "-e", f"SIGNER={names[0]}",
                   "-v", f"{out}:/out", TOOLS_IMAGE, "bash", "-c", MAKE_KEYS + then)


def download_release(out, version):
    base, repo = f"{RELEASES}/v{version}", out / "repo"
    listed = fetch(f"{base}/alpamon-{version}-checksums.sha256", out / f"{version}.sha256").read_text()
    checksums = {name: digest for digest, name in (line.split() for line in listed.splitlines() if line)}
    wanted = {}
    for arch, rpm_arch in ARCHES.items():
        wanted[f"alpamon_{version}_linux_{arch}.deb"] = repo / "apt/stable/pool"
        wanted[f"alpamon-{version}-1.linux.{arch}.rpm"] = repo / "yum/stable" / rpm_arch
    for name, folder in wanted.items():
        verify_digest(fetch(f"{base}/{name}", folder / name), checksums.get(name), "sha256")


def fixture(options):
    out = options.out.resolve()
    if out.exists() and any(out.iterdir()):
        raise MatrixError(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    build_tools()
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda version: download_release(out, version), FIXTURE_VERSIONS))
    other = "next" if options.sign_with == "current" else "current"
    # The private keys exist only inside this container.
    make_keys(out, [options.sign_with, other], options.algorithm, BUILD_REPOSITORY)
    keys = b"".join((out / f"{name}.gpg").read_bytes() for name in ("current", "next"))
    (out / "keys.asc").write_bytes(armor(keys))
    print(f"Repository: {out / 'repo'}\nKey file: {out / 'keys.asc'}")


# --- Matrix ---

FIND_SIGNER = r"""
set -euo pipefail
cd "$(mktemp -d)"
# The server container may still be starting.
curl -fsSL --retry 10 --retry-delay 1 --retry-connrefused "$BASE/apt/$PREFIX/dists/any/InRelease" -o InRelease
curl -fsSL "$BASE/yum/$PREFIX/$ARCH/repodata/repomd.xml" -o repomd.xml
curl -fsSL "$BASE/yum/$PREFIX/$ARCH/repodata/repomd.xml.asc" -o repomd.xml.asc
for (( i = 0; i < COUNT; i++ )); do
  ! gpgv --keyring "/srv/work/split/$i.gpg" InRelease 2>/dev/null >&2 || echo "apt $i"
  ! gpgv --keyring "/srv/work/split/$i.gpg" repomd.xml.asc repomd.xml 2>/dev/null >&2 || echo "yum $i"
done
"""


@contextmanager
def held_stop_signals():
    """Deliver an interrupt only after the block, where the cleanup knows everything that the block created."""
    signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)


def handle_stop_signals(handler):
    for number in STOP_SIGNALS:
        signal.signal(number, handler)


def interrupt(_number, _frame):
    """Raise once: a second interrupt would cut the cleanup short."""
    handle_stop_signals(signal.SIG_IGN)
    raise KeyboardInterrupt


class Matrix:
    def __init__(self, options, work, logs):
        self.options, self.work, self.logs = options, work, logs
        self.id = f"alpamon-client-matrix-{uuid.uuid4().hex[:8]}"
        self.base = options.url.rstrip("/") if options.url else "http://repo/repo"
        self.lock = threading.Lock()
        self.lines = []
        self.pins = {}
        self.cancelled = threading.Event()
        self.arch = docker_checked("version", "--format", "{{.Server.Arch}}")
        if self.arch not in ARCHES:
            raise MatrixError(f"alpamon has no packages for {self.arch}")

    def say(self, status, target, case, text):
        line = f"{status:<4}  {target:<18}  {case:<11}  {text}"
        with self.lock:
            self.lines.append(line)
            print(line, flush=True)

    def start(self):
        build_tools()
        mounts = ["-v", f"{self.work}:/srv/work:ro"]
        if self.options.dir:
            mounts += ["-v", f"{self.options.dir.resolve()}:/srv/repo:ro"]
        with held_stop_signals():
            docker_checked("network", "create", self.id)
            docker_checked("run", "-d", "--name", f"{self.id}-repo", "--network", self.id, "--network-alias", "repo",
                           *mounts, TOOLS_IMAGE, "python3", "-m", "http.server", "80", "--directory", "/srv")

    def remove_containers(self):
        # A failure here must not hide the error that led to the cleanup, nor stop the rest of it.
        names = docker("ps", "-aq", "--filter", f"name={self.id}", stderr=subprocess.PIPE).stdout.split()
        if names:
            docker("rm", "-f", *names)

    def stop(self):
        self.remove_containers()
        for name in self.options.target:
            docker("rmi", "-f", f"{self.id}:{name}")
        docker("network", "rm", self.id)

    def write_keys(self):
        given = self.options.key_file.read_bytes()
        keys = split_keys(dearmor(given))
        split = self.work / "split"
        split.mkdir()
        for index, key in enumerate(keys):
            (split / f"{index}.gpg").write_bytes(key)
        found = docker_checked("exec", "-e", f"BASE={self.base}", "-e", f"PREFIX={self.options.prefix}",
                               "-e", f"ARCH={ARCHES[self.arch]}", "-e", f"COUNT={len(keys)}", f"{self.id}-repo",
                               "bash", "-c", FIND_SIGNER)
        signers = {kind: {int(line.split()[1]) for line in found.splitlines() if line.startswith(kind)}
                   for kind in ("apt", "yum")}
        if len(signers["apt"]) != 1 or signers["apt"] != signers["yum"]:
            raise MatrixError("Expected one key in the key file to have signed both the apt and yum metadata, "
                              f"got apt {sorted(signers['apt'])} and yum {sorted(signers['yum'])}")
        signer = signers["apt"].pop()
        spare = b""
        if len(keys) == 1:
            make_keys(split, ["spare"])
            spare = (split / "spare.gpg").read_bytes()
        print(f"The metadata is signed by key {signer + 1} of {len(keys)} in the key file.")
        if spare:
            print("The key file holds one key, so second-key and untrusted use a throwaway key as the other one.")
        folder = self.work / "keys"
        folder.mkdir()
        for case, (binary, armored) in case_key_files(given, keys, signer, spare).items():
            for suffix, data in (("gpg", binary), ("asc", armored)):
                (folder / f"{case}.{suffix}").write_bytes(data)
                self.pins[case, suffix] = hashlib.sha256(data).hexdigest()

    def pull(self, image):
        """Pull ahead of "docker run", which the cleanup cannot stop before its container exists."""
        if cached_arch(image):
            return
        with subprocess.Popen(["docker", "pull", "-q", image], text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, start_new_session=True) as process:
            output = "stopped"
            for _ in range(CASE_TIMEOUT):
                if self.cancelled.is_set():
                    break
                try:
                    output, _ = process.communicate(timeout=1)
                    break
                except subprocess.TimeoutExpired:
                    pass
            process.kill()
        if process.returncode:
            raise MatrixError(f"docker pull failed:\n{output.strip()}")

    def container(self, name, target, image, mode, env, *flags):
        args = ["run", *flags, "--name", name, "--network", self.id, "--entrypoint", "/bin/bash",
                "-v", f"{SCRIPTS / 'client_matrix_target.sh'}:/target.sh:ro", "-e", f"FAMILY={target.family}"]
        for key, value in env.items():
            args += ["-e", f"{key}={value}"]
        if self.cancelled.is_set():
            raise MatrixError("cancelled")
        try:
            result = docker(*args, image, "/target.sh", mode, timeout=CASE_TIMEOUT)
            return result.returncode, result.stdout
        except subprocess.TimeoutExpired as expired:
            docker("rm", "-f", name)
            output = (expired.stdout or b"").decode(errors="replace")
            return 124, f"{output}\nTimed out after {CASE_TIMEOUT} seconds\n"

    def run_target(self, name):
        target = TARGETS[name]
        cases = JUDGED_CASES + (("gpgkey-only",) if target.family == "suse" else ())
        prepared, image = f"{self.id}-{name}-prepare", f"{self.id}:{name}"
        try:
            base = native_image(target.image, self.arch)
            self.pull(base)
            status, output = self.container(prepared, target, base, "prepare", {})
        except MatrixError as error:
            status, output = 1, str(error)
        (self.logs / f"{name}-prepare.log").write_text(output)
        if status == 0 and not self.cancelled.is_set():
            committed = docker("commit", prepared, image)
            status, output = committed.returncode, committed.stdout
        docker("rm", "-f", prepared)
        if self.cancelled.is_set():
            return False
        if status:
            reason = (output.strip().splitlines() or ["no output"])[-1]
            for case in JUDGED_CASES:
                self.say("FAIL", name, case, f"could not prepare the container: {reason}")
            return False
        passed, warnings = True, []
        for case in cases:
            key_case = "trusted" if case == "gpgkey-only" else case
            suffix = "gpg" if target.family == "apt" else "asc"
            env = {"CASE": case, "BASE": self.base, "PREFIX": self.options.prefix,
                   "OLDER_VERSION": self.options.older_version or "",
                   "KEY_URL": f"http://repo/work/keys/{key_case}.{suffix}", "KEY_SHA256": self.pins[key_case, suffix]}
            _, output = self.container(f"{self.id}-{name}-{case}", target, image, "case", env, "--rm")
            (self.logs / f"{name}-{case}.log").write_text(output)
            if self.cancelled.is_set():
                return False
            ok, reason = judge(target, key_case, output)
            if case == "trusted":
                self.say("INFO", name, "client", facts(output).get("client", "unknown"))
            if case in JUDGED_CASES:
                self.say("PASS" if ok else "FAIL", name, case, reason)
                passed = passed and ok
            else:
                self.say("INFO", name, case, f"{'works' if ok else 'does not work'}: {reason}")
            # A refusal is itself worded as a warning about the key.
            if case != "untrusted":
                warnings += [(case, line) for line in key_warnings(output)]
        for case, line in warnings:
            self.say("WARN", name, case, line)
        if not warnings:
            self.say("INFO", name, "warnings", "none about keys, signatures or algorithms" if passed
                     else "none seen, but a case failed")
        return passed

    def run(self):
        try:
            self.start()
            self.write_keys()
            with ThreadPoolExecutor(self.options.parallel) as pool:
                futures = []
                try:
                    with held_stop_signals():
                        futures += [pool.submit(self.run_target, name) for name in self.options.target]
                    return all([future.result() for future in futures])
                except BaseException:
                    self.cancelled.set()
                    for future in futures:
                        future.cancel()
                    # A worker can start one more container after the first pass.
                    while wait(futures, timeout=1).not_done:
                        self.remove_containers()
                    raise
        finally:
            handle_stop_signals(signal.SIG_IGN)
            self.stop()


def run(options):
    logs = (options.logs or Path(tempfile.mkdtemp(prefix="client-matrix-logs-"))).resolve()
    logs.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="client-matrix-")).resolve()
    work.chmod(0o755)
    try:
        matrix = Matrix(options, work, logs)
        passed = matrix.run()
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"Logs: {logs}")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as stream:
            stream.write("```text\n" + "\n".join(sorted(matrix.lines, key=lambda line: line[6:24])) + "\n```\n")
    return passed


def parse(arguments):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("fixture", help="build a signed test repository")
    build.add_argument("--out", type=Path, required=True)
    build.add_argument("--sign-with", choices=("current", "next"), default="current")
    build.add_argument("--algorithm", default="rsa4096", help="gpg key algorithm (default: rsa4096)")
    check = commands.add_parser("run", help="run the matrix")
    source = check.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="repository base URL")
    source.add_argument("--dir", type=Path, help="repository directory to serve over HTTP")
    check.add_argument("--key-file", type=Path, required=True, help="public keys, armored or binary")
    check.add_argument("--prefix", default="stable", help="path under apt/ and yum/ (default: stable)")
    check.add_argument("--older-version", help="version to pin (default: the second newest)")
    check.add_argument("--target", action="append", choices=TARGETS, help="limit the run; repeatable")
    check.add_argument("--parallel", type=int, default=4, help="targets to run at once (default: 4)")
    check.add_argument("--logs", type=Path, help="log directory (default: a new temporary one)")
    options = parser.parse_args(arguments)
    if options.command == "run":
        options.target = list(dict.fromkeys(options.target or TARGETS))
        if options.url and not re.fullmatch(r"https?://[A-Za-z0-9._~:/-]+", options.url):
            parser.error("--url must be an http or https URL")
        if not re.fullmatch(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", options.prefix):
            parser.error("--prefix must be a relative path")
        if options.older_version and not re.fullmatch(r"[0-9][A-Za-z0-9.~+_-]*", options.older_version):
            parser.error("--older-version must be a package version")
        if options.parallel < 1:
            parser.error("--parallel must be at least 1")
        if options.dir and not options.dir.is_dir():
            parser.error("--dir must be a directory")
    return options


def main(arguments=None):
    options = parse(arguments)
    handle_stop_signals(interrupt)
    # It would make Docker pull, build and run for another architecture than the server's.
    os.environ.pop("DOCKER_DEFAULT_PLATFORM", None)
    try:
        if options.command == "fixture":
            fixture(options)
            return 0
        return 0 if run(options) else 1
    except (MatrixError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
