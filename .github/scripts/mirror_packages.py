"""Verify and mirror a complete Packagecloud channel without altering its signed bytes."""

import base64
import bz2
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote
import xml.etree.ElementTree as ET
import zlib

CHANNELS = {
    "stable": ("alpamon", "45EEEFC6B61A4E5D6470FEB11AB4A4C1C4261A52"),
    "latest": ("alpamon-latest", "92211134CC9DB56E46A46401EBD7E931E557DF3F"),
    "dev": ("alpamon-dev", "470EC599EE6D4B1B789370A012AB73ADDAA0DBA6"),
}
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
PUBLIC = "https://packages.alpacax.com"
POOL_CACHE = "public, max-age=31536000, immutable"
INDEX_CACHE = "public, max-age=60"
PATH = re.compile(r"[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*(?:/[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*)*")
TAG = re.compile(r"v?(\d+\.\d+\.\d+)(?:-([A-Za-z0-9.-]+))?(?:\+([A-Za-z0-9.-]+))?")
REPOMD = "{http://linux.duke.edu/metadata/repo}"
PRIMARY = "{http://linux.duke.edu/metadata/common}"
CHECKSUMS = {"sha": "sha1", "sha256": "sha256", "sha512": "sha512"}


def digest(path, kind="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, kind).hexdigest()


def fetch(url, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    redirects = ["--max-redirs", "0"] if url.startswith(PUBLIC + "/") else []
    subprocess.run(["curl", "-fLsS", "--proto", "=https", "--proto-redir", "=https",
                    *redirects, "--max-time", "180", "--output", target, url], check=True)
    return target


def verify_digest(path, expected, kind):
    if digest(path, kind) != expected:
        raise ValueError(f"{kind} mismatch for {path.name}")


def keyring(source, pinned, staging):
    armored = fetch(f"{source}/gpgkey", staging / "RPM-GPG-KEY-alpacax")
    home = staging / "gpg"
    home.mkdir(mode=0o700, exist_ok=True)
    options = ("gpg", "--homedir", home, "--batch")
    output = subprocess.check_output([*options, "--with-colons", "--show-keys", armored], text=True)
    records = [line.split(":") for line in output.splitlines()]
    primaries = [records[index + 1][9] for index, record in enumerate(records)
                 if record[0] == "pub" and index + 1 < len(records) and records[index + 1][0] == "fpr"]
    if primaries != [pinned] or any(record[0] in ("sec", "ssb") for record in records):
        raise ValueError(f"Packagecloud key for channel {os.environ['CHANNEL']} changed: "
                         f"expected {pinned}, got {', '.join(primaries) or 'no primary'}")
    binary = staging / "alpacax-archive-keyring.gpg"
    subprocess.run([*options, "--dearmor", "--output", binary, armored], check=True)
    return binary, armored


@dataclass(frozen=True)
class Package:
    key: str
    name: str
    version: str
    arch: str
    checksum: str
    algorithm: str


class Snapshot:
    def __init__(self, staging, channel, origin, key):
        self.staging = staging
        self.channel = channel
        self.origin = origin
        self.key = key
        self.packages = {}
        self.by_hash = {}
        self.index_data = {}
        self.indexes = {}

    def get(self, key):
        if not PATH.fullmatch(key):
            raise ValueError(f"Invalid repository path: {key!r}")
        if self.origin == PUBLIC:
            url = f"{PUBLIC}/{key}"
        else:
            parts = key.split("/")
            if parts[0] == "apt":
                url = f"{self.origin}/any/" + "/".join(parts[2:])
            else:
                url = f"{self.origin}/rpm_any/rpm_any/" + "/".join(parts[2:])
        return fetch(url, self.staging / key)

    def add(self, package):
        if self.packages.setdefault(package.key, package) != package:
            raise ValueError(f"Conflicting package records for {package.key}")

    def verify_signature(self, *files, clear=False):
        options = ("gpgv", "--keyring", self.key)
        if clear:
            return subprocess.check_output([*options, "--output", "-", *files], stderr=subprocess.DEVNULL)
        subprocess.run([*options, *files], check=True, stderr=subprocess.DEVNULL)

    def apt(self):
        prefix = f"apt/{self.channel}/"
        dist = prefix + "dists/any/"
        inrelease, release, signature = [self.get(dist + name) for name in ("InRelease", "Release", "Release.gpg")]
        signed = self.verify_signature(inrelease, clear=True)
        self.verify_signature(signature, release)
        # OpenPGP cleartext signing removes trailing horizontal whitespace.
        if [line.rstrip(b" \t") for line in signed.splitlines()] != [
            line.rstrip(b" \t") for line in release.read_bytes().splitlines()
        ]:
            raise ValueError("APT Release and InRelease describe different snapshots")
        if b"Acquire-By-Hash: yes\n" not in signed:
            raise ValueError("APT snapshot does not advertise by-hash")
        section = signed.decode().split("\nSHA256:\n", 1)[1].splitlines()
        hashes = {parts[2]: parts[0] for line in section if line.startswith(" ") and len(parts := line.split()) == 3}
        for arch in ARCHES:
            binary = f"main/binary-{arch}/"
            index = "Packages"
            canonical = None
            for suffix, decompress in (("", bytes), (".gz", gzip.decompress), (".bz2", bz2.decompress)):
                name = index + suffix
                expected = hashes[binary + name]
                if not re.fullmatch(r"[a-f0-9]{64}", expected):
                    raise ValueError(f"Invalid APT index digest for {arch} {name}")
                alias = dist + binary + name
                immutable = dist + binary + "by-hash/SHA256/" + expected
                path = self.get(immutable)
                verify_digest(path, expected, "sha256")
                if self.origin == PUBLIC:
                    verify_digest(self.get(alias), expected, "sha256")
                self.by_hash[immutable] = path
                self.indexes[alias] = path
                data = decompress(path.read_bytes())
                if canonical is None:
                    canonical = data
                elif data != canonical:
                    raise ValueError(f"APT Packages variants disagree for {arch}")
            for stanza in canonical.decode().split("\n\n"):
                fields = dict(line.split(": ", 1) for line in stanza.splitlines() if ": " in line and not line[0].isspace())
                if not fields:
                    continue
                name = fields["Filename"]
                if not name.startswith("pool/") or not name.endswith(".deb") or not PATH.fullmatch(name):
                    raise ValueError(f"Invalid APT package path: {name!r}")
                native_arch = fields["Architecture"]
                if native_arch not in (arch, "all"):
                    raise ValueError(f"Wrong DEB architecture for {name}")
                self.add(Package(prefix + name, fields["Package"], fields["Version"],
                                 native_arch, fields["SHA256"], "sha256"))
        for path in (release, signature, inrelease):
            self.indexes[dist + path.name] = path

    def yum(self, arch):
        prefix = f"yum/{self.channel}/{arch}/"
        root = self.get(prefix + "repodata/repomd.xml")
        signature = self.get(prefix + "repodata/repomd.xml.asc")
        self.verify_signature(signature, root)
        primary = None
        for entry in ET.parse(root).getroot().findall(REPOMD + "data"):
            location = entry.find(REPOMD + "location").attrib["href"]
            if not location.startswith("repodata/") or location in ("repodata/repomd.xml", "repodata/repomd.xml.asc"):
                raise ValueError(f"Invalid repodata path: {location!r}")
            key = prefix + location
            path = self.get(key)
            sums = {element.attrib["type"]: element.text for element in entry.findall(REPOMD + "checksum")}
            if "sha256" not in sums:
                raise ValueError(f"Missing SHA-256 for {location}")
            for kind, expected in sums.items():
                verify_digest(path, expected, CHECKSUMS[kind])
            self.index_data[key] = path
            if entry.attrib["type"] == "primary":
                primary = path
        if primary is None:
            raise ValueError(f"Missing RPM primary index for {arch}")
        with gzip.open(primary, "rb") as stream:
            packages = ET.parse(stream).getroot().findall(PRIMARY + "package")
        for package in packages:
            location = package.find(PRIMARY + "location").attrib["href"]
            if not PATH.fullmatch(location) or not location.endswith(".rpm") or location.startswith("repodata/"):
                raise ValueError(f"Invalid RPM package path: {location!r}")
            name = package.findtext(PRIMARY + "name")
            native_arch = package.findtext(PRIMARY + "arch")
            if native_arch not in (arch, "noarch"):
                raise ValueError(f"Wrong RPM architecture for {location}")
            version = package.find(PRIMARY + "version").attrib
            native = f"{version['ver']}-{version['rel']}"
            if version.get("epoch", "0") != "0":
                native = version["epoch"] + ":" + native
            checksum = package.find(PRIMARY + "checksum")
            self.add(Package(prefix + location, name, native, native_arch, checksum.text,
                             CHECKSUMS[checksum.attrib["type"]]))
        for path in (signature, root):
            self.indexes[prefix + "repodata/" + path.name] = path

    def load(self):
        self.apt()
        for arch in ARCHES.values():
            self.yum(arch)
        return self

    def release(self, tag, required=False):
        if not tag:
            return {}
        version, prerelease, metadata = TAG.fullmatch(tag).groups()
        deb = version + ("~" + prerelease if prerelease else "")
        rpm = version + ("~" + prerelease.replace("-", "_") if prerelease else "")
        if metadata:
            deb += "+" + metadata
            rpm += "+" + metadata
        rpm += "-1"
        release = tag.removeprefix("v")
        found = {}
        for deb_arch, rpm_arch in ARCHES.items():
            for ext, native, arch, name in (
                ("deb", deb, deb_arch, f"alpamon_{release}_linux_{deb_arch}.deb"),
                ("rpm", rpm, rpm_arch, f"alpamon-{release}-1.linux.{deb_arch}.rpm"),
            ):
                variants = [record for record in self.packages.values()
                            if record.key.endswith("." + ext) and record.name == "alpamon"
                            and record.version == native and record.arch == arch]
                if len(variants) != 1:
                    if required:
                        raise ValueError(f"Expected one Alpamon {native} {arch} {ext} in the index")
                    return {}
                found[name] = variants[0]
        return found

    def fetch_pool(self):
        def download(package):
            path = self.get(package.key)
            verify_digest(path, package.checksum, package.algorithm)
        with ThreadPoolExecutor(max_workers=6) as workers:
            for _ in workers.map(download, self.packages.values()):
                pass

    def verify_release_manifest(self, tag):
        name = f"alpamon-{tag.removeprefix('v')}-checksums.sha256"
        url = f"https://github.com/alpacax/alpamon/releases/download/{quote(tag, safe='')}/{name}"
        manifest = fetch(url, self.staging / name)
        entries = {}
        for line in manifest.read_text().splitlines():
            match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *]([^\s]+)", line)
            if not match or match[2] in entries:
                raise ValueError("Invalid or duplicate GitHub release manifest entry")
            entries[match[2]] = match[1].lower()
        for asset, package in self.release(tag, required=True).items():
            if asset not in entries:
                raise ValueError(f"Missing GitHub checksum for {asset}")
            verify_digest(self.staging / package.key, entries[asset], "sha256")


class Bucket:
    def __init__(self, name):
        self.name = name

    def s3(self, operation, *args, expected_errors=()):
        result = subprocess.run(["aws", "s3api", operation, "--bucket", self.name,
                                 "--output", "json", *args], capture_output=True, text=True)
        if result.returncode:
            if any(f"({code})" in result.stderr for code in expected_errors):
                return None
            raise ValueError(f"S3 {operation} failed for the package repository")
        return json.loads(result.stdout or "{}")

    def put(self, key, path, immutable=False):
        cache = POOL_CACHE if immutable else INDEX_CACHE
        args = ["--key", key, "--body", path, "--cache-control", cache]
        if not immutable:
            self.s3("put-object", *args)
            return
        sha256 = digest(path)
        current = self.s3("head-object", "--key", key, expected_errors=("403", "404", "Forbidden", "NotFound"))
        if current is None:
            created = self.s3("put-object", *args, "--if-none-match", "*", "--metadata", f"sha256={sha256}",
                              expected_errors=("PreconditionFailed", "ConditionalRequestConflict"))
            if created is not None:
                return
            current = self.s3("head-object", "--key", key)
        existing = current.get("Metadata", {}).get("sha256")
        if not existing:
            with tempfile.TemporaryDirectory(dir=path.parent) as temp:
                copy = Path(temp) / "existing"
                self.s3("get-object", "--key", key, copy)
                existing = digest(copy)
        if existing != sha256:
            raise ValueError(f"Write-once pool conflict for {key}")


SNAPSHOT_ERRORS = (ValueError, OSError, EOFError, KeyError, AttributeError, IndexError,
                   ET.ParseError, subprocess.CalledProcessError, zlib.error)


def ready_snapshot(staging, channel, origin, key, tag, deadline):
    while True:
        snapshot = Snapshot(staging, channel, origin, key).load()
        if not tag or snapshot.release(tag):
            return snapshot
        if time.monotonic() >= deadline:
            raise ValueError(f"Packagecloud indexing did not finish for {tag} on all four package targets")
        time.sleep(10)


def read_back(snapshot, staging, keyring_path, tag, production):
    deadline = time.monotonic() + 5 * 60
    while True:
        try:
            live = Snapshot(staging, snapshot.channel, PUBLIC, keyring_path).load()
            live.release(tag, required=True)
            if all(live.packages.get(key) == record for key, record in snapshot.packages.items()):
                return
        except SNAPSHOT_ERRORS:
            pass
        if time.monotonic() >= deadline:
            tag_arg = f" -f tag={tag}" if tag else ""
            ref = os.environ["GITHUB_REF_NAME"] if production else "dev"
            raise ValueError(f"Live signed indexes do not include the verified snapshot. "
                             f"Rerun: gh workflow run release.yml --ref {ref} -f channel={snapshot.channel}{tag_arg}")
        time.sleep(10)


def mirror():
    channel = os.environ["CHANNEL"]
    if channel not in CHANNELS:
        raise ValueError("Expected channel stable, latest or dev")
    tag = os.environ.get("MIRROR_TAG", "")
    if tag and not TAG.fullmatch(tag):
        raise ValueError("Expected a version tag")
    production = os.environ["GITHUB_REF"] != "refs/heads/dev"
    if not production and channel != "dev":
        raise ValueError("The rehearsal ref can mirror only the dev channel")
    bucket_name = os.environ["PACKAGE_BUCKET"]
    distribution = os.environ["PACKAGE_DISTRIBUTION_ID"]
    if not bucket_name or not distribution:
        raise ValueError("Missing mirror storage configuration")
    repo, pinned = CHANNELS[channel]
    source = f"https://packagecloud.io/alpacax/{repo}"
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
        root = Path(temp)
        binary, armored = keyring(source, pinned, root)
        deadline = time.monotonic() + 30 * 60
        for attempt in range(2):
            with tempfile.TemporaryDirectory(dir=root) as staging:
                try:
                    snapshot = ready_snapshot(Path(staging), channel, source, binary, tag, deadline)
                    snapshot.fetch_pool()
                    if os.environ["GITHUB_EVENT_NAME"] == "push":
                        snapshot.verify_release_manifest(tag)
                except SNAPSHOT_ERRORS:
                    if attempt:
                        raise
                    continue
                bucket = Bucket(bucket_name)
                for key in snapshot.packages:
                    bucket.put(key, snapshot.staging / key, immutable=True)
                for key, path in snapshot.by_hash.items():
                    bucket.put(key, path, immutable=True)
                for key, path in snapshot.index_data.items():
                    bucket.put(key, path)
                bucket.put(f"apt/{channel}/{binary.name}", binary)
                bucket.put(f"yum/{channel}/{armored.name}", armored)
                for key, path in snapshot.indexes.items():
                    bucket.put(key, path)
                subprocess.run(["aws", "cloudfront", "create-invalidation", "--distribution-id", distribution,
                                "--paths", f"/apt/{channel}/dists/*",
                                *(f"/yum/{channel}/{arch}/repodata/*" for arch in ARCHES.values())],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                read_back(snapshot, root / "live", binary, tag, production)
                report(channel, pinned, snapshot, tag, binary, armored)
                return


def report(channel, pinned, snapshot, tag, binary, armored):
    outputs = {"apt-key": base64.b64encode(binary.read_bytes()).decode(), "apt-sha256": digest(binary),
               "rpm-key": base64.b64encode(armored.read_bytes()).decode(), "rpm-sha256": digest(armored)}
    if tag:
        matches = snapshot.release(tag, required=True)
        outputs.update({"release-version": tag.removeprefix("v"),
                        "deb-version": next(p.version for p in matches.values() if p.key.endswith(".deb")),
                        "rpm-version": next(p.version for p in matches.values() if p.key.endswith(".rpm"))})
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        for key, value in outputs.items():
            stream.write(f"{key}={value}\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
        stream.write(f"Mirrored the `{channel}` channel with Packagecloud primary `{pinned}`.\n\n"
                     f"- APT key SHA-256 `{outputs['apt-sha256']}`\n"
                     f"- RPM key SHA-256 `{outputs['rpm-sha256']}`\n")


if __name__ == "__main__":
    try:
        mirror()
    except subprocess.CalledProcessError as error:
        sys.exit(f"Package mirror command failed ({Path(error.cmd[0]).name}, exit {error.returncode})")
    except SNAPSHOT_ERRORS as error:
        sys.exit(f"Package mirror failed: {error}")
