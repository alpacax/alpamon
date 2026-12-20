"""Verify and mirror a complete Packagecloud channel without altering its signed bytes."""

import base64
import bz2
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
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


@dataclass(frozen=True)
class ReleaseChecksums:
    repository: str
    deb_asset: str
    rpm_asset: str


@dataclass(frozen=True)
class Channel:
    repository: str
    prefix: str
    fingerprint: str
    key_files: tuple[str, str]
    published_key_files: tuple[str, str]
    package: str
    release_checksums: ReleaseChecksums | None = None
    deb_only: bool = False


ALPAMON_CHECKSUMS = ReleaseChecksums(
    "alpacax/alpamon", "alpamon_{version}_linux_{arch}.deb", "alpamon-{version}-1.linux.{arch}.rpm",
)
ALPAMON_PUBLISHED_KEYS = ("alpacax-archive-keyring.gpg", "RPM-GPG-KEY-alpacax")
CHANNELS = {
    "stable": Channel("alpacax/alpamon", "stable", "45EEEFC6B61A4E5D6470FEB11AB4A4C1C4261A52",
                      ("stable.gpg", "stable.asc"), ALPAMON_PUBLISHED_KEYS, "alpamon", ALPAMON_CHECKSUMS),
    "latest": Channel("alpacax/alpamon-latest", "latest", "92211134CC9DB56E46A46401EBD7E931E557DF3F",
                      ("latest.gpg", "latest.asc"), ALPAMON_PUBLISHED_KEYS, "alpamon", ALPAMON_CHECKSUMS),
    "dev": Channel("alpacax/alpamon-dev", "dev", "470EC599EE6D4B1B789370A012AB73ADDAA0DBA6",
                   ("dev.gpg", "dev.asc"), ALPAMON_PUBLISHED_KEYS, "alpamon", ALPAMON_CHECKSUMS),
    "cli": Channel("alpacax/alpacon", "cli", "64BDECB415582080CBA4406BC81B3F848E825C4F",
                   ("cli.gpg", "cli.asc"), ("alpacon-archive-keyring.gpg", "RPM-GPG-KEY-alpacon"),
                   "alpacon", ReleaseChecksums(
                       "alpacax/alpacon-cli", "alpacon_{version}_linux_{arch}.deb", "alpacon_{version}_linux_{arch}.rpm",
                   )),
    "cert-authority": Channel(
        "alpacax/alpamon-cert-authority", "cert-authority", "59F66BEED352623BF300876191D19EC1B70C73D0",
        ("cert-authority.gpg", "cert-authority.asc"),
        ("alpamon-cert-authority-archive-keyring.gpg", "RPM-GPG-KEY-alpamon-cert-authority"), "alpamon-cert-authority",
    ),
    "dhcp": Channel(
        "alpacax/alpamon-dhcp-plugin", "dhcp", "5F4F6BAB0BC86A312B2DA3EE179249695289F661",
        ("dhcp.gpg", "dhcp.asc"),
        ("alpamon-dhcp-plugin-archive-keyring.gpg", "RPM-GPG-KEY-alpamon-dhcp-plugin"), "alpamon-dhcp-plugin",
        deb_only=True,
    ),
    "dns": Channel(
        "alpacax/alpamon-dns-plugin", "dns", "8D37343CD51E03B9587319A632D4C8E5ECE3725B",
        ("dns.gpg", "dns.asc"),
        ("alpamon-dns-plugin-archive-keyring.gpg", "RPM-GPG-KEY-alpamon-dns-plugin"), "alpamon-dns-plugin",
    ),
    "power": Channel(
        "alpacax/alpamon-power-plugin", "power", "A5ABCF1C043297BBFFB78FB9F7B4F4E5F0DF8D21",
        ("power.gpg", "power.asc"),
        ("alpamon-power-plugin-archive-keyring.gpg", "RPM-GPG-KEY-alpamon-power-plugin"), "alpamon-power-plugin",
        deb_only=True,
    ),
    "proxy": Channel(
        "alpacax/alpamon-proxy-plugin", "proxy", "4E8AAC65995A4E5AA01761B1DF80651DD8F9AA21",
        ("proxy.gpg", "proxy.asc"),
        ("alpamon-proxy-plugin-archive-keyring.gpg", "RPM-GPG-KEY-alpamon-proxy-plugin"), "alpamon-proxy-plugin",
    ),
    "repository": Channel(
        "alpacax/alpamon-repository-plugin", "repository", "1E803D5DC79232237AAB9E53C28257CD0DF2BBA0",
        ("repository.gpg", "repository.asc"),
        ("alpamon-repository-plugin-archive-keyring.gpg", "RPM-GPG-KEY-alpamon-repository-plugin"),
        "alpamon-repository-plugin",
    ),
}
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
PUBLIC = "https://packages.alpacax.com"
POOL_CACHE = "public, max-age=31536000, immutable"
INDEX_CACHE = "public, max-age=60"
SIGNED_ROOTS = {"InRelease", "Release", "Release.gpg", "repomd.xml", "repomd.xml.asc"}
DETACHED_SIGNATURES = {"Release": ".gpg", "repomd.xml": ".asc"}
KEYS = Path(__file__).resolve().parents[1] / "package-keys"
PATH = re.compile(r"[A-Za-z0-9_~-][A-Za-z0-9._~-]*(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*")
TAG = re.compile(r"v?(\d+\.\d+\.\d+)(?:-([A-Za-z0-9.-]+))?")
APT_INDEX = re.compile(r"main/binary-([A-Za-z0-9-]+)/([^/]+)")
APT_OTHER_INDEX = re.compile(r"(?:Contents-[A-Za-z0-9-]+|main/source/Sources)(?:\.gz|\.bz2)?")
APT_OPEN = {"Packages": open, "Packages.gz": gzip.open, "Packages.bz2": bz2.open}
REPOMD = "{http://linux.duke.edu/metadata/repo}"
PRIMARY = "{http://linux.duke.edu/metadata/common}"
CHECKSUMS = {"sha": "sha1", "sha256": "sha256", "sha512": "sha512"}


class FetchError(ValueError):
    def __init__(self, url, status):
        super().__init__(f"Failed to fetch {url} (HTTP {status})")
        self.status = status


class S3Error(ValueError):
    def __init__(self, message, *, code=None):
        super().__init__(message)
        self.code = code


class SnapshotMismatch(ValueError):
    pass


def digest(path, kind="sha256"):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, kind).hexdigest()


def fetch(url, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    redirects = ["--max-redirs", "0"] if url.startswith(PUBLIC + "/") else []
    response = subprocess.run(["curl", "-fLsS", "--proto", "=https", "--proto-redir", "=https", *redirects,
                               "--retry", "3", "--retry-all-errors", "--retry-max-time", "180", "--max-time", "180",
                               "--write-out", "%{http_code}", "--output", target, url], capture_output=True, text=True)
    if response.returncode:
        raise FetchError(url, response.stdout.strip() or "000")
    return target


def verify_digest(path, expected, kind):
    if digest(path, kind) != expected:
        raise ValueError(f"{kind} mismatch for {path.name}")


def apt_by_hash(key, checksum):
    return key.rsplit("/", 1)[0] + "/by-hash/SHA256/" + checksum


def keyring(config, channel, staging):
    binary, armored = (KEYS / name for name in config.key_files)
    pinned = config.fingerprint
    served = digest(fetch(f"https://packagecloud.io/{config.repository}/gpgkey", staging / "served.asc"))
    expected = digest(armored)
    if served != expected:
        raise ValueError(f"Packagecloud key for channel {channel} changed (served sha256 {served}, pinned {expected})")
    home = staging / "gpg"
    home.mkdir(mode=0o700, exist_ok=True)
    options = ("gpg", "--homedir", home, "--batch")
    output = subprocess.check_output([*options, "--with-colons", "--show-keys", armored], text=True)
    records = [line.split(":") for line in output.splitlines()]
    primaries = [records[index + 1][9] for index, record in enumerate(records)
                 if record[0] == "pub" and index + 1 < len(records) and records[index + 1][0] == "fpr"]
    if primaries != [pinned] or any(record[0] in ("sec", "ssb") for record in records):
        raise ValueError(f"Packagecloud key for channel {channel} changed: expected {pinned}, "
                         f"got {', '.join(primaries) or 'no primary'}")
    unpacked = subprocess.check_output([*options, "--dearmor", "--output", "-", armored])
    if unpacked != binary.read_bytes():
        raise ValueError(f"Committed key formats differ for channel {channel}")
    return binary, armored


def rpm_location(entry, namespace):
    locations = entry.findall(namespace + "location")
    if len(locations) != 1:
        raise ValueError("Expected one location in the RPM metadata entry")
    location = locations[0]
    if "{http://www.w3.org/XML/1998/namespace}base" in location.attrib:
        raise ValueError("RPM metadata location uses xml:base")
    return location.attrib["href"]


def gpgv(key, *args):
    return subprocess.run(["gpgv", "--keyring", key, "--status-fd", "2", *args],
                          check=True, capture_output=True).stdout


def verify_signature(key, *files):
    gpgv(key, *files)


def verified_inrelease(key, path):
    return gpgv(key, "--output", "-", path)


def inrelease_date(signed):
    date = next((line[6:] for line in signed.decode().splitlines() if line.startswith("Date: ")), "")
    timestamp = parsedate_to_datetime(date)
    if timestamp.utcoffset() is None:
        raise ValueError("APT Release Date must include a time zone")
    return timestamp


def repomd_timestamp(entries):
    return max(int(entry.findtext(REPOMD + "timestamp", "")) for entry in entries)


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
        self.config = CHANNELS[channel]
        self.origin = origin
        self.key = key
        self.packages = {}
        self.additional_apt_indexes = {}
        self.by_hash = {}
        self.index_data = {}
        self.indexes = {}
        self.rpm_timestamps = {}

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

    def apt(self):
        prefix = f"apt/{self.config.prefix}/"
        dist = prefix + "dists/any/"
        inrelease, release, signature = [self.get(dist + name) for name in ("InRelease", "Release", "Release.gpg")]
        signed = verified_inrelease(self.key, inrelease)
        verify_signature(self.key, signature, release)
        # OpenPGP cleartext signing removes trailing horizontal whitespace.
        if [line.rstrip(b" \t") for line in signed.splitlines()] != [
            line.rstrip(b" \t") for line in release.read_bytes().splitlines()
        ]:
            raise SnapshotMismatch("APT Release and InRelease describe different snapshots")
        if b"Acquire-By-Hash: yes\n" not in signed:
            raise ValueError("APT snapshot does not advertise by-hash")
        self.apt_date = inrelease_date(signed)
        section = signed.decode().split("\nSHA256:\n", 1)[1].splitlines()
        hashes = {}
        for line in section:
            if not line.startswith(" "):
                break
            checksum, size, name = line.split()
            if name in hashes:
                raise ValueError(f"Duplicate APT checksum for {name}")
            hashes[name] = (checksum, int(size))
        for name, (checksum, size) in hashes.items():
            index = APT_INDEX.fullmatch(name)
            if index and index[2] in APT_OPEN:
                arch = index[1]
            elif APT_OTHER_INDEX.fullmatch(name):
                arch = None
            else:
                raise ValueError(f"Unsupported APT Release entry: {name}")
            if not re.fullmatch(r"[a-f0-9]{64}", checksum) or size < 0:
                raise ValueError(f"Invalid APT index checksum or size for {name}")
            if arch not in ARCHES:
                self.additional_apt_indexes[dist + name] = (arch, checksum, size)
        for arch in ARCHES:
            binary = f"main/binary-{arch}/"
            index = "Packages"
            canonical = None
            for suffix, decompress in (("", bytes), (".gz", gzip.decompress), (".bz2", bz2.decompress)):
                name = index + suffix
                expected, size = hashes[binary + name]
                alias = dist + binary + name
                immutable = apt_by_hash(alias, expected)
                path = self.get(immutable)
                verify_digest(path, expected, "sha256")
                if path.stat().st_size != size:
                    raise ValueError(f"Wrong APT archive size for {alias}")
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
        prefix = f"yum/{self.config.prefix}/{arch}/"
        root = self.get(prefix + "repodata/repomd.xml")
        signature = self.get(prefix + "repodata/repomd.xml.asc")
        verify_signature(self.key, signature, root)
        primary = None
        metadata = ET.parse(root).getroot()
        entries = metadata.findall(REPOMD + "data")
        self.rpm_timestamps[arch] = repomd_timestamp(entries)
        for entry in entries:
            location = rpm_location(entry, REPOMD)
            if not location.startswith("repodata/") or location in ("repodata/repomd.xml", "repodata/repomd.xml.asc"):
                raise ValueError(f"Invalid repodata path: {location!r}")
            key = prefix + location
            path = self.get(key)
            sums = {element.attrib["type"]: element.text for element in entry.findall(REPOMD + "checksum")}
            if "sha256" not in sums:
                raise ValueError(f"Missing SHA-256 for {location}")
            prefix_hash, separator, _ = path.name.partition("-")
            if not separator or prefix_hash not in sums.values():
                raise ValueError(f"Filename hash does not match repomd checksum for {location}")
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
            location = rpm_location(package, PRIMARY)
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
        for path in (root, signature):
            self.indexes[prefix + "repodata/" + path.name] = path

    def load(self):
        self.apt()
        if self.config.deb_only:
            return self
        for arch in ARCHES.values():
            self.yum(arch)
            if not any(p.name == self.config.package and p.arch == arch and p.key.endswith(".rpm")
                       for p in self.packages.values()):
                raise ValueError(f"No {self.config.package} RPMs for {arch}")
        return self

    def verify_additional_apt_indexes(self):
        def verify(entry):
            key, (arch, checksum, size) = entry
            try:
                # Packagecloud does not serve by-hash URLs for every listed index.
                path = self.get(key)
                verify_digest(path, checksum, "sha256")
                if path.stat().st_size != size:
                    raise ValueError("Wrong archive size")
                if arch is not None:
                    with APT_OPEN[path.name](path, "rb") as stream:
                        if stream.read(1):
                            raise ValueError(f"APT architecture {arch} needs mirroring")
            except SNAPSHOT_ERRORS as error:
                raise ValueError(f"APT index {key} did not verify: {error}") from error
            return key, checksum, path

        with ThreadPoolExecutor(max_workers=6) as workers:
            for key, checksum, path in workers.map(verify, self.additional_apt_indexes.items()):
                self.indexes[key] = path
                self.by_hash[apt_by_hash(key, checksum)] = path

    def release(self, tag, required=False):
        if not tag:
            return {}
        version, prerelease = TAG.fullmatch(tag).groups()
        deb = version + ("~" + prerelease if prerelease else "")
        rpm = version + ("~" + prerelease.replace("-", "_") if prerelease else "")
        rpm += "-1"
        found = {}
        for deb_arch, rpm_arch in ARCHES.items():
            for ext, native, arch in (("deb", deb, deb_arch), ("rpm", rpm, rpm_arch)):
                if ext == "rpm" and self.config.deb_only:
                    continue
                variants = [record for record in self.packages.values()
                            if record.key.endswith("." + ext) and record.name == self.config.package
                            and record.version == native and record.arch == arch]
                if len(variants) != 1:
                    if required:
                        raise ValueError(f"Expected one {self.config.package.capitalize()} {native} {arch} {ext} in the index")
                    return {}
                found[ext, deb_arch] = variants[0]
        return found

    def fetch_pool(self):
        def download(package):
            path = self.get(package.key)
            verify_digest(path, package.checksum, package.algorithm)
        with ThreadPoolExecutor(max_workers=6) as workers:
            for _ in workers.map(download, self.packages.values()):
                pass

    def verify_release_manifest(self, tag):
        config = self.config.release_checksums
        if config is None:
            return
        version = tag.removeprefix("v")
        name = f"{self.config.package}-{version}-checksums.sha256"
        url = f"https://github.com/{config.repository}/releases/download/{quote(tag, safe='')}/{name}"
        manifest = fetch(url, self.staging / name)
        entries = {}
        for line in manifest.read_text().splitlines():
            match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *]([^\s]+)", line)
            if not match or match[2] in entries:
                raise ValueError("Invalid or duplicate GitHub release manifest entry")
            entries[match[2]] = match[1].lower()
        templates = {"deb": config.deb_asset, "rpm": config.rpm_asset}
        for (ext, arch), package in self.release(tag, required=True).items():
            asset = templates[ext].format(version=version, arch=arch)
            if asset not in entries:
                raise ValueError(f"Missing GitHub checksum for {asset}")
            verify_digest(self.staging / package.key, entries[asset], "sha256")


class Bucket:
    def __init__(self, name):
        self.name = name

    def s3(self, operation, *args, expected_errors=()):
        environment = {**os.environ, "AWS_MAX_ATTEMPTS": "1"} if operation == "put-object" else None
        result = subprocess.run(["aws", "s3api", operation, "--bucket", self.name,
                                 "--output", "json", *args], capture_output=True, text=True, env=environment)
        if result.returncode:
            if any(f"({code})" in result.stderr for code in expected_errors):
                return None
            code = re.search(r"\(([A-Za-z0-9]+)\) when calling", result.stderr)
            raise S3Error(f"S3 {operation} failed for the package repository", code=code[1] if code else None)
        return json.loads(result.stdout or "{}")

    def has_object(self, key):
        listing = self.s3("list-objects-v2", "--prefix", key, "--max-keys", "1", "--no-paginate")
        return any(item["Key"] == key for item in listing.get("Contents", []))

    def get(self, key, path, *, allow_missing=False):
        path.parent.mkdir(parents=True, exist_ok=True)
        # A role with prefix-scoped listing can receive 403 rather than 404 for a missing key.
        missing = ("403", "404", "AccessDenied", "Forbidden", "NoSuchKey", "NotFound") if allow_missing else ()
        if self.s3("get-object", "--key", key, path, expected_errors=missing) is not None:
            return path
        if self.has_object(key):
            raise S3Error(f"Could not read the existing package repository object {key}")
        return None

    def put(self, key, path, immutable=False, attempts=1):
        cache = INDEX_CACHE
        if key.rsplit("/", 1)[-1] in SIGNED_ROOTS:
            if immutable:
                raise ValueError(f"Signed index root must remain mutable: {key}")
            cache = "no-cache"
        elif immutable:
            cache = POOL_CACHE
        # Use a single s3api put-object: multipart UploadPart cannot carry the bucket policy's If-None-Match condition.
        args = ["--key", key, "--body", path, "--cache-control", cache, "--checksum-algorithm", "SHA256"]
        for attempt in range(attempts):
            try:
                self.put_once(key, path, args, immutable)
                return
            except S3Error:
                if attempt + 1 == attempts:
                    raise

    def put_signed_pair(self, key, path, signature_key, signature_path, backup):
        previous_root = self.get(key, backup / key, allow_missing=True)
        previous_signature = None
        if previous_root is not None:
            previous_signature = self.get(signature_key, backup / signature_key, allow_missing=True)
        if previous_signature is None:
            # Publish the signature first when there is no complete pair to restore.
            self.put(signature_key, signature_path, attempts=3)
            self.put(key, path, attempts=3)
            return
        try:
            self.put(key, path, attempts=3)
            self.put(signature_key, signature_path, attempts=3)
        except (OSError, ValueError) as upload_error:
            # S3 may have stored a PUT even when the client reports failure.
            restore_errors = []
            for restore_key, previous in ((signature_key, previous_signature), (key, previous_root)):
                try:
                    self.put(restore_key, previous, attempts=3)
                except (OSError, ValueError) as restore_error:
                    restore_errors.append(f"{restore_key}: {restore_error}")
            if restore_errors:
                detail = ", ".join(restore_errors)
                raise S3Error(f"{upload_error}. Restore failed ({detail}). {key} and {signature_key} "
                              "may be inconsistent. Rerun the workflow to repair them.") from upload_error
            raise

    def put_once(self, key, path, args, immutable):
        if not immutable:
            self.s3("put-object", *args)
            return
        sha256 = digest(path)
        encoded_sha256 = base64.b64encode(bytes.fromhex(sha256)).decode()
        head = ("head-object", "--key", key, "--checksum-mode", "ENABLED")
        current = self.s3(*head, expected_errors=("403", "404", "AccessDenied", "Forbidden", "NoSuchKey", "NotFound"))
        if current is None:
            # Only a 412 establishes that the key exists. Let a 409 retry the conditional PUT.
            created = self.s3("put-object", *args, "--if-none-match", "*",
                              expected_errors=("412", "PreconditionFailed"))
            if created is not None:
                return
            current = self.s3(*head)
        stored_sha256 = current.get("ChecksumSHA256")
        if not stored_sha256:
            with tempfile.TemporaryDirectory(dir=path.parent) as temp:
                previous = self.get(key, Path(temp) / "existing")
                identical = digest(previous) == sha256
        else:
            identical = stored_sha256 == encoded_sha256
        if not identical:
            raise ValueError(f"Write-once checksum conflict for {key}")


SNAPSHOT_ERRORS = (ValueError, OSError, EOFError, KeyError, AttributeError, IndexError,
                   ET.ParseError, subprocess.CalledProcessError, zlib.error)


def ready_snapshot(staging, channel, origin, key, tag, deadline):
    while True:
        try:
            snapshot = Snapshot(staging, channel, origin, key).load()
            if not tag or snapshot.release(tag):
                return snapshot
        except (FetchError, SnapshotMismatch, subprocess.CalledProcessError) as error:
            detail = str(error)
            if isinstance(error, subprocess.CalledProcessError):
                status_prefix = "[GNUPG:] "
                output = error.stderr.decode(errors="replace").splitlines()
                statuses = {line.removeprefix(status_prefix).split(maxsplit=1)[0]
                            for line in output if line.startswith(status_prefix)}
                detail = "\n".join(line for line in output if not line.startswith(status_prefix)).strip() or detail
                permanent = {"ERRSIG", "NO_PUBKEY", "ERROR", "NODATA", "EXPSIG", "EXPKEYSIG", "REVKEYSIG"}
                if "BADSIG" not in statuses or statuses & permanent:
                    raise ValueError(f"Packagecloud signature verification failed: {detail}") from error
            if time.monotonic() >= deadline:
                raise ValueError(f"Packagecloud snapshot was unavailable: {detail}") from error
        else:
            if time.monotonic() >= deadline:
                raise ValueError(f"Packagecloud indexing did not finish for {tag} on all required package targets")
        time.sleep(10)


def check_rollback(snapshot, staging, keyring_path, bucket):
    apt_key = f"apt/{snapshot.config.prefix}/dists/any/InRelease"
    current_apt = bucket.get(apt_key, staging / apt_key, allow_missing=True)
    if current_apt is not None:
        try:
            previous = verified_inrelease(keyring_path, current_apt)
        except subprocess.CalledProcessError:
            print("stored InRelease does not verify with the current key; comparing its unsigned Date", flush=True)
            previous = current_apt.read_bytes()
        if snapshot.apt_date < inrelease_date(previous):
            raise ValueError("Refusing to roll back the stored APT InRelease date")

    for arch, timestamp in snapshot.rpm_timestamps.items():
        rpm_key = f"yum/{snapshot.config.prefix}/{arch}/repodata/repomd.xml"
        current_rpm = bucket.get(rpm_key, staging / rpm_key, allow_missing=True)
        if current_rpm is None:
            continue
        signature = bucket.get(rpm_key + ".asc", staging / (rpm_key + ".asc"), allow_missing=True)
        if signature is not None:
            try:
                verify_signature(keyring_path, signature, current_rpm)
            except subprocess.CalledProcessError:
                signature = None
        if signature is None:
            print(f"Previous RPM publish was partial for {arch}. Using the stored repomd.xml timestamp.", flush=True)
        entries = ET.parse(current_rpm).getroot().findall(REPOMD + "data")
        if timestamp < repomd_timestamp(entries):
            raise ValueError(f"Refusing to roll back the stored RPM metadata for {arch}")


def read_back(snapshot, staging, keyring_path, tag, production):
    deadline = time.monotonic() + 5 * 60
    published = {key: digest(path) for key, path in snapshot.indexes.items() if key.rsplit("/", 1)[-1] in SIGNED_ROOTS}
    foreign_index = next(((key, checksum) for key, (arch, checksum, _) in snapshot.additional_apt_indexes.items()
                          if arch is not None), None)
    while True:
        try:
            live = Snapshot(staging, snapshot.channel, PUBLIC, keyring_path).load()
            live.release(tag, required=True)
            for key, sha256 in published.items():
                verify_digest(live.indexes[key], sha256, "sha256")
            if foreign_index is not None:
                key, sha256 = foreign_index
                verify_digest(live.get(key), sha256, "sha256")
                verify_digest(live.get(apt_by_hash(key, sha256)), sha256, "sha256")
            if all(live.packages.get(key) == record for key, record in snapshot.packages.items()):
                return
        except SNAPSHOT_ERRORS:
            pass
        if time.monotonic() >= deadline:
            tag_arg = f" -f tag={tag}" if tag else ""
            ref = os.environ["GITHUB_REF_NAME"] if production else "dev"
            raise ValueError(f"Live indexes do not match the published signed roots and package records. "
                             f"Rerun: gh workflow run release.yml --ref {ref} -f channel={snapshot.channel}{tag_arg}")
        time.sleep(10)


def mirror():
    channel = os.environ["CHANNEL"]
    config = CHANNELS.get(channel)
    if config is None:
        raise ValueError(f"Expected channel {', '.join(CHANNELS)}")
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
    source = f"https://packagecloud.io/{config.repository}"
    prefix = config.prefix
    apt_key, rpm_key = config.published_key_files
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
        root = Path(temp)
        binary, armored = keyring(config, channel, root)
        deadline = time.monotonic() + 30 * 60
        for attempt in range(2):
            with tempfile.TemporaryDirectory(dir=root) as staging:
                snapshot = ready_snapshot(Path(staging), channel, source, binary, tag, deadline)
                try:
                    snapshot.verify_additional_apt_indexes()
                    snapshot.fetch_pool()
                    if tag:
                        snapshot.verify_release_manifest(tag)
                except SNAPSHOT_ERRORS:
                    if attempt:
                        raise
                    continue
                bucket = Bucket(bucket_name)
                backup = root / "before-publish"
                check_rollback(snapshot, backup, binary, bucket)
                for key in snapshot.packages:
                    bucket.put(key, snapshot.staging / key, immutable=True, attempts=3)
                for key, path in snapshot.by_hash.items():
                    bucket.put(key, path, immutable=True, attempts=3)
                for key, path in snapshot.index_data.items():
                    bucket.put(key, path, immutable=True, attempts=3)
                bucket.put(f"apt/{prefix}/{apt_key}", binary)
                paths = [f"/apt/{prefix}/dists/*"]
                if not config.deb_only:
                    bucket.put(f"yum/{prefix}/{rpm_key}", armored)
                    paths.extend(f"/yum/{prefix}/{arch}/repodata/*" for arch in ARCHES.values())
                inrelease = f"apt/{prefix}/dists/any/InRelease"
                for key, path in snapshot.indexes.items():
                    if key.rsplit("/", 1)[-1] not in SIGNED_ROOTS:
                        bucket.put(key, path, attempts=3)
                for key, path in snapshot.indexes.items():
                    name = key.rsplit("/", 1)[-1]
                    if name in DETACHED_SIGNATURES:
                        signature = key + DETACHED_SIGNATURES[name]
                        bucket.put_signed_pair(key, path, signature, snapshot.indexes[signature], backup)
                bucket.put(inrelease, snapshot.indexes[inrelease], attempts=3)
                subprocess.run(["aws", "cloudfront", "create-invalidation", "--distribution-id", distribution,
                                "--paths", *paths],
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                read_back(snapshot, root / "live", binary, tag, production)
                report(channel, config.fingerprint, snapshot, tag, binary, armored)
                return


def report(channel, pinned, snapshot, tag, binary, armored):
    outputs = {"deb-only": "true"} if snapshot.config.deb_only else {}
    if tag:
        matches = snapshot.release(tag, required=True)
        outputs["release-version"] = tag.removeprefix("v")
        for (ext, _), package in matches.items():
            outputs[f"{ext}-version"] = package.version
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        for key, value in outputs.items():
            stream.write(f"{key}={value}\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
        stream.write(f"Mirrored the `{channel}` channel with Packagecloud primary `{pinned}`.\n\n"
                     f"- APT key SHA-256 `{digest(binary)}`\n")
        if not snapshot.config.deb_only:
            stream.write(f"- RPM key SHA-256 `{digest(armored)}`\n")


if __name__ == "__main__":
    try:
        mirror()
    except subprocess.CalledProcessError as error:
        sys.exit(f"Package mirror command failed ({Path(error.cmd[0]).name}, exit {error.returncode})")
    except SNAPSHOT_ERRORS as error:
        sys.exit(f"Package mirror failed: {error}")
