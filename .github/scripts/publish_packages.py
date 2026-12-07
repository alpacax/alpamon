"""Build, sign, publish and verify one channel's APT and RPM-MD indexes."""

import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from email.utils import formatdate
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener

from package_bundle import ARCHES, CHANNELS, FILENAME, NAME, header, output, sha256, verify

ORIGIN = "https://packages.alpacax.com/"
IMMUTABLE = "public, max-age=31536000, immutable"
REPO_XML = {"repo": "http://linux.duke.edu/metadata/repo"}
RPM_XML = {"rpm": "http://linux.duke.edu/metadata/common"}


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


class Bucket:
    def __init__(self, name):
        self.name = name

    def s3(self, operation, *args, allow_missing=False, allow_conflict=False):
        result = subprocess.run(["aws", "s3api", operation, "--bucket", self.name,
                                 "--output", "json", *args], capture_output=True, text=True)
        if result.returncode:
            if allow_missing and "(NoSuchKey)" in result.stderr:
                return None
            if allow_conflict and any(f"({code})" in result.stderr for code in (
                    "PreconditionFailed", "ConditionalRequestConflict")):
                return None
            raise ValueError(f"S3 {operation} failed for the package repository")
        return json.loads(result.stdout or "{}")

    def list(self, prefix):
        return [entry["Key"] for entry in self.s3("list-objects-v2", "--prefix", prefix).get("Contents", [])]

    def get(self, key, path, *, allow_missing=False):
        path.parent.mkdir(parents=True, exist_ok=True)
        reply = self.s3("get-object", "--key", key, str(path), allow_missing=allow_missing)
        if reply is None:
            return None
        metadata = reply.get("Metadata", {})
        if metadata.get("sha256") != sha256(path):
            raise ValueError(f"Stored SHA-256 mismatch for {key}")
        return metadata

    def put(self, key, path, *, upstream=None):
        args = ["--key", key, "--body", str(path), "--cache-control", "no-cache"]
        if upstream is not None:
            args = ["--key", key, "--body", str(path), "--cache-control", IMMUTABLE,
                    "--if-none-match", "*", "--metadata", f"sha256={sha256(path)},upstream-sha256={upstream}"]
        return self.s3("put-object", *args, allow_conflict=upstream is not None) is not None


class Signing:
    def __init__(self, home, public_key, rpmdb, key, passphrase):
        self.options = ("gpg", "--homedir", home, "--batch")
        self.passphrase = home / "passphrase"
        self.passphrase.write_text(passphrase + "\n")
        self.passphrase.chmod(0o600)
        if not public_key.read_bytes().startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
            raise ValueError("PACKAGE_PUBLIC_KEYS must contain an armored public key bundle")
        listed = output(*self.options, "--with-colons", "--show-keys", public_key)
        if any(line.startswith(("sec:", "ssb:")) for line in listed.splitlines()):
            raise ValueError("PACKAGE_PUBLIC_KEYS contains private key material")
        self.fingerprints = self.primary_fingerprints(listed, "pub")
        run(*self.options, "--import", input=key.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        signer = self.primary_fingerprints(output(*self.options, "--with-colons", "--list-secret-keys"), "sec")
        if len(signer) != 1 or signer[0] not in self.fingerprints:
            raise ValueError("The signing key must belong to a primary in PACKAGE_PUBLIC_KEYS")
        self.fingerprint = signer[0]
        self.keyring = public_key.with_suffix(".gpg")
        run(*self.options, "--dearmor", "--output", self.keyring, public_key)
        self.rpmdb = rpmdb
        run("rpm", "--dbpath", rpmdb, "--initdb")
        run("rpmkeys", "--dbpath", rpmdb, "--import", public_key)

    @staticmethod
    def primary_fingerprints(records, kind):
        lines = [record.split(":") for record in records.splitlines()]
        keys = [lines[index + 1][9] for index, line in enumerate(lines)
                if line[0] == kind and index + 1 < len(lines) and lines[index + 1][0] == "fpr"]
        if not keys or any(not re.fullmatch(r"[A-F0-9]{40}", key) for key in keys):
            raise ValueError("Expected full OpenPGP v4 primary fingerprints")
        return keys

    def sign(self, source, target, *, clear=False):
        run(*self.options, "--pinentry-mode", "loopback", "--passphrase-file", self.passphrase,
            "--digest-algo", "SHA256", "--local-user", self.fingerprint, "--armor", "--output", target,
            "--clearsign" if clear else "--detach-sign", source)
        signed = (target,) if clear else (target, source)
        run("gpgv", "--keyring", self.keyring, *signed)

    def sign_rpm(self, path):
        unsigned = output("rpmkeys", "--checksig", "--verbose", path)
        if "Signature" in unsigned:
            raise ValueError(f"Expected unsigned RPM input for {path.name}")
        # Ubuntu's RPM macro can point to gpg2 while the gnupg package installs gpg.
        run("rpmsign", "--define", "__gpg /usr/bin/gpg", "--define", f"_gpg_name {self.fingerprint}",
            "--define", "_gpg_digest_algo sha256",
            "--define", f"_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file {self.passphrase}",
            "--addsign", path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.check_rpm(path)

    def check_rpm(self, path):
        report = output("rpm", "--dbpath", self.rpmdb, "-Kv", path)
        if not re.search(r"Signature[^\n]*: OK", report):
            raise ValueError(f"No valid signature from PACKAGE_PUBLIC_KEYS on {path.name}")


def sync_pool(bucket, root, channel, signing):
    apt_prefix = f"apt/{channel}/pool/main/a/"
    rpm_prefixes = [f"yum/{channel}/{arch}/Packages/" for arch in ARCHES.values()]
    existing = {}
    identities = {}
    for prefix in (apt_prefix, *rpm_prefixes):
        for key in bucket.list(prefix):
            parts = key.removeprefix(prefix).split("/")
            if prefix == apt_prefix:
                valid = (len(parts) == 2 and NAME.fullmatch(parts[0])
                         and FILENAME.fullmatch(parts[1]) and parts[1].endswith(".deb"))
            else:
                valid = len(parts) == 1 and FILENAME.fullmatch(parts[0]) and parts[0].endswith(".rpm")
            if not valid or not key.startswith(prefix):
                raise ValueError("Unexpected object in the channel pool")
            destination = root / key
            existing[key] = bucket.get(key, destination)
            name, native, arch = header(destination)
            if prefix == apt_prefix:
                if name != parts[0] or arch not in ARCHES:
                    raise ValueError(f"Invalid retained DEB header for {key}")
            else:
                if prefix != f"yum/{channel}/{arch}/Packages/" or not NAME.fullmatch(name):
                    raise ValueError(f"Invalid retained RPM header for {key}")
                signing.check_rpm(destination)
            identity = (destination.suffix, name, native, arch)
            if identity in identities:
                raise ValueError(f"Duplicate package version and architecture in the channel pool: {key}")
            identities[identity] = key
    return existing, identities


def add_packages(bucket, root, channel, package, packages, existing, identities, signing):
    published = []
    for source, digest, native, arch in packages:
        if source.suffix == ".deb":
            key = f"apt/{channel}/pool/main/a/{package}/{source.name}"
        else:
            key = f"yum/{channel}/{arch}/Packages/{source.name}"
        previous_key = identities.get((source.suffix, package, native, arch), key)
        if previous_key != key:
            raise ValueError(f"Package version and architecture already published as {previous_key}")
        path = root / key
        previous = existing.get(key)
        if previous is None:
            # Catch a different caller writing the same object during this run.
            previous = bucket.get(key, path, allow_missing=True)
        if previous is None:
            shutil.copyfile(source, path)
            if path.suffix == ".rpm":
                signing.sign_rpm(path)
            if not bucket.put(key, path, upstream=digest):
                previous = bucket.get(key, path)
        if previous is not None:
            field = "sha256" if path.suffix == ".deb" else "upstream-sha256"
            if previous.get(field) != digest or header(path) != (package, native, arch):
                raise ValueError(f"Write-once pool conflict for {key}")
            if path.suffix == ".rpm":
                signing.check_rpm(path)
        published.append((key, native, arch, sha256(path)))
    return published


def apt_indexes(base, channel, signing):
    dist = base / "dists" / channel
    full = subprocess.check_output(["dpkg-scanpackages", "--multiversion", "--hash", "sha256", "pool"], cwd=base)
    packages = [stanza for stanza in full.split(b"\n\n") if stanza.strip()]
    files = []
    for arch in ARCHES:
        index = dist / "main" / f"binary-{arch}" / "Packages"
        index.parent.mkdir(parents=True)
        data = b"".join(stanza.rstrip(b"\n") + b"\n\n" for stanza in packages
                        if f"Architecture: {arch}".encode() in stanza.splitlines())
        index.write_bytes(data)
        compressed = index.with_suffix(".gz")
        compressed.write_bytes(gzip.compress(data, mtime=0))
        files.extend((index, compressed))
    release = dist / "Release"
    sums = "".join(f" {sha256(path)} {path.stat().st_size} {path.relative_to(dist)}\n" for path in files)
    release.write_text(f"Origin: AlpacaX\nLabel: AlpacaX\nSuite: {channel}\nCodename: {channel}\n"
                       f"Date: {formatdate(usegmt=True)}\nArchitectures: amd64 arm64\nComponents: main\nSHA256:\n{sums}")
    signing.sign(release, dist / "Release.gpg")
    signing.sign(release, dist / "InRelease", clear=True)
    return [*files, release, dist / "Release.gpg", dist / "InRelease"]


def rpm_indexes(base, signing):
    run("createrepo_c", "--general-compress-type=gz", "--unique-md-filenames", base)
    repodata = base / "repodata"
    root = repodata / "repomd.xml"
    signature = repodata / "repomd.xml.asc"
    signing.sign(root, signature)
    return [*sorted(path for path in repodata.iterdir() if path not in (root, signature)), signature, root]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(key):
    with build_opener(NoRedirect()).open(ORIGIN + key, timeout=10) as response:
        return response.read()


def apt_records(channel, temp, signing):
    base = f"apt/{channel}/dists/{channel}"
    signed = temp / "InRelease"
    signed.write_bytes(fetch(f"{base}/InRelease"))
    release = output("gpgv", "--keyring", signing.keyring, "--output", "-", signed)
    section = release.split("\nSHA256:\n", 1)[1].splitlines()
    for arch in ARCHES:
        filename = f"main/binary-{arch}/Packages.gz"
        digest = next(line.split()[0] for line in section if line.startswith(" ") and line.split()[-1] == filename)
        downloaded = temp / "Packages.gz"
        downloaded.write_bytes(fetch(f"{base}/{filename}"))
        if sha256(downloaded) != digest:
            raise ValueError("APT Packages.gz does not match InRelease")
        for stanza in gzip.decompress(downloaded.read_bytes()).decode().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in stanza.splitlines() if line and not line[0].isspace())
            if fields.get("Architecture") == arch and "Filename" in fields:
                yield (f"apt/{channel}/{fields['Filename']}", fields["Version"], arch, fields["SHA256"])


def rpm_records(channel, arch, temp, signing):
    base = f"yum/{channel}/{arch}"
    metadata = temp / "repomd.xml"
    signature = temp / "repomd.xml.asc"
    metadata.write_bytes(fetch(f"{base}/repodata/repomd.xml"))
    signature.write_bytes(fetch(f"{base}/repodata/repomd.xml.asc"))
    run("gpgv", "--keyring", signing.keyring, signature, metadata, stderr=subprocess.DEVNULL)
    primary = ET.parse(metadata).find("repo:data[@type='primary']", REPO_XML)
    location = primary.find("repo:location", REPO_XML).attrib["href"]
    checksum = primary.find("repo:checksum[@type='sha256']", REPO_XML).text
    if not location.startswith("repodata/") or not FILENAME.fullmatch(location.removeprefix("repodata/")):
        raise ValueError("Unexpected RPM-MD primary location")
    downloaded = temp / "primary.xml.gz"
    downloaded.write_bytes(fetch(f"{base}/{location}"))
    if sha256(downloaded) != checksum:
        raise ValueError("RPM-MD primary metadata does not match repomd.xml")
    with gzip.open(downloaded, "rb") as stream:
        records = ET.parse(stream).getroot()
    for record in records.findall("rpm:package", RPM_XML):
        location = record.find("rpm:location", RPM_XML).attrib["href"]
        version = record.find("rpm:version", RPM_XML).attrib
        yield (f"{base}/{location}", f"{version['ver']}-{version['rel']}",
               record.findtext("rpm:arch", namespaces=RPM_XML),
               record.findtext("rpm:checksum[@type='sha256']", namespaces=RPM_XML))


def verify_live_index(channel, key_object, public_key, published, signing, temp):
    deadline = time.monotonic() + 300
    while True:
        try:
            if fetch(key_object) != public_key.read_bytes():
                raise ValueError("Public signing key does not match this publish")
            live = set(apt_records(channel, temp, signing))
            for arch in ARCHES.values():
                live.update(rpm_records(channel, arch, temp, signing))
            missing = set(published) - live
            if not missing:
                return
            reason = "missing live package entries: " + ", ".join(sorted(key for key, _, _, _ in missing))
        except (ValueError, OSError, RuntimeError, KeyError,
                AttributeError, IndexError, ET.ParseError, subprocess.CalledProcessError) as error:
            reason = f"live metadata verification failed ({type(error).__name__})"
        if time.monotonic() >= deadline:
            raise ValueError(f"{reason}. Rerun the publish for this tag after other publishes finish.")
        time.sleep(10)


def publish():
    private_key = os.environ.pop("PACKAGE_SIGNING_KEY")
    passphrase = os.environ.pop("PACKAGE_SIGNING_PASSPHRASE")
    channel = os.environ["CHANNEL"]
    package = os.environ["PACKAGE"]
    tag = os.environ["RELEASE_TAG"]
    scope, repo = os.environ["GITHUB_REPOSITORY"].lower().split("/")
    if scope != "alpacax" or repo != package:
        raise ValueError("The package name must match its AlpacaX caller repository")
    if channel not in CHANNELS:
        raise ValueError("Expected channel stable, latest or dev")
    bucket_name = os.environ["PACKAGE_BUCKET"]
    distribution = os.environ["PACKAGE_DISTRIBUTION_ID"]
    key = os.environ["PACKAGE_KEY_OBJECT"]
    if not bucket_name or not distribution or not FILENAME.fullmatch(key):
        raise ValueError("Publisher environment configuration is incomplete or invalid")
    packages = verify(Path(os.environ["PACKAGE_ARTIFACT"]).resolve(), package, tag)
    bucket = Bucket(bucket_name)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as work:
        root = Path(work)
        public_key = root / "public.asc"
        public_key.write_bytes(os.environ["PACKAGE_PUBLIC_KEYS"].encode("utf-8"))
        signing = Signing(Path(os.environ["GNUPGHOME"]), public_key, root / "rpmdb", private_key, passphrase)
        existing, identities = sync_pool(bucket, root, channel, signing)
        published = add_packages(bucket, root, channel, package, packages, existing, identities, signing)
        indexes = apt_indexes(root / "apt" / channel, channel, signing)
        for arch in ARCHES.values():
            indexes.extend(rpm_indexes(root / "yum" / channel / arch, signing))
        bucket.put(key, public_key)
        for path in indexes:
            bucket.put(str(path.relative_to(root)), path)
        run("aws", "cloudfront", "create-invalidation", "--distribution-id", distribution,
            "--paths", f"/apt/{channel}/dists/*", f"/yum/{channel}/*", f"/{key}",
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        verify_live_index(channel, key, public_key, published, signing, root)
        digest = sha256(public_key)
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(f"key={key}\nkey-sha256={digest}\nversion={tag.removeprefix('v')}\n")
            for path, _, native, arch in packages:
                if arch in ("amd64", "x86_64"):
                    stream.write(f"{path.suffix[1:]}-version={native}\n")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            fingerprints = ", ".join(f"`{fingerprint}`" for fingerprint in signing.fingerprints)
            stream.write(f"Published {package} {tag} to `{channel}`.\n\n"
                         f"Public key `{key}` SHA-256 `{digest}`.\n\nPrimary fingerprints: {fingerprints}.\n")


if __name__ == "__main__":
    try:
        publish()
    except subprocess.CalledProcessError as error:
        sys.exit(f"Package publish command failed ({Path(error.cmd[0]).name}, exit {error.returncode})")
    except (ValueError, OSError, KeyError) as error:
        sys.exit(f"Package publish failed: {error}")
