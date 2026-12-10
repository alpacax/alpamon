"""Publish one verified GoReleaser release and advance the stable pointer."""

from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

from mirror_packages import INDEX_CACHE, PUBLIC, Bucket, S3Error, digest, fetch, verify_digest


GA = re.compile(r"v([0-9]+)\.([0-9]+)\.([0-9]+)")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
CHECKSUM_LINE = re.compile(r"([0-9a-fA-F]{64}) [ *]([A-Za-z0-9._-]+)")
ALIASES = ("alpamon-windows-amd64.zip", "alpamon-checksums.sha256")
SOURCE = Path("scripts/mirror/install.ps1")
MAX_POINTER_BYTES = 4096
MAX_PUT_BYTES = 5 * 1024**3
FIRST_PRODUCTION_RELEASE = (2, 11, 0)


@dataclass(frozen=True)
class Release:
    tag: str

    def __post_init__(self):
        if not TAG.fullmatch(self.tag):
            raise ValueError("Invalid Alpamon release tag")

    @property
    def version(self):
        return self.tag[1:]

    @property
    def manifest(self):
        return f"alpamon-{self.version}-checksums.sha256"

    @property
    def assets(self):
        version = self.version
        return {
            *(f"alpamon-{version}-{system}-{arch}.tar.gz"
              for system in ("darwin", "linux") for arch in ("amd64", "arm64")),
            *(f"alpamon_{version}_linux_{arch}.deb" for arch in ("amd64", "arm64")),
            *(f"alpamon-{version}-1.linux.{arch}.rpm" for arch in ("amd64", "arm64")),
            f"alpamon-{version}-windows-amd64.tar.gz",
            f"alpamon-{version}-windows-amd64.zip",
            ALIASES[0], SOURCE.name,
        }

    @property
    def files(self):
        return self.assets | {self.manifest, ALIASES[1]}


def check_names(actual, expected, description):
    if actual != expected:
        missing = ", ".join(sorted(expected - actual)) or "none"
        extra = ", ".join(sorted(actual - expected)) or "none"
        raise ValueError(f"Invalid {description}: missing {missing}; unexpected {extra}")


def validate(release, directory, source):
    check_names({path.name for path in directory.iterdir()}, release.files, "release bundle")
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected a regular release file: {path.name}")
        if path.stat().st_size > MAX_PUT_BYTES:
            raise ValueError(f"{path.name} exceeds the 5 GiB single PUT limit")

    hashes = {}
    manifest = directory / release.manifest
    for line in manifest.read_text(encoding="ascii").splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        if not match or match[2] in hashes:
            raise ValueError(f"Invalid or duplicate checksum entry in {manifest.name}")
        hashes[match[2]] = match[1].lower()
    check_names(set(hashes), release.assets, "release manifest")
    for name, sha256 in hashes.items():
        verify_digest(directory / name, sha256, "sha256")
    if hashes[SOURCE.name] != digest(source):
        raise ValueError("install.ps1 differs from the checked-out source")
    hashes[manifest.name] = hashes[ALIASES[1]] = digest(manifest)
    verify_digest(directory / ALIASES[1], hashes[manifest.name], "sha256")
    return hashes


def output(**values):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        for name, value in values.items():
            stream.write(f"{name}={value}\n")


def stage(root, bundle, rehearsal):
    version = json.loads((root / "metadata.json").read_text(encoding="utf-8"))["version"]
    release = Release(f"v{version.removeprefix('v')}")
    bundle.mkdir()
    # GoReleaser references extra_files in place.
    shutil.copyfile(SOURCE, bundle / SOURCE.name)
    for path in root.iterdir():
        if path.name.endswith((".deb", ".rpm", ".zip", ".tar.gz", ".sha256")):
            if path.stat().st_size > MAX_PUT_BYTES:
                raise ValueError(f"{path.name} exceeds the 5 GiB single PUT limit")
            shutil.copyfile(path, bundle / path.name)
    if rehearsal:
        shutil.copyfile(bundle / release.manifest, bundle / ALIASES[1])
    print(f"{release.manifest} SHA-256: {digest(bundle / release.manifest)}")
    output(tag=release.tag)


def github_prerelease(release, hashes, path):
    metadata = json.loads(path.read_text(encoding="utf-8"))
    if metadata["isDraft"] or metadata["tagName"] != release.tag:
        raise ValueError("Expected a published GitHub release for the triggering tag")
    names = [asset["name"] for asset in metadata["assets"]]
    if len(names) != len(set(names)):
        raise ValueError("GitHub release contains duplicate assets")
    check_names(set(names), release.files, "GitHub release assets")
    for asset in metadata["assets"]:
        name = asset["name"]
        if asset.get("digest") != f"sha256:{hashes[name]}":
            raise ValueError(f"GitHub release checksum differs for {name}")
    if not isinstance(metadata["isPrerelease"], bool):
        raise ValueError("Missing GitHub prerelease status")
    return metadata["isPrerelease"]


def version_order(tag):
    match = GA.fullmatch(tag)
    return tuple(map(int, match.groups())) if match else None


def parse_pointer(body, *, rehearsal=False):
    if len(body) > MAX_POINTER_BYTES:
        raise ValueError("Release pointer is too large")
    pointer = json.loads(body)
    tag_pattern = TAG if rehearsal else GA
    if (not isinstance(pointer, dict) or set(pointer) != {"tag_name", "checksums_sha256"}
            or not isinstance(pointer["tag_name"], str) or not tag_pattern.fullmatch(pointer["tag_name"])
            or not isinstance(pointer["checksums_sha256"], str) or not SHA256.fullmatch(pointer["checksums_sha256"])):
        raise ValueError("Invalid release pointer")
    pointer["checksums_sha256"] = pointer["checksums_sha256"].lower()
    return pointer


def get_pointer(bucket, key):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "pointer.json"
        metadata = bucket.s3("get-object", "--key", key, "--range", f"bytes=0-{MAX_POINTER_BYTES}", path)
        etag = metadata.get("ETag")
        if not etag:
            raise S3Error(f"S3 did not return an ETag for {key}")
        return path.read_bytes(), etag


def advance_pointer(bucket, key, tag, sha256, *, rehearsal=False):
    desired = {"tag_name": tag, "checksums_sha256": sha256}
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "pointer.json"
        path.write_text(json.dumps(desired, separators=(",", ":")) + "\n", encoding="ascii")
        etag = None
        for _ in range(10):
            condition = ("--if-none-match", "*") if etag is None else ("--if-match", etag)
            try:
                result = bucket.s3("put-object", "--key", key, "--body", path,
                                   "--content-type", "application/json", "--cache-control", INDEX_CACHE,
                                   "--checksum-algorithm", "SHA256", *condition,
                                   expected_errors=("412", "PreconditionFailed"))
            except S3Error as error:
                if error.code not in ("409", "ConditionalRequestConflict"):
                    raise
                etag = None
                continue

            current_body, etag = get_pointer(bucket, key)
            if rehearsal and result is None:
                continue
            current = parse_pointer(current_body, rehearsal=rehearsal)
            if current["tag_name"] == tag:
                if current != desired:
                    raise ValueError(f"Release pointer has a different checksum for {tag}")
                return current
            if not rehearsal and version_order(current["tag_name"]) >= version_order(tag):
                return current
            if result is not None:
                raise ValueError(f"S3 returned an unexpected release pointer after writing {tag}")
    raise S3Error("Release pointer kept changing during publication")


def verify_public_pointer(bucket, key, pointer, *, rehearsal=False):
    deadline = time.monotonic() + 120
    public_host = PUBLIC.removeprefix("https://")
    while True:
        connection = http.client.HTTPSConnection(public_host, timeout=10)
        try:
            connection.request("GET", f"/{key}")
            with connection.getresponse() as response:
                if 300 <= response.status < 400:
                    raise ValueError(f"Unexpected redirect from {PUBLIC}/{key}")
                if response.status == 200:
                    current = parse_pointer(response.read(MAX_POINTER_BYTES + 1), rehearsal=rehearsal)
                    if current == pointer:
                        return
                    if not rehearsal and version_order(current["tag_name"]) > version_order(pointer["tag_name"]):
                        s3_body, _ = get_pointer(bucket, key)
                        if current == parse_pointer(s3_body):
                            return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        if time.monotonic() >= deadline:
            raise ValueError(f"CloudFront did not serve the current {key} before the deadline")
        time.sleep(5)


def publish(bucket, prefix, release, bundle, readback, github_release):
    rehearsal = prefix == "alpamon-rehearsal"
    if not rehearsal:
        core_tag, _, suffix = release.tag.partition("-")
        version = version_order(core_tag)
        if version < FIRST_PRODUCTION_RELEASE or (version == FIRST_PRODUCTION_RELEASE and suffix):
            raise ValueError(f"{release.tag} predates the first supported production release v2.11.0")

    hashes = validate(release, bundle, SOURCE)
    prerelease = not rehearsal and github_prerelease(release, hashes, github_release)
    if prerelease and version == FIRST_PRODUCTION_RELEASE:
        raise ValueError("v2.11.0 must be published as a GA release before publishing prereleases")
    key = f"{prefix}/latest.json"
    pointer = None
    if not rehearsal and (prerelease or version_order(release.tag) is None):
        current, _ = get_pointer(bucket, key)
        pointer = parse_pointer(current)

    location = f"{prefix}/releases/{release.tag}"

    def put(name):
        bucket.put(f"{location}/{name}", bundle / name, immutable=True, attempts=3)

    def verify(name):
        downloaded = fetch(f"{PUBLIC}/{location}/{name}", readback / name)
        verify_digest(downloaded, hashes[name], "sha256")

    assets = sorted(release.assets - set(ALIASES)) + list(ALIASES)
    for name in assets:
        put(name)
    for name in assets:
        verify(name)
    # The server treats this manifest as the release's completion marker.
    put(release.manifest)
    verify(release.manifest)
    if pointer is None:
        pointer = advance_pointer(bucket, key, release.tag, hashes[release.manifest], rehearsal=rehearsal)
    verify_public_pointer(bucket, key, pointer, rehearsal=rehearsal)


def main():
    rehearsal = os.environ["GITHUB_REF"] == "refs/heads/dev"
    runner_temp = Path(os.environ["RUNNER_TEMP"])
    bundle = runner_temp / "release-assets"
    if sys.argv[1:] == ["stage"]:
        stage(Path("dist"), bundle, rehearsal)
        return
    if sys.argv[1:] != ["publish"]:
        raise ValueError("Expected stage or publish")

    release = Release(os.environ["RELEASE_TAG"])
    if not rehearsal and os.environ["GITHUB_REF"] != f"refs/tags/{release.tag}":
        raise ValueError("Release bundle does not match the protected tag")
    prefix = "alpamon-rehearsal" if rehearsal else "alpamon"
    bucket = Bucket(os.environ["PACKAGE_BUCKET"])
    with tempfile.TemporaryDirectory(dir=runner_temp) as temp:
        publish(bucket, prefix, release, bundle, Path(temp), runner_temp / "github-release.json")
    output(prefix=prefix, tag=release.tag)
    print(f"Verified {release.tag} through {PUBLIC}/{prefix}/releases/{release.tag}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, http.client.HTTPException) as error:
        sys.exit(str(error))
