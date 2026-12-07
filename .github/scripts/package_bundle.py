"""Prepare the Alpamon artifact and verify incoming package matrices."""

import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
CHANNELS = ("stable", "latest", "dev")
NAME = re.compile(r"[a-z0-9][a-z0-9-]+")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]*")
TAG = re.compile(r"v?(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?")
SUM = re.compile(r"([a-fA-F0-9]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._+~-]*)")


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def version(tag):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("Expected a version tag")
    return match.groups()


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksums(manifest):
    entries = {}
    for line in manifest.read_text().splitlines():
        match = SUM.fullmatch(line)
        if not match or match[2] in entries:
            raise ValueError("Invalid or duplicate entry in checksum manifest")
        entries[match[2]] = match[1].lower()
    return entries


def prepare(tag, source, destination):
    version(tag)
    release = tag.removeprefix("v")
    manifest = f"alpamon-{release}-checksums.sha256"
    names = [f"alpamon_{release}_linux_{arch}.deb" for arch in ARCHES]
    names += [f"alpamon-{release}-1.linux.{arch}.rpm" for arch in ARCHES]
    download = (manifest,) if source else (*names, manifest)
    source = source or destination
    if not (source / manifest).exists():
        patterns = [arg for name in download for arg in ("--pattern", name)]
        subprocess.run(["gh", "release", "download", tag, "--repo", "alpacax/alpamon",
                        "--dir", source, *patterns], check=True)
    entries = checksums(source / manifest)
    for name in names:
        if name not in entries:
            raise ValueError(f"Missing checksum for {name}")
        if source != destination:
            shutil.copyfile(source / name, destination / name)
    if source == destination:
        (destination / manifest).unlink()
    (destination / "SHA256SUMS").write_text("".join(f"{entries[name]}  {name}\n" for name in names))


def header(path):
    if path.suffix == ".deb":
        fields = output("dpkg-deb", "-f", path, "Package", "Version", "Architecture")
        values = dict(line.split(": ", 1) for line in fields.splitlines())
        return values["Package"], values["Version"], values["Architecture"]
    name, upstream, revision, arch, epoch = output(
        "rpm", "-qp", "--qf", "%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n%{EPOCHNUM}", path
    ).splitlines()
    if epoch != "0":
        raise ValueError(f"Unexpected RPM epoch in {path.name}")
    return name, f"{upstream}-{revision}", arch


def verify(directory, package, tag):
    if not NAME.fullmatch(package):
        raise ValueError("Invalid package name")
    upstream, prerelease, build = version(tag)
    deb = upstream + (f"~{prerelease}" if prerelease else "")
    rpm = upstream + ("~" + prerelease.replace("-", "_") if prerelease else "")
    if build:
        deb += f"+{build}"
        rpm += f"+{build}"
    rpm += "-1"
    manifest = directory / "SHA256SUMS"
    paths = {path.name: path for path in directory.iterdir()}
    if any(path.is_symlink() or not path.is_file() for path in paths.values()):
        raise ValueError("Artifact must contain only regular files at its root")
    entries = checksums(manifest)
    if len(entries) != 4 or paths.keys() != entries.keys() | {manifest.name}:
        raise ValueError("Expected exactly four packages listed in SHA256SUMS")
    subprocess.run(["sha256sum", "--strict", "-c", manifest.name], cwd=directory, check=True)
    matrix = {(".deb", arch) for arch in ARCHES} | {(".rpm", arch) for arch in ARCHES.values()}
    result = []
    release = tag.removeprefix("v")
    for name, digest in entries.items():
        path = paths[name]
        if path.suffix not in (".deb", ".rpm"):
            raise ValueError(f"Unexpected package format in {name}")
        name_in_header, native, arch = header(path)
        if path.suffix == ".deb":
            expected_version = deb
            expected_names = {f"{package}_{release}_linux_{arch}.deb"}
        else:
            expected_version = rpm
            go_arch = next((key for key, value in ARCHES.items() if value == arch), "")
            expected_names = {f"{package}-{release}-1.linux.{go_arch}.rpm",
                              f"{package}_{release}_linux_{arch}.rpm"}
        if (name_in_header != package or native != expected_version or name not in expected_names
                or (path.suffix, arch) not in matrix):
            raise ValueError(f"Wrong name, version or architecture in {name}")
        matrix.remove((path.suffix, arch))
        result.append((path, digest, native, arch))
    return result


if __name__ == "__main__":
    try:
        tag, source, destination = sys.argv[1:]
        target = Path(destination).resolve()
        target.mkdir()
        prepare(tag, Path(source).resolve() if source else None, target)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
