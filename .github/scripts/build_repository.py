"""Build unsigned apt and yum repository trees from a complete set of release packages.

The repository keeps no state. Every run rebuilds the metadata from all the packages, so pass every version that
must stay installable, not only the new one, with checksum lists that cover them all. For Alpamon use the
`alpamon-<version>-checksums.sha256` file of each release.

    build_repository.py --packages packages --checksums sums/* --prefix <path>/stable --output repository

writes apt/<prefix>/{dists,pool} and yum/<prefix>/<arch>/{*.rpm,repodata}. Sign the tree before uploading it: make
InRelease and Release.gpg from each Release, and repomd.xml.asc from each repomd.xml, next to the file they sign.

Needs apt-ftparchive (apt-utils), createrepo_c (createrepo-c), dpkg-deb and rpm.
"""

import argparse
import bz2
from collections import namedtuple
from datetime import datetime, timezone
from email.utils import format_datetime
import gzip
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from mirror_packages import ARCHES, PATH, apt_by_hash, digest


# apt stops updating a host when Origin, Label, Suite or Codename changes at a URL that the host already uses, so keep
# these after the first publish. Suite is not the channel name because `stable` would match pins meant for Debian.
RELEASE = {"Origin": "AlpacaX", "Label": "Alpamon", "Suite": "any", "Codename": "any"}

# path is relative to the apt or yum root of the prefix, once per architecture directory for a noarch rpm.
Package = namedtuple("Package", "source checksum paths")


def run(*args, **kwargs):
    environment = {**os.environ, "LC_ALL": "C"}
    return subprocess.run(args, check=True, capture_output=True, text=True, env=environment, **kwargs).stdout


def read_checksums(paths):
    listed = {}
    for path in paths:
        for line in path.read_text().splitlines():
            match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *](\S+)", line)
            if not match:
                raise ValueError(f"Invalid checksum entry in {path.name}: {line!r}")
            if match[2].endswith((".deb", ".rpm")):
                name = listed.setdefault(match[1].lower(), match[2])
                if name != match[2]:
                    raise ValueError(f"The checksum files list the same SHA-256 for {name} and {match[2]}")
    if not listed:
        raise ValueError("The checksum files list no packages")
    return listed


def verified_packages(directory, listed):
    found = {}
    for path in sorted(directory.rglob("*")):
        if path.suffix not in (".deb", ".rpm"):
            continue
        checksum = digest(path)
        # Compare by content: Packagecloud renames packages, so a mirrored copy no longer has its release asset name.
        if checksum not in listed:
            raise ValueError(f"No checksum entry matches {path.name} (sha256 {checksum})")
        found[path] = checksum
    missing = sorted(listed[checksum] for checksum in listed.keys() - set(found.values()))
    if missing:
        raise ValueError(f"Listed packages are missing: {', '.join(missing)}")
    return found


def deb_paths(path):
    name, version, arch = (run("dpkg-deb", "--field", path, field).strip()
                           for field in ("Package", "Version", "Architecture"))
    if arch not in (*ARCHES, "all"):
        raise ValueError(f"Unsupported architecture {arch} for {path.name}")
    version = version.split(":", 1)[-1]
    return [f"pool/main/{name[:1]}/{name}/{name}_{version}_{arch}.deb"]


def rpm_query(path, query):
    # rpm expands glob characters and quotes in a path argument, so pass the package on stdin.
    with path.open("rb") as package:
        return run("rpm", "-qp", "--nosignature", "--qf", query, "-", stdin=package)


def rpm_paths(path):
    query = "%{NAME}\\n%{VERSION}-%{RELEASE}\\n%{ARCH}\\n%{SOURCEPACKAGE}\\n"
    name, version, arch, source = rpm_query(path, query).splitlines()
    if source == "1":
        arch = "src"
    if arch not in (*ARCHES.values(), "noarch"):
        raise ValueError(f"Unsupported architecture {arch} for {path.name}")
    return [f"{directory}/{name}-{version}.{arch}.rpm" for directory in ARCHES.values()
            if arch in (directory, "noarch")]


def copy_packages(packages, root):
    """Name each package from its own metadata, so the tree does not depend on how the input files were named."""
    for package in packages:
        for name in package.paths:
            if not PATH.fullmatch(name):
                raise ValueError(f"Invalid package path {name!r} for {package.source.name}")
            target = root / name
            if target.exists():
                raise ValueError(f"Two packages would be published as {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(package.source, target)
            if digest(target) != package.checksum:
                raise ValueError(f"{package.source.name} changed while it was copied")


def build_apt(packages, root, timestamp):
    copy_packages(packages, root)
    stanzas = {}
    for stanza in filter(str.strip, run("apt-ftparchive", "packages", "pool", cwd=root).split("\n\n")):
        fields = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", stanza, re.MULTILINE))
        stanzas[fields["Filename"]] = (fields, stanza.strip("\n") + "\n")
    # apt-ftparchive warns about a package it cannot read and leaves it out.
    if {name: fields["SHA256"] for name, (fields, _) in stanzas.items()} != {
        name: package.checksum for package in packages for name in package.paths
    }:
        raise ValueError("The APT index does not match the packages")

    dist = root / "dists/any"
    entries = []
    for arch in ARCHES:
        selected = [text for _, (fields, text) in sorted(stanzas.items()) if fields["Architecture"] in (arch, "all")]
        if not selected:
            raise ValueError(f"No deb packages for {arch}")
        index = "\n".join(selected).encode()
        for name, body in (("Packages", index), ("Packages.bz2", bz2.compress(index)),
                           ("Packages.gz", gzip.compress(index, mtime=0))):
            path = dist / f"main/binary-{arch}" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            checksum = digest(path)
            by_hash = Path(apt_by_hash(path.as_posix(), checksum))
            by_hash.parent.mkdir(parents=True, exist_ok=True)
            by_hash.write_bytes(body)
            entries.append(f" {checksum} {len(body)} {path.relative_to(dist).as_posix()}\n")
    # List SHA-256 alone: apt requests by-hash files under the strongest algorithm that Release lists.
    fields = {**RELEASE, "Date": format_datetime(datetime.fromtimestamp(timestamp, timezone.utc)),
              "Architectures": " ".join(ARCHES), "Components": "main",
              "Description": "AlpacaX package repository", "Acquire-By-Hash": "yes"}
    (dist / "Release").write_text("".join(f"{key}: {value}\n" for key, value in fields.items())
                                  + "SHA256:\n" + "".join(entries))


def build_yum(packages, root, timestamp):
    copy_packages(packages, root)
    for package in packages:
        # createrepo_c records the modification time of each file, so take it from the package.
        built = int(rpm_query(package.source, "%{BUILDTIME}"))
        for name in package.paths:
            os.utime(root / name, (built, built))
    for arch in ARCHES.values():
        directory = root / arch
        if not directory.is_dir():
            raise ValueError(f"No rpm packages for {arch}")
        # Newer createrepo_c versions default to zstd, which older clients cannot read.
        run("createrepo_c", "--quiet", "--no-database", "--checksum", "sha256", "--general-compress-type", "gz",
            "--revision", str(timestamp), "--set-timestamp-to-revision", directory)
        indexed = int(re.search(r'packages="(\d+)"', gzip.decompress(
            next(directory.glob("repodata/*-primary.xml.gz")).read_bytes()).decode())[1])
        if indexed != len(list(directory.glob("*.rpm"))):
            raise ValueError(f"The RPM index for {arch} does not match the packages")


def build(packages, checksums, output, prefix, timestamp):
    if not PATH.fullmatch(prefix):
        raise ValueError(f"Invalid repository prefix: {prefix!r}")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError(f"The output directory must be empty: {output}")
    verified = verified_packages(packages, read_checksums(checksums))
    debs = [Package(path, checksum, deb_paths(path)) for path, checksum in verified.items() if path.suffix == ".deb"]
    rpms = [Package(path, checksum, rpm_paths(path)) for path, checksum in verified.items() if path.suffix == ".rpm"]
    output.parent.mkdir(parents=True, exist_ok=True)
    # Move the tree into place only when it is complete, so a failed run leaves nothing to sign.
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".build-repository-") as temp:
        staging = Path(temp) / "repository"
        for kind, builder, selected in (("apt", build_apt, debs), ("yum", build_yum, rpms)):
            root = staging / kind / prefix
            root.mkdir(parents=True)
            builder(selected, root, timestamp)
        staging.replace(output)
    print(f"Built {len(debs)} deb and {len(rpms)} rpm packages under {output} for {prefix}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--packages", type=Path, required=True, help="directory with every .deb and .rpm to publish")
    parser.add_argument("--checksums", type=Path, required=True, nargs="+",
                        help="SHA-256 lists that together name exactly those packages; other files in them are ignored")
    parser.add_argument("--output", type=Path, required=True, help="directory to create")
    parser.add_argument("--prefix", required=True, help="path below apt/ and yum/")
    parser.add_argument("--timestamp", type=int, default=int(time.time()),
                        help="metadata time in Unix seconds (default: now); the same value reproduces the same output")
    args = parser.parse_args()
    build(args.packages, args.checksums, args.output, args.prefix, args.timestamp)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(f"{error.cmd[0]} failed (exit {error.returncode}): {error.stderr.strip()}")
    except (ValueError, OSError) as error:
        sys.exit(f"Repository build failed: {error}")
