from datetime import datetime, timezone
from email.utils import format_datetime
import gzip
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build_repository as build
import mirror_packages as mirror


TOOLS = ("apt-ftparchive", "createrepo_c", "dpkg-deb", "rpm", "rpmbuild")
MISSING_TOOLS = [tool for tool in TOOLS if shutil.which(tool) is None]
TIMESTAMP = 1798000000
VERSIONS = (("1.0.0", "1.0.0"), ("1.1.0~rc.1", "1.1.0~rc.1"))


def write_deb(directory, version, arch, *, name="alpamon", filename=None, summary="Test"):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / "root"
        (root / "DEBIAN").mkdir(parents=True, mode=0o755)
        root.chmod(0o755)
        (root / "DEBIAN/control").write_text(
            f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
            f"Maintainer: Test <test@example.org>\nDescription: {summary}\n")
        path = directory / (filename or f"{name}_{version.replace('~', '-')}_linux_{arch}.deb")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", root, path], check=True, capture_output=True)
    return path


def write_rpm(directory, version, arch, *, name="alpamon", filename=None, summary="Test", source=False):
    with tempfile.TemporaryDirectory() as temp:
        spec = Path(temp) / "test.spec"
        noarch = "BuildArch: noarch\n" if arch == "noarch" else ""
        spec.write_text(f"Name: {name}\nVersion: {version}\nRelease: 1\nSummary: {summary}\nLicense: MIT\n{noarch}"
                        "%description\nTest\n%files\n")
        subprocess.run(["rpmbuild", "-bs" if source else "-bb", "--target", arch, "--define", f"_topdir {temp}",
                        "--define", "use_source_date_epoch_as_buildtime 1", spec],
                       check=True, capture_output=True, env={**os.environ, "SOURCE_DATE_EPOCH": "1700000000"})
        built, = Path(temp).glob("SRPMS/*.rpm" if source else "RPMS/*/*.rpm")
        path = directory / (filename or f"{name}-{version.replace('~', '-')}-1.linux.{arch}.rpm")
        shutil.copyfile(built, path)
    return path


def write_checksums(directory, target):
    target.write_text("".join(f"{mirror.digest(path)}  {path.name}\n" for path in sorted(directory.iterdir())))
    return target


def tree(root):
    return {str(path.relative_to(root)): path.read_bytes() for path in root.rglob("*") if path.is_file()}


class ChecksumsTest(unittest.TestCase):
    def parse(self, *contents):
        with tempfile.TemporaryDirectory() as temp:
            paths = []
            for index, content in enumerate(contents):
                paths.append(Path(temp) / str(index))
                paths[-1].write_text(content)
            return build.read_checksums(paths)

    def test_reads_packages_from_every_manifest(self):
        first, second = "A" * 64, "b" * 64
        self.assertEqual({"a" * 64: "one.deb", second: "two.rpm"},
                         self.parse(f"{first}  one.deb\n{'c' * 64}  one.tar.gz\n", f"{second} *two.rpm\n"))

    def test_rejects_malformed_lines(self):
        for line in ("", "abc  one.deb", f"{'a' * 64}", f"{'a' * 64}  one.deb extra"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "Invalid checksum entry"):
                self.parse(line + "\n")

    def test_rejects_different_packages_with_the_same_checksum(self):
        # One file would satisfy both entries, so the other package could be missing unnoticed.
        first, second = f"{'a' * 64}  one.deb\n", f"{'A' * 64}  two.deb\n"
        for contents in ((first + second,), (first, second)):
            with self.subTest(files=len(contents)), self.assertRaisesRegex(ValueError, "one.deb and two.deb"):
                self.parse(*contents)

    def test_accepts_a_package_that_two_manifests_repeat(self):
        entry = f"{'a' * 64}  one.deb\n"
        self.assertEqual({"a" * 64: "one.deb"}, self.parse(entry, entry))

    def test_rejects_manifests_without_packages(self):
        with self.assertRaisesRegex(ValueError, "list no packages"):
            self.parse(f"{'a' * 64}  one.tar.gz\n")


class ArgumentsTest(unittest.TestCase):
    def test_rejects_prefixes_that_leave_the_repository_tree(self):
        for prefix in ("", "/stable", "stable/", "../stable", "a//b", "a b"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, "Invalid repository prefix"):
                build.build(Path("unused"), [], Path("unused"), prefix, TIMESTAMP)


# CI installs the tools, so there a missing one must fail the tests instead of skipping them.
@unittest.skipIf(MISSING_TOOLS and not os.environ.get("CI"), f"Missing tools: {', '.join(MISSING_TOOLS)}")
class BuildRepositoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.fixtures = Path(temp.name) / "packages"
        cls.fixtures.mkdir()
        for deb, rpm in VERSIONS:
            for deb_arch, rpm_arch in mirror.ARCHES.items():
                write_deb(cls.fixtures, deb, deb_arch)
                write_rpm(cls.fixtures, rpm, rpm_arch)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.packages = self.root / "packages"
        shutil.copytree(self.fixtures, self.packages)
        self.output = self.root / "out"

    def build(self, *, output=None, packages=None, prefix="dev", timestamp=TIMESTAMP):
        packages = packages or self.packages
        output = output or self.output
        checksums = write_checksums(packages, self.root / "checksums")
        build.build(packages, [checksums], output, prefix, timestamp)
        return output

    def assert_rejected(self, message, **kwargs):
        with self.assertRaisesRegex(ValueError, message):
            self.build(**kwargs)
        self.assertFalse(self.output.exists())
        self.assertEqual({"packages", "checksums"}, {path.name for path in self.root.iterdir()})

    def test_every_version_is_listed_with_unchanged_bytes(self):
        out = self.build()
        published = {hashlib.sha256(body).hexdigest() for name, body in tree(out).items()
                     if name.endswith((".deb", ".rpm"))}
        self.assertEqual({mirror.digest(path) for path in self.packages.iterdir()}, published)
        for arch, rpm_arch in mirror.ARCHES.items():
            packages = (out / f"apt/dev/dists/any/main/binary-{arch}/Packages").read_text()
            self.assertEqual(2, packages.count("Package: alpamon\n"))
            for deb, rpm in VERSIONS:
                self.assertIn(f"Filename: pool/main/a/alpamon/alpamon_{deb}_{arch}.deb\n", packages)
                self.assertTrue((out / f"apt/dev/pool/main/a/alpamon/alpamon_{deb}_{arch}.deb").is_file())
                self.assertTrue((out / f"yum/dev/{rpm_arch}/alpamon-{rpm}-1.{rpm_arch}.rpm").is_file())

    def test_release_file_describes_the_indexes(self):
        out = self.build()
        dist = out / "apt/dev/dists/any"
        header, entries = (dist / "Release").read_text().split("SHA256:\n")
        self.assertEqual("Origin: AlpacaX\nLabel: Alpamon\nSuite: any\nCodename: any\n"
                         f"Date: {format_datetime(datetime.fromtimestamp(TIMESTAMP, timezone.utc))}\n"
                         "Architectures: amd64 arm64\nComponents: main\n"
                         "Description: AlpacaX package repository\nAcquire-By-Hash: yes\n", header)
        names = []
        for line in entries.splitlines():
            checksum, size, name = line.split()
            names.append(name)
            path = dist / name
            self.assertEqual((checksum, int(size)), (mirror.digest(path), path.stat().st_size))
            self.assertEqual(path.read_bytes(), (path.parent / "by-hash/SHA256" / checksum).read_bytes())
        self.assertEqual([f"main/binary-{arch}/Packages{suffix}" for arch in ("amd64", "arm64")
                          for suffix in ("", ".bz2", ".gz")], names)

    def test_leaves_the_signatures_to_a_later_step(self):
        names = {name.rsplit("/", 1)[-1] for name in tree(self.build())}
        self.assertEqual({"Release", "repomd.xml"}, names & mirror.SIGNED_ROOTS)

    def test_output_ignores_input_names_order_and_modification_times(self):
        first = self.build()
        renamed = self.root / "renamed"
        renamed.mkdir()
        for index, path in enumerate(sorted(self.packages.iterdir(), reverse=True)):
            copy = shutil.copyfile(path, renamed / f"{index}{path.suffix}")
            os.utime(copy, (index, index))
        second = self.build(packages=renamed, output=self.root / "second")
        self.assertEqual(tree(first), tree(second))

    def test_index_content_comes_from_the_packages(self):
        # Two quick runs can agree by chance, so check what makes later runs agree.
        out = self.build()
        for arch, rpm_arch in mirror.ARCHES.items():
            packages = (out / f"apt/dev/dists/any/main/binary-{arch}/Packages").read_text()
            names = re.findall("^Filename: (.*)$", packages, re.MULTILINE)
            self.assertEqual(sorted(names), names)
            compressed = (out / f"apt/dev/dists/any/main/binary-{arch}/Packages.gz").read_bytes()
            self.assertEqual(bytes(4), compressed[4:8], "gzip modification time")
            primary, = (out / f"yum/dev/{rpm_arch}/repodata").glob("*-primary.xml.gz")
            times = re.findall(r'<time file="(\d+)" build="(\d+)"/>', gzip.decompress(primary.read_bytes()).decode())
            self.assertEqual(2, len(times))
            for modified, built in times:
                self.assertEqual(built, modified)

    def test_rejects_a_package_that_changes_while_it_is_copied(self):
        def copy(source, target):
            target.write_bytes(source.read_bytes() + b"x")

        with patch.object(build.shutil, "copyfile", side_effect=copy):
            self.assert_rejected("changed while it was copied")

    def test_only_timestamps_change_between_runs(self):
        first = tree(self.build())
        second = tree(self.build(output=self.root / "second", timestamp=TIMESTAMP + 60))
        self.assertEqual(first.keys(), second.keys())
        self.assertEqual({"apt/dev/dists/any/Release", "yum/dev/x86_64/repodata/repomd.xml",
                          "yum/dev/aarch64/repodata/repomd.xml"},
                         {name for name in first if first[name] != second[name]})

    def test_mirror_reader_accepts_the_tree(self):
        # The upload step can then reuse the mirror's rollback check and read-back.
        out = self.build()
        for release in out.rglob("Release"):
            shutil.copyfile(release, release.with_name("InRelease"))
            release.with_name("Release.gpg").touch()
        for repomd in out.rglob("repomd.xml"):
            repomd.with_name("repomd.xml.asc").touch()

        def fetch(url, target):
            target.parent.mkdir(parents=True, exist_ok=True)
            return Path(shutil.copyfile(out / url.removeprefix(mirror.PUBLIC + "/"), target))

        with (patch.object(mirror, "fetch", side_effect=fetch), patch.object(mirror, "verify_signature"),
              patch.object(mirror, "verified_inrelease", side_effect=lambda key, path: path.read_bytes())):
            snapshot = mirror.Snapshot(self.root / "staging", "dev", mirror.PUBLIC, Path("keyring")).load()
            snapshot.fetch_pool()
            snapshot.release("v1.0.0", required=True)
            snapshot.release("v1.1.0-rc.1", required=True)
        self.assertEqual({}, snapshot.additional_apt_indexes)
        self.assertEqual({"x86_64": TIMESTAMP, "aarch64": TIMESTAMP}, snapshot.rpm_timestamps)
        self.assertEqual(TIMESTAMP, snapshot.apt_date.timestamp())

    def test_architecture_independent_packages_reach_both_architectures(self):
        write_deb(self.packages, "2.0", "all", name="extra")
        write_rpm(self.packages, "2.0", "noarch", name="extra")
        out = self.build(prefix="new/dev")
        for arch, rpm_arch in mirror.ARCHES.items():
            index = gzip.decompress((out / f"apt/new/dev/dists/any/main/binary-{arch}/Packages.gz").read_bytes())
            self.assertIn(b"Filename: pool/main/e/extra/extra_2.0_all.deb\n", index)
            self.assertTrue((out / f"yum/new/dev/{rpm_arch}/extra-2.0-1.noarch.rpm").is_file())

    def test_rejects_bytes_missing_from_the_checksums(self):
        checksums = write_checksums(self.packages, self.root / "checksums")
        path = next(self.packages.glob("*.rpm"))
        path.write_bytes(path.read_bytes() + b"x")
        with self.assertRaisesRegex(ValueError, f"No checksum entry matches {path.name}"):
            build.build(self.packages, [checksums], self.output, "dev", TIMESTAMP)
        self.assertFalse(self.output.exists())

    def test_rejects_a_listed_package_that_is_absent(self):
        # The repository is rebuilt from the whole set, so an absent file would drop a published version.
        checksums = write_checksums(self.packages, self.root / "checksums")
        path = next(self.packages.glob("*1.0.0*.deb"))
        path.unlink()
        with self.assertRaisesRegex(ValueError, f"Listed packages are missing: {path.name}"):
            build.build(self.packages, [checksums], self.output, "dev", TIMESTAMP)

    def test_reads_packages_from_paths_that_rpm_would_expand(self):
        packages = self.root / "a[1]'b"
        self.packages.rename(packages)
        for path in list(packages.glob("*.rpm")):
            path.rename(path.with_name(path.stem + "{1,2}.rpm"))
        self.assertEqual(4, len(list(self.build(packages=packages).rglob("*.rpm"))))

    def test_rejects_a_package_that_the_index_tools_leave_out(self):
        path = next(self.packages.glob("*.deb"))
        body = path.read_bytes()
        path.write_bytes(body[:-60])
        self.assert_rejected("The APT index does not match the packages")
        path.write_bytes(body)

        def run(*args, **kwargs):
            if args[0] == "createrepo_c":
                args = (*args[:-1], "--excludes", "*1.0.0*", args[-1])
            return real_run(*args, **kwargs)

        real_run = build.run
        with patch.object(build, "run", side_effect=run):
            self.assert_rejected("The RPM index for x86_64 does not match the packages")

    def test_rejects_two_files_for_one_package(self):
        for write, arch, filename in ((write_deb, "amd64", "again.deb"), (write_rpm, "x86_64", "again.rpm")):
            with self.subTest(write=write.__name__):
                duplicate = write(self.packages, "1.0.0", arch, filename=filename, summary="Rebuilt")
                self.assert_rejected("Two packages would be published as")
                duplicate.unlink()

    def test_rejects_unsupported_architectures_and_source_packages(self):
        for write, options in ((write_deb, {"arch": "i386"}), (write_rpm, {"arch": "i686"}),
                               (write_rpm, {"arch": "x86_64", "source": True})):
            with self.subTest(write=write.__name__, **options):
                path = write(self.packages, "3.0", **options)
                self.assert_rejected(f"Unsupported architecture .* for {path.name}")
                path.unlink()

    def test_rejects_versions_that_are_unsafe_in_a_url(self):
        write_deb(self.packages, "1.0+git", "amd64")
        self.assert_rejected("Invalid package path")

    def test_requires_packages_for_every_architecture(self):
        for pattern, message in (("*arm64.deb", "No deb packages for arm64"),
                                 ("*aarch64.rpm", "No rpm packages for aarch64")):
            with self.subTest(pattern=pattern):
                removed = [(path, path.read_bytes()) for path in self.packages.glob(pattern)]
                for path, _ in removed:
                    path.unlink()
                self.assert_rejected(message)
                for path, body in removed:
                    path.write_bytes(body)

    def test_keeps_an_existing_output(self):
        self.output.mkdir()
        (self.output / "keep").touch()
        with self.assertRaisesRegex(ValueError, "must be empty"):
            self.build()
        self.assertEqual(["keep"], [path.name for path in self.output.iterdir()])


if __name__ == "__main__":
    unittest.main()
