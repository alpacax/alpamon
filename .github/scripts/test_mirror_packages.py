from contextlib import contextmanager
import bz2
from dataclasses import replace
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import mirror_packages as mirror


SIGNED_PAIRS = (
    ("apt/dev/dists/any/Release", ".gpg"),
    ("yum/dev/x86_64/repodata/repomd.xml", ".asc"),
)
INRELEASE = "apt/dev/dists/any/InRelease"


class MirrorPackagesTest(unittest.TestCase):
    def test_channel_configuration(self):
        expected = {
            "stable": ("alpacax/alpamon", "45EEEFC6B61A4E5D6470FEB11AB4A4C1C4261A52"),
            "latest": ("alpacax/alpamon-latest", "92211134CC9DB56E46A46401EBD7E931E557DF3F"),
            "dev": ("alpacax/alpamon-dev", "470EC599EE6D4B1B789370A012AB73ADDAA0DBA6"),
            "cli": ("alpacax/alpacon", "64BDECB415582080CBA4406BC81B3F848E825C4F"),
        }
        for channel, (repository, fingerprint) in expected.items():
            with self.subTest(channel=channel):
                config = mirror.CHANNELS[channel]
                package = "alpacon" if channel == "cli" else "alpamon"
                self.assertEqual(repository, config.repository)
                self.assertEqual(channel, config.prefix)
                self.assertEqual(fingerprint, config.fingerprint)
                self.assertEqual((f"{channel}.gpg", f"{channel}.asc"), config.key_files)
                self.assertEqual(package, config.package)
                release_repository = "alpacax/alpacon-cli" if channel == "cli" else "alpacax/alpamon"
                self.assertEqual(release_repository, config.release_checksums.repository)

    def test_plugin_channels_use_their_own_package_and_signing_key(self):
        expected = {
            "cert-authority": ("alpamon-cert-authority", "59F66BEED352623BF300876191D19EC1B70C73D0"),
            "dhcp": ("alpamon-dhcp-plugin", "5F4F6BAB0BC86A312B2DA3EE179249695289F661"),
            "dns": ("alpamon-dns-plugin", "8D37343CD51E03B9587319A632D4C8E5ECE3725B"),
            "power": ("alpamon-power-plugin", "A5ABCF1C043297BBFFB78FB9F7B4F4E5F0DF8D21"),
            "proxy": ("alpamon-proxy-plugin", "4E8AAC65995A4E5AA01761B1DF80651DD8F9AA21"),
            "repository": ("alpamon-repository-plugin", "1E803D5DC79232237AAB9E53C28257CD0DF2BBA0"),
        }
        sums = {name: sha for sha, name in (
            line.split() for line in (mirror.KEYS / "SHA256SUMS").read_text().splitlines()
        )}
        for channel, (package, fingerprint) in expected.items():
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as temp:
                config = mirror.CHANNELS[channel]
                self.assertEqual(f"alpacax/{package}", config.repository)
                self.assertEqual(package, config.package)
                self.assertEqual(channel, config.prefix)
                self.assertEqual(fingerprint, config.fingerprint)
                self.assertEqual((f"{channel}.gpg", f"{channel}.asc"), config.key_files)
                self.assertEqual((f"{package}-archive-keyring.gpg", f"RPM-GPG-KEY-{package}"),
                                 config.published_key_files)
                self.assertIsNone(config.release_checksums)
                with patch.object(mirror, "fetch", return_value=mirror.KEYS / f"{channel}.asc"):
                    for key in mirror.keyring(config, channel, Path(temp)):
                        self.assertEqual(sums[key.name], mirror.digest(key))

    def test_deb_only_plugins_publish_and_read_back_both_apt_architectures(self):
        for channel in ("dhcp", "power"):
            with self.subTest(channel=channel):
                self.publish_deb_only(channel)

    def test_deb_only_plugins_check_the_published_inrelease(self):
        for channel in ("dhcp", "power"):
            with self.subTest(channel=channel), self.assertRaisesRegex(ValueError, "Live indexes do not match"):
                self.publish_deb_only(channel, change_inrelease=True)

    def publish_deb_only(self, channel, *, change_inrelease=False):
        config = mirror.CHANNELS[channel]
        source = self.apt_repository({}, package=config.package)
        origin = f"https://packagecloud.io/{config.repository}/any/"
        prefix = f"apt/{channel}"
        inrelease = f"{prefix}/dists/any/InRelease"
        stored = {}

        def put(key, path, **kwargs):
            stored[key] = path.read_bytes()
            if change_inrelease and key == inrelease:
                stored[key] = stored[key].removesuffix(b"\n")

        def fetch(url, path):
            if url.startswith(mirror.PUBLIC + "/"):
                body = stored[url.removeprefix(mirror.PUBLIC + "/")]
            else:
                self.assertTrue(url.startswith(origin), url)
                body = source[url.removeprefix(origin)]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
            return path

        with tempfile.TemporaryDirectory() as temp:
            keys = tuple(mirror.KEYS / name for name in config.key_files)
            output, summary = Path(temp) / "output", Path(temp) / "summary"
            env = {"CHANNEL": channel, "MIRROR_TAG": "v1.3.1", "GITHUB_REF": "refs/tags/v2.0.0",
                   "GITHUB_REF_NAME": "v2.0.0", "PACKAGE_BUCKET": "test", "PACKAGE_DISTRIBUTION_ID": "test",
                   "RUNNER_TEMP": temp, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
            with (patch.dict(os.environ, env), patch.object(mirror, "keyring", return_value=keys),
                  patch.object(mirror, "fetch", side_effect=fetch), patch.object(mirror, "verify_signature"),
                  patch.object(mirror, "verified_inrelease", side_effect=lambda key, path: path.read_bytes()),
                  patch.object(mirror.Snapshot, "yum") as yum, patch.object(mirror.Bucket, "get", return_value=None),
                  patch.object(mirror.Bucket, "put", side_effect=put),
                  patch.object(mirror.subprocess, "run") as invalidate, patch.object(mirror, "time") as clock):
                clock.monotonic.side_effect = [0, 0, 5 * 60 + 1]
                mirror.mirror()

            yum.assert_not_called()
            expected = {f"{prefix}/{key}": body for key, body in source.items()}
            expected[f"{prefix}/{config.published_key_files[0]}"] = keys[0].read_bytes()
            self.assertEqual(expected, stored)
            self.assertEqual([f"{prefix}/pool/amd64.deb", f"{prefix}/pool/arm64.deb"], list(stored)[:2])
            self.assertEqual(inrelease, next(reversed(stored)))
            args = invalidate.call_args.args[0]
            self.assertEqual([f"/{prefix}/dists/*"], args[args.index("--paths") + 1:])
            self.assertEqual({"deb-only=true", "release-version=1.3.1", "deb-version=1.3.1"},
                             set(output.read_text().splitlines()))
            self.assertNotIn("RPM key", summary.read_text())

    def test_deb_only_release_still_requires_both_architectures_at_the_requested_version(self):
        snapshot = mirror.Snapshot(Path("staging"), "dhcp", "https://example.org", Path("keyring"))
        for arch, version in (("amd64", "1.3.1"), ("arm64", "1.3.0")):
            snapshot.add(mirror.Package(f"pool/{arch}.deb", snapshot.config.package, version, arch, "", "sha256"))
        self.assertFalse(snapshot.release("v1.3.1"))
        with self.assertRaisesRegex(ValueError, "1.3.1 arm64 deb"):
            snapshot.release("v1.3.1", required=True)

    def test_missing_rpms_cannot_turn_an_existing_channel_into_a_deb_only_mirror(self):
        for channel in ("stable", "latest", "dev", "cli", "cert-authority", "dns", "proxy", "repository"):
            with self.subTest(channel=channel):
                snapshot = mirror.Snapshot(Path("staging"), channel, "https://example.org", Path("keyring"))
                for arch in ("amd64", "arm64"):
                    snapshot.add(mirror.Package(f"pool/{arch}.deb", snapshot.config.package,
                                                "1.3.1", arch, "checksum", "sha256"))
                self.assertFalse(snapshot.release("v1.3.1"))
                with self.assertRaisesRegex(ValueError, "x86_64 rpm"):
                    snapshot.release("v1.3.1", required=True)
                with (patch.object(snapshot, "apt"), patch.object(snapshot, "yum"),
                      self.assertRaisesRegex(ValueError, "No .* RPMs for x86_64")):
                    snapshot.load()

    def test_cli_key_names_are_distinct_from_alpamon(self):
        # The probe uses the published basenames for the local key files too.
        cli_keys = mirror.CHANNELS["cli"].published_key_files
        self.assertEqual(("alpacon-archive-keyring.gpg", "RPM-GPG-KEY-alpacon"), cli_keys)
        for channel in ("stable", "latest", "dev"):
            with self.subTest(channel=channel):
                self.assertTrue(set(cli_keys).isdisjoint(mirror.CHANNELS[channel].published_key_files))

    def test_rejects_unknown_channel_before_fetching(self):
        with (patch.dict(os.environ, {"CHANNEL": "unknown"}, clear=True),
              patch.object(mirror, "fetch") as fetch):
            with self.assertRaisesRegex(ValueError, "Expected channel"):
                mirror.mirror()
            fetch.assert_not_called()

    def test_rejects_wrong_key_fingerprint_even_when_served_bytes_match(self):
        config = replace(mirror.CHANNELS["cli"], fingerprint=mirror.CHANNELS["stable"].fingerprint)
        with (tempfile.TemporaryDirectory() as temp,
              patch.object(mirror, "fetch", return_value=mirror.KEYS / "cli.asc")):
            with self.assertRaisesRegex(ValueError, f"expected {config.fingerprint}, got 64BDECB4"):
                mirror.keyring(config, "cli", Path(temp))

    def test_release_manifest_matches_package_assets_and_rejects_a_wrong_checksum(self):
        for channel in ("stable", "cli"):
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as temp:
                staging = Path(temp)
                package = "alpacon" if channel == "cli" else "alpamon"
                repository = "alpacon-cli" if channel == "cli" else "alpamon"
                snapshot = mirror.Snapshot(staging, channel, "https://example.org", Path("keyring"))
                manifest = staging / f"{package}-1.21.2-checksums.sha256"
                entries = []
                for deb_arch, rpm_arch in mirror.ARCHES.items():
                    rpm_asset = (f"alpacon_1.21.2_linux_{deb_arch}.rpm" if channel == "cli"
                                 else f"alpamon-1.21.2-1.linux.{deb_arch}.rpm")
                    for ext, arch, version, asset in (
                        ("deb", deb_arch, "1.21.2", f"{package}_1.21.2_linux_{deb_arch}.deb"),
                        ("rpm", rpm_arch, "1.21.2-1", rpm_asset),
                    ):
                        key = f"index/{package}-{arch}.{ext}"
                        path = staging / key
                        path.parent.mkdir(exist_ok=True)
                        path.write_text(key)
                        checksum = mirror.digest(path)
                        snapshot.add(mirror.Package(key, package, version, arch, checksum, "sha256"))
                        entries.append(f"{checksum}  {asset}\n")
                manifest.write_text("".join(entries))
                with patch.object(mirror, "fetch", return_value=manifest) as fetch:
                    snapshot.verify_release_manifest("v1.21.2")
                    fetch.assert_called_once_with(
                        f"https://github.com/alpacax/{repository}/releases/download/v1.21.2/{manifest.name}",
                        manifest,
                    )
                    path.write_bytes(b"wrong package")
                    with self.assertRaisesRegex(ValueError, f"sha256 mismatch for {path.name}"):
                        snapshot.verify_release_manifest("v1.21.2")

    def test_channel_without_release_checksums_does_not_fetch_a_manifest(self):
        config = replace(mirror.CHANNELS["cli"], release_checksums=None)
        with (patch.dict(mirror.CHANNELS, {"cli": config}),
              patch.object(mirror, "fetch") as fetch):
            snapshot = mirror.Snapshot(Path("staging"), "cli", "https://example.org", Path("keyring"))
            snapshot.verify_release_manifest("v1.21.2")
            fetch.assert_not_called()

    def test_publishes_every_apt_index_at_plain_and_write_once_paths(self):
        indexes = {
            "main/binary-i386/Packages": b"",
            "main/binary-i386/Packages.gz": gzip.compress(b"", mtime=0),
            "main/binary-i386/Packages.bz2": bz2.compress(b""),
            "Contents-i386.gz": gzip.compress(b"", mtime=0),
            "main/source/Sources": b"",
        }
        with self.apt_snapshot(indexes) as snapshot:
            snapshot.apt()
            env = {"CHANNEL": "dev", "MIRROR_TAG": "", "GITHUB_REF": "refs/heads/dev",
                   "PACKAGE_BUCKET": "test", "PACKAGE_DISTRIBUTION_ID": "test", "RUNNER_TEMP": str(snapshot.staging)}
            uploads = {}

            def s3(operation, *args, **kwargs):
                if operation in ("get-object", "head-object"):
                    return None
                if operation == "list-objects-v2":
                    return {}
                self.assertEqual("put-object", operation)
                key = args[args.index("--key") + 1]
                uploads[key] = (args[args.index("--body") + 1].read_bytes(), args)
                return {}

            with (patch.dict(os.environ, env), patch.object(mirror, "ready_snapshot", return_value=snapshot),
                  patch.object(mirror, "keyring", return_value=(snapshot.key, snapshot.key)),
                  patch.object(snapshot, "fetch_pool"), patch.object(mirror.Bucket, "s3", side_effect=s3),
                  patch.object(mirror.subprocess, "run"), patch.object(mirror, "read_back"),
                  patch.object(mirror, "report")):
                mirror.mirror()

        for name, body in indexes.items():
            with self.subTest(index=name):
                alias = f"apt/dev/dists/any/{name}"
                by_hash = f"{alias.rsplit('/', 1)[0]}/by-hash/SHA256/{hashlib.sha256(body).hexdigest()}"
                self.assertIn(alias, uploads.keys())
                self.assertIn(by_hash, uploads.keys())
                self.assertEqual(body, uploads[alias][0])
                self.assertEqual(body, uploads[by_hash][0])
                self.assertNotIn("--if-none-match", uploads[alias][1])
                self.assertEqual(("--if-none-match", "*"), uploads[by_hash][1][-2:])
                publish_order = list(uploads)
                self.assertLess(publish_order.index(by_hash), publish_order.index(alias))
                self.assertLess(publish_order.index(alias), publish_order.index("apt/dev/dists/any/Release"))

    def test_rejects_unknown_apt_release_entry(self):
        name = "main/unknown/Unexpected.gz"
        with self.apt_snapshot({name: b"unknown index"}) as snapshot:
            with self.assertRaisesRegex(ValueError, name):
                snapshot.apt()

    def test_rejects_nonempty_foreign_apt_index(self):
        name = "main/binary-i386/Packages.gz"
        with self.apt_snapshot({name: gzip.compress(b"Package: alpamon\n")}) as snapshot:
            snapshot.apt()
            with self.assertRaisesRegex(ValueError, f"{name}.*APT architecture i386 needs mirroring"):
                snapshot.verify_additional_apt_indexes()

    def apt_repository(self, extra_indexes, *, package=None):
        dist = "dists/any/"
        release = "Acquire-By-Hash: yes\nDate: Wed, 09 Dec 2026 00:00:00 +0000\nSHA256:\n"
        remote = {}
        indexes = dict(extra_indexes)
        for arch in mirror.ARCHES:
            records = b""
            if package:
                key = f"pool/{arch}.deb"
                remote[key] = arch.encode()
                sha256 = hashlib.sha256(remote[key]).hexdigest()
                records = (f"Package: {package}\nVersion: 1.3.1\nArchitecture: {arch}\n"
                           f"Filename: {key}\nSHA256: {sha256}\n").encode()
            for filename, body in (("Packages", records), ("Packages.gz", gzip.compress(records)),
                                   ("Packages.bz2", bz2.compress(records))):
                name = f"main/binary-{arch}/{filename}"
                indexes[name] = body
                checksum = hashlib.sha256(body).hexdigest()
                remote[f"{dist}main/binary-{arch}/by-hash/SHA256/{checksum}"] = body
        for name, body in indexes.items():
            release += f" {hashlib.sha256(body).hexdigest()} {len(body)} {name}\n"
            remote[dist + name] = body
        remote[dist + "InRelease"] = remote[dist + "Release"] = release.encode()
        remote[dist + "Release.gpg"] = b"signature"
        return remote

    @contextmanager
    def apt_snapshot(self, extra_indexes):
        remote = self.apt_repository(extra_indexes)
        with tempfile.TemporaryDirectory() as temp:
            staging = Path(temp)
            keyring = staging / "keyring"
            keyring.write_bytes(b"keyring")
            snapshot = mirror.Snapshot(staging, "dev", "https://example.org", keyring)

            def get(key):
                path = staging / key
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(remote[key.removeprefix("apt/dev/")])
                return path

            with (patch.object(snapshot, "get", side_effect=get),
                  patch.object(mirror, "verified_inrelease", side_effect=lambda key, path: path.read_bytes()),
                  patch.object(mirror, "verify_signature")):
                yield snapshot

    def test_lost_upload_response_restores_both_objects(self):
        for root, suffix in SIGNED_PAIRS:
            signature = root + suffix
            previous = {root: b"previous index", signature: b"previous signature"}
            for key, body, uploads in ((root, b"new index", [root] * 3),
                                       (signature, b"new signature", [root] + [signature] * 3)):
                stored = previous.copy()
                with (self.subTest(root=root, lost_response=key),
                      self.signed_pair_publish(root, signature, stored, lost_responses={(key, body)}) as writes):
                    with self.assertRaisesRegex(mirror.S3Error, "index upload response lost"):
                        mirror.mirror()
                    self.assertEqual(previous[root], stored[root])
                    self.assertEqual(previous[signature], stored[signature])
                    self.assertEqual(uploads + [signature, root], writes)
                    self.assertNotIn(INRELEASE, stored)

    def test_failed_restore_names_both_objects_and_the_repair(self):
        for root, suffix in SIGNED_PAIRS:
            signature = root + suffix
            previous = {root: b"previous index", signature: b"previous signature"}
            for key, restores in ((signature, [signature] * 3 + [root]), (root, [signature] + [root] * 3)):
                stored = previous.copy()
                with (self.subTest(root=root, failed_restore=key),
                      self.signed_pair_publish(root, signature, stored,
                                               lost_responses={(signature, b"new signature")},
                                               rejected_puts={(key, previous[key])}) as writes):
                    with self.assertRaises(mirror.S3Error) as error:
                        mirror.mirror()
                    message = str(error.exception)
                    self.assertIn(root + " and " + signature + " may be inconsistent", message)
                    self.assertIn("Rerun the workflow to repair them", message)
                    self.assertEqual([root] + [signature] * 3 + restores, writes)
                    self.assertNotIn(INRELEASE, stored)

    def test_first_publish_root_failure_leaves_signature(self):
        for root, suffix in SIGNED_PAIRS:
            signature = root + suffix
            stored = {}
            with (self.subTest(root=root),
                  self.signed_pair_publish(root, signature, stored, rejected_puts={(root, b"new index")}) as writes):
                with self.assertRaisesRegex(mirror.S3Error, "index upload failed"):
                    mirror.mirror()
                self.assertEqual([signature, root, root, root], writes)
                self.assertEqual(b"new signature", stored[signature])
                self.assertNotIn(root, stored)
                self.assertNotIn(INRELEASE, stored)

    def test_first_publish_uploads_signature_before_root(self):
        for root, suffix in SIGNED_PAIRS:
            signature = root + suffix
            stored = {}
            with self.subTest(root=root), self.signed_pair_publish(root, signature, stored) as writes:
                mirror.mirror()
                self.assertEqual([signature, root, INRELEASE], writes)
                self.assertEqual(b"new signature", stored[signature])
                self.assertEqual(b"new index", stored[root])
                self.assertEqual(b"new InRelease", stored[INRELEASE])

    def test_publish_repairs_an_existing_root_with_no_signature(self):
        for root, suffix in SIGNED_PAIRS:
            signature = root + suffix
            stored = {root: b"previous index"}
            with self.subTest(root=root), self.signed_pair_publish(root, signature, stored) as writes:
                mirror.mirror()
                self.assertEqual([signature, root, INRELEASE], writes)
                self.assertEqual(b"new signature", stored[signature])
                self.assertEqual(b"new index", stored[root])

    @contextmanager
    def signed_pair_publish(self, root, signature, stored, *, lost_responses=(), rejected_puts=()):
        with tempfile.TemporaryDirectory() as temp:
            indexes = {}
            for key, content in ((root, b"new index"), (signature, b"new signature"), (INRELEASE, b"new InRelease")):
                path = Path(temp) / Path(key).name
                path.write_bytes(content)
                indexes[key] = path
            snapshot = SimpleNamespace(packages={}, by_hash={}, index_data={}, indexes=indexes,
                                       verify_additional_apt_indexes=Mock(), fetch_pool=Mock())
            writes = []

            def s3(operation, *args, **kwargs):
                if operation == "get-object":
                    key = args[args.index("--key") + 1]
                    if key not in stored:
                        return None
                    args[-1].write_bytes(stored[key])
                elif operation == "list-objects-v2":
                    key = args[args.index("--prefix") + 1]
                    return {"Contents": [{"Key": key}]} if key in stored else {}
                elif operation == "put-object":
                    key = args[args.index("--key") + 1]
                    if key in indexes:
                        writes.append(key)
                    body = args[args.index("--body") + 1].read_bytes()
                    if (key, body) in rejected_puts:
                        raise mirror.S3Error("index upload failed")
                    stored[key] = body
                    if (key, body) in lost_responses:
                        raise mirror.S3Error("index upload response lost")
                else:
                    self.fail(f"Unexpected S3 operation: {operation}")
                return {}

            env = {"CHANNEL": "dev", "MIRROR_TAG": "", "GITHUB_REF": "refs/heads/dev",
                   "PACKAGE_BUCKET": "test", "PACKAGE_DISTRIBUTION_ID": "test", "RUNNER_TEMP": temp}
            with (patch.dict(os.environ, env), patch.object(mirror, "ready_snapshot", return_value=snapshot),
                  patch.object(mirror, "keyring", return_value=(indexes[root], indexes[root])),
                  patch.object(mirror, "check_rollback"), patch.object(mirror.Bucket, "s3", side_effect=s3),
                  patch.object(mirror.subprocess, "run"), patch.object(mirror, "read_back"),
                  patch.object(mirror, "report")):
                yield writes

    def test_read_back_waits_for_each_signed_root_even_when_records_match(self):
        for root in sorted(mirror.SIGNED_ROOTS):
            with self.subTest(root=root), tempfile.TemporaryDirectory() as temp:
                published = Path(temp) / "published"
                stale = Path(temp) / "stale"
                published.write_bytes(b"new signed root")
                stale.write_bytes(b"stale signed root")
                key = f"index/{root}"
                snapshot = SimpleNamespace(channel="dev", packages={"package": "record"}, indexes={key: published},
                                           additional_apt_indexes={}, release=Mock())
                stale_snapshot = SimpleNamespace(packages=snapshot.packages, indexes={key: stale}, release=Mock())
                with (patch.object(mirror.Snapshot, "load", side_effect=[stale_snapshot, snapshot]) as load,
                      patch.object(mirror.time, "sleep")):
                    mirror.read_back(snapshot, Path(temp), Path("keyring"), "", False)
                self.assertEqual(2, load.call_count)

    def test_read_back_rejects_stale_foreign_index_at_either_path(self):
        key = "apt/dev/dists/any/main/binary-i386/Packages"
        checksum = hashlib.sha256(b"").hexdigest()
        by_hash = f"apt/dev/dists/any/main/binary-i386/by-hash/SHA256/{checksum}"
        for stale_key in (key, by_hash):
            with self.subTest(stale=stale_key), tempfile.TemporaryDirectory() as temp:
                verified = Path(temp) / "verified"
                stale = Path(temp) / "stale"
                verified.write_bytes(b"")
                stale.write_bytes(b"stale index")
                snapshot = SimpleNamespace(channel="dev", packages={}, indexes={},
                                           additional_apt_indexes={key: ("i386", checksum, 0)})
                corrupt = {key: verified, by_hash: verified, stale_key: stale}
                first = SimpleNamespace(packages={}, indexes={}, release=Mock(), get=Mock(side_effect=corrupt.get))
                second = SimpleNamespace(packages={}, indexes={}, release=Mock(), get=Mock(return_value=verified))
                with (patch.object(mirror.Snapshot, "load", side_effect=[first, second]) as load,
                      patch.object(mirror.time, "sleep")):
                    mirror.read_back(snapshot, Path(temp), Path("keyring"), "", False)
                self.assertEqual(2, load.call_count)
                self.assertEqual([key, by_hash], [call.args[0] for call in second.get.call_args_list])

    def test_ready_snapshot_refetches_pair_after_bad_signature(self):
        for outcome in ("good", "deadline", "wrong key"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as temp:
                remote_pair = [b"old index", b"new signature", b"new index", b"new signature"]

                def fetch(url, path):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(remote_pair.pop(0))
                    return path

                def load(snapshot):
                    root = snapshot.get("yum/dev/x86_64/repodata/repomd.xml")
                    signature = snapshot.get("yum/dev/x86_64/repodata/repomd.xml.asc")
                    mirror.verify_signature(snapshot.key, signature, root)
                    return snapshot

                def gpgv(args, **kwargs):
                    self.assertEqual(b"new signature", args[-2].read_bytes())
                    index = args[-1].read_bytes()
                    if outcome == "wrong key":
                        output = b"[GNUPG:] NO_PUBKEY 1234\ngpgv: No public key\n"
                    elif outcome == "deadline" or index == b"old index":
                        output = b"[GNUPG:] BADSIG 1234\ngpgv: BAD signature for " + index
                    else:
                        return subprocess.CompletedProcess(args, 0, b"", b"")
                    raise subprocess.CalledProcessError(1, args, stderr=output)

                with (patch.object(mirror, "fetch", side_effect=fetch) as get,
                      patch.object(mirror.Snapshot, "load", load),
                      patch.object(mirror.subprocess, "run", side_effect=gpgv),
                      patch.object(mirror.time, "monotonic", side_effect=[0, 10]),
                      patch.object(mirror.time, "sleep")):
                    if outcome == "good":
                        mirror.ready_snapshot(Path(temp), "dev", "https://example.org", Path("keyring"), "", 10)
                    else:
                        expected = "BAD signature for new index" if outcome == "deadline" else "No public key"
                        with self.assertRaisesRegex(ValueError, expected):
                            mirror.ready_snapshot(Path(temp), "dev", "https://example.org", Path("keyring"), "", 10)
                self.assertEqual(2 if outcome == "wrong key" else 4, get.call_count)
