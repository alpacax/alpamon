import base64
from contextlib import contextmanager
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from mirror_packages import digest
from publish_release_assets import ALIASES, Release, advance_pointer, publish, validate
from release_storage import MAX_PUT_BYTES, ReleaseBucket


SHA256 = "a" * 64
OTHER_SHA256 = "b" * 64
KEY = "alpamon/latest.json"


class BundleTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.source = root / "install.ps1"
        self.release = Release("v2.11.0")
        self.bundle = root / "bundle"
        self.bundle.mkdir()
        for name in self.release.assets:
            (self.bundle / name).write_text(name, encoding="ascii")
        self.source.write_bytes((self.bundle / self.source.name).read_bytes())
        self.manifest = self.bundle / self.release.manifest
        self.alias = self.bundle / ALIASES[1]
        self.write_manifest(self.release.assets)
        self.github_release = root / "github-release.json"
        self.metadata = {
            "isDraft": False,
            "isPrerelease": False,
            "tagName": self.release.tag,
            "assets": [{"name": name, "digest": f"sha256:{digest(self.bundle / name)}"}
                       for name in sorted(self.release.files)],
        }
        self.github_release.write_text(json.dumps(self.metadata), encoding="ascii")

    def write_manifest(self, names):
        contents = "".join(f"{digest(self.bundle / name)}  {name}\n" for name in sorted(names))
        self.manifest.write_text(contents, encoding="ascii")
        self.alias.write_bytes(self.manifest.read_bytes())

    def test_missing_archive_prevents_any_write(self):
        name = "alpamon-2.11.0-darwin-arm64.tar.gz"
        (self.bundle / name).unlink()
        bucket = Mock()
        with patch("publish_release_assets.SOURCE", self.source):
            with self.assertRaisesRegex(ValueError, f"missing {name}"):
                publish(bucket, "alpamon", self.release, self.bundle, self.bundle.parent, self.github_release)
        self.assertEqual(bucket.mock_calls, [])

    def test_extra_file(self):
        (self.bundle / "unexpected.zip").touch()
        with self.assertRaisesRegex(ValueError, "unexpected unexpected.zip"):
            validate(self.release, self.bundle, self.source)

    def test_manifest_omits_archive(self):
        name = "alpamon-2.11.0-darwin-arm64.tar.gz"
        self.write_manifest(self.release.assets - {name})
        with self.assertRaisesRegex(ValueError, f"Invalid release manifest: missing {name}"):
            validate(self.release, self.bundle, self.source)

    def test_script_can_match_manifest_but_differ_from_source(self):
        self.source.write_text("different installer", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "install.ps1 differs from the checked-out source"):
            validate(self.release, self.bundle, self.source)

    def test_checksum_alias_must_match_the_versioned_manifest(self):
        self.alias.write_text("different manifest", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "sha256 mismatch for alpamon-checksums.sha256"):
            validate(self.release, self.bundle, self.source)

    def test_replaced_github_asset_prevents_any_write(self):
        self.metadata["assets"][0]["digest"] = f"sha256:{OTHER_SHA256}"
        self.github_release.write_text(json.dumps(self.metadata), encoding="ascii")
        bucket = Mock()
        with patch("publish_release_assets.SOURCE", self.source):
            with self.assertRaisesRegex(ValueError, "GitHub release checksum differs"):
                publish(bucket, "alpamon", self.release, self.bundle, self.bundle.parent, self.github_release)
        self.assertEqual(bucket.mock_calls, [])

    def test_manifest_and_pointer_follow_verified_assets(self):
        events = []
        bucket = Mock()

        def put(key, path, sha256):
            self.assertEqual(digest(path), sha256)
            events.append(("put", key.rsplit("/", 1)[1]))

        def fetch(url, path):
            events.append(("read", url.rsplit("/", 1)[1]))
            path.write_bytes((self.bundle / path.name).read_bytes())
            return path

        def pointer(*_args):
            events.append(("pointer", self.release.tag))

        bucket.put_immutable.side_effect = put
        readback = self.bundle.parent / "readback"
        readback.mkdir()
        with (patch("publish_release_assets.SOURCE", self.source),
              patch("publish_release_assets.fetch", side_effect=fetch),
              patch("publish_release_assets.advance_pointer", side_effect=pointer)):
            publish(bucket, "alpamon", self.release, self.bundle, readback, self.github_release)

        assets = sorted(self.release.files - {self.release.manifest})
        self.assertEqual(events, [("put", name) for name in assets] + [("read", name) for name in assets] + [
            ("put", self.release.manifest), ("read", self.release.manifest), ("pointer", self.release.tag),
        ])


class WriteOnceTests(unittest.TestCase):
    def setUp(self):
        env = dict(AWS_REGION="us-east-1", AWS_ACCESS_KEY_ID="test", AWS_SECRET_ACCESS_KEY="test",
                   AWS_SESSION_TOKEN="test")
        with patch.dict("os.environ", env):
            self.bucket = ReleaseBucket("release-fixture")
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path = root / "asset"
        self.path.write_bytes(b"release asset")
        self.key = "alpamon/releases/v2.11.0/asset"
        self.requests = []

    def try_existing(self, stored_sha256):
        @contextmanager
        def request(method, key, **options):
            self.requests.append(method)
            self.assertEqual(key, self.key)
            if method == "PUT":
                self.assertEqual(options["if-none-match"], "*")
                self.assertEqual(options["body"].read(), self.path.read_bytes())
                yield Mock(status=412)
            elif method == "HEAD":
                self.assertEqual(options["x-amz-checksum-mode"], "ENABLED")
                yield Mock(getheader=Mock(return_value=stored_sha256))
            else:
                self.fail(f"Unexpected request: {method}")

        with patch.object(self.bucket, "request", side_effect=request):
            self.bucket.put_immutable(self.key, self.path, digest(self.path))

    def test_retry_with_identical_content(self):
        self.try_existing(base64.b64encode(bytes.fromhex(digest(self.path))).decode())
        self.assertEqual(self.requests, ["PUT", "HEAD"])

    def test_retry_with_conflicting_content(self):
        with self.assertRaisesRegex(ValueError, "Write-once checksum conflict"):
            self.try_existing(base64.b64encode(bytes.fromhex(OTHER_SHA256)).decode())
        self.assertEqual(self.requests, ["PUT", "HEAD"])

    def test_oversized_object_does_not_open_a_connection(self):
        with patch.object(self.bucket, "request") as request:
            with self.assertRaisesRegex(ValueError, "exceeds the 5 GiB single PUT limit"):
                self.bucket.put(self.key, b"", MAX_PUT_BYTES + 1, SHA256, ("if-none-match", "*"))
            request.assert_not_called()


class PointerTests(unittest.TestCase):
    @staticmethod
    def pointer(tag, sha256=SHA256):
        return {"tag_name": tag, "checksums_sha256": sha256}

    def response(self, tag, etag, sha256=SHA256):
        return json.dumps(self.pointer(tag, sha256)).encode(), etag

    def test_prereleases_never_write(self):
        for tag, prerelease in [("v2.11.1-rc.1", False), ("v2.11.1", True)]:
            with self.subTest(tag=tag):
                bucket = Mock()
                bucket.get_pointer.return_value = self.response("v2.11.0", '"stable"')
                self.assertEqual(advance_pointer(bucket, KEY, tag, SHA256, prerelease), self.pointer("v2.11.0"))
                bucket.put_pointer.assert_not_called()

    def test_absent_pointer_is_created_without_a_preflight_read(self):
        bucket = Mock()
        bucket.put_pointer.return_value = 200
        bucket.get_pointer.return_value = self.response("v2.11.0", '"new"')
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256, False), self.pointer("v2.11.0"))
        self.assertEqual([call[0] for call in bucket.mock_calls], ["put_pointer", "get_pointer"])
        self.assertIsNone(bucket.put_pointer.call_args.args[2])

    def test_older_ga_only_attempts_create(self):
        bucket = Mock()
        bucket.put_pointer.return_value = 412
        bucket.get_pointer.return_value = self.response("v2.11.0", '"stable"')
        self.assertEqual(advance_pointer(bucket, KEY, "v2.9.9", SHA256, False), self.pointer("v2.11.0"))
        bucket.put_pointer.assert_called_once()
        self.assertIsNone(bucket.put_pointer.call_args.args[2])

    def test_newer_ga_updates_with_observed_etag(self):
        bucket = Mock()
        bucket.put_pointer.side_effect = [412, 200]
        bucket.get_pointer.side_effect = [self.response("v2.9.9", '"old"'), self.response("v2.11.0", '"new"')]
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256, False), self.pointer("v2.11.0"))
        self.assertEqual([call.args[2] for call in bucket.put_pointer.call_args_list], [None, '"old"'])

    def test_pointer_race_rereads_and_preserves_winner(self):
        bucket = Mock()
        bucket.put_pointer.side_effect = [412, 412]
        bucket.get_pointer.side_effect = [self.response("v2.9.9", '"old"'), self.response("v2.12.0", '"winner"')]
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256, False), self.pointer("v2.12.0"))
        self.assertEqual([call[0] for call in bucket.mock_calls], ["put_pointer", "get_pointer"] * 2)

    def test_same_tag_checks_digest(self):
        bucket = Mock()
        bucket.put_pointer.return_value = 412
        bucket.get_pointer.return_value = self.response("v2.11.0", '"stable"')
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256, False), self.pointer("v2.11.0"))
        with self.assertRaisesRegex(ValueError, "different checksum for v2.11.0"):
            advance_pointer(bucket, KEY, "v2.11.0", OTHER_SHA256, False)
