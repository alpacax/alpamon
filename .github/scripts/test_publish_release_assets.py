import base64
from contextlib import nullcontext
import http.client
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from mirror_packages import Bucket, S3Error, digest
from publish_release_assets import ALIASES, MAX_PUT_BYTES, Release, advance_pointer, main, publish, validate, verify_public_pointer


SHA256 = "a" * 64
OTHER_SHA256 = "b" * 64
KEY = "alpamon/latest.json"


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.source = self.root / "install.ps1"
        self.build_bundle("v2.11.0")

    def build_bundle(self, tag, *, prerelease=False):
        self.release = Release(tag)
        self.bundle = self.root / tag
        self.bundle.mkdir()
        for name in self.release.assets:
            (self.bundle / name).write_text(name, encoding="ascii")
        self.source.write_bytes((self.bundle / self.source.name).read_bytes())
        self.manifest = self.bundle / self.release.manifest
        self.alias = self.bundle / ALIASES[1]
        self.write_manifest(self.release.assets)
        self.github_release = self.root / "github-release.json"
        self.metadata = {
            "isDraft": False,
            "isPrerelease": prerelease,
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

    def test_oversized_object_prevents_any_write(self):
        path = self.bundle / "alpamon-2.11.0-darwin-arm64.tar.gz"
        with path.open("ab") as stream:
            stream.truncate(MAX_PUT_BYTES + 1)
        bucket = Mock()
        with self.assertRaisesRegex(ValueError, "exceeds the 5 GiB single PUT limit"):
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

        def put(key, path, *, immutable, **_options):
            self.assertTrue(immutable)
            self.assertEqual(path, self.bundle / key.rsplit("/", 1)[1])
            events.append(("put", key.rsplit("/", 1)[1]))

        def fetch(url, path):
            events.append(("read", url.rsplit("/", 1)[1]))
            path.write_bytes((self.bundle / path.name).read_bytes())
            return path

        def pointer(*_args, **_kwargs):
            events.append(("pointer", self.release.tag))
            return {"tag_name": self.release.tag, "checksums_sha256": digest(self.manifest)}

        def read_pointer(_bucket, _key, selection, *, rehearsal):
            self.assertFalse(rehearsal)
            events.append(("read-pointer", selection["tag_name"]))

        bucket.put.side_effect = put
        readback = self.bundle.parent / "readback"
        readback.mkdir()
        with (patch("publish_release_assets.SOURCE", self.source),
              patch("publish_release_assets.fetch", side_effect=fetch),
              patch("publish_release_assets.advance_pointer", side_effect=pointer),
              patch("publish_release_assets.verify_public_pointer", side_effect=read_pointer)):
            publish(bucket, "alpamon", self.release, self.bundle, readback, self.github_release)

        versioned = self.release.assets - set(ALIASES)
        assets = self.release.files - {self.release.manifest}
        self.assertCountEqual(events[:len(versioned)], [("put", name) for name in versioned])
        self.assertCountEqual(events[len(versioned):len(assets)], [("put", name) for name in ALIASES])
        self.assertCountEqual(events[len(assets):2 * len(assets)], [("read", name) for name in assets])
        self.assertEqual(events[2 * len(assets):], [
            ("put", self.release.manifest), ("read", self.release.manifest),
            ("pointer", self.release.tag), ("read-pointer", self.release.tag),
        ])

    def test_production_version_floor(self):
        cases = [
            ("alpamon", "v2.10.1", False), ("alpamon", "v2.11.0-rc.1", False),
            ("alpamon", "v2.11.0", True), ("alpamon", "v2.12.0-rc.1", True),
            ("alpamon-rehearsal", "v2.10.0-SNAPSHOT-abcd123.1.1", True),
        ]
        for prefix, tag, supported in cases:
            with self.subTest(prefix=prefix, tag=tag):
                bucket = Mock()
                with patch("publish_release_assets.validate", side_effect=ValueError("Reached bundle validation")) as check:
                    expected = "Reached bundle validation" if supported else "first supported production release v2.11.0"
                    with self.assertRaisesRegex(ValueError, expected):
                        publish(bucket, prefix, Release(tag), self.bundle, self.bundle.parent, self.github_release)
                    self.assertEqual(check.called, supported)
                self.assertEqual(bucket.mock_calls, [])

    def test_first_production_tag_must_be_a_github_ga_release(self):
        self.metadata["isPrerelease"] = True
        self.github_release.write_text(json.dumps(self.metadata), encoding="ascii")
        bucket = Mock()
        with (patch("publish_release_assets.SOURCE", self.source),
              patch("publish_release_assets.fetch", side_effect=AssertionError("Unexpected public read-back"))):
            with self.assertRaisesRegex(ValueError, "v2.11.0 must be published as a GA release"):
                publish(bucket, "alpamon", self.release, self.bundle, self.bundle.parent, self.github_release)
        self.assertEqual(bucket.mock_calls, [])

    def test_prerelease_with_unreadable_pointer_never_uploads(self):
        self.build_bundle("v2.12.0-rc.1", prerelease=True)
        stderr = "An error occurred (AccessDenied) when calling the GetObject operation: Access Denied"
        process = subprocess.CompletedProcess([], 254, stdout="", stderr=stderr)
        bucket = Bucket("release-fixture")
        with (patch("publish_release_assets.SOURCE", self.source),
              patch("publish_release_assets.fetch", side_effect=AssertionError("Unexpected public read-back")),
              patch("mirror_packages.subprocess.run", return_value=process) as run,
              patch.object(bucket, "put") as put):
            with self.assertRaises(S3Error) as error:
                publish(bucket, "alpamon", self.release, self.bundle, self.root, self.github_release)
        self.assertEqual(error.exception.code, "AccessDenied")
        self.assertEqual(run.call_args.args[0][2], "get-object")
        run.assert_called_once()
        put.assert_not_called()

    def test_prereleases_publish_without_moving_the_stable_pointer(self):
        for tag, prerelease in [("v2.12.0-rc.1", False), ("v2.12.0", True)]:
            with self.subTest(tag=tag):
                self.build_bundle(tag, prerelease=prerelease)
                self.check_prerelease_publish()

    def check_prerelease_publish(self):
        stable = {"tag_name": "v2.11.0", "checksums_sha256": SHA256}
        bucket = Mock()

        def s3(operation, key_flag, key, *args, **_options):
            self.assertEqual((operation, key_flag, key), ("get-object", "--key", KEY))
            args[-1].write_text(json.dumps(stable), encoding="ascii")
            return {"ETag": '"stable"'}

        def fetch(_url, path):
            path.write_bytes((self.bundle / path.name).read_bytes())
            return path

        bucket.s3.side_effect = s3
        with (patch("publish_release_assets.SOURCE", self.source),
              patch("publish_release_assets.fetch", side_effect=fetch),
              patch("publish_release_assets.verify_public_pointer") as verify_pointer):
            publish(bucket, "alpamon", self.release, self.bundle, self.root, self.github_release)
        self.assertEqual(bucket.mock_calls[0][0], "s3")
        bucket.s3.assert_called_once()
        self.assertCountEqual([call.args[0] for call in bucket.put.call_args_list], [
            f"alpamon/releases/{self.release.tag}/{name}" for name in self.release.files
        ])
        verify_pointer.assert_called_once_with(bucket, KEY, stable, rehearsal=False)


class WriteOnceTests(unittest.TestCase):
    def setUp(self):
        self.bucket = Bucket("release-fixture")
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path = root / "asset"
        self.path.write_bytes(b"release asset")
        self.key = "alpamon/releases/v2.11.0/asset"
        self.requests = []

    def try_existing(self, stored_sha256, stored_bytes=b"release asset"):
        def s3(operation, *args, expected_errors=()):
            self.requests.append(operation)
            self.assertEqual(args[:2], ("--key", self.key))
            if operation == "head-object":
                self.assertEqual(args[2:], ("--checksum-mode", "ENABLED"))
                if len(self.requests) == 1:
                    return None
                return {"ChecksumSHA256": stored_sha256} if stored_sha256 else {}
            if operation == "put-object":
                self.assertEqual(args[-2:], ("--if-none-match", "*"))
                self.assertIn("PreconditionFailed", expected_errors)
                return None
            if operation == "get-object":
                args[-1].write_bytes(stored_bytes)
                return {}
            else:
                self.fail(f"Unexpected request: {operation}")

        with patch.object(self.bucket, "s3", side_effect=s3):
            self.bucket.put(self.key, self.path, immutable=True)

    def test_retry_with_identical_content(self):
        self.try_existing(base64.b64encode(bytes.fromhex(digest(self.path))).decode())
        self.assertEqual(self.requests, ["head-object", "put-object", "head-object"])

    def test_retry_with_conflicting_content(self):
        with self.assertRaisesRegex(ValueError, "Write-once checksum conflict"):
            self.try_existing(base64.b64encode(bytes.fromhex(OTHER_SHA256)).decode())
        self.assertEqual(self.requests, ["head-object", "put-object", "head-object"])

    def test_retry_reads_existing_bytes_when_head_omits_checksum(self):
        self.try_existing(None)
        self.assertEqual(self.requests, ["head-object", "put-object", "head-object", "get-object"])

    def test_retry_without_stored_checksum_rejects_conflicting_bytes(self):
        with self.assertRaisesRegex(ValueError, "Write-once checksum conflict"):
            self.try_existing(None, b"different bytes")
        self.assertEqual(self.requests, ["head-object", "put-object", "head-object", "get-object"])


class AwsCliErrorTests(unittest.TestCase):
    def put_with_error(self, stderr):
        process = subprocess.CompletedProcess([], 254, stdout="", stderr=stderr)
        with patch("mirror_packages.subprocess.run", return_value=process):
            return Bucket("release-fixture").s3("put-object", "--key", KEY, "--if-none-match", "*",
                                                expected_errors=("412", "PreconditionFailed"))

    def test_conditional_put_precondition_failed(self):
        stderr = ("An error occurred (PreconditionFailed) when calling the PutObject operation: "
                  "At least one of the pre-conditions you specified did not hold")
        self.assertIsNone(self.put_with_error(stderr))

    def test_conditional_put_conflict_has_error_code(self):
        stderr = ("An error occurred (ConditionalRequestConflict) when calling the PutObject operation: "
                  "A conflicting conditional operation is currently in progress against this resource.")
        with self.assertRaises(S3Error) as error:
            self.put_with_error(stderr)
        self.assertEqual(error.exception.code, "ConditionalRequestConflict")

    def test_endpoint_connection_error_has_no_service_error_code(self):
        stderr = 'Could not connect to the endpoint URL: "https://s3.us-east-1.amazonaws.com/release-fixture/alpamon/latest.json"'
        with self.assertRaises(S3Error) as error:
            self.put_with_error(stderr)
        self.assertIsNone(error.exception.code)


class PointerTests(unittest.TestCase):
    @staticmethod
    def pointer(tag, sha256=SHA256):
        return {"tag_name": tag, "checksums_sha256": sha256}

    def bucket(self, key, reads, writes=()):
        reads, writes = iter(reads), iter(writes)
        bucket = Mock()

        def s3(operation, key_flag, actual_key, *args, expected_errors=()):
            self.assertEqual((key_flag, actual_key), ("--key", key))
            if operation == "get-object":
                etag, tag = next(reads)
                args[-1].write_text(json.dumps(self.pointer(tag)), encoding="ascii")
                return {"ETag": etag}
            self.assertEqual(operation, "put-object")
            condition, response = next(writes)
            self.assertEqual(args[-2:], condition)
            self.assertIn("PreconditionFailed", expected_errors)
            self.assertIn("max-age=60", args[args.index("--cache-control") + 1])
            self.assertIn("tag_name", json.loads(args[args.index("--body") + 1].read_text(encoding="ascii")))
            if isinstance(response, S3Error):
                raise response
            return response

        bucket.s3.side_effect = s3
        return bucket

    def operations(self, bucket):
        return [invocation.args[0] for invocation in bucket.s3.call_args_list]

    def test_absent_pointer_is_created_without_a_preflight_read(self):
        bucket = self.bucket(KEY, [('"new"', "v2.11.0")], [(('--if-none-match', '*'), {})])
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256), self.pointer("v2.11.0"))
        self.assertEqual(self.operations(bucket), ["put-object", "get-object"])

    def test_older_ga_only_attempts_create(self):
        bucket = self.bucket(KEY, [('"stable"', "v2.11.0")], [(('--if-none-match', '*'), None)])
        self.assertEqual(advance_pointer(bucket, KEY, "v2.9.9", SHA256), self.pointer("v2.11.0"))
        self.assertEqual(self.operations(bucket), ["put-object", "get-object"])

    def test_newer_ga_updates_with_observed_etag(self):
        bucket = self.bucket(KEY, [('"old"', "v2.9.9"), ('"new"', "v2.11.0")],
                             [(('--if-none-match', '*'), None), (('--if-match', '"old"'), {})])
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256), self.pointer("v2.11.0"))
        self.assertEqual(self.operations(bucket), ["put-object", "get-object"] * 2)

    def test_pointer_race_rereads_and_preserves_winner(self):
        bucket = self.bucket(KEY, [('"old"', "v2.9.9"), ('"winner"', "v2.12.0")],
                             [(('--if-none-match', '*'), None), (('--if-match', '"old"'), None)])
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256), self.pointer("v2.12.0"))
        self.assertEqual(self.operations(bucket), ["put-object", "get-object"] * 2)

    def test_same_tag_checks_digest(self):
        bucket = self.bucket(KEY, [('"stable"', "v2.11.0")] * 2, [(('--if-none-match', '*'), None)] * 2)
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256), self.pointer("v2.11.0"))
        with self.assertRaisesRegex(ValueError, "different checksum for v2.11.0"):
            advance_pointer(bucket, KEY, "v2.11.0", OTHER_SHA256)

    def test_rehearsal_updates_to_snapshot_after_412_even_if_older(self):
        key = "alpamon-rehearsal/latest.json"
        tag = "v2.10.0-SNAPSHOT-abcd123.1.1"
        bucket = self.bucket(key, [('"old"', "v2.12.0-SNAPSHOT-abcd123.2.1"), ('"new"', tag)],
                             [(('--if-none-match', '*'), None), (('--if-match', '"old"'), {})])
        self.assertEqual(advance_pointer(bucket, key, tag, SHA256, rehearsal=True), self.pointer(tag))
        self.assertEqual(self.operations(bucket), ["put-object", "get-object"] * 2)

    def test_409_retries_conditional_create(self):
        writes = [(('--if-none-match', '*'), S3Error("conflict", code="ConditionalRequestConflict")),
                  (('--if-none-match', '*'), {})]
        bucket = self.bucket(KEY, [('"new"', "v2.11.0")], writes)
        self.assertEqual(advance_pointer(bucket, KEY, "v2.11.0", SHA256), self.pointer("v2.11.0"))
        self.assertEqual(self.operations(bucket), ["put-object", "put-object", "get-object"])


class PublicPointerTests(unittest.TestCase):
    def setUp(self):
        self.bucket = Mock()
        self.connect = self.enterContext(patch("publish_release_assets.http.client.HTTPSConnection"))
        self.clock = self.enterContext(patch("publish_release_assets.time.monotonic", return_value=0))
        self.sleep = self.enterContext(patch("publish_release_assets.time.sleep"))
        self.pointer = PointerTests.pointer("v2.11.0")

    def response(self, status, pointer=None):
        return nullcontext(Mock(status=status, read=Mock(return_value=json.dumps(pointer).encode())))

    def test_redirect_is_refused(self):
        self.connect.return_value.getresponse.return_value = self.response(302)
        with self.assertRaisesRegex(ValueError, "Unexpected redirect"):
            verify_public_pointer(self.bucket, KEY, self.pointer)
        self.sleep.assert_not_called()

    def test_deadline_is_enforced(self):
        self.connect.return_value.getresponse.return_value = self.response(403)
        self.clock.side_effect = [0, 121]
        with self.assertRaisesRegex(ValueError, "before the deadline"):
            verify_public_pointer(self.bucket, KEY, self.pointer)

    def test_newer_public_pointer_must_match_s3(self):
        newer = PointerTests.pointer("v2.12.0")
        self.connect.return_value.getresponse.side_effect = [self.response(200, newer), self.response(200, newer)]
        s3_reads = [(json.dumps(self.pointer).encode(), '"old"'), (json.dumps(newer).encode(), '"new"')]
        with patch("publish_release_assets.get_pointer", side_effect=s3_reads) as get_pointer:
            verify_public_pointer(self.bucket, KEY, self.pointer)
        self.assertEqual(get_pointer.call_count, 2)
        self.sleep.assert_called_once_with(5)

    def test_http_exception_retries(self):
        self.connect.return_value.getresponse.side_effect = [http.client.IncompleteRead(b""), self.response(200, self.pointer)]
        verify_public_pointer(self.bucket, KEY, self.pointer)
        self.sleep.assert_called_once_with(5)


class MainTests(unittest.TestCase):
    def test_dev_and_tag_refs_select_their_own_prefixes(self):
        for ref, tag, prefix in [
            ("refs/heads/dev", "v2.10.0-SNAPSHOT-abcd123.1.1", "alpamon-rehearsal"),
            ("refs/tags/v2.11.0", "v2.11.0", "alpamon"),
        ]:
            with self.subTest(ref=ref), TemporaryDirectory() as temp:
                env = {"GITHUB_REF": ref, "RELEASE_TAG": tag, "PACKAGE_BUCKET": "fixture", "RUNNER_TEMP": temp,
                       "GITHUB_OUTPUT": str(Path(temp) / "output")}
                with (patch.dict("os.environ", env), patch("sys.argv", ["publisher", "publish"]),
                      patch("publish_release_assets.publish") as publish, patch("builtins.print")):
                    main()
                self.assertEqual(publish.call_args.args[1:3], (prefix, Release(tag)))
                self.assertEqual((Path(temp) / "output").read_text(encoding="utf-8"), f"prefix={prefix}\ntag={tag}\n")

    def test_non_release_ref_is_rejected_before_publishing(self):
        env = {"GITHUB_REF": "refs/heads/main", "RELEASE_TAG": "v2.11.0", "RUNNER_TEMP": "/unused"}
        with (patch.dict("os.environ", env), patch("sys.argv", ["publisher", "publish"]),
              patch("publish_release_assets.publish") as publish):
            with self.assertRaisesRegex(ValueError, "does not match the protected tag"):
                main()
        publish.assert_not_called()
