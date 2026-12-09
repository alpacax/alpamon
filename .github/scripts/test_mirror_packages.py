from contextlib import contextmanager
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
                                       verify_foreign_indexes=Mock(), fetch_pool=Mock())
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
                                           release=Mock())
                stale_snapshot = SimpleNamespace(packages=snapshot.packages, indexes={key: stale}, release=Mock())
                with (patch.object(mirror.Snapshot, "load", side_effect=[stale_snapshot, snapshot]) as load,
                      patch.object(mirror.time, "sleep")):
                    mirror.read_back(snapshot, Path(temp), Path("keyring"), "", False)
                self.assertEqual(2, load.call_count)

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
