import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import mirror_packages as mirror


class MirrorPackagesTest(unittest.TestCase):
    def test_signature_upload_failure_rolls_back_root(self):
        for root, suffix in (("apt/dev/dists/any/Release", ".gpg"),
                             ("yum/dev/x86_64/repodata/repomd.xml", ".asc")):
            for previous in (b"previous index", None):
                with self.subTest(root=root, previous=previous), tempfile.TemporaryDirectory() as temp:
                    staging = Path(temp)
                    signature = root + suffix
                    indexes = {}
                    for key in (root, signature, "apt/dev/dists/any/InRelease"):
                        path = staging / Path(key).name
                        path.write_bytes(b"new index or signature")
                        indexes[key] = path
                    snapshot = SimpleNamespace(packages={}, by_hash={}, index_data={}, indexes=indexes,
                                               verify_foreign_indexes=Mock(), fetch_pool=Mock())
                    stored = {root: previous, signature: b"previous signature"} if previous else {}
                    signature_writes = []

                    def s3(operation, *args, **kwargs):
                        key = args[args.index("--key") + 1] if "--key" in args else args[1]
                        if operation == "get-object":
                            if key not in stored:
                                return None
                            args[-1].write_bytes(stored[key])
                        elif operation == "list-objects-v2":
                            return {"Contents": [{"Key": key}]} if key in stored else {}
                        elif operation == "put-object":
                            if key == signature:
                                signature_writes.append(stored[root])
                                raise mirror.S3Error("signature upload failed")
                            stored[key] = args[args.index("--body") + 1].read_bytes()
                        elif operation == "delete-object":
                            del stored[key]
                        else:
                            self.fail(f"Unexpected S3 operation: {operation}")
                        return {}

                    env = {"CHANNEL": "dev", "MIRROR_TAG": "", "GITHUB_REF": "refs/heads/dev",
                           "PACKAGE_BUCKET": "test", "PACKAGE_DISTRIBUTION_ID": "test", "RUNNER_TEMP": temp}
                    with (patch.dict(os.environ, env), patch.object(mirror, "ready_snapshot", return_value=snapshot),
                          patch.object(mirror, "keyring", return_value=(indexes[root], indexes[root])),
                          patch.object(mirror, "check_rollback"), patch.object(mirror.Bucket, "s3", side_effect=s3)):
                        with self.assertRaisesRegex(mirror.S3Error, "signature upload failed"):
                            mirror.mirror()
                    self.assertEqual([b"new index or signature"] * 3, signature_writes)
                    self.assertEqual(previous, stored.get(root))
                    self.assertEqual(b"previous signature" if previous else None, stored.get(signature))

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
