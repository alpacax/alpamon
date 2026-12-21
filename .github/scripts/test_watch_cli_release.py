from datetime import datetime, timezone
from io import BytesIO
import json
import subprocess
import unittest
from unittest.mock import patch

import watch_cli_release as watch


PUBLISHED = "2026-12-20T19:29:22Z"
NOW = datetime(2026, 12, 20, 19, 59, 22, tzinfo=timezone.utc)
INDEX = b"Package: alpacon\nVersion: 1.21.2\n\n"


def release(tag, published=PUBLISHED, **flags):
    return dict(tag_name=tag, published_at=published, prerelease=False, draft=False) | flags


class WatchCLIReleaseTest(unittest.TestCase):
    def setUp(self):
        self.pages = {
            "repos/alpacax/alpacon-cli/releases": [[release("v1.22.0")]],
            "repos/alpacax/alpamon/releases": [[release("v2.11.3")]],
            "repos/alpacax/alpamon/actions/workflows/release.yml/runs": [
                {"total_count": 0, "workflow_runs": []}
            ],
        }
        self.github = self.enterContext(patch.object(subprocess, "check_output", side_effect=self.lookup))
        self.dispatch = self.enterContext(patch.object(subprocess, "run"))
        self.index = self.enterContext(patch.object(watch, "urlopen", return_value=BytesIO(INDEX)))

    def lookup(self, command):
        return json.dumps(self.pages[command[-1].split("?")[0]])

    def test_already_mirrored(self):
        self.index.return_value = BytesIO(INDEX + b"Package: alpacon\nVersion: 1.22.0\n")
        watch.main(NOW)
        self.dispatch.assert_not_called()
        self.assertEqual(1, self.github.call_count)

    def test_too_fresh(self):
        watch.main(NOW.replace(second=21))
        self.index.assert_not_called()
        self.dispatch.assert_not_called()

    def test_existing_run_on_later_page(self):
        for status in ("queued", "waiting", "in_progress", "completed"):
            with self.subTest(status=status):
                self.index.return_value = BytesIO(INDEX)
                match = {"display_title": "Mirror cli v1.22.0", "head_branch": "v2.12.0",
                         "status": status, "conclusion": "success" if status == "completed" else None}
                self.pages[watch.WORKFLOW + "/runs"] = [
                    {"total_count": 2, "workflow_runs": [{"display_title": "Mirror cli v1.2.0",
                                                          "head_branch": "v2.12.0"}]},
                    {"total_count": 2, "workflow_runs": [match]},
                ]
                watch.main(NOW)
                self.dispatch.assert_not_called()

    def test_unsuccessful_mirror_requires_a_rerun(self):
        url = "https://github.com/alpacax/alpamon/actions/runs/123"
        for conclusion in ("failure", "cancelled", "rejected", "timed_out"):
            with self.subTest(conclusion=conclusion):
                self.index.return_value = BytesIO(INDEX)
                self.pages[watch.WORKFLOW + "/runs"] = [{"total_count": 2, "workflow_runs": [
                    {"display_title": "Release", "head_branch": "v2.11.3", "id": 42,
                     "created_at": PUBLISHED, "status": "queued"},
                    {"display_title": "Mirror cli v1.22.0", "head_branch": "v2.12.0", "status": "completed",
                     "conclusion": conclusion, "html_url": url},
                ]}]
                self.pages["repos/alpacax/alpamon/actions/runs/42/concurrency_groups"] = [
                    {"concurrency_groups": []},
                ]
                with self.assertRaises(RuntimeError) as error:
                    watch.main(NOW)
                self.assertIn("v1.22.0", str(error.exception))
                self.assertIn(url, str(error.exception))
                self.assertIn("maintainer must rerun", str(error.exception))
                self.dispatch.assert_not_called()

    def test_legacy_dispatch_after_publication(self):
        for status, channel, dispatches in (
            ("in_progress", "cli", 0), ("queued", None, 0), ("in_progress", "dns", 1),
            ("completed", "cli", 1), ("completed", None, 1),
        ):
            with self.subTest(status=status, channel=channel):
                self.index.return_value = BytesIO(INDEX)
                self.pages[watch.WORKFLOW + "/runs"] = [{"total_count": 1, "workflow_runs": [
                    {"display_title": "Release", "head_branch": "v2.11.3", "id": 42,
                     "created_at": "2026-12-20T19:30:00Z", "status": status},
                ]}]
                groups = [{"group_name": f"mirror-packages-{channel}"}] if channel else []
                self.pages["repos/alpacax/alpamon/actions/runs/42/concurrency_groups"] = [
                    {"concurrency_groups": groups},
                ]
                self.dispatch.reset_mock()
                watch.main(NOW)
                self.assertEqual(dispatches, self.dispatch.call_count)

    def test_branch_dispatch_does_not_count_as_a_mirror(self):
        self.pages[watch.WORKFLOW + "/runs"] = [{"total_count": 3, "workflow_runs": [
            {"display_title": "Mirror cli v1.22.0", "head_branch": "main"},
            {"display_title": "Release", "head_branch": "dev", "created_at": PUBLISHED},
            {"display_title": "Skip mirror cli v1.22.0", "head_branch": "v2.12.0"},
        ]}]
        watch.main(NOW)
        self.dispatch.assert_called_once()

    def test_new_release_at_thirty_minutes(self):
        self.pages["repos/alpacax/alpacon-cli/releases"][0].extend([
            release("v1.23.0", "2026-12-20T19:30:00Z", prerelease=True),
            release("v1.24.0", None, draft=True),
        ])
        self.pages["repos/alpacax/alpamon/releases"] = [
            [release("v2.12.0-rc.1", prerelease=True), release("other")],
            [release("v2.11.2", "2026-12-18T10:17:39Z"), release("v2.11.3")],
        ]
        self.pages[watch.WORKFLOW + "/runs"] = [{"total_count": 3, "workflow_runs": [
            {"display_title": "Release", "head_branch": "v2.11.3", "created_at": "2026-12-19T12:00:00Z"},
            {"display_title": "Mirror cli v1.22.01", "head_branch": "v2.12.0"},
            {"display_title": "Mirror dns v1.22.0", "head_branch": "v2.12.0"},
        ]}]
        self.index.return_value = BytesIO(INDEX + b"Package: other\nVersion: 1.22.0\n")
        watch.main(NOW)
        self.dispatch.assert_called_once()
        args, kwargs = self.dispatch.call_args
        self.assertIn("repos/alpacax/alpamon/actions/workflows/release.yml/dispatches", args[0])
        self.assertTrue(kwargs["check"])
        self.assertEqual({"ref": "v2.11.3", "inputs": {"channel": "cli", "tag": "v1.22.0"},
                          "return_run_details": True},
                         json.loads(kwargs["input"]))

    def test_incomplete_history(self):
        self.pages[watch.WORKFLOW + "/runs"][0]["total_count"] = 1
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            watch.main(NOW)
        self.dispatch.assert_not_called()

    def test_run_lookup_failure(self):
        def fail_runs(command):
            if command[-1] == watch.WORKFLOW + "/runs?event=workflow_dispatch&per_page=100":
                raise subprocess.CalledProcessError(1, "gh")
            return self.lookup(command)

        self.github.side_effect = fail_runs
        with self.assertRaises(subprocess.CalledProcessError):
            watch.main(NOW)
        self.dispatch.assert_not_called()

    def test_unreadable_index(self):
        self.index.return_value = BytesIO(b"<html>unavailable</html>")
        with self.assertRaises(ValueError):
            watch.main(NOW)
        self.dispatch.assert_not_called()
