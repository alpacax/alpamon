from datetime import datetime, timezone
import gzip
from io import BytesIO, StringIO
import json
import unittest
from unittest.mock import patch

import watch_cli_release as watch


NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)
PLUGINS = ("cert-authority", "dhcp", "dns", "power", "proxy", "repository")


def packages(package, arch, *versions):
    return "".join(f"Package: {package}\nArchitecture: {arch}\nVersion: {v}\n\n" for v in versions).encode()


class WatchPluginReleasesTest(unittest.TestCase):
    def setUp(self):
        self.indexes = {}
        self.runs = []
        self.cli = self.enterContext(patch.object(watch, "main"))
        self.enterContext(patch.object(watch, "urlopen", side_effect=self.open_index))
        self.enterContext(patch.object(watch, "pages", side_effect=self.pages))
        self.dispatch = self.enterContext(patch.object(watch.subprocess, "run"))
        self.output = self.enterContext(patch("sys.stdout", new_callable=StringIO))
        for channel in PLUGINS:
            self.debs(channel, "1.9.0")

    def open_index(self, url, timeout):
        return BytesIO(self.indexes[url])

    def pages(self, path):
        if path == f"{watch.WORKFLOW}/runs?event=workflow_dispatch&per_page=100":
            return [{"total_count": len(self.runs), "workflow_runs": self.runs}]
        self.assertEqual(f"{watch.REPO}/releases?per_page=100", path)
        return [[dict(tag_name="v2.12.0", published_at="2026-12-22T00:00:00Z", prerelease=False, draft=False)]]

    def debs(self, channel, *versions, arm64="1.10.0", current="1.9.0"):
        config = watch.CHANNELS[channel]
        source = f"https://packagecloud.io/{config.repository}/any/dists/any/main"
        mirror = f"https://packages.alpacax.com/apt/{config.prefix}/dists/any/main"
        self.indexes[f"{source}/binary-amd64/Packages"] = packages(config.package, "amd64", *versions)
        self.indexes[f"{source}/binary-arm64/Packages"] = packages(config.package, "arm64", arm64)
        self.indexes[f"{mirror}/binary-amd64/Packages"] = packages(config.package, "amd64", current)

    def rpm(self, arch, version):
        config = watch.CHANNELS["dns"]
        base = f"https://packagecloud.io/{config.repository}/rpm_any/rpm_any/{arch}/repodata"
        self.indexes[f"{base}/repomd.xml"] = b"""
            <repomd xmlns="http://linux.duke.edu/metadata/repo">
              <data type="primary"><location href="repodata/abc-primary.xml.gz"/></data>
            </repomd>"""
        self.indexes[f"{base}/abc-primary.xml.gz"] = gzip.compress(f"""
            <metadata xmlns="http://linux.duke.edu/metadata/common">
              <package><name>{config.package}</name><arch>{arch}</arch>
                <version epoch="0" ver="{version}" rel="1"/></package>
            </metadata>""".encode())

    def test_all_six_current_or_ahead_of_packagecloud(self):
        self.debs("dhcp", "1.8.9", "1.10.0~rc.1")
        self.debs("power", "1.10.0~rc.1")
        self.assertEqual(0, watch.watch_releases(NOW))
        self.cli.assert_called_once_with(NOW)
        for channel in PLUGINS:
            self.assertIn(f"{channel}: Packagecloud", self.output.getvalue())
        self.dispatch.assert_not_called()

    def test_newest_stable_deb_only_release(self):
        self.debs("dhcp", "1.10.0", "1.9.0", "1.11.0~rc.1")
        self.runs = [{"display_title": "Mirror power v1.10.0", "head_branch": "v2.12.0"},
                     {"display_title": "Mirror dhcp v1.10.0", "head_branch": "main"}]
        self.assertEqual(0, watch.watch_releases(NOW))
        self.dispatch.assert_called_once()
        args, kwargs = self.dispatch.call_args
        self.assertIn(f"{watch.WORKFLOW}/dispatches", args[0])
        self.assertEqual({"ref": "v2.12.0", "inputs": {"channel": "dhcp", "tag": "v1.10.0"},
                          "return_run_details": True}, json.loads(kwargs["input"]))

    def test_waits_for_each_architecture_and_format(self):
        self.debs("dns", "1.10.0", arm64="1.9.0")
        self.assertEqual(0, watch.watch_releases(NOW))
        self.dispatch.assert_not_called()
        self.debs("dns", "1.10.0")
        self.rpm("x86_64", "1.10.0")
        self.rpm("aarch64", "1.9.0")
        self.assertEqual(0, watch.watch_releases(NOW))
        self.dispatch.assert_not_called()
        self.rpm("aarch64", "1.10.0")
        self.assertEqual(0, watch.watch_releases(NOW))
        self.dispatch.assert_called_once()

    def test_existing_request(self):
        self.debs("power", "1.10.0")
        for status in ("waiting", "queued", "in_progress", "completed"):
            with self.subTest(status=status):
                self.runs = [{"display_title": "Mirror power v1.10.0", "head_branch": "v2.12.0",
                              "status": status, "conclusion": "success" if status == "completed" else None}]
                self.assertEqual(0, watch.watch_releases(NOW))
                self.dispatch.assert_not_called()

    def test_reports_each_failure_once_and_checks_later_channels(self):
        self.cli.side_effect = ValueError("CLI unavailable")
        self.debs("cert-authority", "1.10.0", current="invalid")
        self.debs("dhcp", "1.10.0")
        self.debs("power", "1.10.0")
        self.runs = [{"display_title": "Mirror dhcp v1.10.0", "head_branch": "v2.12.0",
                      "status": "completed", "conclusion": "cancelled", "html_url": "https://example.org/run"}]
        self.assertEqual(1, watch.watch_releases(NOW))
        output = self.output.getvalue()
        for channel in ("cli", "cert-authority", "dhcp"):
            self.assertEqual(1, output.count(f"::error::{channel}:"))
        self.assertIn("cert-authority: Invalid plugin package version", output)
        self.assertEqual(1, output.count("maintainer must rerun https://example.org/run"))
        self.dispatch.assert_called_once()
        self.assertEqual("power", json.loads(self.dispatch.call_args.kwargs["input"])["inputs"]["channel"])
