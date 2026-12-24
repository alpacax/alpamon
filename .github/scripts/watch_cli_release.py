from datetime import datetime, timedelta, timezone
from email.parser import Parser
import gzip
import json
import re
import subprocess
from urllib.request import urlopen
import xml.etree.ElementTree as ET

from mirror_packages import ARCHES, CHANNELS, PRIMARY, PUBLIC, REPOMD, rpm_location


REPO = "repos/alpacax/alpamon"
WORKFLOW = f"{REPO}/actions/workflows/release.yml"
RELEASE_TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")


def pages(path):
    return json.loads(subprocess.check_output(["gh", "api", "--paginate", "--slurp", path]))


def newest_release(repo):
    releases = (release for page in pages(f"{repo}/releases?per_page=100") for release in page
                if not release["draft"] and not release["prerelease"] and release["tag_name"].startswith("v"))
    latest = max(releases, key=lambda release: release["published_at"])
    tag = latest["tag_name"]
    if not RELEASE_TAG.fullmatch(tag):
        raise ValueError(f"Invalid release tag for {repo}")
    return tag, datetime.fromisoformat(latest["published_at"])


# Leave time for the other channels within the watcher's five-minute limit.
def read_index(url, timeout=6):
    with urlopen(url, timeout=timeout) as response:
        return response.read()


def deb_versions(base, config, arch="amd64"):
    url = f"{base}/dists/any/main/binary-{arch}/Packages"
    cli = config == CHANNELS["cli"]
    records = read_index(url, timeout=30 if cli else 6).decode().strip().split("\n\n")
    versions = set()
    for record in records:
        fields = Parser().parsestr(record)
        if fields.defects or not fields["Package"] or not fields["Version"]:
            raise ValueError(f"Invalid package index at {url}")
        if fields["Package"] == config.package and (cli or fields["Architecture"] == arch):
            versions.add(fields["Version"])
    if not versions:
        raise ValueError(f"No {config.package} packages in {url}")
    return versions


def mirrored(tag):
    config = CHANNELS["cli"]
    versions = deb_versions(f"{PUBLIC}/apt/{config.prefix}", config)
    return tag[1:].replace("-", "~", 1) in versions


def version_key(version):
    return tuple(map(int, version.split(".")))


def newest_stable(versions):
    stable = []
    for version in versions:
        tag = "v" + version.replace("~", "-", 1)
        if not RELEASE_TAG.fullmatch(tag):
            raise ValueError("Invalid plugin package version")
        if "-" not in tag:
            stable.append(version)
    return max(stable, key=version_key, default=None)


def rpm_uploaded(source, config, arch, version):
    base = f"{source}/rpm_any/rpm_any/{arch}"
    root = ET.fromstring(read_index(f"{base}/repodata/repomd.xml"))
    location = rpm_location(root.find(REPOMD + "data[@type='primary']"), REPOMD)
    if not re.fullmatch(r"repodata/[0-9a-f]+-primary\.xml\.gz", location):
        raise ValueError("Invalid RPM primary index path")
    index = ET.fromstring(gzip.decompress(read_index(f"{base}/{location}")))
    for package in index.findall(PRIMARY + "package"):
        if package.findtext(PRIMARY + "name") != config.package or package.findtext(PRIMARY + "arch") != arch:
            continue
        native = package.find(PRIMARY + "version")
        if native.get("epoch", "0") == "0" and native.get("ver") == version and native.get("rel") == "1":
            return True
    return False


def mirror_runs():
    results = pages(f"{WORKFLOW}/runs?event=workflow_dispatch&per_page=100")
    runs = [run for page in results for run in page["workflow_runs"]]
    if len(runs) != results[0]["total_count"]:
        raise ValueError("Incomplete release workflow history")
    return [run for run in runs if RELEASE_TAG.fullmatch(run["head_branch"])]


def check_mirror_run(tag_runs, channel, tag):
    for run in tag_runs:
        if run["display_title"] == f"Mirror {channel} {tag}":
            if run["status"] == "completed" and run["conclusion"] != "success":
                label = "CLI" if channel == "cli" else channel
                raise RuntimeError(f"{label} mirror for {tag} ended with {run['conclusion']}. "
                                   f"A maintainer must rerun {run['html_url']}")
            return True
    return False


def already_requested(channel, tag, published=None):
    tag_runs = mirror_runs()
    if check_mirror_run(tag_runs, channel, tag):
        return True

    for run in tag_runs:
        if run["display_title"] != "Release":
            continue
        if published and datetime.fromisoformat(run["created_at"]) < published:
            continue
        if run["status"] == "completed":
            continue
        # Older release tags omit the inputs from the title. A queued job may have no group yet.
        groups = pages(f"{REPO}/actions/runs/{run['id']}/concurrency_groups")
        names = {group["group_name"] for page in groups for group in page["concurrency_groups"]}
        if f"mirror-packages-{channel}" in names:
            return True
        if not any(name.startswith("mirror-packages-") for name in names):
            label = "CLI" if channel == "cli" else channel
            print(f"::warning::Cannot rule out a {label} mirror in release run {run['id']}")
            return True
    return False


def request_mirror(channel, tag, published=None):
    label = "CLI" if channel == "cli" else channel
    if already_requested(channel, tag, published):
        print(f"Skipping a possible duplicate mirror of {label} {tag}")
    else:
        ref, _ = newest_release(REPO)
        print(f"Requesting the {label} {tag} mirror from Alpamon {ref}")
        # Ask GitHub for the run ID before releasing the watcher's concurrency group.
        payload = {"ref": ref, "inputs": {"channel": channel, "tag": tag}, "return_run_details": True}
        subprocess.run(["gh", "api", f"{WORKFLOW}/dispatches", "--method", "POST", "--input", "-"],
                       input=json.dumps(payload), text=True, check=True)


def main(now):
    tag, published = newest_release("repos/alpacax/alpacon-cli")
    if now - published < timedelta(minutes=30):
        print(f"Waiting for the Packagecloud upload of {tag}")
    elif mirrored(tag):
        print(f"CLI {tag} is already mirrored")
        return tag
    else:
        request_mirror("cli", tag, published)


def watch_plugin(channel, config):
    source = f"https://packagecloud.io/{config.repository}"
    latest = newest_stable(deb_versions(f"{source}/any", config))
    current = newest_stable(deb_versions(f"{PUBLIC}/apt/{config.prefix}", config))
    print(f"{channel}: Packagecloud {latest}, mirror {current}")
    mirrored_tag = f"v{current}" if current else None
    if not latest or (current and version_key(latest) <= version_key(current)):
        return mirrored_tag

    # Match Snapshot.release before requesting approval, even when uploads arrive out of order.
    if latest not in deb_versions(f"{source}/any", config, "arm64") or (
        not config.deb_only and not all(rpm_uploaded(source, config, arch, latest) for arch in ARCHES.values())
    ):
        print(f"Waiting for the remaining {channel} packages for v{latest}")
        return mirrored_tag
    request_mirror(channel, f"v{latest}")


def watch_releases(now):
    failed = False
    runs = None
    for channel, config in CHANNELS.items():
        try:
            if channel == "cli":
                mirrored_tag = main(now)
            # Only plugins have no public release checksums.
            elif config.release_checksums is None:
                mirrored_tag = watch_plugin(channel, config)
            else:
                continue
            # Publication precedes the install probes. Check their outcome until a newer version is requested.
            if mirrored_tag:
                if runs is None:
                    runs = mirror_runs()
                check_mirror_run(runs, channel, mirrored_tag)
        except Exception as error:
            print(f"::error::{channel}: {error}")
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(watch_releases(datetime.now(timezone.utc)))
