from datetime import datetime, timedelta, timezone
from email.parser import Parser
import json
import re
import subprocess
from urllib.request import urlopen


REPO = "repos/alpacax/alpamon"
WORKFLOW = f"{REPO}/actions/workflows/release.yml"
INDEX = "https://packages.alpacax.com/apt/cli/dists/any/main/binary-amd64/Packages"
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


def mirrored(tag):
    with urlopen(INDEX, timeout=30) as response:
        records = response.read().decode().strip().split("\n\n")
    versions = set()
    for record in records:
        fields = Parser().parsestr(record)
        if fields.defects or not fields["Package"] or not fields["Version"]:
            raise ValueError("Invalid CLI package index")
        if fields["Package"] == "alpacon":
            versions.add(fields["Version"])
    if not versions:
        raise ValueError("No alpacon packages in the CLI index")
    return tag[1:].replace("-", "~", 1) in versions


def already_requested(tag, published):
    results = pages(f"{WORKFLOW}/runs?event=workflow_dispatch&per_page=100")
    runs = [run for page in results for run in page["workflow_runs"]]
    if len(runs) != results[0]["total_count"]:
        raise ValueError("Incomplete release workflow history")
    tag_runs = [run for run in runs if RELEASE_TAG.fullmatch(run["head_branch"])]
    for run in tag_runs:
        if run["display_title"] == f"Mirror cli {tag}":
            if run["status"] == "completed" and run["conclusion"] != "success":
                raise RuntimeError(f"CLI mirror for {tag} ended with {run['conclusion']}. "
                                   f"A maintainer must rerun {run['html_url']}")
            return True

    for run in tag_runs:
        if run["display_title"] != "Release" or datetime.fromisoformat(run["created_at"]) < published:
            continue
        if run["status"] == "completed":
            continue
        # Older release tags omit the inputs from the title. A queued job may have no group yet.
        groups = pages(f"{REPO}/actions/runs/{run['id']}/concurrency_groups")
        names = {group["group_name"] for page in groups for group in page["concurrency_groups"]}
        if "mirror-packages-cli" in names:
            return True
        if not any(name.startswith("mirror-packages-") for name in names):
            print(f"::warning::Cannot rule out a CLI mirror in release run {run['id']}")
            return True
    return False


def main(now):
    tag, published = newest_release("repos/alpacax/alpacon-cli")
    if now - published < timedelta(minutes=30):
        print(f"Waiting for the Packagecloud upload of {tag}")
    elif mirrored(tag):
        print(f"CLI {tag} is already mirrored")
    elif already_requested(tag, published):
        print(f"Skipping a possible duplicate mirror of CLI {tag}")
    else:
        ref, _ = newest_release(REPO)
        print(f"Requesting the CLI {tag} mirror from Alpamon {ref}")
        # Ask GitHub for the run ID before releasing the watcher's concurrency group.
        payload = {"ref": ref, "inputs": {"channel": "cli", "tag": tag}, "return_run_details": True}
        subprocess.run(["gh", "api", f"{WORKFLOW}/dispatches", "--method", "POST", "--input", "-"],
                       input=json.dumps(payload), text=True, check=True)


if __name__ == "__main__":
    main(datetime.now(timezone.utc))
