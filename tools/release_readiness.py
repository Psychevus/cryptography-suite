"""Check the first v4 release against RFC-0036 without issuing any release.

Run python -m tools.release_readiness for a local report. The release
workflow also checks main-branch runs for the exact tagged revision.
Human reviewers remain responsible for the truth of the linked evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from packaging.version import Version

from tools.release_lint import REGISTER, expired_risks

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/v4/release-readiness.md"
ANNOUNCEMENT = "https://github.com/Psychevus/cryptography-suite/releases/tag/v4.0.0rc1"
RC1 = "eab9f0c91fbe7433b0a90b91d732e078d34df8b1"
START = datetime(2026, 12, 1, 6, 15, 49, tzinfo=UTC)
GATES = ("1", "2", "3", "4", "5", "6", "7", *("8" + x for x in "abcdefghijklmno"), "9")
MAIN_CHECKS = (
    "build",
    "codeql",
    "docs",
    "filesystem-boundary",
    "quality-gate",
    "reproducibility",
    "scorecard",
)
FROZEN = (
    "tests/contract/snapshots/public-surface.txt",
    "conformance/envelope-v4.0-corpus.json",
    "docs/v4/spec/vectors/envelope-v4.0.json",
)


def rows(report: str, heading: str) -> list[list[str]]:
    marker = f"\n## {heading}\n"
    if report.count(marker) != 1:
        raise ValueError(f"expected a single {heading} section")
    block = report.split(marker)[1].split("\n## ", 1)[0]
    table = [
        line.strip().split("|")[1:-1]
        for line in block.splitlines()
        if line.startswith("|")
    ]
    if len(table) < 3 or any(len(row) != 3 for row in table):
        raise ValueError(f"invalid {heading} table")
    return [[cell.strip() for cell in row] for row in table[2:]]


def review_window(report: str) -> tuple[datetime, str]:
    """The first announcement is pinned. Append later restarts in UTC order."""
    previous = START
    for i, (stamp, revision, record) in enumerate(rows(report, "Review clock")):
        published = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        if not re.fullmatch("[0-9a-f]{40}", revision) or not re.fullmatch(
            r"\[[^\]]+\]\(https://[^\s)]+\)", record
        ):
            raise ValueError("invalid review announcement")
        if i == 0:
            if (published, revision) != (START, RC1) or not record.endswith(
                f"({ANNOUNCEMENT})"
            ):
                raise ValueError("unexpected RC1 baseline")
        elif published <= previous:
            raise ValueError("review restarts must advance time")
        previous = published
    return previous + timedelta(days=60), revision


def required(target: Version) -> tuple[str, ...]:
    if Version(target.base_version) != Version("4.0.0"):
        return ()
    if target.pre is None:
        return GATES
    kind, number = target.pre
    if kind != "rc" or number < 2:
        return ()
    if number == 2:
        return ("3", "4")
    return ("1", "2", "3", "4", "6", "8o")


def gate_issues(report: str, target: Version, now: datetime) -> list[str]:
    needed = required(target)
    problems = []
    deadline, _ = review_window(report)
    if "1" in needed and now < deadline:
        problems.append(f"review clock runs until {deadline.isoformat()}")
    gates = rows(report, "Stable release gates (RFC-0036)")
    if tuple(row[0].partition(".")[0] for row in gates) != GATES:
        raise ValueError("missing, duplicate or reordered release gates")
    for title, status, evidence in gates:
        number = title.partition(".")[0]
        if number not in needed:
            continue
        if status != "Met" or not evidence:
            problems.append(f"{title} [{status or 'missing status'}]")
            continue
        if number in {"1", "2", "5", "6"}:
            records = re.findall(r"\[([^\]]+)\]\((https://[^\s)]+)\)", evidence)
            urls = set()
            venues = set()
            for label, url in records:
                parsed = urlsplit(url)
                if parsed.hostname and not parsed.username and parsed.path.strip("/"):
                    urls.add((parsed.hostname, parsed.path.rstrip("/")))
                    venues.add(" ".join(label.casefold().split()))
            count = 3 if number == "1" else 1
            if min(len(urls), len(venues)) < count:
                problems.append(
                    f"gate {number} needs {count} distinct public evidence link(s)"
                )
    return problems


def main_failures(runs: list[dict[str, Any]], sha: str) -> list[str]:
    """Require the latest main push run for each workflow on this commit."""
    failures = []
    for name in MAIN_CHECKS:
        matches = [
            run
            for run in runs
            if run["head_sha"] == sha
            and run["event"] == "push"
            and run["head_branch"] == "main"
            and run["path"] == f".github/workflows/{name}.yml"
        ]
        latest = max(matches, key=lambda x: int(x["id"]), default=None)
        if (
            not latest
            or latest["status"] != "completed"
            or latest["conclusion"] != "success"
        ):
            failures.append(f"main check missing or unsuccessful for {sha}: {name}")
    return failures


def github(path: str) -> dict[str, Any]:
    repo = os.environ["GITHUB_REPOSITORY"]
    data = json.loads(
        subprocess.check_output(["gh", "api", f"repos/{repo}/actions/{path}"])
    )
    if not isinstance(data, dict):
        raise ValueError("unexpected Actions response")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Version, default=Version("4.0.0"))
    parser.add_argument(
        "--workflow", action="store_true", help="use GitHub run evidence on a tag"
    )
    args = parser.parse_args()
    target: Version = args.target
    if not required(target):
        print(f"{target} falls outside the RC2 through first stable v4 gates")
        return 0
    report = REPORT.read_text("utf-8")
    deadline, revision = review_window(report)
    now = datetime.now(UTC)
    if args.workflow:
        # A retry cannot turn a prematurely triggered run into an eligible one.
        run = github("runs/" + os.environ["GITHUB_RUN_ID"])
        now = min(now, datetime.fromisoformat(run["created_at"]))
    issues = gate_issues(report, target, now)
    issues.extend(expired_risks(REGISTER.read_text("utf-8"), now.date()))
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", revision, "HEAD"], cwd=ROOT, check=True
    )
    changed = subprocess.check_output(
        ["git", "diff", "--name-only", revision, "HEAD", "--", *FROZEN],
        text=True,
        cwd=ROOT,
    )
    if changed:
        issues.append(
            "review frozen surface changes and record a new announcement: "
            + changed.strip()
        )
    if args.workflow and required(target) == GATES:
        sha = os.environ["GITHUB_SHA"]
        data = github(f"runs?branch=main&event=push&head_sha={sha}&per_page=100")
        issues.extend(main_failures(data["workflow_runs"], sha))
    print(
        json.dumps(
            {
                "target": str(target),
                "review_not_before": deadline.isoformat(),
                "review_commit": revision,
                "checked_at": now.isoformat(),
                "mode": "tag workflow"
                if args.workflow
                else "local (no hosted run checks)",
                "blocking": issues,
            },
            indent=2,
        )
    )
    return int(bool(issues))


if __name__ == "__main__":
    raise SystemExit(main())
