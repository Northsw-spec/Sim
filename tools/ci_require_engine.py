#!/usr/bin/env python3
"""Fail-closed guard for PR-required static status against real Linux/native CI.

The required 'Python contracts and static checks' job must not succeed until
the two heavyweight workflow runs on the *same head SHA* succeed. This is a
compensating safeguard, not a replacement for protected-branch rules.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime

# The workflow conclusion alone is insufficient: optional/skipped jobs can
# coexist with an overall success. Require named product jobs AND evidence
# producing steps from the latest attempt, not merely a green workflow badge.
WORKFLOWS = {
    "pinned-v3-engine.yml": {
        "label": "Real OMNeT++/INET v3 integration",
        "artifacts": ("v3-pinned-raw-evidence-{id}-attempt-{run_attempt}",),
        "job": "Real OMNeT++/INET v3 integration (not an emulator)",
        "steps": (
            "Assert source provenance and verify all six binary parts",
            "Restore and verify compiled OMNeT++ 6.4.0 / INET 4.7.0 from supplied chunks",
            "Fail fast on exact IPv4 patch and pinned-ABI carrier probe compilation",
            "Run and independently replay source-bound ICMP and link-fault probes through pinned INET",
            "Verify delivered same-state OSPF carrier signals and replay raw results",
            "Run bounded repeated, concurrent and long-duration native soak acceptance",
            "Confirm the runtime and extension builds preserved the pinned installation",
            "Require complete native evidence before archiving",
            "Package actual raw INET observations for independent offline verification",
            "Preserve complete real-engine evidence even on failure",
        ),
    },
    "build-linux-app.yml": {
        "label": "Linux application + packaged native engine",
        "artifacts": (
            "Sim-Linux-engine-proof-{head_sha}-attempt-{run_attempt}",
            "Sim-Linux-x86_64-{head_sha}-attempt-{run_attempt}",
        ),
        "job": "Linux x86_64 app + pinned compiled INET (Debian 13)",
        "steps": (
            "Require clean pinned PR source and native chunk hashes",
            "Build offline source and native Linux release archive",
            "Launch actual extracted distribution with compiled engine",
            "Execute AND independently replay real INET from the extracted Linux distribution",
            "Run actual pinned INET from the thin Linux release using only external chunks",
            "Verify the packaged canonical v3 workbench in Chromium with the real engine",
            "Verify that the Linux evidence includes all required replays",
            "Preserve extracted-package real engine evidence for audit",
            "Save executable Linux bundle and checksum",
        ),
    },
}
SHA = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def fetch_collection(repo: str, endpoint: str, key: str, token: str,
                     **params: str) -> list[dict]:
    query = urllib.parse.urlencode({**params, "per_page": 100})
    url = f"https://api.github.com/repos/{repo}/actions/{endpoint}?{query}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Sim-source-PR-gate",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.load(response)
        link = response.headers.get("Link", "")
    if (not isinstance(payload, dict) or type(payload.get("total_count")) is not int
            or not isinstance(payload.get(key), list)
            or payload["total_count"] != len(payload[key])
            or re.search(r'rel="?next\b', link)
            or any(not isinstance(row, dict) for row in payload[key])):
        raise ValueError(f"{endpoint}: incomplete or invalid {key}")
    return payload[key]


def fetch_runs(repo: str, workflow: str, sha: str, event: str, token: str) -> list[dict]:
    rows = fetch_collection(repo, f"workflows/{workflow}/runs", "workflow_runs",
                            token, head_sha=sha, event=event)
    if any(row.get("head_sha") != sha or row.get("event") != event
           or row.get("path") != f".github/workflows/{workflow}"
           or not positive_int(row.get("run_attempt")) for row in rows):
        raise ValueError(f"{workflow}: inconsistent workflow run metadata")
    return rows


def latest_exact_run(runs: list[dict], sha: str, event: str) -> dict | None:
    """Choose one exact-HEAD PR run; a successful older run cannot mask a newer failure."""
    matches = [row for row in runs if isinstance(row, dict)
               and row.get("head_sha") == sha and row.get("event") == event]
    if (any(not positive_int(row.get("id")) or not positive_int(row.get("run_number"))
            for row in matches)
            or len({row["id"] for row in matches}) != len(matches)
            or len({row["run_number"] for row in matches}) != len(matches)):
        raise ValueError("ambiguous or invalid workflow run identity")
    return max(matches, key=lambda row: row["run_number"], default=None)


def classify(runs: list[dict], sha: str, event: str) -> tuple[str, str]:
    """The newest exact-commit PR run alone is authoritative."""
    item = latest_exact_run(runs, sha, event)
    if item is None:
        return "WAIT", "no exact-HEAD run found"
    status, outcome = item.get("status"), item.get("conclusion")
    if status != "completed":
        return "WAIT", f"run {item['id']}: {status or 'unknown'}"
    if outcome == "success":
        return "PASS", f"run {item['id']}: success"
    return "FAIL", f"run {item['id']}: {outcome or 'missing conclusion'}"


def fetch_jobs(repo: str, run_id: int, token: str) -> list[dict]:
    return fetch_collection(repo, f"runs/{run_id}/jobs", "jobs", token, filter="latest")


def classify_job(jobs: list[dict], job_name: str, required_steps: tuple[str, ...],
                 run_attempt: int) -> tuple[str, str]:
    """Only the one real product job with all mandatory steps may satisfy the gate."""
    matches = [row for row in jobs if isinstance(row, dict) and row.get("name") == job_name]
    if len(matches) != 1:
        return "FAIL", f"expected exactly one {job_name!r} job, found {len(matches)}"
    job = matches[0]
    if not positive_int(job.get("run_attempt")) or job["run_attempt"] != run_attempt:
        return "FAIL", "job belongs to a different workflow attempt"
    if job.get("status") != "completed":
        return "WAIT", f"{job_name}: {job.get('status') or 'unknown'}"
    if job.get("conclusion") != "success":
        return "FAIL", f"{job_name}: {job.get('conclusion') or 'missing conclusion'}"
    steps = job.get("steps")
    if not isinstance(steps, list):
        return "FAIL", f"{job_name}: missing step-level evidence"
    for required in required_steps:
        found = [step for step in steps if isinstance(step, dict) and step.get("name") == required]
        if len(found) != 1:
            return "FAIL", f"{job_name}: expected exactly one step {required!r}"
        step = found[0]
        if step.get("status") != "completed" or step.get("conclusion") != "success":
            return "FAIL", f"{job_name}: required step {required!r} did not pass"
    return "PASS", f"{job_name}: job and {len(required_steps)} required steps succeeded"


def require_artifacts(artifacts: list[dict], names: tuple[str, ...], run: dict, job: dict) -> None:
    def timestamp(value: object) -> datetime:
        if not isinstance(value, str) or not value.endswith("Z"):
            raise ValueError("missing or invalid GitHub timestamp")
        return datetime.fromisoformat(value)

    started = timestamp(job.get("started_at"))
    completed = timestamp(job.get("completed_at"))
    for name in names:
        matches = [row for row in artifacts if row.get("name") == name]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one artifact {name!r}, found {len(matches)}")
        artifact = matches[0]
        origin = artifact.get("workflow_run")
        digest = artifact.get("digest")
        if (not positive_int(artifact.get("id"))
                or not positive_int(artifact.get("size_in_bytes"))
                or artifact.get("expired") is not False
                or not isinstance(digest, str)
                or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
                or not isinstance(origin, dict)
                or origin.get("id") != run["id"]
                or origin.get("head_sha") != run["head_sha"]
                or not started <= timestamp(artifact.get("created_at")) <= completed):
            raise ValueError(f"artifact {name!r}: invalid digest, size, source or attempt")


def check_once(repo: str, sha: str, event: str, token: str) -> dict[str, tuple[str, str]]:
    states = {}
    for workflow, contract in WORKFLOWS.items():
        runs = fetch_runs(repo, workflow, sha, event, token)
        status, reason = classify(runs, sha, event)
        if status == "PASS":
            item = latest_exact_run(runs, sha, event)
            if item is None:  # defensive: classify() cannot pass without an item
                raise ValueError(f"{workflow}: missing exact-HEAD workflow run")
            jobs = fetch_jobs(repo, item["id"], token)
            status, details = classify_job(
                jobs, contract["job"], contract["steps"], item["run_attempt"],
            )
            if status == "PASS":
                job = next(row for row in jobs if row.get("name") == contract["job"])
                if job.get("run_id") != item["id"] or job.get("head_sha") != sha:
                    raise ValueError(f"{workflow}: job belongs to a different run or commit")
                names = tuple(name.format(**item) for name in contract["artifacts"])
                artifacts = fetch_collection(repo, f"runs/{item['id']}/artifacts",
                                             "artifacts", token)
                require_artifacts(artifacts, names, item, job)
            reason = f"run {item['id']}: {details}"
        states[contract["label"]] = (status, reason)
    return states


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-wait", type=int, default=3600)
    parser.add_argument("--interval", type=int, default=20)
    args = parser.parse_args()
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    sha = os.environ.get("SIM_CHECK_HEAD", "")
    event = os.environ.get("SIM_CHECK_EVENT", "")
    token = os.environ.get("GH_TOKEN", "")
    if (not REPOSITORY.fullmatch(repo) or not SHA.fullmatch(sha)
            or event != "pull_request" or not token):
        parser.error("exact PR head, repository and read-only Actions token required")
    if not (0 <= args.max_wait <= 7200 and 5 <= args.interval <= 120):
        parser.error("invalid bounded CI gate timing")
    deadline = time.monotonic() + args.max_wait
    while True:
        try:
            states = check_once(repo, sha, event, token)
        except (OSError, ValueError) as error:
            print(f"CI gate API error (fail closed): {error}", flush=True)
            return 1
        for label, (status, reason) in states.items():
            print(f"{label}: {status}: {reason} (head={sha})", flush=True)
        if any(status == "FAIL" for status, _ in states.values()):
            return 1
        if states and all(status == "PASS" for status, _ in states.values()):
            print("PASS: native and Linux workflows succeeded on exact PR HEAD", flush=True)
            return 0
        if time.monotonic() >= deadline:
            print("BLOCKED: heavyweight CI did not pass within bounded wait", flush=True)
            return 1
        time.sleep(min(args.interval, max(0, deadline - time.monotonic())))


if __name__ == "__main__":
    sys.exit(main())
