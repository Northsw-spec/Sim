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
import urllib.error
import urllib.parse
import urllib.request

WORKFLOWS = {
    "pinned-v3-engine.yml": "Real OMNeT++/INET v3 integration",
    "build-linux-app.yml": "Linux application + packaged native engine",
}
SHA = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def fetch_runs(repo: str, workflow: str, sha: str, event: str, token: str) -> list[dict]:
    params = urllib.parse.urlencode({"head_sha": sha, "event": event, "per_page": 100})
    url = f"https://api.github.com/repos/{repo}/actions/workflows/{workflow}/runs?{params}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Sim-source-PR-gate",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.load(response)
    if not isinstance(payload, dict) or not isinstance(payload.get("workflow_runs"), list):
        raise ValueError(f"{workflow}: invalid GitHub response")
    return payload["workflow_runs"]


def classify(runs: list[dict], sha: str, event: str) -> tuple[str, str]:
    """The newest exact-commit PR run alone is authoritative."""
    matches = [
        row for row in runs
        if row.get("head_sha") == sha and row.get("event") == event
        and isinstance(row.get("id"), int)
    ]
    if not matches:
        return "WAIT", "no exact-HEAD run found"
    # rerun attempts can share an ID; API lists the latest run attempt.
    item = max(matches, key=lambda row: (row.get("run_number", 0), row["id"]))
    status = item.get("status")
    outcome = item.get("conclusion")
    if status != "completed":
        return "WAIT", f"run {item['id']}: {status or 'unknown'}"
    if outcome == "success":
        return "PASS", f"run {item['id']}: success"
    return "FAIL", f"run {item['id']}: {outcome or 'missing conclusion'}"


def check_once(repo: str, sha: str, event: str, token: str) -> dict[str, tuple[str, str]]:
    return {
        label: classify(fetch_runs(repo, workflow, sha, event, token), sha, event)
        for workflow, label in WORKFLOWS.items()
    }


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
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as error:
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
