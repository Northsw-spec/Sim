"""Single process-group shutdown contract for the application and engine runner.

A process group may outlive its leader. Waiting only for Popen.wait() after
SIGTERM can leave grandchildren running when their parent exits first.
Escalate based on group lifetime, and reap the leader separately.
"""
from __future__ import annotations

import argparse
import math
import os
import resource
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def terminate_group_id(pgid: int, grace: float = 2.0, *,
                       leader: subprocess.Popen[Any] | None = None) -> None:
    """Stop the entire dedicated session, including surviving grandchildren."""
    if (type(pgid) is not int or not 1 < pgid <= 2**31 - 1 or pgid == os.getpgrp()
            or (leader is not None and leader.pid != pgid)):
        raise ValueError("invalid process-group identifier")
    if not math.isfinite(grace) or grace < 0:
        raise ValueError("grace period must be nonnegative")
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        # Reap an exited leader promptly. A zombie alone otherwise keeps
        # killpg(..., 0) successful throughout the entire grace period.
        if leader is not None:
            leader.poll()
        if not _group_exists(pgid):
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    # The leader may already have exited; remaining children must still die.
    if _group_exists(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def terminate_process_group(process: subprocess.Popen[Any], grace: float = 2.0) -> None:
    """Terminate a process started with start_new_session=True and reap it."""
    terminate_group_id(process.pid, grace=grace, leader=process)
    try:
        process.wait(timeout=max(0.1, grace))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def locked_opp_env_launch(activate: Path, argv: list[str], command: str) -> str:
    """Serialize opp_env's project-state writes and release before simulation or build.

    Bash and opp_env's child inherit the same open activation-script
    descriptor as stdin. The child unlocks it after setup and gives the
    native command ordinary noninteractive stdin.
    """
    child = "flock -u 0 && exec </dev/null && " + command
    return (
        f"exec <{shlex.quote(str(activate))} && flock -x 0 && "
        f"source {shlex.quote(str(activate))} && {shlex.join([*argv, '-c', child])}"
    )


PREPARATION_CPU_SECONDS = 185
MAX_EXEC_TIMEOUT_SECONDS = 86_400
MAX_EXEC_FILE_BYTES = 256 * 1024 * 1024
MAX_EXEC_ADDRESS_SPACE_BYTES = 4 * 1024 * 1024 * 1024


def _resource_limits(profile: str, timeout_seconds: int | None) -> tuple[int, int, int]:
    if profile == "preparation":
        if timeout_seconds is not None:
            raise ValueError("preparation profile does not accept a timeout")
        cpu_seconds = PREPARATION_CPU_SECONDS
    elif profile == "engine":
        if (type(timeout_seconds) is not int
                or not 1 <= timeout_seconds <= MAX_EXEC_TIMEOUT_SECONDS):
            raise ValueError("engine profile requires a bounded positive timeout")
        cpu_seconds = timeout_seconds + 5
    else:
        raise ValueError("unknown resource profile")
    return cpu_seconds, MAX_EXEC_FILE_BYTES, MAX_EXEC_ADDRESS_SPACE_BYTES


def _exec_limited(profile: str, timeout_seconds: int | None,
                  command: list[str]) -> int:
    """Set inherited limits in a fresh executable, then replace it atomically.

    This runs as the already-started session leader, so resource setup never
    invokes Python code in the unsafe post-fork/pre-exec window of a threaded
    parent. The PID and process group remain unchanged across exec.
    """
    if not command or not command[0]:
        raise ValueError("resource-limited launcher requires a command")
    cpu_seconds, file_bytes, address_bytes = _resource_limits(profile, timeout_seconds)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
    resource.setrlimit(resource.RLIMIT_AS, (address_bytes, address_bytes))
    os.execvpe(command[0], command, os.environ)
    return 127


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Set a fixed Sim child resource profile and exec the command")
    parser.add_argument("--profile", choices=("engine", "preparation"), required=True)
    parser.add_argument("--timeout", type=int)
    args, command = parser.parse_known_args(argv)
    if command[:1] == ["--"]:
        command = command[1:]
    try:
        return _exec_limited(args.profile, args.timeout, command)
    except (OSError, ValueError) as error:
        print(f"resource-limited process launch failed: {error}", file=sys.stderr)
        return 126


if __name__ == "__main__":
    raise SystemExit(main())
