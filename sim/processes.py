"""Single process-group shutdown contract for the application and engine runner.

A process group may outlive its leader. Waiting only for Popen.wait() after
SIGTERM can leave grandchildren running when their parent exits first.
Escalate based on group lifetime, and reap the leader separately.
"""
from __future__ import annotations

import os
import signal
import subprocess
import time
from typing import Any


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def terminate_group_id(pgid: int, grace: float = 2.0) -> None:
    """Stop the entire dedicated session, including surviving grandchildren."""
    if type(pgid) is not int or pgid <= 1:
        raise ValueError("invalid process-group identifier")
    if grace < 0:
        raise ValueError("grace period must be nonnegative")
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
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
    terminate_group_id(process.pid, grace=grace)
    try:
        process.wait(timeout=max(0.1, grace))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
