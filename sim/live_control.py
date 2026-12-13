"""Event-boundary control for a private, versioned native run channel."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from decimal import Decimal
from pathlib import Path

from .evidence_io import read_bounded_regular_bytes

SCHEDULER = "SimLiveScheduler"
MAX_COMMANDS = 256
MAX_JOURNAL = 192 * 1024
ACTIONS = {
    "PAUSED": frozenset({"step", "resume", "inspect", "stop"}),
    "RUNNING": frozenset({"pause", "inspect", "stop"}),
}
TERMINAL = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


def parse_snapshot(raw: bytes) -> dict:
    seq, command, status, events, time, event, module, arrival = raw.decode("ascii").removesuffix("\n").split("\t")
    if (not re.fullmatch(r"[0-9]{1,19}", events)
            or not re.fullmatch(r"[0-9]{1,3}", seq) or int(seq) > MAX_COMMANDS
            or not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,18})?", time)
            or (arrival and not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,18})?", arrival))
            or status not in TERMINAL | ACTIONS.keys() | {"INITIALIZING", "STOPPING"}
            or command not in {"start", "pause", "step", "resume", "inspect", "stop"}
            or any(len(label) > 240 or not all(32 <= ord(ch) <= 126 for ch in label)
                   for label in (event, module))):
        raise ValueError("invalid native live observation")
    return {"sequence": int(seq), "confirmedCommand": command, "state": status,
            "executedEvents": events, "simTimeSeconds": time,
            "nextEvent": event or None, "nextModule": module or None,
            "nextArrivalSeconds": arrival or None}


def verify_completed_journal(raw: bytes) -> dict:
    """Replay the scheduler's bound transition ledger, separately from packet results."""
    if not raw.endswith(b"\n"):
        raise ValueError("incomplete native live journal")
    rows = [parse_snapshot(line) for line in raw.splitlines()]
    if (len(rows) < 3 or [row["state"] for row in rows[:2]] != ["INITIALIZING", "PAUSED"]
            or any(row["sequence"] != 0 or row["confirmedCommand"] != "start"
                   or int(row["executedEvents"]) != 0 for row in rows[:2])
            or rows[-1]["state"] != "COMPLETED"):
        raise ValueError("native live journal lacks start, initial pause or completed run")
    for previous, current in zip(rows[1:], rows[2:]):
        before, after = previous["state"], current["state"]
        command = current["confirmedCommand"]
        delta = int(current["executedEvents"]) - int(previous["executedEvents"])
        seq_delta = current["sequence"] - previous["sequence"]
        if delta < 0 or Decimal(current["simTimeSeconds"]) < Decimal(previous["simTimeSeconds"]):
            raise ValueError("native live journal moved backwards")
        if before == "PAUSED":
            old_time, new_time = previous["simTimeSeconds"], current["simTimeSeconds"]
            if delta == 0 and old_time != new_time:
                raise ValueError("native clock moved without an event while paused")
            arrival = previous["nextArrivalSeconds"]
            if delta == 1 and arrival is not None and new_time != arrival:
                raise ValueError("stepped event did not reach the observed arrival time")
        if after == "COMPLETED":
            if current is not rows[-1] or (
                seq_delta == 0 and (before != "RUNNING"
                                    or command != previous["confirmedCommand"])
            ) or (seq_delta != 0 and not (
                seq_delta == 1 and before == "PAUSED" and command == "step" and delta <= 1
            )):
                raise ValueError("invalid native live completion")
        elif (seq_delta != 1 or command not in ACTIONS.get(before, ())
              or after != {"step": "PAUSED", "pause": "PAUSED", "resume": "RUNNING",
                           "inspect": before}.get(command)
              or (before == "PAUSED" and delta != int(command == "step"))):
            raise ValueError("invalid native live transition")
    return {"observations": len(rows), "last": rows[-1]}


class LiveControlMixin:
    def _live_token(self, run_id: str) -> str:
        # Distinct unpersisted capability per run and local server invocation.
        return hmac.new(self._live_control_key, ("sim:live:" + run_id).encode(),
                        hashlib.sha256).hexdigest()

    def live_snapshot(self, run_id: str) -> dict:
        with self.lock:
            run = self.get_run(run_id)
            if not run.get("interactive"):
                raise KeyError("interactive run was not found")
            channel = Path(run["runDirectory"]) / "live"
            try:
                observation = parse_snapshot(read_bounded_regular_bytes(channel / "snapshot", 1024))
            except FileNotFoundError:
                observation = None
            run_status = run["status"]
            state = ({"QUEUED": "CREATED", "PREPARING": "INITIALIZING",
                      "RUNNING": "INITIALIZING"}.get(run_status, "FAILED")
                     if observation is None else observation["state"])
            if run_status not in self.ACTIVE_RUN_STATUSES:
                state = ("CANCELLED" if run_status == "CANCELLED"
                         else "COMPLETED" if observation and observation["state"] == "COMPLETED"
                         and run_status in {"ENGINE_TESTED", "CUSTOM_ASSERTIONS_PASSED",
                                            "CUSTOM_ASSERTIONS_FAILED"} else "FAILED")
            elif run.get("cancelRequested") or state in TERMINAL:
                state = "STOPPING"
            pending = run.get("liveSequence", 0) > (observation or {}).get("sequence", 0)
            return {"schemaVersion": 1, "runId": run_id, "documentRevision": run["liveDocumentRevision"],
                    "documentSha256": run["liveDocumentSha256"], "state": state,
                    "observation": observation, "pending": pending and state in ACTIONS,
                    "commands": [command for command in sorted(ACTIONS.get(state, ()))
                                 if not pending and run.get("liveSequence", 0) <
                                 MAX_COMMANDS - (command != "stop")],
                    "networkInspection": "UNSUPPORTED"}

    def live_command(self, run_id: str, payload: dict) -> dict:
        if (set(payload) != {"command", "sequence", "controlToken"}
                or type(payload["sequence"]) is not int
                or not isinstance(payload["command"], str)
                or not isinstance(payload["controlToken"], str)):
            raise ValueError("expected command, observation sequence and run control token")
        with self.lock:
            snapshot = self.live_snapshot(run_id)
            if not hmac.compare_digest(self._live_token(run_id), payload["controlToken"]):
                raise KeyError("interactive run was not found")
            run = self.runs[run_id]
            observation = snapshot["observation"]
            if (observation is None or observation["sequence"] != payload["sequence"]
                    or payload["command"] not in snapshot["commands"]):
                raise RuntimeError("live command is stale, pending or invalid in this state")
            sequence = payload["sequence"] + 1
            channel = Path(run["runDirectory"]) / "live"
            path = channel / "command.tmp"
            path.write_text(f"{sequence} {payload['command']}\n", encoding="ascii")
            os.replace(path, channel / "command")
            run["liveSequence"] = sequence
            return {"runId": run_id, "acceptedSequence": sequence}
