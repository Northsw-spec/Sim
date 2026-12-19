"""Event-boundary control for a private, versioned native run channel."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
import time
from decimal import Decimal
from pathlib import Path

from .live_network import decode_network, require
from .evidence_io import read_bounded_regular_bytes

SCHEDULER = "SimLiveScheduler"
MAX_COMMANDS = 256
MAX_SNAPSHOT = 32768
MAX_JOURNAL = (MAX_COMMANDS + 3) * MAX_SNAPSHOT
ACTIONS = {
    "PAUSED": frozenset({"step", "resume", "inspect", "stop"}),
    "RUNNING": frozenset({"pause", "inspect", "stop"}),
}
TERMINAL = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


def parse_snapshot(raw: bytes, profile) -> dict:
    require(len(raw) <= MAX_SNAPSHOT)
    seq, command, status, events, time, event, module, arrival, binding, payload = raw.decode("ascii").removesuffix("\n").split("\t")
    if (not re.fullmatch(r"[0-9]{1,19}", events)
            or not re.fullmatch(r"[0-9]{1,3}", seq) or int(seq) > MAX_COMMANDS
            or not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,18})?", time)
            or (arrival and not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,18})?", arrival))
            or status not in TERMINAL | ACTIONS.keys() | {"INITIALIZING", "STOPPING"}
            or command not in {"start", "pause", "step", "resume", "inspect", "stop"}
            or any(len(label) > 240 or not all(32 <= ord(ch) <= 126 for ch in label)
                   for label in (event, module))):
        raise ValueError("invalid native live observation")
    require(binding == profile["binding"] and (status == "PAUSED") == (payload != "-"))
    nodes = decode_network(payload, profile["nodes"]) if status == "PAUSED" else []
    return {"nodes": nodes, "snapshotSha256": hashlib.sha256(raw.removesuffix(b"\n")).hexdigest(),
            "sequence": int(seq), "confirmedCommand": command, "state": status,
            "executedEvents": events, "simTimeSeconds": time,
            "nextEvent": event or None, "nextModule": module or None,
            "nextArrivalSeconds": arrival or None}


def verify_completed_journal(raw: bytes, profile) -> dict:
    """Replay the scheduler's bound transition ledger, separately from packet results."""
    if len(raw) > MAX_JOURNAL or raw.count(b"\n") > MAX_COMMANDS + 3:
        raise ValueError("native live journal exceeds command or byte limit")
    if not raw.endswith(b"\n"):
        raise ValueError("incomplete native live journal")
    rows = [parse_snapshot(line, profile) for line in raw[:-1].split(b"\n")]
    if (len(rows) < 3 or [row["state"] for row in rows[:2]] != ["INITIALIZING", "PAUSED"]
            or any(row["sequence"] != 0 or row["confirmedCommand"] != "start"
                   or int(row["executedEvents"]) != 0 for row in rows[:2])
            or Decimal(rows[0]["simTimeSeconds"]) != Decimal(rows[1]["simTimeSeconds"])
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
        if before == after == "PAUSED" and command == "inspect":
            require(all(previous[key] == current[key] for key in
                        ("nodes", "nextEvent", "nextModule", "nextArrivalSeconds")))
    validated = []
    for row in rows:
        if row["nodes"]:
            canonical = json.dumps(row["nodes"], sort_keys=True, ensure_ascii=False).encode()
            validated.append({"observedSha256": hashlib.sha256(canonical).hexdigest(),
                              **{key: row[key] for key in ("sequence", "executedEvents",
                                                           "simTimeSeconds", "snapshotSha256")}})
    return {"networkSchema": 1, "documentId": profile["documentId"], "revision": profile["revision"],
            "validatedSnapshots": validated, "profile": profile,
            "observations": len(rows), "last": rows[-1]}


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
                # A journal append precedes the atomic snapshot replacement.
                # Retry across that window; an older row can share the latest
                # sequence number but must never re-enable stale commands.
                for attempt in range(4):
                    try:
                        raw = read_bounded_regular_bytes(channel / "snapshot", MAX_SNAPSHOT)
                        journal = read_bounded_regular_bytes(channel / "native-control.tsv", MAX_JOURNAL)
                    except (FileNotFoundError, ValueError):
                        if attempt == 3:
                            raise
                    else:
                        if (raw.endswith(b"\n") and raw.count(b"\n") == 1
                                and (journal == raw or journal.endswith(b"\n" + raw))):
                            break
                    time.sleep(.002)
                else:
                    raise ValueError("snapshot differs from native journal")
                require(raw.endswith(b"\n"))
                observation = parse_snapshot(raw, run["liveProfile"])
                issued = run.get("liveSequence", 0)
                require(issued - 1 <= observation["sequence"] <= issued)
                if observation["sequence"] == issued:
                    require(observation["confirmedCommand"] == run.get("liveVerb", "start"))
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
            nodes = observation.pop("nodes") if observation else []
            current = state == "PAUSED" and not pending
            return {"schemaVersion": 1, "documentId": run["liveProfile"]["documentId"], "runId": run_id, "documentRevision": run["liveDocumentRevision"],
                    "documentSha256": run["liveDocumentSha256"], "state": state,
                    "observation": observation, "pending": pending and state in ACTIONS,
                    "commands": [command for command in sorted(ACTIONS.get(state, ()))
                                 if not pending and run.get("liveSequence", 0) <
                                 MAX_COMMANDS - (command != "stop")],
                    "networkInspection": "OBSERVED" if current and nodes else
                        "UNSUPPORTED" if current else "STALE", "nodes": nodes if current else []}

    def live_command(self, run_id: str, payload: dict) -> dict:
        if (not isinstance(payload, dict) or set(payload) != {"command", "sequence", "controlToken"}
                or type(payload["sequence"]) is not int
                or not isinstance(payload["command"], str)
                or not isinstance(payload["controlToken"], str)):
            raise ValueError("expected command, observation sequence and run control token")
        with self.lock:
            if not hmac.compare_digest(self._live_token(run_id).encode(), payload["controlToken"].encode()):
                raise KeyError("interactive run was not found")
            snapshot = self.live_snapshot(run_id)
            run = self.runs[run_id]
            observation = snapshot["observation"]
            if (observation is None or observation["sequence"] != payload["sequence"]
                    or payload["command"] not in snapshot["commands"]):
                raise RuntimeError("live command is stale, pending or invalid in this state")
            sequence = payload["sequence"] + 1
            channel = Path(run["runDirectory"]) / "live"
            fd, name = tempfile.mkstemp(prefix="command-", dir=channel)
            try:
                with os.fdopen(fd, "w", encoding="ascii") as stream:
                    stream.write(f"{sequence} {payload['command']}\n")
                os.replace(name, channel / "command")
            finally:
                Path(name).unlink(missing_ok=True)
            run["liveSequence"] = sequence
            run["liveVerb"] = payload["command"]
            return {"runId": run_id, "acceptedSequence": sequence}
