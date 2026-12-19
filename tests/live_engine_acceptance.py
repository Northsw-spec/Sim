#!/usr/bin/env python3
"""Exercise the production HTTP worker against the pinned native scheduler."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sim.live_control import parse_snapshot
from sim.app import AppState, SimHTTPServer
from tools.typed_v3_fault_fixture import SCENARIO_TYPE
from tools.typed_v3_ppp_fixture import ethernet_ppp_document, _route, _device, ppp_direct_document, ppp_expectations
from tools.verify_evidence import verify_evidence


def exercise(engine: Path, output: Path):
    state = AppState(engine, output / "app", "live-acceptance", "live-csrf")
    server = SimHTTPServer(("127.0.0.1", 0), state)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"

    def call(path, body=None, *, status=200, authorized=True):
        headers = {"Content-Type": "application/json", "Origin": origin,
                   "X-Sim-CSRF": "live-csrf"}
        if authorized:
            headers["X-Sim-Access-Key"] = "live-acceptance"
        request = Request(origin + path, headers=headers,
                          data=json.dumps(body).encode() if body is not None else None)
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            payload = json.load(response)
            assert response.status == status, (path, response.status, payload)
            return payload

    def wait_for(path, condition):
        until = time.monotonic() + 100
        while time.monotonic() < until:
            row = call(path)
            if condition(row):
                return row
            if row["state"] in {"FAILED", "CANCELLED"}:
                failure = call(path.removesuffix("/live"))
                raise RuntimeError({key: failure.get(key) for key in ("status", "error", "manifestPath", "stdoutTail")})
            time.sleep(.015)
        raise TimeoutError(f"{path}: {row}")

    def start(document=None):
        created = call("/api/runs", {"interactive": True,
                       "document": document or ppp_direct_document(), "expectations": ppp_expectations()},
                       status=202)
        run_id = created["id"]
        path = f"/api/runs/{run_id}/live"
        return path, created, wait_for(path, lambda row: row["state"] == "PAUSED")

    try:
        path, created, initial = start()
        assert initial["observation"]["executedEvents"] == "0"
        assert initial["observation"]["simTimeSeconds"] == "0"
        call("/api/runs/" + "0" * 32 + "/live", status=404)
        snapshot = Path(created["runDirectory"]) / "live" / "snapshot"
        raw = snapshot.read_bytes()
        journal = snapshot.with_name("native-control.tsv")
        journal_raw = journal.read_bytes()
        journal_rows = journal_raw.splitlines(keepends=True)
        if len(journal_rows) < 2:
            raise AssertionError("initial live pause did not produce both native journal rows")
        # A concurrent scheduler publish can leave snapshot one authentic
        # row behind the append-only journal. This must remain observable.
        try:
            snapshot.write_bytes(journal_rows[-2])
            lagged = call(path)
            assert lagged["observation"]["sequence"] == initial["observation"]["sequence"]
        finally:
            snapshot.write_bytes(raw)
        binding = state.runs[created["id"]]["liveProfile"]
        names = list(binding["nodes"])
        for bad in (raw.replace(created["id"].encode(), b"0" * 32),
                    raw.replace(names[0].encode(), names[1].encode()),
                    raw.replace(names[0].encode(), b"invalid"),
                    raw[:-15], b"x" * 32769):
            try:
                parse_snapshot(bad, binding)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid native observation accepted")
        try:
            for bad in (raw.replace(b"10.77.2.1", b"10.77.2.9"), b"x" * 32769):
                snapshot.write_bytes(bad)
                call(path, status=400)
        finally:
            snapshot.write_bytes(raw)
        token = created["controlToken"]
        call(path, authorized=False, status=401)
        call(path, {"command": "step", "sequence": 0, "controlToken": "other"}, status=404)
        call(path, {"command": "pause", "sequence": 0, "controlToken": token}, status=409)
        call(path.removesuffix("/live") + "/cancel", {}, status=409)

        def command(verb, row, expected=202):
            return call(path, {"command": verb, "sequence": row["observation"]["sequence"],
                               "controlToken": token}, status=expected)

        def acknowledged(verb, row):
            seq = command(verb, row)["acceptedSequence"]
            return wait_for(path, lambda x: x["observation"]["sequence"] == seq
                            and not x["pending"])

        step = acknowledged("step", initial)
        assert step["state"] == "PAUSED"
        assert step["observation"]["executedEvents"] == "1"
        assert step["observation"]["simTimeSeconds"] == initial["observation"]["nextArrivalSeconds"]
        command("step", initial, expected=409)
        time.sleep(.12)
        assert call(path)["observation"] == step["observation"]
        inspection = acknowledged("inspect", step)
        assert inspection["observation"]["simTimeSeconds"] == step["observation"]["simTimeSeconds"]
        assert inspection["observation"]["executedEvents"] == "1"
        assert inspection["observation"]["nextModule"] or inspection["observation"]["nextEvent"]

        running = acknowledged("resume", inspection)
        paused = acknowledged("pause", running)
        assert paused["state"] == "PAUSED"
        time.sleep(.12)
        assert call(path)["observation"] == paused["observation"]
        command("resume", paused)
        complete = wait_for(path, lambda row: row["state"] == "COMPLETED")
        assert int(complete["observation"]["executedEvents"]) > 1
        completed_run = call(path.removesuffix("/live"))
        manifest = Path(completed_run["manifestPath"])
        replay = verify_evidence(manifest, ROOT / "capabilities/inet-4.7.0.json", engine)
        assert replay["status"] == "CUSTOM_ASSERTIONS_PASSED"
        command("step", complete, expected=409)

        network_cases = []
        for positive in (True, False):
            document = ethernet_ppp_document()
            if positive:
                document["facts"].append(_route("router-static", "router", "router-ppp",
                                                "192.0.2.0/24", "10.77.2.2"))
            else:
                document["elements"].append(_device("scenario-manager", SCENARIO_TYPE, {}))
                document["elements"][-1]["properties"]["binding"]["nedName"] = "scenarioManager"
                document["facts"].append({"id": "break-eth", "kind": "network.fault.link-down",
                    "kindVersion": 2, "ownerId": "ethernet-cable", "data": {"at": "500ms"},
                    "references": []})
            path, receipt, before = start(document)
            token = receipt["controlToken"]
            assert before["networkInspection"] == "OBSERVED", before
            router, = [n for n in before["nodes"] if n["elementId"] == "router"]
            ports = {p["elementId"]: p for p in router["interfaces"]}
            assert ports["router-eth"]["ipv4"] == "10.77.1.1"
            assert ports["router-eth"]["mac"] and ports["router-eth"]["carrier"]
            assert ports["router-ppp"]["ipv4"] == "10.77.2.1"
            static = [r for r in router["routes"] if r["destination"] == "192.0.2.0/24"]
            assert bool(static) == positive, router
            if positive:
                assert static[0]["nextHop"] == "10.77.2.2" and static[0]["source"] == "S"
                assert static[0]["interfaceId"] == ports["router-ppp"]["interfaceId"]
                command("resume", before)
                wait_for(path, lambda row: row["state"] == "COMPLETED")
                result = call(path.removesuffix("/live"))
                verify_evidence(Path(result["manifestPath"]), ROOT / "capabilities/inet-4.7.0.json", engine)
            else:
                after = before
                for _ in range(32):
                    after = acknowledged("step", after)
                    if float(after["observation"]["simTimeSeconds"]) >= .5:
                        break
                port, = [p for n in after["nodes"] for p in n["interfaces"]
                         if p["elementId"] == "router-eth"]
                assert not port["carrier"], after
                changed, = [n for n in after["nodes"] if n["elementId"] == "router"]
                connected = "10.77.1.0/24"
                assert any(r["destination"] == connected for r in router["routes"])
                assert not any(r["destination"] == connected for r in changed["routes"])
                # This static route remains configured while INET withdraws it.
                assert any(f["id"] == "route-host-a" for f in document["facts"])
                def host_routes(snapshot):
                    return [r["destination"] for n in snapshot["nodes"]
                            if n["elementId"] == "host-a" for r in n["routes"]]
                assert "10.77.2.0/24" in host_routes(before)
                assert "10.77.2.0/24" not in host_routes(after)
                network_cases.append(after)
                command("stop", after)
                wait_for(path, lambda row: row["state"] == "CANCELLED")
            network_cases.append(before)

        no_ip = ppp_direct_document()
        offline = _device("offline", "inet.node.inet.Router", {})
        offline["properties"]["binding"]["parameters"]["hasIpv4"] = False
        no_ip["elements"].append(offline)
        path, stopped, initial_stop = start(no_ip)
        assert initial_stop["networkInspection"] == "UNSUPPORTED" and not initial_stop["nodes"]
        command("stop", initial_stop, expected=404)  # Previous run's token.
        token = stopped["controlToken"]
        command("stop", initial_stop)
        cancelled = wait_for(path, lambda row: row["state"] == "CANCELLED")
        assert cancelled["observation"]["state"] == "CANCELLED"

        path, lost, _ = start()
        channel = Path(lost["runDirectory"]) / "live"
        channel.rename(channel.with_name("lost-live"))
        failed = wait_for(path, lambda row: row["state"] == "FAILED")
        failed_run = call(path.removesuffix("/live"))
        assert failed_run["status"] == "ENGINE_ERROR", failed_run.get("error")
        failed_log = Path(failed_run["manifestPath"]).with_name("run.log")
        assert "Sim live control channel lost" in failed_log.read_text(encoding="utf-8")
        state.LIVE_TIMEOUT_SECONDS = 10
        path, timed, _ = start()
        timeout = wait_for(path, lambda row: row["state"] == "FAILED")
        assert call(path.removesuffix("/live"))["status"] == "TIMEOUT"
        assert not state.workers
        assert all(not (Path(run["runDirectory"]) / "engine-process-group").exists()
                   for run in (created, stopped, lost, timed))
        report = {"networkCases": network_cases, "runId": created["id"], "commitSha": replay["commitSha"],
                  "manifestSha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                  "pause": paused, "step": step, "inspect": inspection, "resume": running,
                  "complete": complete, "stop": cancelled, "lostChannel": failed, "timeout": timeout,
                  "independentReplay": replay}
        (output / "live-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"status": replay["status"], "runId": created["id"],
                          "commitSha": replay["commitSha"]}))
    finally:
        state.shutdown()
        server.shutdown()
        server.server_close()
        thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    exercise(args.engine_root.resolve(), args.output.resolve())
