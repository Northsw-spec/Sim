"""Source-only controls for the real-engine matrix (never fake engine success)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.run_engine_matrix import (
    run_matrix, _save_json_atomic, _behavior_delta, _required_extension_names, SCENARIOS,
)
from sim.runner_protocol import make_runner_control


def runner_control(directory: str, *, status: str = "SCENARIO_VERIFIED", exit_code: int = 0, digest: str | None = None) -> str:
    return make_runner_control(directory, digest or "0" * 64, status, exit_code).decode("utf-8")


class EngineMatrixTests(unittest.TestCase):
    def test_scenario_matrix_contains_all_catalogue_cases(self):
        names = [entry["id"] for entry in SCENARIOS]
        self.assertEqual(len(names), 53)
        self.assertEqual(len(set(names)), len(names))
        self.assertTrue({"direct-hosts", "switched-hosts", "missing-route", "vlan-two-switch",
                         "vlan-two-switch-bad-tag", "dhcpv4-late-server", "dhcpv4-scope-exhausted", "ospfv2-path", "ospfv2-area-mismatch",
                         "rstp-ring", "rstp-disabled-loop-control", "rstp-mixed-interface",
                         "ipv4-wrong-next-hop", "ipv4-route-prefix-too-specific", "ipv4-route-wrong-egress-interface", "ipv4-more-specific-route-blackhole", "ipv4-wrong-default-gateway", "ipv4-router-gateway-address-mismatch", "dns-record-mismatch", "ipv4-missing-return-route", "dns-wrong-a-record", "dns-query-name-mismatch", "vlan-trunk-allowed-list-mismatch", "ospfv2-network-type-mismatch",
                         "nat-missing-static-map", "ipv4-wrong-subnet-address", "ipv4-wrong-prefix-length",
                         "ipv4-egress-acl-block", "ipv4-physical-link-interrupted", "wireless-client-wrong-channel", "switch-vlan-ingress-filter", "switch-trunk-egress-filter", "ipv4-router-missing-return-route", "ipv4-router-default-route-missing", "ipv4-static-routing-loop", "ipv4-router-wrong-destination-network", "ipv4-router-return-wrong-next-hop", "ipv4-router-transit-address-mismatch", "switch-trunk-link-interrupted", "switch-client-link-interrupted", "ipv4-router-transit-link-interrupted", "ipv6-routed-forward-route-missing", "ipv6-routed-return-route-missing", "ipv6-routed-wrong-destination-prefix", "ipv6-routed-wrong-return-prefix", "ipv4-host-default-gateway-missing", "ipv4-router-default-next-hop-wrong", "ipv4-stale-route-overrides-default",
                         "ripv2-peer-interface-disabled", "dhcpv6-ia-na-no-advertise",
                         "dhcpv6-lease-renewal-fails", "dhcpv6-dns-information-not-requested",
                         "ntp-server-silent"}.issubset(names))
        self.assertEqual(sum(bool(entry.get("repairDocument")) for entry in SCENARIOS), 48)

    def test_catalogue_selects_registered_native_product_extensions(self):
        inventory = json.loads(
            (Path(__file__).resolve().parents[1] / "capabilities/inet-4.7.0.json")
            .read_text(encoding="utf-8"))
        catalogue = {item["id"]: item for item in SCENARIOS}
        self.assertEqual(
            _required_extension_names(catalogue["dhcpv4-late-server"], inventory),
            {"SimCheckedDhcp"},
        )
        self.assertEqual(
            _required_extension_names(catalogue["rstp-ring"], inventory),
            {"SimStpObserver"},
        )
        self.assertEqual(
            _required_extension_names(catalogue["dns-record-mismatch"], inventory),
            {"SimDns"},
        )
        self.assertEqual(
            _required_extension_names(catalogue["dns-wrong-a-record"], inventory),
            {"SimDns"},
        )
        for scenario_id in ["dhcpv6-ia-na-no-advertise", "dhcpv6-lease-renewal-fails",
                            "dhcpv6-dns-information-not-requested"]:
            self.assertEqual(
                _required_extension_names(catalogue[scenario_id], inventory),
                {"SimDhcpv6"},
            )
        self.assertEqual(
            _required_extension_names(catalogue["ntp-server-silent"], inventory),
            {"SimNtp"},
        )
        self.assertEqual(
            _required_extension_names(catalogue["ipv4-egress-acl-block"], inventory), set(),
        )
        self.assertEqual(
            _required_extension_names(catalogue["direct-hosts"], inventory), set(),
        )

    def test_native_repair_comparison_requires_changed_shared_scalars(self):
        before=[{"moduleId":"host-a","moduleSuffix":"app[0]","scalar":"packetReceived:count","actual":"0"}]
        after=[{"moduleId":"host-a","moduleSuffix":"app[0]","scalar":"packetReceived:count","actual":"5"}]
        self.assertEqual(_behavior_delta(before,after),[{
            "moduleId":"host-a","moduleSuffix":"app[0]",
            "scalar":"packetReceived:count","before":"0","after":"5"}])
        self.assertEqual(_behavior_delta(before,[dict(before[0])]),[])

    def test_missing_engine_refuses_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40):
                with self.assertRaisesRegex(RuntimeError, "engine is missing"):
                    run_matrix(Path(temporary) / "missing", Path("missing.json"),
                               Path(temporary) / "matrix", ["direct-hosts"], 5, False, 10)

    def test_atomic_index_creates_parseable_file(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "suite-index.json"
            _save_json_atomic(path, {"status": "FAIL", "verified": 0})
            self.assertEqual(json.loads(path.read_text())["verified"], 0)
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_failed_runner_cannot_smuggle_verified_status_to_suite(self):
        from contextlib import redirect_stdout
        from io import StringIO
        import json
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            library = engine / "inet-4.7.0/src/libINET.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixture only, not a simulator")
            inventory = Path(temporary) / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            run_name = "scenario-direct-hosts-20261205T120000Z"
            output = Path(temporary) / "out"

            def failed_runner(argv, **kwargs):
                run_dir = output / run_name
                run_dir.mkdir()
                (run_dir / "run.log").write_text(
                    "x" * (70 * 1024)
                    + "\nSimulation ERROR: incompatible IPv4 prefixes on a shared link\n"
                    + "17223: calling fini: /lib/example.so [0]\n"
                    + "ERROR The run operation stopped with error: Child process exit code 1\n",
                    encoding="utf-8",
                )
                return CompletedProcess(args=argv, returncode=1,
                                        stdout=runner_control(
                                            run_name, status="ENGINE_ERROR", exit_code=1,
                                        ), stderr="")

            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.subprocess.run", side_effect=failed_runner), \
                 mock.patch("tools.run_engine_matrix.verify_evidence") as verifier:
                transcript = StringIO()
                with redirect_stdout(transcript):
                    result = run_matrix(engine, inventory, output,
                                        ["direct-hosts"], 5, False, 60)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["verified"], 0)
            self.assertEqual(result["cases"][0]["status"], "RUNNER_FAILED")
            self.assertEqual(result["cases"][0]["runnerClaim"], "ENGINE_ERROR")
            self.assertIn('"runnerClaim": "ENGINE_ERROR"', transcript.getvalue())
            self.assertIn(
                "Simulation ERROR: incompatible IPv4 prefixes on a shared link",
                transcript.getvalue(),
            )
            self.assertNotIn("calling fini:", transcript.getvalue())
            self.assertIn("Child process exit code 1", transcript.getvalue())
            verifier.assert_not_called()

    def test_invalid_engine_result_commit_never_produces_suite_pass(self):
        import json
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            library = engine / "inet-4.7.0/src/libINET.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixture only")
            inventory = Path(temporary) / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            run_name = "scenario-direct-hosts-20261205T120000Z"
            stdout = runner_control(run_name)
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.subprocess.run",
                            return_value=CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")), \
                 mock.patch("tools.run_engine_matrix.verify_evidence",
                            return_value={"status": "SCENARIO_VERIFIED", "commitSha": "b" * 40}):
                result = run_matrix(engine, inventory, Path(temporary) / "out",
                                    ["direct-hosts"], 5, False, 60)
            self.assertEqual(result["status"], "FAIL")
            self.assertFalse(result["cases"][0]["verified"])
            self.assertEqual(result["cases"][0]["status"], "NOT_OBSERVABLE")

    def test_elapsed_suite_budget_prevents_launching_new_cases(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            library = engine / "inet-4.7.0/src/libINET.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixture only")
            inventory = Path(temporary) / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.time.monotonic", side_effect=[0, 100]), \
                 mock.patch("tools.run_engine_matrix.subprocess.run") as runner:
                result = run_matrix(engine, inventory, Path(temporary) / "out",
                                    ["direct-hosts"], 5, False, 60)
            self.assertEqual(result["cases"][0]["status"], "TIME_BUDGET_EXCEEDED")
            runner.assert_not_called()

    def test_legacy_g2_entrypoint_delegates_to_independent_matrix(self):
        from tools.verify_g2_engine import main
        with mock.patch("tools.verify_g2_engine.matrix_main", return_value=1) as canonical:
            result = main(["--engine-root", "/tmp/does-not-need-to-exist-for-delegation"])
        self.assertEqual(result, 1)
        args = canonical.call_args.args[0]
        self.assertEqual(args[args.index("--cases") + 1:],
                         ["direct-hosts", "switched-hosts", "missing-route"])

    def test_matrix_requires_new_evidence_inside_requested_output_directory(self):
        import json
        from subprocess import CompletedProcess
        for location in ("old", "outside"):
            with self.subTest(location=location), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                engine = base / "engine"
                lib = engine / "inet-4.7.0/src/libINET.so"
                lib.parent.mkdir(parents=True)
                lib.write_bytes(b"fixture only")
                inventory = base / "inventory.json"
                inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
                output = base / "matrix"
                output.mkdir()
                if location == "old":
                    run_dir = output / "scenario-direct-hosts-20261205T000000Z"
                else:
                    run_dir = base / "scenario-direct-hosts-20261205T000000Z"
                run_dir.mkdir()
                result = CompletedProcess(args=[], returncode=0,
                                          stdout=runner_control(run_dir.name), stderr="")
                with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                     mock.patch("tools.run_engine_matrix.subprocess.run", return_value=result), \
                     mock.patch("tools.run_engine_matrix.verify_evidence") as verifier:
                    suite = run_matrix(engine, inventory, output, ["direct-hosts"], 5, False, 60)
                self.assertEqual(suite["status"], "FAIL")
                self.assertEqual(suite["cases"][0]["status"], "NOT_OBSERVABLE")
                self.assertIn("nonfresh or out-of-output", suite["cases"][0]["reason"])
                verifier.assert_not_called()

    def test_new_independently_replayed_evidence_is_the_only_mocked_pass_route(self):
        import json
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            engine = base / "engine"
            lib = engine / "inet-4.7.0/src/libINET.so"
            lib.parent.mkdir(parents=True)
            lib.write_bytes(b"fixture only")
            inventory = base / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            output = base / "matrix"
            commit = "a" * 40

            def fake_runner(argv, **kwargs):
                run_dir = output / "scenario-direct-hosts-20261205T010000Z"
                run_dir.mkdir()
                manifest = run_dir / "manifest.json"
                manifest.write_text(json.dumps({"status": "SCENARIO_VERIFIED"}), encoding="utf-8")
                import hashlib
                return CompletedProcess(argv, 0,
                    stdout=runner_control(run_dir.name, digest=hashlib.sha256(manifest.read_bytes()).hexdigest()), stderr="")

            with mock.patch("tools.run_engine_matrix._git_commit", return_value=commit), \
                 mock.patch("tools.run_engine_matrix.subprocess.run", side_effect=fake_runner), \
                 mock.patch("tools.run_engine_matrix.verify_evidence", return_value={
                     "status": "SCENARIO_VERIFIED", "commitSha": commit,
                     "rawFiles": 10, "assertions": 2, "seed": 1,
                 }) as verifier:
                suite = run_matrix(engine, inventory, output, ["direct-hosts"], 5, False, 60)
            self.assertEqual(suite["status"], "PASS")
            self.assertEqual(suite["verified"], 1)
            verifier.assert_called_once()
            # This is explicitly a mocked harness test, not a real engine result.

    def test_all_reference_documents_and_both_rubrics_compile_and_target_real_modules(self):
        # Source-only consistency gate. It cannot prove the engine actually runs
        # or that an asserted scalar will be emitted by OMNeT++/INET.
        import json
        from tools.run_engine_matrix import ROOT
        from sim.compiler import compile_document
        from sim.domain import validate_document
        from sim.assess import validate_expectations
        inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
        from sim.repair import validate_repair_candidate
        for case in SCENARIOS:
            with self.subTest(case=case["id"]):
                self.assertTrue(case["document"].startswith("tests/fixtures/v3/scenarios/"))
                source = json.loads((ROOT / case["document"]).read_text(encoding="utf-8"))
                self.assertEqual(source["schemaVersion"], 3)
                self.assertNotIn("migrationMetadata", source)
                document = validate_document(source, inventory)
                compiled = compile_document(document, inventory)
                for requirement in ("expectations", "repairExpectations"):
                    target = json.loads((ROOT / case[requirement]).read_text(encoding="utf-8"))
                    validate_expectations(target)
                    missing = {item["moduleId"] for item in target["assertions"]} - set(compiled.module_names)
                    self.assertFalse(missing, f"{case['id']} {requirement}: missing modules {missing}")
                self.assertEqual(case["status"], "REFERENCE_SCENARIO")
                if case.get("repairDocument"):
                    repair_source = json.loads((ROOT / case["repairDocument"]).read_text(encoding="utf-8"))
                    self.assertEqual(repair_source["schemaVersion"], 3)
                    self.assertNotIn("migrationMetadata", repair_source)
                    constraints = validate_repair_candidate(
                        case, repair_source, root=ROOT, inventory=inventory)
                    self.assertTrue(constraints["constraintsChecked"])

    def test_direct_v3_negative_oracles_preserve_explicit_network_causes(self):
        import json
        from tools.run_engine_matrix import ROOT
        def document(case_id):
            row=next(item for item in SCENARIOS if item["id"]==case_id)
            return json.loads((ROOT/row["document"]).read_text(encoding="utf-8"))
        switched=document("switched-hosts")
        bindings=[e["properties"]["binding"] for e in switched["elements"]
                  if e["kind"]=="network.device"]
        self.assertIn("inet.node.ethernet.EthernetSwitch",{b["nedType"] for b in bindings})
        self.assertEqual(len([r for r in switched["relations"] if r["kind"]=="network.physical-link"]),2)
        missing=document("missing-route")
        repaired=next(item for item in SCENARIOS if item["id"]=="missing-route")
        repaired=json.loads((ROOT/repaired["repairDocument"]).read_text(encoding="utf-8"))
        self.assertFalse(any(f["kind"]=="network.ipv4.static-route" for f in missing["facts"]))
        routes = [f for f in repaired["facts"] if f["kind"]=="network.ipv4.static-route"]
        self.assertEqual({f["id"] for f in routes},
                         {"route-destination-source", "route-source-destination"})
        return_route = next(f for f in routes if f["id"] == "route-destination-source")
        self.assertEqual(return_route["ownerId"], "destination-node")
        self.assertEqual(return_route["data"], {
            "destination": "10.30.0.1/32", "nextHop": "10.30.0.1"})
        self.assertEqual(return_route["references"], [{
            "role": "outgoing-interface", "targetId": "if-destination-node-eth0"}])
        good_vlan=document("vlan-two-switch")
        bad_vlan=document("vlan-two-switch-bad-tag")
        good_policy=next(f for f in good_vlan["facts"] if f["id"]=="vlan-policy-host-b")
        bad_policy=next(f for f in bad_vlan["facts"] if f["id"]=="vlan-policy-host-b")
        self.assertEqual(good_policy["data"]["outboundMapper"]["eth0"]["-1"],42)
        self.assertEqual(bad_policy["data"]["outboundMapper"]["eth0"]["-1"],81)
        mismatch=document("ospfv2-area-mismatch")
        self.assertEqual(next(f for f in mismatch["facts"] if f["id"]=="ospf-router-b-eth0")["data"]["areaId"],"0.0.0.1")
        self.assertEqual(len([f for f in mismatch["facts"] if f["kind"]=="network.routing.ospfv2.area"]),2)
        disabled=document("rstp-disabled-loop-control")
        self.assertEqual(sum(f["kind"]=="network.layer2.stp.instance" for f in disabled["facts"]),0)
        mixed=document("rstp-mixed-interface")
        self.assertTrue(any(r["id"]=="host-edge" for r in mixed["relations"]))
        host_edge = next(r for r in mixed["relations"] if r["id"] == "host-edge")
        self.assertEqual(host_edge["properties"]["channelType"], "inet.node.ethernet.Eth1G")


if __name__ == "__main__":
    unittest.main()
