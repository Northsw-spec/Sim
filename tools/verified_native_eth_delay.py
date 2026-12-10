"""Independent raw OMNeT++ Eth100M delay probe and two-case replay.

Only original native .sca records from a compiled observer count as actual
instance delay/rate observations. A Python source expression, NED text or
synthetic unit fixture is never substituted for engine measurements.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import stat
from typing import Any

from sim.sca import parse_scalars_bytes

MAX_SCA_BYTES = 2 * 1024 * 1024
MAX_SOURCE_BYTES = 256 * 1024
MAX_LOG_BYTES = 256 * 1024
MAX_LIBRARY_BYTES = 16 * 1024 * 1024
MAX_REPORT_BYTES = 128 * 1024
PROBE_NAMES = (
    "probe.ap.ethg0.delaySeconds",
    "probe.ap.ethg0.datarateBps",
    "probe.hostB.ethg0.delaySeconds",
    "probe.hostB.ethg0.datarateBps",
)
NETWORK = re.compile(r"sim\.generated\.(SimNetwork_[A-Za-z0-9_]+)\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MODES = ("baseline", "explicit-delay-5ms")
NEEDLE = "accessPoint.ethg[0] <--> Eth100M <--> hostB.ethg[0];"
CONTROL = "accessPoint.ethg[0] <--> Eth100M { delay = 5ms; } <--> hostB.ethg[0];"
ETH1G_NEEDLE = NEEDLE.replace("Eth100M", "Eth1G")
ETH1G_CONTROL = CONTROL.replace("Eth100M", "Eth1G")


def _channel_profile(channel_type: str) -> tuple[str, str, int]:
    """Explicit, independent research-only control profiles; never product admission."""
    if channel_type == "Eth100M":
        return NEEDLE, CONTROL, 100_000_000
    if channel_type == "Eth1G":
        return ETH1G_NEEDLE, ETH1G_CONTROL, 1_000_000_000
    raise ValueError("unapproved native Ethernet channel profile")


def _scalar_number(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as error:
        raise ValueError("native channel scalar is not numeric") from error
    if not math.isfinite(value) or value < 0:
        raise ValueError("native channel scalar is negative or nonfinite")
    return value


def parse_native_eth_delay_scalars(raw: bytes, *, network: str) -> dict[str, float | int]:
    if len(raw) > MAX_SCA_BYTES:
        raise ValueError("oversized original native Ethernet channel scalars")
    if not re.fullmatch(r"SimNetwork_[A-Za-z0-9_]+", network):
        raise ValueError("invalid native network type")
    owner = network + ".delayProbe"
    receiver = network + ".hostB.app[0]"
    found: dict[str, float | int] = {}
    packets: int | None = None
    for scalar in parse_scalars_bytes(raw):
        name, module = scalar["name"], scalar["module"]
        if name.startswith("probe."):
            if name not in PROBE_NAMES or module != owner or name in found:
                raise ValueError("unapproved, duplicate or wrong-owner native delay probe scalar")
            found[name] = _scalar_number(scalar["rawValue"])
        if module == receiver and name == "packetReceived:count":
            if packets is not None:
                raise ValueError("duplicate native receiver packet count")
            count = _scalar_number(scalar["rawValue"])
            if not count.is_integer() or count > 100000:
                raise ValueError("invalid native receiver packet count")
            packets = int(count)
    if set(found) != set(PROBE_NAMES) or packets is None:
        raise ValueError("missing exact native channel probe and receiver observation")
    return {**found, "nativePacketsReceived": packets}


def verify_native_eth_delay_pair(
    baseline: dict[str, float | int],
    controlled: dict[str, float | int],
    *, channel_type: str = "Eth100M",
) -> dict[str, Any]:
    _, _, expected_rate = _channel_profile(channel_type)
    expected = set(PROBE_NAMES) | {"nativePacketsReceived"}
    if set(baseline) != expected or set(controlled) != expected:
        raise ValueError("native channel delay matrix has missing or extra observations")
    for mode, observed in zip(MODES, (baseline, controlled)):
        if (type(observed["nativePacketsReceived"]) is not int
                or observed["nativePacketsReceived"] < 4):
            raise ValueError(mode + ": original INET receiver did not get at least four packets")
        for rate in ("probe.ap.ethg0.datarateBps", "probe.hostB.ethg0.datarateBps"):
            if (not math.isfinite(observed[rate])
                    or abs(observed[rate] - expected_rate) > 0.01):
                raise ValueError(mode + ": actual native " + channel_type + " data rate differs from the profile")
        expect = 0.00000005 if mode == "baseline" else 0.005
        for direction in ("probe.ap.ethg0.delaySeconds", "probe.hostB.ethg0.delaySeconds"):
            if (not math.isfinite(observed[direction])
                    or abs(observed[direction] - expect) > 1e-10):
                raise ValueError(mode + ": actual native channel delay differs from " + str(expect))
    delta_a = (controlled["probe.ap.ethg0.delaySeconds"]
               - baseline["probe.ap.ethg0.delaySeconds"])
    delta_b = (controlled["probe.hostB.ethg0.delaySeconds"]
               - baseline["probe.hostB.ethg0.delaySeconds"])
    if abs(delta_a - delta_b) > 1e-12 or not 0.004999 < delta_a < 0.005001:
        raise ValueError("native per-direction Ethernet delay control did not match")
    return {
        "realEthernetDatarateBps": expected_rate,
        "baselineDelaySeconds": baseline["probe.ap.ethg0.delaySeconds"],
        "controlledDelaySeconds": controlled["probe.ap.ethg0.delaySeconds"],
        "perDirectionDelayIncreaseSeconds": delta_a,
        "baselineNativeUdpReceived": baseline["nativePacketsReceived"],
        "controlledNativeUdpReceived": controlled["nativePacketsReceived"],
        "bothIndependentNativeLinksObserved": True,
    }


def _regular(root: Path, relative: str, limit: int) -> bytes:
    if (not relative or relative.startswith("/")
            or any(bit in {".", "..", ""} for bit in relative.split("/"))):
        raise ValueError("unsafe original native Ethernet evidence path")
    path = root
    for part in relative.split("/"):
        path = path / part
        if path.is_symlink():
            raise ValueError("symlink in original native Ethernet evidence")
    if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("missing original native Ethernet evidence: " + relative)
    if path.stat().st_size > limit:
        raise ValueError("oversized original native Ethernet evidence: " + relative)
    value = path.read_bytes()
    if len(value) > limit:
        raise ValueError("native Ethernet evidence changed during read")
    return value


def _check_digest(value: bytes, expected: Any) -> None:
    if (not isinstance(expected, str) or not SHA256.fullmatch(expected)
            or hashlib.sha256(value).hexdigest() != expected):
        raise ValueError("original native Ethernet source/evidence SHA-256 mismatch")


def replay_native_eth_delay_evidence(root: Path) -> dict[str, Any]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("native Ethernet evidence root is absent or symlinked")
    report_bytes = _regular(root, "suite-report.json", MAX_REPORT_BYTES)
    try:
        report = json.loads(report_bytes)
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("invalid native Ethernet evidence report") from error
    if (not isinstance(report, dict) or report.get("schemaVersion") != 1
            or report.get("suite") != "native-ethernet-channel-delay-control"
            or report.get("status") != "PASS"
            or report.get("omnetppVersion") != "6.4.0"
            or report.get("inetVersion") != "4.7.0"
            or not re.fullmatch(r"[a-f0-9]{40}", str(report.get("sourceCommit", "")))):
        raise ValueError("untrusted native Ethernet report provenance")
    channel_type = report.get("channelType", "Eth100M")
    needle, control, _ = _channel_profile(channel_type)
    source = _regular(root, "compiled-source/EthernetChannelDelayProbe.cc", MAX_SOURCE_BYTES)
    observer_ned = _regular(
        root, "ned/sim/observers/EthernetChannelDelayProbe.ned", MAX_SOURCE_BYTES,
    )
    library = _regular(
        root, "compiled-library/gcc-release/libSimEthDelayProbe.so", MAX_LIBRARY_BYTES,
    )
    _check_digest(source, report.get("observerSourceSha256"))
    _check_digest(observer_ned, report.get("observerNedSha256"))
    cases = report.get("cases")
    if not isinstance(cases, list) or len(cases) != 2:
        raise ValueError("native Ethernet original case count must equal two")
    observed_cases: list[dict[str, float | int]] = []
    neds: list[bytes] = []
    inis: list[bytes] = []
    network = None
    for label, item in zip(MODES, cases):
        if (not isinstance(item, dict) or item.get("scenario") != label
                or item.get("probeLibrarySha256") != hashlib.sha256(library).hexdigest()):
            raise ValueError("native Ethernet case identity or compiled library differs")
        name = item.get("networkType")
        matched = NETWORK.fullmatch(name) if isinstance(name, str) else None
        if matched is None or (network is not None and network != name):
            raise ValueError("native Ethernet network identity changed between cases")
        network = name
        raw_ned = _regular(
            root, label + "/sim/generated/" + matched.group(1) + ".ned",
            MAX_SOURCE_BYTES,
        )
        raw_ini = _regular(root, label + "/omnetpp.ini", MAX_SOURCE_BYTES)
        raw_sca = _regular(root, label + "/results/General-#0.sca", MAX_SCA_BYTES)
        raw_log = _regular(root, label + "/run.log", MAX_LOG_BYTES)
        for data, key in (
            (raw_ned, "sourceNedSha256"), (raw_ini, "sourceIniSha256"),
            (raw_sca, "rawNativeScaSha256"), (raw_log, "rawNativeLogSha256"),
        ):
            _check_digest(data, item.get(key))
        try:
            ned_text = raw_ned.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("invalid native Ethernet NED UTF-8") from error
        if (ned_text.count("delayProbe: EthernetChannelDelayProbe") != 1
                or ned_text.count("import sim.observers.EthernetChannelDelayProbe;") != 1
                or ned_text.count(control if label != "baseline" else needle) != 1):
            raise ValueError("native Ethernet observer or channel source differs")
        neds.append(raw_ned)
        inis.append(raw_ini)
        replayed = parse_native_eth_delay_scalars(
            raw_sca, network=matched.group(1),
        )
        if replayed != item.get("observed"):
            raise ValueError("native Ethernet claimed scalars differ from original .sca")
        observed_cases.append(replayed)
    original = neds[0].decode("utf-8")
    if (original.count(needle) != 1
            or neds[1].decode("utf-8") != original.replace(needle, control)
            or inis[0] != inis[1]):
        raise ValueError("native Ethernet cases differ beyond one explicit delay assignment")
    verified = verify_native_eth_delay_pair(*observed_cases, channel_type=channel_type)
    if verified != report.get("verification"):
        raise ValueError("native Ethernet claimed matrix differs from independently replayed values")
    return {
        "status": "INDEPENDENT_NATIVE_ETH_DELAY_REPLAY_PASS",
        "sourceCommit": report["sourceCommit"],
        "originalReportSha256": hashlib.sha256(report_bytes).hexdigest(),
        "verification": verified,
        "limitations": [
            "The raw evidence proves two instantiated " + channel_type + " channels and positive UDP reception for one concrete topology.",
            "Offline SHA-bound replay is not a second independent OMNeT++ execution.",
            "Research-only NED mutation alone is neither a product-execution proof nor an adapter admission grant.",
        ],
    }

def replay_product_authored_eth_delay_evidence(
    root: Path, *, channel_type: str, engine_root: Path, inventory_path: Path,
) -> dict[str, Any]:
    """Independently replay the *third* authored INET UDP case.

    The native channel probe pair is a different proof. This function binds
    the archived typed v3 source, rubric, original scenario manifest and
    its raw results to the same pinned runtime and exact source commit.
    No extra OMNeT++ execution is implied.
    """
    _, control, _ = _channel_profile(channel_type)
    report = json.loads(_regular(root, "suite-report.json", MAX_REPORT_BYTES))
    if report.get("channelType", "Eth100M") != channel_type:
        raise ValueError("product replay channel type contradicts native suite")
    label = "product-authored-" + channel_type.lower() + "-delay-5ms"
    product = report.get("productAuthoredNativeIntegration")
    if not isinstance(product, dict):
        raise ValueError("missing independently verified authored Ethernet product case")
    product_root = root / label
    if product_root.is_symlink() or not product_root.is_dir():
        raise ValueError("missing or symlinked authored product evidence directory")
    manifests = sorted(product_root.glob("scenario-*/manifest.json"))
    if len(manifests) != 1:
        raise ValueError("authored product evidence requires exactly one original manifest")
    manifest_path = manifests[0]
    manifest_relative = manifest_path.relative_to(root).as_posix()
    raw_manifest = _regular(root, manifest_relative, 4 * 1024 * 1024)
    manifest = json.loads(raw_manifest)
    if not isinstance(manifest, dict):
        raise ValueError("invalid original authored product manifest")

    from tools.typed_v3_infrastructure_fixture import (
        infrastructure_document, infrastructure_expectations,
    )
    from sim.compiler import compile_document
    from sim.domain import validate_document
    from tools.verify_evidence import verify_evidence

    document = infrastructure_document(ssid_mismatch=False)
    if (len(document["relations"]) != 1
            or document["relations"][0]["id"] != "ap-to-wired"
            or document["relations"][0]["properties"].get("channelParameters") != {}):
        raise ValueError("unexpected source-authored infrastructure fixture")
    document["relations"][0]["properties"]["channelType"] = (
        "inet.node.ethernet." + channel_type
    )
    document["relations"][0]["properties"]["channelParameters"] = {
        "delay": {"type": "duration", "value": "5ms"},
    }
    rubric = infrastructure_expectations()
    source_document = _regular(root, label + "/document.json", MAX_SOURCE_BYTES)
    source_expectations = _regular(root, label + "/expectations.json", MAX_SOURCE_BYTES)
    scenario_prefix = manifest_relative.rsplit("/", 1)[0]
    if (_regular(root, scenario_prefix + "/source-document.json", MAX_SOURCE_BYTES)
            != source_document
            or _regular(root, scenario_prefix + "/source-expectations.json", MAX_SOURCE_BYTES)
            != source_expectations):
        raise ValueError("authored product source and scenario archive differ")
    if (json.loads(source_document) != document
            or json.loads(source_expectations) != rubric):
        raise ValueError("authored Ethernet v3 document or rubric differs from pinned source")
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    compiled = compile_document(validate_document(document, inventory), inventory)
    if (compiled.status != "GENERATED_NOT_RUN"
            or compiled.ned_source.count(control) != 1):
        raise ValueError("authored product does not compile the exact 5ms Ethernet channel")
    source_commit = report.get("sourceCommit")
    if (manifest.get("commitSha") != source_commit
            or manifest.get("status") != "CUSTOM_ASSERTIONS_PASSED"
            or manifest.get("workingTreeClean") is not True
            or manifest.get("sourceDocumentSha256")
               != hashlib.sha256(source_document).hexdigest()
            or manifest.get("sourceExpectationsSha256")
               != hashlib.sha256(source_expectations).hexdigest()
            or product.get("manifestSha256")
               != hashlib.sha256(raw_manifest).hexdigest()
            or product.get("id") != label
            or product.get("documentId") != document["id"]
            or product.get("status") != manifest["status"]
            or product.get("commitSha") != source_commit
            or product.get("seed") != manifest.get("seed")
            or product.get("workingTreeClean") is not True
            or product.get("assertions") != manifest.get("assertions")
            or product.get("rawFilesSha256") != manifest.get("rawFilesSha256")):
        raise ValueError("authored product source, commit or original manifest claim differs")
    independently_verified = verify_evidence(
        manifest_path, inventory_path, engine_root,
    )
    if (independently_verified.get("verified") is not True
            or independently_verified.get("status") != "CUSTOM_ASSERTIONS_PASSED"
            or independently_verified.get("commitSha") != source_commit
            or independently_verified.get("manifestSha256")
               != product["manifestSha256"]
            or independently_verified != product.get("independentReplay")):
        raise ValueError("authored product claim differs from independent raw scenario replay")
    return {
        "status": "INDEPENDENT_PRODUCT_AUTHORED_ETH_DELAY_REPLAY_PASS",
        "channelType": channel_type,
        "sourceCommit": source_commit,
        "originalManifestSha256": product["manifestSha256"],
        "independentScenarioReplay": independently_verified,
        "limitations": [
            "The original source and native UDP observations are replayed, not re-executed.",
            "Channel parameter measurements and positive UDP reception do not establish per-packet latency.",
        ],
    }
