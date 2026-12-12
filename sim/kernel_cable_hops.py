"""Fail-closed OMNeT++ kernel SendHop -> canonical NetworkDocument v3 cable.

A SendHop may be shown on a cable ONLY when the eventlog independently
describes exact module/gate IDs and an active kernel ConnectionCreated entry,
AND both sides resolve through compiled NED names and the source v3 ports.
A send is never evidence of delivery, ICMP success, protocol identity or RTT.
"""
from __future__ import annotations

import io
import re
import shlex
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

from .compiler import compile_document
from .domain import validate_document

MAX_KERNEL_ELOG_BYTES = 16 * 1024 * 1024
MAX_KERNEL_LINE_BYTES = 16_384
MAX_KERNEL_LINES = 250_000
MAX_VISIBLE_CABLE_HOPS = 400


def _entry(raw: str) -> tuple[str, dict[str, str]]:
    parts = shlex.split(raw, posix=True)
    if len(parts) < 1 or (len(parts) - 1) % 2:
        raise ValueError("malformed kernel eventlog entry")
    fields: dict[str, str] = {}
    for i in range(1, len(parts), 2):
        if parts[i] in fields:
            raise ValueError("duplicate eventlog attribute")
        fields[parts[i]] = parts[i + 1]
    return parts[0], fields


def _positive_id(value: str | None) -> int:
    if value is None or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid eventlog module/gate identifier")
    return int(value)


def _nonnegative_id(value: str | None) -> int:
    if value is None or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid eventlog event/message identifier")
    return int(value)


def _time(value: str | None) -> str:
    if value is None:
        raise ValueError("eventlog has no simulation timestamp")
    try:
        number = Decimal(value)
    except (InvalidOperation, ValueError) as error:
        raise ValueError("eventlog has an invalid simulation timestamp") from error
    if not number.is_finite() or number < 0:
        raise ValueError("eventlog simulation timestamp must be finite and nonnegative")
    return str(number)


def parse_declared_kernel_hops(
        eventlog: Path | bytes, document: dict[str, Any],
        inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Extract only real kernel sends on exactly source-declared ports.

    The API supplies immutable, hash-checked bytes so the parser can never
    observe a different .elog at the same path after verification.
    """
    validated = validate_document(document, inventory)
    if validated["schemaVersion"] != 3:
        raise ValueError("kernel cable trace requires a canonical v3 source")
    if isinstance(eventlog, bytes):
        if len(eventlog) > MAX_KERNEL_ELOG_BYTES:
            raise ValueError("kernel eventlog snapshot exceeds bounded size")
        stream = io.StringIO(eventlog.decode("utf-8", errors="strict"))
    elif isinstance(eventlog, Path):
        if (eventlog.is_symlink() or not eventlog.is_file()
                or eventlog.stat().st_size > MAX_KERNEL_ELOG_BYTES):
            raise ValueError("kernel eventlog missing, symlinked or oversized")
        stream = eventlog.open("r", encoding="utf-8", errors="strict")
    else:
        raise TypeError("kernel eventlog source must be Path or immutable bytes")
    generated = compile_document(validated, inventory, record_eventlog=True)
    network_name = generated.network_type.rsplit(".", 1)[-1]
    by_id = {e["id"]: e for e in validated["elements"]}
    # Only explicitly bound physical ports whose module identity survived
    # INET adapter lowering can ever resolve to kernel gate IDs.
    expected_ports: dict[tuple[str, str, int | None], str] = {}
    for element in validated["elements"]:
        if element["kind"] not in {"network.interface", "network.gate"}:
            continue
        parent = element.get("parentId")
        if parent not in generated.module_names:
            continue
        bound = element.get("properties", {}).get("binding")
        if not isinstance(bound, dict):
            continue
        gate = bound.get("gate")
        index = bound.get("index")
        if not isinstance(gate, str) or type(index) not in {int, type(None)}:
            continue
        name = network_name + "." + generated.module_names[parent]
        key = (name, gate, index)
        if key in expected_ports:
            raise ValueError("ambiguous canonical port mapping")
        expected_ports[key] = element["id"]
    relation_by_ports: dict[tuple[str, str], str] = {}
    for relation in validated["relations"]:
        if relation["kind"] != "network.physical-link":
            continue
        pair = (relation["sourceId"], relation["targetId"])
        for oriented in (pair, pair[::-1]):
            if oriented in relation_by_ports:
                raise ValueError("multiple physical cables share the same port pair")
            relation_by_ports[oriented] = relation["id"]

    # Actual OMNeT++ MC records use *local* n and parent pid. A module
    # name alone is not a full path. Reconstruct the exact ancestry from
    # observed MC identities; never guess a matching host from a suffix.
    modules: dict[int, tuple[str, int | None]] = {}
    # Numeric module identities may never silently change their ancestry.
    # Record tombstones so deletion/re-creation cannot make surviving
    # children appear under a newly created parent with the old ID.
    used_module_ids: set[int] = set()
    network_root_id: int | None = None
    # In pinned OMNeT++ 6.4 the initial E #0 precedes root MC. Permit
    # only that provisional processing module and bind it to the later
    # single canonical network root.
    initialization_event_module_id: int | None = None

    def full_module_name(module_id: int) -> str | None:
        segments: list[str] = []
        seen: set[int] = set()
        current: int | None = module_id
        for depth in range(10):
            if current is None or current in seen or current not in modules:
                return None
            seen.add(current)
            name, parent = modules[current]
            if not name or len(name) > 160:
                return None
            segments.append(name)
            if parent is None:
                if name != network_name:
                    return None
                return ".".join(reversed(segments))
            current = parent
        return None

    def inside_device(inner_id: int, owner_id: int) -> bool:
        """A receiver event must occur INSIDE a still-live dest node."""
        if owner_id not in modules or inner_id not in modules:
            return False
        seen: set[int] = set()
        current: int | None = inner_id
        for _ in range(10):
            if current == owner_id:
                return True
            if current is None or current not in modules or current in seen:
                return False
            seen.add(current)
            current = modules[current][1]
        return False

    gates: dict[tuple[int, int], tuple[str, int | None, bool]] = {}
    # Numeric gate IDs may be recycled after GD. Tokens identify the
    # *specific live gate incarnation* without retaining a history of all
    # previously deleted gates. An ES-bound receiver must still have this
    # exact token when the corresponding E is dispatched.
    gate_incarnations: dict[tuple[int, int], object] = {}
    connections: dict[tuple[int, int], tuple[int, int]] = {}
    # OMNeT++ can report ModuleDeleted BEFORE its ConnectionDeleted and
    # GateDeleted callbacks. Remember exactly which identities were live
    # when retired; a fabricated orphan or duplicate CD/GD cannot be
    # mistaken for a legitimate delayed teardown notification.
    pending_gate_deletions: set[tuple[int, int]] = set()
    pending_connection_deletions: set[tuple[int, int]] = set()
    candidates: list[dict[str, Any]] = []
    # Each candidate is captured at the exact SH, and may be upgraded to a
    # kernel RECEIVER MODULE event only after an ES and a later matching E.
    # This proves neither packet delivery to IP nor a successful ping.
    current_send_candidates: list[dict[str, Any]] = []
    # Validation must cover EVERY source-bound SendHop, not merely the
    # first MAX_VISIBLE_CABLE_HOPS retained for UI display. Keep one
    # per-active-send flag instead of storing unbounded observation objects.
    current_send_has_declared_hop = False
    pending_receivers: dict[
        tuple[int, int], list[tuple[dict[str, Any], int, int, str, object]]
    ] = {}
    receiver_module_arrivals = 0
    observed = 0
    line_count = 0
    event_number: int | None = None
    sim_time: str | None = None
    message: dict[str, str] | None = None
    saw_begin = False
    saw_end = False
    first_nonempty = False
    with stream as source:
        for line_number, raw in enumerate(source, 1):
            line_count = line_number
            if line_count > MAX_KERNEL_LINES or len(raw.encode("utf-8")) > MAX_KERNEL_LINE_BYTES:
                raise ValueError("kernel eventlog exceeds bounded inspection limits")
            line = raw.rstrip("\r\n")
            if not line or line.startswith("#") or line.startswith("- "):
                continue
            if not first_nonempty:
                first_nonempty = True
                if not line.startswith("SB "):
                    raise ValueError("missing initial OMNeT++ SimulationBegin; eventlog may be truncated")
            kind, fields = _entry(line)
            if saw_end:
                raise ValueError("kernel eventlog has records after SimulationEnd")
            if kind == "SB":
                if saw_begin:
                    raise ValueError("multiple eventlog simulation starts")
                saw_begin = True
            elif kind == "SE":
                # A normally terminated run does not make an incomplete
                # send sequence into a real kernel SendHop. The OMNeT++
                # send lifecycle is BS -> (SD/SH)* -> ES within one event.
                if message is not None:
                    raise ValueError("kernel BeginSend missing EndSend before SimulationEnd")
                # The upstream OMNeT++ eventlog specification distinguishes
                # e=isError from c=resultCode. IMPORTANT: a successful
                # simulation-time-limit termination produces e=0 c=38 in
                # pinned OMNeT++ 6.4.0 (E_SIMTIME), NOT c=0. Only e signals
                # error; c is still required to be a valid signed C++ int.
                # This prevents both false native-run rejection and forged
                # malformed or explicitly errored termination evidence.
                result_code = fields.get("c")
                if (fields.get("e") not in {"0", "false"}
                        or result_code is None
                        or len(result_code) > 11
                        or re.fullmatch(r"-?(?:0|[1-9][0-9]*)", result_code) is None
                        or not (-2147483648 <= int(result_code) <= 2147483647)):
                    raise ValueError(
                        "kernel simulation ended in error or has invalid SimulationEnd status")
                saw_end = True
            elif kind == "MC":
                module = _positive_id(fields.get("id"))
                if module in used_module_ids:
                    raise ValueError("duplicate or reused eventlog module identity")
                short_name = fields.get("n", "")
                parent_text = fields.get("pid")
                parent = _positive_id(parent_text) if parent_text is not None else None
                if not short_name or len(short_name) > 160:
                    raise ValueError("invalid eventlog module name")
                if parent is None:
                    if network_root_id is not None or short_name != network_name:
                        raise ValueError("duplicate or noncanonical kernel network root")
                    if (initialization_event_module_id is not None
                            and module != initialization_event_module_id):
                        raise ValueError("kernel initialization event root identity mismatch")
                    network_root_id = module
                elif parent not in modules:
                    raise ValueError("kernel child module created before its parent")
                used_module_ids.add(module)
                modules[module] = (short_name, parent)
            elif kind == "MD":
                module = _positive_id(fields.get("id"))
                if module not in modules:
                    raise ValueError("kernel module deleted without live creation")
                modules.pop(module)
                # In real OMNeT++ 6.4 the MD notification precedes some
                # CD/GD notifications. Retire only ACTUALLY live IDs, then
                # accept each later deletion exactly once. Never leave a
                # retired gate connected to a surviving live source.
                pending_gate_deletions.update(
                    key for key in gates if key[0] == module)
                gates = {k: v for k, v in gates.items() if k[0] != module}
                gate_incarnations = {
                    k: v for k, v in gate_incarnations.items() if k[0] != module
                }
                pending_connection_deletions.update(
                    key for key, dest in connections.items()
                    if key[0] == module or dest[0] == module)
                connections = {k: v for k, v in connections.items()
                               if k[0] != module and v[0] != module}
                # The OMNeT++ cEnvir API does not guarantee deletion order
                # between parent and descendants: do not incorrectly demand
                # child-first MD. Their paths are invalid until fully live.
            elif kind == "MR":
                # Some eventlog formats include module reparenting. The
                # canonical source document has no runtime reparenting
                # mapping; ignoring it would leave stale physical paths.
                raise ValueError("kernel module reparenting cannot certify canonical cable paths")
            elif kind == "GC":
                owner = _positive_id(fields.get("m"))
                gate_id = _positive_id(fields.get("g"))
                name = fields.get("n")
                if not name or len(name) > 160:
                    raise ValueError("invalid eventlog gate name")
                key = (owner, gate_id)
                if owner not in modules:
                    raise ValueError("kernel gate created before its parent module")
                if key in gates or key in pending_gate_deletions:
                    # A numerical gate can only be reused after a real GD.
                    # In particular, a late GD after MD must first consume
                    # the corresponding retired identity.
                    raise ValueError("duplicate kernel gate creation without deletion")
                index_text = fields.get("i", "-1")
                if not index_text.lstrip("-").isdigit():
                    raise ValueError("invalid eventlog gate index")
                idx = int(index_text)
                if idx < -1:
                    raise ValueError("invalid eventlog gate index")
                direction_flag = fields.get("o")
                if direction_flag not in {"0", "1", "false", "true"}:
                    # Previously any unrecognized flag was treated as an
                    # *input* gate. A corrupted output gate at the target
                    # could then falsely match a real source-declared cable.
                    raise ValueError("invalid kernel gate output direction flag")
                output = direction_flag in {"1", "true"}
                gates[key] = (name, None if idx == -1 else idx, output)
                gate_incarnations[key] = object()
            elif kind == "GD":
                key = (_positive_id(fields.get("m")), _positive_id(fields.get("g")))
                if key in gates:
                    gates.pop(key)
                    gate_incarnations.pop(key)
                    # A live GD implicitly retires incident connections.
                    # Later native CD for one of them is allowed once only.
                    pending_connection_deletions.update(
                        source for source, dest in connections.items()
                        if source == key or dest == key)
                    connections = {source: dest for source, dest in connections.items()
                                   if source != key and dest != key}
                elif key in pending_gate_deletions:
                    # Legitimate MD -> GD teardown in pinned OMNeT++.
                    pending_gate_deletions.remove(key)
                else:
                    raise ValueError("kernel GateDeleted without live or retired gate")
            elif kind == "CC":
                source_key = (_positive_id(fields.get("sm")),
                              _positive_id(fields.get("sg")))
                dest_key = (_positive_id(fields.get("dm")),
                            _positive_id(fields.get("dg")))
                # An actual OMNeT++ ConnectionCreated refers to two gates
                # that already exist. A phantom CC recorded before GC must
                # not become evidence when a future GC supplies the IDs.
                if source_key not in gates or dest_key not in gates:
                    raise ValueError("kernel connection created before its gates")
                if source_key in connections:
                    # A second live connection from the same output requires
                    # an explicit ConnectionDeleted / GateDeleted first.
                    raise ValueError("duplicate live kernel gate connection")
                if dest_key in connections.values():
                    # cGate::connectTo() rejects a destination that already
                    # has a previous gate. One input cannot have two active
                    # incoming connections in the real OMNeT++ kernel.
                    raise ValueError("destination kernel gate already connected")
                connections[source_key] = dest_key
            elif kind == "CD":
                source_key = (_positive_id(fields.get("sm")),
                              _positive_id(fields.get("sg")))
                if source_key in connections:
                    if source_key in pending_connection_deletions:
                        # Old delayed CD versus new live CC is ambiguous:
                        # never destroy or certify the new connection.
                        raise ValueError("ambiguous late kernel ConnectionDeleted after reconnection")
                    connections.pop(source_key)
                elif source_key in pending_connection_deletions:
                    # Legitimate MD/GD -> CD teardown for a known retired
                    # connection. A second CD must fail below.
                    pending_connection_deletions.remove(source_key)
                else:
                    raise ValueError("kernel ConnectionDeleted without live or retired connection")
            elif kind == "E":
                if message is not None:
                    raise ValueError("kernel BeginSend missing EndSend before next event")
                new_number = _nonnegative_id(fields.get("#"))
                new_time = _time(fields.get("t"))
                # The OMNeT++ eventlog specification requires increasing
                # event numbers and nondecreasing simulation timestamps.
                # A partially reordered/tampered file cannot authorize any
                # claimed physical send or receiver arrival.
                if event_number is not None and new_number <= event_number:
                    raise ValueError("kernel event numbers are not strictly increasing")
                if sim_time is not None and Decimal(new_time) < Decimal(sim_time):
                    raise ValueError("kernel simulation time moved backwards")
                receiver = _positive_id(fields.get("m"))
                if receiver not in modules:
                    # An E from an unknown/deleted module cannot represent
                    # a real dispatched kernel message. Exception: the
                    # first E #0 starts network initialization before MC.
                    if (new_number == 0 and event_number is None
                            and network_root_id is None and not modules):
                        initialization_event_module_id = receiver
                    else:
                        raise ValueError(
                            "kernel event processed by unknown or deleted module")
                msg_text, causal_text = fields.get("msg"), fields.get("ce")
                if (msg_text is not None and msg_text.isascii() and msg_text.isdecimal()
                        and causal_text is not None and causal_text.isascii()
                        and causal_text.isdecimal()):
                    for (hop, expected_module, expected_gate, expected_time,
                         expected_incarnation) in pending_receivers.pop(
                            (int(msg_text), int(causal_text)), []):
                        if (not hop["channelDiscarded"]
                                and receiver == expected_module
                                and Decimal(new_time) == Decimal(expected_time)
                                # E does not identify a receiving gate; the
                                # earlier ES does. A later GD or GD->GC
                                # invalidates the *specific* ES-bound gate.
                                and gate_incarnations.get(
                                    (expected_module, expected_gate)
                                ) is expected_incarnation
                                and inside_device(receiver, hop["targetModuleId"])):
                            hop["receiverModuleArrivalObserved"] = True
                            hop["receiverEventNumber"] = new_number
                            hop["receiverTimeSeconds"] = new_time
                            hop["receiverModuleId"] = receiver
                            hop["receiverGateId"] = expected_gate
                            receiver_module_arrivals += 1
                event_number = new_number
                sim_time = new_time
                message = None
                current_send_candidates = []
                current_send_has_declared_hop = False
            elif kind == "BS":
                # A send must finish with ES before a new BS or event. Never
                # overwrite an unfinished candidate with another message.
                if event_number is None or message is not None:
                    raise ValueError("kernel BeginSend without prior EndSend or event")
                message = fields
                current_send_candidates = []
                current_send_has_declared_hop = False
            elif kind == "SH":
                if message is None:
                    raise ValueError("kernel SendHop without BeginSend")
                if not saw_begin or event_number is None or sim_time is None:
                    raise ValueError("kernel SendHop outside an event")
                try:
                    src = (_positive_id(fields.get("sm")),
                           _positive_id(fields.get("sg")))
                except ValueError:
                    raise ValueError("SendHop has invalid source module or gate")
                dest = connections.get(src)
                if dest is None:
                    continue
                # Snapshot both gate descriptions at send-time: a later
                # dynamic reconnect must not rewrite earlier evidence.
                src_gate = gates.get(src)
                dst_gate = gates.get(dest)
                src_mod = full_module_name(src[0])
                dst_mod = full_module_name(dest[0])
                if not src_gate or not dst_gate or not src_mod or not dst_mod:
                    continue
                source_name, source_idx, output = src_gate
                dest_name, dest_idx, dest_output = dst_gate
                if not output or dest_output:
                    continue
                if source_name.endswith("$o"):
                    source_name = source_name[:-2]
                if dest_name.endswith("$i"):
                    dest_name = dest_name[:-2]
                source_port = expected_ports.get((src_mod, source_name, source_idx))
                dest_port = expected_ports.get((dst_mod, dest_name, dest_idx))
                if not source_port or not dest_port:
                    continue
                relation_id = relation_by_ports.get((source_port, dest_port))
                if not relation_id:
                    continue
                discard = fields.get("d", "0")
                if discard not in {"0", "1", "false", "true"}:
                    raise ValueError("invalid kernel channel discard flag")
                message_id = _nonnegative_id(message.get("id"))
                if not message.get("c") or len(message["c"]) > 160:
                    raise ValueError("untyped kernel message; cannot claim packet identity")
                observed += 1
                current_send_has_declared_hop = True
                if len(candidates) < MAX_VISIBLE_CABLE_HOPS:
                    hop = {
                        "relationId": relation_id,
                        "sourcePortId": source_port, "targetPortId": dest_port,
                        "eventNumber": event_number, "simTimeSeconds": sim_time,
                        "messageId": message_id,
                        "messageClass": message["c"], "messageName": message.get("n", "")[:160],
                        "channelDiscarded": discard in {"1", "true"},
                        "eventlogLine": line_number,
                        "sourceModuleId": src[0], "sourceGateId": src[1],
                        "targetModuleId": dest[0], "targetGateId": dest[1],
                        "receiverModuleArrivalObserved": False,
                    }
                    candidates.append(hop)
                    current_send_candidates.append(hop)
            elif kind == "ES":
                if message is None:
                    raise ValueError("kernel EndSend without BeginSend")
                if current_send_has_declared_hop:
                    # An ES is only an intended delivery. The subsequent
                    # E event must prove the receiver module was dispatched.
                    es_message = _nonnegative_id(fields.get("id"))
                    begin_message = _nonnegative_id(message.get("id"))
                    send_event = _nonnegative_id(fields.get("pe"))
                    if es_message != begin_message or send_event != event_number:
                        raise ValueError("kernel EndSend does not match the physical SendHop")
                    # ES closes the SAME kernel message, not merely a
                    # coincidentally identical numerical id. Without this,
                    # a forged ES could rename/reclassify the BS packet while
                    # leaving a seemingly valid source-cable observation.
                    # c/n/tree/encapsulation identities are invariant across
                    # all BS->ES pairs in the pinned native raw replay.
                    # Do NOT equate BS.pe and ES.pe: OMNeT++ may update pe
                    # to the current send event, as actually observed.
                    for identity_key in ("c", "n", "tid", "eid", "etid"):
                        if message.get(identity_key) != fields.get(identity_key):
                            raise ValueError(
                                "kernel EndSend message identity differs from BeginSend")
                    arrival_module = _positive_id(fields.get("am"))
                    arrival_gate = _positive_id(fields.get("ag"))
                    # A syntactically valid ES.am/ag is not kernel proof of
                    # an actual receiver gate. Both IDs must name a gate
                    # which is live at this ES, including gates in nested
                    # destination modules. This is a gate-existence check,
                    # NOT an assertion that the packet reached a protocol.
                    if (arrival_module, arrival_gate) not in gates:
                        raise ValueError(
                            "kernel EndSend arrives at unknown or deleted receiver gate")
                    arrival_time = _time(fields.get("at"))
                    if sim_time is None or Decimal(arrival_time) < Decimal(sim_time):
                        raise ValueError("kernel EndSend arrives before the physical SendHop")
                    # All entries share the same BS ID and event; a send may
                    # traverse multiple NED gates in the kernel.
                    pending_receivers.setdefault((es_message, send_event), []).extend(
                        (hop, arrival_module, arrival_gate, arrival_time,
                         gate_incarnations[(arrival_module, arrival_gate)])
                        for hop in current_send_candidates
                    )
                message = None
                current_send_candidates = []
                current_send_has_declared_hop = False
    if not saw_begin or not first_nonempty:
        raise ValueError("eventlog is empty or missing SimulationBegin")
    if not saw_end:
        raise ValueError("kernel eventlog has no SimulationEnd; it may be truncated")
    return {
        "schemaVersion": 1, "claim": "ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY",
        "packetDeliveryVerified": False, "icmpSuccessVerified": False,
        "messageClassIsProtocolProof": False,
        "observations": candidates, "matchedHops": observed,
        # Arrival attribution is intentionally bounded to the displayed
        # observations; it must not be mistaken for a full-log count after
        # the display cap. The entire log still receives BS/ES validation.
        "receiverModuleArrivals": receiver_module_arrivals,
        "receiverModuleArrivalsScope": "displayedObservationsOnly",
        "truncatedForDisplay": observed > len(candidates),
        "simulationEndedInLog": saw_end,
        "recordedEventlogLines": line_count,
    }
