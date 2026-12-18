"""Replay bounded DHCPv6 information exchange from original Ethernet captures."""
import hashlib
import ipaddress
import struct
from pathlib import Path

from .evidence_io import read_bounded_regular_bytes
from .pcap import _MAGIC, MAX_CAPTURE_BYTES, inspect_ethernet_pcap


def _options(data):
    options = {}
    pos = 4
    while pos < len(data):
        if len(data) - pos < 4:
            raise ValueError("truncated DHCPv6 option")
        code, size = struct.unpack_from("!HH", data, pos)
        pos += 4
        if code in options or size > len(data) - pos:
            raise ValueError("invalid DHCPv6 option")
        options[code] = data[pos:pos + size]
        pos += size
    return options


def _messages(root, manifest, port):
    if manifest.get("pcapCaptureRequested") is not True:
        raise ValueError("DHCPv6 capture was not requested")
    item, = (c for c in manifest["pcapCaptures"] if c["sourcePortId"] == port)
    name = item["relativePath"]
    raw = read_bounded_regular_bytes(root / name, MAX_CAPTURE_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != manifest["rawFilesSha256"].get(name):
        raise ValueError("DHCPv6 capture hash mismatch")
    inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    endian, _, _ = _MAGIC[raw[:4]]
    pos, index = 24, 0
    messages = []
    while pos < len(raw):
        _, _, size, original = struct.unpack_from(endian + "IIII", raw, pos)
        pos += 16
        frame = raw[pos:pos + size - 4]
        pos += size
        index += 1
        if size != original or len(frame) < 62 or frame[12:14] != b"\x86\xdd" or frame[20] != 17:
            continue
        length = int.from_bytes(frame[18:20], "big")
        if length < 12 or len(frame) < 54 + length:
            raise ValueError("invalid IPv6 UDP length")
        src, dst, udp_len, _ = struct.unpack_from("!HHHH", frame, 54)
        if (src, dst) not in ((546, 547), (547, 546)):
            continue
        if udp_len != length:
            raise ValueError("invalid DHCPv6 UDP length")
        body = frame[62:54 + length]
        if len(body) < 4:
            raise ValueError("truncated DHCPv6 message")
        source = ipaddress.IPv6Address(frame[22:38])
        dest = ipaddress.IPv6Address(frame[38:54])
        row = {"index": index, "source": str(source), "destination": str(dest),
               "transaction": body[1:4].hex(), "type": body[0],
               "sourceMac": frame[6:12].hex(":"), "destinationMac": frame[:6].hex(":")}
        opts = _options(body)
        messages.append((row, opts, src, dst))
    return digest, messages, raw


def verify_dhcpv6_information(root: Path, manifest, document):
    client, = (f for f in document["facts"] if f["kind"] == "network.service.dhcpv6-information-client")
    server, = (f for f in document["facts"] if f["kind"] == "network.service.dhcpv6-information-server")
    port, = (r["targetId"] for r in client["references"] if r["role"] == "interface")
    digest, messages, _ = _messages(root, manifest, port)
    requests = [(row, opts) for row, opts, src, dst in messages
                if src == 546 and row["type"] == 11
                and ipaddress.IPv6Address(row["source"]).is_link_local and row["destination"] == "ff02::1:2"]
    replies = [(row, opts) for row, opts, src, dst in messages
               if src == 547 and row["type"] == 7
               and ipaddress.IPv6Address(row["source"]).is_link_local
               and ipaddress.IPv6Address(row["destination"]).is_link_local]
    want_dns = client["data"]["requestDns"]
    dns = ipaddress.IPv6Address(server["data"]["dnsAddress"]).packed
    for req, opts in requests:
        if not opts.get(1) or opts.get(6) != (b"\x00\x17" if want_dns else b"\x00\x18"):
            continue
        for rep, response in replies:
            if (rep["index"] <= req["index"] or rep["transaction"] != req["transaction"]
                    or rep["destination"] != req["source"] or rep["destinationMac"] != req["sourceMac"]
                    or response.get(1) != opts[1] or not response.get(2)
                    or (response.get(23) != dns if want_dns else 23 in response)):
                continue
            return {"request": req, "reply": rep, "dnsAddress": str(ipaddress.IPv6Address(dns)) if want_dns else None,
                    "captureSha256": digest}
    raise ValueError("no matching native DHCPv6 information request/reply")


def _ia_na(value):
    if len(value) < 12:
        raise ValueError("truncated IA_NA")
    iaid, t1, t2 = struct.unpack_from("!III", value)
    nested = _options(b"\0\0\0\0" + value[12:])
    if not nested:
        return iaid, t1, t2, None, 0, 0
    if set(nested) != {5} or len(nested[5]) != 24:
        raise ValueError("invalid IAADDR")
    address = str(ipaddress.IPv6Address(nested[5][:16]))
    preferred, valid = struct.unpack_from("!II", nested[5], 16)
    return iaid, t1, t2, address, preferred, valid


def verify_dhcpv6_na(root: Path, manifest, document):
    from .pcap_ndp import inspect_ndp_capture
    server, = (f for f in document["facts"] if f["kind"] == "network.service.dhcpv6-na-server")
    client, = (f for f in document["facts"] if f["kind"] == "network.service.dhcpv6-na-client")
    port, = (r["targetId"] for r in client["references"] if r["role"] == "interface")
    digest, messages, raw = _messages(root, manifest, port)
    data = server["data"]
    address = str(ipaddress.IPv6Address(data["address"]))
    iaid = client["data"]["iaid"]
    def client_message(row, src, typ):
        return (src == 546 and row["type"] == typ and row["destination"] == "ff02::1:2"
                and ipaddress.IPv6Address(row["source"]).is_link_local)
    def server_message(row, src, typ):
        return (src == 547 and row["type"] == typ and
                ipaddress.IPv6Address(row["source"]).is_link_local and
                ipaddress.IPv6Address(row["destination"]).is_link_local)
    def duid(mac):
        return b"\x00\x03\x00\x01" + bytes.fromhex(mac.replace(":", ""))
    def lease_option(opts):
        return _ia_na(opts.get(3, b""))
    solicit = [(r, o) for r, o, src, _ in messages if client_message(r, src, 1)
               and o.get(1) == duid(r["sourceMac"]) and 2 not in o
               and lease_option(o) == (iaid, 0, 0, None, 0, 0)]
    if not solicit:
        raise ValueError("no valid native IA_NA Solicit")
    if not data["respond"]:
        if any(r["type"] in (2, 3, 7) for r, _, _, _ in messages):
            raise ValueError("unexpected DHCPv6 response in no-offer control")
        dad = [e for e in inspect_ndp_capture(raw) if e["type"] == 135
               and e["source"] == "::" and e["target"] == address]
        if dad:
            raise ValueError("unexpected DAD in no-offer control")
        return {"solicit": solicit[0][0], "noOffer": True, "captureSha256": digest}
    expected = (iaid, data["t1"], data["t2"], address,
                data["preferredLifetime"], data["validLifetime"])
    dads = [e for e in inspect_ndp_capture(raw) if e["type"] == 135 and e["source"] == "::"
            and e["target"] == address and e["sourceLinkLayerOption"] is None]
    for sol, so in solicit:
        for adv, ao, src, _ in messages:
            if (not server_message(adv, src, 2) or adv["index"] <= sol["index"]
                    or adv["transaction"] != sol["transaction"] or adv["destination"] != sol["source"]
                    or adv["destinationMac"] != sol["sourceMac"] or ao.get(1) != so[1]
                    or ao.get(2) != duid(adv["sourceMac"]) or lease_option(ao) != expected):
                continue
            for req, ro, src, _ in messages:
                if (not client_message(req, src, 3) or req["index"] <= adv["index"]
                        or req["source"] != sol["source"] or req["sourceMac"] != sol["sourceMac"]
                        or ro.get(1) != so[1] or ro.get(2) != ao[2]
                        or lease_option(ro) != (iaid, 0, 0, address, 0, 0)):
                    continue
                for rep, po, src, _ in messages:
                    if (not server_message(rep, src, 7) or rep["index"] <= req["index"]
                            or rep["transaction"] != req["transaction"] or rep["source"] != adv["source"]
                            or rep["sourceMac"] != adv["sourceMac"] or rep["destination"] != sol["source"]
                            or rep["destinationMac"] != sol["sourceMac"] or po.get(1) != so[1]
                            or po.get(2) != ao[2] or lease_option(po) != expected):
                        continue
                    for dad in dads:
                        if dad["index"] > rep["index"] and dad["sourceMac"] == sol["sourceMac"]:
                            return {"solicit": sol, "advertise": adv, "request": req, "reply": rep,
                                    "dad": dad, "address": address, "captureSha256": digest}
    raise ValueError("no ordered, matching native IA_NA SARR and DAD")
