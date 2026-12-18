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


def verify_dhcpv6_information(root: Path, manifest, document):
    client, = (f for f in document["facts"] if f["kind"] == "network.service.dhcpv6-information-client")
    server, = (f for f in document["facts"] if f["kind"] == "network.service.dhcpv6-information-server")
    port, = (r["targetId"] for r in client["references"] if r["role"] == "interface")
    item, = (c for c in manifest["pcapCaptures"] if c["sourcePortId"] == port)
    name = item["relativePath"]
    raw = read_bounded_regular_bytes(root / name, MAX_CAPTURE_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != manifest["rawFilesSha256"].get(name):
        raise ValueError("DHCPv6 capture hash mismatch")
    inspect_ethernet_pcap(raw, require_pinned_inet47_original_fcs=True)
    endian, _, _ = _MAGIC[raw[:4]]
    pos, index = 24, 0
    requests, replies = [], []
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
        if src == 546 and body[0] == 11 and source.is_link_local and str(dest) == "ff02::1:2":
            requests.append((row, opts))
        elif src == 547 and body[0] == 7 and source.is_link_local and dest.is_link_local:
            replies.append((row, opts))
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
