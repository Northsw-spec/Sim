"""One direct Ethernet link for native DHCPv6 information exchange."""
from tools.typed_v3_ipv4_fixture import _device, _new_document, _add_link, port_id


def dhcpv6_document(*, request_dns=True):
    doc = _new_document("dhcpv6-information" if request_dns else "dhcpv6-no-dns",
                        [_device("server", "host", 1), _device("client", "host", 1)], 1701)
    for host in ("server", "client"):
        port = port_id(host, 0)
        doc["elements"].append({"id": port, "kind": "network.interface", "parentId": host,
                                "properties": {"mediaKind": "network.ethernet", "adminState": "up",
                                               "binding": {"gate": "ethg", "index": 0}}})
        doc["facts"].append({"id": "linklocal-" + host, "kind": "network.ipv6.link-local",
                             "kindVersion": 1, "ownerId": port, "references": [], "data": {}})
    _add_link(doc, "link-dhcpv6", port_id("server", 0), port_id("client", 0))
    doc["facts"].extend([
        {"id": "server-info", "kind": "network.service.dhcpv6-information-server", "kindVersion": 1,
         "ownerId": "server", "references": [{"role": "interface", "targetId": port_id("server", 0)}],
         "data": {"dnsAddress": "2001:db8::53"}},
        {"id": "client-info", "kind": "network.service.dhcpv6-information-client", "kindVersion": 1,
         "ownerId": "client", "references": [{"role": "interface", "targetId": port_id("client", 0)}],
         "data": {"requestDns": request_dns, "startTime": "4s"}},
    ])
    return doc


def dhcpv6_na_document(*, respond=True):
    doc = dhcpv6_document()
    doc["id"] = "dhcpv6-ia-na" if respond else "dhcpv6-ia-na-no-offer"
    server, client = doc["facts"][-2:]
    server.update(id="server-na", kind="network.service.dhcpv6-na-server",
                  data={"address": "2001:db8::100", "respond": respond, "t1": 30, "t2": 45,
                        "preferredLifetime": 60, "validLifetime": 90})
    client.update(id="client-na", kind="network.service.dhcpv6-na-client",
                  data={"iaid": 7, "startTime": "4s"})
    return doc


def dhcpv6_lease_document(*, answer_renew=True, answer_rebind=True):
    doc = dhcpv6_na_document()
    doc["id"] = "dhcpv6-lease-" + ("renew" if answer_renew else "rebind" if answer_rebind else "expire")
    doc["simulation"]["simTimeLimit"] = "18.5s"
    server, client = doc["facts"][-2:]
    server["kindVersion"] = client["kindVersion"] = 2
    server["data"].update(t1=8, t2=11, preferredLifetime=13, validLifetime=14,
                          answerRenew=answer_renew, answerRebind=answer_rebind)
    return doc
