"""Browser CRUD matrix for the dedicated, engine-bound protocol inspectors.

Only currently bound inspector editors receive create/edit/delete workflows.
Unbound editors stay covered by the binding-gate contract tests and must remain
hidden until Sim has a registered engine binding for every fact they require.
"""
from __future__ import annotations

from typing import Any

from playwright.sync_api import expect

from tools.typed_v3_ipv4_fixture import (
    _add_interface,
    _add_link,
    _device,
    _new_document,
    port_id,
)


_UI_CHANGE_COMPLETE = (
    "Nätverksändringen validerades av Sim. "
    "Motordata är oförändrade tills ny körning begärs."
)


def protocol_editor_document() -> dict[str, Any]:
    """Return a switch topology for the spanning-tree editor workflow."""
    configurator_parameters = {
        "addDefaultRoutes": False,
        "addDirectRoutes": False,
        "addRemoteRoutes": False,
        "addStaticRoutes": False,
        "addSubnetRoutes": False,
        "dumpAddresses": True,
        "dumpLinks": True,
        "dumpRoutes": True,
        "dumpTopology": True,
    }
    switch = {
        "id": "matrix-switch",
        "kind": "network.device",
        "properties": {"binding": {
            "engine": "inet",
            "nedType": "inet.node.ethernet.EthernetSwitch",
            "nedName": "MatrixSwitch",
            "gateSizes": {"ethg": 2},
            "parameters": {},
        }},
    }
    document = _new_document("browser-protocol-editor-matrix", [
        _device("matrix-server", "host", 1),
        _device("matrix-client", "host", 1),
        switch,
        _device("configurator", "configurator", 0, configurator_parameters),
    ], 1708)
    server_port = _add_interface(document, "matrix-server", 0, "192.0.2.123")
    client_port = _add_interface(document, "matrix-client", 0, "192.0.2.10")
    for index in range(2):
        document["elements"].append({
            "id": port_id("matrix-switch", index),
            "kind": "network.interface",
            "parentId": "matrix-switch",
            "properties": {
                "mediaKind": "network.ethernet",
                "adminState": "up",
                "binding": {"gate": "ethg", "index": index},
            },
        })
    _add_link(document, "matrix-server-link", server_port,
              port_id("matrix-switch", 0))
    _add_link(document, "matrix-client-link", client_port,
              port_id("matrix-switch", 1))
    document["simulation"]["simTimeLimit"] = "40s"
    return document


def direct_protocol_document() -> dict[str, Any]:
    """Return the exact direct-link profile used by active service bindings."""
    document = _new_document("browser-direct-protocol-editor-matrix", [
        _device("matrix-server", "host", 1),
        _device("matrix-client", "host", 1),
        _device("configurator", "configurator", 0),
    ], 1709)
    server_port = _add_interface(document, "matrix-server", 0, "192.0.2.123")
    client_port = _add_interface(document, "matrix-client", 0, "192.0.2.10")
    _add_link(document, "matrix-direct-link", server_port, client_port)
    document["simulation"]["simTimeLimit"] = "40s"
    return document


def _selected_node(page, identity: str) -> None:
    button = page.locator(f'#node-list button[data-item-id="{identity}"]')
    expect(button).to_be_visible(timeout=12000)
    button.click()
    expect(page.locator("#inspector-heading")).to_have_text(identity,
                                                             timeout=12000)


def _panel(page, heading: str):
    panel = page.locator("#inspector fieldset").filter(has_text=heading).first
    expect(panel).to_be_visible(timeout=12000)
    return panel


def _set_fields(panel, values: dict[str, Any]) -> None:
    for label, value in values.items():
        control = panel.get_by_label(label, exact=True)
        try:
            expect(control).to_be_visible(timeout=12000)
        except AssertionError as error:
            heading = panel.evaluate(
                "element => document.querySelector('#inspector-heading')?.textContent || ''")
            text = panel.inner_text()
            raise AssertionError(
                f"Field {label!r} is missing for inspector node {heading!r}. "
                f"Panel text: {text!r}") from error
        if control.evaluate("element => element.tagName") == "SELECT":
            control.select_option(str(value))
        elif control.get_attribute("type") == "checkbox":
            control.set_checked(bool(value))
        else:
            control.fill(str(value))


def _apply(page, panel, button_name: str,
           engine_compilable: bool | None = None) -> dict[str, Any]:
    indicator = page.locator("#save-indicator")
    # The API response can arrive before changeSource() has resumed and
    # re-rendered the inspector. Use the app's completion notification as the
    # UI-side barrier so the next node selection cannot be overwritten by an
    # in-flight validation.
    indicator.evaluate("element => { element.title = '__sim_ui_change_pending__'; }")
    with page.expect_response("**/api/projects/validate", timeout=20000) as result:
        panel.get_by_role("button", name=button_name, exact=True).click()
    response = result.value
    assert response.status == 200, (
        f"{button_name} returned HTTP {response.status}: {response.text()}")
    payload = response.json()
    expect(indicator).to_have_attribute("title", _UI_CHANGE_COMPLETE,
                                       timeout=12000)
    if engine_compilable is not None:
        assert payload["engineCompilable"] is engine_compilable, (
            button_name, payload.get("engineBlocker"))
    return payload["document"]


def _fact(document: dict[str, Any], kind: str) -> dict[str, Any]:
    matches = [fact for fact in document["facts"] if fact["kind"] == kind]
    assert len(matches) == 1, f"Expected one {kind}, found {len(matches)}"
    return matches[0]


def _assert_data(document: dict[str, Any], kind: str,
                 expected: dict[str, Any], owner: str) -> None:
    fact = _fact(document, kind)
    assert fact["ownerId"] == owner, (kind, fact["ownerId"], owner)
    assert fact["data"] == expected, (kind, fact["data"], expected)


def _assert_references(document: dict[str, Any], kind: str,
                       expected: list[dict[str, str]]) -> None:
    actual = _fact(document, kind)["references"]
    assert actual == expected, (kind, actual, expected)


def _save_and_open_matrix(page, origin: str, access_key: str,
                          csrf_token: str,
                          document: dict[str, Any] | None = None) -> None:
    document = document or protocol_editor_document()
    response = page.request.post(
        origin + "/api/projects/save",
        data={"name": document["id"],
              "document": document,
              "viewLayout": {"positions": {}, "zoom": 1}},
        headers={"X-Sim-Access-Key": access_key,
                 "X-Sim-CSRF": csrf_token, "Origin": origin},
    )
    assert response.status == 200, response.text()
    project_id = response.json()["id"]
    page.reload(wait_until="domcontentloaded")
    expect(page.locator("#topology")).to_be_visible(timeout=15000)
    projects = page.locator(".left-panel details").nth(1)
    projects.locator("summary").click()
    select = page.locator("#saved-projects")
    expect(select).to_be_visible(timeout=12000)
    select.select_option(project_id)
    page.locator("#open-project").click()
    expect(page.locator("#count-nodes")).not_to_have_text("0", timeout=15000)
    inventory = page.locator(".left-panel .dropdown-card").filter(
        has_text="Inventering")
    if not inventory.evaluate("element => element.open"):
        inventory.locator(":scope > summary").click()
    inspector = page.locator(".right-panel .dropdown-card").filter(
        has_text="Inspektör / egenskaper")
    if not inspector.evaluate("element => element.open"):
        inspector.locator(":scope > summary").click()


def _exercise_pair(page, *, title: str, server_kind: str, client_kind: str,
                   server_create_button: str, server_update_button: str,
                   client_create_button: str, client_update_button: str,
                   delete_button: str, server_create: dict[str, Any],
                   server_update: dict[str, Any], client_create: dict[str, Any],
                   client_update: dict[str, Any], server_expected: dict[str, Any],
                   server_updated: dict[str, Any], client_expected: dict[str, Any],
                   client_updated: dict[str, Any]) -> None:
    _selected_node(page, "matrix-server")
    panel = _panel(page, title)
    _set_fields(panel, server_create)
    document = _apply(page, panel, server_create_button, engine_compilable=False)
    _assert_data(document, server_kind, server_expected, "matrix-server")
    _assert_references(document, server_kind, [
        {"role": "interface", "targetId": "if-matrix-server-eth0"}])
    expect(page.locator("#inspector").get_by_role(
        "button", name=server_update_button, exact=True)).to_be_visible(timeout=12000)

    panel = _panel(page, title)
    _set_fields(panel, server_update)
    document = _apply(page, panel, server_update_button, engine_compilable=False)
    _assert_data(document, server_kind, server_updated, "matrix-server")
    _assert_references(document, server_kind, [
        {"role": "interface", "targetId": "if-matrix-server-eth0"}])

    _selected_node(page, "matrix-client")
    panel = _panel(page, title)
    _set_fields(panel, client_create)
    document = _apply(page, panel, client_create_button, engine_compilable=True)
    _assert_data(document, client_kind, client_expected, "matrix-client")
    _assert_references(document, client_kind, [
        {"role": "interface", "targetId": "if-matrix-client-eth0"},
        {"role": "destination", "targetId": "matrix-server"}])
    expect(page.locator("#inspector").get_by_role(
        "button", name=client_update_button, exact=True)).to_be_visible(timeout=12000)

    panel = _panel(page, title)
    _set_fields(panel, client_update)
    document = _apply(page, panel, client_update_button, engine_compilable=True)
    _assert_data(document, client_kind, client_updated, "matrix-client")
    _assert_references(document, client_kind, [
        {"role": "interface", "targetId": "if-matrix-client-eth0"},
        {"role": "destination", "targetId": "matrix-server"}])

    panel = _panel(page, title)
    document = _apply(page, panel, delete_button, engine_compilable=False)
    assert not any(fact["kind"] == client_kind for fact in document["facts"])
    expect(page.locator("#inspector").get_by_role(
        "button", name=client_create_button, exact=True)).to_be_visible(timeout=12000)

    _selected_node(page, "matrix-server")
    panel = _panel(page, title)
    document = _apply(page, panel, delete_button, engine_compilable=True)
    assert not any(fact["kind"] == server_kind for fact in document["facts"])
    expect(page.locator("#inspector").get_by_role(
        "button", name=server_create_button, exact=True)).to_be_visible(timeout=12000)


def exercise_active_protocol_editors(page, origin: str, access_key: str,
                                     csrf_token: str) -> dict[str, Any]:
    """Exercise every currently bound dedicated editor through real API saves."""
    _save_and_open_matrix(page, origin, access_key, csrf_token)

    _selected_node(page, "matrix-switch")
    panel = _panel(page, "Spanning Tree")
    protocol = panel.locator('select[aria-label="Spanning Tree-protokoll"]')
    protocol.select_option("rstp")
    document = _apply(page, panel, "Aktivera på vald switch")
    _assert_data(document, "network.layer2.stp.instance", {"protocol": "rstp"},
                 "matrix-switch")
    expect(page.locator("#inspector").get_by_role(
        "button", name="Ändra på vald switch", exact=True)).to_be_visible(timeout=12000)
    assert any(element.get("properties", {}).get("binding", {}).get("nedType") ==
               "inet.linklayer.configurator.common.L2NetworkConfigurator"
               for element in document["elements"])
    assert any(setting["path"] == "llc.typename" and
               setting["value"] == "Ieee8022Llc"
               for setting in document["inetOverrides"]["settings"])

    panel = _panel(page, "Spanning Tree")
    panel.locator('select[aria-label="Spanning Tree-protokoll"]').select_option("rstp")
    document = _apply(page, panel, "Ändra på vald switch")
    _assert_data(document, "network.layer2.stp.instance", {"protocol": "rstp"},
                 "matrix-switch")
    expect(page.locator("#inspector").get_by_role(
        "button", name="Ta bort på vald switch", exact=True)).to_be_visible(timeout=12000)
    panel = _panel(page, "Spanning Tree")
    document = _apply(page, panel, "Ta bort på vald switch")
    assert not any(fact["kind"] == "network.layer2.stp.instance"
                   for fact in document["facts"])
    expect(page.locator("#inspector").get_by_role(
        "button", name="Aktivera på vald switch", exact=True)).to_be_visible(timeout=12000)
    assert any(setting["path"] == "llc.typename" and
               setting["value"] == "Ieee8022Llc"
               for setting in document["inetOverrides"]["settings"]), (
        "Removing an STP fact must preserve shared switch support configuration")

    _selected_node(page, "matrix-server")
    inspector_text = page.locator("#inspector").inner_text()
    for gated_title in (
        "STUN · Binding · UDP", "HTTP · GET · TCP",
        "Telnet · NVT · TCP", "LDAPv3 · anonym bindning · TCP",
        "FTP · EPSV · TCP", "CoAP · GET · UDP", "Modbus TCP · FC03",
        "MQTT 3.1.1 · TCP", "SMTP · TCP", "SIP · OPTIONS · UDP",
        "RTP · PCMU · 20 ms · UDP", "mDNS · 224.0.0.251 · UDP 5353",
        "LLMNR · 224.0.0.252 · UDP 5355", "SSDP · 239.255.255.250 · UDP 1900",
        "BFD · UDP 3784",
    ):
        assert gated_title not in inspector_text, (
            f"Unbound protocol editor was rendered: {gated_title}")

    _selected_node(page, "matrix-switch")
    inspector_text = page.locator("#inspector").inner_text()
    assert "MRP · redundant Ethernet-ring" in inspector_text
    assert "gPTP · IEEE 802.1AS" not in inspector_text

    # Exercise the actual three-switch ring, including creation of the shared
    # L2 configurator and the explicit manager/clients, through the public UI.
    from tools.typed_v3_mrp_fixture import mrp_document
    ring = mrp_document(broken=False)
    ring["facts"] = [f for f in ring["facts"] if f["kind"] != "network.layer2.mrp"]
    ring["elements"] = [e for e in ring["elements"] if e["id"] != "l2-config"]
    ring["inetOverrides"]["settings"] = [
        setting for setting in ring["inetOverrides"]["settings"]
        if setting["path"] != "llc.typename"
    ]
    _save_and_open_matrix(page, origin, access_key, csrf_token, ring)
    _selected_node(page, "switch-a")
    panel = _panel(page, "MRP · redundant Ethernet-ring")
    panel.get_by_label("Domän", exact=True).fill("42")
    panel.get_by_label("Återställningsprofil", exact=True).select_option("200")
    document = _apply(page, panel, "Spara MRP-ring", engine_compilable=True)
    mrp = [f for f in document["facts"] if f["kind"] == "network.layer2.mrp"]
    assert {f["ownerId"] for f in mrp} == {"switch-a", "switch-b", "switch-c"}
    assert all(f["data"] == {"manager": f["ownerId"] == "switch-a",
                           "domain": 42, "recoveryMs": 200} for f in mrp)
    assert any(e.get("properties", {}).get("binding", {}).get("nedName") ==
               "l2NetworkConfigurator" for e in document["elements"])
    panel = _panel(page, "MRP · redundant Ethernet-ring")
    document = _apply(page, panel, "Ta bort hela MRP-ringen", engine_compilable=True)
    assert not any(f["kind"] == "network.layer2.mrp" for f in document["facts"])

    # AODV is an ordinary typed host application alongside PingApp.
    from tools.typed_v3_wireless_fixture import typed_adhoc_ping_document
    _save_and_open_matrix(page, origin, access_key, csrf_token, typed_adhoc_ping_document())
    _selected_node(page, "host-a")
    panel = _panel(page, "AODV · trådlös routing")
    panel.get_by_label("Nya sökförsök", exact=True).fill("3")
    document = _apply(page, panel, "Aktivera AODV", engine_compilable=True)
    _assert_data(document, "network.routing.aodv", {
        "hello": False, "destinationOnly": False, "retries": 3, "lifetimeSeconds": 3,
    }, "host-a")
    panel = _panel(page, "AODV · trådlös routing")
    document = _apply(page, panel, "Stäng av AODV", engine_compilable=True)
    assert not any(f["kind"] == "network.routing.aodv" for f in document["facts"])

    # Switching native MANET router types preserves the explicit WLAN and IP.
    panel = _panel(page, "GPSR · geografisk routing")
    panel.get_by_label("Planarisering", exact=True).select_option("RNG")
    document = _apply(page, panel, "Aktivera GPSR", engine_compilable=True)
    _assert_data(document, "network.routing.gpsr", {
        "planarization": "RNG", "beaconSeconds": 1, "validitySeconds": 5,
    }, "host-a")
    assert next(e for e in document["elements"] if e["id"] == "host-a")["properties"]["binding"]["nedType"] == "inet.node.gpsr.GpsrRouter"
    panel = _panel(page, "DSDV · proaktiv routing")
    document = _apply(page, panel, "Aktivera DSDV", engine_compilable=True)
    _assert_data(document, "network.routing.dsdv", {
        "helloSeconds": 2, "lifetimeSeconds": 8,
    }, "host-a")
    assert not any(f["kind"] == "network.routing.gpsr" for f in document["facts"])
    panel = _panel(page, "AODV · trådlös routing")
    document = _apply(page, panel, "Aktivera AODV", engine_compilable=True)
    assert not any(f["kind"] == "network.routing.dsdv" for f in document["facts"])
    panel = _panel(page, "AODV · trådlös routing")
    _apply(page, panel, "Stäng av AODV", engine_compilable=True)

    _save_and_open_matrix(page, origin, access_key, csrf_token,
                          direct_protocol_document())
    _selected_node(page, "matrix-client")
    panel = _panel(page, "SCTP över IPv4")
    _set_fields(panel, {
        "Ekoserver": "matrix-server", "Port": 6000, "Strömmar": 5,
        "Antal meddelanden": 4, "Byte per meddelande": 256, "Starttid": "2s",
    })
    panel.get_by_label("Ordnad leverans per ström").set_checked(False)
    panel.get_by_label("Servern ekoar meddelanden").set_checked(True)
    document = _apply(page, panel, "Skapa SCTP-anslutning", engine_compilable=True)
    _assert_data(document, "network.service.sctp-echo", {"listenPort": 6000, "streams": 5,
                 "echo": True},
                 "matrix-server")
    _assert_data(document, "network.traffic.sctp-association", {
        "destinationAddress": "192.0.2.123", "destinationPort": 6000, "streams": 5,
        "messageCount": 4, "messageBytes": 256, "ordered": False, "startTime": "2s",
    }, "matrix-client")
    _assert_references(document, "network.traffic.sctp-association", [
        {"role": "destination", "targetId": "matrix-server"}])
    panel = _panel(page, "SCTP över IPv4")
    _set_fields(panel, {
        "Ekoserver": "matrix-server", "Port": 6001, "Strömmar": 6,
        "Antal meddelanden": 5, "Byte per meddelande": 300, "Starttid": "3s",
    })
    panel.get_by_label("Ordnad leverans per ström").set_checked(True)
    panel.get_by_label("Servern ekoar meddelanden").set_checked(False)
    document = _apply(page, panel, "Uppdatera SCTP", engine_compilable=True)
    _assert_data(document, "network.service.sctp-echo", {"listenPort": 6001, "streams": 6,
                 "echo": False},
                 "matrix-server")
    _assert_data(document, "network.traffic.sctp-association", {
        "destinationAddress": "192.0.2.123", "destinationPort": 6001, "streams": 6,
        "messageCount": 5, "messageBytes": 300, "ordered": True, "startTime": "3s",
    }, "matrix-client")
    panel = _panel(page, "SCTP över IPv4")
    document = _apply(page, panel, "Ta bort SCTP-anslutning", engine_compilable=True)
    assert not any(fact["kind"] in {
        "network.service.sctp-echo", "network.traffic.sctp-association"
    } for fact in document["facts"])

    _exercise_pair(
        page, title="NTPv4", server_kind="network.service.ntp-server",
        client_kind="network.traffic.ntp-query", server_create_button="Skapa tidsserver",
        server_update_button="Uppdatera tidsserver", client_create_button="Skapa NTP-klient",
        client_update_button="Uppdatera NTP-klient", delete_button="Ta bort NTP",
        server_create={"Nätverksport": "if-matrix-server-eth0", "Serverns tidsavvikelse (ms)": "125",
                       "Svara på NTP-förfrågningar": True},
        server_update={"Nätverksport": "if-matrix-server-eth0", "Serverns tidsavvikelse (ms)": "-250",
                       "Svara på NTP-förfrågningar": False},
        client_create={"Nätverksport": "if-matrix-client-eth0", "Tidsserver": "matrix-server", "Antal mätningar med 16 s mellanrum": "2", "Första mätning": "2s"},
        client_update={"Nätverksport": "if-matrix-client-eth0", "Tidsserver": "matrix-server", "Antal mätningar med 16 s mellanrum": "3", "Första mätning": "3s"},
        server_expected={"offsetMs": 125, "respond": True}, server_updated={"offsetMs": -250, "respond": False},
        client_expected={"samples": 2, "startTime": "2s"},
        client_updated={"samples": 3, "startTime": "3s"},
    )
    _exercise_pair(
        page, title="SNMPv2c", server_kind="network.service.snmp-agent",
        client_kind="network.traffic.snmp-get", server_create_button="Skapa SNMP-agent",
        server_update_button="Uppdatera agent", client_create_button="Skapa SNMP-klient",
        client_update_button="Uppdatera SNMP-klient", delete_button="Ta bort SNMP",
        server_create={"Nätverksport": "if-matrix-server-eth0", "Agentens systemnamn": "matrix-before"},
        server_update={"Nätverksport": "if-matrix-server-eth0", "Agentens systemnamn": "matrix-after"},
        client_create={"Nätverksport": "if-matrix-client-eth0", "SNMP-agent": "matrix-server",
                       "OID för GET": "1.3.6.1.2.1.1.5.0", "Intervall (sekunder)": "2",
                       "Antal frågor": "2", "Första mätning": "2s"},
        client_update={"Nätverksport": "if-matrix-client-eth0", "SNMP-agent": "matrix-server",
                       "OID för GET": "1.3.6.1.2.1.1.99.0", "Intervall (sekunder)": "3",
                       "Antal frågor": "3", "Första mätning": "3s"},
        server_expected={"systemName": "matrix-before"},
        server_updated={"systemName": "matrix-after"},
        client_expected={"objectId": "1.3.6.1.2.1.1.5.0", "samples": 2,
                         "intervalSeconds": 2, "startTime": "2s"},
        client_updated={"objectId": "1.3.6.1.2.1.1.99.0", "samples": 3,
                        "intervalSeconds": 3, "startTime": "3s"},
    )
    _exercise_pair(
        page, title="Syslog · UDP 514", server_kind="network.service.syslog-collector",
        client_kind="network.traffic.syslog-send", server_create_button="Skapa loggsamlare",
        server_update_button="Uppdatera samlare", client_create_button="Skapa Syslog-sändare",
        client_update_button="Uppdatera sändare", delete_button="Ta bort Syslog",
        server_create={"Nätverksport": "if-matrix-server-eth0", "Ta emot nivå 0 till och med": "5"},
        server_update={"Nätverksport": "if-matrix-server-eth0", "Ta emot nivå 0 till och med": "4"},
        client_create={"Nätverksport": "if-matrix-client-eth0", "Loggsamlare": "matrix-server", "Facility (16–23 är local0–local7)": "16",
                       "Allvarlighetsgrad": "5", "Meddelande (ASCII)": "Matrix log",
                       "Antal meddelanden, ett per sekund": "2", "Första sändning": "2s"},
        client_update={"Nätverksport": "if-matrix-client-eth0", "Loggsamlare": "matrix-server", "Facility (16–23 är local0–local7)": "17",
                       "Allvarlighetsgrad": "4", "Meddelande (ASCII)": "Matrix edit",
                       "Antal meddelanden, ett per sekund": "3", "Första sändning": "3s"},
        server_expected={"maxSeverity": 5}, server_updated={"maxSeverity": 4},
        client_expected={"facility": 16, "severity": 5, "messageText": "Matrix log",
                         "messageCount": 2, "startTime": "2s"},
        client_updated={"facility": 17, "severity": 4, "messageText": "Matrix edit",
                        "messageCount": 3, "startTime": "3s"},
    )
    _exercise_pair(
        page, title="TFTP · UDP 69", server_kind="network.service.tftp-server",
        client_kind="network.traffic.tftp-read", server_create_button="Skapa TFTP-server",
        server_update_button="Uppdatera TFTP-server", client_create_button="Hämta med TFTP",
        client_update_button="Uppdatera hämtning", delete_button="Ta bort TFTP",
        server_create={"Nätverksport": "if-matrix-server-eth0", "Filnamn": "router.cfg", "Simulerat filinnehåll (ASCII, max 8192 byte)": "hostname router"},
        server_update={"Nätverksport": "if-matrix-server-eth0", "Filnamn": "switch.cfg", "Simulerat filinnehåll (ASCII, max 8192 byte)": "hostname switch"},
        client_create={"Nätverksport": "if-matrix-client-eth0", "TFTP-server": "matrix-server", "Filnamn": "switch.cfg", "Starttid": "2s"},
        client_update={"Nätverksport": "if-matrix-client-eth0", "TFTP-server": "matrix-server", "Filnamn": "switch.cfg", "Starttid": "3s"},
        server_expected={"fileName": "router.cfg", "fileText": "hostname router"},
        server_updated={"fileName": "switch.cfg", "fileText": "hostname switch"},
        client_expected={"fileName": "switch.cfg", "startTime": "2s"},
        client_updated={"fileName": "switch.cfg", "startTime": "3s"},
    )

    return {
        "activeEditors": ["Spanning Tree", "SCTP", "NTP", "SNMP", "Syslog", "TFTP"],
        "activeEditorCreateEditDelete": "PASS",
        "unboundEditorsRemainHidden": "PASS",
    }
