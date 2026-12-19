"""Protocol-neutral ownership checks for INET host application vectors."""
from __future__ import annotations

from .domain import DocumentError
from .engine_ir import EngineIR


def assert_no_raw_application_ownership(
    owner: str, plan: EngineIR, *, required_ned_type: str, binding_label: str,
) -> None:
    """Require a host-app fact to be the sole source of its app-vector config."""
    node = next((candidate for candidate in plan.nodes
                 if candidate.identity == owner), None)
    if node is None or node.ned_type != required_ned_type:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            binding_label + " requires explicit INET StandardHost endpoints",
        )
    if "numApps" in node.parameters or any(
        key.startswith("app[") for key in node.parameters
    ):
        raise DocumentError(
            "DUPLICATE_SEMANTIC_AUTHORITY",
            binding_label + " cannot override raw NED application parameters",
        )
    for setting in plan.settings:
        name = setting.path.casefold()
        is_app = name == "numapps" or name.startswith("app[")
        if is_app and (setting.scope != "module" or setting.module_id == owner):
            raise DocumentError(
                "DUPLICATE_SEMANTIC_AUTHORITY",
                binding_label + " conflicts with raw/typed INI app ownership",
            )


def ipv4_endpoints(document, kinds, label):
    ports = {e["id"]: e["parentId"] for e in document["elements"]
             if e["kind"] == "network.interface" and e["properties"].get("adminState") == "up"}
    addresses = {}
    endpoints = {}
    for fact in document["facts"]:
        owner = fact["ownerId"]
        kind = f'{fact["kind"]}@{fact["kindVersion"]}'
        if kind == "network.ipv4.address@1" and owner in ports:
            addresses.setdefault(ports[owner], []).append(fact["data"]["address"])
        if kind in kinds:
            if owner in endpoints:
                raise DocumentError("INVALID_" + label + "_PROFILE", f"Only one {label} role per host is supported")
            endpoints[owner] = (kind, fact)

    for owner in endpoints:
        if len(addresses.get(owner, [])) != 1:
            raise DocumentError("INVALID_" + label + "_PROFILE", f"Each {label} endpoint needs one active IPv4 address")
    return endpoints, {host: addresses[host][0] for host in endpoints}
