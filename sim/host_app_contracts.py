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
