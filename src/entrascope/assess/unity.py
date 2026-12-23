"""The Unity Deploy inventory, which decides what is managed.

A unique name, an owner and an attribute can all be set by whoever creates an
application, so none of them proves anything. The inventory is the record of
what Unity Deploy actually made.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from entrascope.discovery import text
from entrascope.models import ConfigError


def read_inventory(
    path: Path, mapping: Mapping[str, str], tenant_id: str
) -> tuple[dict[str, str], ...]:
    """Read an export, and keep the entries that belong to this tenant.

    Every entry has to carry an application identifier. One that names an
    application only by its unique name would let anybody claim to be it.
    """
    try:
        parsed: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ConfigError(f"Could not read the inventory at {path}: {error}") from error
    listed = parsed.get(mapping["list_key"]) if isinstance(parsed, Mapping) else parsed
    if not isinstance(listed, list) or not all(
        isinstance(item, Mapping) for item in listed
    ):
        raise ConfigError(
            f"{path} is not an inventory. It should be a list of applications, or "
            f"an object holding one under {mapping['list_key']}."
        )
    entries = [
        {
            name: text(item.get(mapping[name]))
            for name in ("app_id", "unique_name", "tenant_id", "company_app_id")
        }
        for item in listed
    ]
    nameless = sum(1 for entry in entries if not entry["app_id"])
    if nameless:
        raise ConfigError(
            f"{nameless} of {len(entries)} entries in {path} have no "
            f"{mapping['app_id']}. A unique name alone proves nothing, so the "
            "inventory has to carry the application identifier."
        )
    return tuple(
        entry
        for entry in entries
        if not entry["tenant_id"] or entry["tenant_id"].lower() == tenant_id.lower()
    )
