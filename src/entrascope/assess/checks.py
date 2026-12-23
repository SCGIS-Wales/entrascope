"""The check engine.

A check is a query in ``config/assess/checks.yaml``. This runs each one, and is
strict about the difference between a check that found nothing and a check that
could not look.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import Any

from entrascope.assess.store import Evidence, Row, select
from entrascope.config import AssessConfig, CheckSpec
from entrascope.models import SourceStatus

#: The name checks use for the inventory, which is supplied and not collected.
INVENTORY_SOURCE = "unity_inventory"


def parameters(assess: AssessConfig) -> dict[str, Any]:
    """Return every number in thresholds.yaml, under its own name."""
    return {
        name: value
        for name, value in assess.thresholds.model_dump().items()
        if isinstance(value, int | float)
    }


def missing_for(spec: CheckSpec, evidence: Evidence) -> str:
    """Say why a check cannot be made at all, or return nothing.

    A source that is partial and names no gaps was cut short, and there is no
    telling what it left out.
    """
    for source in spec.needs:
        if source == INVENTORY_SOURCE:
            if evidence.inventory is None:
                return "No Unity Deploy inventory was supplied."
            continue
        status = evidence.statuses.get(source)
        if status is None:
            return f"{source} was not collected."
        if status.state == "collected" or (status.state == "partial" and status.gaps):
            continue
        return f"{source} is {status.state}. {status.detail}".strip()
    return ""


def gaps_for(spec: CheckSpec, statuses: Mapping[str, SourceStatus]) -> dict[str, str]:
    """Return the objects a check could not see, and which source missed them."""
    return {
        identifier: source
        for source in spec.needs
        if source in statuses and statuses[source].state == "partial"
        for identifier in statuses[source].gaps
    }


def in_scope(connection: sqlite3.Connection, spec: CheckSpec) -> list[Row]:
    """Return the subjects a check applies to."""
    if spec.gate == "tenant":
        return [{"app_id": "", "object_id": "", "related": ""}]
    return select(
        connection,
        f"""SELECT s.app_id, s.object_id,
                   s.application_id || ' ' || s.service_principal_id || ' '
                   || COALESCE((SELECT GROUP_CONCAT(o.owner_id, ' ') FROM owner o
                                WHERE o.app_id = s.app_id), '') AS related
            FROM subject s WHERE {spec.scope}""",
    )


def not_assessed(
    connection: sqlite3.Connection, check_id: str, spec: CheckSpec, evidence: Evidence
) -> list[Row]:
    """Return the subjects one check could not judge, and why."""
    reason = missing_for(spec, evidence)
    gaps = gaps_for(spec, evidence.statuses)
    if not reason and not gaps:
        return []
    rows = []
    for subject in in_scope(connection, spec):
        missed = [gaps[item] for item in subject["related"].split() if item in gaps]
        why = reason or (f"{missed[0]} could not be read for it." if missed else "")
        if why:
            rows.append(
                {
                    "check_id": check_id,
                    "app_id": subject["app_id"],
                    "object_id": subject["object_id"],
                    "gate": spec.gate,
                    "reason": why,
                }
            )
    return rows


def findings_of(
    connection: sqlite3.Connection,
    check_id: str,
    spec: CheckSpec,
    assess: AssessConfig,
    unseen: frozenset[str],
) -> list[Row]:
    """Run one check, leaving out the subjects it could not see properly."""
    rows = select(connection, spec.query, parameters(assess))
    return [
        {
            "check_id": check_id,
            "app_id": row["app_id"] or "",
            "object_id": row["object_id"] or "",
            "item": row["item"] or "",
            "title": spec.title,
            "severity": assess.checks.severities[row.get("gate") or spec.gate],
            "gate": row.get("gate") or spec.gate,
            "detail": row["detail"],
            "action": " ".join(spec.action.split()),
            "evidence": ", ".join(spec.needs),
        }
        for row in rows
        if (row["app_id"] or "") not in unseen
    ]


def run_checks(
    connection: sqlite3.Connection, evidence: Evidence, assess: AssessConfig
) -> tuple[list[Row], list[Row]]:
    """Run the whole catalogue. Return the findings and what was not assessed."""
    findings: list[Row] = []
    unjudged: list[Row] = []
    for check_id, spec in assess.checks.checks.items():
        unseen = not_assessed(connection, check_id, spec, evidence)
        unjudged.extend(unseen)
        if missing_for(spec, evidence):
            continue
        findings.extend(
            findings_of(
                connection,
                check_id,
                spec,
                assess,
                frozenset(row["app_id"] for row in unseen),
            )
        )
    return findings, unjudged
