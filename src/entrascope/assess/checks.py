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

#: What a check may need that is supplied rather than collected, and what to say
#: when it was not.
INVENTORY_SOURCE = "unity_inventory"
TIERING_SOURCE = "tiering_dataset"


def parameters(assess: AssessConfig) -> dict[str, Any]:
    """Return every number in thresholds.yaml, under its own name."""
    return {"retired_graph": assess.tiers.retired_graph} | {
        name: value
        for name, value in assess.thresholds.model_dump().items()
        if isinstance(value, int | float)
    }


def supplied(evidence: Evidence) -> dict[str, str]:
    """Return why each supplied source is missing, or nothing where it is not."""
    return {
        INVENTORY_SOURCE: (
            "" if evidence.inventory is not None else "No Unity Deploy inventory."
        ),
        TIERING_SOURCE: (
            ""
            if evidence.tiers is not None
            else "The tiering dataset was not available."
        ),
    }


def missing_for(
    connection: sqlite3.Connection,
    spec: CheckSpec,
    evidence: Evidence,
    assess: AssessConfig,
) -> str:
    """Say why a check cannot be made at all, or return nothing.

    A source that is partial and names no gaps was cut short, and there is no
    telling what it left out.
    """
    given = supplied(evidence)
    for source in spec.needs:
        if source in given:
            if given[source]:
                return given[source]
            continue
        status = evidence.statuses.get(source)
        if status is None:
            return f"{source} was not collected."
        nothing_to_find = (
            status.state == "unlicensed"
            and assess.sources.sources[source].unlicensed_means_none
        )
        # A gap in a source read once for each policy names a policy. Nobody
        # knows which applications that one is attached to.
        # Some sources are worked out here and are not read from anywhere.
        spec_of = assess.sources.sources.get(source)
        named = spec_of is None or spec_of.per not in assess.sources.sources
        if (
            status.state == "collected"
            or nothing_to_find
            or (status.state == "partial" and status.gaps and named)
        ):
            continue
        return f"{source} is {status.state}. {status.detail}".strip()
    if spec.requires:
        control = select(
            connection,
            "SELECT value, detail FROM tenant_control WHERE name = :name",
            {"name": spec.requires},
        )
        if not control or not control[0]["value"]:
            return control[0]["detail"] if control else f"{spec.requires} is unknown."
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
    if not spec.scope:
        return [{"app_id": "", "object_id": "", "related": ""}]
    return select(
        connection,
        f"""SELECT s.app_id, s.object_id,
                   s.application_id || ' ' || s.service_principal_id || ' '
                   || COALESCE((SELECT GROUP_CONCAT(o.owner_id, ' ') FROM owner o
                                WHERE o.app_id = s.app_id), '') AS related
            FROM subject s WHERE {spec.scope}""",
    )


def blind_spots(
    connection: sqlite3.Connection,
    check_id: str,
    spec: CheckSpec,
    evidence: Evidence,
    assess: AssessConfig,
) -> list[Row]:
    """Return the subjects one check could not see properly, and why."""
    reason = missing_for(connection, spec, evidence, assess)
    gaps = gaps_for(spec, evidence.statuses)
    undecided = (
        {row["app_id"]: row["reason"] for row in select(connection, spec.undecided)}
        if spec.undecided
        else {}
    )
    if not reason and not gaps and not undecided:
        return []
    rows = []
    for subject in in_scope(connection, spec):
        missed = [gaps[item] for item in subject["related"].split() if item in gaps]
        why = (
            reason
            or (f"{missed[0]} could not be read for it." if missed else "")
            or undecided.get(subject["app_id"], "")
        )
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
) -> list[Row]:
    """Run one check."""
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
        for row in select(connection, spec.query, parameters(assess))
    ]


def run_checks(
    connection: sqlite3.Connection, evidence: Evidence, assess: AssessConfig
) -> tuple[list[Row], list[Row], list[Row]]:
    """Run the whole catalogue: the findings, what was not assessed, and every gap.

    A gap is not reported as such where the check failed all the same. It still
    counts for the ledger, because the rest of what the check would have found
    was not looked for.

    What a check found is true however much else it could not see, so it is
    kept. A check for something missing is the exception: where it could not
    look, everything seems to be missing, so it says nothing there.
    """
    findings: list[Row] = []
    unjudged: list[Row] = []
    gaps: list[Row] = []
    for check_id, spec in assess.checks.checks.items():
        blind = blind_spots(connection, check_id, spec, evidence, assess)
        unseen = {row["app_id"] for row in blind}
        found = [
            row
            for row in findings_of(connection, check_id, spec, assess)
            if not (spec.absence and row["app_id"] in unseen)
        ]
        caught = {row["app_id"] for row in found if row["gate"] == spec.gate}
        findings.extend(found)
        gaps.extend(blind)
        unjudged.extend(row for row in blind if row["app_id"] not in caught)
    return findings, unjudged, gaps
