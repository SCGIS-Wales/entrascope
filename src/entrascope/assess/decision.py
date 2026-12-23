"""The posture of each application, and whether one grant may be made.

A decision fails closed. Anything unknown, ambiguous, stale or not assessed is
a reason to deny, and every reason is given rather than only the first.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, NamedTuple

from entrascope.assess.store import Row, open_run, select, table_rows
from entrascope.config import AssessConfig, Config, load_assess_config
from entrascope.discovery import parse_timestamp, text

Posture = Literal["Managed", "Trusted Peer", "Conditional", "Untrusted", "Out of scope"]
Side = Literal["consumer", "producer"]
Kind = Literal["role", "scope"]

#: Levels in order. A grant is allowed up to the level of the weaker party.
LEVELS = ("none", "read", "write", "admin")

#: The score of an application with nothing wrong with it.
FULL_SCORE = 100

#: Gates that fail an application in every pairing.
OUTRIGHT = "hard"
#: The gate that stops a legacy application being treated as a peer.
PEER_ONLY = "hard-peer"


def is_hard(gate: str) -> bool:
    """Return whether a gate can refuse a grant."""
    return gate.startswith(OUTRIGHT)


def posture_of(
    subject: Row, findings: Sequence[Row], unseen: Sequence[Row], assess: AssessConfig
) -> Row:
    """Place one application, and say why it is not placed higher."""
    checks = assess.checks
    cost = sum(checks.score.get(row["gate"], 0) for row in findings)
    score = max(0, FULL_SCORE - cost)
    outright = sorted({row["check_id"] for row in findings if row["gate"] == OUTRIGHT})
    limited = sorted(
        {
            row["check_id"]
            for row in findings
            if is_hard(row["gate"]) and row["gate"] != OUTRIGHT
        }
    )
    blind = sorted({row["check_id"] for row in unseen if blocks_unseen(row, assess)})
    reasons = [f"{item} failed" for item in (*outright, *limited)]
    reasons += [f"{item} was not assessed" for item in blind]
    if score < assess.classes.trusted_score:
        reasons.append(f"the score is {score}")
    posture: Posture
    if not subject["assessed"]:
        posture, reasons = "Out of scope", [f"its class is {subject['class']}"]
    elif subject["provenance"] == "managed":
        posture = "Managed"
    elif outright:
        posture = "Untrusted"
    elif reasons:
        posture = "Conditional"
    else:
        posture = "Trusted Peer"
    return {
        "app_id": subject["app_id"],
        "object_id": subject["object_id"],
        "posture": posture,
        "score": score,
        "hard_failed": [*outright, *limited],
        "reasons": reasons,
    }


def blocks_unseen(row: Row, assess: AssessConfig) -> bool:
    """Return whether not having made a check is itself a reason to refuse."""
    return is_hard(row["gate"]) and assess.checks.checks[row["check_id"]].blocks_unseen


def by_application(rows: Iterable[Row]) -> dict[str, list[Row]]:
    """Group rows by the application they are about."""
    grouped: dict[str, list[Row]] = {}
    for row in rows:
        grouped.setdefault(row["app_id"], []).append(row)
    return grouped


def postures(
    subjects: Iterable[Row],
    findings: Iterable[Row],
    unjudged: Iterable[Row],
    assess: AssessConfig,
) -> list[Row]:
    """Place every application."""
    found, unseen = by_application(findings), by_application(unjudged)
    return [
        posture_of(
            row, found.get(row["app_id"], []), unseen.get(row["app_id"], []), assess
        )
        for row in subjects
    ]


class Reason(NamedTuple):
    """One reason to deny, and what would remove it."""

    rule: str
    detail: str
    action: str = ""


class Facts(NamedTuple):
    """What a run knows that a decision rests on."""

    run: Row
    subjects: tuple[Row, ...]
    postures: Mapping[str, Row]
    findings: Mapping[str, list[Row]]
    unseen: Mapping[str, list[Row]]
    exposed: tuple[Row, ...]


def read_facts(folder: Path) -> Facts:
    """Read what a decision needs from an analysed run."""
    with open_run(folder) as connection:
        (run,) = select(connection, "SELECT * FROM run")
        return Facts(
            run=run,
            subjects=tuple(table_rows(connection, "subject")),
            postures={row["app_id"]: row for row in table_rows(connection, "posture")},
            findings=by_application(table_rows(connection, "finding")),
            unseen=by_application(table_rows(connection, "not_assessed")),
            exposed=tuple(table_rows(connection, "role_exposed")),
        )


#: The columns that name an application, any of which may be typed.
NAMED_BY = (
    "app_id",
    "application_id",
    "service_principal_id",
    "company_app_id",
    "display_name",
)


def party(name: str, side: Side, facts: Facts) -> tuple[Row | None, tuple[Reason, ...]]:
    """Find the one application a name means, or say why there is not one."""
    wanted = name.strip().lower()
    matched = [
        row
        for row in facts.subjects
        if wanted and wanted in {text(row[column]).lower() for column in NAMED_BY}
    ]
    if not matched:
        return None, (Reason(f"unknown {side}", f"No application is called {name}."),)
    if len(matched) > 1:
        listed = ", ".join(
            sorted(f"{row['display_name']} ({row['app_id']})" for row in matched)
        )
        return None, (
            Reason(
                f"ambiguous {side}",
                f"{name} could be any of: {listed}.",
                "Ask again with the application ID.",
            ),
        )
    (row,) = matched
    if not row["service_principal_id"]:
        return row, (
            Reason(f"{side} has no service principal", "It cannot take part."),
        )
    if not row["enabled"]:
        return row, (Reason(f"{side} is disabled", "Its service principal is off."),)
    return row, ()


def wanted_permission(
    producer: Row, permission: str, kind: Kind, facts: Facts
) -> tuple[Row | None, tuple[Reason, ...]]:
    """Find the role or scope asked for on the producer."""
    offered = [
        row
        for row in facts.exposed
        if row["app_id"] == producer["app_id"]
        and row["value"] == permission
        and row["kind"].lower() == kind
    ]
    if len(offered) != 1:
        detail = f"{producer['display_name']} offers no {kind} called {permission}."
        return None, (Reason("unknown permission", detail),)
    (row,) = offered
    if not row["enabled"]:
        return row, (Reason("permission is disabled", f"{permission} is off."),)
    if kind == "role" and not row["for_applications"]:
        detail = f"{permission} can be assigned to people only."
        return row, (Reason("role is not for applications", detail),)
    return row, ()


def objections(
    row: Row, side: Side, kind: Kind, facts: Facts, assess: AssessConfig
) -> list[Reason]:
    """Return what is open against one party in this pairing."""
    managed = facts.postures[row["app_id"]]["posture"] == "Managed"
    gates = {OUTRIGHT, f"hard-{side}"}
    if not managed:
        gates.add(PEER_ONLY)
    if kind == "scope" and side == "consumer":
        gates.add("hard-delegated")
    blockers = (
        set(assess.checks.delegated_blockers)
        if kind == "scope" and not managed
        else set()
    )
    failed = [
        Reason(
            f"{side} fails {item['check_id']}",
            f"{item['title']}. {item['detail']}",
            item["action"],
        )
        for item in facts.findings.get(row["app_id"], [])
        if item["gate"] in gates or item["check_id"] in blockers
    ]
    unseen = [
        Reason(f"{item['check_id']} was not assessed for the {side}", item["reason"])
        for item in facts.unseen.get(row["app_id"], [])
        if item["check_id"] in blockers
        or (item["gate"] in gates and blocks_unseen(item, assess))
    ]
    return [*failed, *unseen]


def ceiling(posture: str, assess: AssessConfig) -> str:
    """Return the highest level an application of this posture may take part in."""
    return assess.classes.highest_level.get(posture, LEVELS[0])


def staleness(run: Row, now: datetime, assess: AssessConfig) -> tuple[Reason, ...]:
    """Refuse to decide on evidence that is too old, or from the future."""
    limit = assess.thresholds.decision_max_age_days
    collected = parse_timestamp(run["collected_at"])
    age = (now - collected).days if collected else None
    if age is not None and 0 <= age <= limit:
        return ()
    detail = f"Collected at {run['collected_at']}. The limit is {limit} days."
    return (Reason("run is stale", detail, "Collect and analyse a new run."),)


def described(row: Row | None, name: str, facts: Facts) -> Row:
    """Describe one party in the answer."""
    if row is None:
        return {"asked_for": name}
    return {
        "asked_for": name,
        **{key: row[key] for key in ("app_id", "display_name", "company_app_id")},
        "posture": facts.postures[row["app_id"]]["posture"],
        "score": facts.postures[row["app_id"]]["score"],
    }


def decide(
    folder: Path,
    config: Config,
    consumer: str,
    producer: str,
    permission: str,
    kind: Kind,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Say whether one application may be granted one permission on another."""
    assess = load_assess_config(config)
    facts = read_facts(folder)
    taker, consumer_reasons = party(consumer, "consumer", facts)
    giver, producer_reasons = party(producer, "producer", facts)
    reasons = [
        *staleness(facts.run, now or datetime.now(UTC), assess),
        *consumer_reasons,
        *producer_reasons,
    ]
    offered: Row | None = None
    if giver is not None:
        offered, permission_reasons = wanted_permission(giver, permission, kind, facts)
        reasons += permission_reasons
    sides: tuple[tuple[Row | None, Side], ...] = (
        (taker, "consumer"),
        (giver, "producer"),
    )
    for row, side in sides:
        if row is None:
            continue
        reasons += objections(row, side, kind, facts, assess)
        if offered is None:
            continue
        posture = facts.postures[row["app_id"]]["posture"]
        most = ceiling(posture, assess)
        if LEVELS.index(offered["level"]) > LEVELS.index(most):
            detail = f"{permission} is {offered['level']}. {posture} allows {most}."
            reasons.append(Reason(f"{side} posture is too low", detail))
    return {
        "decision": "deny" if reasons else "allow",
        "rule": reasons[0].rule if reasons else "both postures allow this level",
        "reasons": [item._asdict() for item in reasons],
        "actions": list(dict.fromkeys(item.action for item in reasons if item.action)),
        "consumer": described(taker, consumer, facts),
        "producer": described(giver, producer, facts),
        "permission": {
            "value": permission,
            "type": kind,
            "level": offered["level"] if offered else "unknown",
        },
        "tenant_id": facts.run["tenant_id"],
        "run_id": facts.run["run_id"],
        "collected_at": facts.run["collected_at"],
    }
