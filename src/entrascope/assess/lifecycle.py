"""Credentials, and whether anybody is looking after them.

An expired credential cannot obtain a token, so it is not an exposure. It is
evidence that nobody runs the lifecycle of the application it sits on.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any

from entrascope.assess.store import Evidence, Row
from entrascope.config import AssessConfig, Config, Thresholds
from entrascope.discovery import credential_state, parse_timestamp, pluck, text

#: A lifetime in an application management policy, such as P90D or P1Y.
DURATION = re.compile(
    r"P(?:(?P<years>\d+)Y)?(?:(?P<months>\d+)M)?(?:(?P<weeks>\d+)W)?"
    r"(?:(?P<days>\d+)D)?(?:T.*)?"
)

#: States in which a credential still works.
WORKING = ("active", "expiring")

SECRET = "secret"
CERTIFICATE = "certificate"
FEDERATED = "federated"


def duration_days(value: str) -> int | None:
    """Return an ISO 8601 duration in days, or nothing when it is not one."""
    matched = DURATION.fullmatch(value)
    if matched is None or not any(matched.groupdict().values()):
        return None
    parts = {name: int(number or 0) for name, number in matched.groupdict().items()}
    return (
        parts["years"] * 365 + parts["months"] * 30 + parts["weeks"] * 7 + parts["days"]
    )


def policy_limits(evidence: Evidence, assess: AssessConfig) -> dict[str, int]:
    """Return the lifetimes the tenant's own policy enforces on applications."""
    names = assess.sources.nested["app_policy"]
    limits: dict[str, int] = {}
    for policy in evidence.of("app_management_policy"):
        if not policy.get(names["enabled"]):
            continue
        restrictions = policy.get(names["application"]) or {}
        for kind, field in ((SECRET, "secrets"), (CERTIFICATE, "certificates")):
            days = [
                found
                for item in restrictions.get(names[field]) or []
                if item.get(names["state"], "enabled") == "enabled"
                for found in [duration_days(text(item.get(names["lifetime"])))]
                if found
            ]
            if days:
                limits[kind] = min(days)
    return limits


def limit_for(
    kind: str, limits: Mapping[str, int], thresholds: Thresholds
) -> int | None:
    """Return the longest a credential may last: the stricter of the two rules."""
    ours = {
        SECRET: thresholds.max_secret_days,
        CERTIFICATE: thresholds.max_certificate_days,
    }.get(kind)
    if ours is None:
        return None
    return min(ours, limits.get(kind, ours))


def age_band(days: int | None, edges: Sequence[int]) -> str:
    """Name the band a number of days falls in."""
    if days is None:
        return ""
    lower = 0
    for edge in edges:
        if days <= edge:
            return f"{lower} to {edge}"
        lower = edge + 1
    return f"over {edges[-1]}"


def signing_marks(
    certificates: Iterable[Row], names: Mapping[str, str]
) -> frozenset[str]:
    """Return what identifies the SAML signing certificates of one object.

    Entra keeps one signing certificate as three entries: the private half used
    to sign, the public half, and a password protecting the first. They share a
    thumbprint or a key identifier.
    """
    return frozenset(
        mark
        for item in certificates
        if text(item.get(names["usage"])).lower() == "sign"
        for mark in (
            text(item.get(names["thumbprint"])),
            text(item.get(names["key_id"])),
        )
        if mark
    )


def registered(
    holder: Row, placed: str, saml: bool, evidence: Evidence, assess: AssessConfig
) -> list[Row]:
    """Return the credentials registered on one object, as they were read."""
    names = assess.sources.nested["credential"]
    certificates = holder.get("certificates") or []
    marks = signing_marks(certificates, names) if saml else frozenset()
    rows = [
        {
            **{name: text(pluck(item, path)) for name, path in names.items()},
            "kind": kind,
            "app_id": text(holder["app_id"]),
            "object_id": text(holder["object_id"]),
            "placed": placed,
            "saml_signing": bool(
                marks
                & {
                    text(item.get(names["thumbprint"])),
                    text(item.get(names["key_id"])),
                }
            ),
        }
        for kind, items in (
            (SECRET, holder.get("secrets") or []),
            (CERTIFICATE, certificates),
        )
        for item in items
    ]
    federated = [
        {
            **item,
            "kind": FEDERATED,
            "app_id": text(holder["app_id"]),
            "object_id": text(holder["object_id"]),
            "placed": placed,
            "saml_signing": False,
        }
        for item in evidence.of("federated_credentials")
        if placed == "application" and item["_about"] == holder["object_id"]
    ]
    return rows + federated


def dated(
    row: Row,
    now: datetime,
    thresholds: Thresholds,
    limits: Mapping[str, int],
    last_use: Mapping[str, str],
) -> Row:
    """Add everything that follows from a credential's dates.

    The day is the day of collection, so analysing a run again next month gives
    the answer that was true when the evidence was gathered.
    """
    start = parse_timestamp(text(row.get("start")))
    end = parse_timestamp(text(row.get("end")))
    state, left = credential_state(end, thresholds.expiring_days, now)
    federated = row["kind"] == FEDERATED
    expired = -left if state == "expired" and left is not None else None
    return {
        **row,
        "state": "active" if federated or state == "valid" else state,
        "age_days": (now - start).days if start else None,
        "days_left": left,
        "days_expired": expired,
        "age_band": age_band(expired, thresholds.age_bands),
        "lifetime_days": (end - start).days if start and end else None,
        "limit_days": limit_for(row["kind"], limits, thresholds),
        "last_use": last_use.get(text(row.get("key_id")).lower(), ""),
    }


def superseded(row: Row, siblings: Iterable[Row]) -> bool:
    """Return whether a newer credential of the same kind already works."""
    return any(
        other["key_id"] != row["key_id"]
        and other["kind"] == row["kind"]
        and text(other.get("usage")) == text(row.get("usage"))
        and other["saml_signing"] == row["saml_signing"]
        and other["state"] in WORKING
        and text(other.get("start")) > text(row.get("start"))
        for other in siblings
    )


def credentials(
    evidence: Evidence,
    principals: Iterable[Row],
    found: Iterable[Row],
    now: datetime,
    config: Config,
    assess: AssessConfig,
) -> tuple[Row, ...]:
    """Return every credential on every object that is not Microsoft's.

    An application and its service principal are one identity, so whether any
    working credential remains is asked of both together. A certificate that
    signs SAML responses authenticates nobody and does not count.
    """
    known = {row["app_id"] for row in found}
    saml = config.fields.classification.single_sign_on_modes["saml"]
    limits = policy_limits(evidence, assess)
    last_use = {
        text(row["key_id"]).lower(): text(row["last_use"])
        for row in evidence.of("credential_activity")
    }
    holders = [
        *((row, "application", False) for row in evidence.of("applications")),
        *(
            (row, "service principal", text(row.get("sso_mode")) == saml)
            for row in principals
        ),
    ]
    rows = [
        dated(row, now, assess.thresholds, limits, last_use)
        for holder, placed, signs in holders
        if text(holder["app_id"]) in known
        for row in registered(holder, placed, signs, evidence, assess)
    ]
    by_object: dict[str, list[Row]] = {}
    by_app: dict[str, list[Row]] = {}
    for row in rows:
        by_object.setdefault(row["object_id"], []).append(row)
        by_app.setdefault(row["app_id"], []).append(row)
    working = {
        app_id
        for app_id, items in by_app.items()
        if any(
            item["state"] != "expired" and not item["saml_signing"] for item in items
        )
    }
    return tuple(
        {
            **row,
            "superseded": superseded(row, by_object[row["object_id"]]),
            "sole": row["state"] == "expired"
            and not row["saml_signing"]
            and row["app_id"] not in working,
        }
        for row in rows
    )


def controls(limits: Mapping[str, int]) -> tuple[Row, ...]:
    """Return the tenant's own lifetime rules, for the record."""
    return tuple(
        {
            "name": f"{kind} lifetime",
            "value": days,
            "detail": f"The tenant limits a {kind} to {days} days.",
        }
        for kind, days in limits.items()
    )


def as_of(manifest: Mapping[str, Any]) -> datetime:
    """Return the moment a run was collected."""
    moment = parse_timestamp(text(manifest["collected_at"]))
    assert moment is not None, "a manifest always records when it was written"
    return moment
