"""What each object is, and where it came from.

Classification comes before everything else, because most of a tenant belongs to
Microsoft and none of that is the tenant's to fix.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal

from entrascope.assess.store import Evidence, Row
from entrascope.config import AssessConfig, Config
from entrascope.discovery import text

ObjectClass = Literal[
    "managed-identity",
    "microsoft-first-party",
    "own-application",
    "own-registration-without-service-principal",
    "third-party",
    "unknown",
]

FIRST_PARTY: ObjectClass = "microsoft-first-party"

#: Where an application came from. Not assessed means no inventory was given.
Provenance = Literal["managed", "legacy", "claimed", "not assessed", ""]


def class_of(
    principal: Mapping[str, Any], registered: bool, tenant_id: str, config: Config
) -> ObjectClass:
    """Class one service principal. The order of the rules matters.

    One that this tenant owns and that has no registration is unknown rather
    than an own application: something made it and the definition is gone.
    """
    rules = config.fields.classification
    owner = text(principal.get("owner_tenant_id")).lower()
    kind = text(principal.get("sp_type"))
    if kind == rules.service_principal_types["managed_identity"]:
        return "managed-identity"
    if owner in {item.lower() for item in rules.first_party_owner_tenants}:
        return FIRST_PARTY
    if registered:
        return "own-application"
    if owner and owner != tenant_id.lower():
        return "third-party"
    return "unknown"


def classed_principals(
    principals: Iterable[Row], app_ids: frozenset[str], tenant_id: str, config: Config
) -> tuple[Row, ...]:
    """Return every service principal with its class."""
    return tuple(
        {
            **row,
            "class": class_of(row, text(row["app_id"]) in app_ids, tenant_id, config),
        }
        for row in principals
    )


def provenance_of(
    app_id: str, unique_name: str, evidence: Evidence, pattern: re.Pattern[str]
) -> Provenance:
    """Say where an own application came from. Only the inventory decides."""
    if evidence.inventory is None:
        return "not assessed"
    known = {entry["app_id"].lower() for entry in evidence.inventory}
    if app_id.lower() in known:
        return "managed"
    return "claimed" if pattern.fullmatch(unique_name) else "legacy"


def company_app_id(
    app_id: str, unique_name: str, evidence: Evidence, pattern: re.Pattern[str]
) -> tuple[str, str]:
    """Return the company AppID and what says so."""
    for entry in evidence.inventory or ():
        if entry["app_id"].lower() == app_id.lower() and entry["company_app_id"]:
            return entry["company_app_id"], "inventory"
    matched = pattern.fullmatch(unique_name)
    return (matched["app"], "unique name") if matched else ("", "")


def subjects(
    evidence: Evidence,
    principals: Iterable[Row],
    tenant_id: str,
    config: Config,
    assess: AssessConfig,
) -> tuple[Row, ...]:
    """Return one row for each application that is not Microsoft's."""
    pattern = re.compile(assess.classes.unity_unique_name)
    single = config.fields.classification.audiences["single_tenant"]
    applications = {text(row["app_id"]): row for row in evidence.of("applications")}
    by_app = {
        text(row["app_id"]): row for row in principals if row["class"] != FIRST_PARTY
    }

    def subject(app_id: str) -> Row:
        application = applications.get(app_id, {})
        principal = by_app.get(app_id, {})
        kind: ObjectClass = principal.get(
            "class", "own-registration-without-service-principal"
        )
        unique_name = text(application.get("unique_name"))
        company, source = company_app_id(app_id, unique_name, evidence, pattern)
        audience = text(application.get("audience") or principal.get("audience"))
        return {
            "app_id": app_id,
            "object_id": text(
                application.get("object_id") or principal.get("object_id")
            ),
            "application_id": text(application.get("object_id")),
            "service_principal_id": text(principal.get("object_id")),
            "display_name": text(
                application.get("display_name") or principal.get("display_name")
            ),
            "class": kind,
            "assessed": kind in assess.classes.assessed_classes,
            "provenance": (
                provenance_of(app_id, unique_name, evidence, pattern)
                if application
                else ""
            ),
            "company_app_id": company,
            "company_app_id_source": source,
            "unique_name": unique_name,
            "enabled": principal.get("enabled"),
            "assignment_required": principal.get("assignment_required"),
            "audience": audience,
            "single_tenant": audience == single,
            "created": text(application.get("created") or principal.get("created")),
        }

    return tuple(subject(app_id) for app_id in dict.fromkeys((*applications, *by_app)))


def kind_of(odata_type: Any) -> str:
    """Return the short name of a directory object type."""
    return text(odata_type).rsplit(".", 1)[-1]


def owners(evidence: Evidence, found: Iterable[Row]) -> tuple[Row, ...]:
    """Return who owns each application, on either of its objects.

    An owner is accountable only when they are a person who can still sign in
    and who belongs here. A guest answers to somebody else.
    """
    people = {text(row["user_id"]): row for row in evidence.of("users")}
    by_object = {
        identifier: row["app_id"]
        for row in found
        for identifier in (row["application_id"], row["service_principal_id"])
        if identifier
    }

    def owner(row: Row, placed: str) -> Row:
        kind = kind_of(row["owner_type"])
        person = people.get(text(row["owner_id"]), {})
        guest = text(person.get("user_type")).lower() == "guest"
        return {
            "app_id": by_object[row["_about"]],
            "object_id": row["_about"],
            "placed": placed,
            "owner_id": row["owner_id"],
            "owner_name": text(row["owner_name"]) or text(row["owner_id"]),
            "owner_type": kind,
            "enabled": person.get("enabled"),
            "guest": guest,
            "accountable": kind == "user"
            and person.get("enabled") is True
            and not guest,
        }

    return tuple(
        owner(row, placed)
        for source, placed in (
            ("application_owners", "application"),
            ("service_principal_owners", "service principal"),
        )
        for row in evidence.of(source)
        if row["_about"] in by_object
    )
