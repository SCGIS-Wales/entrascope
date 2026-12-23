"""The permission ledger: every grant, in every form, and how each one acts.

One row for each permission, for each holder, for each form. Nothing is summed
up before the ledger exists, because a total hides the one grant that matters.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal, NamedTuple

from entrascope.assess.classify import FIRST_PARTY, kind_of
from entrascope.assess.powers import granted_powers, role_powers
from entrascope.assess.store import ABOUT, Evidence, Row
from entrascope.config import AssessConfig, Config, Tiers
from entrascope.discovery import text

Form = Literal[
    "application permission",
    "delegated, tenant wide",
    "delegated, one user",
    "preauthorised client",
    "app role assigned",
    "default access",
    "directory role, active",
    "directory role, eligible",
    "group membership",
    "ownership",
    "declared only",
]

#: How a form acts, for the forms where that never varies.
ACTS_AS: dict[Form, str] = {
    "application permission": "the application itself",
    "delegated, tenant wide": "any user who signs in to the client",
    "delegated, one user": "one named user",
    "preauthorised client": "any user of that client, with no consent recorded",
    "app role assigned": "the user, inside that application",
    "default access": "a user assigned with no role",
    "directory role, active": "the identity itself",
    "directory role, eligible": "the identity itself, once activated",
    "group membership": "whatever the group holds",
    "ownership": "what it owns, by adding a credential to it",
    "declared only": "nothing yet, a standing request for consent",
}

ROLE, SCOPE = "Role", "Scope"
UNTIERED = "untiered"
TENANT_WIDE = "AllPrincipals"
WHOLE_DIRECTORY = "/"


class Directory(NamedTuple):
    """Look ups shared by every form of grant."""

    #: Every service principal, Microsoft's included, by object and by app.
    by_object: Mapping[str, Row]
    by_app: Mapping[str, Row]
    subjects: Mapping[str, Row]
    #: What each resource offers: its roles and scopes by identifier.
    offered: Mapping[tuple[str, str], Row]
    #: Scopes again, by the name a delegated grant uses.
    scopes: Mapping[tuple[str, str], Row]
    #: Permissions each registration asks for: client, resource, permission.
    declared: Mapping[tuple[str, str, str], str]
    #: The tier of each Graph application permission, by the name it goes by.
    tier_by_name: Mapping[str, str]


def offers(principal: Row, assess: AssessConfig) -> list[Row]:
    """Return every role and scope one service principal exposes."""
    names = assess.sources.nested["permission"]
    return [
        {
            "permission_id": text(item.get(names["permission_id"])),
            "value": text(item.get(names["value"])),
            "description": text(
                item.get(names["name"]) or item.get(names["admin_name"])
            ),
            "enabled": item.get(names["enabled"]) is not False,
            "member_types": item.get(names["member_types"]) or [],
            "consent": text(item.get(names["consent"])),
            "kind": kind,
        }
        for kind, items in (
            (ROLE, principal.get("app_roles") or []),
            (SCOPE, principal.get("scopes") or []),
        )
        for item in items
    ]


def declarations(
    evidence: Evidence, assess: AssessConfig
) -> dict[tuple[str, str, str], str]:
    """Return what each registration asks for, and whether as a role or scope."""
    access, entry = (
        assess.sources.nested["required_access"],
        assess.sources.nested["required_entry"],
    )
    return {
        (
            text(row["app_id"]),
            text(wanted.get(access["resource_app_id"])),
            text(item.get(entry["permission_id"])),
        ): text(item.get(entry["kind"]))
        for row in evidence.of("applications")
        for wanted in row.get("required_access") or []
        for item in wanted.get(access["entries"]) or []
    }


def directory_of(
    evidence: Evidence,
    principals: Iterable[Row],
    subjects: Iterable[Row],
    assess: AssessConfig,
) -> Directory:
    """Index everything a grant is resolved against."""
    listed = list(principals)
    offered = {
        (text(principal["object_id"]), item["permission_id"]): item
        for principal in listed
        for item in offers(principal, assess)
    }
    tiers = evidence.tiers or {}
    graph = assess.tiers.microsoft_graph
    return Directory(
        by_object={text(row["object_id"]): row for row in listed},
        by_app={text(row["app_id"]): row for row in listed},
        subjects={text(row["app_id"]): row for row in subjects},
        offered=offered,
        scopes={
            (resource, item["value"]): item
            for (resource, _), item in offered.items()
            if item["kind"] == SCOPE
        },
        declared=declarations(evidence, assess),
        tier_by_name={
            item["value"]: tiers[item["permission_id"]]
            for principal in listed
            if principal["app_id"] == graph
            for item in offers(principal, assess)
            if item["kind"] == ROLE and item["permission_id"] in tiers
        },
    )


def level_of(value: str, resource_class: str, tiers: Tiers) -> tuple[str, bool]:
    """Say what a permission lets its holder do, and whether the name said so.

    Anything outside the naming convention is treated as admin, because an
    unknown name is never harmless.
    """
    rules = tiers.levels
    if resource_class == FIRST_PARTY:
        for level in ("admin", "read"):
            if re.fullmatch(rules.microsoft[level], value):
                return level, True
        return "write", True
    parts = [part for part in re.split(rules.separators, value.lower()) if part]
    while len(parts) > 1 and parts[-1] in rules.ignored_suffixes:
        parts = parts[:-1]
    last = parts[-1] if parts else ""
    for level in ("read", "write", "admin"):
        if last in getattr(rules.bespoke, level):
            return level, True
    return "admin", False


#: The tier a bespoke level stands for, when it is compared with the others.
LEVEL_TIERS = {"admin": "0", "write": "1", "read": "2"}


def tier_of(
    kind: str,
    form: Form,
    item: Row,
    resource: Row,
    directory: Directory,
    evidence: Evidence,
    assess: AssessConfig,
) -> tuple[str, str]:
    """Return the tier of a permission, and what says so."""
    rules = assess.tiers
    app_id, value = text(resource.get("app_id")), item["value"]
    if app_id == rules.microsoft_graph:
        dataset = f"{rules.dataset.name} {rules.dataset.version}"
        if evidence.tiers is None:
            return UNTIERED, f"{dataset} was not available"
        if kind == ROLE:
            tier = evidence.tiers.get(item["permission_id"], UNTIERED)
            return tier, dataset if tier != UNTIERED else f"not in {dataset}"
        named = (
            "0"
            if value in rules.delegated_tier_zero
            else directory.tier_by_name.get(value, UNTIERED)
        )
        if named == "0" and form == "delegated, one user":
            return "1", "named like a tier 0 permission, bounded by one user"
        source = "named like the application permission"
        return named, source if named != UNTIERED else "no permission of that name"
    curated = rules.curated.get(app_id, {}).get(value)
    if curated is not None:
        return curated, "curated list"
    if text(resource.get("class")) == "own-application":
        level, known = level_of(value, "own-application", rules)
        return LEVEL_TIERS[level], "naming convention" if known else "unmapped name"
    return UNTIERED, "no tiering for this resource"


def holder_columns(app_id: str, object_id: str, name: str, directory: Directory) -> Row:
    """Describe the application that holds a grant."""
    subject = directory.subjects.get(app_id, {})
    principal = directory.by_app.get(app_id, {})
    return {
        "holder_id": object_id or text(principal.get("object_id")),
        "holder_app_id": app_id,
        "holder": text(subject.get("display_name") or principal.get("display_name"))
        or name
        or app_id,
        "holder_type": "application",
        "holder_class": text(subject.get("class") or principal.get("class")),
        "company_app_id": text(subject.get("company_app_id")),
        "provenance": text(subject.get("provenance")),
    }


def resource_columns(resource: Row, name: str = "") -> Row:
    """Describe the application a grant is on."""
    return {
        "resource_id": text(resource.get("object_id")),
        "resource_app_id": text(resource.get("app_id")),
        "resource": text(resource.get("display_name")) or name,
        "resource_class": text(resource.get("class")),
    }


def permission_columns(
    kind: str,
    form: Form,
    permission_id: str,
    value: str,
    client: str,
    resource: Row,
    directory: Directory,
    evidence: Evidence,
    assess: AssessConfig,
) -> Row:
    """Resolve one permission: its name, its tier, its level and its powers."""
    found = directory.offered.get((text(resource.get("object_id")), permission_id))
    item: Row = found or {
        "permission_id": permission_id,
        "value": value,
        "description": "",
        "enabled": None,
    }
    app_id = text(resource.get("app_id"))
    tier, source = tier_of(kind, form, item, resource, directory, evidence, assess)
    level, _ = level_of(item["value"], text(resource.get("class")), assess.tiers)
    registered = bool(directory.subjects.get(client, {}).get("application_id"))
    asked = (client, app_id, item["permission_id"]) in directory.declared
    return {
        "kind": kind,
        "permission_id": item["permission_id"],
        "permission": item["value"] or item["permission_id"],
        "description": item["description"],
        "resolved": found is not None,
        "enabled": item["enabled"],
        "declared": (
            "no registration here"
            if not registered
            else "declared and granted"
            if asked
            else "granted only"
        ),
        "tier": tier,
        "tier_source": source,
        "level": level,
        "powers": (
            granted_powers(item["value"], assess.powers)
            if app_id == assess.tiers.microsoft_graph
            else []
        ),
    }


def application_permissions(
    evidence: Evidence, directory: Directory, config: Config, assess: AssessConfig
) -> list[Row]:
    """Return the app roles held by applications and by people.

    Read from both ends. What an application holds is asked of the holder, and
    who a person is assigned to can only be asked of the resource.
    """
    default = config.fields.classification.default_access_app_role_id
    rows: dict[str, tuple[Row, Row]] = {}
    for source in ("app_role_assignments", "app_role_assigned_to"):
        for row in evidence.of(source):
            resource = directory.by_object.get(text(row["resource_id"]), {})
            ours = text(resource.get("class")) != FIRST_PARTY
            if source == "app_role_assignments" or ours:
                key = text(row["assignment_id"]) or f"{len(rows)}"
                rows.setdefault(key, (row, resource))
    return [
        assigned_role(row, resource, directory, evidence, assess, default)
        for row, resource in rows.values()
    ]


def assigned_role(
    row: Row,
    resource: Row,
    directory: Directory,
    evidence: Evidence,
    assess: AssessConfig,
    default: str,
) -> Row:
    """Return the ledger row of one app role assignment."""
    kind = text(row["principal_type"])
    principal = directory.by_object.get(text(row["principal_id"]), {})
    client = text(principal.get("app_id"))
    is_application = kind.lower() == "serviceprincipal"
    empty = text(row["role_id"]) == default
    form: Form = (
        "default access"
        if empty
        else "application permission"
        if is_application
        else "app role assigned"
    )
    permission = permission_columns(
        ROLE,
        form,
        text(row["role_id"]),
        "",
        client,
        resource,
        directory,
        evidence,
        assess,
    )
    if empty:
        permission |= {
            "permission": "",
            "resolved": True,
            "enabled": True,
            "tier": "2",
            "tier_source": "default access is not a role",
            "level": "read",
            "declared": "",
        }
    holder = (
        holder_columns(
            client, text(row["principal_id"]), text(row["principal_name"]), directory
        )
        if is_application
        else person_columns(
            text(row["principal_id"]), text(row["principal_name"]), kind.lower()
        )
    )
    return {
        **holder,
        **resource_columns(resource, text(row["resource_name"])),
        **permission,
        **({} if is_application else {"declared": ""}),
        "form": form,
        "acts_as": ACTS_AS[form],
        "created": text(row["created"]),
        "evidence": text(row["assignment_id"]),
    }


def person_columns(object_id: str, name: str, kind: str) -> Row:
    """Describe a holder that is a person or a group."""
    return {
        "holder_id": object_id,
        "holder_app_id": "",
        "holder": name or object_id,
        "holder_type": kind,
        "holder_class": "",
        "company_app_id": "",
        "provenance": "",
    }


def delegated_permissions(
    evidence: Evidence, directory: Directory, assess: AssessConfig
) -> list[Row]:
    """Return one row for each scope of each delegated grant."""
    people = {text(row["user_id"]): row for row in evidence.of("users")}
    rows: list[Row] = []
    for grant in evidence.of("delegated_grants"):
        client = directory.by_object.get(text(grant["client_id"]), {})
        if text(client.get("class")) == FIRST_PARTY:
            continue
        resource = directory.by_object.get(text(grant["resource_id"]), {})
        wide = text(grant["consent_type"]) == TENANT_WIDE
        form: Form = "delegated, tenant wide" if wide else "delegated, one user"
        person = text(grant["principal_id"])
        app_id = text(client.get("app_id"))
        for value in text(grant["scope"]).split():
            known = directory.scopes.get((text(grant["resource_id"]), value), {})
            rows.append(
                {
                    **holder_columns(app_id, text(grant["client_id"]), "", directory),
                    **resource_columns(resource),
                    **permission_columns(
                        SCOPE,
                        form,
                        text(known.get("permission_id")),
                        value,
                        app_id,
                        resource,
                        directory,
                        evidence,
                        assess,
                    ),
                    "form": form,
                    "acts_as": ACTS_AS[form],
                    "consent_type": text(grant["consent_type"]),
                    "principal_id": person,
                    "principal": text(people.get(person, {}).get("display_name"))
                    or person,
                    "evidence": text(grant["grant_id"]),
                }
            )
    return rows


def preauthorised_clients(
    evidence: Evidence, directory: Directory, assess: AssessConfig
) -> list[Row]:
    """Return the clients a producer lets in with no consent record."""
    names = assess.sources.nested["preauthorised"]
    form: Form = "preauthorised client"
    return [
        {
            **holder_columns(client, "", "", directory),
            **resource_columns(resource, text(application["display_name"])),
            **permission_columns(
                SCOPE,
                form,
                text(permission),
                "",
                client,
                resource,
                directory,
                evidence,
                assess,
            ),
            "form": form,
            "acts_as": ACTS_AS[form],
            "evidence": text(application["object_id"]),
        }
        for application in evidence.of("applications")
        for resource in [directory.by_app.get(text(application["app_id"]), {})]
        for item in application.get("preauthorised") or []
        for client in [text(item.get(names["app_id"]))]
        for permission in item.get(names["permission_ids"]) or []
    ]


def role_tier(
    role: Row, scope: str, powers: Mapping[str, list[str]], assess: AssessConfig
) -> tuple[str, str]:
    """Return the tier of a directory role, from what is inside it."""
    role_id = text(role.get("role_id"))
    tenant_wide = scope in ("", WHOLE_DIRECTORY)
    confers = set(powers.get(role_id, ())) & set(assess.powers.tier_zero_powers)
    if role_id not in assess.tiers.tier_zero_roles and not confers:
        return "1", "a directory role with no tier 0 action"
    if not tenant_wide:
        return "1", f"a tier 0 role limited to {scope}"
    return "0", "a tier 0 directory role"


def directory_roles(
    evidence: Evidence,
    directory: Directory,
    assess: AssessConfig,
) -> list[Row]:
    """Return every directory role held, active and eligible."""
    roles = {text(row["role_id"]): row for row in evidence.of("role_definitions")}
    confers = role_powers(evidence, assess)
    rows = []
    forms: tuple[tuple[str, Form], ...] = (
        ("role_assignments", "directory role, active"),
        ("role_eligibility", "directory role, eligible"),
    )
    for source, form in forms:
        for row in evidence.of(source):
            principal_id, role_id = text(row["principal_id"]), text(row["role_id"])
            principal = directory.by_object.get(principal_id)
            if principal is not None and principal["class"] == FIRST_PARTY:
                continue
            kind = kind_of(row["principal_type"]).lower() or "unknown"
            role, scope = roles.get(role_id, {}), text(row["scope"])
            tier, source_of_tier = role_tier(
                role or {"role_id": role_id}, scope, confers, assess
            )
            rows.append(
                {
                    **(
                        holder_columns(
                            text(principal["app_id"]),
                            principal_id,
                            text(row["principal_name"]),
                            directory,
                        )
                        if principal is not None
                        else person_columns(
                            principal_id, text(row["principal_name"]), kind
                        )
                    ),
                    "resource": "the directory",
                    "resource_class": "directory",
                    "form": form,
                    "acts_as": ACTS_AS[form],
                    "kind": "Directory role",
                    "permission_id": role_id,
                    "permission": text(role.get("display_name")) or role_id,
                    "resolved": bool(role),
                    "enabled": True,
                    "declared": "",
                    "scope": scope,
                    "tier": tier,
                    "tier_source": source_of_tier,
                    "level": "admin",
                    "powers": confers.get(role_id, []),
                    "evidence": text(row["assignment_id"]),
                }
            )
    return rows


def memberships_and_ownership(evidence: Evidence, directory: Directory) -> list[Row]:
    """Return what an application inherits from groups and what it owns."""

    def holder(row: Row) -> Row:
        principal = directory.by_object.get(row[ABOUT], {})
        return holder_columns(
            text(principal.get("app_id")), text(row[ABOUT]), "", directory
        )

    groups = [
        {
            **holder(row),
            "resource_id": row["group_id"],
            "resource": text(row["group_name"]) or text(row["group_id"]),
            "resource_class": "group",
            "form": "group membership",
            "permission": "member",
            "evidence": row["group_id"],
        }
        for row in evidence.of("memberships")
        if kind_of(row["kind"]) == "group"
    ]
    owned = [
        {
            **holder(row),
            "resource_id": row["owned_id"],
            "resource_app_id": text(row["owned_app_id"]),
            "resource": text(row["owned_name"]) or text(row["owned_id"]),
            "resource_class": kind_of(row["owned_type"]),
            "form": "ownership",
            "permission": "owner",
            "evidence": row["owned_id"],
        }
        for row in evidence.of("owned_objects")
    ]
    forms: dict[str, Form] = {
        "group membership": "group membership",
        "ownership": "ownership",
    }
    return [
        {**row, "acts_as": ACTS_AS[forms[row["form"]]], "resolved": True, "tier": ""}
        for row in (*groups, *owned)
    ]


def declared_only(
    ledger: Iterable[Row],
    evidence: Evidence,
    directory: Directory,
    assess: AssessConfig,
) -> list[Row]:
    """Return what registrations ask for and have not been given."""
    granted = {
        (row["holder_app_id"], row["resource_app_id"], row["permission_id"])
        for row in ledger
        if row.get("permission_id") and row.get("resource_app_id")
    }
    form: Form = "declared only"
    return [
        {
            **holder_columns(client, "", "", directory),
            **resource_columns(resource, resource_app),
            "resource_app_id": resource_app,
            **permission_columns(
                kind,
                form,
                permission_id,
                "",
                client,
                resource,
                directory,
                evidence,
                assess,
            ),
            "declared": "declared only",
            "powers": [],
            "form": form,
            "acts_as": ACTS_AS[form],
            "evidence": directory.subjects.get(client, {}).get("application_id", ""),
        }
        for (client, resource_app, permission_id), kind in directory.declared.items()
        if (client, resource_app, permission_id) not in granted
        for resource in [directory.by_app.get(resource_app, {})]
    ]


def worst_users(ledger: Iterable[Row]) -> tuple[dict[str, str], str]:
    """Return who holds a tier 0 directory role, and one to name for anybody.

    A group that holds one counts, because somebody in it can sign in.
    """
    held = {
        row["holder_id"]: f"{row['holder']} ({row['permission']})"
        for row in ledger
        if row["form"].startswith("directory role")
        and row["tier"] == "0"
        and row["holder_type"] in ("user", "group")
    }
    return held, next(iter(held.values()), "")


def with_worst_case(
    rows: Iterable[Row], evidence: Evidence, directory: Directory
) -> list[Row]:
    """Say which privileged person could use each delegated grant.

    Where a client requires assignment, only the people assigned to it can use
    it. A group assigned to it may hold anybody, so it counts as the worst.
    """
    ledger = list(rows)
    held, anybody = worst_users(ledger)
    assigned: dict[str, set[str]] = {}
    for row in evidence.of("app_role_assigned_to"):
        assigned.setdefault(text(row["resource_id"]), set()).add(
            "group"
            if text(row["principal_type"]).lower() == "group"
            else text(row["principal_id"])
        )

    def worst(row: Row) -> str:
        if row["form"] == "delegated, one user":
            return held.get(row["principal_id"], "")
        if row["form"] != "delegated, tenant wide":
            return ""
        client = directory.by_object.get(row["holder_id"], {})
        if not client.get("assignment_required"):
            return anybody
        people = assigned.get(row["holder_id"], set())
        if "group" in people:
            return anybody
        return next((held[item] for item in sorted(people) if item in held), "")

    return [{**row, "worst_user": worst(row)} for row in ledger]


def permission_ledger(
    evidence: Evidence,
    directory: Directory,
    config: Config,
    assess: AssessConfig,
) -> list[Row]:
    """Return every grant in the tenant that is not Microsoft's own."""
    granted = [
        *application_permissions(evidence, directory, config, assess),
        *delegated_permissions(evidence, directory, assess),
        *preauthorised_clients(evidence, directory, assess),
        *directory_roles(evidence, directory, assess),
        *memberships_and_ownership(evidence, directory),
    ]
    return with_worst_case(
        [*granted, *declared_only(granted, evidence, directory, assess)],
        evidence,
        directory,
    )


def exposed_roles(
    evidence: Evidence,
    directory: Directory,
    assess: AssessConfig,
) -> list[Row]:
    """Return the roles and scopes own applications offer, and who holds each."""
    counted: dict[tuple[str, str], dict[str, int]] = {}
    for row in evidence.of("app_role_assigned_to"):
        key = (text(row["resource_id"]), text(row["role_id"]))
        kind = text(row["principal_type"]).lower()
        holders = counted.setdefault(key, {})
        holders[kind] = holders.get(kind, 0) + 1

    def exposed(application: Row, item: Row) -> Row:
        level, known = level_of(item["value"], "own-application", assess.tiers)
        principal = directory.by_app.get(text(application["app_id"]), {})
        held: Mapping[str, Any] = counted.get(
            (text(principal.get("object_id")), item["permission_id"]), {}
        )
        members = {text(kind) for kind in item["member_types"]}
        return {
            **item,
            "app_id": application["app_id"],
            "object_id": application["object_id"],
            "level": level,
            "in_convention": known,
            "for_applications": "Application" in members,
            "for_users": "User" in members,
            "user_consent": item["kind"] == SCOPE and item["consent"] == "User",
            "held_by_applications": held.get("serviceprincipal", 0),
            "held_by_users": held.get("user", 0),
            "held_by_groups": held.get("group", 0),
        }

    return [
        exposed(application, item)
        for application in evidence.of("applications")
        for item in offers(application, assess)
    ]
