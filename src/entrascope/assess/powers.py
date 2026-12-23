"""Powers: what an identity can do to the identity system, and by which route.

Five are tracked, and creating an identity is the first. Each route to a power
is a row of its own, so a report can say why as well as who.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Literal

from entrascope.assess.store import Evidence, Row
from entrascope.config import AssessConfig, Powers
from entrascope.discovery import text

Route = Literal[
    "application permission",
    "delegated scope",
    "directory role",
    "eligible directory role",
    "group",
    "indirect",
    "control",
]

CREATE, CREDENTIAL, GRANT, ASSIGN, OWN = "P1", "P2", "P3", "P4", "P5"

#: The reach of a power.
EVERYTHING, OWNED = "tenant", "owned objects"

#: The kinds of object that ownership turns into control of an identity.
IDENTITIES = ("application", "servicePrincipal")


def granted_powers(value: str, powers: Powers) -> list[str]:
    """Return what a Microsoft Graph permission confers, wherever it reaches."""
    found = powers.permissions.get(value)
    return sorted({*found.tenant, *found.owned}) if found else []


def reach_of(value: str, power: str, powers: Powers) -> str:
    """Return whether a permission confers a power everywhere."""
    found = powers.permissions.get(value)
    return OWNED if found and power not in found.tenant else EVERYTHING


def actions_of(role: Row, assess: AssessConfig) -> list[str]:
    """Return every action inside a directory role."""
    name = assess.sources.nested["role_permission"]["actions"]
    return [
        text(action)
        for permission in role.get("permissions") or []
        for action in permission.get(name) or []
    ]


def action_powers(action: str, powers: Powers) -> list[str]:
    """Return what one directory role action confers."""
    return [
        power
        for power, patterns in powers.actions.items()
        if any(re.fullmatch(pattern, action) for pattern in patterns)
    ]


def role_powers(evidence: Evidence, assess: AssessConfig) -> dict[str, list[str]]:
    """Return what each directory role confers, from the actions inside it."""
    return {
        text(role["role_id"]): sorted(
            {
                power
                for action in actions_of(role, assess)
                for power in action_powers(action, assess.powers)
            }
        )
        for role in evidence.of("role_definitions")
    }


def role_definitions(evidence: Evidence, assess: AssessConfig) -> list[Row]:
    """Return every directory role with its actions and what they confer."""
    confers = role_powers(evidence, assess)
    return [
        {
            **role,
            "actions": actions_of(role, assess),
            "powers": confers[text(role["role_id"])],
        }
        for role in evidence.of("role_definitions")
    ]


def unmapped(evidence: Evidence, assess: AssessConfig) -> list[Row]:
    """Return the live names that look like a power and are not in the map."""
    rules = assess.powers
    names = assess.sources.nested["permission"]
    permissions = {
        text(item.get(names["value"]))
        for principal in evidence.of("service_principals")
        if principal["app_id"] == assess.tiers.microsoft_graph
        for kind in ("app_roles", "scopes")
        for item in principal.get(kind) or []
    }
    actions = {
        action
        for role in evidence.of("role_definitions")
        for action in actions_of(role, assess)
    }
    return [
        *(
            {"name": name, "kind": "Microsoft Graph permission"}
            for name in sorted(permissions)
            if re.fullmatch(rules.looks_like_a_power, name)
            and name not in rules.permissions
            and name not in rules.reviewed
        ),
        *(
            {"name": action, "kind": "directory role action"}
            for action in sorted(actions)
            if re.fullmatch(rules.looks_like_a_power_action, action)
            and not action_powers(action, rules)
            and action not in rules.reviewed_actions
        ),
    ]


def power_row(
    holder: Row, power: str, route: Route, via: str, reach: str, **more: object
) -> Row:
    """Return one power held by one identity by one route."""
    return {
        "identity_id": holder["holder_id"],
        "app_id": holder["holder_app_id"],
        "identity": holder["holder"],
        "identity_type": holder["holder_type"],
        "power": power,
        "route": route,
        "via": via,
        "reach": reach,
        "direct": route not in ("indirect", "control"),
        **more,
    }


def held_directly(ledger: Iterable[Row], assess: AssessConfig) -> list[Row]:
    """Return the powers that a grant confers on whoever holds it."""
    routes: dict[str, Route] = {
        "application permission": "application permission",
        "delegated, tenant wide": "delegated scope",
        "delegated, one user": "delegated scope",
        "directory role, active": "directory role",
        "directory role, eligible": "eligible directory role",
    }
    rows = []
    for row in ledger:
        route = routes.get(row["form"])
        if route is None:
            continue
        is_role = row["form"].startswith("directory role")
        scope = text(row.get("scope"))
        for power in row.get("powers") or []:
            reach = (
                (EVERYTHING if scope in ("", "/") else scope)
                if is_role
                else reach_of(row["permission"], power, assess.powers)
            )
            rows.append(
                power_row(
                    row,
                    power,
                    route,
                    row["permission"],
                    reach,
                    tenant_wide=row["form"] != "delegated, one user",
                    acting_user=text(row.get("principal")),
                    evidence=row["evidence"],
                )
            )
    return rows


def held_through_groups(ledger: Iterable[Row], direct: Iterable[Row]) -> list[Row]:
    """Return the powers an application has because of a group it is in."""
    by_identity: dict[str, list[Row]] = {}
    for row in direct:
        by_identity.setdefault(row["identity_id"], []).append(row)
    return [
        power_row(
            member,
            row["power"],
            "group",
            f"{row['via']} held by the group {member['resource']}",
            row["reach"],
            tenant_wide=True,
            evidence=row["evidence"],
        )
        for member in ledger
        if member["form"] == "group membership"
        for row in by_identity.get(text(member["resource_id"]), [])
    ]


def held_indirectly(rows: Iterable[Row]) -> list[Row]:
    """Return who can give themselves the power to create an identity.

    A delegated scope is left out. It acts with the rights of whoever signs in,
    and what they could grant is already theirs.
    """
    listed = [row for row in rows if row["route"] != "delegated scope"]
    creators = {row["identity_id"] for row in listed if row["power"] == CREATE}
    found: dict[str, Row] = {}
    for row in listed:
        if row["power"] in (GRANT, ASSIGN) and row["identity_id"] not in creators:
            found.setdefault(
                row["identity_id"],
                {
                    **row,
                    "power": CREATE,
                    "route": "indirect",
                    "via": f"{row['via']}, which can grant it",
                    "direct": False,
                },
            )
    return list(found.values())


def edges(
    ledger: Iterable[Row], owners: Iterable[Row], subjects: Iterable[Row]
) -> list[Row]:
    """Return who controls which application, by owning either of its objects."""
    app_of = {
        identifier: subject["app_id"]
        for subject in subjects
        for identifier in (subject["application_id"], subject["service_principal_id"])
        if identifier
    }
    owned = [
        {
            "source_id": row["holder_id"],
            "source_app_id": row["holder_app_id"],
            "source": row["holder"],
            "source_type": "application",
            "target_app_id": app_of[text(row["resource_id"])],
        }
        for row in ledger
        if row["form"] == "ownership" and text(row["resource_id"]) in app_of
    ]
    people = [
        {
            "source_id": row["owner_id"],
            "source_app_id": app_of.get(text(row["owner_id"]), ""),
            "source": row["owner_name"],
            "source_type": (
                "application" if row["owner_type"] == "servicePrincipal" else "user"
            ),
            "target_app_id": row["app_id"],
        }
        for row in owners
    ]
    unique = {
        (row["source_id"], row["target_app_id"]): row for row in (*people, *owned)
    }
    return [{**row, "kind": "owns"} for row in unique.values()]


def held_by_control(rows: Iterable[Row], controls: Iterable[Row]) -> list[Row]:
    """Return the powers reached by taking over an identity that holds them.

    Owning an application is enough to add a credential to it and become it,
    and owning the owner is enough for that, so this follows the chain until it
    finds nothing new.
    """
    held: dict[str, dict[str, Row]] = {}
    for row in rows:
        if row["app_id"] and row["route"] != "delegated scope":
            held.setdefault(row["app_id"], {}).setdefault(row["power"], row)
    links = list(controls)
    found: dict[tuple[str, str], Row] = {}
    changed = True
    while changed:
        changed = False
        for link in links:
            for power, origin in list(held.get(link["target_app_id"], {}).items()):
                key = (link["source_id"], power)
                own = held.get(link["source_app_id"], {})
                if key in found or power in own:
                    continue
                row = power_row(
                    {
                        "holder_id": link["source_id"],
                        "holder_app_id": link["source_app_id"],
                        "holder": link["source"],
                        "holder_type": link["source_type"],
                    },
                    power,
                    "control",
                    f"owns {origin['identity']}",
                    origin["reach"],
                    tenant_wide=True,
                    evidence=link["target_app_id"],
                )
                found[key] = row
                if link["source_app_id"]:
                    held.setdefault(link["source_app_id"], {})[power] = row
                changed = True
    return list(found.values())


def held_by_reaching_all(rows: Iterable[Row]) -> list[Row]:
    """Return who can become any application, and so has whatever any one has.

    One row for each, rather than one for every application it could take over.
    """
    listed = list(rows)
    elsewhere: dict[str, set[str]] = {}
    for row in listed:
        if row["app_id"] and row["route"] != "delegated scope":
            elsewhere.setdefault(row["power"], set()).add(row["identity_id"])
    own: dict[str, set[str]] = {}
    for row in listed:
        own.setdefault(row["identity_id"], set()).add(row["power"])
    found: dict[tuple[str, str], Row] = {}
    for row in listed:
        if (
            row["power"] != CREDENTIAL
            or row["reach"] != EVERYTHING
            or row["route"] in ("delegated scope", "control")
        ):
            continue
        for power, holders in elsewhere.items():
            identity = row["identity_id"]
            if power not in own[identity] and holders - {identity}:
                found[identity, power] = {
                    **row,
                    "power": power,
                    "route": "control",
                    "via": f"{row['via']}, over every application in the tenant",
                    "direct": False,
                }
    return list(found.values())


def power_rows(
    ledger: list[Row], controls: list[Row], assess: AssessConfig
) -> list[Row]:
    """Return every power every identity holds, by every route."""
    direct = held_directly(ledger, assess)
    known = [*direct, *held_through_groups(ledger, direct)]
    known += held_indirectly(known)
    known += held_by_control(known, controls)
    return known + held_by_reaching_all(known)


def creations(evidence: Evidence) -> list[Row]:
    """Return what the audit log still says about who created what."""
    return [
        {
            "event_id": row["event_id"],
            "activity": row["activity"],
            "at": row["at"],
            "by_app_id": row["by_app_id"],
            "by_id": row["by_principal_id"] or row["by_user_id"],
            "target_id": text(target.get("id")),
        }
        for row in evidence.of("creation_events")
        for target in row["targets"] or []
        if isinstance(target, Mapping)
    ]


def approvals(assess: AssessConfig) -> list[Row]:
    """Return who Enterprise Security has accepted, and for what."""
    rules = assess.tiers.approved
    return [
        *(
            {"app_id": app_id, "kind": "tier zero holder", "power": ""}
            for app_id in rules.tier_zero_holders
        ),
        *(
            {"app_id": app_id, "kind": "creator", "power": power}
            for app_id, accepted in rules.creators.items()
            for power in accepted
        ),
    ]
