"""The custom policies attached to applications, and what each one puts at risk.

A policy changes what a token says, how long it lasts or how it was earned. The
weakness is in the policy. How much it matters depends on everything the
application can do, so each application's whole reach is worked out as well:
every permission it holds, in every form, and every one it offers.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, NamedTuple

from entrascope.assess.store import ABOUT, Evidence, Row
from entrascope.config import AssessConfig, PolicyRules
from entrascope.discovery import strings, text

#: What a time span in a policy looks like, such as 1.02:30:00.
SPAN = re.compile(r"(?:(\d+)\.)?(\d{1,2}):(\d{2}):(\d{2})")

#: Levels and tiers, the most sensitive first.
BY_LEVEL = ("admin", "write", "read")
BY_TIER = ("0", "untiered", "1", "2")

#: Routes that are somebody else's power over this one rather than its own.
NOT_ITS_OWN = ("control",)


class Weakness(NamedTuple):
    """One thing wrong with a policy."""

    risk: str
    detail: str


def minutes(span: str) -> int | None:
    """Return a time span in minutes, or nothing when it is not one."""
    matched = SPAN.fullmatch(span.strip())
    if matched is None:
        return None
    day, hour, minute, _ = (int(part or 0) for part in matched.groups())
    return day * 1440 + hour * 60 + minute


def definition_of(policy: Row, root: str) -> dict[str, Any] | None:
    """Return what a policy says, or nothing when it cannot be read."""
    merged: dict[str, Any] = {}
    parts = strings(policy.get("definition"))
    for part in parts:
        try:
            found = json.loads(part)
        except ValueError:
            return None
        inner = found.get(root) if isinstance(found, dict) else None
        if not isinstance(inner, dict):
            return None
        merged |= inner
    return merged if parts else None


def last_part(name: str) -> str:
    """Return the end of a claim type, which is the part that names the claim."""
    return re.split(r"[/#:]", name.strip().lower())[-1]


def claims_weaknesses(
    found: Mapping[str, Any], rules: PolicyRules, assess: AssessConfig
) -> list[Weakness]:
    """Look for identity claims an application should not trust."""
    _ = assess
    names = rules.names
    weak = []
    for claim in found.get(text(names["claims"])) or []:
        if not isinstance(claim, dict):
            weak.append(Weakness("unreadable", "It holds a claim nobody can read."))
            continue
        issued = {
            last_part(text(claim.get(kind))) for kind in strings(names["claim_types"])
        } & set(rules.identity_claims)
        if not issued:
            continue
        label = ", ".join(sorted(issued))
        origin = text(claim.get(text(names["claim_id"])))
        if claim.get(text(names["claim_value"])) is not None:
            weak.append(
                Weakness("fixed", f"It gives everybody the same value for {label}.")
            )
        elif (
            claim.get(text(names["claim_transformation"]))
            or text(claim.get(text(names["claim_source"]))).lower() == "transformation"
        ):
            weak.append(
                Weakness("derived", f"It builds {label} with a transformation.")
            )
        elif origin.lower() in rules.unverified_attributes:
            weak.append(
                Weakness(
                    "unverified",
                    f"It takes {label} from {origin}, which nobody verifies.",
                )
            )
    return weak


def lifetime_weaknesses(
    found: Mapping[str, Any], rules: PolicyRules, assess: AssessConfig
) -> list[Weakness]:
    """Look for access tokens that last too long to be taken back."""
    span = text(found.get(text(rules.names["access_lifetime"])))
    if not span:
        return []
    length, most = minutes(span), assess.thresholds.max_access_token_minutes
    if length is None:
        return [Weakness("unreadable", f"Its lifetime is {span}.")]
    if length <= most:
        return []
    return [
        Weakness(
            "long lived",
            f"Its access tokens last {length} minutes. The limit is {most}.",
        )
    ]


def issuance_weaknesses(
    found: Mapping[str, Any], rules: PolicyRules, assess: AssessConfig
) -> list[Weakness]:
    """Look for SAML tokens signed in a way that can be forged."""
    _ = assess
    algorithm = text(found.get(text(rules.names["signing_algorithm"])))
    if not algorithm.lower().endswith(rules.weak_algorithms):
        return []
    return [Weakness("weak signature", f"It signs tokens with {last_part(algorithm)}.")]


def realm_weaknesses(
    found: Mapping[str, Any], rules: PolicyRules, assess: AssessConfig
) -> list[Weakness]:
    """Look for federated people signing in without their own identity provider."""
    _ = assess
    allowed = text(found.get(text(rules.names["cloud_password"]))).lower()
    if allowed != "true":
        return []
    return [
        Weakness(
            "password sign in",
            "It lets federated people sign in with a password held in Entra, "
            "past the controls of their own identity provider.",
        )
    ]


READERS: dict[
    str,
    Callable[[Mapping[str, Any], PolicyRules, AssessConfig], list[Weakness]],
] = {
    "claims mapping": claims_weaknesses,
    "token lifetime": lifetime_weaknesses,
    "token issuance": issuance_weaknesses,
    "home realm discovery": realm_weaknesses,
}


def policy_row(
    kind: str,
    policy: Row,
    app_id: str,
    object_id: str,
    settings: Any,
    weak: Sequence[Weakness],
) -> Row:
    """Return one policy where it applies."""
    return {
        "kind": kind,
        "policy_id": text(policy["policy_id"]),
        "name": text(policy["display_name"]) or text(policy["policy_id"]),
        "app_id": app_id,
        "object_id": object_id,
        "settings": settings,
        "weaknesses": [item._asdict() for item in weak],
    }


def token_policies(
    evidence: Evidence, by_object: Mapping[str, str], assess: AssessConfig
) -> list[Row]:
    """Return every policy about tokens, once for each place it applies."""
    rules, rows = assess.policies, []
    for kind, shape in rules.kinds.items():
        attached: dict[str, list[str]] = {}
        for row in evidence.of(shape.targets):
            attached.setdefault(text(row[ABOUT]), []).append(text(row["object_id"]))
        for policy in evidence.of(shape.source):
            found = definition_of(policy, shape.root)
            weak = (
                [Weakness("unreadable", "Its definition cannot be read.")]
                if found is None
                else READERS[kind](found, rules, assess)
            )
            places = [
                (by_object[item], item)
                for item in attached.get(text(policy["policy_id"]), [])
                if item in by_object
            ]
            if shape.tenant_default and policy["tenant_default"]:
                places.append(("", text(policy["policy_id"])))
            rows += [
                policy_row(kind, policy, app_id, object_id, found or {}, weak)
                for app_id, object_id in places
            ]
    return rows


def loosened(
    policy: Row, default: Row, names: Mapping[str, str], shorter: Callable[[str], Any]
) -> list[Weakness]:
    """Return where an exemption asks for less than the tenant's own rule."""
    ours = policy.get("restrictions") or {}
    theirs = default.get(names["application"]) or {}
    weak = []
    for field in (names["secrets"], names["certificates"]):
        exempt = {
            text(item.get(names["restriction"])): item for item in ours.get(field) or []
        }
        for rule in theirs.get(field) or []:
            kind = text(rule.get(names["restriction"]))
            mine = exempt.get(kind)
            if mine is None or rule.get(names["state"], "enabled") != "enabled":
                continue
            if mine.get(names["state"], "enabled") != "enabled":
                weak.append(Weakness("exempt", f"It turns off the {kind} rule."))
                continue
            limit = shorter(text(rule.get(names["lifetime"])))
            asked = shorter(text(mine.get(names["lifetime"])))
            if limit and (asked is None or asked > limit):
                weak.append(
                    Weakness("exempt", f"It allows longer than the {kind} rule.")
                )
    return weak


def management_policies(
    evidence: Evidence,
    by_object: Mapping[str, str],
    assess: AssessConfig,
    days: Callable[[str], int | None],
) -> list[Row]:
    """Return the credential rules made for single applications."""
    names = assess.sources.nested["app_policy"]
    default: Row = next(
        (
            row
            for row in evidence.of("app_management_policy")
            if row.get(names["enabled"])
        ),
        {},
    )
    policies = {
        text(row["policy_id"]): row for row in evidence.of("app_management_policies")
    }
    return [
        policy_row(
            "app management",
            policy,
            by_object[text(row["object_id"])],
            text(row["object_id"]),
            policy["restrictions"] or {},
            loosened(policy, default, names, days) if policy["enabled"] else [],
        )
        for row in evidence.of("app_management_policy_targets")
        if text(row["object_id"]) in by_object
        for policy in [policies.get(text(row[ABOUT]))]
        if policy is not None
    ]


def unlimited(value: Any, rules: PolicyRules) -> bool:
    """Return whether a condition holds nothing back. An absent one does not."""
    given = [item.lower() for item in strings(value)]
    return not given or any(item in rules.unlimited for item in given)


def broad(
    entry: Mapping[str, Any], names: Mapping[str, str], rules: PolicyRules
) -> bool:
    """Return whether a condition set allows any permission to any application."""
    return not entry.get(names["verified_only"]) and all(
        unlimited(entry.get(names[name]), rules)
        for name in (
            "permissions",
            "resource",
            "classification",
            "clients",
            "publishers",
            "tenants",
        )
    )


def consent_users(
    policy_id: str, evidence: Evidence, assess: AssessConfig
) -> list[str]:
    """Return who may consent under a policy."""
    actions = assess.sources.nested["role_permission"]["actions"]
    everybody = any(
        text(item).endswith(f".{policy_id}")
        for row in evidence.of("authorization_policy")
        for item in row["consent_policies"] or []
    )
    roles = {
        text(role["display_name"])
        for role in evidence.of("role_definitions")
        for permission in role.get("permissions") or []
        for action in permission.get(actions) or []
        for matched in [re.fullmatch(assess.policies.consent_action, text(action))]
        if matched is not None and matched["policy"] == policy_id
    }
    return [*(["every member user"] if everybody else []), *sorted(roles)]


def consent_policies(
    evidence: Evidence, app_ids: Iterable[str], assess: AssessConfig
) -> list[Row]:
    """Return the custom rules about who may consent to what.

    Each is a rule of the tenant. One that names an application is listed
    against that application as well.
    """
    rules, names = assess.policies, assess.sources.nested["consent_condition"]
    ours, rows = set(app_ids), []
    for policy in evidence.of("consent_policies"):
        policy_id = text(policy["policy_id"])
        if re.fullmatch(rules.built_in_consent_policy, policy_id):
            continue
        weak: list[Weakness] = []
        includes = policy["includes"]
        if includes is None:
            weak.append(Weakness("unreadable", "Its conditions were not returned."))
        users = ", ".join(consent_users(policy_id, evidence, assess)) or "nobody yet"
        for entry in includes or []:
            if broad(entry, names, rules):
                kind = text(entry.get(names["kind"])) or "any"
                weak.append(
                    Weakness(
                        "any permission",
                        f"It allows consent to every {kind} permission for any "
                        f"application. It can be used by: {users}.",
                    )
                )
        named = {
            text(item)
            for entry in includes or []
            for item in strings(entry.get(names["clients"]))
        } & ours
        settings = {"includes": includes, "excludes": policy["excludes"]}
        rows += [
            policy_row("consent", policy, app_id, policy_id, settings, weak)
            for app_id in ("", *sorted(named))
        ]
    return rows


def unsigned_mapping(evidence: Evidence, subjects: Iterable[Row]) -> list[Row]:
    """Return applications that take mapped claims with no signing key of their own."""
    accepts = {
        text(row["app_id"])
        for row in evidence.of("applications")
        if row["accept_mapped_claims"]
    }
    weak = Weakness(
        "no signing key",
        "It accepts mapped claims without a signing key of its own, so it cannot "
        "tell a token whose claims were changed.",
    )
    policy = {"policy_id": "accepts mapped claims", "display_name": ""}
    return [
        policy_row(
            "claims mapping", policy, row["app_id"], row["object_id"], {}, [weak]
        )
        for row in subjects
        if row["app_id"] in accepts
    ]


def attached_policies(
    evidence: Evidence,
    subjects: Sequence[Row],
    assess: AssessConfig,
    days: Callable[[str], int | None],
) -> list[Row]:
    """Return every custom policy, once for each place it applies."""
    by_object = {
        text(row[name]): text(row["app_id"])
        for row in subjects
        for name in ("application_id", "service_principal_id")
        if row[name]
    }
    return [
        *token_policies(evidence, by_object, assess),
        *management_policies(evidence, by_object, assess, days),
        *consent_policies(evidence, set(by_object.values()), assess),
        *unsigned_mapping(evidence, subjects),
    ]


def weaknesses(attached: Iterable[Row]) -> list[Row]:
    """Return one row for each thing wrong with each attached policy."""
    return [
        {**{key: row[key] for key in row if key != "weaknesses"}, **weak}
        for row in attached
        for weak in row["weaknesses"]
    ]


def first_of(order: Sequence[str], found: Iterable[str]) -> str:
    """Return whichever comes first in an order, or nothing."""
    present = set(found)
    return next((item for item in order if item in present), "")


def reach_rows(
    subjects: Iterable[Row],
    granted: Iterable[Row],
    exposed: Iterable[Row],
    powers: Iterable[Row],
) -> list[Row]:
    """Return everything each application can do, and everything it lets in.

    Every form counts: application permissions, delegated grants, preauthorised
    clients, directory roles, groups and ownership. A request nobody granted
    does not.
    """
    held: dict[str, list[Row]] = {}
    for row in granted:
        if row["form"] != "declared only" and row["holder_app_id"]:
            held.setdefault(row["holder_app_id"], []).append(row)
    offered: dict[str, list[Row]] = {}
    for row in exposed:
        if row["enabled"]:
            offered.setdefault(row["app_id"], []).append(row)
    able: dict[str, set[str]] = {}
    for row in powers:
        if row["app_id"] and row["route"] not in NOT_ITS_OWN:
            able.setdefault(row["app_id"], set()).add(row["power"])
    rows = []
    for subject in subjects:
        app_id = subject["app_id"]
        mine, offers = held.get(app_id, []), offered.get(app_id, [])
        tier = first_of(BY_TIER, (text(row.get("tier")) for row in mine))
        level = first_of(BY_LEVEL, (text(row.get("level")) for row in (*mine, *offers)))
        rows.append(
            {
                "app_id": app_id,
                "object_id": subject["object_id"],
                "grants": len(mine),
                "offers": len(offers),
                "highest_tier": tier,
                "highest_level": level,
                "powers": sorted(able.get(app_id, set())),
                "sensitive": tier == "0" or bool(able.get(app_id)) or level == "admin",
                "permissions": sorted(
                    {
                        *(
                            f"{row['resource']} {row.get('permission') or ''}".strip()
                            + f" ({row['form']})"
                            for row in mine
                        ),
                        *(f"offers {row['value']} ({row['kind']})" for row in offers),
                    }
                ),
            }
        )
    return rows
