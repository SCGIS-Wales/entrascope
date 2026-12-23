"""Conditional Access coverage: which policies target which application.

An application meets Conditional Access twice: as something people sign in to,
and as a workload that signs in as itself. This reads who a policy targets. It
does not simulate a sign in.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, Literal, NamedTuple

from entrascope.assess.classify import FIRST_PARTY
from entrascope.assess.store import Evidence, Row
from entrascope.config import AssessConfig
from entrascope.discovery import text

RESOURCE, WORKLOAD = "resource", "workload"

State = Literal[
    "covered",
    "report only",
    "excluded",
    "not covered",
    "not eligible",
    "not assessed",
]

ENFORCED, REPORTING = "enabled", "enabledForReportingButNotEnforced"

#: What a policy says when it means all of them.
EVERY_APPLICATION, EVERY_WORKLOAD = "All", "ServicePrincipalsInMyTenant"
NOTHING = "None"

GUID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")

#: One word of a filter rule.
TOKEN = re.compile(
    r"""\s*(?:(?P<string>"[^"]*"|'[^']*')|(?P<mark>[()\[\],])|(?P<word>[^\s()\[\],"']+))"""
)

ATTRIBUTE_PREFIX = "customsecurityattribute."

Attributes = Mapping[str, tuple[str, ...]]


def tokens(rule: str) -> list[str] | None:
    """Split a filter rule into words, or give up on it."""
    found, position = [], 0
    while position < len(rule.rstrip()):
        matched = TOKEN.match(rule, position)
        if matched is None:
            return None
        found.append(matched.group().strip())
        position = matched.end()
    return found


def unquoted(word: str) -> str:
    """Return a value without its quotation marks, ready to compare."""
    return word.strip("\"'").lower()


#: How each operator compares what an application has with what was asked for.
OPERATORS: dict[str, Callable[[tuple[str, ...], tuple[str, ...]], bool]] = {
    "-eq": lambda has, asked: any(item == asked[0] for item in has),
    "-ne": lambda has, asked: all(item != asked[0] for item in has),
    "-in": lambda has, asked: any(item in asked for item in has),
    "-notin": lambda has, asked: all(item not in asked for item in has),
    "-contains": lambda has, asked: any(asked[0] in item for item in has),
    "-notcontains": lambda has, asked: all(asked[0] not in item for item in has),
    "-startswith": lambda has, asked: any(item.startswith(asked[0]) for item in has),
    "-notstartswith": lambda has, asked: all(
        not item.startswith(asked[0]) for item in has
    ),
    "-endswith": lambda has, asked: any(item.endswith(asked[0]) for item in has),
    "-notendswith": lambda has, asked: all(not item.endswith(asked[0]) for item in has),
}


def matches(rule: str, attributes: Attributes) -> bool | None:
    """Return whether an application filter matches, or nothing if unreadable.

    Guessing would report an application as covered when it may not be, so a
    rule that uses anything this does not know has no answer.
    """
    words = tokens(rule)
    if not words:
        return None
    try:
        answer, rest = either(words, attributes)
    except IndexError, KeyError, ValueError:
        return None
    return None if rest else answer


def either(words: list[str], attributes: Attributes) -> tuple[bool, list[str]]:
    """Read one or more parts joined by or."""
    answer, rest = both(words, attributes)
    while rest and rest[0].lower() in ("-or", "or"):
        other, rest = both(rest[1:], attributes)
        answer = answer or other
    return answer, rest


def both(words: list[str], attributes: Attributes) -> tuple[bool, list[str]]:
    """Read one or more parts joined by and."""
    answer, rest = part(words, attributes)
    while rest and rest[0].lower() in ("-and", "and"):
        other, rest = part(rest[1:], attributes)
        answer = answer and other
    return answer, rest


def part(words: list[str], attributes: Attributes) -> tuple[bool, list[str]]:
    """Read one comparison, one group in brackets, or either negated."""
    first = words[0].lower()
    if first in ("-not", "not"):
        answer, rest = part(words[1:], attributes)
        return not answer, rest
    if first == "(":
        answer, rest = either(words[1:], attributes)
        if rest[0] != ")":
            raise ValueError(rest[0])
        return answer, rest[1:]
    if not first.startswith(ATTRIBUTE_PREFIX):
        raise ValueError(words[0])
    compare = OPERATORS[words[1].lower()]
    asked, rest = values(words[2:])
    has = attributes.get(first.removeprefix(ATTRIBUTE_PREFIX), ())
    return compare(has, asked), rest


def values(words: list[str]) -> tuple[tuple[str, ...], list[str]]:
    """Read one value, or a list of them in square brackets."""
    if words[0] != "[":
        return (unquoted(words[0]),), words[1:]
    end = words.index("]")
    listed = tuple(unquoted(word) for word in words[1:end] if word != ",")
    if not listed:
        raise ValueError("an empty list")
    return listed, words[end + 1 :]


def flattened(attributes: Any) -> dict[str, tuple[str, ...]]:
    """Return the attributes of an application by the name a rule uses."""
    if not isinstance(attributes, Mapping):
        return {}
    return {
        f"{group}_{name}".lower(): tuple(
            text(item).lower()
            for item in (value if isinstance(value, list) else [value])
        )
        for group, members in attributes.items()
        if isinstance(members, Mapping)
        for name, value in members.items()
        if "@odata" not in name
    }


class Target(NamedTuple):
    """Who one policy names, in one of the two roles."""

    everything: str
    included: tuple[str, ...]
    excluded: tuple[str, ...]
    rule: str
    rule_excludes: bool


class Policy(NamedTuple):
    """One Conditional Access policy, as far as coverage needs it."""

    policy_id: str
    name: str
    state: str
    controls: tuple[str, ...]
    users: str
    conditions: str
    targets: Mapping[str, Target]


def target(
    block: Mapping[str, Any], include: str, exclude: str, rule: str, everything: str
) -> Target:
    """Read who one part of a policy names."""
    filtered = block.get(rule) or {}
    return Target(
        everything=everything,
        included=tuple(text(item).lower() for item in block.get(include) or []),
        excluded=tuple(text(item).lower() for item in block.get(exclude) or []),
        rule=text(filtered.get("rule")),
        rule_excludes=text(filtered.get("mode")).lower() == "exclude",
    )


def described_users(users: Mapping[str, Any]) -> str:
    """Say which people a policy is for, by kind and number."""
    parts = []
    if "All" in (users.get("includeUsers") or []):
        parts.append("all users")
    for key, label in (
        ("includeUsers", "users"),
        ("includeGroups", "groups"),
        ("includeRoles", "roles"),
    ):
        named = [item for item in users.get(key) or [] if item not in ("All", NOTHING)]
        if named:
            parts.append(f"{len(named)} {label}")
    if users.get("includeGuestsOrExternalUsers"):
        parts.append("guests")
    return ", ".join(parts)


def described_conditions(conditions: Mapping[str, Any]) -> str:
    """Name the conditions a policy only applies under."""
    limits = {
        "locations": "locations",
        "platforms": "platforms",
        "devices": "devices",
        "signInRiskLevels": "sign in risk",
        "userRiskLevels": "user risk",
        "servicePrincipalRiskLevels": "service principal risk",
    }
    return ", ".join(label for key, label in limits.items() if conditions.get(key))


def read_policy(row: Row) -> Policy:
    """Read one policy as Microsoft Graph describes it."""
    conditions = row.get("conditions") or {}
    grant = row.get("grant_controls") or {}
    strength = grant.get("authenticationStrength")
    controls = (
        *(text(item) for item in grant.get("builtInControls") or []),
        *(text(item) for item in grant.get("customAuthenticationFactors") or []),
        *(("terms of use",) if grant.get("termsOfUse") else ()),
        *(("authentication strength",) if strength else ()),
    )
    workload = conditions.get("clientApplications") or {}
    users = described_users(conditions.get("users") or {})
    targets = {}
    clients = target(
        workload,
        "includeServicePrincipals",
        "excludeServicePrincipals",
        "servicePrincipalFilter",
        EVERY_WORKLOAD,
    )
    if clients.included or clients.rule:
        targets[WORKLOAD] = clients
    elif users:
        targets[RESOURCE] = target(
            conditions.get("applications") or {},
            "includeApplications",
            "excludeApplications",
            "applicationFilter",
            EVERY_APPLICATION,
        )
    return Policy(
        policy_id=text(row["policy_id"]),
        name=text(row["display_name"]),
        state=text(row["state"]),
        controls=controls,
        users=users,
        conditions=described_conditions(conditions),
        targets=targets,
    )


#: What a policy does about one application.
Verdict = Literal["applies", "excluded", "no", "unknown"]


def verdict(
    policy: Policy, role: str, names: frozenset[str], attributes: Attributes | None
) -> Verdict:
    """Return whether a policy applies to an application in one role."""
    aimed = policy.targets.get(role)
    if aimed is None:
        return "no"
    everything = aimed.everything.lower() in aimed.included
    listed = everything or bool(names & set(aimed.included))
    if names & set(aimed.excluded):
        return "excluded" if everything else "no"
    if aimed.rule:
        hit = None if attributes is None else matches(aimed.rule, attributes)
        if aimed.rule_excludes:
            if hit is None and listed:
                return "unknown"
            if hit:
                return "excluded" if everything else "no"
        elif not listed:
            return "unknown" if hit is None else "applies" if hit else "no"
    return "applies" if listed else "no"


def signs_users_in(subject: Row, application: Row, principal: Row) -> bool:
    """Return whether people sign in to an application."""
    return bool(subject["service_principal_id"]) and bool(
        any(
            application.get(name)
            for name in (
                "web_redirect_uris",
                "spa_redirect_uris",
                "public_redirect_uris",
            )
        )
        or application.get("scopes")
        or principal.get("reply_urls")
        or principal.get("scopes")
        or principal.get("sso_mode")
    )


def eligible(role: str, subject: Row, application: Row, principal: Row) -> bool:
    """Return whether Conditional Access can target an application in one role.

    Workload policies reach only service principals registered in this tenant
    for this tenant alone.
    """
    if role == RESOURCE:
        return subject["class"] != "managed-identity" and signs_users_in(
            subject, application, principal
        )
    return (
        subject["class"] == "own-application"
        and bool(subject["single_tenant"])
        and bool(subject["service_principal_id"])
    )


def decided(verdicts: Mapping[str, Verdict], policies: Mapping[str, Policy]) -> State:
    """Work out one coverage state from what every policy does."""

    def having(wanted: Verdict, state: str) -> bool:
        return any(
            answer == wanted
            and policies[item].state == state
            and bool(policies[item].controls)
            for item, answer in verdicts.items()
        )

    if having("applies", ENFORCED):
        return "covered"
    if having("unknown", ENFORCED):
        return "not assessed"
    if having("excluded", ENFORCED):
        return "excluded"
    if having("applies", REPORTING):
        return "report only"
    return "not covered"


def incomplete_sets(applied: Iterable[Policy], assess: AssessConfig) -> list[str]:
    """Return the policy sets an application is only partly in."""
    names = [policy.name for policy in applied if policy.state == ENFORCED]
    found = []
    for title, patterns in assess.thresholds.policy_sets.items():
        inside = [any(re.search(item, name) for name in names) for item in patterns]
        if any(inside) and not all(inside):
            found.append(title)
    return found


def coverage_rows(
    evidence: Evidence,
    principals: Iterable[Row],
    subjects: Iterable[Row],
    assess: AssessConfig,
) -> list[Row]:
    """Return the coverage of every application, in each of its two roles."""
    policies = {
        policy.policy_id: policy
        for policy in map(read_policy, evidence.of("conditional_access_policies"))
    }
    readable = evidence.usable("conditional_access_policies")
    attributes = (
        {
            text(row["object_id"]): flattened(row["attributes"])
            for row in evidence.of("security_attributes")
        }
        if evidence.usable("security_attributes")
        else None
    )
    applications = {text(row["app_id"]): row for row in evidence.of("applications")}
    by_app = {
        text(row["app_id"]): row for row in principals if row["class"] != FIRST_PARTY
    }

    def covered(subject: Row, role: str) -> Row:
        app_id = text(subject["app_id"])
        object_id = text(subject["service_principal_id"])
        names = frozenset({app_id.lower(), object_id.lower()})
        own = None if attributes is None else attributes.get(object_id, {})
        base = {"app_id": app_id, "object_id": object_id, "role": role}
        if not eligible(
            role, subject, applications.get(app_id, {}), by_app.get(app_id, {})
        ):
            return {**base, "state": "not eligible"}
        if not readable:
            return {**base, "state": "not assessed"}
        verdicts = {
            item: verdict(policy, role, names, own) for item, policy in policies.items()
        }
        applied = [
            policies[item] for item, said in verdicts.items() if said == "applies"
        ]
        live = [policy for policy in applied if policy.state != "disabled"]
        return {
            **base,
            "state": decided(verdicts, policies),
            "policies": [policy.name for policy in live],
            "controls": sorted({item for policy in live for item in policy.controls}),
            "users": sorted({policy.users for policy in live if policy.users}),
            "conditions": sorted(
                {policy.conditions for policy in live if policy.conditions}
            ),
            "excluded_by": [
                policies[item].name
                for item, said in verdicts.items()
                if said == "excluded" and policies[item].state != "disabled"
            ],
            "incomplete_sets": incomplete_sets(applied, assess),
        }

    return [
        covered(subject, role) for subject in subjects for role in (RESOURCE, WORKLOAD)
    ]


def policy_rows(evidence: Evidence, known: Iterable[str]) -> list[Row]:
    """Return every policy, with the names in it that are not in this tenant."""
    present = {item.lower() for item in known}

    def stale(aimed: Sequence[Target]) -> list[str]:
        return sorted(
            {
                item
                for one in aimed
                for item in (*one.included, *one.excluded)
                if GUID.fullmatch(item) and item not in present
            }
        )

    return [
        {
            "policy_id": policy.policy_id,
            "name": policy.name,
            "state": policy.state,
            "controls": policy.controls,
            "users": policy.users,
            "conditions": policy.conditions,
            "targets": sorted(policy.targets),
            "stale": stale(tuple(policy.targets.values())),
        }
        for policy in map(read_policy, evidence.of("conditional_access_policies"))
    ]


def licence_control(evidence: Evidence, assess: AssessConfig) -> list[Row]:
    """Say whether the tenant may target workload identities at all."""
    if not evidence.usable("subscribed_skus"):
        return []
    names = assess.sources.nested["sku"]
    held = {
        text(plan.get(names["plan"]))
        for sku in evidence.of("subscribed_skus")
        for plan in sku.get(names["plans"]) or []
        if text(plan.get(names["status"])).lower() != "disabled"
    }
    licensed = bool(held & set(assess.thresholds.workload_identity_plans))
    return [
        {
            "name": "workload identity policies",
            "value": licensed,
            "detail": (
                "The tenant is licensed for them."
                if licensed
                else "The tenant has no licence for workload identity policies."
            ),
        }
    ]
