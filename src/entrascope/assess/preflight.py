"""Preflight: who this is, what it may read, and that it can change nothing.

The assessment runs as an identity of its own. An application identity holding
any permission that changes something is refused, because a read only tool that
could write is one stolen credential away from being the problem it reports.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, NamedTuple

from azure.core.credentials import TokenCredential

from entrascope.assess.collect import ask, canary_statuses, require_sdk, status_of
from entrascope.capabilities import (
    ROLES_CLAIM,
    SCOPES_CLAIM,
    TENANT_CLAIM,
    acts_as_the_user,
    claim_values,
    decode_claims,
    grant_command,
    licence_tier,
)
from entrascope.config import AssessSources, Config, load_assess_config
from entrascope.credentials import resolve_auth
from entrascope.discovery import pluck, text
from entrascope.doctor import check_network, check_token
from entrascope.logger import get_logger
from entrascope.models import (
    AuthContext,
    AuthSource,
    CheckResult,
    CredentialError,
    GraphReply,
    SourceStatus,
)

log = get_logger(__name__)

#: Claims read from the assessor's own token.
DIRECTORY_ROLES_CLAIM = "wids"
OBJECT_CLAIM = "oid"

#: What to do about a source that did not answer.
REMEDIATION = {
    "denied": "Grant {permission} to the assessor.",
    "unlicensed": "Needs {licence}. The checks that use it are not assessed.",
    "unproven": (
        "Grant {permission} and the Attribute Assignment Reader role, or accept "
        "that attribute based checks are not assessed."
    ),
    "failed": "Run preflight again. If it persists, run with --verbose.",
}


class Preflight(NamedTuple):
    """Everything preflight established, for the report and for collection."""

    results: tuple[CheckResult, ...]
    context: AuthContext
    credential: TokenCredential
    tenant_id: str
    tenant_name: str
    licence: str
    delegated: bool
    permissions: tuple[str, ...]
    statuses: tuple[SourceStatus, ...]
    #: Why the run is refused, or nothing when it is not.
    refused: str = ""


def is_delegated(claims: Mapping[str, Any]) -> bool:
    """Return whether a token acts for a signed in person.

    Read from the token rather than from the credential source, because the
    default source can produce either kind.
    """
    return bool(claim_values(claims, SCOPES_CLAIM))


def changes_something(permissions: Iterable[str], config: Config) -> tuple[str, ...]:
    """Return the permissions that are not provably read only."""
    harmless = re.compile(config.capabilities.assess.read_only_permission)
    return tuple(sorted({name for name in permissions if not harmless.fullmatch(name)}))


def unexpected_roles(roles: Iterable[str], config: Config) -> tuple[str, ...]:
    """Return the directory roles outside the read only ones."""
    allowed = {role.lower() for role in config.capabilities.assess.read_only_roles}
    return tuple(sorted({role for role in roles if role.lower() not in allowed}))


def named_roles(
    assignments: Sequence[GraphReply],
    resources: Sequence[GraphReply],
    sources: AssessSources,
) -> tuple[str, ...]:
    """Name every application permission the assessor holds, on any resource.

    A role that cannot be named is returned as its identifier, which no read
    only pattern matches, so it refuses the run rather than passing unseen.
    """
    held = sources.sources["assessor_assignments"].columns
    offered = sources.sources["assessor_resources"].columns
    entry = sources.nested["permission"]
    names = {
        (
            text(pluck(row, offered["resource_id"])),
            text(role.get(entry["permission_id"])),
        ): text(role.get(entry["value"]))
        for reply in resources
        for row in reply.rows
        for role in pluck(row, offered["app_roles"]) or []
    }
    return tuple(
        names.get((resource, role))
        or f"{text(pluck(row, held['resource_name']))} {role}"
        for reply in assignments
        for row in reply.rows
        for resource in [text(pluck(row, held["resource_id"]))]
        for role in [text(pluck(row, held["role_id"]))]
    )


def check_read_only(
    config: Config,
    credential: TokenCredential,
    sources: AssessSources,
    claims: Mapping[str, Any],
) -> tuple[CheckResult, str]:
    """Prove that an application identity can change nothing.

    The token lists what it holds on Microsoft Graph. Its own assignments are
    read as well, because a permission on another resource is not in the token.
    """
    name = "assessor is read only"
    own = text(claims.get(OBJECT_CLAIM))
    assignments = ask(config, credential, sources, "assessor_assignments", [own])
    roles = ask(config, credential, sources, "assessor_roles", [own])
    resource_key = sources.sources["assessor_assignments"].columns["resource_id"]
    resources = ask(
        config,
        credential,
        sources,
        "assessor_resources",
        [text(pluck(row, resource_key)) for item in assignments for row in item.rows],
    )
    role_key = sources.sources["assessor_roles"].columns["role_id"]
    offending = (
        *changes_something(
            (
                *claim_values(claims, ROLES_CLAIM),
                *named_roles(assignments, resources, sources),
            ),
            config,
        ),
        *(
            f"directory role {role}"
            for role in unexpected_roles(
                (
                    *claim_values(claims, DIRECTORY_ROLES_CLAIM),
                    *(
                        text(pluck(row, role_key))
                        for item in roles
                        for row in item.rows
                    ),
                ),
                config,
            )
        ),
    )
    if offending:
        reason = (
            "The assessor holds permissions that are not read only: "
            f"{', '.join(offending)}."
        )
        return (
            CheckResult(
                check=name,
                passed=False,
                detail=reason,
                remediation=(
                    "Use a dedicated application that holds only the read "
                    "permissions the assessment lists. The provisioner is never "
                    "the assessor."
                ),
                docs_url=config.capabilities.assess.docs_url,
            ),
            reason,
        )
    unread = [
        item
        for source, replies in (
            ("assessor_assignments", assignments),
            ("assessor_roles", roles),
        )
        for item in [status_of(source, replies, sources)]
        if not replies or item.state != "collected"
    ]
    if unread:
        return (
            CheckResult(
                check=name,
                passed=False,
                detail=(
                    "The token holds only read permissions on Microsoft Graph. "
                    "What the assessor holds elsewhere could not be read."
                ),
                remediation="Grant "
                + " and ".join(sorted({item.permission for item in unread}))
                + ".",
            ),
            "",
        )
    return (
        CheckResult(
            check=name, passed=True, detail="Every permission it holds only reads."
        ),
        "",
    )


def check_delegated() -> CheckResult:
    """Say what a developer session means for the assessment."""
    return CheckResult(
        check="assessor is read only",
        passed=True,
        detail=(
            "Warning: this is a signed in person, not the assessor. It may hold "
            "more than read access. Every request made here only reads."
        ),
    )


def check_permissions_held(
    config: Config, claims: Mapping[str, Any], context: AuthContext, delegated: bool
) -> CheckResult:
    """Say which of the assessment's permissions the token lacks."""
    acting = acts_as_the_user(claims, config) if delegated else ""
    held = {
        value.lower()
        for value in claim_values(claims, SCOPES_CLAIM if delegated else ROLES_CLAIM)
    }
    wanted = config.capabilities.assess.permissions
    absent = [item for item in wanted if item.name.lower() not in held]
    if not absent or acting:
        return CheckResult(
            check="assessment permissions",
            passed=True,
            detail=(
                f"The token carries {acting}. The sources below show what that reaches."
                if acting and absent
                else f"All {len(wanted)} permissions are held."
            ),
        )
    return CheckResult(
        check="assessment permissions",
        passed=False,
        detail="Missing " + ", ".join(item.name for item in absent) + ".",
        remediation=(
            "Sign in with an identity that holds them."
            if delegated
            else grant_command(absent, config, context.client_id or "<client-id>")
        ),
        docs_url=config.capabilities.assess.docs_url,
    )


def check_source(status: SourceStatus) -> CheckResult:
    """Turn what became of one source into a line of the report."""
    if status.state == "collected":
        return CheckResult(
            check=f"source {status.source}", passed=True, detail="Readable."
        )
    advice = REMEDIATION.get(status.state, REMEDIATION["failed"])
    return CheckResult(
        check=f"source {status.source}",
        passed=False,
        detail=f"{status.state.capitalize()}. {status.detail}",
        remediation=advice.format(permission=status.permission, licence=status.licence),
    )


def first_row(replies: Mapping[str, GraphReply], name: str) -> dict[str, object]:
    """Return the first row a canary gave, or nothing."""
    reply = replies.get(name)
    return reply.rows[0] if reply is not None and reply.rows else {}


def run_preflight(
    config: Config,
    *,
    requested: AuthSource | None = None,
    named: str | None = None,
) -> Preflight:
    """Authenticate, prove the identity harmless, and try every kind of source."""
    require_sdk()
    sources = load_assess_config(config).sources
    context, credential = resolve_auth(config, requested, named=named)
    token_result, token = check_token(config, credential, context)
    if not token:
        raise CredentialError(
            f"{token_result.detail}\n  {token_result.remediation}".rstrip()
        )
    claims = decode_claims(token)
    delegated = is_delegated(claims)
    read_only, refused = (
        (check_delegated(), "")
        if delegated
        else check_read_only(config, credential, sources, claims)
    )
    statuses, replies = canary_statuses(config, credential, sources)
    tenant = sources.nested["tenant"]
    organisation = first_row(replies, "organization")
    skus = replies["subscribed_skus"].rows
    licence = licence_tier(skus, config)
    tenant_id = text(claims.get(TENANT_CLAIM)) or text(
        organisation.get(tenant["tenant_id"])
    )
    name = text(organisation.get(tenant["display_name"]))
    results = (
        check_network(config),
        token_result,
        CheckResult(
            check="tenant",
            passed=bool(tenant_id),
            detail=f"{name or 'Unnamed tenant'} {tenant_id}".strip(),
        ),
        read_only,
        check_permissions_held(config, claims, context, delegated),
        CheckResult(
            check="licence tier",
            passed=True,
            detail=(
                f"The tenant reports {licence}."
                if skus
                else "The tenant reported no licences, or they could not be read."
            ),
        ),
        *(check_source(status) for status in statuses),
    )
    return Preflight(
        results=results,
        context=context,
        credential=credential,
        tenant_id=tenant_id,
        tenant_name=name,
        licence=licence,
        delegated=delegated,
        permissions=claim_values(claims, SCOPES_CLAIM if delegated else ROLES_CLAIM),
        statuses=statuses,
        refused=refused,
    )
