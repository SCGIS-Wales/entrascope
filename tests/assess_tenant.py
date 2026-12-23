"""A made up tenant with one object for every check the assessment makes.

Nothing in here came from a real tenant. Every identifier is built from a short
name, so a failing test says which object it is about.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

import pytest

from entrascope.assess import collect
from entrascope.assess.preflight import Preflight
from entrascope.config import Config
from entrascope.models import AuthContext, GraphRead, GraphReply

#: When the made up tenant is collected.
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

Payload = dict[str, Any]


def ident(name: str) -> str:
    """Return the identifier of something, from its short name."""
    return str(uuid5(NAMESPACE_DNS, f"{name}.example.invalid"))


TENANT = ident("tenant")
MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
OTHER_TENANT = ident("another tenant")


def app_id(name: str) -> str:
    """Return the application identifier of a made up application."""
    return ident(f"{name}/app")


def app_object(name: str) -> str:
    """Return the object identifier of its registration."""
    return ident(f"{name}/application")


def sp_object(name: str) -> str:
    """Return the object identifier of its service principal."""
    return ident(f"{name}/principal")


def days(number: int) -> str:
    """Return a Graph timestamp this many days from the collection."""
    return (NOW + timedelta(days=number)).strftime("%Y-%m-%dT%H:%M:%SZ")


def credential(name: str, start: int, end: int, **more: Any) -> Payload:
    """Return a credential valid between two days."""
    return {
        "keyId": ident(name),
        "displayName": name,
        "startDateTime": days(start),
        "endDateTime": days(end),
        **more,
    }


def registration(name: str, **more: Any) -> Payload:
    """Return an application registration with nothing wrong with it."""
    return {
        "id": app_object(name),
        "appId": app_id(name),
        "displayName": name,
        "createdDateTime": days(-400),
        "signInAudience": "AzureADMyOrg",
        "servicePrincipalLockConfiguration": {"isEnabled": True},
        "api": {"requestedAccessTokenVersion": 2},
        **more,
    }


def principal(name: str, owner: str = TENANT, **more: Any) -> Payload:
    """Return a service principal with nothing wrong with it."""
    return {
        "id": sp_object(name),
        "appId": app_id(name),
        "displayName": name,
        "createdDateTime": days(-400),
        "servicePrincipalType": "Application",
        "appOwnerOrganizationId": owner,
        "accountEnabled": True,
        "appRoleAssignmentRequired": True,
        "signInAudience": "AzureADMyOrg",
        **more,
    }


def user_owner(name: str) -> Payload:
    """Return a person as Graph lists them among owners."""
    return {
        "@odata.type": "#microsoft.graph.user",
        "id": ident(name),
        "displayName": name,
    }


def person(name: str, *, enabled: bool = True, guest: bool = False) -> Payload:
    """Return a person as Graph describes one."""
    return {
        "id": ident(name),
        "displayName": name,
        "userPrincipalName": f"{name}@example.invalid",
        "accountEnabled": enabled,
        "userType": "Guest" if guest else "Member",
    }


def graph() -> dict[str, list[Payload]]:
    """Return what the made up tenant answers, by path."""
    signing = {"customKeyIdentifier": "c2FtbA==", "usage": "Sign", "type": "X509"}
    answers: dict[str, list[Payload]] = {
        "/applications": [
            registration(
                "clean",
                uniqueName="clean-prod-APP00001",
                keyCredentials=[credential("clean-cert", -30, 300, usage="Verify")],
            ),
            registration(
                "legacy",
                passwordCredentials=[
                    credential("legacy-old", -900, -400, hint="abc"),
                    credential("legacy-long", -100, 700),
                ],
                servicePrincipalLockConfiguration=None,
            ),
            registration("claimed", uniqueName="claimed-prod-APP00003"),
            registration(
                "abandoned",
                passwordCredentials=[credential("abandoned-only", -400, -10)],
            ),
            registration(
                "expiring",
                keyCredentials=[credential("expiring-cert", -300, 20, usage="Verify")],
            ),
            registration("saml"),
            registration("headless"),
        ],
        "/servicePrincipals": [
            principal("clean"),
            principal(
                "legacy", passwordCredentials=[credential("legacy-hidden", -20, 60)]
            ),
            principal("claimed"),
            principal("abandoned"),
            principal("expiring"),
            principal(
                "saml",
                preferredSingleSignOnMode="saml",
                keyCredentials=[
                    credential("saml-sign", -1100, -5, **signing),
                    credential(
                        "saml-verify", -1100, -5, **signing | {"usage": "Verify"}
                    ),
                ],
                passwordCredentials=[
                    credential("saml-password", -1100, -5)
                    | {"customKeyIdentifier": "c2FtbA=="}
                ],
            ),
            principal("vendor", OTHER_TENANT),
            principal("orphan"),
            principal("graph", MICROSOFT),
            principal(
                "machine",
                servicePrincipalType="ManagedIdentity",
                keyCredentials=[credential("machine-cert", -400, -269)],
            ),
        ],
        "/organization": [{"id": TENANT, "displayName": "Example tenant"}],
        "/subscribedSkus": [{"skuPartNumber": "AAD_PREMIUM_P2"}],
        "/reports/appCredentialSignInActivities": [
            {
                "keyId": ident("expiring-cert"),
                "signInActivity": {"lastSignInDateTime": days(-1)},
            },
            {
                "keyId": ident("clean-cert"),
                "signInActivity": {"lastSignInDateTime": days(-1)},
            },
        ],
        "/policies/defaultAppManagementPolicy": [
            {
                "isEnabled": True,
                "applicationRestrictions": {
                    "passwordCredentials": [
                        {"restrictionType": "passwordAddition", "maxLifetime": None},
                        {"restrictionType": "passwordLifetime", "maxLifetime": "P90D"},
                    ]
                },
            }
        ],
    }
    answers["/policies/authorizationPolicy"] = [
        {
            "defaultUserRolePermissions": {
                "allowedToCreateApps": True,
                "permissionGrantPoliciesAssigned": [
                    "managePermissionGrantsForSelf.microsoft-user-default-low"
                ],
            }
        }
    ]
    for row in answers["/servicePrincipals"]:
        if row["displayName"] == "clean":
            row["customSecurityAttributes"] = {"Governance": {"Tier": "Standard"}}
    for name in ("clean", "claimed", "abandoned", "expiring", "saml"):
        answers[f"/applications/{app_object(name)}/owners"] = [user_owner("ada")]
    answers[f"/applications/{app_object('legacy')}/owners"] = [
        user_owner("left"),
        user_owner("visitor"),
        {
            "@odata.type": "#microsoft.graph.servicePrincipal",
            "id": sp_object("clean"),
            "displayName": "clean",
        },
    ]
    for name, item in {
        "ada": person("ada"),
        "left": person("left", enabled=False),
        "visitor": person("visitor", guest=True),
    }.items():
        answers[f"/users/{ident(name)}"] = [item]
    return answers


def fetcher(
    answers: Mapping[str, Sequence[Payload]], refused: Mapping[str, GraphReply]
) -> Callable[..., tuple[GraphReply, ...]]:
    """Return a stand in for graph_sdk.fetch that answers from a dictionary."""

    def one(read: GraphRead) -> GraphReply:
        if read.path in refused:
            return refused[read.path]._replace(key=read.key)
        if read.path not in answers and read.single:
            return GraphReply(read.key, status=404, code="NotFound")
        return GraphReply(read.key, tuple(answers.get(read.path, ())))

    def fetch(
        config: Config,
        credential: Any,
        reads: Sequence[GraphRead],
        settings: Any,
        *,
        batched: bool = False,
    ) -> tuple[GraphReply, ...]:
        return tuple(one(read) for read in reads)

    return fetch


def preflight() -> Preflight:
    """Return a preflight that found nothing wrong."""
    return Preflight(
        results=(),
        context=AuthContext("default", "application", TENANT, "assessor", "a test"),
        credential=None,  # type: ignore[arg-type]
        tenant_id=TENANT,
        tenant_name="Example tenant",
        licence="P2",
        delegated=False,
        permissions=(),
        statuses=(),
    )


#: The inventory of the made up tenant, in the shape unity.read_inventory gives.
INVENTORY: tuple[dict[str, str], ...] = (
    {
        "app_id": app_id("clean"),
        "unique_name": "clean-prod-APP00001",
        "tenant_id": TENANT,
        "company_app_id": "APP00001",
    },
)


def collected(
    config: Config,
    monkeypatch: pytest.MonkeyPatch,
    home: Path,
    *,
    answers: Mapping[str, Sequence[Payload]] | None = None,
    refused: Mapping[str, GraphReply] | None = None,
    inventory: tuple[dict[str, str], ...] | None = INVENTORY,
    now: datetime = NOW,
) -> Path:
    """Collect the made up tenant into a run folder under a home directory."""
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(collect, "fetch", fetcher(answers or graph(), refused or {}))
    folder, _ = collect.collect_run(config, preflight(), inventory=inventory, now=now)
    return folder
