"""A made up tenant with one object for every check the assessment makes.

Nothing in here came from a real tenant. Every identifier is built from a short
name, so a failing test says which object it is about.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

import pytest

from entrascope.assess import collect, surface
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


GRAPH_APP = "00000003-0000-0000-c000-000000000000"
RETIRED_APP = "00000002-0000-0000-c000-000000000000"
DEFAULT_ACCESS = "00000000-0000-0000-0000-000000000000"
GLOBAL_ADMINISTRATOR = "62e90394-69f5-4237-9190-012177145e10"

#: Application permissions the made up Microsoft Graph offers, with the tier the
#: made up dataset gives each. The last is in neither the dataset nor the map.
GRAPH_ROLES = {
    "Application.ReadWrite.OwnedBy": "0",
    "Application.ReadWrite.All": "0",
    "AppRoleAssignment.ReadWrite.All": "0",
    "User.Read.All": "2",
    "Mail.Send": "1",
    "Application.CreateSomethingNew.All": "",
}
GRAPH_SCOPES = ("User.Read", "Application.ReadWrite.All", "Mail.Send")


def offered(value: str, *members: str, enabled: bool = True) -> Payload:
    """Return an app role as a resource describes one."""
    return {
        "id": ident(f"role {value}"),
        "value": value,
        "displayName": f"May {value}",
        "isEnabled": enabled,
        "allowedMemberTypes": list(members or ("Application",)),
    }


def scope(value: str, consent: str = "Admin") -> Payload:
    """Return a delegated scope as a resource describes one."""
    return {
        "id": ident(f"scope {value}"),
        "value": value,
        "adminConsentDisplayName": f"May {value}",
        "isEnabled": True,
        "type": consent,
    }


def assignment(
    holder: str, resource: str, role: str, kind: str = "ServicePrincipal"
) -> Payload:
    """Return an app role assignment."""
    person = kind != "ServicePrincipal"
    return {
        "id": f"{holder}>{resource}>{role}",
        "appRoleId": ident(f"role {role}") if role else DEFAULT_ACCESS,
        "principalId": ident(holder) if person else sp_object(holder),
        "principalDisplayName": holder,
        "principalType": kind,
        "resourceId": sp_object(resource),
        "resourceDisplayName": resource,
        "createdDateTime": days(-100),
    }


def grant(client: str, resource: str, scopes: str, person: str = "") -> Payload:
    """Return a delegated grant, for one person or for the whole tenant."""
    return {
        "id": f"{client}>{resource}>{scopes}",
        "clientId": sp_object(client),
        "resourceId": sp_object(resource),
        "consentType": "Principal" if person else "AllPrincipals",
        "principalId": ident(person) if person else None,
        "scope": scopes,
    }


def role_held(holder: str, role: str, kind: str, where: str = "/") -> Payload:
    """Return a directory role assignment."""
    identifier = sp_object(holder) if kind == "servicePrincipal" else ident(holder)
    return {
        "id": f"{holder}>{role}",
        "roleDefinitionId": role,
        "principalId": identifier,
        "principal": {
            "@odata.type": f"#microsoft.graph.{kind}",
            "displayName": holder,
        },
        "directoryScopeId": where,
    }


def role_definition(
    identifier: str, name: str, *actions: str, own: bool = False
) -> Payload:
    """Return a directory role with the actions inside it."""
    return {
        "id": identifier,
        "displayName": name,
        "isBuiltIn": not own,
        "rolePermissions": [{"allowedResourceActions": list(actions)}],
    }


def dataset() -> bytes:
    """Return a made up tiering dataset, in the shape of the published one."""
    return json.dumps(
        [
            {"id": ident(f"role {name}"), "tier": tier, "assetName": name}
            for name, tier in GRAPH_ROLES.items()
            if tier
        ]
    ).encode()


#: Applications there to hold permissions, clean in every other way.
HOLDERS = ("api", "client", "provisioner", "rogue", "indirect", "roled", "grouped")


def add_permissions(answers: dict[str, list[Payload]]) -> None:
    """Add the applications that hold and offer permissions, and the grants."""
    asks = {
        "client": [
            {
                "resourceAppId": app_id("api"),
                "resourceAccess": [
                    {"id": ident("role documents.write"), "type": "Role"},
                    {"id": ident("role documents.read"), "type": "Role"},
                ],
            },
            {
                "resourceAppId": GRAPH_APP,
                "resourceAccess": [
                    {"id": ident("role Application.ReadWrite.All"), "type": "Role"}
                ],
            },
        ]
    }
    roles = [
        offered("documents.read"),
        offered("documents.write", "Application", "User"),
        offered("documents.everything"),
        offered("documents.admin", enabled=False),
    ]
    scopes = [scope("documents.write", "User"), scope("documents.read", "User")]
    for name in HOLDERS:
        answers["/applications"].append(
            registration(
                name,
                requiredResourceAccess=asks.get(name, []),
                **(
                    {
                        "appRoles": roles,
                        "api": {
                            "requestedAccessTokenVersion": 2,
                            "oauth2PermissionScopes": scopes,
                            "preAuthorizedApplications": [
                                {
                                    "appId": app_id("client"),
                                    "delegatedPermissionIds": [
                                        ident("scope documents.read")
                                    ],
                                }
                            ],
                        },
                    }
                    if name == "api"
                    else {}
                ),
            )
        )
        answers["/servicePrincipals"].append(
            principal(
                name,
                **(
                    {"appRoles": roles, "oauth2PermissionScopes": scopes}
                    if name == "api"
                    else {}
                ),
            )
        )
        answers[f"/applications/{app_object(name)}/owners"] = [user_owner("ada")]
    for row in answers["/servicePrincipals"]:
        if row["displayName"] == "graph":
            row |= {
                "appId": GRAPH_APP,
                "appRoles": [offered(name) for name in GRAPH_ROLES],
                "oauth2PermissionScopes": [scope(name) for name in GRAPH_SCOPES],
            }
    answers["/servicePrincipals"].append(
        principal("retired graph", MICROSOFT, appId=RETIRED_APP)
    )
    held = {
        "client": [
            assignment("client", "api", "documents.write"),
            assignment("client", "api", "documents.admin"),
            assignment("client", "graph", "Mail.Send"),
            assignment("client", "retired graph", "old"),
        ],
        "provisioner": [
            assignment("provisioner", "graph", "Application.ReadWrite.OwnedBy"),
            assignment("provisioner", "graph", "AppRoleAssignment.ReadWrite.All"),
        ],
        "rogue": [
            assignment("rogue", "graph", "Application.ReadWrite.OwnedBy"),
            assignment("rogue", "graph", "AppRoleAssignment.ReadWrite.All"),
            assignment("rogue", "graph", "Application.CreateSomethingNew.All"),
        ],
        "indirect": [
            assignment("indirect", "graph", "AppRoleAssignment.ReadWrite.All")
        ],
    }
    for name, items in held.items():
        answers[f"/servicePrincipals/{sp_object(name)}/appRoleAssignments"] = items
    answers[f"/servicePrincipals/{sp_object('api')}/appRoleAssignedTo"] = [
        *held["client"][:2],
        assignment("ada", "api", "documents.write", "User"),
        assignment("staff", "api", "", "Group"),
    ]
    answers["/oauth2PermissionGrants"] = [
        grant("client", "graph", "User.Read Application.ReadWrite.All", "root"),
        grant("vendor", "graph", "User.Read Mail.Send"),
        grant("client", "api", "documents.read"),
    ]
    creator, custom = ident("application administrator"), ident("custom role")
    answers["/roleManagement/directory/roleDefinitions"] = [
        role_definition(
            GLOBAL_ADMINISTRATOR,
            "Global Administrator",
            "microsoft.directory/applications/allProperties/allTasks",
            "microsoft.directory/roleAssignments/allProperties/allTasks",
        ),
        role_definition(
            creator,
            "Application Administrator",
            "microsoft.directory/applications/create",
            "microsoft.directory/applications/credentials/update",
            "microsoft.directory/servicePrincipals/appRoleAssignedTo/update",
        ),
        role_definition(
            custom,
            "Registrar",
            "microsoft.directory/applications/createAsOwner",
            "microsoft.directory/agentThings/create",
            own=True,
        ),
        role_definition(
            ident("reader role"), "Reader", "microsoft.directory/users/standard/read"
        ),
    ]
    answers["/roleManagement/directory/roleAssignments"] = [
        role_held("root", GLOBAL_ADMINISTRATOR, "user"),
        role_held("roled", custom, "servicePrincipal"),
        role_held("operators", creator, "group"),
        role_held("clean", creator, "servicePrincipal", f"/{app_object('legacy')}"),
    ]
    answers[f"/servicePrincipals/{sp_object('grouped')}/transitiveMemberOf"] = [
        {
            "@odata.type": "#microsoft.graph.group",
            "id": ident("operators"),
            "displayName": "operators",
        }
    ]
    answers[f"/servicePrincipals/{sp_object('provisioner')}/ownedObjects"] = [
        {
            "@odata.type": "#microsoft.graph.application",
            "id": app_object(name),
            "displayName": name,
            "appId": app_id(name),
        }
        for name in ("clean", "expiring")
    ]
    answers["/auditLogs/directoryAudits"] = [
        {
            "id": "event",
            "activityDisplayName": "Add application",
            "activityDateTime": days(-3),
            "initiatedBy": {"app": {"servicePrincipalId": sp_object("provisioner")}},
            "targetResources": [{"id": app_object("legacy")}],
        }
    ]
    answers[f"/users/{ident('root')}"] = [person("root")]


def policy(name: str, state: str = "enabled", **conditions: Any) -> Payload:
    """Return a Conditional Access policy that blocks, for everybody."""
    return {
        "id": ident(name),
        "displayName": name,
        "state": state,
        "conditions": conditions,
        "grantControls": {"operator": "OR", "builtInControls": ["block"]},
    }


EVERYBODY = {"includeUsers": ["All"]}


def add_policies(answers: dict[str, list[Payload]]) -> None:
    """Add policies of every kind that coverage has to tell apart."""
    answers["/identity/conditionalAccess/policies"] = [
        policy(
            "CA001 everything",
            users=EVERYBODY,
            applications={
                "includeApplications": ["All"],
                "excludeApplications": [app_id("legacy"), ident("gone")],
            },
        ),
        policy(
            "CA002 tagged",
            users={"includeGroups": [ident("staff")]},
            applications={
                "applicationFilter": {
                    "mode": "include",
                    "rule": 'CustomSecurityAttribute.Governance_Tier -eq "Standard"',
                }
            },
        ),
        policy(
            "CA003 trial",
            "enabledForReportingButNotEnforced",
            users=EVERYBODY,
            applications={"includeApplications": [app_id("legacy")]},
        ),
        policy(
            "WL001 locations",
            clientApplications={
                "includeServicePrincipals": [sp_object("clean")],
            },
            locations={"includeLocations": ["All"]},
        ),
    ]
    answers["/subscribedSkus"].append(
        {
            "servicePlans": [
                {"servicePlanName": "AAD_WRKLDID_P1", "provisioningStatus": "Success"}
            ]
        }
    )
    for name in ("api", "legacy"):
        for row in answers["/servicePrincipals"]:
            if row["displayName"] == name:
                row["replyUrls"] = ["https://app.example.invalid/callback"]


def add_surface(answers: dict[str, list[Payload]]) -> None:
    """Add one application that is wrong in every way it can be reached."""
    answers["/applications"].append(
        registration(
            "exposed",
            signInAudience="AzureADMultipleOrgs",
            identifierUris=[
                f"api://{app_id('exposed')}",
                "https://api.example.invalid/x",
                "https://elsewhere.test/x",
            ],
            isFallbackPublicClient=True,
            appRoles=[offered("things.read")],
            api={},
            web={
                "redirectUris": [
                    "https://*.example.invalid/back",
                    "http://app.example.invalid/back",
                    "http://localhost:8080/back",
                    "https://gone.example.invalid/back",
                    "https://app.example.invalid/back",
                ],
                "implicitGrantSettings": {"enableAccessTokenIssuance": True},
            },
        )
    )
    answers["/servicePrincipals"].append(
        principal("exposed", appRoleAssignmentRequired=False)
    )
    answers[f"/applications/{app_object('exposed')}/owners"] = [user_owner("ada")]
    answers["/organization"][0]["verifiedDomains"] = [{"name": "example.invalid"}]
    answers["/identityProtection/riskyServicePrincipals"] = [
        {
            "id": sp_object("exposed"),
            "appId": app_id("exposed"),
            "riskState": "atRisk",
            "riskLevel": "high",
        }
    ]
    answers["/reports/servicePrincipalSignInActivities"] = [
        {
            "appId": row["appId"],
            "lastSignInActivity": {
                "lastSignInDateTime": days(
                    -200 if row["displayName"] == "legacy" else -1
                )
            },
        }
        for row in answers["/servicePrincipals"]
        if row["displayName"] != "exposed"
    ]


def resolver(host: str) -> str:
    """Stand in for the name service."""
    return {"gone.example.invalid": "missing", "slow.example.invalid": "unknown"}.get(
        host, "resolves"
    )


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
    add_permissions(answers)
    add_policies(answers)
    add_surface(answers)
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
    tiering: bytes | None = b"",
    now: datetime = NOW,
) -> Path:
    """Collect the made up tenant into a run folder under a home directory."""
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(collect, "fetch", fetcher(answers or graph(), refused or {}))
    monkeypatch.setattr(surface, "look_up", resolver)
    folder, _ = collect.collect_run(
        config,
        preflight(),
        inventory=inventory,
        tiering=dataset() if tiering == b"" else tiering,
        now=now,
    )
    return folder
