"""Wrong answers a review found: gaps taken for passes, and risks left out."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from fastmcp import Client, FastMCP

from entrascope.assess import retirement
from entrascope.assess.analyse import analyse_run, ledger_of, view
from entrascope.assess.decision import decide
from entrascope.assess.drift import drift
from entrascope.cli import cli
from entrascope.config import Config, load_assess_config
from entrascope.mcp_tools import register_assess_tools
from entrascope.models import ConfigError, GraphReply
from tests.assess_tenant import (
    NOW,
    app_id,
    app_object,
    collected,
    graph,
    ident,
    registration,
    role_definition,
    role_held,
    sp_object,
)
from tests.test_assess_permissions import found, table
from tests.test_assess_policies import attach, planted, saying

DENIED = GraphReply("", status=403, code="Denied", message="no")
FAILED = GraphReply("", status=500, code="Broken", message="try later")
UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
ROLES = "/roleManagement/directory/roleDefinitions"
ASSIGNED = "/roleManagement/directory/roleAssignments"
CONSENT = "/policies/permissionGrantPolicies"


def analysed(
    config: Config, monkeypatch: pytest.MonkeyPatch, home: Path, **more: Any
) -> Path:
    """Collect and analyse a made up tenant."""
    folder = collected(config, monkeypatch, home, **more)
    analyse_run(folder, config)
    return folder


def unseen(folder: Path, check: str) -> set[str]:
    """Return the application IDs one check could not be made for."""
    return {
        row["app_id"]
        for row in table(folder, "not_assessed")
        if row["check_id"] == check
    }


def test_a_tier_zero_role_held_directly_is_found(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A role that creates nothing is tier 0 all the same."""
    answers, role = graph(), ident("credential keeper")
    answers[ROLES].append(
        role_definition(
            role,
            "Keeper",
            "microsoft.directory/applications/credentials/update",
            own=True,
        )
    )
    answers[ASSIGNED].append(role_held("expiring", role, "servicePrincipal"))
    folder = analysed(config, monkeypatch, tmp_path, answers=answers)
    assert "expiring" in found(folder, "PER-01")
    assert "expiring" not in found(folder, "CRE-03")


def test_a_refused_source_remediates_nothing(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A finding on a service principal stays open when nobody could look."""
    analysed(config, monkeypatch, tmp_path, answers=planted())
    second = analysed(
        config,
        monkeypatch,
        tmp_path,
        answers=planted(),
        refused={
            "/oauth2PermissionGrants": DENIED,
            CONSENT: DENIED,
            ASSIGNED: DENIED,
        },
        now=NOW + timedelta(days=1),
    )
    states: dict[str, set[str]] = {}
    for row in ledger_of(second, config):
        states.setdefault(row["check_id"], set()).add(row["state"])
    for check in ("PER-01", "PER-03", "CRE-03", "TEN-03"):
        assert states[check] == {"open"}, check


def test_one_target_list_that_failed_is_a_gap_for_everybody(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Nobody knows whom that policy is attached to."""
    path = "/policies/claimsMappingPolicies/harmless/appliesTo"
    folder = analysed(
        config, monkeypatch, tmp_path, answers=planted(), refused={path: FAILED}
    )
    assert app_id("expiring") in unseen(folder, "POL-01")
    assert found(folder, "POL-01") == {"provisioner", "abandoned", "client"}


def test_coverage_nobody_could_work_out_is_not_a_pass(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A state of not assessed is carried to the check that reads it."""
    folder = analysed(config, monkeypatch, tmp_path)
    states = {
        row["app_id"]
        for row in table(folder, "ca_coverage")
        if row["role"] == "resource" and row["state"] == "not assessed"
    }
    (tmp_path / "other").mkdir()
    refused = analysed(
        config,
        monkeypatch,
        tmp_path / "other",
        answers=only_a_filter(),
    )
    unknown = {
        row["app_id"]
        for row in table(refused, "ca_coverage")
        if row["role"] == "resource" and row["state"] == "not assessed"
    }
    assert app_id("api") in unknown
    assert app_id("api") in unseen(refused, "CAC-01")
    assert states <= unseen(folder, "CAC-01")


def only_a_filter() -> dict[str, list[dict[str, Any]]]:
    """Return a tenant whose one enforced policy picks applications by filter."""
    answers = graph()
    answers["/identity/conditionalAccess/policies"] = [
        {
            "id": ident("filtered"),
            "displayName": "filtered",
            "state": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"]},
                "applications": {
                    "includeApplications": [],
                    "applicationFilter": {
                        "mode": "include",
                        "rule": "a rule nobody can read",
                    },
                },
            },
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
        }
    ]
    return answers


def test_a_risk_is_unknown_where_permissions_could_not_be_read(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Nothing seen is not nothing held."""
    folder = analysed(
        config,
        monkeypatch,
        tmp_path,
        answers=planted(),
        refused={"/oauth2PermissionGrants": DENIED},
    )
    (row,) = [
        row
        for row in view(folder, config, "policies")
        if row["policy_id"] == "takes-mail" and row["app_id"] == app_id("abandoned")
    ]
    assert row["risk"] == "unknown"
    assert "delegated_grants" in row["unread"]
    (finding,) = [
        item
        for item in table(folder, "finding")
        if item["check_id"] == "POL-01" and item["app_id"] == app_id("abandoned")
    ]
    assert finding["gate"] == "hard"
    assert "could not be read" in finding["detail"]


def test_what_a_group_holds_is_in_reach(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A role inherited from a group is listed by its name and tier."""
    folder = analysed(config, monkeypatch, tmp_path)
    (reach,) = [
        row for row in table(folder, "reach") if row["app_id"] == app_id("grouped")
    ]
    assert reach["highest_tier"] == "0"
    assert any(
        "Application Administrator" in item and "operators" in item
        for item in json.loads(reach["permissions"])
    )


@pytest.mark.parametrize(
    ("condition", "accused"),
    [
        ({"permissions": ["all"], "resourceApplication": "graph"}, True),
        (
            {
                "permissions": ["role AppRoleAssignment.ReadWrite.All"],
                "resourceApplication": "graph",
            },
            True,
        ),
        (
            {
                "permissions": ["all"],
                "clientApplicationsFromVerifiedPublisherOnly": True,
            },
            True,
        ),
        (
            {"permissions": ["role User.Read.All"], "resourceApplication": "graph"},
            False,
        ),
        ({"permissions": ["all"], "permissionClassification": "low"}, False),
        ({"permissions": ["all"], "clientApplicationIds": ["one"]}, False),
        ({"permissions": ["role nobody knows"]}, True),
    ],
)
def test_a_consent_policy_is_judged_by_what_it_allows(
    config: Config,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    condition: dict[str, Any],
    accused: bool,
) -> None:
    """Naming the resource or the permission does not make it safe."""
    answers = graph()
    entry = {"permissionType": "application", **condition}
    entry["permissions"] = [
        item if item == "all" else ident(item) for item in entry["permissions"]
    ]
    if entry.get("resourceApplication") == "graph":
        entry["resourceApplication"] = "00000003-0000-0000-c000-000000000000"
    answers[CONSENT] = [{"id": "ours", "includes": [entry], "excludes": []}]
    folder = analysed(config, monkeypatch, tmp_path, answers=answers)
    assert (found(folder, "TEN-03") == {"tenant"}) is accused


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("UATTest", ["test"]),
        ("ChatTest", ["test"]),
        ("ProTest", ["test"]),
        ("IconTest", ["test"]),
        ("UATTempTest", ["test", "temp"]),
        ("POCapp", ["poc"]),
        ("TSTapp", ["tst"]),
        ("LATEST", []),
        ("myTemplate", []),
        ("emailtemplates", []),
        ("EPOCh", []),
        ("GreatestHits", []),
    ],
)
def test_words_that_meet_do_not_hide_a_test(
    config: Config, name: str, expected: list[str]
) -> None:
    """The end of one word and the start of the next are not a word."""
    names = load_assess_config(config).policies.retirement
    assert retirement.telling_words(name, names) == expected


def test_an_application_used_elsewhere_is_not_retired(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Use in the tenants of other people cannot be seen from here."""
    answers = graph()
    answers["/applications"].append(
        registration("shared-test", signInAudience="AzureADMultipleOrgs")
    )
    folder = analysed(config, monkeypatch, tmp_path, answers=answers)
    (row,) = [
        row
        for row in table(folder, "retirement")
        if row["app_id"] == app_id("shared-test")
    ]
    assert row["verdict"] == "usage not assessed"


def test_a_tenant_has_to_be_named_where_there_are_several(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The newest run may be of another tenant than the one meant."""
    folder = analysed(config, monkeypatch, tmp_path)
    other = folder.parent.parent / ident("another tenant") / folder.name
    other.parent.mkdir(mode=0o700)
    folder.copy(other)
    other.chmod(0o700)
    refused = CliRunner().invoke(cli, ["assess", "findings"])
    assert refused.exit_code == 4, refused.output
    assert "--tenant" in refused.output
    named = CliRunner().invoke(
        cli, ["assess", "findings", "--tenant", folder.parent.name]
    )
    assert named.exit_code == 0, named.output


def test_drift_needs_every_source_its_rows_come_from(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Ownership that could not be read has not gone away."""
    analysed(config, monkeypatch, tmp_path)
    path = f"/servicePrincipals/{sp_object('provisioner')}/ownedObjects"
    second = analysed(
        config,
        monkeypatch,
        tmp_path,
        refused={path: FAILED},
        now=NOW + timedelta(days=1),
    )
    assert "permissions" in {
        row["what"] for row in drift(second, config)["not_compared"]
    }


def test_two_unknown_clients_are_two_grants(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Neither has a service principal here, and each is a change."""

    def letting_in(*names: str) -> dict[str, list[dict[str, Any]]]:
        answers = graph()
        for row in answers["/applications"]:
            if row["displayName"] == "api":
                row["api"]["preAuthorizedApplications"] = [
                    {
                        "appId": app_id(name),
                        "delegatedPermissionIds": [ident("scope documents.read")],
                    }
                    for name in names
                ]
        return answers

    analysed(config, monkeypatch, tmp_path, answers=letting_in("foreign one"))
    second = analysed(
        config,
        monkeypatch,
        tmp_path,
        answers=letting_in("foreign one", "foreign two"),
        now=NOW + timedelta(days=1),
    )
    arrived = {
        row["app_id"]
        for row in drift(second, config)["changes"]
        if row["what"] == "permissions" and row["change"] == "appeared"
    }
    assert arrived == {app_id("foreign two")}


async def test_a_tool_says_what_could_not_be_read(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An empty list from a refused source must not read as nothing found."""
    analysed(
        config,
        monkeypatch,
        tmp_path,
        refused={"/policies/claimsMappingPolicies": DENIED},
    )
    server: FastMCP = FastMCP("test")
    register_assess_tools(server, config)
    async with Client(server) as client:
        answer = await client.call_tool("assess_policies", {})
    assert answer.structured_content is not None
    assert answer.structured_content["result"] == []
    assert "claims_policies is denied" in str(answer.structured_content["caveats"])
    assert "claims_policies is denied" in str(answer.content)


def test_an_exemption_is_held_against_the_rule_for_its_kind(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Service principals have restrictions of their own in the default."""
    answers = graph()
    rule = {"restrictionType": "passwordAddition", "state": "enabled"}
    answers["/policies/defaultAppManagementPolicy"] = [
        {
            "isEnabled": True,
            "applicationRestrictions": {"passwordCredentials": []},
            "servicePrincipalRestrictions": {"passwordCredentials": [rule]},
        }
    ]
    off = {"passwordCredentials": [rule | {"state": "disabled"}]}
    for name, target in (
        ("for-principal", sp_object("expiring")),
        ("for-application", app_object("abandoned")),
    ):
        attach(
            answers,
            "appManagementPolicies",
            name,
            [target],
            isEnabled=True,
            restrictions=off,
        )
    folder = analysed(config, monkeypatch, tmp_path, answers=answers)
    assert found(folder, "POL-06") == {"expiring"}


def test_a_partial_look_still_blocks_a_decision(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An advisory finding does not stand in for a hard check nobody finished."""
    answers = graph()
    derived = {
        "Source": "transformation",
        "ID": "joined",
        "TransformationId": "join",
        "SamlClaimType": UPN,
    }
    for name, target in (("one", [sp_object("expiring")]), ("two", [])):
        attach(
            answers,
            "claimsMappingPolicies",
            name,
            target,
            definition=saying("ClaimsMappingPolicy", ClaimsSchema=[derived]),
        )
    folder = analysed(
        config,
        monkeypatch,
        tmp_path,
        answers=answers,
        refused={"/policies/claimsMappingPolicies/two/appliesTo": FAILED},
    )
    answer = decide(
        folder, config, "expiring", "api", "documents.read", "role", now=NOW
    )
    assert "POL-01 was not assessed for the consumer" in {
        reason["rule"] for reason in answer["reasons"]
    }
    with pytest.raises(ConfigError):
        view(folder.parent / "missing", config, "policies")
