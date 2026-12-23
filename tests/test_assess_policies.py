"""Custom policies weighed against permissions, and names that look temporary."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from fastmcp import Client, FastMCP

from entrascope.assess import policies, retirement
from entrascope.assess.analyse import analyse_run, view
from entrascope.cli import cli
from entrascope.config import Config, load_assess_config
from entrascope.mcp_tools import register_assess_tools
from entrascope.models import GraphReply
from tests.assess_tenant import (
    app_id,
    app_object,
    collected,
    days,
    graph,
    principal,
    registration,
    sp_object,
)
from tests.test_assess_permissions import found, table

DENIED = GraphReply("", status=403, code="Denied", message="no")
CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/"


def attach(
    answers: dict[str, list[dict[str, Any]]],
    path: str,
    name: str,
    targets: list[str],
    **more: Any,
) -> None:
    """Add one policy and what it is attached to."""
    answers.setdefault(f"/policies/{path}", []).append(
        {"id": name, "displayName": name, "isOrganizationDefault": False, **more}
    )
    answers[f"/policies/{path}/{name}/appliesTo"] = [{"id": item} for item in targets]


def saying(root: str, **settings: Any) -> list[str]:
    """Return a definition the way Entra stores one."""
    return [json.dumps({root: {"Version": 1, **settings}})]


def claims(*entries: dict[str, Any]) -> list[str]:
    """Return a claims mapping definition."""
    return saying("ClaimsMappingPolicy", ClaimsSchema=list(entries))


def planted() -> dict[str, list[dict[str, Any]]]:
    """Return the made up tenant with custom policies and temporary names."""
    answers = graph()
    mapping = "claimsMappingPolicies"
    mail = {"Source": "user", "ID": "othermail", "SamlClaimType": f"{CLAIM}upn"}
    attach(
        answers,
        mapping,
        "takes-mail",
        [sp_object("provisioner"), sp_object("abandoned")],
        definition=claims(mail),
    )
    attach(
        answers,
        mapping,
        "same-for-all",
        [sp_object("client")],
        definition=claims({"Value": "admin", "JwtClaimType": "roles"}),
    )
    attach(
        answers,
        mapping,
        "harmless",
        [sp_object("saml")],
        definition=claims(
            {"Source": "user", "ID": "objectid", "JwtClaimType": "oid"},
            {"Source": "user", "ID": "othermail", "JwtClaimType": "contact"},
        ),
    )
    attach(answers, mapping, "broken", [sp_object("saml")], definition=["{not json"])
    lifetime = "tokenLifetimePolicies"
    attach(
        answers,
        lifetime,
        "all-day",
        [app_object("legacy")],
        definition=saying("TokenLifetimePolicy", AccessTokenLifetime="23:59:59"),
    )
    attach(
        answers,
        lifetime,
        "everywhere",
        [],
        isOrganizationDefault=True,
        definition=saying("TokenLifetimePolicy", AccessTokenLifetime="8:00:00"),
    )
    attach(
        answers,
        "tokenIssuancePolicies",
        "old-signature",
        [app_object("saml")],
        definition=saying(
            "TokenIssuancePolicy",
            SigningAlgorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        ),
    )
    attach(
        answers,
        "homeRealmDiscoveryPolicies",
        "cloud-password",
        [sp_object("expiring")],
        definition=saying(
            "HomeRealmDiscoveryPolicy", AllowCloudPasswordValidation=True
        ),
    )
    longer = {"restrictionType": "passwordLifetime", "maxLifetime": "P365D"}
    attach(
        answers,
        "appManagementPolicies",
        "exemption",
        [app_object("legacy")],
        isEnabled=True,
        restrictions={"passwordCredentials": [longer]},
    )
    everything = {
        "permissionType": "delegated",
        "permissions": ["all"],
        "resourceApplication": "any",
        "clientApplicationIds": ["all"],
    }
    answers["/policies/permissionGrantPolicies"] = [
        {"id": "microsoft-company-admin", "includes": [everything], "excludes": []},
        {"id": "anything-goes", "includes": [everything], "excludes": []},
        {
            "id": "one-client",
            "includes": [everything | {"clientApplicationIds": [app_id("client")]}],
            "excludes": [],
        },
    ]
    for row in answers["/applications"]:
        if row["displayName"] == "claimed":
            row["api"] = {**(row.get("api") or {}), "acceptMappedClaims": True}
    for name, last in {
        "billing-TEST": -300,
        "TempLoader": -1,
        "please_Delete_me": None,
        "Latest Reports": None,
    }.items():
        answers["/applications"].append(registration(name))
        answers["/servicePrincipals"].append(principal(name))
        if last is not None:
            answers["/reports/servicePrincipalSignInActivities"].append(
                {
                    "appId": app_id(name),
                    "lastSignInActivity": {"lastSignInDateTime": days(last)},
                }
            )
    return answers


@pytest.fixture
def run(config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Return the planted tenant, collected and analysed."""
    folder = collected(config, monkeypatch, tmp_path, answers=planted())
    analyse_run(folder, config)
    return folder


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("POL-01", {"provisioner", "abandoned", "client"}),
        ("POL-02", {"claimed"}),
        ("POL-03", {"legacy"}),
        ("POL-04", {"saml"}),
        ("POL-05", {"expiring"}),
        ("POL-06", {"legacy"}),
        ("POL-07", {"saml"}),
        ("RET-01", {"billing-TEST", "please_Delete_me"}),
        ("RET-02", {"TempLoader"}),
    ],
)
def test_each_check_finds_what_was_planted(
    run: Path, check: str, expected: set[str]
) -> None:
    """A policy that is attached and harmless accuses nobody."""
    assert found(run, check) == expected


def test_the_same_policy_matters_more_where_more_is_held(
    run: Path, config: Config
) -> None:
    """Every permission held or offered is listed beside the policy."""
    rows = {
        row["app_id"]: row
        for row in view(run, config, "policies")
        if row["policy_id"] == "takes-mail"
    }
    strong, weak = rows[app_id("provisioner")], rows[app_id("abandoned")]
    assert (strong["risk"], weak["risk"]) == ("high", "low")
    assert strong["grants"] > 0
    listed = json.loads(strong["permissions"])
    held = {
        row["permission"]
        for row in table(run, "permission_grant")
        if row["holder_app_id"] == app_id("provisioner")
        and row["form"] != "declared only"
    }
    assert held
    assert all(any(name in item for item in listed) for name in held if name)
    gates = {
        row["app_id"]: row["gate"]
        for row in table(run, "finding")
        if row["check_id"] == "POL-01"
    }
    assert gates[app_id("provisioner")] == "hard"
    assert gates[app_id("abandoned")] == "advisory"


def test_tenant_wide_policies_belong_to_the_tenant(run: Path) -> None:
    """Only a custom consent policy with no limit at all is accused."""
    named = {
        (row["check_id"], row["object_id"])
        for row in table(run, "finding")
        if row["check_id"] in ("TEN-03", "TEN-04")
    }
    assert named == {("TEN-03", "anything-goes"), ("TEN-04", "everywhere")}
    about = {
        row["app_id"]
        for row in table(run, "attached_policy")
        if row["policy_id"] == "one-client"
    }
    assert about == {"", app_id("client")}


def test_policies_nobody_could_read_are_not_a_pass(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without the source the check is not assessed."""
    folder = collected(
        config,
        monkeypatch,
        tmp_path,
        answers=planted(),
        refused={"/policies/claimsMappingPolicies": DENIED},
    )
    analyse_run(folder, config)
    assert found(folder, "POL-01") == set()
    assert "POL-01" in {row["check_id"] for row in table(folder, "not_assessed")}


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("my-Test-app", ["test"]),
        ("TESTING", ["test"]),
        ("app2test", ["test"]),
        ("appTemp01", ["temp"]),
        ("Temporary Loader", ["temp"]),
        ("TO BE DELETED", ["delete"]),
        ("svc_tmp_1", ["tmp"]),
        ("LoaderPOC", ["poc"]),
        ("Latest Reports", []),
        ("template-service", []),
        ("Attestation", []),
        ("latest test", ["test"]),
        ("Epoch", []),
        ("delivery", []),
        ("golden", []),
    ],
)
def test_a_name_is_read_in_any_case(
    config: Config, name: str, expected: list[str]
) -> None:
    """A word that only holds one of them does not count."""
    names = load_assess_config(config).policies.retirement
    assert retirement.telling_words(name, names) == expected


@pytest.mark.parametrize(
    ("idle", "old", "assessed", "verdict", "says"),
    [
        (200, 210, True, "retire", "looks like a trial"),
        (200, 900, True, "retire", "last active 200 days ago."),
        (None, 900, True, "retire", "No activity"),
        (2, 900, True, "in use", "2 days ago"),
        (None, 5, True, "too new to say", "5 days ago"),
        (None, 900, False, "usage not assessed", "could not be read"),
    ],
)
def test_use_decides_and_not_the_name(
    config: Config,
    idle: int | None,
    old: int,
    assessed: bool,
    verdict: str,
    says: str,
) -> None:
    """Silence is only evidence where the activity could be read."""
    thresholds = load_assess_config(config).thresholds
    answer = retirement.judged(
        {"days_idle": idle, "days_old": old}, assessed, thresholds
    )
    assert answer.verdict == verdict
    assert says in answer.reason


def test_unread_activity_never_says_retire(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A refused report must not empty a tenant."""
    folder = collected(
        config,
        monkeypatch,
        tmp_path,
        answers=planted(),
        refused={"/reports/servicePrincipalSignInActivities": DENIED},
    )
    analyse_run(folder, config)
    assert {row["verdict"] for row in table(folder, "retirement")} == {
        "usage not assessed"
    }
    assert found(folder, "RET-01") == set()


@pytest.mark.parametrize(
    ("span", "expected"),
    [("8:00:00", 480), ("1.02:30:00", 1590), ("00:10:00", 10), ("soon", None)],
)
def test_a_time_span_is_read_or_refused(span: str, expected: int | None) -> None:
    """An unknown shape is not taken for zero."""
    assert policies.minutes(span) == expected


@pytest.mark.usefixtures("run")
def test_the_commands_filter() -> None:
    """Both lists come out as the same rows the views hold."""
    risky = CliRunner().invoke(
        cli, ["--output", "json", "assess", "policies", "--risk", "high"]
    )
    assert risky.exit_code == 0, risky.output
    assert {row["risk"] for row in json.loads(risky.output)} == {"high"}
    going = CliRunner().invoke(
        cli, ["--output", "json", "assess", "retirement", "--verdict", "retire"]
    )
    assert going.exit_code == 0, going.output
    assert {row["application"] for row in json.loads(going.output)} == {
        "billing-TEST",
        "please_Delete_me",
    }


@pytest.mark.usefixtures("run")
async def test_the_tools_answer_the_same(config: Config) -> None:
    """An agent gets the rows a person does."""
    server: FastMCP = FastMCP("test")
    register_assess_tools(server, config)
    async with Client(server) as client:
        risky = await client.call_tool("assess_policies", {"risk": "high"})
        going = await client.call_tool("assess_retirement", {"verdict": "in use"})
    assert "takes-mail" in str(risky.content)
    assert "TempLoader" in str(going.content)
