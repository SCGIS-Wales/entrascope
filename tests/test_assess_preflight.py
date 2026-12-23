"""Preflight: a harmless identity passes, and nothing else does."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

import jwt
import pytest
from click.testing import CliRunner

from entrascope.assess import collect, preflight
from entrascope.assess.preflight import changes_something, run_preflight
from entrascope.cli import cli
from entrascope.config import Config, load_assess_config
from entrascope.models import AuthContext, CredentialError, GraphRead, GraphReply
from tests.test_graph_sdk import Credential

TENANT = "11111111-1111-1111-1111-111111111111"
ASSESSOR = "22222222-2222-2222-2222-222222222222"
EXCHANGE = "33333333-3333-3333-3333-333333333333"


def token(**claims: Any) -> str:
    """Return a token carrying the claims preflight reads."""
    return jwt.encode({"tid": TENANT, "oid": ASSESSOR, **claims}, "k" * 32, "HS256")


def permission_names(config: Config) -> list[str]:
    """Return every permission the assessment asks for."""
    return [item.name for item in config.capabilities.assess.permissions]


@pytest.fixture
def arrange(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Return a function that sets the token and what Graph answers."""

    def apply(claims: dict[str, Any], answers: dict[str, GraphReply]) -> None:
        def fetch(
            config: Config,
            credential: Any,
            reads: Sequence[GraphRead],
            settings: Any,
            *,
            batched: bool = False,
        ) -> tuple[GraphReply, ...]:
            return tuple(
                next(
                    (
                        reply._replace(key=item.key)
                        for part, reply in answers.items()
                        if part in item.path or part == item.key
                    ),
                    GraphReply(key=item.key),
                )
                for item in reads
            )

        monkeypatch.setattr(collect, "fetch", fetch)
        monkeypatch.setattr(
            preflight,
            "resolve_auth",
            lambda *args, **kwargs: (
                AuthContext("default", "application", TENANT, "client", "a test"),
                Credential(),
            ),
        )
        monkeypatch.setattr(
            preflight,
            "check_token",
            lambda config, credential, context: (
                preflight.CheckResult("token acquisition", True, "ok"),
                token(**claims),
            ),
        )

    return apply


TENANT_ANSWERS = {
    "organization": GraphReply("", ({"id": TENANT, "displayName": "Example tenant"},)),
    "security_attributes": GraphReply(
        "", ({"id": "a", "customSecurityAttributes": {"Set": {"Tier": "1"}}},)
    ),
}


def test_a_read_only_assessor_passes(
    config: Config, arrange: Callable[..., None]
) -> None:
    """The identity the assessment is meant to run as."""
    arrange({"roles": permission_names(config)}, TENANT_ANSWERS)
    found = run_preflight(config)
    assert [result for result in found.results if not result.passed] == []
    assert found.refused == ""
    assert not found.delegated
    assert (found.tenant_id, found.tenant_name) == (TENANT, "Example tenant")


@pytest.mark.parametrize(
    "claims",
    [
        {"roles": ["Application.Read.All", "Application.ReadWrite.OwnedBy"]},
        {"roles": ["Something.Nobody.HasSeen"]},
        {"roles": [], "wids": ["62e90394-69f5-4237-9190-012177145e10"]},
    ],
)
def test_anything_that_could_write_is_refused(
    config: Config, arrange: Callable[..., None], claims: dict[str, Any]
) -> None:
    """On Microsoft Graph, by an unknown name, or through a directory role."""
    arrange(claims, TENANT_ANSWERS)
    assert "not read only" in run_preflight(config).refused


def test_a_write_permission_on_another_resource_is_refused(
    config: Config, arrange: Callable[..., None]
) -> None:
    """It is not in the Graph token, so the token alone would pass it."""
    assignment = {
        "appRoleId": "role",
        "resourceId": EXCHANGE,
        "resourceDisplayName": "Exchange",
    }
    resource = {
        "id": EXCHANGE,
        "appRoles": [{"id": "role", "value": "full_access_as_app"}],
    }
    arrange(
        {"roles": permission_names(config)},
        {
            f"{ASSESSOR}/appRoleAssignments": GraphReply("", (assignment,)),
            EXCHANGE: GraphReply("", (resource,)),
            **TENANT_ANSWERS,
        },
    )
    assert "full_access_as_app" in run_preflight(config).refused


def test_what_could_not_be_proved_is_not_passed(
    config: Config, arrange: Callable[..., None]
) -> None:
    """An assessor whose own assignments cannot be read is not called clean."""
    denied = GraphReply("", status=403, code="Denied", message="no")
    arrange(
        {"roles": permission_names(config)},
        {"appRoleAssignments": denied, **TENANT_ANSWERS},
    )
    found = run_preflight(config)
    (result,) = [
        item for item in found.results if item.check == "assessor is read only"
    ]
    assert not result.passed
    assert "Application.Read.All" in result.remediation
    assert found.refused == ""


def test_a_person_is_warned_rather_than_refused(
    config: Config, arrange: Callable[..., None]
) -> None:
    """Development happens as a signed in person, who may hold anything."""
    arrange({"scp": "Directory.AccessAsUser.All Application.ReadWrite.All"}, {})
    found = run_preflight(config)
    assert found.delegated
    assert found.refused == ""
    assert any(result.detail.startswith("Warning") for result in found.results)


def test_each_source_state_is_told_apart(
    config: Config, arrange: Callable[..., None]
) -> None:
    """A missing permission, a missing licence and an ambiguous silence."""
    premium = "Authentication_RequestFromNonPremiumTenantOrB2CTenant"
    arrange(
        {"roles": permission_names(config)},
        {
            "role_eligibility": GraphReply("", status=403, code="Denied", message="x"),
            "sign_in_sources": GraphReply("", status=403, code=premium),
            "recommendations": GraphReply("", status=0, code="ConnectError"),
        },
    )
    states = {item.source: item.state for item in run_preflight(config).statuses}
    assert states["role_eligibility"] == "denied"
    assert states["sign_in_sources"] == "unlicensed"
    assert states["recommendations"] == "failed"
    assert states["security_attributes"] == "unproven"
    assert states["applications"] == "collected"


def test_a_source_read_per_object_names_its_gaps(config: Config) -> None:
    """An object that has gone is an answer. One that was refused is a gap."""
    sources = load_assess_config(config).sources
    replies = (
        GraphReply("a", ({"id": "1"},)),
        GraphReply("b", status=404),
        GraphReply("c", status=500, code="Oops"),
    )
    found = collect.status_of("application_owners", replies, sources)
    assert (found.state, found.gaps, found.rows) == ("partial", ("c",), 1)
    cut = (GraphReply("a", truncated=True), GraphReply("b"))
    assert collect.status_of("application_owners", cut, sources).gaps == ("a",)
    assert collect.status_of("application_owners", (), sources).state == "collected"


def test_every_permission_asked_for_is_read_only(config: Config) -> None:
    """The assessment must not ask for what it would refuse."""
    names = permission_names(config)
    assert changes_something(names, config) == ()
    sources = load_assess_config(config).sources.sources
    assert {item.permission for item in sources.values()} <= set(names)


def test_no_token_is_a_credential_error(
    config: Config, arrange: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """There is nothing to report about an identity that could not sign in."""
    arrange({}, {})
    monkeypatch.setattr(
        preflight,
        "check_token",
        lambda *args: (preflight.CheckResult("token", False, "Refused.", "why"), ""),
    )
    with pytest.raises(CredentialError, match="Refused"):
        run_preflight(config)


def test_the_command_reports_and_sets_the_exit_code(
    config: Config, arrange: Callable[..., None]
) -> None:
    """A pipeline reads the exit code, and a person reads the table."""
    arrange({"roles": permission_names(config)}, TENANT_ANSWERS)
    result = CliRunner().invoke(cli, ["assess", "preflight"], obj={})
    assert result.exit_code == 0, result.output
    assert "entrascope assess preflight" in result.output
    arrange({"roles": ["Application.ReadWrite.All"]}, TENANT_ANSWERS)
    refused = CliRunner().invoke(
        cli, ["assess", "preflight", "--output", "json"], obj={}
    )
    assert refused.exit_code == 1
    assert "not read only" in refused.output
