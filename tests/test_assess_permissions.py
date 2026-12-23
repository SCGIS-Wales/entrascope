"""The permission ledger, powers and creators, and Conditional Access."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import responses

from entrascope.assess import analyse, store
from entrascope.assess.analyse import analyse_run, view
from entrascope.assess.coverage import flattened, matches
from entrascope.assess.permissions import level_of
from entrascope.assess.powers import action_powers, granted_powers
from entrascope.assess.tiering import load_dataset
from entrascope.config import AssessConfig, Config, load_assess_config
from entrascope.discovery import pluck
from entrascope.models import ConfigError, GraphReply
from tests.assess_tenant import (
    GRAPH_APP,
    GRAPH_ROLES,
    app_id,
    collected,
    dataset,
    graph,
    ident,
    policy,
    sp_object,
)

DENIED = GraphReply("", status=403, code="Denied", message="no")


@pytest.fixture
def run(config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Return the made up tenant, collected and analysed."""
    folder = collected(config, monkeypatch, tmp_path)
    analyse_run(folder, config)
    return folder


def with_policy(
    monkeypatch: pytest.MonkeyPatch, config: Config, **changes: Any
) -> AssessConfig:
    """Judge with a changed policy, as a site that edited its YAML would."""
    changed = load_assess_config(config).model_copy(update=changes)
    monkeypatch.setattr(analyse, "load_assess_config", lambda config: changed)
    return changed


def table(folder: Path, name: str) -> list[dict[str, Any]]:
    """Return one table of a run."""
    with store.open_run(folder) as connection:
        return list(store.table_rows(connection, name))


def found(folder: Path, check: str) -> set[str]:
    """Return the applications one check is about, by their short names."""
    names = {row["app_id"]: row["display_name"] for row in table(folder, "subject")}
    return {
        names.get(row["app_id"], "tenant")
        for row in table(folder, "finding")
        if row["check_id"] == check
    }


def test_every_form_of_grant_has_a_row_and_says_how_it_acts(run: Path) -> None:
    """Nothing is summed up before the ledger exists."""
    rows = table(run, "permission_grant")
    assert {row["form"] for row in rows} == {
        "application permission",
        "delegated, tenant wide",
        "delegated, one user",
        "preauthorised client",
        "app role assigned",
        "default access",
        "directory role, active",
        "group membership",
        "ownership",
        "declared only",
    }
    assert all(row["acts_as"] for row in rows)
    keys = [
        (row["form"], row["holder_id"], row["permission"], row["evidence"])
        for row in rows
    ]
    assert len(keys) == len(set(keys))


def test_declared_and_granted_are_told_apart(run: Path) -> None:
    """Three states, and the registration shows only two of them."""
    states = {
        (row["permission"], row["kind"]): row["declared"]
        for row in table(run, "permission_grant")
        if row["holder"] == "client" and row["form"] != "preauthorised client"
    }
    assert states["documents.write", "Role"] == "declared and granted"
    assert states["Mail.Send", "Role"] == "granted only"
    assert states["Application.ReadWrite.All", "Role"] == "declared only"


def test_tiers_come_from_the_right_place(run: Path) -> None:
    """The dataset, the name, or an honest admission."""
    rows = {
        (row["holder"], row["form"], row["permission"]): (row["tier"], row["level"])
        for row in table(run, "permission_grant")
    }
    assert rows["client", "application permission", "documents.write"] == ("1", "write")
    assert rows["client", "application permission", "Mail.Send"] == ("1", "write")
    assert rows["vendor", "delegated, tenant wide", "User.Read"][0] == "untiered"
    one_user = ("client", "delegated, one user", "Application.ReadWrite.All")
    assert rows[one_user] == ("1", "write")
    new = ("rogue", "application permission", "Application.CreateSomethingNew.All")
    assert rows[new][0] == "untiered"
    scoped = ("clean", "directory role, active", "Application Administrator")
    assert rows[scoped][0] == "1"


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("PER-01", {"provisioner", "rogue", "indirect", "grouped"}),
        ("PER-02", {"rogue", "client"}),
        ("PER-03", {"vendor"}),
        ("PER-05", {"client"}),
        ("PER-06", {"client"}),
        ("PER-07", {"client"}),
        ("ROL-01", {"api"}),
        ("ROL-02", {"api"}),
        ("ROL-03", {"api"}),
        ("ROL-04", {"api"}),
        ("CRE-01", {"provisioner", "rogue"}),
        ("CRE-02", {"provisioner", "rogue", "clean", "grouped"}),
        ("CRE-03", {"roled", "clean", "grouped"}),
        ("CRE-04", {"client"}),
        ("CRE-05", {"indirect"}),
        ("CRE-06", {"tenant"}),
        ("CRE-08", {"tenant"}),
        ("TEN-01", {"tenant"}),
        ("TEN-02", set()),
        ("CAC-01", {"legacy"}),
        ("CAC-02", {"legacy"}),
        ("CAC-05", set()),
        ("CAC-06", {"tenant"}),
    ],
)
def test_each_check_finds_what_was_planted(
    run: Path, check: str, expected: set[str]
) -> None:
    """And nothing it was not looking for."""
    assert found(run, check) == expected


def test_a_name_nobody_has_classified_is_never_harmless(run: Path) -> None:
    """A new permission and a new role action are both raised."""
    items = {
        row["item"] for row in table(run, "finding") if row["check_id"] == "CRE-06"
    }
    assert items == {
        "Application.CreateSomethingNew.All",
        "microsoft.directory/agentThings/create",
    }


def test_control_is_followed_to_the_end(run: Path) -> None:
    """Owning an identity that holds a power is a way to that power."""
    held = {
        (row["identity"], row["power"], row["route"]) for row in table(run, "power")
    }
    assert ("rogue", "P1", "application permission") in held
    assert ("indirect", "P1", "indirect") in held
    assert ("grouped", "P2", "group") in held
    assert ("ada", "P3", "control") in held
    assert ("operators", "P1", "directory role") in held
    assert not any(name == "client" and route == "control" for name, _, route in held)


def test_an_approved_creator_answers_for_what_it_made(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Approval clears the powers it names, and brings its own check."""
    tiers = load_assess_config(config).tiers
    accepted = tiers.approved.model_copy(
        update={
            "tier_zero_holders": (app_id("provisioner"),),
            "creators": {app_id("provisioner"): ("P1", "P3")},
        }
    )
    with_policy(
        monkeypatch, config, tiers=tiers.model_copy(update={"approved": accepted})
    )
    folder = collected(config, monkeypatch, tmp_path)
    analyse_run(folder, config)
    for check in ("PER-01", "CRE-01", "CRE-02"):
        assert "provisioner" not in found(folder, check)
        assert "rogue" in found(folder, check)
    made = {
        row["item"] for row in table(folder, "finding") if row["check_id"] == "CRE-07"
    }
    assert made == {app_id("expiring"), app_id("legacy")}
    (row,) = [
        row
        for row in view(folder, config, "creators")
        if row["identity"] == "provisioner"
    ]
    assert (row["approved"], row["footprint"], row["also_holds"]) == ("yes", 2, "P3")


def test_without_the_dataset_nothing_is_called_clean(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """What was seen still stands. What was not is not assessed."""
    folder = collected(config, monkeypatch, tmp_path, tiering=None)
    analyse_run(folder, config)
    assert found(folder, "PER-01") == {"grouped"}
    unseen = {
        row["app_id"]
        for row in table(folder, "not_assessed")
        if row["check_id"] == "PER-01"
    }
    assert app_id("rogue") in unseen
    assert app_id("grouped") not in unseen


@pytest.mark.parametrize(
    ("reply", "assessed"),
    [
        (GraphReply("", status=403, message="Needs a premium license"), True),
        (DENIED, False),
    ],
)
def test_no_licence_for_eligible_roles_means_there_are_none(
    config: Config,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    reply: GraphReply,
    assessed: bool,
) -> None:
    """A missing permission is a different matter."""
    folder = collected(
        config,
        monkeypatch,
        tmp_path,
        refused={"/roleManagement/directory/roleEligibilitySchedules": reply},
    )
    analyse_run(folder, config)
    checks = {row["check_id"] for row in table(folder, "not_assessed")}
    assert ("CRE-03" not in checks) is assessed


def coverage_of(folder: Path) -> dict[tuple[str, str], str]:
    """Return the coverage state by short name and role."""
    names = {row["app_id"]: row["display_name"] for row in table(folder, "subject")}
    return {
        (names[row["app_id"]], row["role"]): row["state"]
        for row in table(folder, "ca_coverage")
    }


def test_coverage_in_both_roles(run: Path) -> None:
    """As something signed in to, and as something that signs in."""
    states = coverage_of(run)
    assert states["api", "resource"] == "covered"
    assert states["legacy", "resource"] == "excluded"
    assert states["clean", "resource"] == "not eligible"
    assert states["clean", "workload"] == "covered"
    assert states["rogue", "workload"] == "not covered"
    assert states["vendor", "workload"] == "not eligible"
    assert states["machine", "workload"] == "not eligible"


def test_a_workload_with_a_power_and_no_policy_fails_hard(run: Path) -> None:
    """With only write access it is advice."""
    gates = {
        row["app_id"]: row["gate"]
        for row in table(run, "finding")
        if row["check_id"] == "CAC-04"
    }
    assert gates[app_id("rogue")] == "hard"
    assert gates[app_id("client")] == "advisory"
    assert app_id("clean") not in gates


def test_report_only_an_unfinished_set_and_an_unreadable_rule(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Three ways to look covered without being."""
    thresholds = load_assess_config(config).thresholds
    with_policy(
        monkeypatch,
        config,
        thresholds=thresholds.model_copy(
            update={"policy_sets": {"standard": ("^S1", "^S2")}}
        ),
    )
    answers = graph()
    everybody = {"includeUsers": ["All"]}
    answers["/identity/conditionalAccess/policies"] = [
        policy(
            "S1 block",
            users=everybody,
            applications={"includeApplications": [app_id("api")]},
        ),
        policy(
            "trial",
            "enabledForReportingButNotEnforced",
            users=everybody,
            applications={"includeApplications": [app_id("legacy")]},
        ),
    ]
    folder = collected(config, monkeypatch, tmp_path, answers=answers)
    analyse_run(folder, config)
    assert found(folder, "CAC-05") == {"api"}
    assert found(folder, "CAC-03") == {"legacy"}
    answers["/identity/conditionalAccess/policies"] = [
        policy(
            "odd",
            users=everybody,
            applications={
                "applicationFilter": {"mode": "include", "rule": "device.model -eq 1"}
            },
        )
    ]
    odd = collected(config, monkeypatch, tmp_path / "odd", answers=answers)
    analyse_run(odd, config)
    assert coverage_of(odd)["api", "resource"] == "not assessed"
    assert found(odd, "CAC-01") == set()


def test_no_licence_for_workload_policies_is_said_once(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The check is not assessed, and the tenant is told why."""
    answers = graph()
    answers["/subscribedSkus"] = [{"skuPartNumber": "AAD_PREMIUM"}]
    folder = collected(config, monkeypatch, tmp_path, answers=answers)
    analyse_run(folder, config)
    assert found(folder, "TEN-02") == {"tenant"}
    assert found(folder, "CAC-04") == set()
    reasons = {
        row["reason"]
        for row in table(folder, "not_assessed")
        if row["check_id"] == "CAC-04"
    }
    assert reasons == {"The tenant has no licence for workload identity policies."}


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ('CustomSecurityAttribute.Set_Tier -eq "gold"', True),
        ('CustomSecurityAttribute.Set_Tier -ne "Gold"', False),
        ('CustomSecurityAttribute.Set_Missing -eq "x"', False),
        ('CustomSecurityAttribute.Set_Missing -ne "x"', True),
        ('CustomSecurityAttribute.Set_Areas -in ["Pay", "Tax"]', True),
        ('CustomSecurityAttribute.Set_Areas -notIn ["Tax"]', True),
        ('CustomSecurityAttribute.Set_Tier -startsWith "go"', True),
        (
            'CustomSecurityAttribute.Set_Tier -eq "tin" -or '
            '(CustomSecurityAttribute.Set_Tier -eq "gold" -and '
            '-not (CustomSecurityAttribute.Set_Areas -contains "tax"))',
            True,
        ),
        ('CustomSecurityAttribute.Set_Tier -like "g*"', None),
        ('CustomSecurityAttribute.Set_Tier -eq "gold" nonsense', None),
        ('(CustomSecurityAttribute.Set_Tier -eq "gold"', None),
        ('device.displayName -eq "x"', None),
        ("", None),
    ],
)
def test_filter_rules(rule: str, expected: bool | None) -> None:
    """Anything it does not understand has no answer, rather than a guess."""
    attributes = flattened(
        {"Set": {"@odata.type": "#x", "Tier": "Gold", "Areas": ["Pay", "Hr"]}}
    )
    assert matches(rule, attributes) is expected


@pytest.mark.parametrize(
    ("value", "owner", "expected"),
    [
        ("documents.read", "own-application", ("read", True)),
        ("Documents.ReadWrite.All", "own-application", ("write", True)),
        ("api/documents:admin", "own-application", ("admin", True)),
        ("user_impersonation", "own-application", ("admin", False)),
        ("All", "own-application", ("admin", False)),
        ("User.Read.All", "microsoft-first-party", ("read", True)),
        ("openid", "microsoft-first-party", ("read", True)),
        ("Mail.Send", "microsoft-first-party", ("write", True)),
        ("Sites.FullControl.All", "microsoft-first-party", ("admin", True)),
        ("Directory.AccessAsUser.All", "microsoft-first-party", ("admin", True)),
        ("Files.ReadWrite", "microsoft-first-party", ("write", True)),
    ],
)
def test_levels(
    config: Config, value: str, owner: str, expected: tuple[str, bool]
) -> None:
    """The last segment decides, and an unknown one is admin."""
    assert level_of(value, owner, load_assess_config(config).tiers) == expected


def test_the_powers_map_is_consistent(config: Config) -> None:
    """Every power it names exists, and every pattern compiles."""
    powers = load_assess_config(config).powers
    for item in powers.permissions.values():
        assert {*item.tenant, *item.owned} <= set(powers.powers)
    assert set(powers.actions) == set(powers.powers)
    assert re.compile(powers.looks_like_a_power)
    assert granted_powers("Application.ReadWrite.OwnedBy", powers) == ["P1", "P2", "P5"]
    assert granted_powers("User.Read.All", powers) == []
    everything = "microsoft.directory/servicePrincipals/allProperties/allTasks"
    assert action_powers(everything, powers) == ["P1", "P2", "P3", "P5"]
    assert action_powers("microsoft.directory/users/create", powers) == []


def test_the_dataset_is_pinned(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Downloaded once, checked every time, and refused when it differs."""
    import hashlib

    from entrascope.assess import tiering

    monkeypatch.setenv("HOME", str(tmp_path))
    assess = load_assess_config(config)
    pinned = assess.tiers.dataset.model_copy(
        update={"sha256": hashlib.sha256(dataset()).hexdigest()}
    )
    changed = assess.model_copy(
        update={"tiers": assess.tiers.model_copy(update={"dataset": pinned})}
    )
    monkeypatch.setattr(tiering, "load_assess_config", lambda config: changed)
    with responses.RequestsMock() as mocked:
        mocked.get(pinned.url, body=b"something else")
        assert load_dataset(config) is None
    with responses.RequestsMock() as mocked:
        mocked.get(pinned.url, status=404)
        assert load_dataset(config) is None
    with responses.RequestsMock() as mocked:
        mocked.get(pinned.url, body=dataset())
        assert load_dataset(config) == dataset()
        assert "Authorization" not in mocked.calls[0].request.headers
    assert load_dataset(config) == dataset()
    copy = tmp_path / "copy.json"
    copy.write_bytes(b"changed")
    with pytest.raises(ConfigError, match="digest"):
        load_dataset(config, copy)


def test_the_made_up_tenant_is_made_up() -> None:
    """This repository is public, so no real identifier belongs in a fixture.

    Every identifier here is derived from a name, which makes it version five.
    The rest are the ones Microsoft publishes.
    """
    published = {
        GRAPH_APP,
        "00000002-0000-0000-c000-000000000000",
        "00000000-0000-0000-0000-000000000000",
        "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
        "62e90394-69f5-4237-9190-012177145e10",
    }
    everything = str(graph())
    guids = set(re.findall(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", everything))
    assert guids
    assert {item for item in guids - published if item[14] != "5"} == set()
    assert not re.search(r"@(?!example\.invalid|odata)\w+\.\w+", everything)
    assert ident("role " + next(iter(GRAPH_ROLES))) in guids
    assert sp_object("clean") in guids


def test_a_nested_annotation_is_read() -> None:
    """Without it, no person is ever seen to hold a directory role."""
    payload = {"principal": {"@odata.type": "#microsoft.graph.user"}, "id": "1"}
    assert pluck(payload, "principal.@odata.type") == "#microsoft.graph.user"
    assert pluck(payload, "principal.missing") is None
    assert pluck(payload, "id.deeper") is None
