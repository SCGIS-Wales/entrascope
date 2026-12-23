"""Surface, usage, posture, the pair decision, the reports and the tools."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import socket
import time
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from fastmcp import Client, FastMCP

from entrascope.assess import analyse, decision, surface
from entrascope.assess.analyse import analyse_run, view
from entrascope.assess.decision import decide
from entrascope.assess.reports import (
    file_name,
    markdown_cell,
    spreadsheet_cell,
    write_reports,
)
from entrascope.cli import cli
from entrascope.config import Config, load_assess_config
from entrascope.mcp_tools import register_assess_tools
from entrascope.models import ConfigError, GraphReply
from tests.assess_tenant import (
    INVENTORY,
    NOW,
    TENANT,
    app_id,
    app_object,
    collected,
    graph,
    principal,
    registration,
    user_owner,
)
from tests.test_assess_permissions import found, table

DENIED = GraphReply("", status=403, code="Denied", message="no")


@pytest.fixture
def run(config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Return the made up tenant, collected and analysed."""
    folder = collected(config, monkeypatch, tmp_path)
    analyse_run(folder, config)
    return folder


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("EXP-01", {"exposed"}),
        ("EXP-02", {"exposed"}),
        ("SUR-01", {"exposed"}),
        ("SUR-02", {"exposed"}),
        ("SUR-03", {"exposed"}),
        ("USE-01", {"exposed", "legacy"}),
        ("PRO-01", {"exposed"}),
    ],
)
def test_each_check_finds_what_was_planted(
    run: Path, check: str, expected: set[str]
) -> None:
    """One application is wrong in every way, and no other is accused."""
    assert found(run, check) == expected


def test_every_unsafe_address_is_named_and_no_safe_one(run: Path) -> None:
    """The loopback address and the one that resolves are both fine."""
    items = {
        row["item"] for row in table(run, "finding") if row["check_id"] == "SUR-02"
    }
    assert items == {
        "https://*.example.invalid/back",
        "http://app.example.invalid/back",
        "https://gone.example.invalid/back",
    }
    (exposed,) = [
        row for row in table(run, "surface") if row["app_id"] == app_id("exposed")
    ]
    assert json.loads(exposed["foreign_uris"]) == ["https://elsewhere.test/x"]


def test_a_host_nobody_could_check_is_not_a_pass(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A slow name service is not evidence of anything."""
    answers = graph()
    for row in answers["/applications"]:
        if row["displayName"] == "expiring":
            row["web"] = {"redirectUris": ["https://slow.example.invalid/back"]}
    folder = collected(config, monkeypatch, tmp_path, answers=answers)
    analyse_run(folder, config)
    unseen = {
        row["app_id"]
        for row in table(folder, "not_assessed")
        if row["check_id"] == "SUR-02"
    }
    assert unseen == {app_id("expiring")}


def test_looking_hosts_up(config: Config, monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing, unreachable and slow are three different answers."""

    def answer(host: str, port: object) -> list[object]:
        if host == "gone":
            raise socket.gaierror(socket.EAI_NONAME, "no such name")
        if host == "broken":
            raise socket.gaierror(socket.EAI_AGAIN, "try again")
        if host == "slow":
            time.sleep(0.5)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", answer)
    settings = load_assess_config(config).sources.collection.model_copy(
        update={"dns_timeout_seconds": 0.1}
    )
    assert surface.resolve_hosts(["gone", "broken", "slow", "here"], settings) == {
        "gone": "missing",
        "broken": "unknown",
        "slow": "unknown",
        "here": "resolves",
    }
    assert surface.resolve_hosts([], settings) == {}
    assert surface.address("https://[broken").host == ""


def placed(folder: Path) -> dict[str, str]:
    """Return the posture of each application, by its short name."""
    names = {row["app_id"]: row["display_name"] for row in table(folder, "subject")}
    return {names[row["app_id"]]: row["posture"] for row in table(folder, "posture")}


def test_postures(run: Path) -> None:
    """Each posture is reached for its own reason."""
    postures = placed(run)
    assert postures["clean"] == "Managed"
    assert postures["expiring"] == "Trusted Peer"
    assert postures["api"] == "Trusted Peer"
    assert postures["legacy"] == "Untrusted"
    assert postures["abandoned"] == "Conditional"
    assert postures["machine"] == "Out of scope"


def test_nothing_is_trusted_without_an_inventory(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A hard check nobody could make keeps an application Conditional."""
    folder = collected(config, monkeypatch, tmp_path, inventory=None)
    analyse_run(folder, config)
    assert not {"Trusted Peer", "Managed"} & set(placed(folder).values())


def test_no_licence_for_risk_does_not_refuse_everybody(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """It is still said to be not assessed."""
    folder = collected(
        config,
        monkeypatch,
        tmp_path,
        refused={"/identityProtection/riskyServicePrincipals": DENIED},
    )
    analyse_run(folder, config)
    assert placed(folder)["expiring"] == "Trusted Peer"
    assert "PRO-01" in {row["check_id"] for row in table(folder, "not_assessed")}


def asked(folder: Path, config: Config, *what: str, **more: Any) -> dict[str, Any]:
    """Ask for one decision on the day of the collection."""
    consumer, producer, permission, *kind = what
    return decide(
        folder,
        config,
        consumer,
        producer,
        permission,
        kind[0] if kind else "role",  # type: ignore[arg-type]
        **({"now": NOW} | more),
    )


def rules(answer: dict[str, Any]) -> set[str]:
    """Return why a decision went against somebody."""
    return {row["rule"] for row in answer["reasons"]}


def test_a_grant_between_peers_is_allowed(run: Path, config: Config) -> None:
    """The answer names the run it rests on."""
    answer = asked(run, config, "expiring", "api", "documents.write")
    assert answer["decision"] == "allow"
    assert answer["reasons"] == []
    assert answer["run_id"] == run.name
    assert answer["permission"]["level"] == "write"
    by_app_id = asked(run, config, app_id("expiring"), app_id("api"), "documents.read")
    assert by_app_id["decision"] == "allow"


def test_the_weaker_party_decides_the_level(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A managed consumer may hold admin, and its peer may not offer it."""
    known = {**INVENTORY[0], "app_id": app_id("expiring"), "company_app_id": "APP00002"}
    folder = collected(config, monkeypatch, tmp_path, inventory=(known,))
    analyse_run(folder, config)
    write = asked(folder, config, "APP00002", "api", "documents.write")
    assert (write["decision"], write["consumer"]["posture"]) == ("allow", "Managed")
    admin = asked(folder, config, "APP00002", "api", "documents.everything")
    assert rules(admin) == {"producer posture is too low"}


@pytest.mark.parametrize(
    ("what", "rule"),
    [
        (("nobody", "api", "documents.read"), "unknown consumer"),
        (("expiring", "nobody", "documents.read"), "unknown producer"),
        (("", "api", "documents.read"), "unknown consumer"),
        (("expiring", "api", "documents.nothing"), "unknown permission"),
        (("expiring", "api", "documents.admin"), "permission is disabled"),
        (("expiring", "api", "documents.everything"), "consumer posture is too low"),
        (("headless", "api", "documents.read"), "consumer has no service principal"),
        (("legacy", "api", "documents.read"), "consumer fails CRD-01"),
        (("APP00001", "api", "documents.read"), "consumer fails CRE-03"),
        (("abandoned", "api", "documents.read"), "consumer fails LIF-02"),
        (("expiring", "exposed", "things.read"), "producer fails EXP-01"),
        (("exposed", "api", "documents.read"), "consumer fails SUR-01"),
        (("exposed", "api", "documents.read", "scope"), "consumer fails SUR-02"),
        (("expiring", "machine", "x"), "unknown permission"),
    ],
)
def test_a_grant_is_denied_for_its_own_reason(
    run: Path, config: Config, what: tuple[str, ...], rule: str
) -> None:
    """Every reason is given, and this one is among them."""
    answer = asked(run, config, *what)
    assert answer["decision"] == "deny"
    assert rule in rules(answer)


def test_a_check_about_one_kind_of_grant_stays_with_it(
    run: Path, config: Config
) -> None:
    """A redirect address matters to a scope and not to a role."""
    role = asked(run, config, "exposed", "api", "documents.read")
    assert "consumer fails SUR-02" not in rules(role)
    producer = asked(run, config, "expiring", "exposed", "things.read")
    assert "producer fails SUR-01" not in rules(producer)


def test_old_evidence_decides_nothing(run: Path, config: Config) -> None:
    """Nor does a run from the future."""
    for shift in (timedelta(days=8), timedelta(days=-1)):
        answer = asked(
            run, config, "expiring", "api", "documents.read", now=NOW + shift
        )
        assert answer["rule"] == "run is stale"


def test_a_name_two_applications_share_is_refused(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Anybody may take a display name, so it cannot choose between two."""
    answers = graph()
    answers["/applications"].append(registration("twin") | {"displayName": "expiring"})
    answers["/servicePrincipals"].append(principal("twin"))
    folder = collected(config, monkeypatch, tmp_path, answers=answers)
    analyse_run(folder, config)
    answer = asked(folder, config, "expiring", "api", "documents.read")
    assert answer["rule"] == "ambiguous consumer"
    assert app_id("twin") in answer["reasons"][0]["detail"]
    assert answer["actions"] == ["Ask again with the application ID."]


def test_a_managed_application_with_an_open_failure_is_refused(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Coming from Unity Deploy does not excuse a finding."""
    known = {**INVENTORY[0], "app_id": app_id("rogue"), "company_app_id": "APP00009"}
    folder = collected(config, monkeypatch, tmp_path, inventory=(known,))
    analyse_run(folder, config)
    assert placed(folder)["rogue"] == "Managed"
    answer = asked(folder, config, "APP00009", "api", "documents.read")
    assert "consumer fails PER-01" in rules(answer)


def test_the_levels_in_the_policy_exist(config: Config) -> None:
    """A level nobody defined would deny everything without saying so."""
    classes = load_assess_config(config).classes
    assert set(classes.highest_level.values()) <= set(decision.LEVELS)


HOSTILE = '=HYPERLINK("x")|<b>[click](x)\nsecond'


@pytest.fixture
def hostile(config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Return a run where somebody chose their display name with care."""
    answers = graph()
    answers["/applications"].append(
        registration(
            "hostile",
            displayName=HOSTILE,
            passwordCredentials=[
                {"keyId": "k", "startDateTime": None, "endDateTime": None}
            ],
        )
    )
    answers["/servicePrincipals"].append(principal("hostile", displayName=HOSTILE))
    answers[f"/applications/{app_object('hostile')}/owners"] = [user_owner("ada")]
    folder = collected(config, monkeypatch, tmp_path, answers=answers)
    analyse_run(folder, config)
    return folder


def test_the_reports(hostile: Path, config: Config, tmp_path: Path) -> None:
    """Every document is written, private, and holds nothing that runs."""
    out = tmp_path / "out"
    written = write_reports(hostile, config, out)
    names = {path.relative_to(out / hostile.name).as_posix() for path in written}
    assert {
        "summary.md",
        "risk-register.csv",
        "risk-register.md",
        "credential-register.csv",
        "credential-register.md",
        "permission-ledger.csv",
        "creators.csv",
        "creators.md",
        "coverage.csv",
        "findings.csv",
        "evidence.zip",
        f"actions/{app_id('legacy')}.md",
    } <= names
    assert all(path.stat().st_mode & 0o077 == 0 for path in written)
    assert (out / hostile.name).stat().st_mode & 0o077 == 0
    base = out / hostile.name
    rows = list(csv.DictReader(io.StringIO((base / "risk-register.csv").read_text())))
    assert len(rows) == len(view(hostile, config, "register"))
    assert {row["application"][0] for row in rows if "HYPERLINK" in str(row)} == {"'"}
    documents = "".join(path.read_text() for path in written if path.suffix == ".md")
    assert "<b>" not in documents
    assert "[click](x)" not in documents
    summary = (base / "summary.md").read_text()
    for title in ("Applications by posture", "Tier 0 holders", "Not assessed"):
        assert f"## {title}" in summary
    sheet = (base / f"actions/{app_id('legacy')}.md").read_text()
    assert "Now: Untrusted. Once every finding is closed: Trusted Peer." in sheet
    assert write_reports(hostile, config, out) == written


def test_the_evidence_pack_adds_up(run: Path, config: Config, tmp_path: Path) -> None:
    """Every file is listed with its sum, and the policy is there too."""
    write_reports(run, config, tmp_path / "out")
    pack = tmp_path / "out" / run.name / "evidence.zip"
    with zipfile.ZipFile(pack) as archive:
        sums = dict(
            reversed(line.split("  ", 1))
            for line in archive.read("SHA256SUMS").decode().splitlines()
        )
        names = set(archive.namelist()) - {"SHA256SUMS"}
        assert set(sums) == names
        for name in names:
            assert hashlib.sha256(archive.read(name)).hexdigest() == sums[name]
    assert "run/manifest.json" in names
    assert any(name.endswith("/checks.yaml") for name in names)


@pytest.mark.parametrize(
    ("value", "cell"),
    [
        ("=1+1", "'=1+1"),
        ("  @x", "'  @x"),
        ("-5", "'-5"),
        (-5, "-5"),
        (None, ""),
        ("a\nb", "a b"),
    ],
)
def test_a_spreadsheet_runs_nothing(value: Any, cell: str) -> None:
    """A number stays a number."""
    assert spreadsheet_cell(value) == cell


def test_names_stay_in_their_place() -> None:
    """A company AppID comes from a file somebody else wrote."""
    assert file_name("../../etc/passwd") == "etc_passwd"
    assert file_name("..") == "unnamed"
    assert markdown_cell("a|b") == "a\\|b"


async def called(config: Config, name: str, **arguments: Any) -> Any:
    """Call one assessment tool and return its payload."""
    server = register_assess_tools(FastMCP("test"), config)
    async with Client(server) as client:
        result = await client.call_tool(name, arguments)
    return result.structured_content


async def test_the_tools_answer_from_the_stored_run(run: Path, config: Config) -> None:
    """With no credential and no network."""
    summary = await called(config, "assess_summary")
    assert summary["run_id"] == run.name
    report = await called(config, "assess_application", app="legacy")
    assert report["applications"][0]["posture"] == "Untrusted"
    assert {row["check_id"] for row in report["findings"]} >= {"CRD-01", "USE-01"}
    grants = await called(config, "assess_permissions", app="rogue", tier="0", limit=1)
    assert len(grants["result"]) == 1
    makers = await called(config, "assess_creators", app="rogue")
    assert makers["result"][0]["approved"] == "no"
    old = await called(config, "assess_credentials", state="expired")
    assert {row["state"] for row in old["result"]} == {"expired"}
    bare = await called(config, "assess_coverage", state="uncovered")
    assert "covered" not in {row["state"] for row in bare["result"]}
    answer = await called(
        config,
        "assess_decision",
        consumer="legacy",
        producer="api",
        permission="documents.read",
    )
    assert answer["decision"] == "deny"
    with pytest.raises(Exception, match="no application called"):
        await called(config, "assess_application", app="nobody")


async def test_a_tool_and_a_command_give_the_same_answer(
    run: Path, config: Config
) -> None:
    """The two surfaces share one query."""
    tool = await called(config, "assess_coverage", state="uncovered")
    command = CliRunner().invoke(
        cli, ["assess", "coverage", "--state", "uncovered", "--output", "json"]
    )
    assert tool["result"] == json.loads(command.stdout)


def test_the_report_and_decide_commands(run: Path, tmp_path: Path) -> None:
    """A refusal exits with one, so a script can act on it."""
    runner = CliRunner()
    out = tmp_path / "written"
    wrote = runner.invoke(cli, ["assess", "report", "--out", str(out)])
    assert wrote.exit_code == 0, wrote.output
    assert (out / run.name / "summary.md").is_file()
    asking = ["assess", "decide", "--consumer", "legacy", "--producer", "api"]
    asking += ["--permission", "documents.read"]
    table_form = runner.invoke(cli, asking)
    assert table_form.exit_code == 1
    assert "Deny" in table_form.output
    answer = runner.invoke(cli, [*asking, "--output", "json"])
    assert answer.exit_code == 1
    assert json.loads(answer.stdout)["tenant_id"] == TENANT


def test_an_application_nobody_assessed_is_an_error(run: Path, config: Config) -> None:
    """Rather than an empty report, which reads as a clean one."""
    with pytest.raises(ConfigError, match="no application called"):
        analyse.application_report(run, config, "nobody")
