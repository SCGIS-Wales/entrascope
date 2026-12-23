"""Drift between runs, and the files for ServiceNow and Splunk."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastmcp import Client, FastMCP

from entrascope.assess.analyse import analyse_run
from entrascope.assess.drift import drift, run_before
from entrascope.assess.exports import filled, write_export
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
    principal,
    registration,
    sp_object,
    user_owner,
)

DENIED = GraphReply("", status=403, code="Denied", message="no")


@pytest.fixture
def runs(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[Path, Path]:
    """Return two runs of one tenant, a week apart, with changes between them."""
    first = collected(config, monkeypatch, tmp_path)
    analyse_run(first, config)
    answers = graph()
    answers["/applications"].append(registration("arrived"))
    answers["/servicePrincipals"].append(principal("arrived"))
    for row in answers["/servicePrincipals"]:
        if row["displayName"] == "claimed":
            row["accountEnabled"] = False
    answers[f"/applications/{app_object('claimed')}/owners"] = [user_owner("visitor")]
    answers[f"/servicePrincipals/{sp_object('client')}/appRoleAssignments"] = []
    second = collected(
        config, monkeypatch, tmp_path, answers=answers, now=NOW + timedelta(days=7)
    )
    analyse_run(second, config)
    return first, second


def test_what_changed_is_named(runs: tuple[Path, Path], config: Config) -> None:
    """Arrivals, departures and changes each have a line."""
    found = drift(runs[1], config)
    assert (found["from_run"], found["to_run"]) == (runs[0].name, runs[1].name)
    changes = {(row["what"], row["change"], row["which"]) for row in found["changes"]}
    assert ("applications", "appeared", "arrived") in changes
    assert ("applications", "enabled changed", "claimed") in changes
    owners = {row[1:] for row in changes if row[0] == "owners"}
    assert owners == {("appeared", "claimed, visitor"), ("gone", "claimed, ada")}
    lost = [
        row
        for row in found["changes"]
        if row["what"] == "permissions" and row["change"] == "gone"
    ]
    assert lost
    assert {row["app_id"] for row in lost} == {app_id("client")}
    assert found["not_compared"] == []


def test_two_runs_that_match_have_no_drift(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A day in which nothing happened reports nothing."""
    first = collected(config, monkeypatch, tmp_path)
    analyse_run(first, config)
    second = collected(config, monkeypatch, tmp_path, now=NOW + timedelta(hours=1))
    analyse_run(second, config)
    assert drift(second, config)["changes"] == []


def test_a_refused_source_is_not_a_departure(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Losing a permission must not look like every policy being removed."""
    first = collected(config, monkeypatch, tmp_path)
    analyse_run(first, config)
    second = collected(
        config,
        monkeypatch,
        tmp_path,
        refused={"/identity/conditionalAccess/policies": DENIED},
        now=NOW + timedelta(days=1),
    )
    analyse_run(second, config)
    found = drift(second, config)
    (skipped,) = found["not_compared"]
    assert skipped["what"] == "conditional access"
    assert "denied" in skipped["reason"]
    assert not [row for row in found["changes"] if row["what"] == skipped["what"]]


def test_a_tenant_without_the_licence_can_still_be_compared(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without the licence no role can be eligible, so nothing is missing."""
    sources = load_assess_config(config).sources
    spec = sources.sources["role_eligibility"]
    reply = GraphReply("", status=400, code=sources.unlicensed_codes[0], message="no")
    for hours in (0, 1):
        run = collected(
            config,
            monkeypatch,
            tmp_path,
            refused={spec.path: reply},
            now=NOW + timedelta(hours=hours),
        )
        analyse_run(run, config)
    assert drift(run, config)["not_compared"] == []


def test_runs_that_cannot_be_compared_are_refused(
    runs: tuple[Path, Path], config: Config
) -> None:
    """The first run has nothing before it, and time runs one way."""
    with pytest.raises(ConfigError, match="no run before"):
        run_before(runs[0])
    with pytest.raises(ConfigError, match="not earlier"):
        drift(runs[0], config, runs[1])
    with pytest.raises(ConfigError, match="different tenants"):
        drift(runs[1], config, runs[0].parent.parent / "other" / runs[0].name)


def test_requests_keep_their_identity_between_runs(
    runs: tuple[Path, Path], config: Config, tmp_path: Path
) -> None:
    """The next run updates a request and does not open another."""
    seen = []
    for run in runs:
        (path,) = write_export(run, config, "servicenow", tmp_path / "out")
        assert path.stat().st_mode & 0o777 == 0o600
        records = json.loads(path.read_text())["records"]
        assert records
        assert len({row["correlation_id"] for row in records}) == len(records)
        assert all("Action: " in row["description"] for row in records)
        seen.append(
            {
                row["correlation_id"]
                for row in records
                if app_id("legacy") in row["description"]
            }
        )
    assert seen[0]
    assert seen[0] == seen[1]


def test_every_comparison_names_real_sources(config: Config) -> None:
    """A misspelt source would never be missing, so nothing would be skipped."""
    assess = load_assess_config(config)
    for spec in assess.reports.drift.values():
        assert set(spec.needs) <= set(assess.sources.sources)
    assert set(assess.exports.splunk.views) <= set(assess.reports.views)


def test_values_are_never_templates() -> None:
    """A name with braces in it is only a name."""
    assert filled("{name}!", {"name": "{secret}"}) == "{secret}!"


def test_every_event_is_a_line_of_its_own(
    runs: tuple[Path, Path], config: Config, tmp_path: Path
) -> None:
    """The time is when the tenant was read and not when the file was made."""
    (path,) = write_export(runs[0], config, "splunk", tmp_path / "out")
    events = [json.loads(line) for line in path.read_text().splitlines()]
    assert {event["time"] for event in events} == {NOW.timestamp()}
    assert {event["sourcetype"] for event in events} >= {
        "entrascope:finding",
        "entrascope:credential",
    }
    assert {event["event"]["run_id"] for event in events} == {runs[0].name}


def test_the_commands_run(runs: tuple[Path, Path], tmp_path: Path) -> None:
    """Both work from the command line."""
    ask = ["--output", "json", "assess", "drift", "--since", runs[0].name]
    changed = CliRunner().invoke(cli, ask)
    assert changed.exit_code == 0, changed.output
    assert json.loads(changed.output)["from_run"] == runs[0].name
    table = CliRunner().invoke(cli, ["--output", "table", "assess", "drift"])
    assert table.exit_code == 0, table.output
    written = CliRunner().invoke(
        cli,
        ["assess", "export", "--to", "splunk", "--out", str(tmp_path / "out")],
    )
    assert written.exit_code == 0, written.output
    assert (tmp_path / "out" / runs[1].name / "splunk-events.jsonl").is_file()


@pytest.mark.usefixtures("runs")
async def test_the_drift_tool_answers(config: Config) -> None:
    """An agent can ask what changed."""
    server: FastMCP = FastMCP("test")
    register_assess_tools(server, config)
    async with Client(server) as client:
        answer = await client.call_tool("assess_drift", {})
    assert "arrived" in str(answer.content)
