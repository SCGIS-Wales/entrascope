"""Inventory, provenance, owners and the credential lifecycle, end to end."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from entrascope.assess import store
from entrascope.assess.analyse import about, analyse_run, ledger_of, view
from entrascope.assess.lifecycle import age_band, duration_days
from entrascope.assess.unity import read_inventory
from entrascope.cli import cli
from entrascope.config import Config, load_assess_config
from entrascope.models import ApiCallError, ConfigError, CredentialError, GraphReply
from tests.assess_tenant import (
    HOLDERS,
    NOW,
    TENANT,
    app_id,
    app_object,
    collected,
    dataset,
    graph,
    ident,
    preflight,
    sp_object,
)

DENIED = GraphReply("", status=403, code="Denied", message="no")


@pytest.fixture
def run(config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Return the made up tenant, collected and analysed."""
    folder = collected(config, monkeypatch, tmp_path)
    analyse_run(folder, config)
    return folder


def table(folder: Path, name: str) -> list[dict[str, Any]]:
    """Return one table of a run."""
    with store.open_run(folder) as connection:
        return list(store.table_rows(connection, name))


def found(folder: Path, check: str) -> set[tuple[str, str]]:
    """Return the application and the item of each finding of one check."""
    return {
        (row["app_id"], row["item"])
        for row in table(folder, "finding")
        if row["check_id"] == check
    }


def test_every_object_has_a_class(run: Path) -> None:
    """Classification comes first, and leaves nothing out but Microsoft."""
    classes = {row["display_name"]: row["class"] for row in table(run, "subject")}
    assert classes == {
        **dict.fromkeys(
            (
                "clean",
                "legacy",
                "claimed",
                "abandoned",
                "expiring",
                "saml",
                *HOLDERS,
                "exposed",
            ),
            "own-application",
        ),
        "headless": "own-registration-without-service-principal",
        "vendor": "third-party",
        "orphan": "unknown",
        "machine": "managed-identity",
    }
    principals = {row["display_name"]: row for row in table(run, "service_principal")}
    assert principals["graph"]["class"] == "microsoft-first-party"


def test_the_inventory_decides_provenance(run: Path) -> None:
    """A unique name in the right shape is a claim and not a proof."""
    rows = {row["display_name"]: row for row in table(run, "subject")}
    assert rows["clean"]["provenance"] == "managed"
    assert rows["legacy"]["provenance"] == "legacy"
    assert rows["claimed"]["provenance"] == "claimed"
    assert rows["claimed"]["company_app_id"] == "APP00003"
    assert found(run, "PRV-01") == {(app_id("claimed"), "")}


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ("OWN-01", {("legacy", ""), ("headless", ""), ("vendor", ""), ("orphan", "")}),
        ("OWN-02", {("legacy", "clean/principal")}),
        ("CRD-01", {("legacy", "legacy-long"), ("legacy", "legacy-hidden")}),
        ("CRD-02", {("legacy", "legacy-long")}),
        ("CRD-03", {("legacy", "legacy-hidden")}),
        ("CRD-04", {("legacy", "legacy-long")}),
        ("CRD-05", {("legacy", "")}),
        ("LIF-01", {("legacy", "legacy-old"), ("abandoned", "abandoned-only")}),
        ("LIF-02", {("abandoned", "")}),
        ("LIF-03", {("expiring", "expiring-cert")}),
        ("LIF-04", {("saml", "c2FtbA==")}),
        ("MID-01", {("machine", "")}),
    ],
)
def test_each_check_finds_what_was_planted(
    run: Path, check: str, expected: set[tuple[str, str]]
) -> None:
    """One object for each check, and nothing else reported by it."""
    planted = {
        (app_id(name), item if item in ("", "c2FtbA==") else ident(item))
        for name, item in expected
    }
    assert found(run, check) == planted


def test_an_old_expired_credential_blocks_a_peer(run: Path) -> None:
    """Inside the clean up period it is only advice."""
    gates = {
        row["item"]: row["gate"]
        for row in table(run, "finding")
        if row["check_id"] == "LIF-01"
    }
    assert gates == {
        ident("legacy-old"): "hard-peer",
        ident("abandoned-only"): "advisory",
    }


def test_the_tenants_own_limit_applies_when_it_is_stricter(run: Path) -> None:
    """The policy says ninety days, which is less than the threshold."""
    limits = {row["kind"]: row["limit_days"] for row in table(run, "credential")}
    assert limits["secret"] == 90
    assert limits["certificate"] == 365


def test_a_source_that_was_refused_is_never_a_pass(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The subjects are named as not assessed, and no finding is invented."""
    folder = collected(
        config,
        monkeypatch,
        tmp_path,
        refused={
            "/reports/appCredentialSignInActivities": DENIED,
            f"/applications/{app_object('legacy')}/owners": DENIED,
        },
        inventory=None,
    )
    result = analyse_run(folder, config)
    assert found(folder, "CRD-04") == set()
    assert (app_id("legacy"), "") not in found(folder, "OWN-01")
    unseen = {(row["check_id"], row["app_id"]) for row in table(folder, "not_assessed")}
    assert ("CRD-04", app_id("clean")) in unseen
    assert ("OWN-01", app_id("legacy")) in unseen
    assert ("OWN-01", app_id("clean")) not in unseen
    assert ("PRV-01", app_id("claimed")) in unseen
    assert {item["source"] for item in result["unavailable_sources"]} == {
        "credential_activity",
        "application_owners",
    }
    register = view(folder, config, "credentials")
    assert {row["last_use"] for row in register} == {"not assessed"}


def test_the_register_lists_every_expired_credential(run: Path, config: Config) -> None:
    """Longest expired first, with its age, its owners and what to do."""
    rows = view(run, config, "credentials")
    expired = [row for row in rows if row["state"] == "expired"]
    assert [row["days_expired"] for row in expired] == sorted(
        (row["days_expired"] for row in expired), reverse=True
    )
    oldest = expired[0]
    assert (oldest["label"], oldest["age_band"]) == ("legacy-old", "over 365")
    assert "left" in oldest["owners"]
    assert oldest["action"].startswith("Remove the expired entry")


def test_an_application_can_be_named_any_way(run: Path, config: Config) -> None:
    """By name, by identifier or by AppID."""
    rows = view(run, config, "findings")
    by_name = about(rows, "CLAIMED")
    assert by_name
    assert by_name == about(rows, "app00003") == about(rows, app_id("claimed"))
    assert about(rows, None) == rows


def test_nothing_secret_reaches_the_disk(run: Path) -> None:
    """The first characters of a secret are dropped before writing."""
    raw = (run / store.RAW / "applications.jsonl").read_text()
    assert "legacy-old" in raw
    assert "hint" not in raw


def test_a_run_is_private(run: Path, config: Config) -> None:
    """Only the owner can read it, and one that is open is refused."""
    assert {
        item.stat().st_mode & 0o777 for item in run.rglob("*") if item.is_file()
    } == {0o600}
    settings = load_assess_config(config).sources.collection
    assert store.find_run(settings) == run
    run.chmod(0o755)
    with pytest.raises(ConfigError, match="chmod"):
        store.find_run(settings)


def test_a_finding_closes_only_when_somebody_looked(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """New, still open, not seen, and gone."""
    key = ("LIF-01", ident("abandoned-only"))

    def state(folder: Path) -> dict[str, Any]:
        rows = {
            (row["check_id"], row["item"]): row for row in ledger_of(folder, config)
        }
        return dict(rows[key])

    first = collected(config, monkeypatch, tmp_path)
    assert analyse_run(first, config)["since_the_last_run"]["still_open"] == 0
    assert state(first)["state"] == "open"

    later = collected(config, monkeypatch, tmp_path, now=NOW + timedelta(days=40))
    counted = analyse_run(later, config)["since_the_last_run"]
    assert counted["still_open"] > 0
    assert (state(later)["days_open"], state(later)["open_band"]) == (40, "31 to 90")

    cleaned = graph()
    for row in cleaned["/applications"]:
        if row["displayName"] == "abandoned":
            row["passwordCredentials"] = []
    last = collected(
        config,
        monkeypatch,
        tmp_path,
        answers=cleaned,
        now=NOW + timedelta(days=50),
    )
    assert analyse_run(last, config)["since_the_last_run"]["remediated"] == 2
    assert state(last)["state"] == "remediated"
    analyse_run(first, config)
    assert state(last)["state"] == "remediated"
    assert state(first)["state"] == "open"


def test_a_run_that_cannot_start_leaves_nothing_to_analyse(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without the inventory of objects there is nothing to ask about."""
    with pytest.raises(ApiCallError, match="applications"):
        collected(config, monkeypatch, tmp_path, refused={"/applications": DENIED})
    settings = load_assess_config(config).sources.collection
    with pytest.raises(ConfigError, match="no finished run"):
        store.find_run(settings)


def test_a_refused_identity_collects_nothing(config: Config) -> None:
    """Preflight decides, and collection obeys it."""
    from entrascope.assess.collect import collect_run

    with pytest.raises(CredentialError, match="writes"):
        collect_run(config, preflight()._replace(refused="It writes."))


def test_microsofts_own_objects_are_never_asked_about(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """They are most of a tenant and none of its work."""
    folder = collected(config, monkeypatch, tmp_path)
    asked = json.loads((folder / store.MANIFEST).read_text())["sources"]
    assert {item["state"] for item in asked} == {"collected"}
    from entrascope.assess.collect import classes_found, object_sets

    sources = load_assess_config(config).sources
    replies = {
        "applications": (GraphReply("", tuple(graph()["/applications"])),),
        "service_principals": (GraphReply("", tuple(graph()["/servicePrincipals"])),),
        "delegated_grants": (
            GraphReply("", ({"resourceId": sp_object("graph"), "principalId": None},)),
        ),
    }
    classes = classes_found(replies, TENANT, config)
    assert sp_object("graph") not in object_sets("holders", replies, classes, sources)
    assert sp_object("graph") in object_sets("resources", replies, classes, sources)


def test_an_inventory_needs_application_identifiers(
    config: Config, tmp_path: Path
) -> None:
    """An entry that names an application only by name proves nothing."""
    mapping = load_assess_config(config).sources.unity_inventory
    path = tmp_path / "inventory.json"
    good = {"appId": "a", "uniqueName": "n", "tenantId": TENANT.upper()}
    path.write_text(json.dumps({"applications": [good, {**good, "tenantId": "other"}]}))
    assert [item["app_id"] for item in read_inventory(path, mapping, TENANT)] == ["a"]
    path.write_text(json.dumps([{"uniqueName": "n"}]))
    with pytest.raises(ConfigError, match="have no appId"):
        read_inventory(path, mapping, TENANT)
    path.write_text('{"something": 1}')
    with pytest.raises(ConfigError, match="not an inventory"):
        read_inventory(path, mapping, TENANT)
    path.write_text("nonsense")
    with pytest.raises(ConfigError, match="Could not read"):
        read_inventory(path, mapping, TENANT)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("P90D", 90), ("P1Y", 365), ("P2M", 60), ("P1W", 7), ("P", None), ("soon", None)],
)
def test_a_policy_lifetime_is_read(value: str, expected: int | None) -> None:
    """In whichever unit the policy was written."""
    assert duration_days(value) == expected


def test_age_bands() -> None:
    """The edges belong to the lower band."""
    edges = (30, 90, 365)
    assert [age_band(day, edges) for day in (0, 30, 31, 365, 366, None)] == [
        "0 to 30",
        "0 to 30",
        "31 to 90",
        "91 to 365",
        "over 365",
        "",
    ]


def test_the_commands_answer_from_the_stored_run(
    config: Config, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Collect, analyse and look, as an engineer would."""
    from entrascope.assess import preflight as module
    from entrascope.assess import tiering

    collected(config, monkeypatch, tmp_path / "elsewhere")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(module, "run_preflight", lambda *args, **kwargs: preflight())
    monkeypatch.setattr(tiering, "load_dataset", lambda *args: dataset())
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps([{"appId": app_id("clean")}]))

    def call(*words: str) -> Any:
        return CliRunner().invoke(cli, ["assess", *words], obj={})

    missing = call("analyse")
    assert missing.exit_code == 4, missing.output
    gathered = call("collect", "--unity-inventory", str(inventory))
    assert gathered.exit_code == 0, gathered.output
    early = call("findings")
    assert early.exit_code == 4
    assert "has not been analysed" in early.output
    assert call("analyse").exit_code == 0
    whole = json.loads(call("analyse", "--output", "json").stdout)
    assert whole["tenant"] == "Example tenant"
    listed = json.loads(
        call("credentials", "--state", "expired", "--output", "json").stdout
    )
    assert {row["state"] for row in listed} == {"expired"}
    named = json.loads(
        call(
            "findings", "--app", "claimed", "--check", "prv-01", "--output", "json"
        ).stdout
    )
    assert [row["application"] for row in named] == ["claimed"]
    held = json.loads(
        call("permissions", "--app", "rogue", "--tier", "0", "--output", "json").stdout
    )
    assert {row["permission"] for row in held} == {
        "Application.ReadWrite.OwnedBy",
        "AppRoleAssignment.ReadWrite.All",
    }
    makers = json.loads(call("creators", "--output", "json").stdout)
    assert {"rogue", "provisioner", "root"} <= {row["identity"] for row in makers}
    bare = json.loads(
        call("coverage", "--state", "uncovered", "--output", "json").stdout
    )
    assert "legacy" in {row["application"] for row in bare}
