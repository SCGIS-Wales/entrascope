"""Turn the evidence of one run into a database, and judge it.

Nothing here touches the network. The same evidence and the same policy give
the same answer on any day.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from entrascope.assess import (
    classify,
    coverage,
    ledger,
    lifecycle,
    permissions,
    policies,
    powers,
    retirement,
    surface,
)
from entrascope.assess.checks import run_checks
from entrascope.assess.decision import postures
from entrascope.assess.store import (
    Evidence,
    Row,
    insert,
    load_evidence,
    new_database,
    open_run,
    select,
    table_rows,
)
from entrascope.config import AssessConfig, Config, load_assess_config
from entrascope.discovery import text
from entrascope.logger import get_logger
from entrascope.models import ConfigError

log = get_logger(__name__)

Tables = dict[str, Iterable[Mapping[str, Any]]]


def run_row(evidence: Evidence) -> Row:
    """Return what the run says about itself."""
    manifest = evidence.manifest
    return {
        **{
            name: manifest.get(name)
            for name in (
                "tenant_name",
                "collected_at",
                "licence",
                "identity",
                "delegated",
                "version",
            )
        },
        "inventory": len(evidence.inventory)
        if evidence.inventory is not None
        else None,
    }


def registration_controls(evidence: Evidence) -> list[Row]:
    """Return the tenant settings that widen every delegated route."""
    return [
        row
        for policy in evidence.of("authorization_policy")
        for row in (
            {
                "name": "users may register applications",
                "value": policy["may_create_apps"],
                "detail": (
                    "Every member user may register an application."
                    if policy["may_create_apps"]
                    else "Only a directory role may register an application."
                ),
            },
            {
                "name": "user consent policies",
                "value": len(policy["consent_policies"] or []),
                "detail": ", ".join(policy["consent_policies"] or [])
                or "Users may consent to nothing.",
            },
        )
    ]


def build_tables(evidence: Evidence, config: Config, assess: AssessConfig) -> Tables:
    """Work out every fact the checks ask about."""
    tenant = text(evidence.manifest["tenant_id"])
    now = lifecycle.as_of(evidence.manifest)
    app_ids = frozenset(text(row["app_id"]) for row in evidence.of("applications"))
    principals = classify.classed_principals(
        evidence.of("service_principals"), app_ids, tenant, config
    )
    subjects = classify.subjects(evidence, principals, tenant, config, assess)
    owners = classify.owners(evidence, subjects)
    directory = permissions.directory_of(evidence, principals, subjects, assess)
    granted = permissions.permission_ledger(evidence, directory, config, assess)
    controls = powers.edges(granted, owners, subjects)
    exposed = permissions.exposed_roles(evidence, directory, assess)
    able = powers.power_rows(granted, controls, assess)
    reach = policies.reach_rows(
        subjects,
        granted,
        exposed,
        able,
        policies.unread_sources(evidence, subjects, assess),
    )
    attached = policies.attached_policies(
        evidence, subjects, assess, lifecycle.duration_days
    )
    usage = surface.usage_rows(evidence, subjects, now)
    credentials = lifecycle.credentials(
        evidence, principals, subjects, now, config, assess
    )
    activity = evidence.statuses.get("sign_in_activity")
    known = [
        *app_ids,
        *(text(row[name]) for row in principals for name in ("app_id", "object_id")),
    ]
    return {
        "run": [run_row(evidence)],
        "source_status": [item._asdict() for item in evidence.statuses.values()],
        "application": evidence.of("applications"),
        "service_principal": principals,
        "subject": subjects,
        "owner": owners,
        "permission_grant": granted,
        "role_exposed": exposed,
        "role_definition": powers.role_definitions(evidence, assess),
        "power": able,
        "edge": controls,
        "creation": powers.creations(evidence),
        "approved": powers.approvals(assess),
        "unmapped": powers.unmapped(evidence, assess),
        "ca_policy": coverage.policy_rows(evidence, known),
        "ca_coverage": coverage.coverage_rows(evidence, principals, subjects, assess),
        "surface": surface.surface_rows(evidence, subjects, assess),
        "redirect": surface.redirect_rows(evidence, subjects),
        "usage": usage,
        "protection": surface.protection_rows(evidence, subjects),
        "recommendation": evidence.of("recommendations"),
        "credential": credentials,
        "attached_policy": attached,
        "policy_risk": policies.weaknesses(attached),
        "reach": reach,
        "retirement": retirement.retirement_rows(
            subjects,
            usage,
            reach,
            credentials,
            assess.policies.retirement,
            assess.thresholds,
            activity_read=activity is not None and activity.state == "collected",
        ),
        "tenant_control": [
            *lifecycle.controls(lifecycle.policy_limits(evidence, assess)),
            *coverage.licence_control(evidence, assess),
            *registration_controls(evidence),
        ],
    }


def analyse_run(folder: Path, config: Config) -> dict[str, Any]:
    """Analyse one run, record it in the ledger, and summarise it."""
    assess = load_assess_config(config)
    settings = assess.sources.collection
    evidence = load_evidence(folder, assess)
    tenant, run_id = text(evidence.manifest["tenant_id"]), folder.name
    with new_database(folder, settings) as connection:
        for table, rows in build_tables(evidence, config, assess).items():
            insert(connection, table, rows, tenant, run_id)
        findings, unjudged, blind = run_checks(connection, evidence, assess)
        insert(connection, "finding", findings, tenant, run_id)
        insert(connection, "not_assessed", unjudged, tenant, run_id)
        placed = postures(table_rows(connection, "subject"), findings, unjudged, assess)
        insert(connection, "posture", placed, tenant, run_id)
    ledger.record(
        folder.parent,
        run_id,
        text(evidence.manifest["collected_at"]),
        findings,
        blind,
        settings,
    )
    log.info("analysed run %s: %d findings", run_id, len(findings))
    return summary(folder, config)


def ledger_of(folder: Path, config: Config) -> tuple[Row, ...]:
    """Return the tenant's ledger as it stood at one run."""
    with open_run(folder) as connection:
        (run,) = select(connection, "SELECT collected_at FROM run")
    return ledger.read_ledger(
        folder.parent,
        folder.name,
        load_assess_config(config).thresholds.age_bands,
        run["collected_at"],
    )


def summary(folder: Path, config: Config) -> dict[str, Any]:
    """Return the shape of one analysed run."""
    with open_run(folder) as connection:
        (run,) = select(connection, "SELECT * FROM run")
        counted = {
            name: {
                row["label"]: row["total"]
                for row in select(
                    connection,
                    f"SELECT {column} AS label, COUNT(*) AS total "
                    f"FROM {table} GROUP BY 1 ORDER BY 1",
                )
            }
            for name, table, column in (
                ("classes", "subject", "class"),
                ("postures", "posture", "posture"),
                ("credentials", "credential", "state"),
                ("findings", "finding", "check_id"),
                ("not_assessed", "not_assessed", "check_id"),
            )
        }
        unavailable = select(
            connection,
            "SELECT source, state, detail FROM source_status "
            "WHERE state <> 'collected' ORDER BY source",
        )
    return {
        "tenant_id": run["tenant_id"],
        "tenant": run["tenant_name"],
        "run_id": run["run_id"],
        "collected_at": run["collected_at"],
        **counted,
        "unavailable_sources": unavailable,
        "since_the_last_run": ledger.movement(ledger_of(folder, config), folder.name),
    }


def view(folder: Path, config: Config, name: str) -> list[Row]:
    """Return one of the views in reports.yaml."""
    spec = load_assess_config(config).reports.views[name]
    with open_run(folder) as connection:
        return select(connection, spec.query)


def rows_where(
    folder: Path,
    config: Config,
    name: str,
    app: str | None = None,
    **wanted: str | None,
) -> list[Row]:
    """Return the rows of a view about one application and with these values."""
    chosen = {column: value for column, value in wanted.items() if value is not None}
    return [
        row
        for row in about(view(folder, config, name), app)
        if all(text(row[column]) == value for column, value in chosen.items())
    ]


#: Coverage states that leave an application open to a sign in no policy checks.
UNCOVERED = ("not covered", "excluded", "report only")


def coverage_where(
    folder: Path, config: Config, app: str | None, state: str | None
) -> list[Row]:
    """Return coverage, where uncovered means that nothing is enforced."""
    if state != "uncovered":
        return rows_where(folder, config, "coverage", app, state=state)
    return [
        row
        for row in rows_where(folder, config, "coverage", app)
        if row["state"] in UNCOVERED
    ]


def application_report(folder: Path, config: Config, app: str) -> dict[str, Any]:
    """Return what a run says about one application, gaps included."""
    placed = rows_where(folder, config, "register", app)
    if not placed:
        raise ConfigError(f"Run {folder.name} assessed no application called {app}.")
    known = {row["app_id"] for row in placed}
    with open_run(folder) as connection:
        unseen = table_rows(connection, "not_assessed")
    return {
        "applications": placed,
        "findings": [
            row for row in view(folder, config, "findings") if row["app_id"] in known
        ],
        "not_assessed": [
            {key: row[key] for key in ("app_id", "check_id", "reason")}
            for row in unseen
            if row["app_id"] in known
        ],
    }


def caveats(folder: Path, config: Config, name: str) -> list[str]:
    """Say which of the sources behind a view were not collected whole."""
    needs = load_assess_config(config).reports.views[name].needs
    with open_run(folder) as connection:
        rows = select(
            connection,
            "SELECT source, state, detail FROM source_status "
            "WHERE state <> 'collected' ORDER BY source",
        )
    return [
        f"{row['source']} is {row['state']}, so this list may be incomplete."
        for row in rows
        if row["source"] in needs
    ]


def summary_rows(found: Mapping[str, Any]) -> list[Row]:
    """Lay a summary out one fact to a line, for reading on a terminal."""
    rows: list[Row] = []
    for name, value in found.items():
        label = name.replace("_", " ")
        if isinstance(value, Mapping):
            rows.extend(
                {"what": label, "which": str(key).replace("_", " "), "value": item}
                for key, item in value.items()
                if not isinstance(item, Mapping)
            )
        elif isinstance(value, list):
            rows.extend(
                {"what": label, "which": item["source"], "value": item["state"]}
                for item in value
            )
        else:
            rows.append({"what": label, "which": "", "value": value})
    return rows


#: The columns that identify an application, any of which may be typed.
NAMES = (
    "app_id",
    "object_id",
    "company_app_id",
    "application",
    "holder",
    "holder_app_id",
)


def about(rows: Iterable[Row], app: str | None) -> list[Row]:
    """Keep the rows about one application, named any way a person would."""
    if not app:
        return list(rows)
    wanted = app.lower()
    return [
        row for row in rows if wanted in {text(row.get(name)).lower() for name in NAMES}
    ]
