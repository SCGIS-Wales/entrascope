"""Run folders, raw evidence, and the database a run is analysed into.

One folder holds one run of one tenant: a JSON Lines file for each source, a
manifest, and a database built from them. The manifest is written last, so a
folder without one is a collection that never finished and is never analysed.

What is in here maps the weaknesses of a tenant. Every folder is readable by
its owner alone, and a folder that is not refuses to be used.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, NamedTuple

from entrascope.config import AssessConfig, CollectionSettings
from entrascope.credentials import permission_bits, required_mode
from entrascope.discovery import pluck
from entrascope.logger import get_logger
from entrascope.models import ConfigError, GraphReply, SourceStatus

log = get_logger(__name__)

MANIFEST = "manifest.json"
DATABASE = "run.db"
INVENTORY = "unity-inventory.json"
TIERING = "tiering.json"
HOSTS = "redirect-hosts.json"
RAW = "raw"

#: The word that means the newest run.
LATEST = "latest"

#: Permission bits that let anybody but the owner in.
OTHERS = 0o077

Row = dict[str, Any]

#: Every table, and its columns. Each also carries the tenant and the run.
TABLES: dict[str, tuple[str, ...]] = {
    "run": (
        "tenant_name",
        "collected_at",
        "licence",
        "identity",
        "delegated",
        "version",
        "inventory",
    ),
    "source_status": (
        "source",
        "state",
        "rows",
        "detail",
        "permission",
        "licence",
        "gaps",
    ),
    "application": (
        "object_id",
        "app_id",
        "display_name",
        "unique_name",
        "created",
        "audience",
        "token_version",
        "lock_enabled",
        "public_client",
        "implicit_access_token",
        "implicit_id_token",
        "identifier_uris",
    ),
    "service_principal": (
        "object_id",
        "app_id",
        "display_name",
        "created",
        "sp_type",
        "owner_tenant_id",
        "class",
        "enabled",
        "assignment_required",
        "audience",
        "sso_mode",
    ),
    "subject": (
        "app_id",
        "object_id",
        "application_id",
        "service_principal_id",
        "display_name",
        "class",
        "assessed",
        "provenance",
        "company_app_id",
        "company_app_id_source",
        "unique_name",
        "enabled",
        "assignment_required",
        "audience",
        "single_tenant",
        "created",
    ),
    "owner": (
        "app_id",
        "object_id",
        "placed",
        "owner_id",
        "owner_name",
        "owner_type",
        "enabled",
        "guest",
        "accountable",
    ),
    "credential": (
        "key_id",
        "app_id",
        "object_id",
        "placed",
        "kind",
        "usage",
        "label",
        "thumbprint",
        "start",
        "end",
        "state",
        "age_days",
        "days_left",
        "days_expired",
        "age_band",
        "lifetime_days",
        "limit_days",
        "superseded",
        "sole",
        "saml_signing",
        "last_use",
        "issuer",
        "subject",
    ),
    "permission_grant": (
        "holder_id",
        "holder_app_id",
        "holder",
        "holder_type",
        "holder_class",
        "company_app_id",
        "provenance",
        "form",
        "acts_as",
        "resource_id",
        "resource_app_id",
        "resource",
        "resource_class",
        "kind",
        "permission_id",
        "permission",
        "description",
        "resolved",
        "enabled",
        "consent_type",
        "principal_id",
        "principal",
        "worst_user",
        "scope",
        "created",
        "declared",
        "tier",
        "tier_source",
        "level",
        "powers",
        "evidence",
    ),
    "role_exposed": (
        "app_id",
        "object_id",
        "permission_id",
        "kind",
        "value",
        "description",
        "enabled",
        "consent",
        "level",
        "in_convention",
        "for_applications",
        "for_users",
        "user_consent",
        "held_by_applications",
        "held_by_users",
        "held_by_groups",
    ),
    "role_definition": (
        "role_id",
        "display_name",
        "built_in",
        "actions",
        "powers",
    ),
    "power": (
        "identity_id",
        "app_id",
        "identity",
        "identity_type",
        "power",
        "route",
        "via",
        "reach",
        "direct",
        "tenant_wide",
        "acting_user",
        "evidence",
    ),
    "edge": (
        "source_id",
        "source_app_id",
        "source",
        "source_type",
        "target_app_id",
        "kind",
    ),
    "creation": ("event_id", "activity", "at", "by_app_id", "by_id", "target_id"),
    "approved": ("app_id", "kind", "power"),
    "unmapped": ("name", "kind"),
    "ca_policy": (
        "policy_id",
        "name",
        "state",
        "controls",
        "users",
        "conditions",
        "targets",
        "stale",
    ),
    "ca_coverage": (
        "app_id",
        "object_id",
        "role",
        "state",
        "policies",
        "controls",
        "users",
        "conditions",
        "excluded_by",
        "incomplete_sets",
    ),
    "surface": (
        "app_id",
        "object_id",
        "exposes",
        "foreign_uris",
        "token_version",
        "implicit_access_token",
        "implicit_id_token",
        "public_client",
        "validation_proven",
    ),
    "redirect": ("app_id", "object_id", "platform", "uri", "host", "problem"),
    "usage": (
        "app_id",
        "object_id",
        "last_activity",
        "days_idle",
        "days_old",
        "delegated_client",
        "delegated_resource",
        "application_client",
        "application_resource",
        "addresses",
    ),
    "protection": ("app_id", "object_id", "risk_state", "risk_level"),
    "recommendation": ("recommendation_id", "kind", "title", "status", "priority"),
    "attached_policy": (
        "kind",
        "policy_id",
        "name",
        "app_id",
        "object_id",
        "settings",
        "weaknesses",
    ),
    "policy_risk": (
        "kind",
        "policy_id",
        "name",
        "app_id",
        "object_id",
        "risk",
        "detail",
    ),
    "reach": (
        "app_id",
        "object_id",
        "grants",
        "offers",
        "highest_tier",
        "highest_level",
        "powers",
        "sensitive",
        "permissions",
        "unread",
    ),
    "retirement": (
        "app_id",
        "object_id",
        "words",
        "verdict",
        "reason",
        "priority",
        "last_activity",
        "live_credentials",
        "grants",
    ),
    "posture": ("app_id", "object_id", "posture", "score", "hard_failed", "reasons"),
    "tenant_control": ("name", "value", "detail"),
    "finding": (
        "check_id",
        "app_id",
        "object_id",
        "item",
        "title",
        "severity",
        "gate",
        "detail",
        "action",
        "evidence",
    ),
    "not_assessed": ("check_id", "app_id", "object_id", "gate", "reason"),
}


class Evidence(NamedTuple):
    """One run as it was collected, with properties renamed by configuration."""

    folder: Path
    manifest: Mapping[str, Any]
    #: The rows of each source. Each row names the object it was read for.
    rows: Mapping[str, tuple[Row, ...]]
    statuses: Mapping[str, SourceStatus]
    #: The Unity Deploy inventory, or nothing when none was supplied.
    inventory: tuple[Row, ...] | None
    #: The tier of each Graph application permission, or nothing without it.
    tiers: Mapping[str, str] | None
    #: Whether each redirect host resolved while the run was collected.
    hosts: Mapping[str, str]

    def of(self, source: str) -> tuple[Row, ...]:
        """Return the rows of one source, which may have none."""
        return self.rows.get(source, ())

    def usable(self, source: str) -> bool:
        """Return whether a source answered for at least some objects."""
        status = self.statuses.get(source)
        return status is not None and status.state in ("collected", "partial")


#: The key under which a row names the object it was read for.
ABOUT = "_about"


def assess_root(settings: CollectionSettings, home: Path | None = None) -> Path:
    """Return the folder that holds every run."""
    raw = settings.directory
    if raw.startswith("~"):
        base = home if home is not None else Path.home()
        return base / raw.removeprefix("~").lstrip("/")
    return Path(raw)


def private_folder(path: Path, settings: CollectionSettings) -> Path:
    """Create a folder only its owner can open, and refuse one that is not."""
    mode = required_mode(settings.directory_mode)
    absent = [item for item in (path, *path.parents) if not item.exists()]
    for item in reversed(absent):
        item.mkdir(mode=mode)
        item.chmod(mode)
    require_private(path)
    return path


def require_private(path: Path) -> None:
    """Refuse a run folder that anybody else can read."""
    if permission_bits(path) & OTHERS:
        raise ConfigError(
            f"{path} can be read by other people, and it maps the weaknesses of "
            f"a tenant.\n  Fix it with: chmod go-rwx {path}"
        )


def write_private(
    path: Path, content: str | bytes, settings: CollectionSettings
) -> Path:
    """Write a file only its owner can read, from the moment it exists."""
    data = content.encode() if isinstance(content, str) else content
    mode = required_mode(settings.file_mode)
    path.unlink(missing_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    return path


def scrubbed(value: Any, dropped: frozenset[str]) -> Any:
    """Return a payload without the properties that are never stored."""
    if isinstance(value, Mapping):
        return {
            key: scrubbed(item, dropped)
            for key, item in value.items()
            if key not in dropped
        }
    if isinstance(value, list):
        return [scrubbed(item, dropped) for item in value]
    return value


def write_raw(
    folder: Path,
    source: str,
    replies: Iterable[GraphReply],
    settings: CollectionSettings,
) -> Path:
    """Keep what one source answered, one line for each row."""
    dropped = frozenset(settings.never_stored)
    lines = [
        json.dumps({"about": reply.key, "row": scrubbed(row, dropped)}, sort_keys=True)
        for reply in replies
        for row in reply.rows
    ]
    raw = private_folder(folder / RAW, settings)
    return write_private(
        raw / f"{source}.jsonl", "".join(f"{line}\n" for line in lines), settings
    )


def write_json(path: Path, value: Any, settings: CollectionSettings) -> Path:
    """Write one JSON document."""
    return write_private(path, json.dumps(value, indent=2, default=str), settings)


def finished_runs(root: Path, tenant: str | None = None) -> tuple[Path, ...]:
    """Return every finished run, oldest first."""
    if not root.is_dir():
        return ()
    return tuple(
        sorted(
            (
                item.parent
                for item in root.glob(f"*/*/{MANIFEST}")
                if tenant is None or item.parent.parent.name == tenant
            ),
            key=lambda path: path.name,
        )
    )


def find_run(
    settings: CollectionSettings,
    run: str = LATEST,
    tenant: str | None = None,
    home: Path | None = None,
) -> Path:
    """Return the folder of one run, by its name or as the newest."""
    root = assess_root(settings, home)
    runs = finished_runs(root, tenant)
    if not runs:
        whose = f" for tenant {tenant}" if tenant else ""
        raise ConfigError(
            f"There is no finished run{whose} under {root}.\n"
            "  Collect one with:  entrascope assess collect"
        )
    tenants = sorted({item.parent.name for item in runs})
    if len(tenants) > 1:
        raise ConfigError(
            f"There are runs of {len(tenants)} tenants here: {', '.join(tenants)}.\n"
            "  Say which one is meant with:  --tenant <tenant id>"
        )
    chosen = runs[-1:] if run == LATEST else [item for item in runs if item.name == run]
    if not chosen:
        raise ConfigError(
            f"There is no run called {run}. The newest are "
            f"{', '.join(item.name for item in runs[-5:])}."
        )
    require_private(chosen[0])
    return chosen[0]


def read_manifest(folder: Path) -> dict[str, Any]:
    """Return what a run says about itself."""
    return dict(json.loads((folder / MANIFEST).read_text()))


def projected(row: Mapping[str, Any], columns: Mapping[str, str]) -> Row:
    """Rename the properties of one payload to the names used in here."""
    return {name: pluck(row, path) for name, path in columns.items()}


def read_raw(folder: Path, source: str, columns: Mapping[str, str]) -> tuple[Row, ...]:
    """Return the rows one source answered with, renamed."""
    path = folder / RAW / f"{source}.jsonl"
    if not path.is_file():
        return ()
    with path.open(encoding="utf-8") as handle:
        entries = [json.loads(line) for line in handle]
    return tuple(
        {ABOUT: entry["about"]}
        | (projected(entry["row"], columns) if columns else entry["row"])
        for entry in entries
    )


def read_tiers(folder: Path, assess: AssessConfig) -> dict[str, str] | None:
    """Return the tier of each permission identifier, where a run has them."""
    path = folder / TIERING
    if not path.is_file():
        return None
    pinned = assess.tiers.dataset
    return {
        item[pinned.id]: str(item[pinned.tier]) for item in json.loads(path.read_text())
    }


def load_evidence(folder: Path, assess: AssessConfig) -> Evidence:
    """Read a run back from disk."""
    manifest = read_manifest(folder)
    statuses = {
        item["source"]: SourceStatus(**{**item, "gaps": tuple(item["gaps"])})
        for item in manifest["sources"]
    }
    inventory, hosts = folder / INVENTORY, folder / HOSTS
    return Evidence(
        folder=folder,
        manifest=manifest,
        rows={
            name: read_raw(folder, name, spec.columns)
            for name, spec in assess.sources.sources.items()
        },
        statuses=statuses,
        inventory=(
            tuple(json.loads(inventory.read_text())) if inventory.is_file() else None
        ),
        tiers=read_tiers(folder, assess),
        hosts=json.loads(hosts.read_text()) if hosts.is_file() else {},
    )


def stored(value: Any) -> Any:
    """Return a value as SQLite keeps it."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, Mapping | list | tuple):
        return json.dumps(value, sort_keys=True, default=str)
    return value


def create_tables(connection: sqlite3.Connection) -> None:
    """Create every table, empty."""
    for name, columns in TABLES.items():
        listed = ", ".join(
            f'"{column}"' for column in ("tenant_id", "run_id", *columns)
        )
        connection.execute(f'CREATE TABLE "{name}" ({listed})')


def insert(
    connection: sqlite3.Connection,
    table: str,
    rows: Iterable[Mapping[str, Any]],
    tenant: str,
    run: str,
) -> None:
    """Add rows to one table, marked with the tenant and the run."""
    columns = TABLES[table]
    listed = ", ".join(f'"{column}"' for column in ("tenant_id", "run_id", *columns))
    marks = ", ".join("?" * (len(columns) + 2))
    connection.executemany(
        f'INSERT INTO "{table}" ({listed}) VALUES ({marks})',
        [
            (tenant, run, *(stored(row.get(column)) for column in columns))
            for row in rows
        ],
    )


@contextmanager
def new_database(
    folder: Path, settings: CollectionSettings
) -> Iterator[sqlite3.Connection]:
    """Build a run's database aside, and put it in place once it is whole."""
    building = write_private(folder / f"{DATABASE}.new", b"", settings)
    try:
        with closing(sqlite3.connect(building)) as connection:
            create_tables(connection)
            yield connection
            connection.commit()
        building.replace(folder / DATABASE)
    finally:
        building.unlink(missing_ok=True)


@contextmanager
def open_run(folder: Path) -> Iterator[sqlite3.Connection]:
    """Open an analysed run for reading only."""
    path = folder / DATABASE
    if not path.is_file():
        raise ConfigError(
            f"Run {folder.name} has not been analysed.\n"
            f"  Analyse it with:  entrascope assess analyse --run {folder.name}"
        )
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
        yield connection


def select(
    connection: sqlite3.Connection, query: str, values: Mapping[str, Any] | None = None
) -> list[Row]:
    """Run a query that can change nothing, and return its rows."""
    connection.execute("PRAGMA query_only = ON")
    try:
        cursor = connection.execute(query, dict(values or {}))
        names = [item[0] for item in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
    except sqlite3.Error as error:
        if "no such" in str(error):
            raise ConfigError(
                f"This run does not hold what was asked for: {error}. An older "
                "version may have analysed it.\n"
                "  Analyse it again with:  entrascope assess analyse --run <run>"
            ) from error
        raise ConfigError(
            f"A query in config/assess failed: {error}\n{query.strip()}"
        ) from error
    finally:
        connection.execute("PRAGMA query_only = OFF")


def table_rows(connection: sqlite3.Connection, table: str) -> Sequence[Row]:
    """Return a whole table."""
    return select(connection, f'SELECT * FROM "{table}"')
