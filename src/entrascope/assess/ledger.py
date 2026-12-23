"""The ledger: when each finding was first seen, and whether it has gone.

One file for each tenant, kept across runs. It records what every run observed,
and works out the state of each finding from that every time. Analysing a run
twice, or an old run after a new one, therefore gives the same ledger.

A finding closes when a later run looked and did not find it. A run that could
not look closes nothing.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from entrascope.assess.lifecycle import age_band
from entrascope.assess.store import Row, select, write_private
from entrascope.config import CollectionSettings
from entrascope.discovery import parse_timestamp

LEDGER = "ledger.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen (
    run_id TEXT, collected_at TEXT, check_id TEXT, object_id TEXT, item TEXT,
    app_id TEXT
);
CREATE TABLE IF NOT EXISTS unseen (run_id TEXT, check_id TEXT, app_id TEXT);
CREATE TABLE IF NOT EXISTS looked (run_id TEXT PRIMARY KEY, collected_at TEXT);
"""

Key = tuple[str, str, str]


def record(
    folder: Path,
    run_id: str,
    collected_at: str,
    findings: Iterable[Mapping[str, Any]],
    blind: Iterable[Mapping[str, Any]],
    settings: CollectionSettings,
) -> None:
    """Replace what one run observed."""
    path = folder / LEDGER
    if not path.is_file():
        write_private(path, b"", settings)
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(SCHEMA)
        with connection:
            for table in ("seen", "unseen", "looked"):
                connection.execute(f"DELETE FROM {table} WHERE run_id = ?", (run_id,))
            connection.execute(
                "INSERT INTO looked VALUES (?, ?)", (run_id, collected_at)
            )
            connection.executemany(
                "INSERT INTO seen VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        collected_at,
                        row["check_id"],
                        row["object_id"],
                        row["item"],
                        row["app_id"],
                    )
                    for row in findings
                ],
            )
            connection.executemany(
                "INSERT INTO unseen VALUES (?, ?, ?)",
                [(run_id, row["check_id"], row["app_id"]) for row in blind],
            )


def replay(
    runs: Iterable[Mapping[str, Any]],
    seen: Iterable[Mapping[str, Any]],
    unseen: Iterable[Mapping[str, Any]],
) -> dict[Key, Row]:
    """Work out the state of every finding from what each run observed."""
    by_run: dict[str, dict[Key, str]] = {}
    for row in seen:
        key = (row["check_id"], row["object_id"], row["item"])
        by_run.setdefault(row["run_id"], {})[key] = row["app_id"]
    # By application, because a finding may be about its registration or about
    # its service principal, and a gap is about both.
    blind = {(row["run_id"], row["check_id"], row["app_id"]) for row in unseen}
    entries: dict[Key, Row] = {}
    for run in sorted(runs, key=lambda item: str(item["run_id"])):
        run_id, when = run["run_id"], run["collected_at"]
        found = by_run.get(run_id, {})
        for key, app_id in found.items():
            before = entries.get(key, {})
            reopened = before.get("state") != "open"
            entries[key] = {
                "check_id": key[0],
                "object_id": key[1],
                "item": key[2],
                "app_id": app_id,
                "first_seen": when if reopened else before["first_seen"],
                "last_seen": when,
                "opened_run": run_id if reopened else before["opened_run"],
                "closed_run": "",
                "state": "open",
            }
        for key, entry in entries.items():
            if (
                key not in found
                and entry["state"] == "open"
                and (run_id, key[0], entry["app_id"]) not in blind
            ):
                entries[key] = {**entry, "state": "remediated", "closed_run": run_id}
    return entries


def read_ledger(
    folder: Path, until: str, bands: Iterable[int], now: str
) -> tuple[Row, ...]:
    """Return the ledger as it stood at one run, with the days each has been open."""
    path = folder / LEDGER
    if not path.is_file():
        return ()
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
        parts = [
            select(
                connection,
                f"SELECT * FROM {table} WHERE run_id <= :until",
                {"until": until},
            )
            for table in ("looked", "seen", "unseen")
        ]
    edges = tuple(bands)
    moment = parse_timestamp(now)
    rows = []
    for entry in replay(*parts).values():
        first = parse_timestamp(entry["first_seen"])
        days = (moment - first).days if moment and first else None
        still = days if entry["state"] == "open" else None
        rows.append({**entry, "days_open": still, "open_band": age_band(still, edges)})
    return tuple(rows)


def movement(ledger: Iterable[Mapping[str, Any]], run_id: str) -> dict[str, Any]:
    """Count what is new, what has gone and what is still open at one run."""
    rows = list(ledger)
    still = [
        row for row in rows if row["state"] == "open" and row["opened_run"] != run_id
    ]
    bands: dict[str, int] = {}
    for row in still:
        bands[row["open_band"]] = bands.get(row["open_band"], 0) + 1
    return {
        "new": sum(
            1 for row in rows if row["state"] == "open" and row["opened_run"] == run_id
        ),
        "remediated": sum(1 for row in rows if row["closed_run"] == run_id),
        "still_open": len(still),
        "still_open_by_days": bands,
    }
