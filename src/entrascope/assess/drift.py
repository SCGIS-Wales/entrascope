"""What changed between two runs of one tenant.

A source that could not be read in either run makes its things look as if they
appeared or went away. Those comparisons are not made, and that is said.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from entrascope.assess.analyse import summary
from entrascope.assess.store import Row, finished_runs, open_run, select
from entrascope.config import AssessConfig, Config, DriftSpec, load_assess_config
from entrascope.discovery import text
from entrascope.models import ConfigError


def run_before(folder: Path) -> Path:
    """Return the finished run of the same tenant that came before this one."""
    earlier = [
        item
        for item in finished_runs(folder.parent.parent, folder.parent.name)
        if item.name < folder.name
    ]
    if not earlier:
        raise ConfigError(
            f"There is no run before {folder.name}, so there is nothing to compare."
        )
    return earlier[-1]


def unread(folder: Path, assess: AssessConfig) -> dict[str, str]:
    """Return each source one run could not read whole, and its state.

    Where a missing licence means there is nothing to find, that is an answer.
    """
    known = assess.sources.sources
    with open_run(folder) as connection:
        rows = select(
            connection,
            "SELECT source, state FROM source_status WHERE state <> 'collected'",
        )
    return {
        row["source"]: row["state"]
        for row in rows
        if not (
            row["state"] == "unlicensed"
            and row["source"] in known
            and known[row["source"]].unlicensed_means_none
        )
    }


def keyed(folder: Path, spec: DriftSpec) -> dict[tuple[str, ...], Row]:
    """Return the things one comparison is about, by what identifies them."""
    with open_run(folder) as connection:
        rows = select(connection, spec.query)
    return {tuple(text(row[name]) for name in spec.key): row for row in rows}


def label(row: Row, spec: DriftSpec) -> str:
    """Name one thing the way a person would."""
    return ", ".join(text(row[name]) for name in spec.shown if text(row[name]))


def differences(
    name: str,
    spec: DriftSpec,
    before: Mapping[tuple[str, ...], Row],
    after: Mapping[tuple[str, ...], Row],
) -> Iterable[Row]:
    """Return what appeared, what went and what is different."""
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        present = new if new is not None else old
        if present is None:
            continue
        row = {"what": name, "which": label(present, spec), "app_id": present["app_id"]}
        if old is None:
            yield {**row, "change": "appeared", "before": "", "after": ""}
        elif new is None:
            yield {**row, "change": "gone", "before": "", "after": ""}
        else:
            for column in spec.compared:
                if text(old[column]) != text(new[column]):
                    yield {
                        **row,
                        "change": f"{column.replace('_', ' ')} changed",
                        "before": text(old[column]),
                        "after": text(new[column]),
                    }


def drift(folder: Path, config: Config, since: Path | None = None) -> dict[str, Any]:
    """Compare a run with an earlier one."""
    assess: AssessConfig = load_assess_config(config)
    earlier = since or run_before(folder)
    if earlier.parent != folder.parent:
        raise ConfigError("Two runs of different tenants cannot be compared.")
    if earlier.name >= folder.name:
        raise ConfigError(f"Run {earlier.name} is not earlier than {folder.name}.")
    gaps = {run.name: unread(run, assess) for run in (earlier, folder)}
    changes: list[Row] = []
    skipped: list[Row] = []
    for name, spec in assess.reports.drift.items():
        missing = [
            f"{source} was {states[source]} in run {run}"
            for run, states in gaps.items()
            for source in spec.needs
            if source in states
        ]
        if missing:
            skipped.append({"what": name, "reason": "; ".join(missing)})
            continue
        changes += differences(name, spec, keyed(earlier, spec), keyed(folder, spec))
    return {
        "tenant_id": folder.parent.name,
        "from_run": earlier.name,
        "to_run": folder.name,
        "changes": changes,
        "not_compared": skipped,
        "findings": summary(folder, config)["since_the_last_run"],
    }
