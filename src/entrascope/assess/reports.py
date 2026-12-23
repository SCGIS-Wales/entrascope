"""Write the registers, the action sheets, the summary and the evidence pack.

What each document holds is in ``config/assess/reports.yaml``. Everything here
came from a tenant, where anybody may choose a display name, so a value is
never allowed to be a formula in a spreadsheet or markup in a document.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from entrascope.assess.analyse import ledger_of, summary, view
from entrascope.assess.decision import by_application, posture_of
from entrascope.assess.store import (
    Row,
    open_run,
    private_folder,
    select,
    table_rows,
    write_private,
)
from entrascope.config import (
    AssessConfig,
    Config,
    assess_policy_files,
    load_assess_config,
)
from entrascope.discovery import text
from entrascope.logger import get_logger
from entrascope.render import payload_for
from entrascope.sanitise import one_line

log = get_logger(__name__)

#: What makes a spreadsheet treat a cell as a formula.
FORMULA = ("=", "+", "-", "@")

#: Characters that mean something in Markdown or in HTML inside it.
MARKUP = re.compile(r"([\\`*_{}\[\]<>|#~!])")

#: Anything that does not belong in a file name.
NOT_IN_A_NAME = re.compile(r"[^A-Za-z0-9._-]+")

SUFFIX = {"csv": "csv", "markdown": "md"}
PACK = "evidence.zip"
SUMS = "SHA256SUMS"
#: The same evidence makes the same archive, so nothing in it says when.
EPOCH = (1980, 1, 1, 0, 0, 0)


def shown(value: Any) -> str:
    """Return one value as text on one line."""
    return "" if value is None else one_line(text(value))


def spreadsheet_cell(value: Any) -> str:
    """Return a value that a spreadsheet will not run."""
    if isinstance(value, int | float):
        return str(value)
    content = shown(value)
    return f"'{content}" if content.lstrip().startswith(FORMULA) else content


def markdown_cell(value: Any) -> str:
    """Return a value that is only ever words in a document."""
    return MARKUP.sub(r"\\\1", shown(value))


def as_csv(rows: Sequence[Row], columns: Sequence[str]) -> str:
    """Lay rows out as CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    writer.writerows(
        [spreadsheet_cell(row.get(column)) for column in columns] for row in rows
    )
    return buffer.getvalue()


def as_markdown(rows: Sequence[Row], columns: Sequence[str]) -> str:
    """Lay rows out as a Markdown table, or say there are none."""
    if not rows:
        return "None.\n"
    lines = [
        [column.replace("_", " ") for column in columns],
        ["---" for _ in columns],
        *([markdown_cell(row.get(column)) for column in columns] for row in rows),
    ]
    return "".join(f"| {' | '.join(cells)} |\n" for cells in lines)


def file_name(name: str) -> str:
    """Return a name that is safe as a file and cannot leave its folder."""
    return NOT_IN_A_NAME.sub("_", name).strip("._") or "unnamed"


def heading(title: str, found: Mapping[str, Any]) -> str:
    """Return the top of a document: what it is, and which run it is from."""
    return (
        f"# {title}\n\n"
        f"Tenant {markdown_cell(found['tenant'] or found['tenant_id'])}, "
        f"run {markdown_cell(found['run_id'])}, "
        f"collected at {markdown_cell(found['collected_at'])}.\n"
    )


def unavailable_section(found: Mapping[str, Any]) -> str:
    """List what could not be read, because a gap is never a pass."""
    return "\n## Not assessed\n\n" + as_markdown(
        found["unavailable_sources"], ("source", "state", "detail")
    )


def registers(folder: Path, config: Config, assess: AssessConfig) -> dict[str, str]:
    """Return each register in each of its formats, by file name."""
    found = summary(folder, config)
    written = {}
    for name, spec in assess.reports.documents.items():
        shape = assess.reports.views[spec.view]
        rows = payload_for(view(folder, config, spec.view), config)
        for form in spec.formats:
            written[f"{name}.{SUFFIX[form]}"] = (
                as_csv(rows, tuple(rows[0]) if rows else shape.columns)
                if form == "csv"
                else heading(shape.title, found)
                + "\n"
                + as_markdown(rows, shape.columns)
                + unavailable_section(found)
            )
    return written


def summary_document(folder: Path, config: Config, assess: AssessConfig) -> str:
    """Return the summary for leadership."""
    found = payload_for(summary(folder, config), config)
    parts = [heading("Posture summary", found)]
    with open_run(folder) as connection:
        for section in assess.reports.summary:
            rows = payload_for(select(connection, section.query), config)
            columns = tuple(rows[0]) if rows else ()
            parts.append(f"\n## {section.title}\n\n{as_markdown(rows, columns)}")
    movement = found["since_the_last_run"]
    parts.append(
        "\n## Findings since the last run\n\n"
        f"New: {movement['new']}. Remediated: {movement['remediated']}. "
        f"Still open: {movement['still_open']}.\n"
    )
    bands = [
        {"days_open": band, "findings": count}
        for band, count in movement["still_open_by_days"].items()
    ]
    parts.append("\n" + as_markdown(bands, ("days_open", "findings")) if bands else "")
    return "".join((*parts, unavailable_section(found)))


def action_sheets(folder: Path, config: Config, assess: AssessConfig) -> dict[str, str]:
    """Return one sheet for each company AppID that has something to do."""
    found = summary(folder, config)
    with open_run(folder) as connection:
        subjects = [row for row in table_rows(connection, "subject") if row["assessed"]]
        findings = by_application(table_rows(connection, "finding"))
        unseen = by_application(table_rows(connection, "not_assessed"))
        placed = {row["app_id"]: row for row in table_rows(connection, "posture")}
    opened = {
        (row["check_id"], row["object_id"], row["item"]): row["days_open"]
        for row in ledger_of(folder, config)
    }
    sheets: dict[str, list[str]] = {}
    for subject in subjects:
        app_id = subject["app_id"]
        mine = findings.get(app_id, [])
        missed = unseen.get(app_id, [])
        if not mine:
            continue
        after = posture_of(subject, [], missed, assess)["posture"]
        rows = [
            {
                **row,
                "days_open": opened.get(
                    (row["check_id"], row["object_id"], row["item"])
                ),
            }
            for row in payload_for(mine, config)
        ]
        sheets.setdefault(file_name(subject["company_app_id"] or app_id), []).append(
            f"\n## {markdown_cell(subject['display_name'])}\n\n"
            f"Application ID {app_id}. "
            f"Now: {placed[app_id]['posture']}. "
            f"Once every finding is closed: {after}.\n\n"
            + as_markdown(
                rows, ("check_id", "severity", "detail", "action", "days_open")
            )
            + (
                "\nNot assessed: "
                + ", ".join(sorted({row["check_id"] for row in missed}))
                + ".\n"
                if missed
                else ""
            )
        )
    return {
        f"actions/{name}.md": heading(f"Actions for {markdown_cell(name)}", found)
        + "".join(sections)
        for name, sections in sorted(sheets.items())
    }


def evidence_pack(folder: Path, config: Config) -> bytes:
    """Return an archive of the evidence and the policy, with a sum for each."""
    files = {
        f"run/{path.relative_to(folder).as_posix()}": path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    } | {
        f"policy/{name}": content
        for name, content in assess_policy_files(config).items()
    }
    sums = "".join(
        f"{hashlib.sha256(content).hexdigest()}  {name}\n"
        for name, content in files.items()
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in (files | {SUMS: sums.encode()}).items():
            entry = zipfile.ZipInfo(name, date_time=EPOCH)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, content)
    return buffer.getvalue()


def write_files(
    out: Path, files: Mapping[str, str | bytes], config: Config
) -> tuple[Path, ...]:
    """Write each file where only its owner can read it."""
    settings = load_assess_config(config).sources.collection
    written: list[Path] = []
    for name, content in files.items():
        path = out / name
        private_folder(path.parent, settings)
        written.append(write_private(path, content, settings))
    return tuple(written)


def write_reports(folder: Path, config: Config, out: Path) -> tuple[Path, ...]:
    """Write every document for one run into a folder named after it."""
    assess = load_assess_config(config)
    files: dict[str, str | bytes] = {
        "summary.md": summary_document(folder, config, assess),
        **registers(folder, config, assess),
        **action_sheets(folder, config, assess),
        PACK: evidence_pack(folder, config),
    }
    written = write_files(out / folder.name, files, config)
    log.info("wrote %d reports for run %s", len(written), folder.name)
    return written


def file_rows(paths: Iterable[Path]) -> list[Row]:
    """Describe written files for the terminal."""
    return [{"file": str(path), "bytes": path.stat().st_size} for path in paths]
