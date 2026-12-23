"""Files for ServiceNow and Splunk. They are written here and never sent.

Whoever owns the connection to those systems loads them. The names of fields,
and the words in them, are in ``config/assess/exports.yaml``.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Literal
from uuid import NAMESPACE_URL, uuid5

from entrascope.assess.analyse import view
from entrascope.assess.decision import by_application
from entrascope.assess.reports import write_files
from entrascope.assess.store import Row, open_run, select
from entrascope.config import AssessConfig, Config, load_assess_config
from entrascope.discovery import parse_timestamp, text
from entrascope.render import payload_for

Target = Literal["servicenow", "splunk"]


def filled(template: str, values: Mapping[str, Any]) -> str:
    """Put values into a template from the policy. Values are never templates."""
    return template.format_map({key: text(value) for key, value in values.items()})


def run_facts(folder: Path) -> Row:
    """Return what identifies a run."""
    with open_run(folder) as connection:
        (run,) = select(connection, "SELECT tenant_id, run_id, collected_at FROM run")
    return run


def servicenow_requests(
    folder: Path, config: Config, assess: AssessConfig
) -> dict[str, str]:
    """Return one request for each application with a finding worth one.

    The correlation identifier depends on the tenant and the application alone,
    so loading the next run updates a request rather than opening another.
    """
    policy = assess.exports.servicenow
    run = run_facts(folder)
    findings = by_application(
        row
        for row in payload_for(view(folder, config, "findings"), config)
        if row["severity"] in policy.severities and row["app_id"]
    )
    requests = []
    for app_id, rows in sorted(findings.items()):
        lines = "\n".join(filled(policy.line, row) for row in rows)
        values = {
            **run,
            **rows[0],
            "findings": lines,
            "count": len(rows),
            "correlation_id": uuid5(NAMESPACE_URL, f"{run['tenant_id']}/{app_id}"),
        }
        requests.append(
            {name: filled(form, values) for name, form in policy.fields.items()}
        )
    return {policy.file: json.dumps({"records": requests}, indent=2) + "\n"}


def splunk_events(folder: Path, config: Config, assess: AssessConfig) -> dict[str, str]:
    """Return one event on a line for each row, as the event collector takes them."""
    policy = assess.exports.splunk
    run = run_facts(folder)
    moment = parse_timestamp(run["collected_at"])
    lines = [
        json.dumps(
            {
                "time": moment.timestamp() if moment else None,
                "source": policy.source,
                "sourcetype": sourcetype,
                "event": {**run, **row},
            },
            sort_keys=True,
        )
        for name, sourcetype in policy.views.items()
        for row in payload_for(view(folder, config, name), config)
    ]
    return {policy.file: "".join(f"{line}\n" for line in lines)}


WRITERS: dict[Target, Callable[[Path, Config, AssessConfig], dict[str, str]]] = {
    "servicenow": servicenow_requests,
    "splunk": splunk_events,
}


def write_export(
    folder: Path, config: Config, target: Target, out: Path
) -> tuple[Path, ...]:
    """Write the files for one system, where only their owner can read them."""
    files = WRITERS[target](folder, config, load_assess_config(config))
    return write_files(out / folder.name, files, config)
