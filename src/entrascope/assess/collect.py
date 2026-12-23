"""Collectors: ask Microsoft Graph, and keep exactly what it said.

This is the only module that calls ``graph_sdk``. What to ask, which permission
it needs and what a refusal means are all in ``config/assess/sources.yaml``.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from azure.core.credentials import TokenCredential

from entrascope.config import AssessSources, Config, SourceSpec
from entrascope.discovery import pluck
from entrascope.graph_sdk import fetch, require_sdk, sdk_installed
from entrascope.logger import get_logger
from entrascope.models import GraphRead, GraphReply, SourceState, SourceStatus

log = get_logger(__name__)

__all__ = ["ask", "canary_statuses", "require_sdk", "sdk_installed", "status_of"]

#: Statuses that mean this identity may not read the source.
REFUSED = (401, 403)

#: The object went away between being listed and being asked about.
GONE = 404

#: Where a source is read once for the whole tenant, the key of that one read.
WHOLE = ""


def read_for(spec: SourceSpec, key: str, identifier: str = "") -> GraphRead:
    """Return the read that asks one source, for one object where it has one."""
    return GraphRead(
        key=key,
        path=spec.path.replace("{id}", identifier),
        beta=spec.beta,
        query=tuple(
            (name, value.strip().replace("{id}", identifier))
            for name, value in spec.query.items()
        ),
        single=spec.single,
        max_pages=spec.max_pages,
    )


def ask(
    config: Config,
    credential: TokenCredential,
    sources: AssessSources,
    name: str,
    identifiers: Iterable[str] | None = None,
) -> tuple[GraphReply, ...]:
    """Read one source, whole or once for each object named."""
    spec = sources.sources[name]
    reads = (
        [read_for(spec, WHOLE)]
        if identifiers is None
        else [read_for(spec, item, item) for item in dict.fromkeys(identifiers) if item]
    )
    return fetch(
        config,
        credential,
        reads,
        sources.collection,
        batched=identifiers is not None,
    )


def unlicensed(reply: GraphReply, sources: AssessSources) -> bool:
    """Return whether a refusal is about a licence rather than a permission."""
    message = reply.message.lower()
    return reply.code in sources.unlicensed_codes or any(
        phrase.lower() in message for phrase in sources.unlicensed_phrases
    )


def state_of(reply: GraphReply, sources: AssessSources) -> SourceState:
    """Return what one reply says about its source."""
    if not reply.failed():
        return "collected"
    if unlicensed(reply, sources):
        return "unlicensed"
    return "denied" if reply.status in REFUSED else "failed"


def explained(reply: GraphReply) -> str:
    """Return a refusal on one line."""
    status = str(reply.status) if reply.status else "no reply"
    return " ".join(f"{status} {reply.code} {reply.message}".split())


def status_of(
    name: str, replies: Sequence[GraphReply], sources: AssessSources
) -> SourceStatus:
    """Return what became of one source, from every reply it gave.

    An object that has gone since it was listed is an answer. Anything else
    that failed is a gap, and a check that needed it is not assessed.
    """
    spec = sources.sources[name]
    rows = sum(len(reply.rows) for reply in replies)
    status = SourceStatus(
        source=name,
        state="collected",
        rows=rows,
        permission=spec.permission,
        licence=spec.licence,
    )
    failed = [
        reply
        for reply in replies
        if reply.failed() and not (spec.per and reply.status == GONE)
    ]
    if failed:
        whole = len(failed) == len(replies)
        return status._replace(
            state=state_of(failed[0], sources) if whole else "partial",
            detail=explained(failed[0]),
            gaps=tuple(reply.key for reply in failed if reply.key),
        )
    if any(reply.truncated for reply in replies) and not spec.max_pages:
        return status._replace(
            state="partial",
            detail="There were more pages than max_pages allows.",
            gaps=tuple(reply.key for reply in replies if reply.truncated and reply.key),
        )
    field = spec.ambiguous_when_empty
    if field and not any(pluck(row, field) for reply in replies for row in reply.rows):
        return status._replace(
            state="unproven",
            detail=(
                "Every answer was empty, which a missing permission also produces."
            ),
        )
    return status


def canary_statuses(
    config: Config, credential: TokenCredential, sources: AssessSources
) -> tuple[tuple[SourceStatus, ...], dict[str, GraphReply]]:
    """Read the first page of each canary source and say which ones answer."""
    names = [name for name, spec in sources.sources.items() if spec.canary]
    replies = fetch(
        config,
        credential,
        [read_for(sources.sources[name], name)._replace(max_pages=1) for name in names],
        sources.collection,
    )
    found = {reply.key: reply for reply in replies}
    return (
        tuple(
            status_of(
                name, (found[name]._replace(key=WHOLE, truncated=False),), sources
            )
            for name in names
        ),
        found,
    )
