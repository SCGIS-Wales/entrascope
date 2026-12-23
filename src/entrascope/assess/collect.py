"""Collectors: ask Microsoft Graph, and keep exactly what it said.

This is the only module that calls ``graph_sdk``. What to ask, which permission
it needs and what a refusal means are all in ``config/assess/sources.yaml``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING

from azure.core.credentials import TokenCredential

from entrascope import __version__
from entrascope.assess import store
from entrascope.assess.classify import FIRST_PARTY, class_of, kind_of
from entrascope.assess.surface import (
    HostState,
    hosts_status,
    redirects,
    resolvable,
    resolve_hosts,
)
from entrascope.config import AssessSources, Config, SourceSpec, load_assess_config
from entrascope.discovery import pluck, text
from entrascope.graph_sdk import fetch, require_sdk, sdk_installed
from entrascope.logger import get_logger
from entrascope.models import (
    ApiCallError,
    ApiError,
    ConfigError,
    CredentialError,
    GraphRead,
    GraphReply,
    SourceState,
    SourceStatus,
)

if TYPE_CHECKING:
    from entrascope.assess.preflight import Preflight

log = get_logger(__name__)

__all__ = [
    "ask",
    "canary_statuses",
    "collect_run",
    "require_sdk",
    "sdk_installed",
    "status_of",
]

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


#: What the per object reads are worked out from. Without these there is no
#: telling which objects to ask about, so the run stops.
ESSENTIAL = ("applications", "service_principals")

#: The sets of objects a source can be read for, in the order they are known.
OBJECT_SETS = ("own_applications", "holders", "resources", "people")

Answers = dict[str, tuple[GraphReply, ...]]


def values_of(
    answers: Answers, sources: AssessSources, name: str, column: str
) -> set[str]:
    """Return every value one column of a source took."""
    path = sources.sources[name].columns[column]
    return {
        text(pluck(row, path))
        for reply in answers.get(name, ())
        for row in reply.rows
        if pluck(row, path)
    }


def object_sets(
    which: str,
    answers: Answers,
    classes: Mapping[str, str],
    sources: AssessSources,
) -> list[str]:
    """Return the objects one kind of source is read for.

    Microsoft's own service principals are never read as holders, which is most
    of a tenant. They are read as resources only where something of the
    tenant's own holds a grant on them.
    """
    ours = {item for item, kind in classes.items() if kind != FIRST_PARTY}
    if which in sources.sources:
        return sorted(values_of(answers, sources, which, "policy_id"))
    if which == "own_applications":
        return sorted(values_of(answers, sources, "applications", "object_id"))
    if which == "holders":
        return sorted(ours)
    if which == "resources":
        granted = {
            item
            for name in ("app_role_assignments", "delegated_grants")
            for item in values_of(answers, sources, name, "resource_id")
        }
        return sorted(ours | granted)
    owner_type = sources.sources["application_owners"].columns["owner_type"]
    owner_id = sources.sources["application_owners"].columns["owner_id"]
    owners = {
        text(pluck(row, owner_id))
        for name in ("application_owners", "service_principal_owners")
        for reply in answers.get(name, ())
        for row in reply.rows
        if kind_of(pluck(row, owner_type)) == "user"
    }
    return sorted(
        owners | values_of(answers, sources, "delegated_grants", "principal_id")
    )


def classes_found(answers: Answers, tenant_id: str, config: Config) -> dict[str, str]:
    """Return the class of every service principal, by its object."""
    sources = load_assess_config(config).sources
    columns = sources.sources["service_principals"].columns
    registered = values_of(answers, sources, "applications", "app_id")
    rows = [
        store.projected(row, columns)
        for reply in answers["service_principals"]
        for row in reply.rows
    ]
    return {
        text(row["object_id"]): class_of(
            row, text(row["app_id"]) in registered, tenant_id, config
        )
        for row in rows
    }


def gather(
    config: Config, credential: TokenCredential, tenant_id: str, sources: AssessSources
) -> Answers:
    """Ask every source, the whole collections first."""
    whole = [
        name for name, spec in sources.sources.items() if spec.phase and not spec.per
    ]
    replies = fetch(
        config,
        credential,
        [read_for(sources.sources[name], name) for name in whole],
        sources.collection,
    )
    answers: Answers = {reply.key: (reply._replace(key=WHOLE),) for reply in replies}
    for name in ESSENTIAL:
        (reply,) = answers[name]
        if reply.failed():
            # Nothing else can be worked out without it, so the run stops.
            raise ApiCallError(
                ApiError(
                    status=reply.status,
                    code=reply.code,
                    message=reply.message,
                    source=name,
                )
            )
    classes = classes_found(answers, tenant_id, config)
    listed = {spec.per for spec in sources.sources.values()} & set(sources.sources)
    for which in (*OBJECT_SETS, *sorted(listed)):
        wanted = object_sets(which, answers, classes, sources)
        for name, spec in sources.sources.items():
            if spec.per == which:
                answers[name] = ask(config, credential, sources, name, wanted)
                log.info("read %s for %d objects", name, len(wanted))
    return answers


def check_hosts(
    answers: Answers, classes: Mapping[str, str], sources: AssessSources
) -> tuple[dict[str, HostState], SourceStatus]:
    """Resolve the host of every redirect address, bar those of Microsoft."""
    applications, principals = (
        [
            store.projected(row, sources.sources[name].columns)
            for reply in answers[name]
            for row in reply.rows
        ]
        for name in ("applications", "service_principals")
    )
    ours = [row for row in principals if classes[text(row["object_id"])] != FIRST_PARTY]
    found = redirects(applications, ours)
    objects = {
        text(row["app_id"]): text(row["object_id"]) for row in (*ours, *applications)
    }
    states = resolve_hosts(
        (host for uris in found.values() for uri in uris if (host := resolvable(uri))),
        sources.collection,
    )
    return states, hosts_status(found, objects, states)


def collect_run(
    config: Config,
    found: Preflight,
    *,
    inventory: tuple[dict[str, str], ...] | None = None,
    tiering: bytes | None = None,
    now: datetime | None = None,
) -> tuple[Path, tuple[SourceStatus, ...]]:
    """Read everything into a new run folder. Return it, and each source's state.

    The manifest is written last. A collection that stops halfway leaves a
    folder that nothing will ever analyse.
    """
    if found.refused:
        raise CredentialError(found.refused)
    if not found.tenant_id:
        raise CredentialError("The token does not say which tenant it is for.")
    sources = load_assess_config(config).sources
    settings = sources.collection
    moment = now or datetime.now(UTC)
    folder = store.assess_root(settings) / found.tenant_id / f"{moment:%Y%m%dT%H%M%SZ}"
    if folder.exists():
        raise ConfigError(f"A run called {folder.name} already exists. Try again.")
    store.private_folder(folder, settings)
    answers = gather(config, found.credential, found.tenant_id, sources)
    for name, replies in answers.items():
        store.write_raw(folder, name, replies, settings)
    if inventory is not None:
        store.write_json(folder / store.INVENTORY, inventory, settings)
    if tiering is not None:
        store.write_private(folder / store.TIERING, tiering, settings)
    found_hosts, hosts = check_hosts(
        answers, classes_found(answers, found.tenant_id, config), sources
    )
    store.write_json(folder / store.HOSTS, found_hosts, settings)
    statuses = (
        *(status_of(name, replies, sources) for name, replies in answers.items()),
        hosts,
    )
    store.write_json(
        folder / store.MANIFEST,
        {
            "tenant_id": found.tenant_id,
            "tenant_name": found.tenant_name,
            "collected_at": moment.isoformat(),
            "licence": found.licence,
            "identity": found.context.client_id or found.context.source,
            "delegated": found.delegated,
            "permissions": found.permissions,
            "version": __version__,
            "sdk_version": version("msgraph-sdk"),
            "sources": [item._asdict() for item in statuses],
        },
        settings,
    )
    return folder, statuses
