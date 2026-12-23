"""Microsoft Graph through the Graph SDK, for the posture assessment.

This is the only module that imports ``msgraph``. The SDK is asynchronous and
the rest of entrascope is not, so each public function here is a plain ``def``
that runs one event loop and returns immutable replies holding plain
dictionaries. No SDK object leaves this module.

Answers are read as the JSON Microsoft Graph sent rather than through the typed
models. The models dropped a value REST returned, beta sources would need a
second SDK of several hundred megabytes, and evidence is worth keeping exactly
as it arrived.

Nothing here can change a directory. The one request that is not a GET is the
batch envelope, and every request placed inside one is a GET.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from importlib.util import find_spec
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from azure.core.credentials import TokenCredential

from entrascope.config import CollectionSettings, Config
from entrascope.http import verify_setting
from entrascope.logger import get_logger
from entrascope.models import ConfigError, GraphRead, GraphReply

log = get_logger(__name__)

NEXT_LINK = "@odata.nextLink"
VALUE = "value"

#: Status recorded when there was no reply at all.
NO_REPLY = 0

#: The variables the SDK transport reads its certificate trust from.
TRUST_FILE = "SSL_CERT_FILE"
TRUST_DIRECTORY = "SSL_CERT_DIR"

#: One raw request: a url and, for the batch envelope only, a body.
Send = Callable[[str, dict[str, Any] | None], Awaitable[dict[str, Any]]]


def sdk_installed() -> bool:
    """Return whether the optional Graph SDK is installed."""
    return find_spec("msgraph") is not None


def require_sdk() -> None:
    """Refuse, saying what to install, when the SDK is missing."""
    if not sdk_installed():
        raise ConfigError(
            "The posture assessment needs the Microsoft Graph SDK, which is an "
            "optional extra because of its size.\n"
            "  Install it with:  pip install 'entrascope[assess]'"
        )


def versioned_root(config: Config, *, beta: bool) -> str:
    """Return the root one read is made against."""
    graph = config.endpoints.graph
    return f"{graph.base_url}/{graph.beta_version if beta else graph.version}"


def relative_url(read: GraphRead) -> str:
    """Return the path and query of a read, as a batch entry needs it."""
    if not read.query:
        return read.path
    return f"{read.path}?{urlencode(read.query, quote_via=quote, safe='$,()/:')}"


def absolute_url(read: GraphRead, config: Config) -> str:
    """Return the full address of a read."""
    return f"{versioned_root(config, beta=read.beta)}{relative_url(read)}"


def same_host(url: str, config: Config) -> bool:
    """Return whether a link stays on Microsoft Graph.

    The next link comes from a payload, and the token goes wherever it points.
    """
    root = urlsplit(config.endpoints.graph.base_url)
    link = urlsplit(url)
    return (link.scheme, link.netloc) == (root.scheme, root.netloc)


def rows_of(body: Mapping[str, Any], *, single: bool) -> tuple[dict[str, object], ...]:
    """Return the rows in one answer."""
    if single:
        return (dict(body),)
    items = body.get(VALUE)
    return tuple(dict(item) for item in items) if isinstance(items, list) else ()


@contextmanager
def trust_in_force(config: Config) -> Iterator[None]:
    """Point the SDK at the certificate trust every other call uses.

    The SDK builds its own transport, which reads the forward proxy from the
    same variables entrascope does and its certificate authority from two of
    its own. They are set for the length of the call and put back after it.
    """
    verify = verify_setting(config)
    if verify is False:
        raise ConfigError(
            "TLS verification is switched off in config/retry.yaml. The posture "
            "assessment will not run that way: name the certificate authority "
            "bundle instead."
        )
    if not isinstance(verify, str):
        yield
        return
    name = TRUST_DIRECTORY if Path(verify).is_dir() else TRUST_FILE
    before = os.environ.get(name)
    os.environ[name] = verify
    try:
        yield
    finally:
        if before is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = before


def build_sender(
    config: Config, credential: TokenCredential, settings: CollectionSettings
) -> Send:
    """Return the function that sends one raw request through the SDK."""
    from kiota_abstractions.api_error import APIError
    from kiota_abstractions.method import Method
    from kiota_abstractions.request_information import RequestInformation
    from kiota_http.middleware.options import RetryHandlerOption
    from msgraph.generated.models.o_data_errors.o_data_error import ODataError
    from msgraph.graph_service_client import GraphServiceClient

    # framework contract: the Graph SDK is a client object, and it describes a
    # request and its retry policy as objects. They carry no logic of ours.
    client = GraphServiceClient(credential, [config.endpoints.graph.scope])
    # The adapter is typed for models. Raw bytes are asked for by name, which
    # its signature describes as returning nothing.
    adapter: Any = client.request_adapter
    retry = RetryHandlerOption(
        delay=settings.retry_delay_seconds, max_retries=settings.max_retries
    )

    async def send(url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        request = RequestInformation()
        request.url = url
        request.http_method = Method.GET if body is None else Method.POST
        request.headers.try_add("Accept", "application/json")
        if body is not None:
            request.set_stream_content(json.dumps(body).encode(), "application/json")
        request.add_request_options([retry])
        try:
            raw = await adapter.send_primitive_async(
                request,
                "bytes",
                {"4XX": ODataError, "5XX": ODataError},
            )
        except APIError as error:
            detail = getattr(error, "error", None)
            return failure(
                int(error.response_status_code or NO_REPLY),
                str(getattr(detail, "code", "") or type(error).__name__),
                str(getattr(detail, "message", "") or error.message or ""),
            )
        except Exception as error:
            # The transport raises a family of its own for a name that does not
            # resolve or a connection that drops. One source failing must not
            # lose the rest of a run, so it becomes an answer like any other.
            log.debug("no reply from Microsoft Graph: %r", error)
            return failure(NO_REPLY, type(error).__name__, str(error))
        parsed = json.loads(raw) if isinstance(raw, bytes) and raw else {}
        return {"status": 200, "body": parsed}

    return send


def failure(status: int, code: str, message: str) -> dict[str, Any]:
    """Return a refusal in the shape a batch entry reports one."""
    return {"status": status, "body": {"error": {"code": code, "message": message}}}


def refusal(key: str, answer: Mapping[str, Any]) -> GraphReply:
    """Turn a refusal into a reply."""
    body = answer.get("body")
    error = body.get("error") if isinstance(body, Mapping) else None
    detail = error if isinstance(error, Mapping) else {}
    return GraphReply(
        key=key,
        status=int(answer.get("status") or NO_REPLY),
        code=str(detail.get("code") or ""),
        message=str(detail.get("message") or ""),
    )


async def follow(
    send: Send,
    config: Config,
    read: GraphRead,
    answer: Mapping[str, Any],
    page_limit: int,
) -> GraphReply:
    """Read the pages after the first, and return the whole collection.

    A page that fails halfway fails the read. Half a collection reported as a
    whole one would turn a missing grant into a clean bill of health.
    """
    rows: list[dict[str, object]] = []
    pages = 0
    while True:
        if answer.get("status") != 200:
            return refusal(read.key, answer)
        body = answer.get("body") or {}
        rows.extend(rows_of(body, single=read.single))
        pages += 1
        link = str(body.get(NEXT_LINK) or "")
        if not link or read.single:
            return GraphReply(key=read.key, rows=tuple(rows))
        if pages >= page_limit:
            return GraphReply(key=read.key, rows=tuple(rows), truncated=True)
        if not same_host(link, config):
            return GraphReply(
                key=read.key,
                status=NO_REPLY,
                code="UnexpectedNextLink",
                message="The next page is not on Microsoft Graph.",
            )
        answer = await send(link, None)


def retry_delay(
    answers: Sequence[Mapping[str, Any]], attempt: int, settings: CollectionSettings
) -> float:
    """Return how long to wait, honouring the longest Retry-After asked for."""
    asked = [
        float(value)
        for answer in answers
        for name, value in (answer.get("headers") or {}).items()
        if name.lower() == "retry-after" and str(value).isdigit()
    ]
    wait = max(asked) if asked else settings.retry_delay_seconds * 2**attempt
    return min(wait, settings.max_delay_seconds)


async def send_batch(
    send: Send,
    config: Config,
    reads: Sequence[GraphRead],
    settings: CollectionSettings,
) -> dict[str, Mapping[str, Any]]:
    """Send up to twenty reads as one request, retrying the ones throttled.

    A batch answers 200 while the requests inside it are refused one by one, so
    the retry the SDK does for a whole request never sees them.
    """
    url = f"{versioned_root(config, beta=reads[0].beta)}/$batch"
    waiting = {str(index): read for index, read in enumerate(reads)}
    done: dict[str, Mapping[str, Any]] = {}
    for attempt in range(settings.max_retries + 1):
        envelope = {
            "requests": [
                {"id": name, "method": "GET", "url": relative_url(read)}
                for name, read in waiting.items()
            ]
        }
        answer = await send(url, envelope)
        if answer.get("status") != 200:
            return done | {read.key: answer for read in waiting.values()}
        replies = {
            str(item.get("id")): item
            for item in (answer.get("body") or {}).get("responses") or []
        }
        again = {
            name: read
            for name, read in waiting.items()
            if replies.get(name, {}).get("status") in settings.retry_statuses
        }
        final = attempt == settings.max_retries
        for name, read in waiting.items():
            if name not in again or final:
                done[read.key] = replies.get(name) or failure(
                    NO_REPLY, "MissingFromBatch", "The batch left this request out."
                )
        if not again or final:
            return done
        await asyncio.sleep(
            retry_delay([replies[name] for name in again], attempt, settings)
        )
        waiting = again
    return done


def chunks(reads: Sequence[GraphRead], size: int) -> list[list[GraphRead]]:
    """Split reads into batches, each against one version of the API."""
    return [
        group[start : start + size]
        for beta in (False, True)
        for group in [[read for read in reads if read.beta is beta]]
        for start in range(0, len(group), size)
    ]


async def gather_reads(
    send: Send,
    config: Config,
    reads: Sequence[GraphRead],
    settings: CollectionSettings,
    batched: bool,
) -> tuple[GraphReply, ...]:
    """Make every read, a bounded number at once, and keep their order."""
    gate = asyncio.Semaphore(settings.concurrency)
    found: dict[str, GraphReply] = {}

    async def finish(read: GraphRead, answer: Mapping[str, Any]) -> None:
        limit = read.max_pages or settings.max_pages
        found[read.key] = await follow(send, config, read, answer, limit)

    async def one(read: GraphRead) -> None:
        async with gate:
            await finish(read, await send(absolute_url(read, config), None))

    async def many(group: Sequence[GraphRead]) -> None:
        async with gate:
            answers = await send_batch(send, config, group, settings)
            for read in group:
                await finish(read, answers[read.key])

    if batched:
        groups = chunks(reads, settings.batch_size)
        await asyncio.gather(*(many(group) for group in groups))
    else:
        await asyncio.gather(*(one(read) for read in reads))
    return tuple(found[read.key] for read in reads)


def fetch(
    config: Config,
    credential: TokenCredential,
    reads: Sequence[GraphRead],
    settings: CollectionSettings,
    *,
    batched: bool = False,
) -> tuple[GraphReply, ...]:
    """Read from Microsoft Graph and return one reply for each read.

    A refusal is a reply rather than an exception, because an assessment has to
    say which of its sources it could not read and carry on with the others.
    """
    if not reads:
        return ()
    require_sdk()

    async def run() -> tuple[GraphReply, ...]:
        send = build_sender(config, credential, settings)
        return await gather_reads(send, config, reads, settings, batched)

    with trust_in_force(config):
        return asyncio.run(run())
