"""How each application can be reached, and when it was last used.

The names in redirect addresses are resolved while a run is collected and kept
with it, so the analysis still needs no network.
"""

from __future__ import annotations

import socket
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime
from typing import Literal, NamedTuple
from urllib.parse import urlsplit

from entrascope.assess.store import Evidence, Row
from entrascope.config import AssessConfig, CollectionSettings
from entrascope.discovery import parse_timestamp, strings, text
from entrascope.models import SourceStatus

HostState = Literal["resolves", "missing", "unknown"]

#: The name the manifest gives the check on redirect hosts.
HOSTS_SOURCE = "redirect_hosts"

#: Hosts that never leave the machine, where plain http is the standard.
LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})

#: What the resolver says when a name does not exist, as opposed to when it
#: could not find out.
NO_SUCH_NAME = frozenset(
    number
    for number in (
        getattr(socket, "EAI_NONAME", None),
        getattr(socket, "EAI_NODATA", None),
    )
    if number is not None
)

#: Where a registration keeps its redirect addresses.
PLATFORMS = {
    "web": "web_redirect_uris",
    "single page": "spa_redirect_uris",
    "public client": "public_redirect_uris",
}


class Address(NamedTuple):
    """One redirect address, taken apart."""

    scheme: str
    host: str
    wildcard: bool


def address(uri: str) -> Address:
    """Take an address apart. One that cannot be parsed has no host."""
    try:
        parts = urlsplit(uri)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return Address("", "", "*" in uri)
    return Address(parts.scheme.lower(), host, "*" in uri)


def redirects(
    applications: Iterable[Row], principals: Iterable[Row]
) -> dict[str, dict[str, str]]:
    """Return each application's redirect addresses, and the platform of each.

    A service principal repeats what its registration says, so its own list
    matters only where the registration is in another tenant or differs.
    """
    found: dict[str, dict[str, str]] = {}
    for row in applications:
        mine = found.setdefault(text(row["app_id"]), {})
        for platform, name in PLATFORMS.items():
            for uri in strings(row.get(name)):
                mine.setdefault(uri, platform)
    for row in principals:
        mine = found.setdefault(text(row["app_id"]), {})
        for uri in strings(row.get("reply_urls")):
            mine.setdefault(uri, "service principal")
    return found


def resolvable(uri: str) -> str:
    """Return the host worth looking up, or nothing."""
    parts = address(uri)
    wanted = parts.scheme in ("http", "https") and not parts.wildcard
    return parts.host if wanted and parts.host not in LOOPBACK else ""


def look_up(host: str) -> HostState:
    """Ask the resolver about one host."""
    try:
        socket.getaddrinfo(host, None)
    except socket.gaierror as error:
        return "missing" if error.errno in NO_SUCH_NAME else "unknown"
    except OSError, UnicodeError:
        return "unknown"
    return "resolves"


def resolve_hosts(
    hosts: Iterable[str], settings: CollectionSettings
) -> dict[str, HostState]:
    """Look every host up. One that takes too long is unknown, never missing."""
    wanted = sorted(set(hosts))
    if not wanted:
        return {}
    turns = -(-len(wanted) // settings.dns_workers)
    pool = ThreadPoolExecutor(max_workers=settings.dns_workers)
    asked = {host: pool.submit(look_up, host) for host in wanted}
    done, _ = wait(asked.values(), timeout=settings.dns_timeout_seconds * turns)
    pool.shutdown(wait=False, cancel_futures=True)
    return {
        host: answer.result() if answer in done else "unknown"
        for host, answer in asked.items()
    }


def hosts_status(
    found: Mapping[str, Mapping[str, str]],
    objects: Mapping[str, str],
    states: Mapping[str, HostState],
) -> SourceStatus:
    """Say how complete the check on redirect hosts was, as for any source."""
    unsure = {
        app_id
        for app_id, uris in found.items()
        if any(states.get(resolvable(uri)) == "unknown" for uri in uris)
    }
    gaps = tuple(sorted(objects[item] for item in unsure if item in objects))
    return SourceStatus(
        source=HOSTS_SOURCE,
        state="partial" if gaps else "collected",
        rows=len(states),
        detail=f"{len(gaps)} applications have a host nobody could check."
        if gaps
        else "",
        permission="",
        licence="",
        gaps=gaps,
    )


def problem_with(uri: str, states: Mapping[str, str]) -> str:
    """Say what is wrong with a redirect address, or nothing."""
    parts = address(uri)
    if parts.wildcard:
        return "it holds a wildcard"
    if parts.scheme == "http" and parts.host not in LOOPBACK:
        return "it is plain http"
    if states.get(resolvable(uri)) == "missing":
        return "its host did not resolve where the collection ran"
    return ""


def redirect_rows(evidence: Evidence, subjects: Iterable[Row]) -> list[Row]:
    """Return every redirect address, and what is wrong with it."""
    found = redirects(evidence.of("applications"), evidence.of("service_principals"))
    return [
        {
            "app_id": subject["app_id"],
            "object_id": subject["object_id"],
            "platform": platform,
            "uri": uri,
            "host": address(uri).host,
            "problem": problem_with(uri, evidence.hosts),
        }
        for subject in subjects
        for uri, platform in found.get(subject["app_id"], {}).items()
    ]


def belongs_here(uri: str, app_id: str, tenant_id: str, domains: Iterable[str]) -> bool:
    """Return whether only this tenant could have claimed an identifier URI."""
    authority = address(uri).host
    return authority in {app_id.lower(), tenant_id.lower()} or any(
        authority == domain or authority.endswith(f".{domain}") for domain in domains
    )


def surface_rows(
    evidence: Evidence, subjects: Iterable[Row], assess: AssessConfig
) -> list[Row]:
    """Return how each registered application can be reached."""
    applications = {text(row["app_id"]): row for row in evidence.of("applications")}
    tenant = text(evidence.manifest["tenant_id"])
    name = assess.sources.nested["domain"]["name"]
    domains = {
        text(item.get(name)).lower()
        for row in evidence.of("verified_domains")
        for item in row["domains"] or []
    } - {""}
    proven = {item.lower() for item in assess.classes.token_validation_proven}
    rows = []
    for subject in subjects:
        application = applications.get(subject["app_id"])
        if application is None:
            continue
        rows.append(
            {
                "app_id": subject["app_id"],
                "object_id": subject["object_id"],
                "exposes": len(application["app_roles"] or [])
                + len(application["scopes"] or []),
                "foreign_uris": [
                    uri
                    for uri in strings(application["identifier_uris"])
                    if not belongs_here(uri, subject["app_id"], tenant, domains)
                ],
                "token_version": application["token_version"] or 1,
                "implicit_access_token": bool(application["implicit_access_token"]),
                "implicit_id_token": bool(application["implicit_id_token"]),
                "public_client": bool(application["public_client"]),
                "validation_proven": subject["app_id"].lower() in proven,
            }
        )
    return rows


#: The kinds of sign in the activity report tells apart.
FLOWS = (
    "delegated_client",
    "delegated_resource",
    "application_client",
    "application_resource",
)


def usage_rows(evidence: Evidence, subjects: Iterable[Row], now: datetime) -> list[Row]:
    """Return when each application was last used, and lately from where."""
    activity = {
        text(row["app_id"]).lower(): row for row in evidence.of("sign_in_activity")
    }
    places: dict[str, set[str]] = {}
    for row in evidence.of("sign_in_sources"):
        places.setdefault(text(row["app_id"]).lower(), set()).add(text(row["address"]))

    def usage(subject: Row) -> Row:
        row = activity.get(subject["app_id"].lower(), {})
        moments = [
            moment
            for name in ("last_activity", *FLOWS)
            if (moment := parse_timestamp(text(row.get(name)))) is not None
        ]
        last = max(moments, default=None)
        created = parse_timestamp(subject["created"])
        return {
            "app_id": subject["app_id"],
            "object_id": subject["object_id"],
            "last_activity": last.isoformat() if last else "",
            "days_idle": (now - last).days if last else None,
            "days_old": (now - created).days if created else None,
            **{name: text(row.get(name)) for name in FLOWS},
            "addresses": sorted(places.get(subject["app_id"].lower(), set()) - {""}),
        }

    return [usage(subject) for subject in subjects]


def protection_rows(evidence: Evidence, subjects: Iterable[Row]) -> list[Row]:
    """Return what Identity Protection says about each service principal."""
    by_object = {row["service_principal_id"]: row for row in subjects}
    return [
        {
            "app_id": by_object[text(row["object_id"])]["app_id"],
            "object_id": row["object_id"],
            "risk_state": row["risk_state"],
            "risk_level": row["risk_level"],
        }
        for row in evidence.of("risky_service_principals")
        if text(row["object_id"]) in by_object
    ]
