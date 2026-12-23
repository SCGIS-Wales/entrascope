"""Applications whose names say they were never meant to stay.

A name such as test, temp or delete puts an application on the list. Whether it
was used, and for how long, decides whether it should go.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Literal, NamedTuple

from entrascope.assess.classify import FIRST_PARTY
from entrascope.assess.store import Row
from entrascope.config import RetirementNames, Thresholds
from entrascope.discovery import parse_timestamp, text

Verdict = Literal["retire", "in use", "too new to say", "usage not assessed"]

#: One word inside a name, however the name joins its words.
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")

#: Credential states that still let somebody sign in.
LIVE = ("active", "expiring")


class Judgement(NamedTuple):
    """What to do about one application, and why."""

    verdict: Verdict
    reason: str


def harmless_spans(name: str, word: str, names: RetirementNames) -> list[range]:
    """Return where a name holds a harmless word that has this one inside it.

    Case joins words, so the attest in ChatTest is the end of one word and the
    start of another. A harmless word has to lie inside one word of the name.
    It may follow other letters only where it starts with the telling word, as
    template does, because emailtemplate cannot be read another way.
    """
    lowered = name.lower()
    starts = {item.start() for item in WORD.finditer(name)}
    found = []
    for other in names.harmless:
        if word not in other:
            continue
        for item in re.finditer(re.escape(other), lowered):
            joined = any(item.start() < edge < item.end() for edge in starts)
            begins = item.start() in starts or other.startswith(word)
            if begins and not joined:
                found.append(range(item.start(), item.end()))
    return found


def telling_words(name: str, names: RetirementNames) -> list[str]:
    """Return the words in a name that suggest it is temporary, in any case."""

    def inside(word: str) -> bool:
        spans = harmless_spans(name, word, names)
        return any(
            not any(item.start() in span for span in spans)
            for item in re.finditer(re.escape(word), name.lower())
        )

    whole = {item.lower() for item in WORD.findall(name)}
    return [
        *(word for word in names.words if inside(word)),
        *(
            word
            for word in names.whole_words
            if word in whole
            # Capitals run into the next word, as in POCapp.
            or re.search(rf"(?<![A-Z]){word.upper()}(?![A-Z])", name)
        ),
    ]


def judged(usage: Row, assessed: bool, thresholds: Thresholds) -> Judgement:
    """Say whether an application is in continuing use."""
    idle, old = usage["days_idle"], usage["days_old"]
    if not assessed and idle is None:
        return Judgement("usage not assessed", "Its activity could not be read.")
    if old is not None and old <= thresholds.dormant_days:
        return Judgement("too new to say", f"It was created {old} days ago.")
    if idle is None:
        return Judgement("retire", "No activity is recorded for it.")
    span = None if old is None else max(0, old - idle)
    if idle > thresholds.dormant_days:
        trial = span is not None and span <= thresholds.trial_days
        return Judgement(
            "retire",
            f"It was last active {idle} days ago"
            + (
                f", and only within {span} days of being created. That looks like "
                "a trial."
                if trial
                else "."
            ),
        )
    return Judgement("in use", f"It was last active {idle} days ago.")


def priority_of(reach: Row, live_credentials: int) -> str:
    """Say how soon it matters, from what it could be used for."""
    if reach["sensitive"]:
        return "high"
    return "medium" if reach["grants"] or live_credentials else "low"


def retirement_rows(
    subjects: Iterable[Row],
    usage: Iterable[Row],
    reach: Iterable[Row],
    credentials: Iterable[Mapping[str, object]],
    names: RetirementNames,
    thresholds: Thresholds,
    *,
    activity_read: bool,
) -> list[Row]:
    """Return every application with a telling name, whatever its class."""
    used = {row["app_id"]: row for row in usage}
    reaches = {row["app_id"]: row for row in reach}
    live: dict[str, int] = {}
    for row in credentials:
        if row["state"] in LIVE:
            app_id = text(row["app_id"])
            live[app_id] = live.get(app_id, 0) + 1
    rows = []
    for subject in subjects:
        app_id = subject["app_id"]
        words = telling_words(subject["display_name"], names)
        if not words or subject["class"] == FIRST_PARTY:
            continue
        elsewhere = not subject["single_tenant"] and not subject["service_principal_id"]
        found = (
            Judgement(
                "usage not assessed",
                "Other tenants may use it, and it has no service principal here.",
            )
            if elsewhere
            else judged(used[app_id], activity_read, thresholds)
        )
        last = parse_timestamp(used[app_id]["last_activity"])
        rows.append(
            {
                "app_id": app_id,
                "object_id": subject["object_id"],
                "words": words,
                "verdict": found.verdict,
                "reason": found.reason,
                "priority": priority_of(reaches[app_id], live.get(app_id, 0)),
                "last_activity": last.isoformat() if last else "",
                "live_credentials": live.get(app_id, 0),
                "grants": reaches[app_id]["grants"],
            }
        )
    return rows
