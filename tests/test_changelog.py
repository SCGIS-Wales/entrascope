"""The changelog has to say which release holds what.

Every version was tagged and published while its entries stayed under
Unreleased, so the file told a reader that none of it had shipped.
"""

from __future__ import annotations

import re

from entrascope import __version__
from tests.conftest import REPO_ROOT

#: A released section: its version, the tag it links to and its date.
SECTION = re.compile(
    r"^## \[(\d+\.\d+\.\d+)\]\(\S+/releases/tag/v(\S+)\) - \d{4}-\d{2}-\d{2}$",
    re.MULTILINE,
)


def test_the_newest_section_is_the_released_version() -> None:
    """The release job writes the version and this heading in one commit."""
    body = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = SECTION.findall(body)
    assert sections[0][0] == __version__
    assert all(version == tag for version, tag in sections)
    headings = re.findall(r"^## .*$", body, re.MULTILINE)
    assert headings[0] == "## [Unreleased]"
    assert len(headings) == len(sections) + 1, "a section is not a release"


def test_versions_run_newest_first_and_once_each() -> None:
    """A second heading for one version would split what it contains."""
    body = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = [
        tuple(int(part) for part in version.split("."))
        for version, _ in SECTION.findall(body)
    ]
    assert versions == sorted(set(versions), reverse=True)
